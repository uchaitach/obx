package ptyrunner

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	historyMaxLines     = 2000
	historyMaxReadBytes = 4 * 1024 * 1024
	libeditMagicHeader  = "_HiStOrY_V2_"
)

var historyPathLocks sync.Map

func lockHistoryPath(path string) func() {
	v, _ := historyPathLocks.LoadOrStore(path, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func sanitizeHistorySegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = "default"
	}
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// buildPersistentHistoryPath 按「OS UID + 集群 + 租户」生成隔离持久化历史路径。
// 尾部附加原始 cluster/tenant 的短哈希，避免清洗后重名并杜绝路径穿越。
func buildPersistentHistoryPath(historyDir string, osUID uint32, clusterName, tenantName string) string {
	dir := strings.TrimSpace(historyDir)
	cluster := strings.TrimSpace(clusterName)
	tenant := strings.TrimSpace(tenantName)
	if dir == "" || cluster == "" || tenant == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(cluster + "\x00" + tenant))
	shortHash := hex.EncodeToString(sum[:4])
	fileName := fmt.Sprintf("%s__%s_%s.history",
		sanitizeHistorySegment(cluster),
		sanitizeHistorySegment(tenant),
		shortHash,
	)
	return filepath.Join(filepath.Clean(dir), fmt.Sprintf("uid_%d", osUID), fileName)
}

type sessionHistory struct {
	historyDir    string
	persistPath   string
	tmpDir        string
	tmpFile       string
	initialHeader string
	initialLines  []string
	once          sync.Once
}

// prepareSessionHistory 为单次 obclient PTY 会话准备隔离的临时历史文件。
// 持久化文件存放在 obxd 私有目录，运行期仅暴露当前用户当前租户的一份临时副本给 runnerUser；
// 任意准备错误均静默降级返回 nil，绝不阻断免密连库主流程。
func prepareSessionHistory(historyDir string, osUID uint32, clusterName, tenantName, runnerUser string) *sessionHistory {
	persistPath := buildPersistentHistoryPath(historyDir, osUID, clusterName, tenantName)
	if persistPath == "" {
		return nil
	}

	tmpDir, err := os.MkdirTemp("", "obx-hist-*")
	if err != nil {
		return nil
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil
	}

	unlock := lockHistoryPath(persistPath)
	raw, readErr := readBoundedRegularFile(persistPath, historyMaxReadBytes)
	unlock()
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		raw = nil
	}

	initHeader, initLines := parseHistoryContent(raw)
	tmpFile := filepath.Join(tmpDir, ".mysql_history")
	if err := os.WriteFile(tmpFile, raw, 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil
	}

	if os.Geteuid() == 0 && runnerUser != "" {
		if u, err := user.Lookup(runnerUser); err == nil {
			uid, _ := strconv.ParseUint(u.Uid, 10, 32)
			gid, _ := strconv.ParseUint(u.Gid, 10, 32)
			_ = os.Chown(tmpDir, int(uid), int(gid))
			_ = os.Chown(tmpFile, int(uid), int(gid))
		}
	}

	return &sessionHistory{
		historyDir:    filepath.Clean(historyDir),
		persistPath:   persistPath,
		tmpDir:        tmpDir,
		tmpFile:       tmpFile,
		initialHeader: initHeader,
		initialLines:  initLines,
	}
}

// Cleanup 仅清理本次会话临时目录，不回写持久化历史（用于启动失败等早退路径）。
func (h *sessionHistory) Cleanup() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		_ = os.RemoveAll(h.tmpDir)
	})
}

// CommitAndCleanup 读取临时历史中的增量新命令并原子合并回持久化文件，随后销毁临时目录。
func (h *sessionHistory) CommitAndCleanup() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		defer func() { _ = os.RemoveAll(h.tmpDir) }()

		// 仅接受常规文件，拒绝符号链接，防止无 --sandbox 时借历史回写读取外部文件。
		raw, err := readBoundedRegularFile(h.tmpFile, historyMaxReadBytes)
		if err != nil {
			return
		}
		tmpHeader, tmpLines := parseHistoryContent(raw)
		added := diffAppendedHistoryLines(h.initialLines, tmpLines)
		if len(added) == 0 {
			return
		}

		unlock := lockHistoryPath(h.persistPath)
		defer unlock()

		userDir := filepath.Dir(h.persistPath)
		if err := os.MkdirAll(userDir, 0o700); err != nil {
			return
		}
		_ = os.Chmod(h.historyDir, 0o700)
		_ = os.Chmod(userDir, 0o700)

		diskRaw, diskErr := readBoundedRegularFile(h.persistPath, historyMaxReadBytes)
		if diskErr != nil && !errors.Is(diskErr, os.ErrNotExist) {
			diskRaw = nil
		}
		diskHeader, diskLines := parseHistoryContent(diskRaw)

		merged := make([]string, 0, len(diskLines)+len(added))
		merged = append(merged, diskLines...)
		merged = append(merged, added...)
		if len(merged) > historyMaxLines {
			merged = merged[len(merged)-historyMaxLines:]
		}

		finalHeader := diskHeader
		if finalHeader == "" {
			finalHeader = tmpHeader
		}
		if finalHeader == "" {
			finalHeader = h.initialHeader
		}

		out := formatHistoryContent(finalHeader, merged)
		_ = writeFileAtomic(h.persistPath, out, 0o600)
	})
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("file changed during open: %s", path)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func parseHistoryContent(raw []byte) (string, []string) {
	if len(raw) == 0 {
		return "", nil
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "", nil
	}
	header := ""
	if lines[0] == libeditMagicHeader {
		header = libeditMagicHeader
		lines = lines[1:]
	}
	return header, lines
}

func formatHistoryContent(header string, lines []string) []byte {
	var b strings.Builder
	if header != "" {
		b.WriteString(header)
		b.WriteByte('\n')
	}
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// diffAppendedHistoryLines 通过最大后缀-前缀重叠提取本次会话新增的历史行，
// 兼容普通追加及 obclient 内置上限触发的头部滚动裁剪。
func diffAppendedHistoryLines(base, current []string) []string {
	if len(current) == 0 {
		return nil
	}
	if len(base) == 0 {
		return slices.Clone(current)
	}
	maxOverlap := min(len(base), len(current))
	for k := maxOverlap; k >= 1; k-- {
		if slices.Equal(base[len(base)-k:], current[:k]) {
			if k == len(current) {
				return nil
			}
			return slices.Clone(current[k:])
		}
	}
	return slices.Clone(current)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".hist-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

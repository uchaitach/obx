//go:build unix

package transfer

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func checkModePerm(info os.FileInfo, uid, gid int, needBits os.FileMode) bool {
	if uid == 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	perm := info.Mode().Perm()
	switch {
	case int(st.Uid) == uid:
		return perm&(needBits<<6) == (needBits << 6)
	case int(st.Gid) == gid:
		return perm&(needBits<<3) == (needBits << 3)
	default:
		return perm&needBits == needBits
	}
}

func canUserTraverseDir(dir string, uid, gid int) bool {
	if uid == 0 {
		return true
	}
	clean := filepath.Clean(dir)
	info, err := os.Stat(clean)
	if err != nil || !info.IsDir() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return false
	}

	cur := "/"
	if info, err := os.Stat(cur); err != nil || !info.IsDir() || !checkModePerm(info, uid, gid, 0o1) {
		return false
	}
	rel := strings.TrimPrefix(resolved, "/")
	if rel == "" {
		return true
	}
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Stat(cur)
		if err != nil || !fi.IsDir() || !checkModePerm(fi, uid, gid, 0o1) {
			return false
		}
	}
	return true
}

func canUserReadPath(path string, uid, gid int) bool {
	if uid == 0 {
		return true
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	if !canUserTraverseDir(filepath.Dir(resolved), uid, gid) {
		return false
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return false
	}
	if !fi.IsDir() {
		return checkModePerm(fi, uid, gid, 0o4)
	}

	readable := true
	_ = filepath.Walk(resolved, func(p string, info os.FileInfo, werr error) error {
		if werr != nil {
			readable = false
			return filepath.SkipDir
		}
		if info.IsDir() {
			if !checkModePerm(info, uid, gid, 0o5) {
				readable = false
				return filepath.SkipAll
			}
		} else {
			if !checkModePerm(info, uid, gid, 0o4) {
				readable = false
				return filepath.SkipAll
			}
		}
		return nil
	})
	return readable
}

// ensureRunnerWorkDir prepares workRoot/taskDir so root owns files while _obxrunner group can traverse taskDir
// even when systemd UMask=0077 is active.
func ensureRunnerWorkDir(workRoot, taskDir string, rUID, rGID int) error {
	if err := os.MkdirAll(taskDir, 0o750); err != nil {
		return err
	}
	if os.Geteuid() != 0 || rGID <= 0 {
		return nil
	}
	// If the direct parent of workRoot (typically /var/lib/obx) is 0700 root:root, grant runner group traversal (0750).
	rootParent := filepath.Dir(filepath.Clean(workRoot))
	if fi, err := os.Stat(rootParent); err == nil && fi.IsDir() && fi.Mode().Perm()&0o077 == 0 {
		_ = os.Chown(rootParent, 0, rGID)
		_ = os.Chmod(rootParent, 0o750)
	}
	_ = os.Chown(workRoot, 0, rGID)
	_ = os.Chmod(workRoot, 0o750)
	_ = os.Chown(taskDir, 0, rGID)
	_ = os.Chmod(taskDir, 0o750)
	_ = rUID
	return nil
}

func mkdirAllWithOwner(dir string, mode os.FileMode, uid, gid int) error {
	clean := filepath.Clean(dir)
	var missing []string
	cur := clean
	for {
		if _, err := os.Stat(cur); err == nil {
			break
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if err := os.MkdirAll(clean, mode); err != nil {
		return err
	}
	for i := len(missing) - 1; i >= 0; i-- {
		_ = os.Chmod(missing[i], mode)
		if os.Geteuid() == 0 && uid > 0 {
			_ = os.Chown(missing[i], uid, gid)
		}
	}
	return nil
}

func stageInputForRunner(srcPath, stagingRoot string, rUID, rGID int) (string, error) {
	if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(stagingRoot, 0o700)
	dst := filepath.Join(stagingRoot, filepath.Base(filepath.Clean(srcPath)))
	fi, err := os.Stat(srcPath)
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		if err := copyDirRecursive(srcPath, dst); err != nil {
			return "", err
		}
	} else {
		if err := copyFileContents(srcPath, dst, 0o640); err != nil {
			return "", err
		}
	}
	if os.Geteuid() == 0 && rUID > 0 {
		chownRecursive(stagingRoot, rUID, rGID)
	}
	return dst, nil
}

func deliverStagedOutput(stagingDir, finalDir string, ownerUID, ownerGID int) error {
	parent := filepath.Dir(filepath.Clean(finalDir))
	if err := mkdirAllWithOwner(parent, 0o755, ownerUID, ownerGID); err != nil {
		return fmt.Errorf("创建目标父目录失败: %w", err)
	}
	if _, err := os.Stat(finalDir); os.IsNotExist(err) {
		if rerr := os.Rename(stagingDir, finalDir); rerr == nil {
			_ = os.Chmod(finalDir, 0o755)
			chownRecursive(finalDir, ownerUID, ownerGID)
			return nil
		}
	}
	if err := copyDirRecursive(stagingDir, finalDir); err != nil {
		return fmt.Errorf("移交暂存导出产物失败: %w", err)
	}
	_ = os.RemoveAll(stagingDir)
	_ = os.Chmod(finalDir, 0o755)
	chownRecursive(finalDir, ownerUID, ownerGID)
	return nil
}

func copyDirRecursive(srcDir, dstDir string) error {
	return filepath.Walk(srcDir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		target := dstDir
		if rel != "." {
			target = filepath.Join(dstDir, rel)
		}
		if info.IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			return os.Chmod(target, 0o755)
		}
		mode := info.Mode().Perm()
		if mode&0o600 == 0 {
			mode |= 0o644
		}
		return copyFileContents(p, target, mode)
	})
}

func copyFileContents(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

func replaceFlagValue(args []string, flagName, newVal string) []string {
	out := append([]string(nil), args...)
	for i := len(out) - 2; i >= 0; i-- {
		if out[i] == flagName {
			out[i+1] = newVal
			return out
		}
	}
	return out
}

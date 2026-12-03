package ob

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var defaultOBClientPaths = []string{
	"/u01/obclient/bin/obclient",
	"/usr/bin/obclient",
	"/usr/local/bin/obclient",
}

var connectTimeoutSupportCache sync.Map

func supportsConnectTimeoutFlag(bin string) bool {
	if bin == "" {
		return false
	}
	if cached, ok := connectTimeoutSupportCache.Load(bin); ok {
		if b, ok2 := cached.(bool); ok2 {
			return b
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--help").CombinedOutput()
	supported := strings.Contains(string(out), "--connect-timeout")
	if ctx.Err() == nil {
		connectTimeoutSupportCache.Store(bin, supported)
	}
	return supported
}

// FormatMyCNFPassword formats a password inside double quotes with INI escapes
// so '#' or ';' or quotes in the password are never truncated or misinterpreted.
func FormatMyCNFPassword(password string) string {
	var b strings.Builder
	b.Grow(len(password) + 4)
	b.WriteByte('"')
	for i := 0; i < len(password); i++ {
		switch password[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(password[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ResolveOBClientBin locates the obclient binary via runtime tool registry, PATH, and standard paths.
func ResolveOBClientBin() string {
	rt := getRuntimeConfig()
	if rt.OBClientResolver != nil {
		if p := strings.TrimSpace(rt.OBClientResolver()); p != "" {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	if p, err := exec.LookPath("obclient"); err == nil && p != "" {
		return p
	}
	for _, cand := range defaultOBClientPaths {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// ParseBatchTSVLine decodes one tab-separated row from `obclient -B`, preserving NULL vs empty string.
func ParseBatchTSVLine(line string) []Cell {
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	parts := strings.Split(line, "\t")
	cells := make([]Cell, len(parts))
	for i, part := range parts {
		cells[i] = decodeBatchCell(part)
	}
	return cells
}

func decodeBatchCell(field string) Cell {
	if field == `\N` {
		return Cell{Valid: false}
	}
	if !strings.ContainsRune(field, '\\') {
		return Cell{Valid: true, Text: field}
	}
	var b strings.Builder
	b.Grow(len(field))
	for i := 0; i < len(field); i++ {
		if field[i] != '\\' || i+1 >= len(field) {
			b.WriteByte(field[i])
			continue
		}
		i++
		switch field[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '0':
			b.WriteByte(0)
		case '\\':
			b.WriteByte('\\')
		default:
			b.WriteByte(field[i])
		}
	}
	return Cell{Valid: true, Text: b.String()}
}

type obclientSession struct {
	cfg            ConnConfig
	bin            string
	runnerUser     string
	meta           SessionMeta
	release        func()
	connectTimeout bool
}

func openOBClientSession(ctx context.Context, cfg ConnConfig, meta SessionMeta, release func()) (Session, error) {
	bin := strings.TrimSpace(cfg.OBClientBin)
	if bin == "" {
		bin = ResolveOBClientBin()
	}
	if bin == "" {
		return nil, fmt.Errorf("obclient binary not found: Oracle-mode tenants require obclient (install obclient or register it via obx tool)")
	}
	runnerUser := strings.TrimSpace(cfg.RunnerUser)
	if runnerUser == "" {
		runnerUser = strings.TrimSpace(getRuntimeConfig().RunnerUser)
	}
	sess := &obclientSession{
		cfg:            cfg,
		bin:            bin,
		runnerUser:     runnerUser,
		meta:           meta,
		release:        release,
		connectTimeout: supportsConnectTimeoutFlag(bin),
	}
	if err := sess.Ping(ctx); err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *obclientSession) Ping(ctx context.Context) error {
	_, err := s.runQueryRaw(ctx, "SELECT 1 FROM DUAL")
	return err
}

func (s *obclientSession) runQueryRaw(ctx context.Context, sqlStr string) (*QueryResult, error) {
	res := &QueryResult{}
	err := s.runBatch(ctx, sqlStr, func(cols []string, row []Cell, hasRow bool) error {
		if len(res.Columns) == 0 && len(cols) > 0 {
			res.Columns = cols
		}
		if hasRow {
			res.Rows = append(res.Rows, row)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (s *obclientSession) Query(ctx context.Context, sqlStr string) (*QueryResult, error) {
	tagged := TagReadOnlySQL(sqlStr, s.meta.Op, s.meta.OSUser)
	return s.runQueryRaw(ctx, tagged)
}

func (s *obclientSession) QueryStream(ctx context.Context, sqlStr string, fn func(columns []string, row []Cell) error) error {
	tagged := TagReadOnlySQL(sqlStr, s.meta.Op, s.meta.OSUser)
	return s.runBatch(ctx, tagged, func(cols []string, row []Cell, hasRow bool) error {
		if !hasRow {
			return fn(cols, nil)
		}
		return fn(cols, row)
	})
}

func (s *obclientSession) Exec(ctx context.Context, sqlStr string) (int64, error) {
	err := s.runBatch(ctx, sqlStr, nil)
	return 0, err
}

func (s *obclientSession) Close() error {
	if s.release != nil {
		s.release()
	}
	return nil
}

func (s *obclientSession) runBatch(ctx context.Context, sqlStr string, onRow func(cols []string, row []Cell, hasRow bool) error) error {
	trimmed := strings.TrimSpace(sqlStr)
	if trimmed == "" {
		return fmt.Errorf("empty SQL")
	}

	tmpDir, err := os.MkdirTemp("", "obx-obcli-*")
	if err != nil {
		return fmt.Errorf("create temp dir for obclient auth: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	defaultsFile := filepath.Join(tmpDir, "my.cnf")
	cnfContent := fmt.Sprintf("[client]\npassword=%s\n", FormatMyCNFPassword(s.cfg.Password))
	if err := os.WriteFile(defaultsFile, []byte(cnfContent), 0o600); err != nil {
		return fmt.Errorf("write temp obclient auth file: %w", err)
	}

	fullUser := BuildOBProxyUser(s.cfg.Username, s.cfg.TenantName, s.cfg.ClusterName)
	args := []string{
		"--defaults-extra-file=" + defaultsFile,
		"-h", s.cfg.Host,
		"-P", strconv.Itoa(s.cfg.Port),
		"-u", fullUser,
		"-A",
		"-B",
		"--quick",
		"--local-infile=0",
	}
	if s.connectTimeout {
		args = append(args, "--connect-timeout=5")
	}
	if s.cfg.Database != "" {
		args = append(args, "-D", s.cfg.Database)
	}

	stdinPayload := normalizeStdinSQL(trimmed)
	cmdCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.Command(s.bin, args...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"LANG=en_US.UTF-8",
	}
	cmd.Stdin = strings.NewReader(stdinPayload)
	sysAttr := &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 && s.runnerUser != "" {
		if u, lerr := user.Lookup(s.runnerUser); lerr == nil {
			uid, _ := strconv.ParseUint(u.Uid, 10, 32)
			gid, _ := strconv.ParseUint(u.Gid, 10, 32)
			_ = os.Chown(tmpDir, int(uid), int(gid))
			_ = os.Chown(defaultsFile, int(uid), int(gid))
			_ = os.Chmod(tmpDir, 0o700)
			sysAttr.Credential = &syscall.Credential{
				Uid: uint32(uid),
				Gid: uint32(gid),
			}
		}
	}
	cmd.SysProcAttr = sysAttr

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start obclient failed: %w", err)
	}

	doneCh := make(chan struct{})
	defer close(doneCh)
	go func() {
		select {
		case <-cmdCtx.Done():
			if cmd.Process != nil && cmd.Process.Pid > 0 {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		case <-doneCh:
		}
	}()

	var cols []string
	var callbackErr error
	reader := bufio.NewReaderSize(stdoutPipe, 256*1024)
	for {
		line, rerr := reader.ReadString('\n')
		if len(line) > 0 && callbackErr == nil {
			clean := strings.TrimRight(line, "\r\n")
			if cols == nil {
				if clean != "" {
					headerCells := ParseBatchTSVLine(clean)
					cols = make([]string, len(headerCells))
					for i, c := range headerCells {
						cols[i] = c.Text
					}
					if onRow != nil {
						callbackErr = onRow(cols, nil, false)
					}
				}
			} else if onRow != nil {
				row := ParseBatchTSVLine(clean)
				if len(row) < len(cols) {
					padded := make([]Cell, len(cols))
					copy(padded, row)
					row = padded
				}
				callbackErr = onRow(cols, row, true)
			}
			if callbackErr != nil {
				cancel()
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) && callbackErr == nil {
				callbackErr = rerr
			}
			break
		}
	}

	waitErr := cmd.Wait()
	if callbackErr != nil {
		return callbackErr
	}
	if waitErr != nil {
		errMsg := cleanOBClientStderr(stderrBuf.String())
		if errMsg == "" {
			return fmt.Errorf("obclient execution failed: %w", waitErr)
		}
		return fmt.Errorf("%s", errMsg)
	}
	return nil
}

func normalizeStdinSQL(sqlStr string) string {
	trimmed := strings.TrimSpace(sqlStr)
	if strings.HasSuffix(trimmed, ";") || strings.HasSuffix(trimmed, "/") {
		return trimmed + "\n"
	}
	return trimmed + ";\n"
}

func cleanOBClientStderr(raw string) string {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	var kept []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.Contains(t, "[Warning] Using a password on the command line interface can be insecure.") {
			continue
		}
		kept = append(kept, t)
	}
	return strings.Join(kept, "; ")
}

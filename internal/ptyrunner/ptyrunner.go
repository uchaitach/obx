package ptyrunner

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"

	"obtool/internal/ob"
	"obtool/internal/protocol"
)

const (
	FrameData   byte = 0x01
	FrameResize byte = 0x02
	FrameExit   byte = 0x03
)

func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func ReadFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > 4*1024*1024 {
		return 0, nil, fmt.Errorf("frame too large: %d", n)
	}
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

type ConnectParams struct {
	Env         string
	RunnerUser  string
	OBClientBin string
	Host        string
	Port        int
	ClusterName string
	TenantName  string
	CompatMode  string
	Username    string
	Password    string
	IsViewer    bool
	Rows        uint16
	Cols        uint16
}

// RunOBClientPTY spawns obclient inside a PTY (dropping privileges to runnerUser when daemon runs as root)
// and bridges framed stdin/stdout/resize events with the client connection.
func RunOBClientPTY(conn net.Conn, p ConnectParams) int {
	bin := p.OBClientBin
	if bin == "" {
		found, err := exec.LookPath("obclient")
		if err != nil {
			_ = WriteFrame(conn, FrameData, []byte(fmt.Sprintf("obclient binary not found in PATH: %v\r\n", err)))
			return 127
		}
		bin = found
	}

	fullUser := ob.BuildOBProxyUser(p.Username, p.TenantName, p.ClusterName)
	promptTag := fmt.Sprintf("[%s][%s/%s][%s]> ", strings.ToUpper(p.Env), p.ClusterName, p.TenantName, p.Username)

	tmpDir, err := os.MkdirTemp("", "obx-conn-*")
	if err != nil {
		_ = WriteFrame(conn, FrameData, []byte(fmt.Sprintf("create temp dir failed: %v\r\n", err)))
		return 1
	}
	defer os.RemoveAll(tmpDir)

	defaultsFile := filepath.Join(tmpDir, "my.cnf")
	cnfContent := fmt.Sprintf("[client]\npassword=%s\n", ob.FormatMyCNFPassword(p.Password))
	if err := os.WriteFile(defaultsFile, []byte(cnfContent), 0o600); err != nil {
		_ = WriteFrame(conn, FrameData, []byte(fmt.Sprintf("write temp auth failed: %v\r\n", err)))
		return 1
	}

	args := []string{
		"--defaults-extra-file=" + defaultsFile,
		"-h", p.Host,
		"-P", strconv.Itoa(p.Port),
		"-u", fullUser,
		"-A",
		"--prompt=" + promptTag,
	}
	if p.IsViewer {
		if ob.IsOracleCompat(p.CompatMode) {
			args = append(args, "--init-command=SET TRANSACTION READ ONLY")
		} else {
			args = append(args, "--init-command=SET SESSION transaction_read_only = 1")
		}
	}

	cmd := exec.Command(bin, args...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"TERM=xterm-256color",
		"LANG=en_US.UTF-8",
	}

	if os.Geteuid() == 0 && p.RunnerUser != "" {
		if u, err := user.Lookup(p.RunnerUser); err == nil {
			uid, _ := strconv.ParseUint(u.Uid, 10, 32)
			gid, _ := strconv.ParseUint(u.Gid, 10, 32)
			_ = os.Chown(tmpDir, int(uid), int(gid))
			_ = os.Chown(defaultsFile, int(uid), int(gid))
			_ = os.Chmod(tmpDir, 0o700)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential: &syscall.Credential{
					Uid: uint32(uid),
					Gid: uint32(gid),
				},
			}
		}
	}

	rows := p.Rows
	cols := p.Cols
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		_ = WriteFrame(conn, FrameData, []byte(fmt.Sprintf("failed to start obclient PTY: %v\r\n", err)))
		return 1
	}
	defer ptmx.Close()

	// Print connection banner before interactive prompt
	color := "\x1b[36m" // cyan for TEST
	if p.Env == "prod" {
		color = "\x1b[31m" // red for PROD
	}
	banner := fmt.Sprintf("%s[obx %s]\x1b[0m Connected to %s/%s as %s (%s)\r\n",
		color, strings.ToUpper(p.Env), p.ClusterName, p.TenantName, p.Username, p.CompatMode)
	_ = WriteFrame(conn, FrameData, []byte(banner))

	var writeMu sync.Mutex
	sendFrame := func(typ byte, data []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = WriteFrame(conn, typ, data)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				sendFrame(FrameData, buf[:n])
			}
			if rerr != nil {
				break
			}
		}
	}()

	go func() {
		for {
			typ, payload, rerr := ReadFrame(conn)
			if rerr != nil {
				_ = ptmx.Close()
				break
			}
			switch typ {
			case FrameData:
				_, _ = ptmx.Write(payload)
			case FrameResize:
				if len(payload) == 4 {
					r := binary.BigEndian.Uint16(payload[0:2])
					c := binary.BigEndian.Uint16(payload[2:4])
					_ = pty.Setsize(ptmx, &pty.Winsize{Rows: r, Cols: c})
				}
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = ptmx.Close()
	wg.Wait()

	exitCode := 0
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
		}
	}
	return exitCode
}

func ExecSQL(ctx context.Context, host string, port int, clusterName, tenantName, compatMode, username, password, database, rawSQL string, isViewer bool) (*protocol.ExecResp, error) {
	start := time.Now()
	trimmed := strings.TrimSpace(rawSQL)
	if trimmed == "" {
		return nil, fmt.Errorf("empty SQL")
	}

	if isViewer && !isReadOnlySQL(trimmed) {
		return nil, fmt.Errorf("viewer role is restricted to read-only SQL statements")
	}

	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        host,
		Port:        port,
		ClusterName: clusterName,
		TenantName:  tenantName,
		CompatMode:  compatMode,
		Username:    username,
		Password:    password,
		Database:    database,
	})
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	if isViewer && !ob.IsOracleCompat(compatMode) {
		_, _ = sess.Exec(ctx, `SET SESSION transaction_read_only = 1`)
	}

	upper := strings.ToUpper(trimmed)
	isQuery := strings.HasPrefix(upper, "SELECT") ||
		strings.HasPrefix(upper, "SHOW") ||
		strings.HasPrefix(upper, "DESC") ||
		strings.HasPrefix(upper, "EXPLAIN") ||
		strings.HasPrefix(upper, "WITH")

	if isQuery {
		querySQL := trimmed
		if isViewer && ob.IsOracleCompat(compatMode) && (strings.HasPrefix(upper, "SELECT") || strings.HasPrefix(upper, "WITH")) {
			querySQL = "SET TRANSACTION READ ONLY;\n" + trimmed
		}
		res, err := sess.Query(ctx, querySQL)
		if err != nil {
			return nil, err
		}
		resp := &protocol.ExecResp{
			Columns: res.Columns,
		}
		for _, row := range res.Rows {
			rowStr := make([]string, len(res.Columns))
			for i, c := range row {
				if !c.Valid {
					rowStr[i] = "NULL"
				} else {
					rowStr[i] = c.Text
				}
			}
			resp.Rows = append(resp.Rows, rowStr)
		}
		resp.Duration = time.Since(start).Round(time.Millisecond).String()
		return resp, nil
	}

	affected, err := sess.Exec(ctx, trimmed)
	if err != nil {
		return nil, err
	}
	return &protocol.ExecResp{
		Affected: affected,
		Message:  fmt.Sprintf("Query OK, %d row(s) affected", affected),
		Duration: time.Since(start).Round(time.Millisecond).String(),
	}, nil
}

func isReadOnlySQL(sqlText string) bool {
	upper := strings.ToUpper(strings.TrimSpace(sqlText))
	for _, prefix := range []string{"SELECT", "SHOW", "DESC", "DESCRIBE", "EXPLAIN"} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

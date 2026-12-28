package ptyrunner

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"

	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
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
	OSUID       uint32
	HistoryDir  string
	OBClientBin string
	Host        string
	Port        int
	ClusterName string
	TenantName  string
	CompatMode  string
	Username    string
	Password    string
	IsViewer    bool
	WeakRead    bool
	Rows        uint16
	Cols        uint16
	IdleTimeout time.Duration
}

var sandboxSupportCache sync.Map

// supportsSandboxFlag 按二进制路径探测并缓存 obclient 是否支持 --sandbox 防命令逃逸参数。
func supportsSandboxFlag(bin string) bool {
	if bin == "" {
		return false
	}
	if cached, ok := sandboxSupportCache.Load(bin); ok {
		if b, ok2 := cached.(bool); ok2 {
			return b
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--help").CombinedOutput()
	supported := strings.Contains(string(out), "--sandbox")
	if ctx.Err() == nil {
		sandboxSupportCache.Store(bin, supported)
	}
	return supported
}

func buildOBClientPrompt(env, clusterName, tenantName, username string, weakRead bool) string {
	tag := fmt.Sprintf("[%s][%s][%s]", strings.ToUpper(env), tenantref.Format(clusterName, tenantName), username)
	if weakRead {
		tag += "[WEAK]"
	}
	return tag + "> "
}

func buildOBClientInitCommand(compatMode string, isViewer, weakRead bool) string {
	var stmts []string
	if ob.IsOracleCompat(compatMode) {
		if weakRead {
			stmts = append(stmts, "SET ob_read_consistency = 'WEAK'")
		}
		if isViewer {
			stmts = append(stmts, "SET TRANSACTION READ ONLY")
		}
	} else {
		if isViewer {
			stmts = append(stmts, "SET SESSION transaction_read_only = 1")
		}
		if weakRead {
			stmts = append(stmts, "SET SESSION ob_read_consistency = 'WEAK'")
		}
	}
	return strings.Join(stmts, "; ")
}

func buildOBClientArgs(defaultsPath, host string, port int, fullUser, promptTag, initCmd string, useSandbox bool) []string {
	args := []string{
		"--defaults-extra-file=" + defaultsPath,
		"-h", host,
		"-P", strconv.Itoa(port),
		"-u", fullUser,
		"-A",
		"--local-infile=0",
		"--prompt=" + promptTag,
	}
	if useSandbox {
		args = append(args, "--sandbox")
	}
	if initCmd != "" {
		args = append(args, "--init-command="+initCmd)
	}
	return args
}

func buildConnectBanner(p ConnectParams) string {
	color := "\x1b[36m" // cyan for TEST
	if p.Env == "prod" {
		color = "\x1b[31m" // red for PROD
	}
	weakBadge := ""
	weakHint := ""
	if p.WeakRead {
		weakBadge = " \x1b[33m[WEAK 弱读]\x1b[0m"
		if !p.IsViewer {
			weakHint = "（如需强一致读请执行: SET ob_read_consistency = 'STRONG'）"
		}
	}
	return fmt.Sprintf("%s[obx %s]\x1b[0m%s Connected to %s as %s (%s)%s\r\n",
		color, strings.ToUpper(p.Env), weakBadge, tenantref.Format(p.ClusterName, p.TenantName), p.Username, p.CompatMode, weakHint)
}

func shouldWipeAuthOutput(output, promptTag string) bool {
	if promptTag != "" && strings.Contains(output, promptTag) {
		return true
	}
	return strings.Contains(output, "Welcome to") || strings.Contains(output, "ERROR ")
}

type ephemeralAuthFile struct {
	defaultsArg string
	extraFile   *os.File
	wipe        func()
	cleanupAll  func()
}

// prepareEphemeralDefaultsFile 生成一次性凭据配置；Linux 下优先传入匿名 fd 并立刻 unlink 路径，
// 配合 wipe 在首包建立或超限时清零截断文件内容，杜绝交互会话中通过 \! 窃取密码。
func prepareEphemeralDefaultsFile(password, runnerUser string) (*ephemeralAuthFile, error) {
	tmpDir, err := os.MkdirTemp("", "obx-conn-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir failed: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)

	defaultsFile := filepath.Join(tmpDir, "my.cnf")
	cnfContent := fmt.Sprintf("[client]\npassword=%s\n", ob.FormatMyCNFPassword(password))
	if err := os.WriteFile(defaultsFile, []byte(cnfContent), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("write temp auth failed: %w", err)
	}

	if os.Geteuid() == 0 && runnerUser != "" {
		if u, err := user.Lookup(runnerUser); err == nil {
			uid, _ := strconv.ParseUint(u.Uid, 10, 32)
			gid, _ := strconv.ParseUint(u.Gid, 10, 32)
			_ = os.Chown(tmpDir, int(uid), int(gid))
			_ = os.Chown(defaultsFile, int(uid), int(gid))
		}
	}

	contentLen := len(cnfContent)
	if runtime.GOOS == "linux" {
		readFH, rerr := os.Open(defaultsFile)
		wipeFH, werr := os.OpenFile(defaultsFile, os.O_RDWR, 0)
		if rerr == nil && werr == nil {
			// 先删除目录项，仅凭匿名 inode fd 与子进程 ExtraFiles 传递凭据，/tmp 下零可见文件
			_ = os.Remove(defaultsFile)
			_ = os.Remove(tmpDir)
			var once sync.Once
			wipeFn := func() {
				once.Do(func() {
					zeros := make([]byte, contentLen)
					_, _ = wipeFH.WriteAt(zeros, 0)
					_ = wipeFH.Truncate(0)
					_ = wipeFH.Close()
				})
			}
			return &ephemeralAuthFile{
				defaultsArg: "/dev/fd/3",
				extraFile:   readFH,
				wipe:        wipeFn,
				cleanupAll: func() {
					_ = readFH.Close()
					wipeFn()
				},
			}, nil
		}
		if readFH != nil {
			_ = readFH.Close()
		}
		if wipeFH != nil {
			_ = wipeFH.Close()
		}
	}

	var once sync.Once
	wipeFn := func() {
		once.Do(func() {
			if fh, ferr := os.OpenFile(defaultsFile, os.O_WRONLY, 0); ferr == nil {
				_, _ = fh.WriteAt(make([]byte, contentLen), 0)
				_ = fh.Truncate(0)
				_ = fh.Close()
			}
			_ = os.RemoveAll(tmpDir)
		})
	}
	return &ephemeralAuthFile{
		defaultsArg: defaultsFile,
		wipe:        wipeFn,
		cleanupAll:  wipeFn,
	}, nil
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
	promptTag := buildOBClientPrompt(p.Env, p.ClusterName, p.TenantName, p.Username, p.WeakRead)
	initCmd := buildOBClientInitCommand(p.CompatMode, p.IsViewer, p.WeakRead)
	useSandbox := supportsSandboxFlag(bin)

	authFile, err := prepareEphemeralDefaultsFile(p.Password, p.RunnerUser)
	if err != nil {
		_ = WriteFrame(conn, FrameData, []byte(fmt.Sprintf("%v\r\n", err)))
		return 1
	}
	defer authFile.cleanupAll()

	args := buildOBClientArgs(authFile.defaultsArg, p.Host, p.Port, fullUser, promptTag, initCmd, useSandbox)

	sessHist := prepareSessionHistory(p.HistoryDir, p.OSUID, p.ClusterName, p.TenantName, p.RunnerUser)
	defer sessHist.Cleanup()

	cmd := exec.Command(bin, args...)
	if authFile.extraFile != nil {
		cmd.ExtraFiles = []*os.File{authFile.extraFile}
	}
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"TERM=xterm-256color",
		"LANG=en_US.UTF-8",
	}
	if sessHist != nil {
		cmd.Env = append(cmd.Env,
			"HOME="+sessHist.tmpDir,
			"MYSQL_HISTFILE="+sessHist.tmpFile,
		)
	}

	if os.Geteuid() == 0 && p.RunnerUser != "" {
		if u, err := user.Lookup(p.RunnerUser); err == nil {
			uid, _ := strconv.ParseUint(u.Uid, 10, 32)
			gid, _ := strconv.ParseUint(u.Gid, 10, 32)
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
	if authFile.extraFile != nil {
		_ = authFile.extraFile.Close()
	}
	if err != nil {
		_ = WriteFrame(conn, FrameData, []byte(fmt.Sprintf("failed to start obclient PTY: %v\r\n", err)))
		return 1
	}
	defer ptmx.Close()

	// 兜底定时器：确保即使首包延迟，凭据也会在极短窗口后立即清零截断
	wipeTimer := time.AfterFunc(2*time.Second, authFile.wipe)
	defer wipeTimer.Stop()

	_ = WriteFrame(conn, FrameData, []byte(buildConnectBanner(p)))

	var writeMu sync.Mutex
	sendFrame := func(typ byte, data []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = WriteFrame(conn, typ, data)
	}

	var termOnce sync.Once
	terminatePTYProcess := func() {
		termOnce.Do(func() {
			_ = ptmx.Close()
			if cmd.Process != nil && cmd.Process.Pid > 0 {
				pid := cmd.Process.Pid
				_ = syscall.Kill(-pid, syscall.SIGHUP)
				time.AfterFunc(200*time.Millisecond, func() {
					_ = syscall.Kill(-pid, syscall.SIGKILL)
				})
			}
		})
	}
	defer terminatePTYProcess()

	ptyDone := make(chan struct{})
	defer close(ptyDone)

	var idleResetCh chan struct{}
	var idleTimedOut atomic.Bool
	if p.IdleTimeout > 0 {
		idleResetCh = make(chan struct{}, 1)
		go func() {
			timer := time.NewTimer(p.IdleTimeout)
			defer timer.Stop()
			for {
				select {
				case <-ptyDone:
					return
				case <-idleResetCh:
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(p.IdleTimeout)
				case <-timer.C:
					idleTimedOut.Store(true)
					sendFrame(FrameData, []byte(fmt.Sprintf("\r\n\x1b[33m[obx] 交互会话空闲超过 %s，已自动断开以释放数据库连接。\x1b[0m\r\n", p.IdleTimeout.Round(time.Second))))
					terminatePTYProcess()
					return
				}
			}
		}()
	}

	var wg sync.WaitGroup
	var tenantNotFound bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		var outWindow string
		wiped, opened := false, false
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if !opened {
					outWindow += string(chunk)
					if len(outWindow) > 4096 {
						outWindow = outWindow[len(outWindow)-4096:]
					}
					tenantNotFound = tenantNotFound || ob.IsTenantNotFound(outWindow)
					if !wiped && shouldWipeAuthOutput(outWindow, promptTag) {
						wiped = true
						authFile.wipe()
					}
					opened = strings.Contains(outWindow, promptTag) || strings.Contains(outWindow, "Welcome to")
					if opened {
						outWindow = ""
					}
				}
				sendFrame(FrameData, chunk)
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
				terminatePTYProcess()
				break
			}
			if idleResetCh != nil && typ == FrameData {
				select {
				case idleResetCh <- struct{}{}:
				default:
				}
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
	// Drain the client's last error before closing the PTY. A child that kept the
	// slave open must not prevent the session from exiting.
	drainTimer := time.AfterFunc(200*time.Millisecond, func() { _ = ptmx.Close() })
	wg.Wait()
	drainTimer.Stop()
	sessHist.CommitAndCleanup()

	if idleTimedOut.Load() {
		return 124
	}
	exitCode := 0
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
		}
	}
	if exitCode != 0 && tenantNotFound {
		sendFrame(FrameData, []byte("\r\n"+ob.TenantReconcileHint+"\r\n"))
	}
	return exitCode
}

var errExecMaxRowsExceeded = errors.New("exec max rows exceeded")

func ExecSQL(ctx context.Context, host string, port int, clusterName, tenantName, compatMode, username, password, database, rawSQL string, isViewer, weakRead bool) (*protocol.ExecResp, error) {
	return ExecSQLWithLimit(ctx, host, port, clusterName, tenantName, compatMode, username, password, database, rawSQL, isViewer, weakRead, 10000)
}

func ExecSQLWithLimit(ctx context.Context, host string, port int, clusterName, tenantName, compatMode, username, password, database, rawSQL string, isViewer, weakRead bool, maxRows int) (*protocol.ExecResp, error) {
	if maxRows <= 0 {
		maxRows = 10000
	}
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
	return execSessionWithLimit(ctx, sess, compatMode, trimmed, isViewer, weakRead, maxRows, start)
}

func execSessionWithLimit(ctx context.Context, sess ob.Session, compatMode, trimmed string, isViewer, weakRead bool, maxRows int, start time.Time) (*protocol.ExecResp, error) {

	if !ob.IsOracleCompat(compatMode) {
		if isViewer {
			_, _ = sess.Exec(ctx, `SET SESSION transaction_read_only = 1`)
		}
		if weakRead {
			_, _ = sess.Exec(ctx, `SET SESSION ob_read_consistency = 'WEAK'`)
		}
	}

	upper := strings.ToUpper(trimmed)
	isQuery := strings.HasPrefix(upper, "SELECT") ||
		strings.HasPrefix(upper, "SHOW") ||
		strings.HasPrefix(upper, "DESC") ||
		strings.HasPrefix(upper, "EXPLAIN") ||
		strings.HasPrefix(upper, "WITH")

	if isQuery {
		querySQL := trimmed
		if ob.IsOracleCompat(compatMode) && (strings.HasPrefix(upper, "SELECT") || strings.HasPrefix(upper, "WITH")) {
			var pre []string
			if weakRead {
				pre = append(pre, "SET ob_read_consistency = 'WEAK';")
			}
			if isViewer {
				pre = append(pre, "SET TRANSACTION READ ONLY;")
			}
			if len(pre) > 0 {
				querySQL = strings.Join(pre, "\n") + "\n" + trimmed
			}
		}
		resp := &protocol.ExecResp{}
		var rowCount int
		err := sess.QueryStream(ctx, querySQL, func(cols []string, row []ob.Cell) error {
			if len(resp.Columns) == 0 && len(cols) > 0 {
				resp.Columns = cols
			}
			if row == nil {
				return nil
			}
			if rowCount >= maxRows {
				return errExecMaxRowsExceeded
			}
			rowStr := make([]string, len(resp.Columns))
			for i := range resp.Columns {
				if i >= len(row) || !row[i].Valid {
					rowStr[i] = "NULL"
				} else {
					rowStr[i] = row[i].Text
				}
			}
			resp.Rows = append(resp.Rows, rowStr)
			rowCount++
			return nil
		})
		if errors.Is(err, errExecMaxRowsExceeded) {
			return nil, fmt.Errorf("查询结果超过单次展示上限 %d 行，已中断读取以保护内存与数据库，请加 LIMIT 或改用 obx dump 导出", maxRows)
		}
		if err != nil {
			return nil, err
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

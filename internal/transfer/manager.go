package transfer

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"obtool/internal/auth"
	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/transfer/quickexport"
)

type runningState struct {
	engine       string
	cancel       context.CancelFunc
	pid          int
	progressLine string
	rows         int64
	bytes        int64
	canceled     bool
	abortReason  string
	mu           sync.Mutex
}

func (rs *runningState) setProgress(line string, rows, bytes int64) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if line != "" {
		rs.progressLine = line
	}
	if rows > 0 {
		rs.rows = rows
	}
	if bytes > 0 {
		rs.bytes = bytes
	}
}

func (rs *runningState) triggerAbort(reason string) bool {
	if reason == "" {
		return false
	}
	rs.mu.Lock()
	if rs.abortReason != "" {
		rs.mu.Unlock()
		return false
	}
	rs.abortReason = reason
	rs.progressLine = reason
	pid := rs.pid
	cancel := rs.cancel
	rs.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if pid > 0 {
		killProcessGroup(pid)
	}
	return true
}

func (rs *runningState) abortStatus() (reason string, canceled bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.abortReason, rs.canceled
}

func isNoSpaceLine(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "no space left on device") || strings.Contains(low, "errno: 28") || strings.Contains(low, "enospc")
}

func (rs *runningState) snapshot() (engine, line string, rows, bytes int64) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.engine, rs.progressLine, rs.rows, rs.bytes
}

type StartContext struct {
	OSUID       uint32
	OSGID       uint32
	OSUser      string
	Role        auth.Role
	Cluster     *store.ClusterRecord
	Tenant      *store.TenantRecord
	Account     *store.AccountRecord
	Password    string
	SysUser     string
	SysPassword string
	HasSysCred  bool
}

type TransferSlotAcquirer func(taskID, cluster, tenant, user, osUser, taskType string) (release func(), err error)

type Manager struct {
	cfg *config.Config
	st  *store.Store

	mu          sync.RWMutex
	running     map[string]*runningState
	slotAcquire TransferSlotAcquirer
}

func NewManager(cfg *config.Config, st *store.Store) *Manager {
	return &Manager{
		cfg:     cfg,
		st:      st,
		running: make(map[string]*runningState),
	}
}

// SetSlotGuard 注册并发任务闸门回调，限制同时执行的导数/导入任务总数与单租户并发数。
func (m *Manager) SetSlotGuard(fn TransferSlotAcquirer) {
	m.mu.Lock()
	m.slotAcquire = fn
	m.mu.Unlock()
}

func (m *Manager) acquireSlot(taskID string, sc StartContext, taskType string) (func(), error) {
	m.mu.RLock()
	fn := m.slotAcquire
	m.mu.RUnlock()
	if fn == nil {
		return func() {}, nil
	}
	return fn(taskID, sc.Cluster.ClusterName, sc.Tenant.TenantName, sc.Account.Username, sc.OSUser, taskType)
}

func (m *Manager) taskWorkRoot() string {
	if m.cfg.Daemon.TaskWorkDir != "" {
		return m.cfg.Daemon.TaskWorkDir
	}
	return "/var/lib/obx/jobs"
}

func newTaskID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, time.Now().Format("20060102-150405"), hex.EncodeToString(b[:]))
}

func (m *Manager) StartDump(sc StartContext, req protocol.TransferDumpReq) (*protocol.TransferTaskInfo, error) {
	engine := strings.ToLower(strings.TrimSpace(req.Engine))
	if engine == "" {
		engine = "obdumper"
	}
	req.Engine = engine

	policy, err := ResolveTransferPolicy(m.st)
	if err != nil {
		return nil, fmt.Errorf("读取导出保护策略失败: %w", err)
	}
	if err := ValidateExportPathPolicy(req.OutputPath, sc.Role, sc.OSUser, policy, engine != "quick"); err != nil {
		return nil, err
	}
	maxExpr, maxBytes, err := RoleMaxFileSize(policy, sc.Role)
	if err != nil {
		return nil, err
	}

	outCheckDir := req.OutputPath
	if engine == "quick" {
		outCheckDir = filepath.Dir(req.OutputPath)
	}
	if _, err := checkDiskGuard(outCheckDir, policy); err != nil {
		return nil, fmt.Errorf("输出分区未通过磁盘水位安全检查: %w", err)
	}
	if engine != "quick" {
		if _, err := checkDiskGuard(m.taskWorkRoot(), policy); err != nil {
			return nil, fmt.Errorf("暂存工作区 (%s) 未通过磁盘水位安全检查: %w", m.taskWorkRoot(), err)
		}
	}

	var tool *protocol.ToolVersionInfo
	if engine != "quick" {
		explicit := ""
		if sc.Role == auth.RoleAdmin {
			explicit = req.ToolVersion
		}
		tv, err := m.st.ResolveToolVersion("obdumper", explicit, sc.Cluster.BoundToolVersion, sc.Cluster.OBVersion)
		if err != nil {
			return nil, err
		}
		if err := checkToolHealth(tv, "obdumper"); err != nil {
			return nil, err
		}
		tool = tv
	}

	accRoleType := ""
	if sc.Account != nil {
		accRoleType = sc.Account.RoleType
	}
	compiled, err := CompileDumpCommand(CompileDumpInput{
		Req:             req,
		Host:            sc.Cluster.OBProxyHost,
		Port:            sc.Cluster.OBProxyPort,
		ClusterName:     sc.Cluster.ClusterName,
		TenantName:      sc.Tenant.TenantName,
		CompatMode:      sc.Tenant.CompatMode,
		OBVersion:       sc.Cluster.OBVersion,
		AccountUser:     sc.Account.Username,
		AccountRoleType: accRoleType,
		SysUser:         sc.SysUser,
		Tool:            tool,
		Role:            sc.Role,
		Cfg:             m.cfg,
		Policy:          &policy,
	})
	if err != nil {
		return nil, err
	}
	if compiled.NeedSysCred && !sc.HasSysCred {
		return nil, fmt.Errorf("集群 %s 为 OB %s (< 4.0)，需要已纳管的 sys 租户只读凭据", sc.Cluster.ClusterName, sc.Cluster.OBVersion)
	}

	taskID := newTaskID("dump")
	releaseSlot, err := m.acquireSlot(taskID, sc, "dump")
	if err != nil {
		return nil, err
	}
	taskDir := filepath.Join(m.taskWorkRoot(), taskID)
	if err := os.MkdirAll(taskDir, 0o700); err != nil {
		releaseSlot()
		return nil, fmt.Errorf("创建任务工作目录失败: %w", err)
	}
	logPath := filepath.Join(taskDir, "task.log")

	rec := store.TransferTaskRecord{
		ID:            taskID,
		TaskType:      "dump",
		OSUID:         sc.OSUID,
		OSUser:        sc.OSUser,
		TenantID:      sc.Tenant.ID,
		AccountID:     sc.Account.ID,
		ClusterName:   sc.Cluster.ClusterName,
		TenantName:    sc.Tenant.TenantName,
		AccountUser:   sc.Account.Username,
		ToolVersion:   compiled.ToolVersion,
		ParamsSummary: compiled.EquivalentCLI,
		OutputOrInput: req.OutputPath,
		Status:        "running",
		LogPath:       logPath,
		StartedAt:     time.Now(),
	}
	if err := m.st.CreateTransferTask(rec); err != nil {
		releaseSlot()
		_ = os.RemoveAll(taskDir)
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	rs := &runningState{
		engine:       engine,
		cancel:       cancel,
		progressLine: "任务已启动，正在初始化...",
	}
	m.mu.Lock()
	m.running[taskID] = rs
	m.mu.Unlock()

	if engine == "quick" {
		go m.runQuickDump(ctx, taskID, logPath, rs, sc, req, compiled, policy, maxBytes, releaseSlot)
	} else {
		go m.runProProcess(ctx, taskID, taskDir, logPath, rs, sc, compiled, &req, nil, true, policy, maxExpr, maxBytes, releaseSlot)
	}

	return m.buildTaskInfo(rec), nil
}

func (m *Manager) StartLoad(sc StartContext, req protocol.TransferLoadReq) (*protocol.TransferTaskInfo, error) {
	if !auth.CanLoadInEnv(sc.Role, m.cfg.Env, m.cfg.Security.AllowOperatorLoadInProd) {
		return nil, fmt.Errorf("FORBIDDEN: 当前环境 (%s) 禁止角色 %s 执行数据导入", m.cfg.Env, sc.Role)
	}
	if !tenantref.Confirms(req.ConfirmTarget, sc.Cluster.ClusterName, sc.Tenant.TenantName) {
		return nil, fmt.Errorf("导入二次确认不匹配：必须精确输入目标 %q", tenantref.Format(sc.Cluster.ClusterName, sc.Tenant.TenantName))
	}
	if err := validateSafePath(req.InputPath); err != nil {
		return nil, err
	}
	if _, err := os.Stat(req.InputPath); err != nil {
		return nil, fmt.Errorf("导入源路径不可访问: %w", err)
	}

	explicit := ""
	if sc.Role == auth.RoleAdmin {
		explicit = req.ToolVersion
	}
	tv, err := m.st.ResolveToolVersion("obloader", explicit, sc.Cluster.BoundToolVersion, sc.Cluster.OBVersion)
	if err != nil {
		return nil, err
	}
	if err := checkToolHealth(tv, "obloader"); err != nil {
		return nil, err
	}

	policy, err := ResolveTransferPolicy(m.st)
	if err != nil {
		return nil, fmt.Errorf("读取导出保护策略失败: %w", err)
	}

	compiled, err := CompileLoadCommand(CompileLoadInput{
		Req:         req,
		Host:        sc.Cluster.OBProxyHost,
		Port:        sc.Cluster.OBProxyPort,
		ClusterName: sc.Cluster.ClusterName,
		TenantName:  sc.Tenant.TenantName,
		CompatMode:  sc.Tenant.CompatMode,
		OBVersion:   sc.Cluster.OBVersion,
		AccountUser: sc.Account.Username,
		SysUser:     sc.SysUser,
		Tool:        tv,
		Role:        sc.Role,
		Cfg:         m.cfg,
		Policy:      &policy,
	})
	if err != nil {
		return nil, err
	}
	if compiled.NeedSysCred && !sc.HasSysCred {
		return nil, fmt.Errorf("集群 %s 为 OB %s (< 4.0)，需要已纳管的 sys 租户只读凭据", sc.Cluster.ClusterName, sc.Cluster.OBVersion)
	}

	taskID := newTaskID("load")
	releaseSlot, err := m.acquireSlot(taskID, sc, "load")
	if err != nil {
		return nil, err
	}
	taskDir := filepath.Join(m.taskWorkRoot(), taskID)
	if err := os.MkdirAll(taskDir, 0o700); err != nil {
		releaseSlot()
		return nil, fmt.Errorf("创建任务工作目录失败: %w", err)
	}
	logPath := filepath.Join(taskDir, "task.log")

	rec := store.TransferTaskRecord{
		ID:            taskID,
		TaskType:      "load",
		OSUID:         sc.OSUID,
		OSUser:        sc.OSUser,
		TenantID:      sc.Tenant.ID,
		AccountID:     sc.Account.ID,
		ClusterName:   sc.Cluster.ClusterName,
		TenantName:    sc.Tenant.TenantName,
		AccountUser:   sc.Account.Username,
		ToolVersion:   compiled.ToolVersion,
		ParamsSummary: compiled.EquivalentCLI,
		OutputOrInput: req.InputPath,
		Status:        "running",
		LogPath:       logPath,
		StartedAt:     time.Now(),
	}
	if err := m.st.CreateTransferTask(rec); err != nil {
		releaseSlot()
		_ = os.RemoveAll(taskDir)
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	rs := &runningState{
		engine:       "obloader",
		cancel:       cancel,
		progressLine: "导入任务已启动，正在初始化...",
	}
	m.mu.Lock()
	m.running[taskID] = rs
	m.mu.Unlock()

	go m.runProProcess(ctx, taskID, taskDir, logPath, rs, sc, compiled, nil, &req, false, EffectiveTransferPolicy{}, "", 0, releaseSlot)
	return m.buildTaskInfo(rec), nil
}

func (m *Manager) runQuickDump(ctx context.Context, taskID, logPath string, rs *runningState, sc StartContext, req protocol.TransferDumpReq, compiled *CompiledCommand, policy EffectiveTransferPolicy, maxBytes int64, releaseSlot func()) {
	defer func() {
		if releaseSlot != nil {
			releaseSlot()
		}
		m.mu.Lock()
		delete(m.running, taskID)
		m.mu.Unlock()
	}()

	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}
	defer lf.Close()

	res, runErr := quickexport.Run(ctx, quickexport.Options{
		Host:            sc.Cluster.OBProxyHost,
		Port:            sc.Cluster.OBProxyPort,
		ClusterName:     sc.Cluster.ClusterName,
		TenantName:      sc.Tenant.TenantName,
		CompatMode:      sc.Tenant.CompatMode,
		Username:        sc.Account.Username,
		Password:        sc.Password,
		Database:        req.Database,
		IsViewer:        sc.Role == auth.RoleViewer,
		WeakRead:        compiled.Quota.WeakRead,
		ContentMode:     req.ContentMode,
		Format:          req.Format,
		Tables:          req.ObjectNames,
		QuerySQL:        req.QuerySQL,
		Where:           req.Where,
		IncludeColumns:  req.IncludeColumns,
		ExcludeColumns:  req.ExcludeColumns,
		IncludeDDLInSQL: req.IncludeDDLInSQL,
		OutputPath:      req.OutputPath,
		MaxRows:         policy.QuickExportMaxRows,
		MaxBytes:        maxBytes,
		DiskCheckFn: func() error {
			_, derr := checkDiskGuard(filepath.Dir(req.OutputPath), policy)
			return derr
		},
		OwnerUID:  int(sc.OSUID),
		OwnerGID:  int(sc.OSGID),
		LogWriter: lf,
		ProgressCb: func(rows int64, line string) {
			rs.setProgress(line, rows, 0)
		},
	})
	sc.Password = ""
	sc.SysPassword = ""

	if runErr != nil {
		rs.mu.Lock()
		wasCanceled := rs.canceled || ctx.Err() != nil
		rs.mu.Unlock()
		if wasCanceled {
			fmt.Fprintf(lf, "\n[CANCELED] 任务已被用户中止\n")
			_ = m.st.UpdateTransferTaskStatus(taskID, "canceled", "")
		} else {
			message := ob.WithTenantReconcileHint(runErr.Error())
			rs.setProgress(message, 0, 0)
			fmt.Fprintf(lf, "\n[FAILED] %s\n", message)
			_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		}
		return
	}

	rs.setProgress(fmt.Sprintf("导出完成: %d 行, %d 字节", res.RowsExported, res.BytesWritten), res.RowsExported, res.BytesWritten)
	_ = m.st.UpdateTransferTaskStatus(taskID, "success", "")
}

func (m *Manager) runProProcess(ctx context.Context, taskID, taskDir, logPath string, rs *runningState, sc StartContext, compiled *CompiledCommand, dumpReq *protocol.TransferDumpReq, loadReq *protocol.TransferLoadReq, isDump bool, policy EffectiveTransferPolicy, maxExpr string, maxBytes int64, releaseSlot func()) {
	defer func() {
		if releaseSlot != nil {
			releaseSlot()
		}
		m.mu.Lock()
		delete(m.running, taskID)
		m.mu.Unlock()
	}()

	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}
	defer lf.Close()

	dbPassword := sc.Password
	sysPassword := sc.SysPassword
	sc.Password = ""
	sc.SysPassword = ""

	rUID, rGID, hasRunner := lookupRunnerUGID(m.cfg.Daemon.RunnerUser)
	if err := ensureRunnerWorkDir(m.taskWorkRoot(), taskDir, rUID, rGID); err != nil {
		fmt.Fprintf(lf, "[FAILED] 准备任务工作目录权限失败: %v\n", err)
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}

	// Create isolated 0700 credential directory in /tmp (owned by _obxrunner when daemon runs as root)
	// so _obxrunner can read it without ever exposing plaintext files to regular OS users.
	credDir, err := os.MkdirTemp("", "obx-job-cred-*")
	if err != nil {
		fmt.Fprintf(lf, "[FAILED] 创建隔离凭据目录失败: %v\n", err)
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}
	_ = os.Chmod(credDir, 0o700)
	defer os.RemoveAll(credDir)

	credFile := filepath.Join(credDir, "cred.env")
	var credContent strings.Builder
	fmt.Fprintf(&credContent, "OBX_DB_PASSWORD=%s\n", dbPassword)
	if compiled.NeedSysCred && sc.HasSysCred {
		fmt.Fprintf(&credContent, "OBX_SYS_USER=%s\n", sc.SysUser)
		fmt.Fprintf(&credContent, "OBX_SYS_PASSWORD=%s\n", sysPassword)
	}
	if err := os.WriteFile(credFile, []byte(credContent.String()), 0o600); err != nil {
		fmt.Fprintf(lf, "[FAILED] 写入隔离凭据失败: %v\n", err)
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}
	_ = os.Chmod(credFile, 0o600)
	credContent.Reset()

	if hasRunner {
		_ = os.Chown(credDir, rUID, rGID)
		_ = os.Chown(credFile, rUID, rGID)
	}

	// Prepare isolated runner-owned working & tool log directory inside taskDir so obloader/obdumper
	// never need write permission on the input directory (-f) or daemon CWD (/) to create logs/.
	toolLogDir := filepath.Join(taskDir, "tool_logs")
	toolLogsSubdir := filepath.Join(toolLogDir, "logs")
	if err := os.MkdirAll(toolLogsSubdir, 0o700); err != nil {
		fmt.Fprintf(lf, "[FAILED] 创建导数工具运行日志目录失败: %v\n", err)
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}
	_ = os.Chmod(toolLogDir, 0o700)
	_ = os.Chmod(toolLogsSubdir, 0o700)
	if hasRunner {
		_ = os.Chown(toolLogDir, rUID, rGID)
		_ = os.Chown(toolLogsSubdir, rUID, rGID)
	}

	execArgs := append([]string(nil), compiled.Args...)
	execArgs = append(execArgs, "--log-path", toolLogDir)

	var stageOutDir string
	createdOutputDir := false
	needStageOut := isDump && dumpReq != nil && hasRunner && !canUserTraverseDir(filepath.Dir(dumpReq.OutputPath), rUID, rGID)
	if needStageOut {
		stageOutDir = filepath.Join(taskDir, "staging_out")
		if err := os.MkdirAll(stageOutDir, 0o700); err != nil {
			fmt.Fprintf(lf, "[FAILED] 创建隔离暂存导出目录失败: %v\n", err)
			_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
			return
		}
		_ = os.Chmod(stageOutDir, 0o700)
		_ = os.Chown(stageOutDir, rUID, rGID)
		defer os.RemoveAll(stageOutDir)
		execArgs = replaceFlagValue(execArgs, "-f", stageOutDir)
		fmt.Fprintf(lf, "[%s] 目标父目录受限，已启用隔离暂存落盘: %s\n", time.Now().Format("15:04:05"), stageOutDir)
	} else if isDump && dumpReq != nil {
		if _, statErr := os.Stat(dumpReq.OutputPath); os.IsNotExist(statErr) {
			createdOutputDir = true
		}
		if err := mkdirAllWithOwner(dumpReq.OutputPath, 0o755, int(sc.OSUID), int(sc.OSGID)); err != nil {
			fmt.Fprintf(lf, "[FAILED] 创建导出目录失败: %v\n", err)
			_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
			return
		}
		_ = os.Chmod(dumpReq.OutputPath, 0o755)
		if hasRunner {
			_ = os.Chown(dumpReq.OutputPath, rUID, rGID)
		}
	}

	if !isDump && loadReq != nil && hasRunner && !canUserReadPath(loadReq.InputPath, rUID, rGID) {
		stageInRoot := filepath.Join(taskDir, "staging_in")
		defer os.RemoveAll(stageInRoot)
		stagedIn, serr := stageInputForRunner(loadReq.InputPath, stageInRoot, rUID, rGID)
		if serr != nil {
			fmt.Fprintf(lf, "[FAILED] 准备隔离暂存导入源失败: %v\n", serr)
			_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
			return
		}
		execArgs = replaceFlagValue(execArgs, "-f", stagedIn)
		fmt.Fprintf(lf, "[%s] 导入源路径受限，已启用隔离暂存副本: %s\n", time.Now().Format("15:04:05"), stagedIn)
	}

	// Write sanitized logs BEFORE appending any runtime credentials to execArgs.
	fmt.Fprintf(lf, "[%s] 启动 %s %s\n", time.Now().Format("15:04:05"), filepath.Base(compiled.BinaryPath), compiled.ToolVersion)
	fmt.Fprintf(lf, "[%s] 等价命令: %s\n", time.Now().Format("15:04:05"), compiled.EquivalentCLI)
	fmt.Fprintf(lf, "[%s] 参数列表: %s\n", time.Now().Format("15:04:05"), strings.Join(execArgs, " "))

	if !IsNativeExecutable(compiled.BinaryPath) {
		if dbPassword != "" {
			execArgs = append(execArgs, "-p", dbPassword)
		}
		if compiled.NeedSysCred && sc.HasSysCred && sysPassword != "" {
			execArgs = append(execArgs, "--sys-password", sysPassword)
		}
	}

	effectiveJavaHome := ResolveJavaHome(compiled.JavaHome)
	cmd := exec.Command(compiled.BinaryPath, execArgs...)
	cmd.Dir = toolLogDir
	configureProcAttr(cmd, m.cfg.Daemon.RunnerUser)
	cmd.Env = BuildProcessEnv(os.Getenv("PATH"), credFile, compiled.Quota.Mem, effectiveJavaHome, compiled.GCOpts)

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	startErr := cmd.Start()
	dbPassword = ""
	sysPassword = ""
	execArgs = nil
	if startErr != nil {
		_ = pw.Close()
		_ = pr.Close()
		fmt.Fprintf(lf, "[FAILED] 启动进程失败: %v\n", startErr)
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}

	rs.mu.Lock()
	rs.pid = cmd.Process.Pid
	rs.mu.Unlock()

	// Monitor context cancellation to kill entire process group
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			killProcessGroup(cmd.Process.Pid)
		case <-doneCh:
		}
	}()

	// 启动 1.5s 磁盘水位与单任务体积上限看门狗（仅导出任务启用）
	if isDump && dumpReq != nil {
		watchDir := dumpReq.OutputPath
		if needStageOut {
			watchDir = stageOutDir
		}
		go func() {
			ticker := time.NewTicker(1500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-doneCh:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					sz, _ := dirSizeBytes(watchDir)
					if sz > 0 {
						rs.setProgress("", 0, sz)
					}
					if maxBytes > 0 && sz > maxBytes {
						rs.triggerAbort(fmt.Sprintf("导出目录累计体积 (%s) 超过角色 %s 上限 (%s)，已触发防爆熔断并清理半成品",
							FormatBytesHuman(sz), sc.Role, maxExpr))
						return
					}
					if _, gerr := checkDiskGuard(watchDir, policy); gerr != nil {
						rs.triggerAbort(fmt.Sprintf("磁盘安全水位触发防爆熔断，已自动终止任务并清理半成品: %v", gerr))
						return
					}
					if needStageOut {
						if _, gerr := checkDiskGuard(dumpReq.OutputPath, policy); gerr != nil {
							rs.triggerAbort(fmt.Sprintf("目标输出分区安全水位触发防爆熔断，已自动终止任务并清理半成品: %v", gerr))
							return
						}
					}
				}
			}
		}()
	}

	// Stream child output silently to log file while updating compact progress line
	tenantNotFound := false
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		scanner := bufio.NewScanner(pr)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			fmt.Fprintln(lf, line)
			tenantNotFound = tenantNotFound || ob.IsTenantNotFound(line)
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				rs.setProgress(trimmed, 0, 0)
				if isDump && isNoSpaceLine(trimmed) {
					rs.triggerAbort("底层导数进程报告设备剩余空间不足 (No space left on device)，已自动终止并清理半成品")
				}
			}
		}
	}()

	waitErr := cmd.Wait()
	close(doneCh)
	_ = pw.Close()
	<-scanDone
	_ = pr.Close()

	abortReason, wasCanceled := rs.abortStatus()
	if abortReason != "" {
		fmt.Fprintf(lf, "\n[ABORTED] %s\n", abortReason)
		if isDump && dumpReq != nil {
			if needStageOut {
				fmt.Fprintf(lf, "[CLEANUP] 已自动清理隔离暂存导出目录释放空间\n")
			} else if createdOutputDir {
				_ = os.RemoveAll(dumpReq.OutputPath)
				fmt.Fprintf(lf, "[CLEANUP] 已自动删除本次新建的半成品导出目录释放空间: %s\n", dumpReq.OutputPath)
			}
		}
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}
	if wasCanceled || ctx.Err() != nil {
		fmt.Fprintf(lf, "\n[CANCELED] 任务已被用户中止\n")
		if isDump && dumpReq != nil && !needStageOut {
			chownRecursive(dumpReq.OutputPath, int(sc.OSUID), int(sc.OSGID))
		}
		_ = m.st.UpdateTransferTaskStatus(taskID, "canceled", "")
		return
	}
	if waitErr != nil {
		fmt.Fprintf(lf, "\n[FAILED] 进程退出异常: %v\n", waitErr)
		if tenantNotFound {
			fmt.Fprintln(lf, ob.TenantReconcileHint)
			rs.setProgress(ob.TenantReconcileHint, 0, 0)
		}
		if isDump && dumpReq != nil && !needStageOut {
			chownRecursive(dumpReq.OutputPath, int(sc.OSUID), int(sc.OSGID))
		}
		_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
		return
	}

	// Write source metadata fingerprint and transfer ownership to initiating user
	if isDump && dumpReq != nil {
		metaDir := dumpReq.OutputPath
		if needStageOut {
			metaDir = stageOutDir
		}
		_ = WriteDumpSourceMeta(metaDir, protocol.DumpSourceMeta{
			Version:     "1",
			ClusterName: sc.Cluster.ClusterName,
			TenantName:  sc.Tenant.TenantName,
			SystemAlias: sc.Tenant.Alias,
			CompatMode:  sc.Tenant.CompatMode,
			Database:    dumpReq.Database,
			ContentMode: dumpReq.ContentMode,
			Format:      dumpReq.Format,
			Objects:     dumpReq.ObjectNames,
			ObjectTypes: dumpReq.ObjectTypes,
			ExportedBy:  sc.OSUser,
			ExportedAt:  time.Now(),
		})
		if needStageOut {
			if derr := deliverStagedOutput(stageOutDir, dumpReq.OutputPath, int(sc.OSUID), int(sc.OSGID)); derr != nil {
				fmt.Fprintf(lf, "\n[FAILED] 移交导出产物失败: %v\n", derr)
				_ = m.st.UpdateTransferTaskStatus(taskID, "failed", "")
				return
			}
			fmt.Fprintf(lf, "[%s] 已将导出产物安全移交至目标目录并归属用户 %s: %s\n", time.Now().Format("15:04:05"), sc.OSUser, dumpReq.OutputPath)
		} else {
			chownRecursive(dumpReq.OutputPath, int(sc.OSUID), int(sc.OSGID))
		}
	}

	fmt.Fprintf(lf, "\n[SUCCESS] 任务执行完成\n")
	_ = m.st.UpdateTransferTaskStatus(taskID, "success", "")
}

func (m *Manager) CancelTask(taskID string) error {
	m.mu.RLock()
	rs, ok := m.running[taskID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("任务 %s 当前未在运行中", taskID)
	}
	rs.mu.Lock()
	rs.canceled = true
	pid := rs.pid
	cancel := rs.cancel
	rs.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if pid > 0 {
		killProcessGroup(pid)
	}
	return nil
}

// CleanupExpiredTaskDirs 清理超过保留天数的已结束导数任务磁盘工作目录及孤儿目录（保留数据库摘要与审计日志）。
func (m *Manager) CleanupExpiredTaskDirs(now time.Time) (int, error) {
	days := DefaultTaskRetentionDays
	if policy, perr := ResolveTransferPolicy(m.st); perr == nil && policy.TaskRetentionDays != 0 {
		days = policy.TaskRetentionDays
	}
	if days < 0 {
		return 0, nil
	}
	if days == 0 {
		days = DefaultTaskRetentionDays
	}
	cutoff := now.AddDate(0, 0, -days)
	workRoot := m.taskWorkRoot()

	isRunning := func(taskID string) bool {
		m.mu.RLock()
		_, ok := m.running[taskID]
		m.mu.RUnlock()
		return ok
	}

	removed := 0
	seen := make(map[string]bool)
	if m.st != nil {
		expired, err := m.st.ListExpiredTransferTasks(cutoff)
		if err != nil {
			return 0, err
		}
		for _, rec := range expired {
			if rec.ID == "" || isRunning(rec.ID) {
				continue
			}
			taskDir := filepath.Join(workRoot, rec.ID)
			if _, statErr := os.Stat(taskDir); statErr == nil {
				if err := os.RemoveAll(taskDir); err == nil {
					removed++
				}
			}
			seen[rec.ID] = true
		}
	}

	entries, err := os.ReadDir(workRoot)
	if err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			name := ent.Name()
			if seen[name] || isRunning(name) {
				continue
			}
			if m.st != nil {
				if rec, gerr := m.st.GetTransferTask(name); gerr == nil && rec != nil {
					continue
				}
			}
			info, ierr := ent.Info()
			if ierr == nil && info.ModTime().Before(cutoff) {
				if err := os.RemoveAll(filepath.Join(workRoot, name)); err == nil {
					removed++
				}
			}
		}
	}
	return removed, nil
}

// StartCleanupLoop 启动定期后台清理协程，每 12 小时清理一次过期导数任务工作目录。
func (m *Manager) StartCleanupLoop(ctx context.Context) {
	go func() {
		_, _ = m.CleanupExpiredTaskDirs(time.Now())
		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = m.CleanupExpiredTaskDirs(time.Now())
			}
		}
	}()
}

func (m *Manager) GetTaskInfo(rec store.TransferTaskRecord) *protocol.TransferTaskInfo {
	return m.buildTaskInfo(rec)
}

func (m *Manager) buildTaskInfo(rec store.TransferTaskRecord) *protocol.TransferTaskInfo {
	engine := "obdumper"
	if rec.TaskType == "load" {
		engine = "obloader"
	} else if rec.ToolVersion == "quick-builtin" {
		engine = "quick"
	}
	info := &protocol.TransferTaskInfo{
		ID:            rec.ID,
		TaskType:      rec.TaskType,
		Engine:        engine,
		OSUID:         rec.OSUID,
		OSUser:        rec.OSUser,
		ClusterName:   rec.ClusterName,
		TenantName:    rec.TenantName,
		AccountUser:   rec.AccountUser,
		ToolVersion:   rec.ToolVersion,
		ParamsSummary: rec.ParamsSummary,
		OutputOrInput: rec.OutputOrInput,
		Status:        rec.Status,
		LogPath:       rec.LogPath,
		StartedAt:     rec.StartedAt,
		FinishedAt:    rec.FinishedAt,
	}
	m.mu.RLock()
	rs, ok := m.running[rec.ID]
	m.mu.RUnlock()
	if ok {
		eng, line, rows, bytes := rs.snapshot()
		if eng != "" {
			info.Engine = eng
		}
		info.ProgressLine = line
		info.RowsProcessed = rows
		info.BytesWritten = bytes
	}
	return info
}

func (m *Manager) ReadTaskLogs(rec store.TransferTaskRecord, tailLines int) (*protocol.TransferTaskLogsResp, error) {
	if tailLines <= 0 {
		tailLines = 120
	}
	data, err := os.ReadFile(rec.LogPath)
	if err != nil {
		if os.IsNotExist(err) {
			content := ""
			if rec.Status == "success" || rec.Status == "failed" || rec.Status == "canceled" {
				content = "[历史任务日志文件已超过保留期并被自动清理，或尚未生成日志]"
			}
			return &protocol.TransferTaskLogsResp{
				TaskID:  rec.ID,
				Status:  rec.Status,
				Content: content,
			}, nil
		}
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	truncated := false
	if len(lines) > tailLines {
		lines = lines[len(lines)-tailLines:]
		truncated = true
	}
	info := m.buildTaskInfo(rec)
	return &protocol.TransferTaskLogsResp{
		TaskID:       rec.ID,
		Status:       rec.Status,
		ProgressLine: info.ProgressLine,
		Content:      strings.Join(lines, "\n"),
		Truncated:    truncated,
	}, nil
}

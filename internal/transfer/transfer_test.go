package transfer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obtool/internal/auth"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

func TestOracleQueryPreflight(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "obclient")
	const stub = `#!/bin/sh
[ "$1" = "--help" ] && exit 0
cat > "$0.sql"
printf 'result\n1\n'
`
	if err := os.WriteFile(bin, []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, query := range []string{
		"select t.create_name from example t;",
		"WITH x AS (SELECT 1 AS n FROM DUAL) SELECT n FROM x",
	} {
		if err := ValidateQuerySQL(t.Context(), DBConnParams{CompatMode: "oracle"}, query, false); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(bin + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		if want := "EXPLAIN " + strings.TrimSuffix(query, ";") + ";\n"; string(got) != want {
			t.Errorf("obclient stdin = %q, want %q", got, want)
		}
	}
}

func TestLoadRequiresExactTargetConfirmation(t *testing.T) {
	cfg, _ := config.DefaultConfig(config.EnvProd)
	m := NewManager(cfg, nil)
	sc := StartContext{
		Role:    auth.RoleAdmin,
		Cluster: &store.ClusterRecord{ClusterName: "prod"},
		Tenant:  &store.TenantRecord{TenantName: "pay"},
	}
	for input, want := range map[string]string{
		"pay#prod": "路径无效",
		"prod/pay": "路径无效",
		"pay#test": "导入二次确认不匹配",
		"test/pay": "导入二次确认不匹配",
		"":         "导入二次确认不匹配",
	} {
		// Use an invalid path to stop after the confirmation check.
		_, err := m.StartLoad(sc, protocol.TransferLoadReq{ConfirmTarget: input, InputPath: "/"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("StartLoad confirm %q: got %v, want %q", input, err, want)
		}
	}
}

func TestCompilerVersionAdaptationAndQuotas(t *testing.T) {
	cfg, _ := config.DefaultConfig(config.EnvProd)

	// 1. Legacy tool (< V3.3.2) on OB 2.x requires --sys-user; < V4.3.5 maps --column-quote -> --column-delimiter
	tvLegacy := &protocol.ToolVersionInfo{
		ToolKind:   "obdumper",
		VersionTag: "v3.2.0",
		InstallDir: "/opt/ob-loader-dumper-3.2.0",
	}
	c0, err := CompileDumpCommand(CompileDumpInput{
		Req: protocol.TransferDumpReq{
			Engine:      "obdumper",
			ClusterName: "ob_legacy",
			TenantName:  "t_biz",
			Database:    "appdb",
			ContentMode: "data",
			Format:      "csv",
			ObjectNames: []string{"t_orders"},
			ColumnQuote: `"`,
			Thread:      16,
			OutputPath:  "/tmp/out0",
		},
		Host:        "127.0.0.1",
		Port:        2883,
		ClusterName: "ob_legacy",
		TenantName:  "t_biz",
		CompatMode:  "mysql",
		OBVersion:   "2.2.77",
		AccountUser: "ro_user",
		SysUser:     "ro_sys",
		Tool:        tvLegacy,
		Role:        auth.RoleViewer,
		Cfg:         cfg,
	})
	if err != nil {
		t.Fatalf("CompileDumpCommand legacy tool failed: %v", err)
	}
	joined0 := strings.Join(c0.Args, " ")
	if !c0.NeedSysCred || !strings.Contains(joined0, "--sys-user ro_sys") || strings.Contains(joined0, "--no-sys") {
		t.Fatalf("expected sys-user without --no-sys for v3.2.0 on OB 2.x, got args: %s", joined0)
	}

	// 2. Tool >= V3.3.2 & < V4.3.5 (e.g. v3.3.2 / v4.2.8) on OB 2.x/3.x uses --no-sys (no sys password needed)
	// and maps --column-quote -> --column-delimiter; viewer forces --weak-read & max thread 4
	tvOld := &protocol.ToolVersionInfo{
		ToolKind:   "obdumper",
		VersionTag: "v4.2.8",
		InstallDir: "/opt/ob-loader-dumper-4.2.8",
	}
	c1, err := CompileDumpCommand(CompileDumpInput{
		Req: protocol.TransferDumpReq{
			Engine:      "obdumper",
			ClusterName: "ob_legacy",
			TenantName:  "t_biz",
			Database:    "appdb",
			ContentMode: "data",
			Format:      "csv",
			ObjectNames: []string{"t_orders"},
			ColumnQuote: `"`,
			Thread:      16, // viewer requests 16 -> clamped to 4
			OutputPath:  "/tmp/out1",
		},
		Host:        "127.0.0.1",
		Port:        2883,
		ClusterName: "ob_legacy",
		TenantName:  "t_biz",
		CompatMode:  "mysql",
		OBVersion:   "3.2.4",
		AccountUser: "ro_user",
		SysUser:     "ro_sys",
		Tool:        tvOld,
		Role:        auth.RoleViewer,
		Cfg:         cfg,
	})
	if err != nil {
		t.Fatalf("CompileDumpCommand v4.2.8 tool failed: %v", err)
	}
	joined1 := strings.Join(c1.Args, " ")
	if c1.NeedSysCred || !strings.Contains(joined1, "--no-sys") || strings.Contains(joined1, "--sys-user") {
		t.Fatalf("expected --no-sys without sys-user for >= 3.3.2 on OB 3.x, got args: %s", joined1)
	}
	if !strings.Contains(joined1, "--column-delimiter") || strings.Contains(joined1, "--column-quote") {
		t.Fatalf("expected --column-delimiter on v4.2.8, got: %s", joined1)
	}
	if !strings.Contains(joined1, "--weak-read") || !strings.Contains(joined1, "--thread 4") {
		t.Fatalf("expected viewer quota (--weak-read, --thread 4), got: %s", joined1)
	}
	if strings.Contains(joined1, "-p ") || strings.Contains(joined1, "--sys-password") {
		t.Fatalf("passwords must NEVER appear in compiled args: %s", joined1)
	}

	// 2b. Verify exact boundary V3.3.2 also enables --no-sys
	tv332 := &protocol.ToolVersionInfo{ToolKind: "obdumper", VersionTag: "v3.3.2", InstallDir: "/opt/ob-loader-dumper-3.3.2"}
	c332, err := CompileDumpCommand(CompileDumpInput{
		Req: protocol.TransferDumpReq{
			Engine: "obdumper", ClusterName: "ob_legacy", TenantName: "t_biz", Database: "appdb",
			ContentMode: "data", Format: "csv", ObjectNames: []string{"t_orders"}, OutputPath: "/tmp/out332",
		},
		Host: "127.0.0.1", Port: 2883, ClusterName: "ob_legacy", TenantName: "t_biz", OBVersion: "3.2.4",
		AccountUser: "ro_user", Tool: tv332, Role: auth.RoleViewer, Cfg: cfg,
	})
	if err != nil || c332.NeedSysCred || !strings.Contains(strings.Join(c332.Args, " "), "--no-sys") {
		t.Fatalf("expected v3.3.2 on OB 3.x to enable --no-sys, got err=%v needSys=%v args=%v", err, c332.NeedSysCred, c332.Args)
	}

	// 3. OB 4.x omits --sys-user & --no-sys, v5.0.0 uses --column-quote, multi-table DDL clamps thread <= 4 even for admin
	tvNew := &protocol.ToolVersionInfo{
		ToolKind:   "obdumper",
		VersionTag: "v5.0.0",
		InstallDir: "/opt/ob-loader-dumper-5.0.0",
	}
	c2, err := CompileDumpCommand(CompileDumpInput{
		Req: protocol.TransferDumpReq{
			Engine:      "obdumper",
			ClusterName: "ob_prod",
			TenantName:  "t_pay",
			Database:    "paydb",
			ContentMode: "ddl_data",
			Format:      "csv",
			AllObjects:  true,
			ColumnQuote: `"`,
			Thread:      16,
			OutputPath:  "/tmp/out2",
		},
		Host:        "127.0.0.1",
		Port:        2883,
		ClusterName: "ob_prod",
		TenantName:  "t_pay",
		CompatMode:  "mysql",
		OBVersion:   "4.3.5.0",
		AccountUser: "root",
		SysUser:     "root",
		Tool:        tvNew,
		Role:        auth.RoleAdmin,
		Cfg:         cfg,
	})
	if err != nil {
		t.Fatalf("CompileDumpCommand new tool failed: %v", err)
	}
	joined2 := strings.Join(c2.Args, " ")
	if c2.NeedSysCred || strings.Contains(joined2, "--sys-user") {
		t.Fatalf("OB 4.x should omit --sys-user, got: %s", joined2)
	}
	if !strings.Contains(joined2, "--column-quote") {
		t.Fatalf("expected --column-quote on v5.0.0, got: %s", joined2)
	}
	if !strings.Contains(joined2, "--thread 4") {
		t.Fatalf("multi-table DDL should clamp thread <= 4, got: %s", joined2)
	}
}

func TestLoadCompilerRemapGuardAndSkipExistingObject(t *testing.T) {
	cfg, _ := config.DefaultConfig(config.EnvTest)

	tvOld := &protocol.ToolVersionInfo{ToolKind: "obloader", VersionTag: "v4.3.5", InstallDir: "/opt/ob-4.3.5"}
	_, err := CompileLoadCommand(CompileLoadInput{
		Req: protocol.TransferLoadReq{
			ClusterName: "ob_t",
			TenantName:  "t_1",
			Database:    "db1",
			ContentMode: "data",
			Format:      "csv",
			TableNames:  []string{"t_a"},
			RemapTables: map[string]string{"t_a": "t_b"},
			InputPath:   "/tmp/in.csv",
		},
		Host:        "127.0.0.1",
		Port:        2883,
		ClusterName: "ob_t",
		TenantName:  "t_1",
		OBVersion:   "4.3.5.0",
		AccountUser: "biz",
		Tool:        tvOld,
		Role:        auth.RoleOperator,
		Cfg:         cfg,
	})
	if err == nil || !strings.Contains(err.Error(), "V4.3.7") {
		t.Fatalf("expected < V4.3.7 --remap-table block, got: %v", err)
	}

	tvNew := &protocol.ToolVersionInfo{ToolKind: "obloader", VersionTag: "v5.0.0", InstallDir: "/opt/ob-5.0.0"}
	c, err := CompileLoadCommand(CompileLoadInput{
		Req: protocol.TransferLoadReq{
			ClusterName: "ob_t",
			TenantName:  "t_1",
			Database:    "db1",
			ContentMode: "ddl_data",
			Format:      "csv",
			TableNames:  []string{"t_a"},
			RemapTables: map[string]string{"t_a": "t_b"},
			InputPath:   "/tmp/dump_dir",
		},
		Host:        "127.0.0.1",
		Port:        2883,
		ClusterName: "ob_t",
		TenantName:  "t_1",
		OBVersion:   "4.3.5.0",
		AccountUser: "biz",
		Tool:        tvNew,
		Role:        auth.RoleOperator,
		Cfg:         cfg,
	})
	if err != nil {
		t.Fatalf("CompileLoadCommand v5.0.0 failed: %v", err)
	}
	joined := strings.Join(c.Args, " ")
	if !strings.Contains(joined, "--skip-existing-object") {
		t.Fatalf("DDL load must enforce --skip-existing-object, got: %s", joined)
	}
	if !strings.Contains(joined, "--remap-table t_a:t_b") {
		t.Fatalf("expected --remap-table t_a:t_b, got: %s", joined)
	}
}

func TestForbiddenFlagsAndSourceMeta(t *testing.T) {
	for _, flag := range ForbiddenTransferFlags {
		if err := CheckForbiddenArgs([]string{"--csv", flag}); err == nil {
			t.Fatalf("expected forbidden flag %q to be blocked", flag)
		}
	}
	if err := validateSafePath("/etc/passwd"); err == nil {
		t.Fatalf("expected /etc/passwd to be rejected")
	}
	if err := validateSafePath("/var/lib/obx/obx.db"); err == nil {
		t.Fatalf("expected /var/lib/obx path to be rejected")
	}

	dir := t.TempDir()
	meta := protocol.DumpSourceMeta{
		Version:     "1",
		ClusterName: "ob_prod",
		TenantName:  "t_pay",
		Database:    "paydb",
		ExportedBy:  "obuser",
	}
	if err := WriteDumpSourceMeta(dir, meta); err != nil {
		t.Fatalf("WriteDumpSourceMeta failed: %v", err)
	}
	got, err := ReadDumpSourceMeta(dir)
	if err != nil {
		t.Fatalf("ReadDumpSourceMeta failed: %v", err)
	}
	if got.ClusterName != "ob_prod" || got.TenantName != "t_pay" || got.ExportedBy != "obuser" {
		t.Fatalf("unexpected source meta: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, DumpMetaFilename)); err != nil {
		t.Fatalf("meta file missing: %v", err)
	}
}

func TestCleanupExpiredTaskDirsAndCleanedLogHint(t *testing.T) {
	dir := t.TempDir()
	workRoot := filepath.Join(dir, "jobs")
	cfg, _ := config.DefaultConfig(config.EnvProd)
	cfg.Daemon.TaskWorkDir = workRoot

	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cid, _ := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "cl1", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	})
	tid, _ := st.UpsertTenant(store.TenantRecord{
		ClusterID: cid, TenantName: "t1", CompatMode: "mysql", OnboardSource: "onboarded",
	})

	createTaskWithFinishedAt := func(id, status string, ageDays int) store.TransferTaskRecord {
		taskDir := filepath.Join(workRoot, id)
		if err := os.MkdirAll(taskDir, 0o700); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(taskDir, "task.log")
		if err := os.WriteFile(logPath, []byte("sample log"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := store.TransferTaskRecord{
			ID: id, TaskType: "dump", OSUID: 0, OSUser: "root", TenantID: tid,
			ToolVersion: "quick-builtin", ParamsSummary: "obx dump", OutputOrInput: "/tmp/out",
			Status: status, LogPath: logPath,
		}
		if err := st.CreateTransferTask(rec); err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateTransferTaskStatus(id, status, ""); err != nil {
			t.Fatal(err)
		}
		// 通过 UpdateTransferTaskStatus 已写入 finished_at，再将 mtime 设为对应天数前并借用外部过期时间测试
		ts := time.Now().AddDate(0, 0, -ageDays)
		_ = os.Chtimes(taskDir, ts, ts)
		return rec
	}

	expiredDone := createTaskWithFinishedAt("dump-expired-1", "success", 35)
	recentDone := createTaskWithFinishedAt("dump-recent-1", "failed", 5)
	runningTask := createTaskWithFinishedAt("dump-running-1", "running", 40)

	// 构造一个已超期的孤儿目录（DB 无记录）
	orphanDir := filepath.Join(workRoot, "dump-orphan-old")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTS := time.Now().AddDate(0, 0, -35)
	_ = os.Chtimes(orphanDir, oldTS, oldTS)

	mgr := NewManager(cfg, st)
	mgr.mu.Lock()
	mgr.running[runningTask.ID] = &runningState{engine: "quick"}
	mgr.mu.Unlock()

	// 将时间基准设为 35 天前任务已过期：利用 now = time.Now().AddDate(0, 0, 31) 让今天创建的 35天目录相对判定?
	// 更准确：recentDone 5 天前才建（DB finished_at 为当前），为了精确测试 DB cutoff，这里分别用 now=+31天（均清理）前先测孤儿，或者直接测试：
	// 等价验证：recentDone 在当前 now 下的 CleanupExpiredTaskDirs 不会被删除（因为 DB finished_at 是当前，mtime 仅 5 天前），
	// 而 orphanDir mtime 是 35 天前应被清理；接着把 now 前推 31 天，expiredDone 与 recentDone 的 DB 记录均超过 30 天，此时 runningTask 因在 running map 中必须保留！
	removed1, err := mgr.CleanupExpiredTaskDirs(time.Now())
	if err != nil {
		t.Fatalf("CleanupExpiredTaskDirs failed: %v", err)
	}
	if removed1 != 1 {
		t.Fatalf("expected 1 orphan dir cleaned at now, got %d", removed1)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatal("orphanDir should be deleted")
	}
	if _, err := os.Stat(filepath.Join(workRoot, recentDone.ID)); err != nil {
		t.Fatal("recentDone dir should remain")
	}

	// 推进到 31 天后：已完成的 expiredDone 应被删除，runningTask 因正在运行必须保留
	removed2, err := mgr.CleanupExpiredTaskDirs(time.Now().AddDate(0, 0, 31))
	if err != nil {
		t.Fatalf("CleanupExpiredTaskDirs(+31d) failed: %v", err)
	}
	if removed2 < 1 {
		t.Fatalf("expected expired task dir removed at +31d, got %d", removed2)
	}
	if _, err := os.Stat(filepath.Join(workRoot, expiredDone.ID)); !os.IsNotExist(err) {
		t.Fatal("expiredDone dir should be deleted")
	}
	if _, err := os.Stat(filepath.Join(workRoot, runningTask.ID)); err != nil {
		t.Fatal("running task dir must NOT be deleted")
	}

	// 验证清理后查看任务日志返回友好提示
	logsResp, err := mgr.ReadTaskLogs(expiredDone, 50)
	if err != nil || !strings.Contains(logsResp.Content, "已超过保留期并被自动清理") {
		t.Fatalf("expected friendly cleaned log hint, got %+v err=%v", logsResp, err)
	}
}

func TestCompileDumpWeakReadPolicy(t *testing.T) {
	cfgProd, _ := config.DefaultConfig(config.EnvProd)
	cfgTest, _ := config.DefaultConfig(config.EnvTest)
	tvNew := &protocol.ToolVersionInfo{
		ToolKind:   "obdumper",
		VersionTag: "v5.0.0",
		InstallDir: "/opt/ob-loader-dumper-5.0.0",
	}

	falseVal := false
	trueVal := true
	compile := func(cfg *config.Config, role auth.Role, accRoleType string, reqWeak bool, override *bool) *CompiledCommand {
		c, err := CompileDumpCommand(CompileDumpInput{
			Req: protocol.TransferDumpReq{
				Engine: "obdumper", ClusterName: "c1", TenantName: "t1", Database: "db1",
				ContentMode: "data", Format: "csv", ObjectNames: []string{"t_orders"},
				OutputPath: "/tmp/out_wr", WeakRead: reqWeak, WeakReadOverride: override,
			},
			Host: "127.0.0.1", Port: 2883, ClusterName: "c1", TenantName: "t1", CompatMode: "mysql",
			OBVersion: "4.3.5.0", AccountUser: "u1", AccountRoleType: accRoleType,
			Tool: tvNew, Role: role, Cfg: cfg,
		})
		if err != nil {
			t.Fatalf("CompileDumpCommand err: %v", err)
		}
		return c
	}

	// 1. prod 下 viewer 强制 weak-read，即使显式覆盖 false 仍强制开启
	cViewer := compile(cfgProd, auth.RoleViewer, "readonly", false, &falseVal)
	if !cViewer.Quota.WeakRead || !strings.Contains(strings.Join(cViewer.Args, " "), "--weak-read") {
		t.Fatalf("prod viewer must force --weak-read, got args=%v", cViewer.Args)
	}

	// 2. prod 下 admin/operator 使用 readonly 账号默认开启 weak-read
	cAdminRO := compile(cfgProd, auth.RoleAdmin, "readonly", false, nil)
	if !cAdminRO.Quota.WeakRead || !strings.Contains(strings.Join(cAdminRO.Args, " "), "--weak-read") {
		t.Fatalf("prod admin with readonly account should default to --weak-read, got args=%v", cAdminRO.Args)
	}
	cOpRO := compile(cfgProd, auth.RoleOperator, "readonly", false, nil)
	if !cOpRO.Quota.WeakRead {
		t.Fatalf("prod operator with readonly account should default to weak-read")
	}

	// 3. prod 下 admin/operator 显式传入 WeakReadOverride=false 可关闭
	cAdminROOverride := compile(cfgProd, auth.RoleAdmin, "readonly", false, &falseVal)
	if cAdminROOverride.Quota.WeakRead || strings.Contains(strings.Join(cAdminROOverride.Args, " "), "--weak-read") {
		t.Fatalf("prod admin explicit weak-read=false override should disable --weak-read, got args=%v", cAdminROOverride.Args)
	}

	// 4. prod 下 admin 使用 biz 账号默认强一致读
	cAdminBiz := compile(cfgProd, auth.RoleAdmin, "biz", false, nil)
	if cAdminBiz.Quota.WeakRead {
		t.Fatalf("prod admin with biz account should default to strong read")
	}

	// 5. test 环境默认强一致读，仅显式开启时触发
	cTestViewer := compile(cfgTest, auth.RoleViewer, "readonly", false, nil)
	if cTestViewer.Quota.WeakRead {
		t.Fatalf("test env viewer should default to strong read unless explicitly enabled")
	}
	cTestExplicit := compile(cfgTest, auth.RoleOperator, "biz", false, &trueVal)
	if !cTestExplicit.Quota.WeakRead {
		t.Fatalf("test env explicit weak-read=true should enable weak read")
	}

	// 6. 在线策略热调整角色 max_thread / max_mem 应立即影响参数编译
	customPol := DefaultTransferPolicy()
	customPol.OperatorMaxThread = 3
	customPol.OperatorMaxMem = "1G"
	cHot, err := CompileDumpCommand(CompileDumpInput{
		Req: protocol.TransferDumpReq{
			Engine: "obdumper", ClusterName: "c1", TenantName: "t1", Database: "db1",
			ContentMode: "data", Format: "csv", ObjectNames: []string{"t_orders"},
			Thread: 8, Mem: "4G", OutputPath: "/tmp/out_hot",
		},
		Host: "127.0.0.1", Port: 2883, ClusterName: "c1", TenantName: "t1", CompatMode: "mysql",
		OBVersion: "4.3.5.0", AccountUser: "u1", Tool: tvNew, Role: auth.RoleOperator, Cfg: cfgProd, Policy: &customPol,
	})
	if err != nil {
		t.Fatalf("CompileDumpCommand hot quota err: %v", err)
	}
	if cHot.Quota.Thread != 3 || cHot.Quota.Mem != "1G" {
		t.Fatalf("expected hot quota clamped to thread=3 mem=1G, got %+v", cHot.Quota)
	}
}

func TestLoadCompilerSkipHeaderFooterAndSkipExistingVersionAdaptation(t *testing.T) {
	cfg, _ := config.DefaultConfig(config.EnvTest)
	tv431 := &protocol.ToolVersionInfo{ToolKind: "obloader", VersionTag: "v4.3.1", InstallDir: "/opt/ob-4.3.1"}
	tv500 := &protocol.ToolVersionInfo{ToolKind: "obloader", VersionTag: "v5.0.0", InstallDir: "/opt/ob-5.0.0"}

	compile := func(tv *protocol.ToolVersionInfo, mode string, skipHeader, skipFooter int) (*CompiledCommand, error) {
		return CompileLoadCommand(CompileLoadInput{
			Req: protocol.TransferLoadReq{
				ClusterName: "ztv4",
				TenantName:  "receipt_sit",
				Database:    "RECEIPT",
				ContentMode: mode,
				Format:      "csv",
				TableNames:  []string{"R_ORDERRECORD_CURRENT"},
				SkipHeader:  skipHeader,
				SkipFooter:  skipFooter,
				InputPath:   "/export/wh/receipt",
			},
			Host:        "127.0.0.1",
			Port:        2883,
			ClusterName: "ztv4",
			TenantName:  "receipt_sit",
			OBVersion:   "4.3.5.0",
			AccountUser: "SYS",
			Tool:        tv,
			Role:        auth.RoleAdmin,
			Cfg:         cfg,
		})
	}

	// 1. v4.3.1 (< V5.0.0): --skip-header 1 -> boolean flag --skip-header (no "1" arg)
	c1, err := compile(tv431, "data", 1, 0)
	if err != nil {
		t.Fatalf("v4.3.1 skip-header=1 should succeed, got: %v", err)
	}
	foundSkipHeader := false
	for i, a := range c1.Args {
		if a == "--skip-header" {
			foundSkipHeader = true
			if i+1 < len(c1.Args) && c1.Args[i+1] == "1" {
				t.Fatalf("v4.3.1 must emit bare --skip-header without '1', got args: %v", c1.Args)
			}
		}
	}
	if !foundSkipHeader {
		t.Fatalf("expected --skip-header in v4.3.1 args: %v", c1.Args)
	}
	if !strings.Contains(c1.EquivalentCLI, "--skip-header 1") {
		t.Fatalf("expected equivalent CLI to include --skip-header 1, got: %s", c1.EquivalentCLI)
	}

	// 2. v4.3.1 (< V5.0.0): --skip-header 2 -> rejected with V5.0.0 error
	if _, err := compile(tv431, "data", 2, 0); err == nil || !strings.Contains(err.Error(), "V5.0.0") {
		t.Fatalf("v4.3.1 skip-header=2 should fail mentioning V5.0.0, got: %v", err)
	}

	// 3. v4.3.1 (< V5.0.0): --skip-footer 1 -> rejected with V5.0.0 error
	if _, err := compile(tv431, "data", 0, 1); err == nil || !strings.Contains(err.Error(), "V5.0.0") {
		t.Fatalf("v4.3.1 skip-footer=1 should fail mentioning V5.0.0, got: %v", err)
	}

	// 4. v4.3.1 (< V4.3.7): ddl_data omits --skip-existing-object
	cDDL431, err := compile(tv431, "ddl_data", 1, 0)
	if err != nil {
		t.Fatalf("v4.3.1 ddl_data failed: %v", err)
	}
	if strings.Contains(strings.Join(cDDL431.Args, " "), "--skip-existing-object") {
		t.Fatalf("v4.3.1 (< V4.3.7) must NOT emit --skip-existing-object, got: %v", cDDL431.Args)
	}

	// 5. v5.0.0 (>= V5.0.0): --skip-header N & --skip-footer N pass numeric value
	c500, err := compile(tv500, "ddl_data", 2, 1)
	if err != nil {
		t.Fatalf("v5.0.0 skip-header=2 skip-footer=1 failed: %v", err)
	}
	joined500 := strings.Join(c500.Args, " ")
	if !strings.Contains(joined500, "--skip-header 2") || !strings.Contains(joined500, "--skip-footer 1") || !strings.Contains(joined500, "--skip-existing-object") {
		t.Fatalf("v5.0.0 expected --skip-header 2, --skip-footer 1, --skip-existing-object, got: %s", joined500)
	}
}

func TestRunProProcessInjectsIsolatedLogPathAndWorkDir(t *testing.T) {
	dir := t.TempDir()
	workRoot := filepath.Join(dir, "jobs")
	cfg, _ := config.DefaultConfig(config.EnvTest)
	cfg.Daemon.TaskWorkDir = workRoot
	cfg.Daemon.RunnerUser = "" // run as current test user

	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cid, _ := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "ztv4", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	})
	tid, _ := st.UpsertTenant(store.TenantRecord{
		ClusterID: cid, TenantName: "receipt_sit", CompatMode: "oracle", OnboardSource: "onboarded",
	})

	// Create a read-only input directory simulating a user directory _obxrunner can read but cannot write.
	inDir := filepath.Join(dir, "readonly_input")
	if err := os.MkdirAll(inDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "data.csv"), []byte("h1,h2\n1,2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(inDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(inDir, 0o755)

	// Fake obloader script that verifies --log-path and CWD logs/ are writable, and writes a log file.
	fakeBin := filepath.Join(dir, "obloader")
	script := `#!/bin/sh
set -e
log_path=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--log-path" ]; then
    log_path="$arg"
    prev=""
    continue
  fi
  prev="$arg"
done
if [ -z "$log_path" ]; then
  echo "missing --log-path" >&2
  exit 10
fi
if [ ! -d "$log_path/logs" ]; then
  echo "missing $log_path/logs" >&2
  exit 11
fi
if [ ! -d "./logs" ]; then
  echo "missing ./logs in cwd $(pwd)" >&2
  exit 12
fi
echo "ok" > "$log_path/logs/ob-loader-dumper.info"
echo "cwd=$(pwd) log_path=$log_path"
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	taskID := "load-test-logpath"
	taskDir := filepath.Join(workRoot, taskID)
	if err := os.MkdirAll(taskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(taskDir, "task.log")
	rec := store.TransferTaskRecord{
		ID: taskID, TaskType: "load", OSUID: uint32(os.Getuid()), OSUser: "tester",
		TenantID: tid, ToolVersion: "v4.3.1", ParamsSummary: "obx load", OutputOrInput: inDir,
		Status: "running", LogPath: logPath, StartedAt: time.Now(),
	}
	if err := st.CreateTransferTask(rec); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(cfg, st)
	rs := &runningState{engine: "obloader"}
	compiled := &CompiledCommand{
		BinaryPath:    fakeBin,
		Args:          []string{"-h", "127.0.0.1", "-P", "2883", "--csv", "--skip-header", "--thread", "2", "-f", inDir},
		Quota:         EffectiveQuota{Thread: 2, Mem: "2G"},
		EquivalentCLI: "obx load receipt_sit#ztv4 -f " + inDir,
		ToolVersion:   "v4.3.1",
	}
	sc := StartContext{
		OSUID:    uint32(os.Getuid()),
		OSGID:    uint32(os.Getgid()),
		OSUser:   "tester",
		Role:     auth.RoleAdmin,
		Password: "secret-should-not-log",
	}
	loadReq := &protocol.TransferLoadReq{InputPath: inDir}

	mgr.runProProcess(context.Background(), taskID, taskDir, logPath, rs, sc, compiled, nil, loadReq, false, EffectiveTransferPolicy{}, "", 0, nil)

	gotRec, err := st.GetTransferTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	taskLogBytes, _ := os.ReadFile(logPath)
	taskLog := string(taskLogBytes)
	if gotRec.Status != "success" {
		t.Fatalf("expected task success, got %s; task.log:\n%s", gotRec.Status, taskLog)
	}
	wantLogDir := filepath.Join(taskDir, "tool_logs")
	if !strings.Contains(taskLog, "--log-path "+wantLogDir) {
		t.Fatalf("expected --log-path %s in task.log, got:\n%s", wantLogDir, taskLog)
	}
	if strings.Contains(taskLog, "secret-should-not-log") {
		t.Fatalf("plaintext password leaked in task.log:\n%s", taskLog)
	}
	if _, err := os.Stat(filepath.Join(wantLogDir, "logs", "ob-loader-dumper.info")); err != nil {
		t.Fatalf("expected ob-loader-dumper.info inside tool_logs/logs, err=%v", err)
	}
}

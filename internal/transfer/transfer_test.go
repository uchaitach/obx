package transfer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obtool/internal/auth"
	"obtool/internal/config"
	"obtool/internal/protocol"
)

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

package transfer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obtool/internal/auth"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

func TestParseSizeBytesAndFormat(t *testing.T) {
	cases := []struct {
		expr string
		want int64
		fail bool
	}{
		{"0", 0, false},
		{"", 0, false},
		{"512B", 512, false},
		{"10K", 10 * 1024, false},
		{"256M", 256 * 1024 * 1024, false},
		{"2G", 2 * 1024 * 1024 * 1024, false},
		{"1.5GB", int64(1.5 * 1024 * 1024 * 1024), false},
		{"1TiB", 1024 * 1024 * 1024 * 1024, false},
		{"-1G", 0, true},
		{"10X", 0, true},
		{"abc", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseSizeBytes(tc.expr)
		if tc.fail {
			if err == nil {
				t.Fatalf("ParseSizeBytes(%q) 预期失败却返回 %d", tc.expr, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseSizeBytes(%q) 返回意外错误: %v", tc.expr, err)
		}
		if got != tc.want {
			t.Fatalf("ParseSizeBytes(%q) = %d, want %d", tc.expr, got, tc.want)
		}
	}

	if got := FormatBytesHuman(1536 * 1024 * 1024); got != "1.50 GB" {
		t.Fatalf("FormatBytesHuman got %q, want 1.50 GB", got)
	}
}

func TestResolveTransferPolicyOverrideAndReset(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "obx.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	p0, err := ResolveTransferPolicy(st)
	if err != nil {
		t.Fatalf("resolve base policy: %v", err)
	}
	if p0.HasOverrides || p0.MinFreeDiskMB != 2048 || p0.MaxDiskUsagePercent != 90 || p0.ViewerMaxFileSize != "2G" || p0.ViewerMaxThread != 4 || p0.ViewerMaxMem != "2G" || p0.TaskRetentionDays != 30 {
		t.Fatalf("unexpected base policy: %+v", p0)
	}

	// 部分在线覆写：即使显式将 min_free_disk_mb 置 0、将 default_export_dir 设值以及调整角色线程/内存/日志保留天数也应精准生效
	zeroMB := uint64(0)
	pct := 85
	vLimit := "512M"
	vThread := 2
	vMem := "1G"
	retain := 14
	newDir := "/data/exports/{user}"
	if err := st.SaveTransferPolicyOverride(protocol.TransferPolicyUpdateReq{
		DefaultExportDir:    &newDir,
		MinFreeDiskMB:       &zeroMB,
		MaxDiskUsagePercent: &pct,
		ViewerMaxThread:     &vThread,
		ViewerMaxMem:        &vMem,
		ViewerMaxFileSize:   &vLimit,
		TaskRetentionDays:   &retain,
	}); err != nil {
		t.Fatalf("save override: %v", err)
	}

	p1, err := ResolveTransferPolicy(st)
	if err != nil {
		t.Fatalf("resolve overridden policy: %v", err)
	}
	if !p1.HasOverrides || p1.DefaultExportDir != "/data/exports/{user}" || p1.MinFreeDiskMB != 0 || p1.MaxDiskUsagePercent != 85 || p1.ViewerMaxFileSize != "512M" || p1.ViewerMaxThread != 2 || p1.ViewerMaxMem != "1G" || p1.TaskRetentionDays != 14 {
		t.Fatalf("unexpected overridden policy: %+v", p1)
	}
	// 未覆写项仍保持内置默认
	if p1.OperatorMaxFileSize != "10G" || p1.AdminMaxFileSize != "50G" || p1.OperatorMaxThread != 8 || p1.AdminMaxMem != "8G" {
		t.Fatalf("non-overridden items lost: %+v", p1)
	}

	// 局部更新不应丢失之前设置的字段
	newPct := 88
	if err := st.SaveTransferPolicyOverride(protocol.TransferPolicyUpdateReq{
		MaxDiskUsagePercent: &newPct,
	}); err != nil {
		t.Fatalf("partial update: %v", err)
	}
	p2, _ := ResolveTransferPolicy(st)
	if p2.ViewerMaxFileSize != "512M" || p2.ViewerMaxThread != 2 || p2.MaxDiskUsagePercent != 88 || p2.MinFreeDiskMB != 0 {
		t.Fatalf("partial update corrupted previous overrides: %+v", p2)
	}

	// 重置恢复内置默认
	if err := st.ResetTransferPolicyOverride(); err != nil {
		t.Fatalf("reset override: %v", err)
	}
	p3, _ := ResolveTransferPolicy(st)
	if p3.HasOverrides || p3.MinFreeDiskMB != 2048 || p3.MaxDiskUsagePercent != 90 || p3.DefaultExportDir != "" || p3.ViewerMaxThread != 4 || p3.ViewerMaxMem != "2G" || p3.TaskRetentionDays != 30 {
		t.Fatalf("reset did not restore builtin defaults: %+v", p3)
	}
}

func TestValidateExportPathPolicyAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	allowedParent := filepath.Join(base, "exports")
	allowedUserRoot := filepath.Join(allowedParent, "view")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(allowedUserRoot, 0o755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	escapeLink := filepath.Join(allowedUserRoot, "escape_link")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	policy := EffectiveTransferPolicy{
		DefaultExportDir:         filepath.Join(allowedParent, "{user}"),
		EnforceExportDirNonAdmin: true,
	}

	// 1. 允许导出到尚未创建的深层子目录
	validTarget := filepath.Join(allowedUserRoot, "sub", "dump_20261201")
	if err := ValidateExportPathPolicy(validTarget, auth.RoleViewer, "view", policy, true); err != nil {
		t.Fatalf("valid nested dir should be allowed: %v", err)
	}

	// 2. 允许快速导出输出到子文件
	validFile := filepath.Join(allowedUserRoot, "orders.xlsx")
	if err := ValidateExportPathPolicy(validFile, auth.RoleViewer, "view", policy, false); err != nil {
		t.Fatalf("valid file inside root should be allowed: %v", err)
	}

	// 3. 文件模式直接指向根目录自身应拒绝
	if err := ValidateExportPathPolicy(allowedUserRoot, auth.RoleViewer, "view", policy, false); err == nil {
		t.Fatal("expected error when file target equals root dir")
	}

	// 4. 禁止非管理员越权到同级目录或其他目录
	if err := ValidateExportPathPolicy(filepath.Join(outsideDir, "dump1"), auth.RoleOperator, "view", policy, true); err == nil || !strings.Contains(err.Error(), "仅允许导出至") {
		t.Fatalf("expected policy rejection for outside dir, got: %v", err)
	}

	// 5. 禁止通过 ../ 逃逸
	if err := ValidateExportPathPolicy(filepath.Join(allowedUserRoot, "..", "outside", "dump1"), auth.RoleViewer, "view", policy, true); err == nil {
		t.Fatal("expected rejection for parent traversal")
	}

	// 6. 禁止通过目录内软链接逃逸到外部目录
	if err := ValidateExportPathPolicy(filepath.Join(escapeLink, "dump1"), auth.RoleViewer, "view", policy, true); err == nil {
		t.Fatal("expected rejection for symlink escape")
	}

	// 7. 管理员允许导出到任意安全外部路径
	if err := ValidateExportPathPolicy(filepath.Join(outsideDir, "admin_dump"), auth.RoleAdmin, "root", policy, true); err != nil {
		t.Fatalf("admin should be allowed outside default root: %v", err)
	}

	// 8. 关闭锁定后非管理员也可导出到合法路径
	policyUnlocked := policy
	policyUnlocked.EnforceExportDirNonAdmin = false
	if err := ValidateExportPathPolicy(filepath.Join(outsideDir, "free_dump"), auth.RoleViewer, "view", policyUnlocked, true); err != nil {
		t.Fatalf("unlocked policy should allow viewer outside default root: %v", err)
	}
}

func TestValidatePolicyUpdate(t *testing.T) {
	badDir := "/etc/obx/dumps"
	if err := ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{DefaultExportDir: &badDir}); err == nil {
		t.Fatal("expected rejection for sensitive default_export_dir")
	}
	badPct := 100
	if err := ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{MaxDiskUsagePercent: &badPct}); err == nil {
		t.Fatal("expected rejection for percent > 99")
	}
	badSize := "10Z"
	if err := ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{ViewerMaxFileSize: &badSize}); err == nil {
		t.Fatal("expected rejection for bad size unit")
	}
	goodDir := "/data/obx_exports/{user}"
	goodPct := 85
	goodMB := uint64(4096)
	goodSize := "5G"
	goodRows := 50000
	if err := ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{
		DefaultExportDir:    &goodDir,
		MinFreeDiskMB:       &goodMB,
		MaxDiskUsagePercent: &goodPct,
		OperatorMaxFileSize: &goodSize,
		QuickExportMaxRows:  &goodRows,
	}); err != nil {
		t.Fatalf("valid policy update rejected: %v", err)
	}
}

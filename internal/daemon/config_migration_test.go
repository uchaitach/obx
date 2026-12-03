package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/transfer"
	"obtool/internal/vault"
)

func TestMigrateLegacyConfigToMetaKVIdempotentAndRespectsExistingOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	legacyYAML := `env: prod
daemon:
  socket_path: /run/obx/obxd.sock
  db_path: /var/lib/obx/obx.db
  master_key_path: /etc/obx/master.key
  runner_user: _obxrunner
  task_work_dir: /var/lib/obx/jobs
  task_retention_days: 14
security:
  require_vault_passphrase_for_reveal: false
  vault_guards:
    secret_mutate: false
  reveal_burn_seconds: 60
  allow_manual_pwd_for_unmanaged_in_test: true
  max_onboard_probe_attempts: 7
  allow_operator_load_in_prod: false
  quick_export_max_rows: 25000
os_role_mapping:
  admin:
    users: ["root"]
transfer_quotas:
  viewer:
    force_weak_read: false
    max_thread: 2
    max_mem: "1G"
    max_file_size: "512M"
transfer:
  default_export_dir: "/data/exports/{user}"
  enforce_export_dir_for_non_admin: false
  min_free_disk_mb: 4096
  max_disk_usage_percent: 80
templates:
  baselines_dir: /etc/obx/templates/baselines
  roles_file: /etc/obx/templates/roles/standard_roles.yaml
`
	if err := os.WriteFile(cfgPath, []byte(legacyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 预置部分在线覆写与 Vault 口令，迁移绝不能覆盖已有在线覆写
	preMinFree := uint64(8192)
	if err := st.SaveTransferPolicyOverride(protocol.TransferPolicyUpdateReq{MinFreeDiskMB: &preMinFree}); err != nil {
		t.Fatal(err)
	}
	hash, err := vault.HashPassphrase("Pass#123")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(store.MetaKeyRevealPassphraseHash, hash); err != nil {
		t.Fatal(err)
	}

	warnings, err := MigrateLegacyConfigToMetaKV(cfg, st)
	if err != nil {
		t.Fatalf("first MigrateLegacyConfigToMetaKV failed: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "force_weak_read") {
		t.Fatalf("expected deprecation warnings, got %v", warnings)
	}

	// 验证 TransferPolicy：已有在线覆写保留 8192，未覆写旧值正确迁移
	trPol, err := transfer.ResolveTransferPolicy(st)
	if err != nil {
		t.Fatal(err)
	}
	if trPol.MinFreeDiskMB != 8192 {
		t.Fatalf("existing override MinFreeDiskMB must NOT be overwritten, got %d", trPol.MinFreeDiskMB)
	}
	if trPol.DefaultExportDir != "/data/exports/{user}" || trPol.EnforceExportDirNonAdmin || trPol.MaxDiskUsagePercent != 80 ||
		trPol.ViewerMaxThread != 2 || trPol.ViewerMaxMem != "1G" || trPol.ViewerMaxFileSize != "512M" ||
		trPol.QuickExportMaxRows != 25000 || trPol.TaskRetentionDays != 14 {
		t.Fatalf("migrated transfer policy mismatch: %+v", trPol)
	}

	// 验证 VaultPolicy 与 GuardPolicy 迁移结果
	srv := NewServer(cfg, st, nil)
	vPol, err := srv.resolveVaultPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if vPol.Enabled || !vPol.HasPassphrase || vPol.Guards.SecretMutate || !vPol.Guards.Reveal || vPol.RevealBurnSeconds != 60 {
		t.Fatalf("migrated vault policy mismatch: %+v", vPol)
	}
	gPol := srv.guard.ResolvePolicy()
	if gPol.MaxOnboardProbeAttempts != 7 {
		t.Fatalf("expected MaxOnboardProbeAttempts=7, got %d", gPol.MaxOnboardProbeAttempts)
	}

	// 用户随后执行 reset 恢复内置默认值
	if err := st.ResetTransferPolicyOverride(); err != nil {
		t.Fatal(err)
	}
	if err := st.ResetGuardPolicyOverride(); err != nil {
		t.Fatal(err)
	}

	// 模拟再次重启调用迁移：meta_kv 标记已存在，绝不可让旧 config.yaml 复活
	warnings2, err := MigrateLegacyConfigToMetaKV(cfg, st)
	if err != nil {
		t.Fatalf("second MigrateLegacyConfigToMetaKV failed: %v", err)
	}
	if len(warnings2) == 0 {
		t.Fatalf("deprecated config warning should still be reported on subsequent restarts")
	}
	trAfterReset, _ := transfer.ResolveTransferPolicy(st)
	if trAfterReset.DefaultExportDir != "" || trAfterReset.ViewerMaxThread != transfer.DefaultViewerMaxThread || trAfterReset.TaskRetentionDays != transfer.DefaultTaskRetentionDays {
		t.Fatalf("legacy config resurrected after reset + restart: %+v", trAfterReset)
	}
	if got := srv.guard.ResolvePolicy().MaxOnboardProbeAttempts; got != 3 {
		t.Fatalf("guard policy resurrected after reset + restart, got %d", got)
	}
}

func TestMigrateLegacyConfigSkipsInvalidValuesWithoutFailing(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "legacy_bad.yaml")
	legacyYAML := `env: test
daemon:
  socket_path: /run/obx/obxd.sock
  db_path: /var/lib/obx/obx.db
  master_key_path: /etc/obx/master.key
  runner_user: _obxrunner
  task_work_dir: /var/lib/obx/jobs
security:
  reveal_burn_seconds: 9999
  max_onboard_probe_attempts: 999
os_role_mapping:
  admin:
    users: ["root"]
transfer:
  max_disk_usage_percent: 120
templates:
  baselines_dir: /etc/obx/templates/baselines
  roles_file: /etc/obx/templates/roles/standard_roles.yaml
`
	if err := os.WriteFile(cfgPath, []byte(legacyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	warnings, err := MigrateLegacyConfigToMetaKV(cfg, st)
	if err != nil {
		t.Fatalf("invalid legacy values should warn and skip, not fail startup: %v", err)
	}
	if len(warnings) < 4 {
		t.Fatalf("expected warnings for invalid legacy values, got %v", warnings)
	}
	trPol, _ := transfer.ResolveTransferPolicy(st)
	if trPol.MaxDiskUsagePercent != transfer.DefaultMaxDiskUsagePercent {
		t.Fatalf("invalid max_disk_usage_percent should fall back to default, got %d", trPol.MaxDiskUsagePercent)
	}
	srv := NewServer(cfg, st, nil)
	if got := srv.effectiveRevealBurnSeconds(); got != DefaultRevealBurnSeconds {
		t.Fatalf("invalid reveal_burn_seconds should fall back to default 30, got %d", got)
	}
	if got := srv.effectiveMaxOnboardProbeAttempts(); got != 3 {
		t.Fatalf("invalid max_onboard_probe_attempts should fall back to default 3, got %d", got)
	}
}

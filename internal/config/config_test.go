package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigAndSaveSlimYAML(t *testing.T) {
	cfg, err := DefaultConfig(EnvProd)
	if err != nil {
		t.Fatalf("DefaultConfig failed: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	txt := string(raw)
	for _, forbidden := range []string{
		"transfer_quotas",
		"force_weak_read",
		"vault_guards",
		"require_vault_passphrase_for_reveal",
		"reveal_burn_seconds",
		"max_onboard_probe_attempts",
		"quick_export_max_rows",
		"task_retention_days",
		"default_export_dir",
		"min_free_disk_mb",
	} {
		if strings.Contains(txt, forbidden) {
			t.Fatalf("slim Save output must not contain deprecated field %q:\n%s", forbidden, txt)
		}
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load slim config failed: %v", err)
	}
	if loaded.Legacy != nil {
		t.Fatalf("slim config should have nil Legacy, got %+v", loaded.Legacy)
	}
}

func TestLoadDetectsLegacyFieldsAndForceWeakRead(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "legacy.yaml")
	legacyYAML := `env: prod
daemon:
  socket_path: /run/obx/obxd.sock
  db_path: /var/lib/obx/obx.db
  master_key_path: /etc/obx/master.key
  runner_user: _obxrunner
  task_work_dir: /var/lib/obx/jobs
  task_retention_days: 15
security:
  require_vault_passphrase_for_reveal: false
  vault_guards:
    reveal: true
    secret_mutate: false
  reveal_burn_seconds: 45
  allow_manual_pwd_for_unmanaged_in_test: false
  max_onboard_probe_attempts: 6
  allow_operator_load_in_prod: true
  quick_export_max_rows: 50000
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
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if !cfg.Security.AllowOperatorLoadInProd || cfg.Security.AllowManualPwdForUnmanagedTest {
		t.Fatalf("retained security switches parsed incorrectly: %+v", cfg.Security)
	}
	if cfg.Legacy == nil {
		t.Fatalf("expected Legacy populated for legacy config")
	}
	leg := cfg.Legacy
	if leg.TaskRetentionDays == nil || *leg.TaskRetentionDays != 15 {
		t.Fatalf("expected TaskRetentionDays=15, got %v", leg.TaskRetentionDays)
	}
	if leg.RequireVaultPassphraseForReveal == nil || *leg.RequireVaultPassphraseForReveal {
		t.Fatalf("expected RequireVaultPassphraseForReveal=false, got %v", leg.RequireVaultPassphraseForReveal)
	}
	if leg.VaultGuards == nil || leg.VaultGuards.SecretMutate == nil || *leg.VaultGuards.SecretMutate {
		t.Fatalf("expected VaultGuards.SecretMutate=false, got %+v", leg.VaultGuards)
	}
	if leg.RevealBurnSeconds == nil || *leg.RevealBurnSeconds != 45 {
		t.Fatalf("expected RevealBurnSeconds=45, got %v", leg.RevealBurnSeconds)
	}
	if leg.MaxOnboardProbeAttempts == nil || *leg.MaxOnboardProbeAttempts != 6 {
		t.Fatalf("expected MaxOnboardProbeAttempts=6, got %v", leg.MaxOnboardProbeAttempts)
	}
	if leg.QuickExportMaxRows == nil || *leg.QuickExportMaxRows != 50000 {
		t.Fatalf("expected QuickExportMaxRows=50000, got %v", leg.QuickExportMaxRows)
	}
	if leg.DefaultExportDir == nil || *leg.DefaultExportDir != "/data/exports/{user}" {
		t.Fatalf("expected DefaultExportDir, got %v", leg.DefaultExportDir)
	}
	if leg.ViewerMaxThread == nil || *leg.ViewerMaxThread != 2 || leg.ViewerMaxMem == nil || *leg.ViewerMaxMem != "1G" || leg.ViewerMaxFileSize == nil || *leg.ViewerMaxFileSize != "512M" {
		t.Fatalf("unexpected viewer quota legacy parse: %+v", leg)
	}
	joined := strings.Join(leg.DeprecatedKeys, ",")
	if !strings.Contains(joined, "transfer_quotas.viewer.force_weak_read") {
		t.Fatalf("expected DeprecatedKeys to report force_weak_read, got %v", leg.DeprecatedKeys)
	}
}

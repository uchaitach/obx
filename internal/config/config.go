package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigPath = "/etc/obx/config.yaml"
	EnvProd           = "prod"
	EnvTest           = "test"
)

type DaemonConfig struct {
	SocketPath        string `yaml:"socket_path"`
	DBPath            string `yaml:"db_path"`
	MasterKeyPath     string `yaml:"master_key_path"`
	RunnerUser        string `yaml:"runner_user"`
	TaskWorkDir       string `yaml:"task_work_dir"`
	TaskRetentionDays int    `yaml:"task_retention_days,omitempty"` // 导数历史日志目录保留天数（默认 30，负数禁用自动清理）
}

type VaultGuardsConfig struct {
	Reveal       *bool `yaml:"reveal,omitempty"`        // 分组 1：明文密码暴露
	SecretMutate *bool `yaml:"secret_mutate,omitempty"` // 分组 2：密钥与凭据变更
	RemoteChange *bool `yaml:"remote_change,omitempty"` // 分组 3：远端集群与租户变更
	LocalAdmin   *bool `yaml:"local_admin,omitempty"`   // 分组 4：本地资产删除与策略变更
}

type SecurityConfig struct {
	RequireVaultPassphraseForReveal bool              `yaml:"require_vault_passphrase_for_reveal"`
	VaultGuards                     VaultGuardsConfig `yaml:"vault_guards,omitempty"`
	RevealBurnSeconds               int               `yaml:"reveal_burn_seconds"`
	AllowManualPwdForUnmanagedTest  bool              `yaml:"allow_manual_pwd_for_unmanaged_in_test"`
	MaxOnboardProbeAttempts         int               `yaml:"max_onboard_probe_attempts"`
	AllowOperatorLoadInProd         bool              `yaml:"allow_operator_load_in_prod"`
	QuickExportMaxRows              int               `yaml:"quick_export_max_rows"`
}

type RoleSubject struct {
	Users  []string `yaml:"users"`
	Groups []string `yaml:"groups"`
}

type OSRoleMapping struct {
	Admin    RoleSubject `yaml:"admin"`
	Operator RoleSubject `yaml:"operator"`
	Viewer   RoleSubject `yaml:"viewer"`
}

type QuotaConfig struct {
	ForceWeakRead bool   `yaml:"force_weak_read"`
	MaxThread     int    `yaml:"max_thread"`
	MaxMem        string `yaml:"max_mem"`
	MaxFileSize   string `yaml:"max_file_size"`
}

type TransferQuotas struct {
	Viewer   QuotaConfig `yaml:"viewer"`
	Operator QuotaConfig `yaml:"operator"`
	Admin    QuotaConfig `yaml:"admin"`
}

type TemplatesConfig struct {
	BaselinesDir string `yaml:"baselines_dir"`
	RolesFile    string `yaml:"roles_file"`
}

type TransferConfig struct {
	DefaultExportDir            string `yaml:"default_export_dir,omitempty"`
	EnforceExportDirForNonAdmin *bool  `yaml:"enforce_export_dir_for_non_admin,omitempty"`
	MinFreeDiskMB               uint64 `yaml:"min_free_disk_mb,omitempty"`
	MaxDiskUsagePercent         int    `yaml:"max_disk_usage_percent,omitempty"`
}

// EnforceExportDirEnabled 返回非管理员导出路径锁定是否启用（配置了默认导出目录时默认启用）。
func (c *Config) EnforceExportDirEnabled() bool {
	if c == nil || c.Transfer.EnforceExportDirForNonAdmin == nil {
		return true
	}
	return *c.Transfer.EnforceExportDirForNonAdmin
}

type Config struct {
	Env            string          `yaml:"env"`
	Daemon         DaemonConfig    `yaml:"daemon"`
	Security       SecurityConfig  `yaml:"security"`
	OSRoleMapping  OSRoleMapping   `yaml:"os_role_mapping"`
	TransferQuotas TransferQuotas  `yaml:"transfer_quotas"`
	Transfer       TransferConfig  `yaml:"transfer,omitempty"`
	Templates      TemplatesConfig `yaml:"templates"`
}

// ResolveDefaultExportDir returns the configured default export base directory
// with {user} replaced by osUser, or "" when unset.
func (c *Config) ResolveDefaultExportDir(osUser string) string {
	if c == nil {
		return ""
	}
	dir := strings.TrimSpace(c.Transfer.DefaultExportDir)
	if dir == "" {
		return ""
	}
	if strings.TrimSpace(osUser) != "" {
		dir = strings.ReplaceAll(dir, "{user}", osUser)
	}
	return filepath.Clean(dir)
}

func DefaultConfig(env string) (*Config, error) {
	if env != EnvProd && env != EnvTest {
		return nil, fmt.Errorf("invalid env %q: must be 'prod' or 'test'", env)
	}
	operatorUsers := []string{"obuser"}
	viewerUsers := []string{"view"}
	if env == EnvTest {
		operatorUsers = []string{"obtest"}
		viewerUsers = []string{}
	}

	return &Config{
		Env: env,
		Daemon: DaemonConfig{
			SocketPath:        "/run/obx/obxd.sock",
			DBPath:            "/var/lib/obx/obx.db",
			MasterKeyPath:     "/etc/obx/master.key",
			RunnerUser:        "_obxrunner",
			TaskWorkDir:       "/var/lib/obx/jobs",
			TaskRetentionDays: 30,
		},
		Security: SecurityConfig{
			RequireVaultPassphraseForReveal: true,
			RevealBurnSeconds:               30,
			AllowManualPwdForUnmanagedTest:  true,
			MaxOnboardProbeAttempts:         3,
			AllowOperatorLoadInProd:         false,
			QuickExportMaxRows:              100000,
		},
		OSRoleMapping: OSRoleMapping{
			Admin:    RoleSubject{Users: []string{"root"}, Groups: []string{}},
			Operator: RoleSubject{Users: operatorUsers, Groups: []string{}},
			Viewer:   RoleSubject{Users: viewerUsers, Groups: []string{}},
		},
		TransferQuotas: TransferQuotas{
			Viewer:   QuotaConfig{ForceWeakRead: true, MaxThread: 4, MaxMem: "2G", MaxFileSize: "2G"},
			Operator: QuotaConfig{ForceWeakRead: false, MaxThread: 8, MaxMem: "4G", MaxFileSize: "10G"},
			Admin:    QuotaConfig{ForceWeakRead: false, MaxThread: 16, MaxMem: "8G", MaxFileSize: "50G"},
		},
		Transfer: TransferConfig{
			MinFreeDiskMB:       2048,
			MaxDiskUsagePercent: 90,
		},
		Templates: TemplatesConfig{
			BaselinesDir: "/etc/obx/templates/baselines",
			RolesFile:    "/etc/obx/templates/roles/standard_roles.yaml",
		},
	}, nil
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Env != EnvProd && cfg.Env != EnvTest {
		return nil, fmt.Errorf("invalid env %q in %s: must be 'prod' or 'test'", cfg.Env, path)
	}
	if cfg.Security.RevealBurnSeconds <= 0 {
		cfg.Security.RevealBurnSeconds = 30
	}
	if cfg.Security.MaxOnboardProbeAttempts <= 0 {
		cfg.Security.MaxOnboardProbeAttempts = 3
	}
	if cfg.Security.QuickExportMaxRows <= 0 {
		cfg.Security.QuickExportMaxRows = 100000
	}
	if cfg.Daemon.TaskRetentionDays == 0 {
		cfg.Daemon.TaskRetentionDays = 30
	}
	return &cfg, nil
}

func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir for config: %w", err)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
	}
	return nil
}

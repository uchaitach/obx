package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigPath = "/etc/obx/config.yaml"
	EnvProd           = "prod"
	EnvTest           = "test"
)

type DaemonConfig struct {
	SocketPath    string `yaml:"socket_path"`
	DBPath        string `yaml:"db_path"`
	MasterKeyPath string `yaml:"master_key_path"`
	RunnerUser    string `yaml:"runner_user"`
	TaskWorkDir   string `yaml:"task_work_dir"`
}

type SecurityConfig struct {
	AllowManualPwdForUnmanagedTest bool `yaml:"allow_manual_pwd_for_unmanaged_in_test"`
	AllowOperatorLoadInProd        bool `yaml:"allow_operator_load_in_prod"`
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

type TemplatesConfig struct {
	BaselinesDir string `yaml:"baselines_dir"`
	RolesFile    string `yaml:"roles_file"`
}

// LegacyVaultGuards 记录旧版 config.yaml 中已废弃但仍可能残留的 Vault 分组开关配置。
type LegacyVaultGuards struct {
	Reveal       *bool `yaml:"reveal"`
	SecretMutate *bool `yaml:"secret_mutate"`
	RemoteChange *bool `yaml:"remote_change"`
	LocalAdmin   *bool `yaml:"local_admin"`
}

// LegacyRuntimeOverrides 保存从旧版 config.yaml 解析出的已迁移或已废弃运维配置，供启动一次性迁移与告警使用。
type LegacyRuntimeOverrides struct {
	DeprecatedKeys []string

	TaskRetentionDays               *int
	RequireVaultPassphraseForReveal *bool
	VaultGuards                     *LegacyVaultGuards
	RevealBurnSeconds               *int
	MaxOnboardProbeAttempts         *int
	QuickExportMaxRows              *int

	DefaultExportDir            *string
	EnforceExportDirForNonAdmin *bool
	MinFreeDiskMB               *uint64
	MaxDiskUsagePercent         *int

	ViewerMaxThread   *int
	ViewerMaxMem      *string
	ViewerMaxFileSize *string

	OperatorMaxThread   *int
	OperatorMaxMem      *string
	OperatorMaxFileSize *string

	AdminMaxThread   *int
	AdminMaxMem      *string
	AdminMaxFileSize *string
}

type Config struct {
	Env           string                  `yaml:"env"`
	Daemon        DaemonConfig            `yaml:"daemon"`
	Security      SecurityConfig          `yaml:"security"`
	OSRoleMapping OSRoleMapping           `yaml:"os_role_mapping"`
	Templates     TemplatesConfig         `yaml:"templates"`
	Legacy        *LegacyRuntimeOverrides `yaml:"-"`
}

type legacyRawQuota struct {
	ForceWeakRead *bool   `yaml:"force_weak_read"`
	MaxThread     *int    `yaml:"max_thread"`
	MaxMem        *string `yaml:"max_mem"`
	MaxFileSize   *string `yaml:"max_file_size"`
}

type legacyRawConfig struct {
	Daemon *struct {
		TaskRetentionDays *int `yaml:"task_retention_days"`
	} `yaml:"daemon"`
	Security *struct {
		RequireVaultPassphraseForReveal *bool              `yaml:"require_vault_passphrase_for_reveal"`
		VaultGuards                     *LegacyVaultGuards `yaml:"vault_guards"`
		RevealBurnSeconds               *int               `yaml:"reveal_burn_seconds"`
		MaxOnboardProbeAttempts         *int               `yaml:"max_onboard_probe_attempts"`
		QuickExportMaxRows              *int               `yaml:"quick_export_max_rows"`
	} `yaml:"security"`
	Transfer *struct {
		DefaultExportDir            *string `yaml:"default_export_dir"`
		EnforceExportDirForNonAdmin *bool   `yaml:"enforce_export_dir_for_non_admin"`
		MinFreeDiskMB               *uint64 `yaml:"min_free_disk_mb"`
		MaxDiskUsagePercent         *int    `yaml:"max_disk_usage_percent"`
	} `yaml:"transfer"`
	TransferQuotas *struct {
		Viewer   *legacyRawQuota `yaml:"viewer"`
		Operator *legacyRawQuota `yaml:"operator"`
		Admin    *legacyRawQuota `yaml:"admin"`
	} `yaml:"transfer_quotas"`
}

func extractLegacyOverrides(data []byte) (*LegacyRuntimeOverrides, error) {
	var raw legacyRawConfig
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	leg := &LegacyRuntimeOverrides{}
	keySet := make(map[string]struct{})
	addKey := func(k string) {
		keySet[k] = struct{}{}
	}

	if raw.Daemon != nil && raw.Daemon.TaskRetentionDays != nil {
		leg.TaskRetentionDays = raw.Daemon.TaskRetentionDays
		addKey("daemon.task_retention_days")
	}
	if raw.Security != nil {
		if raw.Security.RequireVaultPassphraseForReveal != nil {
			leg.RequireVaultPassphraseForReveal = raw.Security.RequireVaultPassphraseForReveal
			addKey("security.require_vault_passphrase_for_reveal")
		}
		if raw.Security.VaultGuards != nil {
			vg := raw.Security.VaultGuards
			hasVG := false
			if vg.Reveal != nil {
				addKey("security.vault_guards.reveal")
				hasVG = true
			}
			if vg.SecretMutate != nil {
				addKey("security.vault_guards.secret_mutate")
				hasVG = true
			}
			if vg.RemoteChange != nil {
				addKey("security.vault_guards.remote_change")
				hasVG = true
			}
			if vg.LocalAdmin != nil {
				addKey("security.vault_guards.local_admin")
				hasVG = true
			}
			if hasVG {
				leg.VaultGuards = vg
			}
		}
		if raw.Security.RevealBurnSeconds != nil {
			leg.RevealBurnSeconds = raw.Security.RevealBurnSeconds
			addKey("security.reveal_burn_seconds")
		}
		if raw.Security.MaxOnboardProbeAttempts != nil {
			leg.MaxOnboardProbeAttempts = raw.Security.MaxOnboardProbeAttempts
			addKey("security.max_onboard_probe_attempts")
		}
		if raw.Security.QuickExportMaxRows != nil {
			leg.QuickExportMaxRows = raw.Security.QuickExportMaxRows
			addKey("security.quick_export_max_rows")
		}
	}
	if raw.Transfer != nil {
		if raw.Transfer.DefaultExportDir != nil {
			leg.DefaultExportDir = raw.Transfer.DefaultExportDir
			addKey("transfer.default_export_dir")
		}
		if raw.Transfer.EnforceExportDirForNonAdmin != nil {
			leg.EnforceExportDirForNonAdmin = raw.Transfer.EnforceExportDirForNonAdmin
			addKey("transfer.enforce_export_dir_for_non_admin")
		}
		if raw.Transfer.MinFreeDiskMB != nil {
			leg.MinFreeDiskMB = raw.Transfer.MinFreeDiskMB
			addKey("transfer.min_free_disk_mb")
		}
		if raw.Transfer.MaxDiskUsagePercent != nil {
			leg.MaxDiskUsagePercent = raw.Transfer.MaxDiskUsagePercent
			addKey("transfer.max_disk_usage_percent")
		}
	}
	if raw.TransferQuotas != nil {
		collectQuota := func(role string, q *legacyRawQuota, dstThread **int, dstMem, dstSize **string) {
			if q == nil {
				return
			}
			if q.ForceWeakRead != nil {
				addKey("transfer_quotas." + role + ".force_weak_read")
			}
			if q.MaxThread != nil {
				*dstThread = q.MaxThread
				addKey("transfer_quotas." + role + ".max_thread")
			}
			if q.MaxMem != nil {
				*dstMem = q.MaxMem
				addKey("transfer_quotas." + role + ".max_mem")
			}
			if q.MaxFileSize != nil {
				*dstSize = q.MaxFileSize
				addKey("transfer_quotas." + role + ".max_file_size")
			}
		}
		collectQuota("viewer", raw.TransferQuotas.Viewer, &leg.ViewerMaxThread, &leg.ViewerMaxMem, &leg.ViewerMaxFileSize)
		collectQuota("operator", raw.TransferQuotas.Operator, &leg.OperatorMaxThread, &leg.OperatorMaxMem, &leg.OperatorMaxFileSize)
		collectQuota("admin", raw.TransferQuotas.Admin, &leg.AdminMaxThread, &leg.AdminMaxMem, &leg.AdminMaxFileSize)
	}

	if len(keySet) == 0 {
		return nil, nil
	}
	leg.DeprecatedKeys = make([]string, 0, len(keySet))
	for k := range keySet {
		leg.DeprecatedKeys = append(leg.DeprecatedKeys, k)
	}
	sort.Strings(leg.DeprecatedKeys)
	return leg, nil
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
			SocketPath:    "/run/obx/obxd.sock",
			DBPath:        "/var/lib/obx/obx.db",
			MasterKeyPath: "/etc/obx/master.key",
			RunnerUser:    "_obxrunner",
			TaskWorkDir:   "/var/lib/obx/jobs",
		},
		Security: SecurityConfig{
			AllowManualPwdForUnmanagedTest: true,
			AllowOperatorLoadInProd:        false,
		},
		OSRoleMapping: OSRoleMapping{
			Admin:    RoleSubject{Users: []string{"root"}, Groups: []string{}},
			Operator: RoleSubject{Users: operatorUsers, Groups: []string{}},
			Viewer:   RoleSubject{Users: viewerUsers, Groups: []string{}},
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
	leg, err := extractLegacyOverrides(data)
	if err != nil {
		return nil, fmt.Errorf("parse legacy config fields %s: %w", path, err)
	}
	cfg.Legacy = leg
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

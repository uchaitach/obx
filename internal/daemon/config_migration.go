package daemon

import (
	"fmt"
	"strings"

	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/transfer"
)

// MigrateLegacyConfigToMetaKV 在守护进程启动时执行一次性幂等迁移：
// 1. 若旧 config.yaml 含有已废弃或已迁至在线策略的字段，始终返回告警提示（不自动改写原 YAML 文件）。
// 2. 首次迁移（meta_kv 无迁移完成标记）时，仅将旧文件中显式配置、合法、非默认且尚未在 meta_kv 中覆写的项写入对应在线策略，绝不覆盖已有热配置。
func MigrateLegacyConfigToMetaKV(cfg *config.Config, st *store.Store) ([]string, error) {
	if cfg == nil || cfg.Legacy == nil {
		return nil, nil
	}
	leg := cfg.Legacy
	var warnings []string
	if len(leg.DeprecatedKeys) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"检测到 config.yaml 中包含已废弃/已在线化的配置项 [%s]：运行时阈值现已由 SQLite meta_kv 单源管理，建议从 config.yaml 中移除并通过 `obx transfer-policy` / `obx secret policy` / `obx guard policy` 在线调整",
			strings.Join(leg.DeprecatedKeys, ", "),
		))
	}

	if st == nil {
		return warnings, nil
	}
	if _, done, err := st.GetMeta(store.MetaKeyConfigMigrationRuntimePoliciesV1); err != nil {
		return warnings, fmt.Errorf("check legacy config migration state: %w", err)
	} else if done {
		return warnings, nil
	}

	// 1. 迁移导数与磁盘保护策略
	curTr, _, err := st.GetTransferPolicyOverride()
	if err != nil {
		return warnings, fmt.Errorf("read transfer policy override during migration: %w", err)
	}
	if curTr == nil {
		curTr = &protocol.TransferPolicyUpdateReq{}
	}
	defTr := transfer.DefaultTransferPolicy()
	var trPatch protocol.TransferPolicyUpdateReq
	needTrSave := false

	tryTransferField := func(name string, alreadySet bool, validateFn func() error, applyFn func()) {
		if alreadySet {
			return
		}
		if err := validateFn(); err != nil {
			warnings = append(warnings, fmt.Sprintf("旧 config.yaml 字段 %s 值非法，已跳过迁移（使用默认值）: %v", name, err))
			return
		}
		applyFn()
		needTrSave = true
	}

	if leg.DefaultExportDir != nil {
		v := strings.TrimSpace(*leg.DefaultExportDir)
		if v != defTr.DefaultExportDir {
			tryTransferField("transfer.default_export_dir", curTr.DefaultExportDir != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{DefaultExportDir: &v}) },
				func() { trPatch.DefaultExportDir = &v })
		}
	}
	if leg.EnforceExportDirForNonAdmin != nil {
		v := *leg.EnforceExportDirForNonAdmin
		if v != defTr.EnforceExportDirNonAdmin {
			tryTransferField("transfer.enforce_export_dir_for_non_admin", curTr.EnforceExportDirNonAdmin != nil,
				func() error { return nil },
				func() { trPatch.EnforceExportDirNonAdmin = &v })
		}
	}
	if leg.MinFreeDiskMB != nil {
		v := *leg.MinFreeDiskMB
		if v != defTr.MinFreeDiskMB {
			tryTransferField("transfer.min_free_disk_mb", curTr.MinFreeDiskMB != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{MinFreeDiskMB: &v}) },
				func() { trPatch.MinFreeDiskMB = &v })
		}
	}
	if leg.MaxDiskUsagePercent != nil {
		v := *leg.MaxDiskUsagePercent
		if v != defTr.MaxDiskUsagePercent {
			tryTransferField("transfer.max_disk_usage_percent", curTr.MaxDiskUsagePercent != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{MaxDiskUsagePercent: &v}) },
				func() { trPatch.MaxDiskUsagePercent = &v })
		}
	}
	if leg.ViewerMaxThread != nil {
		v := *leg.ViewerMaxThread
		if v != defTr.ViewerMaxThread {
			tryTransferField("transfer_quotas.viewer.max_thread", curTr.ViewerMaxThread != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{ViewerMaxThread: &v}) },
				func() { trPatch.ViewerMaxThread = &v })
		}
	}
	if leg.OperatorMaxThread != nil {
		v := *leg.OperatorMaxThread
		if v != defTr.OperatorMaxThread {
			tryTransferField("transfer_quotas.operator.max_thread", curTr.OperatorMaxThread != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{OperatorMaxThread: &v}) },
				func() { trPatch.OperatorMaxThread = &v })
		}
	}
	if leg.AdminMaxThread != nil {
		v := *leg.AdminMaxThread
		if v != defTr.AdminMaxThread {
			tryTransferField("transfer_quotas.admin.max_thread", curTr.AdminMaxThread != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{AdminMaxThread: &v}) },
				func() { trPatch.AdminMaxThread = &v })
		}
	}
	if leg.ViewerMaxMem != nil {
		v := strings.TrimSpace(*leg.ViewerMaxMem)
		if !strings.EqualFold(v, defTr.ViewerMaxMem) {
			tryTransferField("transfer_quotas.viewer.max_mem", curTr.ViewerMaxMem != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{ViewerMaxMem: &v}) },
				func() { trPatch.ViewerMaxMem = &v })
		}
	}
	if leg.OperatorMaxMem != nil {
		v := strings.TrimSpace(*leg.OperatorMaxMem)
		if !strings.EqualFold(v, defTr.OperatorMaxMem) {
			tryTransferField("transfer_quotas.operator.max_mem", curTr.OperatorMaxMem != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{OperatorMaxMem: &v}) },
				func() { trPatch.OperatorMaxMem = &v })
		}
	}
	if leg.AdminMaxMem != nil {
		v := strings.TrimSpace(*leg.AdminMaxMem)
		if !strings.EqualFold(v, defTr.AdminMaxMem) {
			tryTransferField("transfer_quotas.admin.max_mem", curTr.AdminMaxMem != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{AdminMaxMem: &v}) },
				func() { trPatch.AdminMaxMem = &v })
		}
	}
	if leg.ViewerMaxFileSize != nil {
		v := strings.TrimSpace(*leg.ViewerMaxFileSize)
		if !strings.EqualFold(v, defTr.ViewerMaxFileSize) {
			tryTransferField("transfer_quotas.viewer.max_file_size", curTr.ViewerMaxFileSize != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{ViewerMaxFileSize: &v}) },
				func() { trPatch.ViewerMaxFileSize = &v })
		}
	}
	if leg.OperatorMaxFileSize != nil {
		v := strings.TrimSpace(*leg.OperatorMaxFileSize)
		if !strings.EqualFold(v, defTr.OperatorMaxFileSize) {
			tryTransferField("transfer_quotas.operator.max_file_size", curTr.OperatorMaxFileSize != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{OperatorMaxFileSize: &v}) },
				func() { trPatch.OperatorMaxFileSize = &v })
		}
	}
	if leg.AdminMaxFileSize != nil {
		v := strings.TrimSpace(*leg.AdminMaxFileSize)
		if !strings.EqualFold(v, defTr.AdminMaxFileSize) {
			tryTransferField("transfer_quotas.admin.max_file_size", curTr.AdminMaxFileSize != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{AdminMaxFileSize: &v}) },
				func() { trPatch.AdminMaxFileSize = &v })
		}
	}
	if leg.QuickExportMaxRows != nil {
		v := *leg.QuickExportMaxRows
		if v != defTr.QuickExportMaxRows {
			tryTransferField("security.quick_export_max_rows", curTr.QuickExportMaxRows != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{QuickExportMaxRows: &v}) },
				func() { trPatch.QuickExportMaxRows = &v })
		}
	}
	if leg.TaskRetentionDays != nil {
		v := *leg.TaskRetentionDays
		if v != defTr.TaskRetentionDays {
			tryTransferField("daemon.task_retention_days", curTr.TaskRetentionDays != nil,
				func() error { return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{TaskRetentionDays: &v}) },
				func() { trPatch.TaskRetentionDays = &v })
		}
	}
	if needTrSave {
		if err := st.SaveTransferPolicyOverride(trPatch); err != nil {
			return warnings, fmt.Errorf("save migrated transfer policy: %w", err)
		}
	}

	// 2. 迁移 Vault 门禁策略与阅后即焚倒计时
	curVault, _, err := st.GetVaultPolicyOverride()
	if err != nil {
		return warnings, fmt.Errorf("read vault policy override during migration: %w", err)
	}
	_, hasHash, err := st.GetMeta(store.MetaKeyRevealPassphraseHash)
	if err != nil {
		return warnings, fmt.Errorf("read vault passphrase hash during migration: %w", err)
	}
	if curVault == nil {
		curVault = &store.VaultPolicyOverride{}
	}
	needVaultSave := false
	if curVault.Enabled == nil && leg.RequireVaultPassphraseForReveal != nil && !*leg.RequireVaultPassphraseForReveal && hasHash {
		en := false
		curVault.Enabled = &en
		needVaultSave = true
	}
	if curVault.Guards == nil && leg.VaultGuards != nil {
		defGuards := defaultVaultGuardsForEnv(cfg.Env)
		g := defGuards
		if leg.VaultGuards.Reveal != nil {
			g.Reveal = *leg.VaultGuards.Reveal
		}
		if leg.VaultGuards.SecretMutate != nil {
			g.SecretMutate = *leg.VaultGuards.SecretMutate
		}
		if leg.VaultGuards.RemoteChange != nil {
			g.RemoteChange = *leg.VaultGuards.RemoteChange
		}
		if leg.VaultGuards.LocalAdmin != nil {
			g.LocalAdmin = *leg.VaultGuards.LocalAdmin
		}
		if g != defGuards {
			curVault.Guards = &g
			needVaultSave = true
		}
	}
	if curVault.RevealBurnSeconds == nil && leg.RevealBurnSeconds != nil {
		sec := *leg.RevealBurnSeconds
		if sec != DefaultRevealBurnSeconds {
			if err := ValidateRevealBurnSeconds(sec); err != nil {
				warnings = append(warnings, fmt.Sprintf("旧 config.yaml 字段 security.reveal_burn_seconds 值非法，已跳过迁移（使用默认值 %ds）: %v", DefaultRevealBurnSeconds, err))
			} else {
				curVault.RevealBurnSeconds = &sec
				needVaultSave = true
			}
		}
	}
	if needVaultSave {
		if err := st.SaveVaultPolicyOverride(*curVault); err != nil {
			return warnings, fmt.Errorf("save migrated vault policy: %w", err)
		}
	}

	// 3. 迁移纳管探测防锁号上限至连接护栏策略
	curGuard, _, err := st.GetGuardPolicyOverride()
	if err != nil {
		return warnings, fmt.Errorf("read guard policy override during migration: %w", err)
	}
	defGuard := defaultGuardPolicy(cfg.Env)
	if (curGuard == nil || curGuard.MaxOnboardProbeAttempts == nil) && leg.MaxOnboardProbeAttempts != nil {
		attempts := *leg.MaxOnboardProbeAttempts
		if attempts != defGuard.MaxOnboardProbeAttempts {
			patch := protocol.GuardPolicyUpdateReq{MaxOnboardProbeAttempts: &attempts}
			if err := ValidateGuardPolicyUpdate(patch); err != nil {
				warnings = append(warnings, fmt.Sprintf("旧 config.yaml 字段 security.max_onboard_probe_attempts 值非法，已跳过迁移（使用默认值 %d）: %v", defGuard.MaxOnboardProbeAttempts, err))
			} else if err := st.SaveGuardPolicyOverride(patch); err != nil {
				return warnings, fmt.Errorf("save migrated guard policy: %w", err)
			}
		}
	}

	if err := st.SetMeta(store.MetaKeyConfigMigrationRuntimePoliciesV1, "done"); err != nil {
		return warnings, fmt.Errorf("mark legacy config migration done: %w", err)
	}
	return warnings, nil
}

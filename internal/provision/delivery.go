package provision

import (
	"encoding/json"
	"fmt"
	"strings"

	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

const (
	devHandoffTipHeading = "跳板机免密使用:"
	devHandoffFooter     = "==========================================================="
)

// RenderHandoff builds plain-text copy-ready handoff block(s) for a provisioned tenant:
//   - In prod (and non-test default):
//     1. SecurityText: ONLY business users (system name + OB 3-part username + password), NEVER admin or ops users.
//     2. DevText: business users (NO password, includes security workflow reminder) + readonly users (optional password) + interactive obx guide.
//   - In test:
//     1. SecurityText is empty (no handoff to security team).
//     2. DevText: business users WITH decrypted password directly + readonly users (optional password) + interactive obx guide, NEVER admin or ops users.
func RenderHandoff(st *store.Store, v *vault.Vault, rec *store.ProvisionJobRecord, includeROPass bool, env string) (*protocol.ProvisionHandoffResp, error) {
	if rec == nil {
		return nil, fmt.Errorf("provision job record is nil")
	}
	var plan protocol.ProvisionPlanResp
	_ = json.Unmarshal([]byte(rec.PlanJSON), &plan)

	tenant, cluster, err := st.GetTenantByKey(rec.ClusterName, rec.TenantName)
	if err != nil || tenant == nil || cluster == nil {
		return nil, fmt.Errorf("租户 %s 未在本地台账找到", tenantref.Format(rec.ClusterName, rec.TenantName))
	}
	accounts, err := st.ListAccountsByTenant(tenant.ID)
	if err != nil {
		return nil, err
	}

	sysAlias := rec.SystemAlias
	if sysAlias == "" {
		sysAlias = tenant.Alias
	}
	if sysAlias == "" {
		sysAlias = rec.TenantName
	}

	isTestEnv := env == config.EnvTest

	var secLines []string
	if !isTestEnv {
		secLines = append(secLines, "================ 【交付信息 · 给安全部门】 ================")
		secLines = append(secLines, fmt.Sprintf("系统名: %s", sysAlias))
	}

	var devBizLines []string
	var devROLines []string

	for _, acc := range accounts {
		threePart := ob.BuildOBProxyUser(acc.Username, rec.TenantName, rec.ClusterName)
		switch acc.RoleType {
		case "biz":
			pwd := "(未纳管)"
			if acc.CredentialStatus == "managed" && len(acc.PwdCiphertext) > 0 {
				pt, derr := v.Decrypt(acc.PwdCiphertext, acc.PwdNonce, vault.AccountAAD(rec.ClusterName, rec.TenantName, acc.Username))
				if derr == nil {
					pwd = string(pt)
					vault.ZeroBytes(pt)
				}
			}
			if isTestEnv {
				// Test env: deliver business password directly to developers/application owners
				devBizLines = append(devBizLines, fmt.Sprintf("  %-28s | 密码: %s", threePart, pwd))
			} else {
				// Prod env: security handoff includes ONLY business users with decrypted password
				secLines = append(secLines, fmt.Sprintf("%-28s %s", threePart, pwd))
				// Dev handoff NEVER includes business user password in prod
				devBizLines = append(devBizLines, fmt.Sprintf("  %s", threePart))
			}

		case "readonly":
			if includeROPass && acc.CredentialStatus == "managed" && len(acc.PwdCiphertext) > 0 {
				pt, derr := v.Decrypt(acc.PwdCiphertext, acc.PwdNonce, vault.AccountAAD(rec.ClusterName, rec.TenantName, acc.Username))
				if derr == nil {
					roPwd := string(pt)
					vault.ZeroBytes(pt)
					devROLines = append(devROLines, fmt.Sprintf("  %-28s | 密码: %s", threePart, roPwd))
					continue
				}
			}
			devROLines = append(devROLines, fmt.Sprintf("  %s", threePart))
		}
	}

	var devLines []string
	devLines = append(devLines, "================ 【交付信息 · 给研发人员】 ================")
	devLines = append(devLines, fmt.Sprintf("租户#集群: %s (%s)", tenantref.Format(rec.ClusterName, rec.TenantName), rec.CompatMode))
	devLines = append(devLines, fmt.Sprintf("接入地址 : %s:%d", cluster.OBProxyHost, cluster.OBProxyPort))
	if rec.CompatMode == "mysql" && len(plan.BizDatabases) > 0 {
		devLines = append(devLines, fmt.Sprintf("业务库   : %s", strings.Join(plan.BizDatabases, ", ")))
	}
	devLines = append(devLines, "")
	if isTestEnv {
		devLines = append(devLines, "业务用户:")
	} else {
		devLines = append(devLines, "业务用户 (密码请提交安全服务流程申请):")
	}
	if len(devBizLines) == 0 {
		devLines = append(devLines, "  (无)")
	} else {
		devLines = append(devLines, devBizLines...)
	}
	if len(devROLines) > 0 {
		devLines = append(devLines, "")
		devLines = append(devLines, "只读用户:")
		devLines = append(devLines, devROLines...)
	}
	devLines = append(devLines, "")
	devLines = append(devLines, formatInteractiveUsageTipBlock(rec.TenantName, env))
	devLines = append(devLines, devHandoffFooter)

	return &protocol.ProvisionHandoffResp{
		JobID:        rec.ID,
		ClusterName:  rec.ClusterName,
		TenantName:   rec.TenantName,
		SystemAlias:  sysAlias,
		SecurityText: strings.Join(secLines, "\n"),
		DevText:      strings.Join(devLines, "\n"),
	}, nil
}

func formatInteractiveUsageTipBlock(tenantName, env string) string {
	capabilities := "快速免密连库、运维快查与数据导出。"
	if env == config.EnvTest {
		capabilities = "快速免密连库、运维快查与数据导入导出。"
	}
	if strings.TrimSpace(tenantName) == "" {
		return fmt.Sprintf("%s\n  登录跳板机后直接输入 obx 进入交互工作台，支持按租户名搜索，%s", devHandoffTipHeading, capabilities)
	}
	return fmt.Sprintf("%s\n  登录跳板机后直接输入 obx 进入交互工作台，支持搜索「%s」%s", devHandoffTipHeading, tenantName, capabilities)
}

// FormatBatchInteractiveUsageTip returns a single summary usage tip block for batch provisioning handoffs.
func FormatBatchInteractiveUsageTip(env string) string {
	return formatInteractiveUsageTipBlock("", env)
}

// StripDevHandoffInteractiveTip removes the per-tenant interactive usage tip block from DevText
// so batch provisioning can display one consolidated tip at the end.
func StripDevHandoffInteractiveTip(devText string) string {
	marker := "\n\n" + devHandoffTipHeading + "\n"
	idx := strings.Index(devText, marker)
	if idx < 0 {
		return devText
	}
	tail := devText[idx+len(marker):]
	footerMarker := "\n" + devHandoffFooter
	if fIdx := strings.Index(tail, footerMarker); fIdx >= 0 {
		return devText[:idx] + tail[fIdx:]
	}
	return devText[:idx]
}

// JobRecordToInfo converts a persisted ProvisionJobRecord into the wire DTO.
func JobRecordToInfo(rec *store.ProvisionJobRecord) protocol.ProvisionJobInfo {
	return toJobInfo(rec, nil, nil)
}

package provision

import (
	"encoding/json"
	"fmt"
	"strings"

	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

// RenderHandoff builds two plain-text copy-ready handoff blocks for a provisioned tenant:
// 1. SecurityText: ONLY business users (system name + OB 3-part username + password), NEVER admin or ops users.
// 2. DevText: business users (NO password, includes security workflow reminder) + readonly users (optional password) + obx conn commands.
func RenderHandoff(st *store.Store, v *vault.Vault, rec *store.ProvisionJobRecord, includeROPass bool) (*protocol.ProvisionHandoffResp, error) {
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

	var secLines []string
	secLines = append(secLines, "================ 【交付信息 · 给安全部门】 ================")
	secLines = append(secLines, fmt.Sprintf("系统名: %s", sysAlias))

	var devBizLines []string
	var devROLines []string

	for _, acc := range accounts {
		threePart := ob.BuildOBProxyUser(acc.Username, rec.TenantName, rec.ClusterName)
		switch acc.RoleType {
		case "biz":
			// Security handoff includes ONLY business users with decrypted password
			pwd := "(未纳管)"
			if acc.CredentialStatus == "managed" && len(acc.PwdCiphertext) > 0 {
				pt, derr := v.Decrypt(acc.PwdCiphertext, acc.PwdNonce, vault.AccountAAD(rec.ClusterName, rec.TenantName, acc.Username))
				if derr == nil {
					pwd = string(pt)
					vault.ZeroBytes(pt)
				}
			}
			secLines = append(secLines, fmt.Sprintf("%-28s %s", threePart, pwd))
			// Dev handoff NEVER includes business user password
			devBizLines = append(devBizLines, fmt.Sprintf("  %-28s | 免密连库: obx conn %s -u %s", threePart, tenantref.ShellArg(rec.ClusterName, rec.TenantName), acc.Username))

		case "readonly":
			if includeROPass && acc.CredentialStatus == "managed" && len(acc.PwdCiphertext) > 0 {
				pt, derr := v.Decrypt(acc.PwdCiphertext, acc.PwdNonce, vault.AccountAAD(rec.ClusterName, rec.TenantName, acc.Username))
				if derr == nil {
					roPwd := string(pt)
					vault.ZeroBytes(pt)
					devROLines = append(devROLines, fmt.Sprintf("  %-28s | 密码: %s | 免密连库: obx conn %s -u %s", threePart, roPwd, tenantref.ShellArg(rec.ClusterName, rec.TenantName), acc.Username))
					continue
				}
			}
			devROLines = append(devROLines, fmt.Sprintf("  %-28s | 免密连库: obx conn %s -u %s", threePart, tenantref.ShellArg(rec.ClusterName, rec.TenantName), acc.Username))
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
	devLines = append(devLines, "业务用户 (密码请提交安全服务流程申请):")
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
	devLines = append(devLines, "===========================================================")

	return &protocol.ProvisionHandoffResp{
		JobID:        rec.ID,
		ClusterName:  rec.ClusterName,
		TenantName:   rec.TenantName,
		SystemAlias:  sysAlias,
		SecurityText: strings.Join(secLines, "\n"),
		DevText:      strings.Join(devLines, "\n"),
	}, nil
}

// JobRecordToInfo converts a persisted ProvisionJobRecord into the wire DTO.
func JobRecordToInfo(rec *store.ProvisionJobRecord) protocol.ProvisionJobInfo {
	return toJobInfo(rec, nil, nil)
}

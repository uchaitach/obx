package provision

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/vault"
)

var trackedGlobalVars = []string{
	"time_zone",
	"ob_query_timeout",
	"ob_trx_timeout",
	"ob_trx_idle_timeout",
	"wait_timeout",
	"max_connections",
	"parallel_servers_target",
	"nls_date_format",
	"nls_timestamp_format",
}

var trackedTenantParams = []string{
	"enable_sql_audit",
	"undo_retention",
	"default_progressive_merge_num",
	"ob_enable_batched_multi_statement",
	"open_cursors",
}

// CaptureBaselineFromTenant reads key tenant parameters and global variables from an existing managed tenant
// and stores them as a reusable database baseline profile.
func CaptureBaselineFromTenant(ctx context.Context, st *store.Store, v *vault.Vault, req protocol.BaselineCaptureReq) (*protocol.BaselineProfileInfo, error) {
	if strings.TrimSpace(req.ClusterName) == "" || strings.TrimSpace(req.TenantName) == "" || strings.TrimSpace(req.ProfileName) == "" {
		return nil, fmt.Errorf("cluster_name, tenant_name and profile_name are required")
	}
	workload := strings.ToLower(strings.TrimSpace(req.WorkloadType))
	if workload != "tp" && workload != "ap" {
		workload = "tp"
	}

	tenant, cluster, err := st.GetTenantByKey(req.ClusterName, req.TenantName)
	if err != nil || tenant == nil || cluster == nil {
		return nil, fmt.Errorf("租户 %s/%s 未纳管", req.ClusterName, req.TenantName)
	}
	accounts, err := st.ListAccountsByTenant(tenant.ID)
	if err != nil {
		return nil, err
	}
	var adminAcc *store.AccountRecord
	for i := range accounts {
		if accounts[i].RoleType == "admin" && accounts[i].CredentialStatus == "managed" && len(accounts[i].PwdCiphertext) > 0 {
			adminAcc = &accounts[i]
			break
		}
	}
	if adminAcc == nil {
		return nil, fmt.Errorf("租户 %s/%s 缺少已纳管管理员账号，无法抓取基线", req.ClusterName, req.TenantName)
	}
	pt, err := v.Decrypt(adminAcc.PwdCiphertext, adminAcc.PwdNonce, vault.AccountAAD(cluster.ClusterName, tenant.TenantName, adminAcc.Username))
	if err != nil {
		return nil, err
	}
	adminPwd := string(pt)
	vault.ZeroBytes(pt)

	db, err := ob.OpenDB(ctx, cluster.OBProxyHost, cluster.OBProxyPort, adminAcc.Username, tenant.TenantName, cluster.ClusterName, adminPwd, "")
	if err != nil {
		return nil, fmt.Errorf("连接标杆租户失败: %w", err)
	}
	defer db.Close()

	items := captureItemsFromDB(ctx, db)
	ver := strings.TrimSpace(req.OBVersion)
	if ver == "" {
		ver = extractMM(cluster.OBVersion)
	}
	desc := strings.TrimSpace(req.Description)
	if desc == "" {
		desc = fmt.Sprintf("从现网标杆租户 %s/%s 抓取", cluster.ClusterName, tenant.TenantName)
	}

	return st.UpsertBaselineProfile(protocol.BaselineProfileInfo{
		Name:         strings.TrimSpace(req.ProfileName),
		Scope:        "tenant",
		OBVersion:    ver,
		CompatMode:   tenant.CompatMode,
		WorkloadType: workload,
		OCPLoadType:  strings.ToUpper(strings.TrimSpace(req.OCPLoadType)),
		Description:  desc,
		Items:        items,
	})
}

func captureItemsFromDB(ctx context.Context, db *sql.DB) []protocol.BaselineItemInfo {
	var items []protocol.BaselineItemInfo

	// Query global variables (best effort per variable)
	for _, gv := range trackedGlobalVars {
		var name, val string
		if err := db.QueryRowContext(ctx, fmt.Sprintf("SHOW GLOBAL VARIABLES LIKE '%s'", gv)).Scan(&name, &val); err == nil && val != "" {
			items = append(items, protocol.BaselineItemInfo{
				ItemKind: "global_var", ParamName: gv, ParamValue: val,
			})
		}
	}
	// Query tenant parameters
	for _, tp := range trackedTenantParams {
		var val string
		if err := db.QueryRowContext(ctx, fmt.Sprintf("SELECT VALUE FROM oceanbase.GV$OB_PARAMETERS WHERE NAME = '%s' LIMIT 1", tp)).Scan(&val); err == nil && val != "" {
			items = append(items, protocol.BaselineItemInfo{
				ItemKind: "tenant_param", ParamName: tp, ParamValue: val,
			})
		}
	}
	return items
}

func extractMM(ver string) string {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	parts := strings.Split(v, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return v
}

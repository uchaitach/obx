package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"obtool/internal/protocol"
)

// seedProvisionDefaults populates built-in role templates and baseline profiles once on first boot.
func (s *Store) seedProvisionDefaults() error {
	if _, ok, err := s.GetMeta(metaKeySeedRoleTemplatesV1); err != nil {
		return err
	} else if !ok {
		var roleCnt int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM role_templates`).Scan(&roleCnt); err != nil {
			return err
		}
		if roleCnt == 0 {
			for _, rt := range defaultRoleTemplates() {
				if err := s.UpsertRoleTemplate(rt); err != nil {
					return fmt.Errorf("seed role template %s: %w", rt.RoleKey, err)
				}
			}
		}
		if err := s.SetMeta(metaKeySeedRoleTemplatesV1, "done"); err != nil {
			return err
		}
	}

	if _, ok, err := s.GetMeta(metaKeySeedBaselinesV1); err != nil {
		return err
	} else if !ok {
		var baseCnt int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM baseline_profiles`).Scan(&baseCnt); err != nil {
			return err
		}
		if baseCnt == 0 {
			for _, bp := range defaultBaselineProfiles() {
				if _, err := s.UpsertBaselineProfile(bp); err != nil {
					return fmt.Errorf("seed baseline %s: %w", bp.Name, err)
				}
			}
		}
		if err := s.SetMeta(metaKeySeedBaselinesV1, "done"); err != nil {
			return err
		}
	}

	if _, ok, err := s.GetMeta(metaKeyMigrationOracleSQLAuditV1); err != nil {
		return err
	} else if !ok {
		if err := s.migrateOracleAndSQLAuditV1(); err != nil {
			return fmt.Errorf("migrate oracle & sql_audit v1: %w", err)
		}
		if err := s.SetMeta(metaKeyMigrationOracleSQLAuditV1, "done"); err != nil {
			return err
		}
	}
	return nil
}

// migrateOracleAndSQLAuditV1 一次性修正存量租户基线误配的 tenant_param/enable_sql_audit 与旧 Oracle 角色模板中的非法 "SYS".* 授权。
func (s *Store) migrateOracleAndSQLAuditV1() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	type badAuditRow struct {
		id        int64
		profileID int64
	}
	var badRows []badAuditRow
	r1, err := tx.Query(`
		SELECT bi.id, bi.profile_id
		FROM baseline_items bi
		JOIN baseline_profiles bp ON bp.id = bi.profile_id
		WHERE bp.scope = 'tenant'
		  AND bi.item_kind = 'tenant_param'
		  AND lower(bi.param_name) = 'enable_sql_audit'`)
	if err != nil {
		return err
	}
	for r1.Next() {
		var item badAuditRow
		if err := r1.Scan(&item.id, &item.profileID); err != nil {
			_ = r1.Close()
			return err
		}
		badRows = append(badRows, item)
	}
	_ = r1.Close()
	if err := r1.Err(); err != nil {
		return err
	}

	for _, br := range badRows {
		var exists int
		if err := tx.QueryRow(`
			SELECT COUNT(*) FROM baseline_items
			WHERE profile_id = ? AND item_kind = 'global_var' AND lower(param_name) = 'ob_enable_sql_audit'`,
			br.profileID).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			if _, err := tx.Exec(`DELETE FROM baseline_items WHERE id = ?`, br.id); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`
				UPDATE baseline_items
				SET item_kind = 'global_var',
				    param_name = 'ob_enable_sql_audit',
				    comment = CASE WHEN comment = '开启 SQL 审计' THEN '开启租户 SQL 审计' ELSE comment END
				WHERE id = ?`, br.id); err != nil {
				return err
			}
		}
	}

	type roleRow struct {
		roleKey    string
		oracleJSON string
	}
	var roleRows []roleRow
	r2, err := tx.Query(`SELECT role_key, oracle_spec_json FROM role_templates`)
	if err != nil {
		return err
	}
	for r2.Next() {
		var rr roleRow
		if err := r2.Scan(&rr.roleKey, &rr.oracleJSON); err != nil {
			_ = r2.Close()
			return err
		}
		roleRows = append(roleRows, rr)
	}
	_ = r2.Close()
	if err := r2.Err(); err != nil {
		return err
	}

	for _, rr := range roleRows {
		var spec protocol.RoleDialectSpec
		if err := json.Unmarshal([]byte(rr.oracleJSON), &spec); err != nil {
			continue
		}
		changed := false
		if len(spec.ExtraGrants) > 0 {
			kept := make([]string, 0, len(spec.ExtraGrants))
			for _, eg := range spec.ExtraGrants {
				upper := strings.ToUpper(eg)
				if strings.Contains(upper, `"SYS".*`) || strings.Contains(upper, `SYS.*`) {
					changed = true
					continue
				}
				kept = append(kept, eg)
			}
			if changed {
				spec.ExtraGrants = kept
			}
		}
		if (rr.roleKey == "sync" || rr.roleKey == "archive") && len(spec.SystemPrivileges) > 0 {
			hasDict := false
			for _, p := range spec.SystemPrivileges {
				if strings.EqualFold(strings.TrimSpace(p), "SELECT ANY DICTIONARY") {
					hasDict = true
					break
				}
			}
			if !hasDict {
				spec.SystemPrivileges = append(spec.SystemPrivileges, "SELECT ANY DICTIONARY")
				changed = true
			}
		}
		if changed {
			updatedJSON, err := json.Marshal(spec)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE role_templates SET oracle_spec_json = ?, updated_at = CURRENT_TIMESTAMP WHERE role_key = ?`, string(updatedJSON), rr.roleKey); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

func defaultRoleTemplates() []protocol.RoleTemplateInfo {
	return []protocol.RoleTemplateInfo{
		{
			RoleKey:          "admin",
			DisplayName:      "租户管理员 (root / SYS)",
			EnabledDefault:   true,
			UsernamePattern:  "root",
			PasswordStrategy: "random",
			PasswordPreset:   "admin_default",
			Description:      "租户内置超级管理员，支持绑定按类预存固定密码 (admin_default) 或自动生成强随机密码",
		},
		{
			RoleKey:          "readonly",
			DisplayName:      "标准只读账号",
			EnabledDefault:   true,
			UsernamePattern:  "ro_{tenant}",
			PasswordStrategy: "random",
			PasswordPreset:   "readonly_default",
			MySQLSpec: protocol.RoleDialectSpec{
				GlobalPrivileges: []string{"SELECT", "SHOW VIEW", "PROCESS"},
				ExtraGrants:      []string{"GRANT SELECT ON oceanbase.* TO '{user}'@'%'"},
			},
			OracleSpec: protocol.RoleDialectSpec{
				SystemPrivileges: []string{"CONNECT", "SELECT ANY TABLE", "SELECT ANY DICTIONARY"},
			},
			Description: "日常查询与数据导出只读账号（支持固定名或占位符，支持绑定预存密码）",
		},
		{
			RoleKey:          "sync",
			DisplayName:      "数据同步账号 (OMS/DRC)",
			EnabledDefault:   true,
			UsernamePattern:  "sync_{tenant}",
			PasswordStrategy: "random",
			PasswordPreset:   "sync_default",
			MySQLSpec: protocol.RoleDialectSpec{
				DBPrivileges:     []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "INDEX"},
				GlobalPrivileges: []string{"REPLICATION SLAVE", "REPLICATION CLIENT"},
				ExtraGrants:      []string{"GRANT SELECT ON oceanbase.* TO '{user}'@'%'"},
			},
			OracleSpec: protocol.RoleDialectSpec{
				SystemPrivileges: []string{"CONNECT", "SELECT ANY TABLE", "INSERT ANY TABLE", "UPDATE ANY TABLE", "DELETE ANY TABLE", "SELECT ANY DICTIONARY"},
			},
			Description: "OMS / 数据同步链路专用账号",
		},
		{
			RoleKey:          "monitor",
			DisplayName:      "监控巡检账号",
			EnabledDefault:   true,
			UsernamePattern:  "mon_{tenant}",
			PasswordStrategy: "random",
			PasswordPreset:   "monitor_default",
			MySQLSpec: protocol.RoleDialectSpec{
				GlobalPrivileges: []string{"PROCESS", "SELECT"},
				ExtraGrants:      []string{"GRANT SELECT ON oceanbase.* TO '{user}'@'%'"},
			},
			OracleSpec: protocol.RoleDialectSpec{
				SystemPrivileges: []string{"CONNECT", "SELECT ANY DICTIONARY"},
			},
			Description: "监控采集与日常巡检专用账号",
		},
		{
			RoleKey:          "archive",
			DisplayName:      "历史归档清理账号",
			EnabledDefault:   false,
			UsernamePattern:  "arch_{tenant}",
			PasswordStrategy: "random",
			PasswordPreset:   "archive_default",
			MySQLSpec: protocol.RoleDialectSpec{
				DBPrivileges: []string{"SELECT", "DELETE"},
				ExtraGrants:  []string{"GRANT SELECT ON oceanbase.* TO '{user}'@'%'"},
			},
			OracleSpec: protocol.RoleDialectSpec{
				SystemPrivileges: []string{"CONNECT", "SELECT ANY TABLE", "DELETE ANY TABLE", "SELECT ANY DICTIONARY"},
			},
			Description: "历史数据归档与清理专用账号（默认不勾选，按需启用）",
		},
	}
}

func defaultBaselineProfiles() []protocol.BaselineProfileInfo {
	oltpMySQLParams := []protocol.BaselineItemInfo{
		{ItemKind: "global_var", ParamName: "ob_enable_sql_audit", ParamValue: "true", Comment: "开启租户 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "tenant_param", ParamName: "default_progressive_merge_num", ParamValue: "0", Comment: "关闭渐进合并"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "10000000", Comment: "OLTP 查询超时 10s"},
		{ItemKind: "global_var", ParamName: "ob_trx_timeout", ParamValue: "86400000000", Comment: "事务超时 24h"},
		{ItemKind: "global_var", ParamName: "ob_trx_idle_timeout", ParamValue: "86400000000", Comment: "空闲事务超时"},
		{ItemKind: "global_var", ParamName: "wait_timeout", ParamValue: "28800", Comment: "连接空闲超时 8h"},
	}
	htapMySQLParams := []protocol.BaselineItemInfo{
		{ItemKind: "global_var", ParamName: "ob_enable_sql_audit", ParamValue: "true", Comment: "开启租户 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "300000000", Comment: "HTAP 混合查询超时 5m"},
		{ItemKind: "global_var", ParamName: "ob_trx_timeout", ParamValue: "86400000000", Comment: "事务超时 24h"},
		{ItemKind: "global_var", ParamName: "parallel_servers_target", ParamValue: "32", Comment: "HTAP 并行执行线程目标"},
	}
	olapMySQLParams := []protocol.BaselineItemInfo{
		{ItemKind: "global_var", ParamName: "ob_enable_sql_audit", ParamValue: "true", Comment: "开启租户 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "3600000000", Comment: "OLAP 复杂查询超时 1h"},
		{ItemKind: "global_var", ParamName: "ob_trx_timeout", ParamValue: "86400000000", Comment: "事务超时 24h"},
		{ItemKind: "global_var", ParamName: "parallel_servers_target", ParamValue: "64", Comment: "OLAP 并行执行线程目标"},
	}
	oltpOracleParams := []protocol.BaselineItemInfo{
		{ItemKind: "global_var", ParamName: "ob_enable_sql_audit", ParamValue: "true", Comment: "开启租户 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "10000000", Comment: "OLTP 查询超时 10s"},
		{ItemKind: "global_var", ParamName: "nls_date_format", ParamValue: "YYYY-MM-DD HH24:MI:SS", Comment: "Oracle 默认日期格式"},
		{ItemKind: "global_var", ParamName: "nls_timestamp_format", ParamValue: "YYYY-MM-DD HH24:MI:SS.FF6", Comment: "Oracle 默认时间戳格式"},
	}
	htapOracleParams := []protocol.BaselineItemInfo{
		{ItemKind: "global_var", ParamName: "ob_enable_sql_audit", ParamValue: "true", Comment: "开启租户 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "300000000", Comment: "HTAP 混合查询超时 5m"},
		{ItemKind: "global_var", ParamName: "nls_date_format", ParamValue: "YYYY-MM-DD HH24:MI:SS", Comment: "Oracle 默认日期格式"},
		{ItemKind: "global_var", ParamName: "parallel_servers_target", ParamValue: "32", Comment: "HTAP 并行执行线程目标"},
	}
	olapOracleParams := []protocol.BaselineItemInfo{
		{ItemKind: "global_var", ParamName: "ob_enable_sql_audit", ParamValue: "true", Comment: "开启租户 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "3600000000", Comment: "OLAP 复杂查询超时 1h"},
		{ItemKind: "global_var", ParamName: "nls_date_format", ParamValue: "YYYY-MM-DD HH24:MI:SS", Comment: "Oracle 默认日期格式"},
		{ItemKind: "global_var", ParamName: "parallel_servers_target", ParamValue: "64", Comment: "OLAP 并行执行线程目标"},
	}
	clusterCommon := []protocol.BaselineItemInfo{
		{ItemKind: "cluster_param", ParamName: "enable_sql_audit", ParamValue: "true", Comment: "开启集群 SQL 审计"},
		{ItemKind: "cluster_param", ParamName: "enable_syslog_recycle", ParamValue: "true", Comment: "开启日志自动回收"},
		{ItemKind: "cluster_param", ParamName: "max_syslog_file_count", ParamValue: "100", Comment: "单类日志保留上限"},
		{ItemKind: "cluster_param", ParamName: "syslog_level", ParamValue: "WDIAG", Comment: "生产推荐日志级别"},
	}

	var out []protocol.BaselineProfileInfo
	// 1. 集群基线：所有版本每个版本 1 套
	for _, ver := range []string{"4.2", "4.3", "4.4"} {
		out = append(out, protocol.BaselineProfileInfo{
			Name:        fmt.Sprintf("ob%s-cluster", ver),
			Scope:       "cluster",
			OBVersion:   ver,
			IsDefault:   true,
			Description: fmt.Sprintf("OB %s 集群参数标准基线（用于集群参数巡检与对齐）", ver),
			Items:       clusterCommon,
		})
	}
	// 2. OB < 4.4 租户基线：每个版本 × 兼容模式各 1 套（不拆负载场景）
	for _, ver := range []string{"4.2", "4.3"} {
		loadType := ""
		if ver >= "4.3" {
			loadType = "EXPRESS_OLTP"
		}
		out = append(out,
			protocol.BaselineProfileInfo{
				Name:        fmt.Sprintf("ob%s-mysql", ver),
				Scope:       "tenant",
				OBVersion:   ver,
				CompatMode:  "mysql",
				OCPLoadType: loadType,
				IsDefault:   true,
				Description: fmt.Sprintf("OB %s MySQL 模式标准租户基线", ver),
				Items:       oltpMySQLParams,
			},
			protocol.BaselineProfileInfo{
				Name:        fmt.Sprintf("ob%s-oracle", ver),
				Scope:       "tenant",
				OBVersion:   ver,
				CompatMode:  "oracle",
				OCPLoadType: loadType,
				IsDefault:   true,
				Description: fmt.Sprintf("OB %s Oracle 模式标准租户基线", ver),
				Items:       oltpOracleParams,
			},
		)
	}
	// 3. OB >= 4.4 租户基线：每个兼容模式按 OLTP / HTAP / OLAP 各 1 套
	out = append(out,
		protocol.BaselineProfileInfo{
			Name: "ob4.4-mysql-oltp", Scope: "tenant", OBVersion: "4.4", CompatMode: "mysql", WorkloadType: "oltp",
			OCPLoadType: "EXPRESS_OLTP", IsDefault: true, Description: "OB 4.4 MySQL 模式 OLTP 交易场景租户基线", Items: oltpMySQLParams,
		},
		protocol.BaselineProfileInfo{
			Name: "ob4.4-mysql-htap", Scope: "tenant", OBVersion: "4.4", CompatMode: "mysql", WorkloadType: "htap",
			OCPLoadType: "HTAP", IsDefault: true, Description: "OB 4.4 MySQL 模式 HTAP 混合场景租户基线", Items: htapMySQLParams,
		},
		protocol.BaselineProfileInfo{
			Name: "ob4.4-mysql-olap", Scope: "tenant", OBVersion: "4.4", CompatMode: "mysql", WorkloadType: "olap",
			OCPLoadType: "OLAP", IsDefault: true, Description: "OB 4.4 MySQL 模式 OLAP 分析场景租户基线", Items: olapMySQLParams,
		},
		protocol.BaselineProfileInfo{
			Name: "ob4.4-oracle-oltp", Scope: "tenant", OBVersion: "4.4", CompatMode: "oracle", WorkloadType: "oltp",
			OCPLoadType: "EXPRESS_OLTP", IsDefault: true, Description: "OB 4.4 Oracle 模式 OLTP 交易场景租户基线", Items: oltpOracleParams,
		},
		protocol.BaselineProfileInfo{
			Name: "ob4.4-oracle-htap", Scope: "tenant", OBVersion: "4.4", CompatMode: "oracle", WorkloadType: "htap",
			OCPLoadType: "HTAP", IsDefault: true, Description: "OB 4.4 Oracle 模式 HTAP 混合场景租户基线", Items: htapOracleParams,
		},
		protocol.BaselineProfileInfo{
			Name: "ob4.4-oracle-olap", Scope: "tenant", OBVersion: "4.4", CompatMode: "oracle", WorkloadType: "olap",
			OCPLoadType: "OLAP", IsDefault: true, Description: "OB 4.4 Oracle 模式 OLAP 分析场景租户基线", Items: olapOracleParams,
		},
	)
	return out
}

// --- Role Templates DAO ---

func (s *Store) UpsertRoleTemplate(rt protocol.RoleTemplateInfo) error {
	if strings.TrimSpace(rt.RoleKey) == "" {
		return fmt.Errorf("role_key is required")
	}
	if rt.PasswordStrategy == "" {
		rt.PasswordStrategy = "random"
	}
	switch rt.PasswordStrategy {
	case "vault_preset", "random", "prompt":
	default:
		return fmt.Errorf("invalid password_strategy %q", rt.PasswordStrategy)
	}
	mysqlJSON, err := json.Marshal(rt.MySQLSpec)
	if err != nil {
		return err
	}
	oracleJSON, err := json.Marshal(rt.OracleSpec)
	if err != nil {
		return err
	}
	enabled := 0
	if rt.EnabledDefault {
		enabled = 1
	}
	_, err = s.db.Exec(`
		INSERT INTO role_templates (
			role_key, display_name, enabled_default, username_pattern,
			password_strategy, password_preset, mysql_spec_json, oracle_spec_json, description, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(role_key) DO UPDATE SET
			display_name = excluded.display_name,
			enabled_default = excluded.enabled_default,
			username_pattern = excluded.username_pattern,
			password_strategy = excluded.password_strategy,
			password_preset = excluded.password_preset,
			mysql_spec_json = excluded.mysql_spec_json,
			oracle_spec_json = excluded.oracle_spec_json,
			description = excluded.description,
			updated_at = CURRENT_TIMESTAMP
	`, rt.RoleKey, rt.DisplayName, enabled, rt.UsernamePattern,
		rt.PasswordStrategy, rt.PasswordPreset, string(mysqlJSON), string(oracleJSON), rt.Description)
	return err
}

func (s *Store) ListRoleTemplates() ([]protocol.RoleTemplateInfo, error) {
	rows, err := s.db.Query(`
		SELECT role_key, display_name, enabled_default, username_pattern,
		       password_strategy, password_preset, mysql_spec_json, oracle_spec_json, description, updated_at
		FROM role_templates
		ORDER BY CASE role_key
			WHEN 'admin' THEN 1
			WHEN 'readonly' THEN 2
			WHEN 'sync' THEN 3
			WHEN 'monitor' THEN 4
			WHEN 'archive' THEN 5
			ELSE 9
		END, role_key
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.RoleTemplateInfo
	for rows.Next() {
		var rt protocol.RoleTemplateInfo
		var en int
		var mJSON, oJSON string
		if err := rows.Scan(
			&rt.RoleKey, &rt.DisplayName, &en, &rt.UsernamePattern,
			&rt.PasswordStrategy, &rt.PasswordPreset, &mJSON, &oJSON, &rt.Description, &rt.UpdatedAt,
		); err != nil {
			return nil, err
		}
		rt.EnabledDefault = en == 1
		_ = json.Unmarshal([]byte(mJSON), &rt.MySQLSpec)
		_ = json.Unmarshal([]byte(oJSON), &rt.OracleSpec)
		out = append(out, rt)
	}
	return out, rows.Err()
}

func (s *Store) GetRoleTemplate(roleKey string) (*protocol.RoleTemplateInfo, error) {
	var rt protocol.RoleTemplateInfo
	var en int
	var mJSON, oJSON string
	err := s.db.QueryRow(`
		SELECT role_key, display_name, enabled_default, username_pattern,
		       password_strategy, password_preset, mysql_spec_json, oracle_spec_json, description, updated_at
		FROM role_templates WHERE role_key = ?
	`, roleKey).Scan(
		&rt.RoleKey, &rt.DisplayName, &en, &rt.UsernamePattern,
		&rt.PasswordStrategy, &rt.PasswordPreset, &mJSON, &oJSON, &rt.Description, &rt.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rt.EnabledDefault = en == 1
	_ = json.Unmarshal([]byte(mJSON), &rt.MySQLSpec)
	_ = json.Unmarshal([]byte(oJSON), &rt.OracleSpec)
	return &rt, nil
}

// --- Baseline Profiles & Items DAO ---

// DefaultOCPLoadType 根据 OB 版本与负载场景推导默认的 OCP 建租户 loadType（OB < 4.2.5.0 返回空）。
func DefaultOCPLoadType(obVersion, workloadType string) string {
	if !isVersionAtLeast425(obVersion) {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(workloadType)) {
	case "olap":
		return "OLAP"
	case "htap":
		return "HTAP"
	default:
		return "EXPRESS_OLTP"
	}
}

// ValidateAndNormalizeBaselineProfile 校验并标准化基线元数据与条目归属。
func ValidateAndNormalizeBaselineProfile(bp *protocol.BaselineProfileInfo) error {
	bp.Name = strings.TrimSpace(bp.Name)
	bp.OBVersion = extractMajorMinor(strings.TrimSpace(bp.OBVersion))
	if bp.Name == "" || bp.OBVersion == "" {
		return fmt.Errorf("基线名称与 OB 版本不能为空")
	}
	bp.Scope = strings.ToLower(strings.TrimSpace(bp.Scope))
	if bp.Scope == "" {
		bp.Scope = "tenant"
	}
	if bp.Scope != "cluster" && bp.Scope != "tenant" {
		return fmt.Errorf("基线作用域 %q 不合法（必须为 cluster 或 tenant）", bp.Scope)
	}
	bp.CompatMode = strings.ToLower(strings.TrimSpace(bp.CompatMode))
	if bp.CompatMode == "common" {
		bp.CompatMode = ""
	}
	bp.WorkloadType = strings.ToLower(strings.TrimSpace(bp.WorkloadType))
	if bp.WorkloadType == "common" {
		bp.WorkloadType = ""
	}

	if bp.Scope == "cluster" {
		if bp.CompatMode != "" {
			return fmt.Errorf("集群基线 %q 不支持设置 compat_mode (%q)，请留空", bp.Name, bp.CompatMode)
		}
		if bp.WorkloadType != "" {
			return fmt.Errorf("集群基线 %q 不支持设置 workload_type (%q)，请留空", bp.Name, bp.WorkloadType)
		}
		bp.OCPLoadType = ""
	} else {
		if bp.CompatMode != "mysql" && bp.CompatMode != "oracle" {
			return fmt.Errorf("租户基线 %q 的 compat_mode (%q) 必须为 mysql 或 oracle", bp.Name, bp.CompatMode)
		}
		if IsVersionAtLeast44(bp.OBVersion) {
			switch bp.WorkloadType {
			case "oltp", "htap", "olap":
			default:
				return fmt.Errorf("OB %s (>= 4.4) 租户基线 %q 的 workload_type 必须为 oltp、htap 或 olap", bp.OBVersion, bp.Name)
			}
		} else if bp.WorkloadType != "" {
			return fmt.Errorf("OB %s (< 4.4) 租户基线 %q 不区分负载场景，workload_type 请留空", bp.OBVersion, bp.Name)
		}
		if !isVersionAtLeast43(bp.OBVersion) {
			bp.OCPLoadType = ""
		} else {
			bp.OCPLoadType = strings.ToUpper(strings.TrimSpace(bp.OCPLoadType))
		}
	}

	var normItems []protocol.BaselineItemInfo
	for _, it := range bp.Items {
		pname := StripParamNameQuotes(it.ParamName)
		if pname == "" {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(it.ItemKind))
		if kind == "" {
			if bp.Scope == "cluster" {
				kind = "cluster_param"
			} else {
				kind = "tenant_param"
			}
		}
		if bp.Scope == "cluster" && kind != "cluster_param" {
			return fmt.Errorf("集群基线 %q 不允许条目类型 %q（仅支持 cluster_param）", bp.Name, kind)
		}
		if bp.Scope == "tenant" && kind != "tenant_param" && kind != "global_var" {
			return fmt.Errorf("租户基线 %q 不允许条目类型 %q（仅支持 tenant_param 或 global_var）", bp.Name, kind)
		}
		normItems = append(normItems, protocol.BaselineItemInfo{
			ItemKind:   kind,
			ParamName:  pname,
			ParamValue: strings.TrimSpace(it.ParamValue),
			Comment:    strings.TrimSpace(it.Comment),
		})
	}
	bp.Items = normItems
	return nil
}

// StripParamNameQuotes 剥离参数名外层成对的双引号、单引号或反引号，统一存为干净裸名。
func StripParamNameQuotes(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') ||
			(s[0] == '\'' && s[len(s)-1] == '\'') ||
			(s[0] == '`' && s[len(s)-1] == '`') {
			return strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	return s
}

func (s *Store) UpsertBaselineProfile(bp protocol.BaselineProfileInfo) (*protocol.BaselineProfileInfo, error) {
	if err := ValidateAndNormalizeBaselineProfile(&bp); err != nil {
		return nil, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	defInt := 0
	if bp.IsDefault {
		defInt = 1
		if _, err := tx.Exec(`
			UPDATE baseline_profiles SET is_default = 0
			WHERE scope = ? AND ob_version = ? AND compat_mode = ? AND workload_type = ?
		`, bp.Scope, bp.OBVersion, bp.CompatMode, bp.WorkloadType); err != nil {
			return nil, err
		}
	}

	_, err = tx.Exec(`
		INSERT INTO baseline_profiles (
			name, scope, ob_version, compat_mode, workload_type, ocp_load_type, is_default, description, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(name) DO UPDATE SET
			scope = excluded.scope,
			ob_version = excluded.ob_version,
			compat_mode = excluded.compat_mode,
			workload_type = excluded.workload_type,
			ocp_load_type = excluded.ocp_load_type,
			is_default = excluded.is_default,
			description = excluded.description,
			updated_at = CURRENT_TIMESTAMP
	`, bp.Name, bp.Scope, bp.OBVersion, bp.CompatMode, bp.WorkloadType, bp.OCPLoadType, defInt, bp.Description)
	if err != nil {
		return nil, err
	}

	var profileID int64
	if err := tx.QueryRow(`SELECT id FROM baseline_profiles WHERE name = ?`, bp.Name).Scan(&profileID); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(`DELETE FROM baseline_items WHERE profile_id = ?`, profileID); err != nil {
		return nil, err
	}
	for _, it := range bp.Items {
		if _, err := tx.Exec(`
			INSERT INTO baseline_items (profile_id, item_kind, param_name, param_value, comment)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(profile_id, item_kind, param_name) DO UPDATE SET
				param_value = excluded.param_value,
				comment = excluded.comment
		`, profileID, it.ItemKind, it.ParamName, it.ParamValue, it.Comment); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetBaselineProfileByName(bp.Name)
}

// BatchImportBaselines 批量导入一组基线（支持 merge 增量合并与 replace 整套替换，及 dryRun 预览）。
func (s *Store) BatchImportBaselines(profiles []protocol.BaselineProfileInfo, mode string, dryRun bool) (*protocol.BaselineImportResp, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "replace" {
		return nil, fmt.Errorf("导入模式 %q 不合法（仅支持 merge 或 replace）", mode)
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("待导入基线列表为空")
	}

	seenNames := make(map[string]bool, len(profiles))
	normProfiles := make([]protocol.BaselineProfileInfo, 0, len(profiles))
	for i := range profiles {
		bp := profiles[i]
		if err := ValidateAndNormalizeBaselineProfile(&bp); err != nil {
			return nil, err
		}
		if seenNames[bp.Name] {
			return nil, fmt.Errorf("导入批次中存在重复基线名 %q", bp.Name)
		}
		seenNames[bp.Name] = true
		normProfiles = append(normProfiles, bp)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	resp := &protocol.BaselineImportResp{
		Mode:   mode,
		DryRun: dryRun,
	}

	for _, bp := range normProfiles {
		var existingID int64
		var existingLoadType, existingDesc string
		var existingDef int
		err := tx.QueryRow(`
			SELECT id, ocp_load_type, description, is_default
			FROM baseline_profiles WHERE name = ?
		`, bp.Name).Scan(&existingID, &existingLoadType, &existingDesc, &existingDef)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		exists := !errors.Is(err, sql.ErrNoRows)

		existingItems := make(map[string]protocol.BaselineItemInfo)
		if exists {
			rows, err := tx.Query(`SELECT item_kind, param_name, param_value, comment FROM baseline_items WHERE profile_id = ?`, existingID)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var it protocol.BaselineItemInfo
				if err := rows.Scan(&it.ItemKind, &it.ParamName, &it.ParamValue, &it.Comment); err != nil {
					_ = rows.Close()
					return nil, err
				}
				existingItems[it.ItemKind+"|"+strings.ToLower(it.ParamName)] = it
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return nil, err
			}
			_ = rows.Close()
		}

		preview := protocol.BaselineImportProfilePreview{
			Name:         bp.Name,
			Scope:        bp.Scope,
			OBVersion:    bp.OBVersion,
			CompatMode:   bp.CompatMode,
			WorkloadType: bp.WorkloadType,
			Action:       "create",
		}
		if exists {
			preview.Action = "update"
			resp.ProfilesUpdated++
		} else {
			resp.ProfilesCreated++
		}

		incomingKeys := make(map[string]bool, len(bp.Items))
		for _, it := range bp.Items {
			k := it.ItemKind + "|" + strings.ToLower(it.ParamName)
			incomingKeys[k] = true
			if _, ok := existingItems[k]; ok {
				preview.ItemsUpdated++
			} else {
				preview.ItemsAdded++
			}
		}
		for k := range existingItems {
			if !incomingKeys[k] {
				if mode == "replace" {
					preview.ItemsRemoved++
				} else {
					preview.ItemsKept++
				}
			}
		}

		resp.ItemsAdded += preview.ItemsAdded
		resp.ItemsUpdated += preview.ItemsUpdated
		resp.ItemsKept += preview.ItemsKept
		resp.ItemsRemoved += preview.ItemsRemoved
		resp.Previews = append(resp.Previews, preview)

		if dryRun {
			continue
		}

		ocpLT := bp.OCPLoadType
		desc := bp.Description
		defInt := 0
		if bp.IsDefault {
			defInt = 1
		}
		if exists {
			if ocpLT == "" && bp.Scope == "tenant" && isVersionAtLeast43(bp.OBVersion) {
				ocpLT = existingLoadType
			}
			if desc == "" {
				desc = existingDesc
			}
			if !bp.IsDefault && existingDef == 1 {
				defInt = 1
			}
		} else if bp.Scope == "tenant" && ocpLT == "" {
			ocpLT = DefaultOCPLoadType(bp.OBVersion, bp.WorkloadType)
		}

		if defInt == 1 {
			if _, err := tx.Exec(`
				UPDATE baseline_profiles SET is_default = 0
				WHERE scope = ? AND ob_version = ? AND compat_mode = ? AND workload_type = ? AND name <> ?
			`, bp.Scope, bp.OBVersion, bp.CompatMode, bp.WorkloadType, bp.Name); err != nil {
				return nil, err
			}
		}

		if _, err := tx.Exec(`
			INSERT INTO baseline_profiles (
				name, scope, ob_version, compat_mode, workload_type, ocp_load_type, is_default, description, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
			ON CONFLICT(name) DO UPDATE SET
				scope = excluded.scope,
				ob_version = excluded.ob_version,
				compat_mode = excluded.compat_mode,
				workload_type = excluded.workload_type,
				ocp_load_type = excluded.ocp_load_type,
				is_default = excluded.is_default,
				description = excluded.description,
				updated_at = CURRENT_TIMESTAMP
		`, bp.Name, bp.Scope, bp.OBVersion, bp.CompatMode, bp.WorkloadType, ocpLT, defInt, desc); err != nil {
			return nil, err
		}

		var profileID int64
		if err := tx.QueryRow(`SELECT id FROM baseline_profiles WHERE name = ?`, bp.Name).Scan(&profileID); err != nil {
			return nil, err
		}
		if mode == "replace" {
			if _, err := tx.Exec(`DELETE FROM baseline_items WHERE profile_id = ?`, profileID); err != nil {
				return nil, err
			}
		}
		for _, it := range bp.Items {
			// 若与现有项仅大小写差异，保留更新语义先清理大小写异名旧项
			if existing, ok := existingItems[it.ItemKind+"|"+strings.ToLower(it.ParamName)]; ok && existing.ParamName != it.ParamName {
				if _, err := tx.Exec(`DELETE FROM baseline_items WHERE profile_id = ? AND item_kind = ? AND param_name = ?`, profileID, it.ItemKind, existing.ParamName); err != nil {
					return nil, err
				}
			}
			if _, err := tx.Exec(`
				INSERT INTO baseline_items (profile_id, item_kind, param_name, param_value, comment)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(profile_id, item_kind, param_name) DO UPDATE SET
					param_value = excluded.param_value,
					comment = excluded.comment
			`, profileID, it.ItemKind, it.ParamName, it.ParamValue, it.Comment); err != nil {
				return nil, err
			}
		}
	}

	if !dryRun {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func (s *Store) ListBaselineProfiles(scope, obVersion, compatMode, workloadType string) ([]protocol.BaselineProfileInfo, error) {
	q := `
		SELECT id, name, scope, ob_version, compat_mode, workload_type, ocp_load_type, is_default, description, updated_at
		FROM baseline_profiles
		WHERE 1=1
	`
	var args []any
	if scope != "" {
		q += ` AND scope = ?`
		args = append(args, scope)
	}
	if obVersion != "" {
		q += ` AND ob_version = ?`
		args = append(args, obVersion)
	}
	if compatMode != "" {
		q += ` AND compat_mode = ?`
		args = append(args, compatMode)
	}
	if workloadType != "" {
		q += ` AND workload_type = ?`
		args = append(args, workloadType)
	}
	q += ` ORDER BY scope, ob_version DESC, compat_mode, workload_type, is_default DESC, name`

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.BaselineProfileInfo
	for rows.Next() {
		var bp protocol.BaselineProfileInfo
		var defInt int
		if err := rows.Scan(
			&bp.ID, &bp.Name, &bp.Scope, &bp.OBVersion, &bp.CompatMode,
			&bp.WorkloadType, &bp.OCPLoadType, &defInt, &bp.Description, &bp.UpdatedAt,
		); err != nil {
			return nil, err
		}
		bp.IsDefault = defInt == 1
		out = append(out, bp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		items, err := s.listBaselineItems(out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Items = items
	}
	return out, nil
}

func (s *Store) GetBaselineProfileByName(name string) (*protocol.BaselineProfileInfo, error) {
	var bp protocol.BaselineProfileInfo
	var defInt int
	err := s.db.QueryRow(`
		SELECT id, name, scope, ob_version, compat_mode, workload_type, ocp_load_type, is_default, description, updated_at
		FROM baseline_profiles WHERE name = ?
	`, name).Scan(
		&bp.ID, &bp.Name, &bp.Scope, &bp.OBVersion, &bp.CompatMode,
		&bp.WorkloadType, &bp.OCPLoadType, &defInt, &bp.Description, &bp.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	bp.IsDefault = defInt == 1
	items, err := s.listBaselineItems(bp.ID)
	if err != nil {
		return nil, err
	}
	bp.Items = items
	return &bp, nil
}

func (s *Store) listBaselineItems(profileID int64) ([]protocol.BaselineItemInfo, error) {
	rows, err := s.db.Query(`
		SELECT item_kind, param_name, param_value, comment
		FROM baseline_items
		WHERE profile_id = ?
		ORDER BY item_kind, param_name
	`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.BaselineItemInfo
	for rows.Next() {
		var it protocol.BaselineItemInfo
		if err := rows.Scan(&it.ItemKind, &it.ParamName, &it.ParamValue, &it.Comment); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *Store) DeleteBaselineProfile(name string) error {
	res, err := s.db.Exec(`DELETE FROM baseline_profiles WHERE name = ?`, name)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("baseline %q %w", name, ErrNotFound)
	}
	return nil
}

func (s *Store) listBaselineProfilesExact(scope, obVersion, compatMode string, workloadFilter *string) ([]protocol.BaselineProfileInfo, error) {
	q := `
		SELECT id, name, scope, ob_version, compat_mode, workload_type, ocp_load_type, is_default, description, updated_at
		FROM baseline_profiles
		WHERE 1=1
	`
	var args []any
	if scope != "" {
		q += ` AND scope = ?`
		args = append(args, scope)
	}
	if obVersion != "" {
		q += ` AND ob_version = ?`
		args = append(args, obVersion)
	}
	if compatMode != "" {
		q += ` AND compat_mode = ?`
		args = append(args, compatMode)
	}
	if workloadFilter != nil {
		q += ` AND workload_type = ?`
		args = append(args, *workloadFilter)
	}
	q += ` ORDER BY scope, ob_version DESC, compat_mode, workload_type, is_default DESC, name`

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.BaselineProfileInfo
	for rows.Next() {
		var bp protocol.BaselineProfileInfo
		var defInt int
		if err := rows.Scan(
			&bp.ID, &bp.Name, &bp.Scope, &bp.OBVersion, &bp.CompatMode,
			&bp.WorkloadType, &bp.OCPLoadType, &defInt, &bp.Description, &bp.UpdatedAt,
		); err != nil {
			return nil, err
		}
		bp.IsDefault = defInt == 1
		out = append(out, bp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		items, err := s.listBaselineItems(out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Items = items
	}
	return out, nil
}

// MatchTenantBaseline 按版本规则匹配租户基线：
// - OB < 4.4：仅按 (OB版本 × compat_mode)，workload_type 为空；
// - OB >= 4.4：按 (OB版本 × compat_mode × workload_type[oltp|htap|olap])。
func (s *Store) MatchTenantBaseline(obVersion, compatMode, workloadType string) (*protocol.BaselineProfileInfo, error) {
	mm := extractMajorMinor(obVersion)
	cm := strings.ToLower(strings.TrimSpace(compatMode))

	if !IsVersionAtLeast44(obVersion) {
		emptyWL := ""
		list, err := s.listBaselineProfilesExact("tenant", mm, cm, &emptyWL)
		if err != nil {
			return nil, err
		}
		if len(list) > 0 {
			return &list[0], nil
		}
		all, err := s.listBaselineProfilesExact("tenant", "", cm, &emptyWL)
		if err != nil {
			return nil, err
		}
		if len(all) > 0 {
			return &all[0], nil
		}
		return nil, nil
	}

	wl := strings.ToLower(strings.TrimSpace(workloadType))
	if wl == "" {
		return nil, nil
	}
	list, err := s.listBaselineProfilesExact("tenant", mm, cm, &wl)
	if err != nil {
		return nil, err
	}
	if len(list) > 0 {
		return &list[0], nil
	}
	all, err := s.listBaselineProfilesExact("tenant", "", cm, &wl)
	if err != nil {
		return nil, err
	}
	if len(all) > 0 {
		return &all[0], nil
	}
	return nil, nil
}

func isVersionAtLeast425(obVersion string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(obVersion), "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	var maj, min, patch int
	if n, _ := fmt.Sscanf(parts[0], "%d", &maj); n != 1 {
		return false
	}
	if n, _ := fmt.Sscanf(parts[1], "%d", &min); n != 1 {
		return false
	}
	if len(parts) >= 3 {
		if n, _ := fmt.Sscanf(parts[2], "%d", &patch); n != 1 {
			return false
		}
	}
	return maj > 4 || (maj == 4 && min > 2) || (maj == 4 && min == 2 && patch >= 5)
}

func isVersionAtLeast43(obVersion string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(obVersion), "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	var maj, min int
	_, _ = fmt.Sscanf(parts[0], "%d", &maj)
	_, _ = fmt.Sscanf(parts[1], "%d", &min)
	if maj != 4 {
		return maj > 4
	}
	return min >= 3
}

// IsVersionAtLeast44 reports whether obVersion is OceanBase 4.4 or higher (unified TP/AP engine).
func IsVersionAtLeast44(obVersion string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(obVersion), "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	var maj, min int
	_, _ = fmt.Sscanf(parts[0], "%d", &maj)
	_, _ = fmt.Sscanf(parts[1], "%d", &min)
	if maj != 4 {
		return maj > 4
	}
	return min >= 4
}

// MatchClusterBaseline matches a cluster-scope baseline by OB major.minor version, falling back to default cluster baseline.
func (s *Store) MatchClusterBaseline(obVersion string) (*protocol.BaselineProfileInfo, error) {
	mm := extractMajorMinor(obVersion)
	list, err := s.ListBaselineProfiles("cluster", mm, "", "")
	if err != nil {
		return nil, err
	}
	if len(list) > 0 {
		return &list[0], nil
	}
	all, err := s.ListBaselineProfiles("cluster", "", "", "")
	if err != nil {
		return nil, err
	}
	if len(all) > 0 {
		return &all[0], nil
	}
	return nil, nil
}

// MatchTenantBaselineForDiff follows production version rules:
// - OB < 4.4: matches by (version x compat_mode) with empty workload_type (no scenario split).
// - OB >= 4.4: requires the tenant's own explicit workload_type ('oltp', 'htap', or 'olap'); if unset, returns needsWorkload=true.
func (s *Store) MatchTenantBaselineForDiff(obVersion, compatMode, tenantWorkload string) (bp *protocol.BaselineProfileInfo, needsWorkload bool, err error) {
	if IsVersionAtLeast44(obVersion) {
		wl := strings.ToLower(strings.TrimSpace(tenantWorkload))
		if wl != "oltp" && wl != "htap" && wl != "olap" {
			return nil, true, nil
		}
		bp, err = s.MatchTenantBaseline(obVersion, compatMode, wl)
		return bp, false, err
	}
	bp, err = s.MatchTenantBaseline(obVersion, compatMode, "")
	return bp, false, err
}

func extractMajorMinor(ver string) string {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	parts := strings.Split(v, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return v
}

// --- Provision Jobs DAO ---

type ProvisionJobRecord struct {
	ID           string
	OSUID        uint32
	OSUser       string
	ClusterName  string
	TenantName   string
	SystemAlias  string
	CompatMode   string
	WorkloadType string
	OCPTaskID    int64
	Stage        string
	PlanJSON     string
	StepsJSON    string
	ErrorMessage string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func (s *Store) CreateProvisionJob(rec ProvisionJobRecord) error {
	if rec.StepsJSON == "" {
		rec.StepsJSON = "[]"
	}
	_, err := s.db.Exec(`
		INSERT INTO provision_jobs (
			id, os_uid, os_user, cluster_name, tenant_name, system_alias,
			compat_mode, workload_type, ocp_task_id, stage, plan_json, steps_json, error_message,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
	`, rec.ID, rec.OSUID, rec.OSUser, rec.ClusterName, rec.TenantName, rec.SystemAlias,
		rec.CompatMode, rec.WorkloadType, rec.OCPTaskID, rec.Stage, rec.PlanJSON, rec.StepsJSON, rec.ErrorMessage)
	return err
}

func (s *Store) UpdateProvisionJob(id string, ocpTaskID int64, stage, stepsJSON, errMsg string) error {
	_, err := s.db.Exec(`
		UPDATE provision_jobs
		SET ocp_task_id = CASE WHEN ? > 0 THEN ? ELSE ocp_task_id END,
		    stage = ?,
		    steps_json = ?,
		    error_message = ?,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, ocpTaskID, ocpTaskID, stage, stepsJSON, errMsg, id)
	return err
}

func (s *Store) GetProvisionJob(id string) (*ProvisionJobRecord, error) {
	var r ProvisionJobRecord
	err := s.db.QueryRow(`
		SELECT id, os_uid, os_user, cluster_name, tenant_name, system_alias,
		       compat_mode, workload_type, ocp_task_id, stage, plan_json, steps_json, error_message,
		       created_at, updated_at
		FROM provision_jobs WHERE id = ?
	`, id).Scan(
		&r.ID, &r.OSUID, &r.OSUser, &r.ClusterName, &r.TenantName, &r.SystemAlias,
		&r.CompatMode, &r.WorkloadType, &r.OCPTaskID, &r.Stage, &r.PlanJSON, &r.StepsJSON, &r.ErrorMessage,
		&r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListProvisionJobs(limit int) ([]ProvisionJobRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.Query(`
		SELECT id, os_uid, os_user, cluster_name, tenant_name, system_alias,
		       compat_mode, workload_type, ocp_task_id, stage, plan_json, steps_json, error_message,
		       created_at, updated_at
		FROM provision_jobs
		ORDER BY created_at DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ProvisionJobRecord
	for rows.Next() {
		var r ProvisionJobRecord
		if err := rows.Scan(
			&r.ID, &r.OSUID, &r.OSUser, &r.ClusterName, &r.TenantName, &r.SystemAlias,
			&r.CompatMode, &r.WorkloadType, &r.OCPTaskID, &r.Stage, &r.PlanJSON, &r.StepsJSON, &r.ErrorMessage,
			&r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CloseProvisionJob 将未完成部署任务标记为不可逆终态 abandoned（已人工接管/作废），永久禁止续跑。
func (s *Store) CloseProvisionJob(id, reason string) error {
	rec, err := s.GetProvisionJob(id)
	if err != nil {
		return err
	}
	if rec == nil {
		return fmt.Errorf("部署任务 %q 不存在", id)
	}
	if rec.Stage == "completed" {
		return fmt.Errorf("部署任务 %s 已完成，无需关闭", id)
	}
	if rec.Stage == "abandoned" {
		return fmt.Errorf("部署任务 %s 已处于人工接管/作废状态", id)
	}
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = "已人工接管/作废"
	}
	_, err = s.db.Exec(`
		UPDATE provision_jobs
		SET stage = 'abandoned', error_message = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, msg, id)
	return err
}

// ListKnownSystemAliases 汇总台账与历史部署任务中已登记的业务系统名称（去重排序），用于新建租户向导模糊联想。
func (s *Store) ListKnownSystemAliases() ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	addAlias := func(raw string) {
		v := strings.TrimSpace(raw)
		if v == "" || strings.HasPrefix(v, "[SYS") || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}

	if rows, err := s.db.Query(`SELECT DISTINCT alias FROM tenants WHERE alias != ''`); err == nil {
		for rows.Next() {
			var a string
			if rows.Scan(&a) == nil {
				addAlias(a)
			}
		}
		_ = rows.Close()
	} else {
		return nil, err
	}

	if rows, err := s.db.Query(`SELECT DISTINCT system_alias FROM provision_jobs WHERE system_alias != ''`); err == nil {
		for rows.Next() {
			var a string
			if rows.Scan(&a) == nil {
				addAlias(a)
			}
		}
		_ = rows.Close()
	} else {
		return nil, err
	}

	sort.Strings(out)
	return out, nil
}

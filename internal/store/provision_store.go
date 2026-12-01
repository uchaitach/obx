package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"obtool/internal/protocol"
)

// seedProvisionDefaults populates built-in role templates and baseline profiles on first boot.
func (s *Store) seedProvisionDefaults() error {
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
	return nil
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
				SystemPrivileges: []string{"CREATE SESSION", "SELECT ANY TABLE", "SELECT ANY DICTIONARY"},
				ExtraGrants:      []string{`GRANT SELECT ON "SYS".* TO "{user}"`},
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
				SystemPrivileges: []string{"CREATE SESSION", "SELECT ANY TABLE", "INSERT ANY TABLE", "UPDATE ANY TABLE", "DELETE ANY TABLE"},
				ExtraGrants:      []string{`GRANT SELECT ON "SYS".* TO "{user}"`},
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
				SystemPrivileges: []string{"CREATE SESSION", "SELECT ANY DICTIONARY"},
				ExtraGrants:      []string{`GRANT SELECT ON "SYS".* TO "{user}"`},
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
				SystemPrivileges: []string{"CREATE SESSION", "SELECT ANY TABLE", "DELETE ANY TABLE"},
				ExtraGrants:      []string{`GRANT SELECT ON "SYS".* TO "{user}"`},
			},
			Description: "历史数据归档与清理专用账号（默认不勾选，按需启用）",
		},
	}
}

func defaultBaselineProfiles() []protocol.BaselineProfileInfo {
	tpMySQLParams := []protocol.BaselineItemInfo{
		{ItemKind: "tenant_param", ParamName: "enable_sql_audit", ParamValue: "true", Comment: "开启 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "tenant_param", ParamName: "default_progressive_merge_num", ParamValue: "0", Comment: "关闭渐进合并"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "10000000", Comment: "TP 查询超时 10s"},
		{ItemKind: "global_var", ParamName: "ob_trx_timeout", ParamValue: "86400000000", Comment: "事务超时 24h"},
		{ItemKind: "global_var", ParamName: "ob_trx_idle_timeout", ParamValue: "86400000000", Comment: "空闲事务超时"},
		{ItemKind: "global_var", ParamName: "wait_timeout", ParamValue: "28800", Comment: "连接空闲超时 8h"},
	}
	apMySQLParams := []protocol.BaselineItemInfo{
		{ItemKind: "tenant_param", ParamName: "enable_sql_audit", ParamValue: "true", Comment: "开启 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "3600000000", Comment: "AP 复杂查询超时 1h"},
		{ItemKind: "global_var", ParamName: "ob_trx_timeout", ParamValue: "86400000000", Comment: "事务超时 24h"},
		{ItemKind: "global_var", ParamName: "parallel_servers_target", ParamValue: "64", Comment: "AP 并行执行线程目标"},
	}
	tpOracleParams := []protocol.BaselineItemInfo{
		{ItemKind: "tenant_param", ParamName: "enable_sql_audit", ParamValue: "true", Comment: "开启 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "10000000", Comment: "TP 查询超时 10s"},
		{ItemKind: "global_var", ParamName: "nls_date_format", ParamValue: "YYYY-MM-DD HH24:MI:SS", Comment: "Oracle 默认日期格式"},
		{ItemKind: "global_var", ParamName: "nls_timestamp_format", ParamValue: "YYYY-MM-DD HH24:MI:SS.FF6", Comment: "Oracle 默认时间戳格式"},
	}
	apOracleParams := []protocol.BaselineItemInfo{
		{ItemKind: "tenant_param", ParamName: "enable_sql_audit", ParamValue: "true", Comment: "开启 SQL 审计"},
		{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本保留 30 分钟"},
		{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区时区"},
		{ItemKind: "global_var", ParamName: "ob_query_timeout", ParamValue: "3600000000", Comment: "AP 复杂查询超时 1h"},
		{ItemKind: "global_var", ParamName: "nls_date_format", ParamValue: "YYYY-MM-DD HH24:MI:SS", Comment: "Oracle 默认日期格式"},
		{ItemKind: "global_var", ParamName: "parallel_servers_target", ParamValue: "64", Comment: "AP 并行执行线程目标"},
	}
	clusterCommon := []protocol.BaselineItemInfo{
		{ItemKind: "cluster_param", ParamName: "enable_syslog_recycle", ParamValue: "true", Comment: "开启日志自动回收"},
		{ItemKind: "cluster_param", ParamName: "max_syslog_file_count", ParamValue: "100", Comment: "单类日志保留上限"},
		{ItemKind: "cluster_param", ParamName: "syslog_level", ParamValue: "WDIAG", Comment: "生产推荐日志级别"},
	}

	var out []protocol.BaselineProfileInfo
	for _, ver := range []string{"4.2", "4.3", "4.4"} {
		tpLoad := ""
		apLoad := ""
		if ver >= "4.3" {
			tpLoad = "EXPRESS_OLTP"
			apLoad = "OLAP"
		}
		out = append(out,
			protocol.BaselineProfileInfo{
				Name:         fmt.Sprintf("ob%s-cluster", ver),
				Scope:        "cluster",
				OBVersion:    ver,
				CompatMode:   "common",
				WorkloadType: "common",
				IsDefault:    true,
				Description:  fmt.Sprintf("OB %s 集群参数标准基线（用于集群参数巡检与对齐）", ver),
				Items:        clusterCommon,
			},
			protocol.BaselineProfileInfo{
				Name:         fmt.Sprintf("ob%s-mysql-tp", ver),
				Scope:        "tenant",
				OBVersion:    ver,
				CompatMode:   "mysql",
				WorkloadType: "tp",
				OCPLoadType:  tpLoad,
				IsDefault:    true,
				Description:  fmt.Sprintf("OB %s MySQL 模式 TP 场景租户基线", ver),
				Items:        tpMySQLParams,
			},
			protocol.BaselineProfileInfo{
				Name:         fmt.Sprintf("ob%s-mysql-ap", ver),
				Scope:        "tenant",
				OBVersion:    ver,
				CompatMode:   "mysql",
				WorkloadType: "ap",
				OCPLoadType:  apLoad,
				IsDefault:    true,
				Description:  fmt.Sprintf("OB %s MySQL 模式 AP 场景租户基线", ver),
				Items:        apMySQLParams,
			},
			protocol.BaselineProfileInfo{
				Name:         fmt.Sprintf("ob%s-oracle-tp", ver),
				Scope:        "tenant",
				OBVersion:    ver,
				CompatMode:   "oracle",
				WorkloadType: "tp",
				OCPLoadType:  tpLoad,
				IsDefault:    true,
				Description:  fmt.Sprintf("OB %s Oracle 模式 TP 场景租户基线", ver),
				Items:        tpOracleParams,
			},
			protocol.BaselineProfileInfo{
				Name:         fmt.Sprintf("ob%s-oracle-ap", ver),
				Scope:        "tenant",
				OBVersion:    ver,
				CompatMode:   "oracle",
				WorkloadType: "ap",
				OCPLoadType:  apLoad,
				IsDefault:    true,
				Description:  fmt.Sprintf("OB %s Oracle 模式 AP 场景租户基线", ver),
				Items:        apOracleParams,
			},
		)
	}
	// OB < 4.4 unified (version x compat_mode) common baselines for drift inspection (no TP/AP split required)
	for _, ver := range []string{"4.2", "4.3"} {
		out = append(out,
			protocol.BaselineProfileInfo{
				Name:         fmt.Sprintf("ob%s-mysql", ver),
				Scope:        "tenant",
				OBVersion:    ver,
				CompatMode:   "mysql",
				WorkloadType: "common",
				IsDefault:    true,
				Description:  fmt.Sprintf("OB %s MySQL 模式通用租户基线（< 4.4 不区分 TP/AP）", ver),
				Items:        tpMySQLParams,
			},
			protocol.BaselineProfileInfo{
				Name:         fmt.Sprintf("ob%s-oracle", ver),
				Scope:        "tenant",
				OBVersion:    ver,
				CompatMode:   "oracle",
				WorkloadType: "common",
				IsDefault:    true,
				Description:  fmt.Sprintf("OB %s Oracle 模式通用租户基线（< 4.4 不区分 TP/AP）", ver),
				Items:        tpOracleParams,
			},
		)
	}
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

func (s *Store) UpsertBaselineProfile(bp protocol.BaselineProfileInfo) (*protocol.BaselineProfileInfo, error) {
	bp.Name = strings.TrimSpace(bp.Name)
	if bp.Name == "" || bp.OBVersion == "" {
		return nil, fmt.Errorf("baseline name and ob_version are required")
	}
	if bp.Scope == "" {
		bp.Scope = "tenant"
	}
	if bp.CompatMode == "" {
		bp.CompatMode = "common"
	}
	if bp.WorkloadType == "" {
		bp.WorkloadType = "common"
	}
	if bp.Scope == "cluster" {
		bp.CompatMode = "common"
		bp.WorkloadType = "common"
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
		pname := strings.TrimSpace(it.ParamName)
		if pname == "" {
			continue
		}
		kind := strings.TrimSpace(it.ItemKind)
		if kind == "" {
			if bp.Scope == "cluster" {
				kind = "cluster_param"
			} else {
				kind = "tenant_param"
			}
		}
		if _, err := tx.Exec(`
			INSERT INTO baseline_items (profile_id, item_kind, param_name, param_value, comment)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(profile_id, item_kind, param_name) DO UPDATE SET
				param_value = excluded.param_value,
				comment = excluded.comment
		`, profileID, kind, pname, it.ParamValue, it.Comment); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetBaselineProfileByName(bp.Name)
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

// MatchTenantBaseline finds the best matching tenant baseline for (obVersion, compatMode, workloadType).
// It first matches major.minor (e.g. "4.3" from "4.3.5.3"), then falls back to same major version.
func (s *Store) MatchTenantBaseline(obVersion, compatMode, workloadType string) (*protocol.BaselineProfileInfo, error) {
	mm := extractMajorMinor(obVersion)
	list, err := s.ListBaselineProfiles("tenant", mm, compatMode, workloadType)
	if err != nil {
		return nil, err
	}
	if len(list) > 0 {
		return &list[0], nil
	}
	all, err := s.ListBaselineProfiles("tenant", "", compatMode, workloadType)
	if err != nil {
		return nil, err
	}
	if len(all) > 0 {
		return &all[0], nil
	}
	return nil, nil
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
// - OB < 4.4: matches by (version x compat_mode) with workload_type='common' (no TP/AP split).
// - OB >= 4.4: requires the tenant's own explicit workload_type ('tp' or 'ap'); if unset, returns needsWorkload=true.
func (s *Store) MatchTenantBaselineForDiff(obVersion, compatMode, tenantWorkload string) (bp *protocol.BaselineProfileInfo, needsWorkload bool, err error) {
	mm := extractMajorMinor(obVersion)
	if IsVersionAtLeast44(obVersion) {
		wl := strings.ToLower(strings.TrimSpace(tenantWorkload))
		if wl != "tp" && wl != "ap" {
			return nil, true, nil
		}
		bp, err = s.MatchTenantBaseline(obVersion, compatMode, wl)
		return bp, false, err
	}

	if list, lerr := s.ListBaselineProfiles("tenant", mm, compatMode, "common"); lerr != nil {
		return nil, false, lerr
	} else if len(list) > 0 {
		return &list[0], false, nil
	}
	if list, lerr := s.ListBaselineProfiles("tenant", "", compatMode, "common"); lerr != nil {
		return nil, false, lerr
	} else if len(list) > 0 {
		return &list[0], false, nil
	}
	if list, lerr := s.ListBaselineProfiles("tenant", mm, compatMode, ""); lerr != nil {
		return nil, false, lerr
	} else if len(list) > 0 {
		return &list[0], false, nil
	}
	bp, err = s.MatchTenantBaseline(obVersion, compatMode, "tp")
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

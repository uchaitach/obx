package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"obtool/internal/protocol"
)

func TestProvisionStoreTemplatesBaselinesAndJobs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "obx.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 1. Seeded role templates (5 roles)
	roles, err := st.ListRoleTemplates()
	if err != nil {
		t.Fatalf("list role templates: %v", err)
	}
	if len(roles) != 5 {
		t.Fatalf("expected 5 seeded role templates, got %d", len(roles))
	}
	if roles[0].RoleKey != "admin" || roles[1].RoleKey != "readonly" {
		t.Fatalf("unexpected role order: %+v", roles)
	}

	// Update readonly to use vault_preset + fixed username
	ro := roles[1]
	ro.UsernamePattern = "ro_user"
	ro.PasswordStrategy = "vault_preset"
	ro.PasswordPreset = "readonly_default"
	if err := st.UpsertRoleTemplate(ro); err != nil {
		t.Fatalf("upsert role template: %v", err)
	}
	gotRO, err := st.GetRoleTemplate("readonly")
	if err != nil || gotRO == nil || gotRO.UsernamePattern != "ro_user" || gotRO.PasswordStrategy != "vault_preset" {
		t.Fatalf("role template update mismatch: %+v err=%v", gotRO, err)
	}

	// 2. Seeded baselines: 3 cluster + 4 (<4.4 tenant) + 6 (>=4.4 tenant) = 13
	allBase, err := st.ListBaselineProfiles("", "", "", "")
	if err != nil {
		t.Fatalf("list baselines: %v", err)
	}
	if len(allBase) != 13 {
		t.Fatalf("expected 13 seeded baselines, got %d", len(allBase))
	}

	matched43, err := st.MatchTenantBaseline("4.3.5.3", "mysql", "")
	if err != nil || matched43 == nil || matched43.Name != "ob4.3-mysql" || matched43.OCPLoadType != "EXPRESS_OLTP" {
		t.Fatalf("match 4.3 mysql mismatch: %+v err=%v", matched43, err)
	}
	matched42, err := st.MatchTenantBaseline("4.2.5.3", "oracle", "")
	if err != nil || matched42 == nil || matched42.Name != "ob4.2-oracle" || matched42.OCPLoadType != "" {
		t.Fatalf("match 4.2 oracle mismatch: %+v err=%v", matched42, err)
	}
	matched44HTAP, err := st.MatchTenantBaseline("4.4.0.0", "oracle", "htap")
	if err != nil || matched44HTAP == nil || matched44HTAP.Name != "ob4.4-oracle-htap" || matched44HTAP.OCPLoadType != "HTAP" {
		t.Fatalf("match 4.4 oracle htap mismatch: %+v err=%v", matched44HTAP, err)
	}

	// Custom cluster baseline upsert & delete (including quoted hidden param normalization)
	custom, err := st.UpsertBaselineProfile(protocol.BaselineProfileInfo{
		Name:      "ob4.4-cluster-custom",
		Scope:     "cluster",
		OBVersion: "4.4",
		Items: []protocol.BaselineItemInfo{
			{ItemKind: "cluster_param", ParamName: "memory_limit_percentage", ParamValue: "80"},
			{ItemKind: "cluster_param", ParamName: `"_enable_parallel_minor_merge"`, ParamValue: "FALSE"},
		},
	})
	if err != nil || custom == nil || len(custom.Items) != 2 || custom.Items[0].ParamName != "_enable_parallel_minor_merge" {
		t.Fatalf("upsert custom cluster baseline failed: %+v err=%v", custom, err)
	}
	if err := st.DeleteBaselineProfile("ob4.4-cluster-custom"); err != nil {
		t.Fatalf("delete custom baseline failed: %v", err)
	}

	// 3. BatchImportBaselines (DryRun / Merge / Replace)
	impTarget := []protocol.BaselineProfileInfo{{
		Name:       "ob4.3-mysql",
		Scope:      "tenant",
		OBVersion:  "4.3",
		CompatMode: "mysql",
		Items: []protocol.BaselineItemInfo{
			{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "3600", Comment: "延长至1h"},
			{ItemKind: "global_var", ParamName: "max_connections", ParamValue: "2000", Comment: "连接上限"},
		},
	}}
	dryRes, err := st.BatchImportBaselines(impTarget, "merge", true)
	if err != nil || !dryRes.DryRun || dryRes.ProfilesUpdated != 1 || dryRes.ItemsAdded != 1 || dryRes.ItemsUpdated != 1 || dryRes.ItemsKept == 0 {
		t.Fatalf("BatchImportBaselines dryRun mismatch: %+v err=%v", dryRes, err)
	}
	// DryRun must not alter DB
	beforeMerge, _ := st.GetBaselineProfileByName("ob4.3-mysql")
	if len(beforeMerge.Items) != 8 {
		t.Fatalf("dryRun altered DB items count: %d", len(beforeMerge.Items))
	}

	mergeRes, err := st.BatchImportBaselines(impTarget, "merge", false)
	if err != nil || mergeRes.ItemsAdded != 1 || mergeRes.ItemsUpdated != 1 || mergeRes.ItemsKept != 7 {
		t.Fatalf("BatchImportBaselines merge mismatch: %+v err=%v", mergeRes, err)
	}
	afterMerge, _ := st.GetBaselineProfileByName("ob4.3-mysql")
	if len(afterMerge.Items) != 9 || afterMerge.OCPLoadType != "EXPRESS_OLTP" {
		t.Fatalf("merge result mismatch: len=%d lt=%s", len(afterMerge.Items), afterMerge.OCPLoadType)
	}

	repRes, err := st.BatchImportBaselines(impTarget, "replace", false)
	if err != nil || repRes.ItemsRemoved != 7 || repRes.ItemsUpdated != 2 || repRes.ItemsAdded != 0 {
		t.Fatalf("BatchImportBaselines replace mismatch: %+v err=%v", repRes, err)
	}
	afterReplace, _ := st.GetBaselineProfileByName("ob4.3-mysql")
	if len(afterReplace.Items) != 2 {
		t.Fatalf("replace expected 2 items, got %d", len(afterReplace.Items))
	}

	// 4. Provision job lifecycle (supports empty workload_type for <4.4 and oltp/htap/olap for >=4.4)
	err = st.CreateProvisionJob(ProvisionJobRecord{
		ID:           "job-001",
		OSUID:        0,
		OSUser:       "root",
		ClusterName:  "aptv4",
		TenantName:   "t_new",
		SystemAlias:  "核心支付",
		CompatMode:   "mysql",
		WorkloadType: "",
		Stage:        "ocp_creating",
		PlanJSON:     `{"tenant_name":"t_new"}`,
	})
	if err != nil {
		t.Fatalf("create provision job: %v", err)
	}
	if err := st.UpdateProvisionJob("job-001", 9001, "ocp_ready", `[{"step_key":"ocp","status":"success"}]`, ""); err != nil {
		t.Fatalf("update provision job: %v", err)
	}
	gotJob, err := st.GetProvisionJob("job-001")
	if err != nil || gotJob == nil || gotJob.Stage != "ocp_ready" || gotJob.OCPTaskID != 9001 {
		t.Fatalf("get provision job mismatch: %+v err=%v", gotJob, err)
	}
	jobs, err := st.ListProvisionJobs(10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("list provision jobs mismatch: %d err=%v", len(jobs), err)
	}
}

func TestBaselineModelMigrationV2AndSeedAntiResurrection(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	legacyDDL := `
	PRAGMA foreign_keys = ON;
	CREATE TABLE meta_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
	CREATE TABLE clusters (
		id INTEGER PRIMARY KEY AUTOINCREMENT, cluster_name TEXT NOT NULL UNIQUE,
		source_type TEXT NOT NULL, ob_version TEXT NOT NULL, obproxy_host TEXT NOT NULL, obproxy_port INTEGER NOT NULL DEFAULT 2883,
		sys_user TEXT NOT NULL DEFAULT 'root', sys_pwd_ciphertext BLOB, sys_pwd_nonce BLOB,
		bound_tool_version TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE tenants (
		id INTEGER PRIMARY KEY AUTOINCREMENT, cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
		tenant_name TEXT NOT NULL, compat_mode TEXT NOT NULL, workload_type TEXT NOT NULL DEFAULT '',
		alias TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
		onboard_source TEXT NOT NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE baseline_profiles (
		id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
		scope TEXT NOT NULL CHECK (scope IN ('cluster', 'tenant')),
		ob_version TEXT NOT NULL,
		compat_mode TEXT NOT NULL DEFAULT 'common' CHECK (compat_mode IN ('common', 'mysql', 'oracle')),
		workload_type TEXT NOT NULL DEFAULT 'common' CHECK (workload_type IN ('common', 'tp', 'ap')),
		ocp_load_type TEXT NOT NULL DEFAULT '', is_default INTEGER NOT NULL DEFAULT 0,
		description TEXT NOT NULL DEFAULT '', updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE baseline_items (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		profile_id INTEGER NOT NULL REFERENCES baseline_profiles(id) ON DELETE CASCADE,
		item_kind TEXT NOT NULL, param_name TEXT NOT NULL, param_value TEXT NOT NULL, comment TEXT NOT NULL DEFAULT '',
		UNIQUE(profile_id, item_kind, param_name)
	);
	CREATE TABLE provision_jobs (
		id TEXT PRIMARY KEY, os_uid INTEGER NOT NULL, os_user TEXT NOT NULL, cluster_name TEXT NOT NULL,
		tenant_name TEXT NOT NULL, system_alias TEXT NOT NULL DEFAULT '',
		compat_mode TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
		workload_type TEXT NOT NULL CHECK (workload_type IN ('tp', 'ap')),
		ocp_task_id INTEGER NOT NULL DEFAULT 0,
		stage TEXT NOT NULL CHECK (stage IN ('ocp_creating', 'ocp_ready', 'initializing', 'completed', 'failed', 'abandoned')),
		plan_json TEXT NOT NULL, steps_json TEXT NOT NULL DEFAULT '[]', error_message TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	INSERT INTO clusters (id, cluster_name, source_type, ob_version, obproxy_host) VALUES (1, 'c44', 'direct', '4.4.0.0', '127.0.0.1');
	INSERT INTO tenants (cluster_id, tenant_name, compat_mode, workload_type, onboard_source) VALUES (1, 't_old', 'mysql', 'ap', 'onboarded');
	INSERT INTO baseline_profiles (id, name, scope, ob_version, compat_mode, workload_type, is_default) VALUES
		(1, 'ob4.3-cluster', 'cluster', '4.3', 'common', 'common', 1),
		(2, 'ob4.3-mysql', 'tenant', '4.3', 'mysql', 'common', 1),
		(3, 'ob4.4-mysql-tp', 'tenant', '4.4', 'mysql', 'tp', 1);
	INSERT INTO baseline_items (profile_id, item_kind, param_name, param_value) VALUES
		(1, 'cluster_param', 'syslog_level', 'WDIAG'),
		(2, 'tenant_param', 'undo_retention', '1800'),
		(3, 'global_var', 'ob_query_timeout', '10000000');
	INSERT INTO provision_jobs (id, os_uid, os_user, cluster_name, tenant_name, compat_mode, workload_type, stage, plan_json)
		VALUES ('j1', 0, 'root', 'c44', 't_old', 'mysql', 'tp', 'completed', '{}');
	`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}
	_ = rawDB.Close()

	// Open 触发一次性迁移：baseline_items 绝不能因外键级联删除丢失！
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated store: %v", err)
	}
	bpCl, _ := st.GetBaselineProfileByName("ob4.3-cluster")
	bp43, _ := st.GetBaselineProfileByName("ob4.3-mysql")
	bp44, _ := st.GetBaselineProfileByName("ob4.4-mysql-tp")
	if bpCl == nil || bpCl.CompatMode != "" || bpCl.WorkloadType != "" || len(bpCl.Items) != 1 {
		t.Fatalf("migrated cluster baseline mismatch: %+v", bpCl)
	}
	if bp43 == nil || bp43.WorkloadType != "" || len(bp43.Items) != 1 {
		t.Fatalf("migrated 4.3 baseline mismatch: %+v", bp43)
	}
	if bp44 == nil || bp44.WorkloadType != "oltp" || len(bp44.Items) != 1 {
		t.Fatalf("migrated 4.4 baseline mismatch: %+v", bp44)
	}
	ten, _, terr := st.GetTenantByKey("c44", "t_old")
	if terr != nil || ten == nil || ten.WorkloadType != "olap" {
		t.Fatalf("migrated tenant workload mismatch: %+v err=%v", ten, terr)
	}
	job, _ := st.GetProvisionJob("j1")
	if job == nil || job.WorkloadType != "oltp" {
		t.Fatalf("migrated job workload mismatch: %+v", job)
	}

	// 删除全部基线并重启 Store，验证种子防复活（不得再次自动写回默认基线）
	for _, bname := range []string{"ob4.3-cluster", "ob4.3-mysql", "ob4.4-mysql-tp"} {
		if err := st.DeleteBaselineProfile(bname); err != nil {
			t.Fatalf("delete baseline %s: %v", bname, err)
		}
	}
	_ = st.Close()

	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()
	afterReopen, err := st2.ListBaselineProfiles("", "", "", "")
	if err != nil || len(afterReopen) != 0 {
		t.Fatalf("deleted baselines resurrected after reopen! got=%d err=%v", len(afterReopen), err)
	}
}

func TestMigrationOracleAndSQLAuditV1AntiResurrection(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "existing_v1.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open initial store: %v", err)
	}
	// 构造存量库状态：将两条关键记录改回旧形态，删除 monitor/archive，并清除迁移标记以模拟旧库升级
	if _, err := st.db.Exec(`DELETE FROM meta_kv WHERE k = ?`, metaKeyMigrationOracleSQLAuditV1); err != nil {
		t.Fatalf("clear migration key: %v", err)
	}
	if _, err := st.db.Exec(`
		DELETE FROM baseline_items
		WHERE item_kind = 'global_var' AND lower(param_name) = 'ob_enable_sql_audit'
		  AND profile_id IN (SELECT id FROM baseline_profiles WHERE name = 'ob4.4-oracle-htap')`); err != nil {
		t.Fatalf("delete new audit var: %v", err)
	}
	if _, err := st.db.Exec(`
		INSERT INTO baseline_items (profile_id, item_kind, param_name, param_value, comment)
		SELECT id, 'tenant_param', 'enable_sql_audit', 'true', '开启 SQL 审计'
		FROM baseline_profiles WHERE name = 'ob4.4-oracle-htap'`); err != nil {
		t.Fatalf("insert legacy audit param: %v", err)
	}
	if _, err := st.db.Exec(`DELETE FROM role_templates WHERE role_key IN ('monitor', 'archive')`); err != nil {
		t.Fatalf("delete monitor/archive roles: %v", err)
	}
	if _, err := st.db.Exec(`
		UPDATE role_templates
		SET oracle_spec_json = '{"system_privileges":["CREATE SESSION","SELECT ANY TABLE","SELECT ANY DICTIONARY"],"extra_grants":["GRANT SELECT ON \"SYS\".* TO \"{user}\""]}'
		WHERE role_key = 'readonly'`); err != nil {
		t.Fatalf("inject legacy readonly SYS.* grant: %v", err)
	}
	if _, err := st.db.Exec(`
		UPDATE role_templates
		SET oracle_spec_json = '{"system_privileges":["CREATE SESSION","SELECT ANY TABLE"]}'
		WHERE role_key = 'sync'`); err != nil {
		t.Fatalf("inject legacy sync privs: %v", err)
	}
	_ = st.Close()

	// 重新打开触发一次性迁移
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store for migration: %v", err)
	}
	defer st2.Close()

	// 1. 租户基线 enable_sql_audit 已转为 global_var/ob_enable_sql_audit，集群基线保留 cluster_param/enable_sql_audit
	bpOra, err := st2.GetBaselineProfileByName("ob4.4-oracle-htap")
	if err != nil || bpOra == nil {
		t.Fatalf("get ob4.4-oracle-htap: %v", err)
	}
	foundGlobalAudit := false
	for _, it := range bpOra.Items {
		if it.ParamName == "enable_sql_audit" {
			t.Fatalf("legacy tenant_param/enable_sql_audit was not migrated: %+v", it)
		}
		if it.ItemKind == "global_var" && it.ParamName == "ob_enable_sql_audit" && it.ParamValue == "true" {
			foundGlobalAudit = true
		}
	}
	if !foundGlobalAudit {
		t.Fatalf("expected global_var/ob_enable_sql_audit in migrated baseline, got %+v", bpOra.Items)
	}

	bpClu, err := st2.GetBaselineProfileByName("ob4.4-cluster")
	if err != nil || bpClu == nil {
		t.Fatalf("get ob4.4-cluster: %v", err)
	}
	foundClusterAudit := false
	for _, it := range bpClu.Items {
		if it.ItemKind == "cluster_param" && it.ParamName == "enable_sql_audit" {
			foundClusterAudit = true
		}
	}
	if !foundClusterAudit {
		t.Fatalf("expected cluster_param/enable_sql_audit preserved in ob4.4-cluster")
	}

	// 2. readonly 已清理 "SYS".*，sync 已补全 SELECT ANY DICTIONARY，且已删除的角色绝不复活
	roles, err := st2.ListRoleTemplates()
	if err != nil || len(roles) != 3 { // admin, readonly, sync
		t.Fatalf("expected 3 role templates (no resurrection of deleted monitor/archive), got %d err=%v", len(roles), err)
	}
	ro, _ := st2.GetRoleTemplate("readonly")
	if ro == nil || len(ro.OracleSpec.ExtraGrants) != 0 {
		t.Fatalf("expected readonly ExtraGrants cleared, got %+v", ro)
	}
	sy, _ := st2.GetRoleTemplate("sync")
	if sy == nil {
		t.Fatalf("missing sync role")
	}
	hasDict := false
	for _, p := range sy.OracleSpec.SystemPrivileges {
		if p == "SELECT ANY DICTIONARY" {
			hasDict = true
		}
	}
	if !hasDict {
		t.Fatalf("expected sync OracleSpec to gain SELECT ANY DICTIONARY, got %+v", sy.OracleSpec)
	}
}

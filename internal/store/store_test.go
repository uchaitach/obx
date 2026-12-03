package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"obtool/internal/protocol"
	"obtool/internal/vault"
)

func TestStoreCRUDAndAtomicKeyRotation(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatalf("Open store failed: %v", err)
	}
	defer st.Close()

	k1, err := vault.GenerateMasterKey(filepath.Join(dir, "k1.key"))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := vault.New(k1)
	if err != nil {
		t.Fatal(err)
	}
	defer v1.Close()

	sysCT, sysNonce, err := v1.Encrypt([]byte("SysPass#1"), vault.ClusterSysAAD("ob_prod_01", "root"))
	if err != nil {
		t.Fatal(err)
	}
	cid, err := st.UpsertCluster(ClusterRecord{
		ClusterName:      "ob_prod_01",
		SourceType:       "direct",
		OBVersion:        "4.3.5.0",
		OBProxyHost:      "10.0.0.10",
		OBProxyPort:      2883,
		SysUser:          "root",
		SysPwdCiphertext: sysCT,
		SysPwdNonce:      sysNonce,
	})
	if err != nil {
		t.Fatalf("UpsertCluster: %v", err)
	}

	tid, err := st.UpsertTenant(TenantRecord{
		ClusterID:     cid,
		TenantName:    "t_pay",
		CompatMode:    "mysql",
		Alias:         "支付核心",
		OnboardSource: "onboarded",
	})
	if err != nil {
		t.Fatalf("UpsertTenant: %v", err)
	}

	// 1:N accounts under same role
	now := time.Now()
	ro1CT, ro1Nonce, _ := v1.Encrypt([]byte("RoPass1!"), vault.AccountAAD("ob_prod_01", "t_pay", "ro_app"))
	if _, err := st.UpsertTenantAccount(AccountRecord{
		TenantID: tid, RoleType: "readonly", Username: "ro_app",
		IsDefault: true, PwdCiphertext: ro1CT, PwdNonce: ro1Nonce, LastVerifiedAt: &now,
	}); err != nil {
		t.Fatal(err)
	}
	ro2CT, ro2Nonce, _ := v1.Encrypt([]byte("RoPass2!"), vault.AccountAAD("ob_prod_01", "t_pay", "view_bi"))
	if _, err := st.UpsertTenantAccount(AccountRecord{
		TenantID: tid, RoleType: "readonly", Username: "view_bi",
		IsDefault: false, PwdCiphertext: ro2CT, PwdNonce: ro2Nonce, LastVerifiedAt: &now,
	}); err != nil {
		t.Fatal(err)
	}

	// Unmanaged biz account
	if _, err := st.UpsertTenantAccount(AccountRecord{
		TenantID: tid, RoleType: "biz", Username: "pay_rw", CredentialStatus: "unmanaged",
	}); err != nil {
		t.Fatal(err)
	}

	// Secret preset
	preCT, preNonce, _ := v1.Encrypt([]byte("MonPass!"), vault.PresetAAD("monitor_default"))
	if err := st.UpsertSecretPreset("monitor_default", "默认监控", preCT, preNonce); err != nil {
		t.Fatal(err)
	}

	// Default readonly lookup
	acc, err := st.GetAccount(tid, "ro")
	if err != nil || acc == nil || acc.Username != "ro_app" {
		t.Fatalf("expected default ro_app, got %+v err=%v", acc, err)
	}

	// Usage + Audit
	if err := st.RecordUsage(1000, tid); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: 0, OSUser: "root", Role: "admin", Action: "onboard.apply",
		TargetCluster: "ob_prod_01", TargetTenant: "t_pay", Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	logs, err := st.QueryAuditLogs(AuditFilter{Limit: 10})
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 audit log, got %d err=%v", len(logs), err)
	}

	// Atomic key rotation
	k2, err := vault.GenerateMasterKey(filepath.Join(dir, "k2.key"))
	if err != nil {
		t.Fatal(err)
	}
	v2, err := vault.New(k2)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	rotated, err := st.RotateMasterKey(v1, v2)
	if err != nil {
		t.Fatalf("RotateMasterKey failed: %v", err)
	}
	if rotated != 4 {
		t.Fatalf("expected 4 rotated secrets (sys + 2 accounts + 1 preset), got %d", rotated)
	}

	accAfter, err := st.GetAccount(tid, "ro_app")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := v2.Decrypt(accAfter.PwdCiphertext, accAfter.PwdNonce, vault.AccountAAD("ob_prod_01", "t_pay", "ro_app"))
	if err != nil || string(pt) != "RoPass1!" {
		t.Fatalf("decrypt after rotation mismatch: %q err=%v", pt, err)
	}
}

func TestLosslessMigrationFromLegacyClustersTable(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	// Simulate an already-deployed jump host DB without sys_ro_* columns
	st1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Recreate legacy clusters table lacking sys_ro_* columns with an existing cluster row
	_, err = st1.db.Exec(`
		DROP TABLE clusters;
		CREATE TABLE clusters (
			id                  INTEGER PRIMARY KEY AUTOINCREMENT,
			cluster_name        TEXT NOT NULL UNIQUE,
			source_type         TEXT NOT NULL CHECK (source_type IN ('ocp', 'direct')),
			ocp_source_id       INTEGER,
			ocp_cluster_id      INTEGER,
			ob_version          TEXT NOT NULL,
			obproxy_host        TEXT NOT NULL,
			obproxy_port        INTEGER NOT NULL DEFAULT 2883,
			sys_user            TEXT NOT NULL DEFAULT 'root',
			sys_pwd_ciphertext  BLOB,
			sys_pwd_nonce       BLOB,
			bound_tool_version  TEXT NOT NULL DEFAULT '',
			created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
		INSERT INTO clusters (cluster_name, source_type, ocp_cluster_id, ob_version, obproxy_host, obproxy_port)
		VALUES ('ob_existing_ocp', 'ocp', 42, '4.3.5.0', '10.1.2.3', 2883);
	`)
	if err != nil {
		t.Fatalf("setup legacy schema: %v", err)
	}
	_ = st1.Close()

	// Re-open with new Open() -> must losslessly migrate in-place
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated db failed: %v", err)
	}
	defer st2.Close()

	c, err := st2.GetClusterByName("ob_existing_ocp")
	if err != nil || c == nil || c.OCPClusterID != 42 || c.OBProxyHost != "10.1.2.3" {
		t.Fatalf("existing cluster data lost or corrupted after migration: %+v err=%v", c, err)
	}

	// Verify sys_ro_* cred storage + rotation
	k1, _ := vault.GenerateMasterKey(filepath.Join(dir, "m1.key"))
	v1, _ := vault.New(k1)
	defer v1.Close()
	roCT, roNonce, _ := v1.Encrypt([]byte("ViewSysPwd!"), vault.ClusterSysAAD("ob_existing_ocp", "view"))
	if err := st2.UpdateClusterSysCred("ob_existing_ocp", "view", roCT, roNonce, true); err != nil {
		t.Fatalf("UpdateClusterSysCred ro: %v", err)
	}

	k2, _ := vault.GenerateMasterKey(filepath.Join(dir, "m2.key"))
	v2, _ := vault.New(k2)
	defer v2.Close()
	rot, err := st2.RotateMasterKey(v1, v2)
	if err != nil || rot != 1 {
		t.Fatalf("expected 1 rotated sys_ro secret, got %d err=%v", rot, err)
	}
	cAfter, _ := st2.GetClusterByName("ob_existing_ocp")
	pt, err := v2.Decrypt(cAfter.SysROPwdCiphertext, cAfter.SysROPwdNonce, vault.ClusterSysAAD("ob_existing_ocp", "view"))
	if err != nil || string(pt) != "ViewSysPwd!" {
		t.Fatalf("sys_ro decrypt after rotation failed: %q err=%v", pt, err)
	}
}

func TestDeleteClusterAndTenantCascadeWithTransferTasks(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "del.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cid, err := st.UpsertCluster(ClusterRecord{
		ClusterName: "ob_del_c1", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "10.0.0.1", OBProxyPort: 2883,
	})
	if err != nil {
		t.Fatal(err)
	}
	tid1, err := st.UpsertTenant(TenantRecord{ClusterID: cid, TenantName: "t_one", CompatMode: "mysql", OnboardSource: "onboarded"})
	if err != nil {
		t.Fatal(err)
	}
	tid2, err := st.UpsertTenant(TenantRecord{ClusterID: cid, TenantName: "t_two", CompatMode: "oracle", OnboardSource: "onboarded"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.UpsertTenantAccount(AccountRecord{TenantID: tid1, RoleType: "biz", Username: "u1", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(AccountRecord{TenantID: tid2, RoleType: "readonly", Username: "u2", CredentialStatus: "unmanaged"})

	// Insert transfer_tasks referencing both tenants to verify FK safety on delete
	if _, err := st.db.Exec(`INSERT INTO transfer_tasks (id, task_type, os_uid, os_user, tenant_id, tool_version, params_summary, output_or_input, status, log_path) VALUES ('t1','dump',0,'root',?,'v5.0.0','{}','/tmp','success','/tmp/t1.log')`, tid1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO transfer_tasks (id, task_type, os_uid, os_user, tenant_id, tool_version, params_summary, output_or_input, status, log_path) VALUES ('t2','dump',0,'root',?,'v5.0.0','{}','/tmp','success','/tmp/t2.log')`, tid2); err != nil {
		t.Fatal(err)
	}

	// Verify ListClusters reports TenantCount=2, AccountCount=2
	cls, err := st.ListClusters()
	if err != nil || len(cls) != 1 || cls[0].TenantCount != 2 || cls[0].AccountCount != 2 {
		t.Fatalf("unexpected cluster counts: %+v err=%v", cls, err)
	}

	// Non-force cluster delete must fail with ErrClusterHasTenants
	if _, _, _, err := st.DeleteCluster("ob_del_c1", false); err == nil {
		t.Fatalf("expected error deleting cluster with tenants without force")
	}

	// Single tenant delete must succeed and clean up its transfer task
	delAcc, delTask, err := st.DeleteTenant("ob_del_c1", "t_one")
	if err != nil || delAcc != 1 || delTask != 1 {
		t.Fatalf("DeleteTenant unexpected: acc=%d task=%d err=%v", delAcc, delTask, err)
	}

	// Force cluster delete must cascade remaining tenant + account + task
	delT, delA, delTk, err := st.DeleteCluster("ob_del_c1", true)
	if err != nil || delT != 1 || delA != 1 || delTk != 1 {
		t.Fatalf("DeleteCluster(force=true) unexpected: t=%d a=%d tk=%d err=%v", delT, delA, delTk, err)
	}

	clsAfter, _ := st.ListClusters()
	if len(clsAfter) != 0 {
		t.Fatalf("expected 0 clusters after delete, got %d", len(clsAfter))
	}
}

func TestIgnoredAssetsProbePoolsAndAccountMeta(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "v04.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. Ignored assets CRUD
	if err := st.SetIgnoredAsset("cluster", "ocp_meta_cluster", "", "OCP 元库"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetIgnoredAsset("tenant", "aptv4", "tmp_bak", "临时备租户"); err != nil {
		t.Fatal(err)
	}
	ignoredAll, err := st.ListIgnoredAssets("")
	if err != nil || len(ignoredAll) != 2 {
		t.Fatalf("expected 2 ignored assets, got %+v err=%v", ignoredAll, err)
	}
	if err := st.RemoveIgnoredAsset("tenant", "aptv4", "tmp_bak"); err != nil {
		t.Fatal(err)
	}
	ignoredCl, _ := st.ListIgnoredAssets("cluster")
	if len(ignoredCl) != 1 || ignoredCl[0].ClusterName != "ocp_meta_cluster" {
		t.Fatalf("unexpected ignored clusters: %+v", ignoredCl)
	}

	// 2. Probe pools encryption + RotateMasterKey
	k1, _ := vault.GenerateMasterKey(filepath.Join(dir, "k1.key"))
	v1, _ := vault.New(k1)
	defer v1.Close()
	ct, nonce, err := v1.Encrypt([]byte("Adm1\nAdm2"), vault.ProbePoolAAD("admin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProbePool("admin", 2, ct, nonce); err != nil {
		t.Fatal(err)
	}
	pools, err := st.ListProbePools()
	if err != nil || len(pools) != 1 || pools[0].ItemCount != 2 {
		t.Fatalf("ListProbePools mismatch: %+v err=%v", pools, err)
	}

	k2, _ := vault.GenerateMasterKey(filepath.Join(dir, "k2.key"))
	v2, _ := vault.New(k2)
	defer v2.Close()
	rot, err := st.RotateMasterKey(v1, v2)
	if err != nil || rot != 1 {
		t.Fatalf("expected 1 rotated probe pool secret, got %d err=%v", rot, err)
	}
	ct2, n2, cnt, found, err := st.GetProbePool("admin")
	if err != nil || !found || cnt != 2 {
		t.Fatalf("GetProbePool failed: found=%v cnt=%d err=%v", found, cnt, err)
	}
	pt, err := v2.Decrypt(ct2, n2, vault.ProbePoolAAD("admin"))
	if err != nil || string(pt) != "Adm1\nAdm2" {
		t.Fatalf("probe pool decrypt after rotation mismatch: %q err=%v", pt, err)
	}

	// 3. UpdateTenantAccountMeta
	cid, _ := st.UpsertCluster(ClusterRecord{
		ClusterName: "aptv4", SourceType: "ocp", OBVersion: "4.2.5.3", OBProxyHost: "10.0.0.1", OBProxyPort: 2883,
	})
	tid, _ := st.UpsertTenant(TenantRecord{
		ClusterID: cid, TenantName: "t1", CompatMode: "mysql", OnboardSource: "onboarded",
	})
	_, _ = st.UpsertTenantAccount(AccountRecord{
		TenantID: tid, RoleType: "biz", Username: "ro_legacy", CredentialStatus: "unmanaged",
	})
	isDef := true
	if err := st.UpdateTenantAccountMeta("aptv4", "t1", "ro_legacy", "readonly", &isDef); err != nil {
		t.Fatalf("UpdateTenantAccountMeta failed: %v", err)
	}
	acc, _ := st.GetAccount(tid, "ro_legacy")
	if acc == nil || acc.RoleType != "readonly" || !acc.IsDefault {
		t.Fatalf("expected updated meta readonly/default=true, got %+v", acc)
	}
}

func TestGovernanceRulesAndNoReviveAfterRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gov.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	filters, err := st.ListGlobalFilterRules("")
	if err != nil || len(filters) == 0 {
		t.Fatalf("expected built-in filters seeded, got len=%d err=%v", len(filters), err)
	}
	// Built-in rule cannot be hard deleted, only disabled
	var testDBID int64
	for _, f := range filters {
		if f.RuleKind == "system_db" && f.Pattern == "test" {
			testDBID = f.ID
			break
		}
	}
	if testDBID == 0 {
		t.Fatal("missing built-in system_db rule 'test'")
	}
	if err := st.DeleteGlobalFilterRule(testDBID); err == nil {
		t.Fatal("expected error deleting built-in filter rule")
	}
	if err := st.SetGlobalFilterRuleEnabled(testDBID, false); err != nil {
		t.Fatal(err)
	}

	// Custom filter rule CRUD
	custom, err := st.UpsertGlobalFilterRule(protocol.UpsertFilterRuleReq{
		RuleKind: "system_user", CompatMode: "all", Pattern: "dba_audit_*", Remark: "custom",
	})
	if err != nil || custom.IsBuiltin || !custom.Enabled {
		t.Fatalf("unexpected custom filter rule: %+v err=%v", custom, err)
	}

	// Role rule CRUD
	rr, err := st.UpsertAccountRoleRule(protocol.UpsertRoleRuleReq{
		RoleType: "sync", Pattern: "etl_*", Priority: 15,
	})
	if err != nil || rr.IsBuiltin {
		t.Fatalf("unexpected custom role rule: %+v err=%v", rr, err)
	}
	_ = st.Close()

	// Re-open must NOT revive disabled built-in rule 'test'
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	pol := st2.LoadGovernancePolicy()
	if filtered, _ := pol.ShouldFilterDB("mysql", "test"); filtered {
		t.Fatal("disabled built-in rule 'test' must stay disabled across restart")
	}
	if filtered, _ := pol.ShouldFilterUser("oracle", "dba_audit_01"); !filtered {
		t.Fatal("custom rule dba_audit_* should persist across restart")
	}
	if role, _, ok := pol.MatchRoleRule("ETL_CORE"); !ok || role != "sync" {
		t.Fatalf("expected custom role rule etl_* -> sync, got (%q, %v)", role, ok)
	}

	// Reset restores built-in rule
	if err := st2.ResetGlobalFilterRules(); err != nil {
		t.Fatal(err)
	}
	pol2 := st2.LoadGovernancePolicy()
	if filtered, _ := pol2.ShouldFilterDB("mysql", "test"); !filtered {
		t.Fatal("expected ResetGlobalFilterRules to re-enable built-in rule 'test'")
	}
	if err := st2.DeleteGlobalFilterRule(custom.ID); err != nil {
		t.Fatalf("custom filter rule delete failed: %v", err)
	}
}

func TestMigrateProvisionJobsAbandonedStageIdempotent(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	// 1. 构造老版本不含 'abandoned' CHECK 约束的 provision_jobs 表与一条存量失败任务
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyDDL := `
	CREATE TABLE meta_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
	CREATE TABLE provision_jobs (
		id TEXT PRIMARY KEY, os_uid INTEGER NOT NULL, os_user TEXT NOT NULL,
		cluster_name TEXT NOT NULL, tenant_name TEXT NOT NULL, system_alias TEXT NOT NULL DEFAULT '',
		compat_mode TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
		workload_type TEXT NOT NULL CHECK (workload_type IN ('tp', 'ap')),
		ocp_task_id INTEGER NOT NULL DEFAULT 0,
		stage TEXT NOT NULL CHECK (stage IN ('ocp_creating', 'ocp_ready', 'initializing', 'completed', 'failed')),
		plan_json TEXT NOT NULL, steps_json TEXT NOT NULL DEFAULT '[]', error_message TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	INSERT INTO provision_jobs (id, os_uid, os_user, cluster_name, tenant_name, compat_mode, workload_type, stage, plan_json)
	VALUES ('legacy-job-1', 0, 'root', 'c1', 't1', 'mysql', 'tp', 'failed', '{}');
	`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	// 2. 通过 store.Open 触发一次性版本迁移
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open legacy db failed: %v", err)
	}
	rec, err := st.GetProvisionJob("legacy-job-1")
	if err != nil || rec == nil || rec.TenantName != "t1" {
		t.Fatalf("legacy provision job lost after migration: %+v err=%v", rec, err)
	}
	if err := st.CloseProvisionJob("legacy-job-1", "已手工完成"); err != nil {
		t.Fatalf("CloseProvisionJob after migration failed: %v", err)
	}
	if done, ok, _ := st.GetMeta(metaKeyMigrationProvisionAbandonedV1); !ok || done != "done" {
		t.Fatalf("expected migration marker recorded in meta_kv, got (%q, %v)", done, ok)
	}
	_ = st.Close()

	// 3. 再次打开幂等且保持 abandoned 状态
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	rec2, _ := st2.GetProvisionJob("legacy-job-1")
	if rec2 == nil || rec2.Stage != "abandoned" {
		t.Fatalf("expected legacy-job-1 to stay abandoned, got %+v", rec2)
	}
}

func TestGovernanceRuleListSortEnabledFirst(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "sort.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. 禁用第一条 system_db 规则，验证列表返回中禁用项沉底
	filters, err := st.ListGlobalFilterRules("system_db")
	if err != nil || len(filters) < 2 {
		t.Fatalf("expected >=2 system_db rules, got len=%d err=%v", len(filters), err)
	}
	disabledFilterID := filters[0].ID
	if err := st.SetGlobalFilterRuleEnabled(disabledFilterID, false); err != nil {
		t.Fatal(err)
	}
	filtersAfter, err := st.ListGlobalFilterRules("system_db")
	if err != nil {
		t.Fatal(err)
	}
	seenDisabled := false
	foundTarget := false
	for _, f := range filtersAfter {
		if f.ID == disabledFilterID {
			foundTarget = true
			if f.Enabled {
				t.Fatalf("expected filter #%d to be disabled", disabledFilterID)
			}
		}
		if !f.Enabled {
			seenDisabled = true
		} else if seenDisabled {
			t.Fatalf("found enabled filter #%d (%s) after a disabled filter", f.ID, f.Pattern)
		}
	}
	if !foundTarget {
		t.Fatalf("disabled filter #%d missing from ListGlobalFilterRules", disabledFilterID)
	}

	// 2. 禁用第一条最高优先级角色规则，验证启用组在前（且保持 priority 升序）、禁用项在后
	roles, err := st.ListAccountRoleRules()
	if err != nil || len(roles) < 2 {
		t.Fatalf("expected >=2 role rules, got len=%d err=%v", len(roles), err)
	}
	disabledRoleID := roles[0].ID
	if err := st.SetAccountRoleRuleEnabled(disabledRoleID, false); err != nil {
		t.Fatal(err)
	}
	rolesAfter, err := st.ListAccountRoleRules()
	if err != nil {
		t.Fatal(err)
	}
	seenDisabled = false
	foundTarget = false
	prevPriority := -1
	for _, r := range rolesAfter {
		if r.ID == disabledRoleID {
			foundTarget = true
			if r.Enabled {
				t.Fatalf("expected role rule #%d to be disabled", disabledRoleID)
			}
		}
		if !r.Enabled {
			seenDisabled = true
			continue
		}
		if seenDisabled {
			t.Fatalf("found enabled role rule #%d (%s) after a disabled rule", r.ID, r.Pattern)
		}
		if prevPriority > r.Priority {
			t.Fatalf("enabled role rules not sorted by priority ASC: prev=%d curr=%d", prevPriority, r.Priority)
		}
		prevPriority = r.Priority
	}
	if !foundTarget {
		t.Fatalf("disabled role rule #%d missing from ListAccountRoleRules", disabledRoleID)
	}
}

func TestOCPSourceAdminMigrationUpdateAndRotate(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ocp_legacy.db")

	// 1. 构造不含 admin_* 列的旧版 ocp_sources 表与存量记录
	st1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := vault.GenerateMasterKey(filepath.Join(dir, "m1.key"))
	v1, _ := vault.New(k1)
	defer v1.Close()
	qCT, qNonce, _ := v1.Encrypt([]byte("QuerySK#1"), vault.OCPSourceAAD("legacy-ocp"))

	_, err = st1.db.Exec(`
		DELETE FROM meta_kv WHERE k = ?;
		DROP TABLE ocp_sources;
		CREATE TABLE ocp_sources (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			name            TEXT NOT NULL UNIQUE,
			endpoint        TEXT NOT NULL,
			auth_type       TEXT NOT NULL CHECK (auth_type IN ('ak_sk', 'basic')),
			ak_or_user      TEXT NOT NULL,
			sk_ciphertext   BLOB NOT NULL,
			sk_nonce        BLOB NOT NULL,
			insecure_tls    INTEGER NOT NULL DEFAULT 0,
			enabled         INTEGER NOT NULL DEFAULT 1,
			last_sync_at    DATETIME,
			created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
	`, metaKeyMigrationOCPAdminCredsV1)
	if err != nil {
		t.Fatalf("setup legacy ocp_sources: %v", err)
	}
	if _, err := st1.db.Exec(
		`INSERT INTO ocp_sources (name, endpoint, auth_type, ak_or_user, sk_ciphertext, sk_nonce) VALUES (?, ?, ?, ?, ?, ?)`,
		"legacy-ocp", "http://10.0.0.10:8080", "ak_sk", "q-ak", qCT, qNonce,
	); err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}
	_ = st1.Close()

	// 2. 重开 Store 自动无损迁移，且二次重开不报错
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open migrated db failed: %v", err)
	}
	_ = st2.Close()
	st3, err := Open(dbPath)
	if err != nil {
		t.Fatalf("second re-open failed: %v", err)
	}
	defer st3.Close()

	rec, err := st3.GetOCPSourceByName("legacy-ocp")
	if err != nil || rec == nil {
		t.Fatalf("GetOCPSourceByName after migration failed: %+v err=%v", rec, err)
	}
	if rec.HasAdminCredential() || rec.AKOrUser != "q-ak" {
		t.Fatalf("unexpected migrated ocp record: %+v", rec)
	}

	// 3. 配置独立管理凭证并验证 ListOCPSources 与 RotateMasterKey 双密文重加密
	aCT, aNonce, _ := v1.Encrypt([]byte("AdminPass#1"), vault.OCPSourceAdminAAD("legacy-ocp"))
	rec.AdminAuthType = "basic"
	rec.AdminAKOrUser = "ocp_admin"
	rec.AdminSKCiphertext = aCT
	rec.AdminSKNonce = aNonce
	if err := st3.UpdateOCPSource(*rec); err != nil {
		t.Fatalf("UpdateOCPSource failed: %v", err)
	}

	list, err := st3.ListOCPSources()
	if err != nil || len(list) != 1 || !list[0].AdminConfigured || list[0].AdminAuthType != "basic" || list[0].AdminAKOrUser != "ocp_admin" {
		t.Fatalf("ListOCPSources unexpected: %+v err=%v", list, err)
	}

	k2, _ := vault.GenerateMasterKey(filepath.Join(dir, "m2.key"))
	v2, _ := vault.New(k2)
	defer v2.Close()
	rotated, err := st3.RotateMasterKey(v1, v2)
	if err != nil || rotated != 2 {
		t.Fatalf("expected 2 rotated OCP secrets (query+admin), got %d err=%v", rotated, err)
	}

	recAfter, _ := st3.GetOCPSourceByName("legacy-ocp")
	qPT, err := v2.Decrypt(recAfter.SKCiphertext, recAfter.SKNonce, vault.OCPSourceAAD("legacy-ocp"))
	if err != nil || string(qPT) != "QuerySK#1" {
		t.Fatalf("query secret decrypt after rotate failed: %q err=%v", qPT, err)
	}
	aPT, err := v2.Decrypt(recAfter.AdminSKCiphertext, recAfter.AdminSKNonce, vault.OCPSourceAdminAAD("legacy-ocp"))
	if err != nil || string(aPT) != "AdminPass#1" {
		t.Fatalf("admin secret decrypt after rotate failed: %q err=%v", aPT, err)
	}

	// 4. 清空管理凭证
	recAfter.AdminAuthType = ""
	recAfter.AdminAKOrUser = ""
	recAfter.AdminSKCiphertext = nil
	recAfter.AdminSKNonce = nil
	if err := st3.UpdateOCPSource(*recAfter); err != nil {
		t.Fatalf("clear admin failed: %v", err)
	}
	recCleared, _ := st3.GetOCPSourceByName("legacy-ocp")
	if recCleared.HasAdminCredential() {
		t.Fatalf("expected HasAdminCredential=false after clear")
	}
}

func TestProbePoolsMigration5RolesAndRotate(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy_pools.db")

	st1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := vault.GenerateMasterKey(filepath.Join(dir, "m1.key"))
	v1, _ := vault.New(k1)
	defer v1.Close()

	roCT, roNonce, _ := v1.Encrypt([]byte(`["RoLegacy#1"]`), vault.ProbePoolAAD("readonly"))
	_, err = st1.db.Exec(`
		DELETE FROM meta_kv WHERE k = ?;
		DROP TABLE probe_pools;
		CREATE TABLE probe_pools (
			pool_type      TEXT PRIMARY KEY CHECK (pool_type IN ('admin', 'readonly')),
			item_count     INTEGER NOT NULL DEFAULT 0,
			pwd_ciphertext BLOB NOT NULL,
			pwd_nonce      BLOB NOT NULL,
			updated_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
	`, metaKeyMigrationProbePoolsV2)
	if err != nil {
		t.Fatalf("setup legacy probe_pools: %v", err)
	}
	if _, err := st1.db.Exec(
		`INSERT INTO probe_pools (pool_type, item_count, pwd_ciphertext, pwd_nonce) VALUES ('readonly', 1, ?, ?)`,
		roCT, roNonce,
	); err != nil {
		t.Fatalf("insert legacy probe_pool: %v", err)
	}
	_ = st1.Close()

	// 重开自动无损迁移，且二次打开幂等
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated probe_pools failed: %v", err)
	}
	_ = st2.Close()
	st3, err := Open(dbPath)
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	defer st3.Close()

	// 写入其余 4 类运维池并验证列表顺序
	for _, role := range []string{"admin", "sync", "monitor", "archive"} {
		ct, nonce, _ := v1.Encrypt([]byte(`["Pwd_`+role+`"]`), vault.ProbePoolAAD(role))
		if err := st3.UpsertProbePool(role, 1, ct, nonce); err != nil {
			t.Fatalf("UpsertProbePool %s failed: %v", role, err)
		}
	}
	pools, err := st3.ListProbePools()
	if err != nil || len(pools) != 5 {
		t.Fatalf("expected 5 probe pools, got %+v err=%v", pools, err)
	}
	wantOrder := []string{"admin", "readonly", "sync", "monitor", "archive"}
	for i, w := range wantOrder {
		if pools[i].PoolType != w {
			t.Fatalf("pool order[%d] = %q, want %q", i, pools[i].PoolType, w)
		}
	}

	// RotateMasterKey 必须重加密全部 5 类池
	k2, _ := vault.GenerateMasterKey(filepath.Join(dir, "m2.key"))
	v2, _ := vault.New(k2)
	defer v2.Close()
	rot, err := st3.RotateMasterKey(v1, v2)
	if err != nil || rot != 5 {
		t.Fatalf("expected 5 rotated probe_pools, got %d err=%v", rot, err)
	}
	for _, role := range wantOrder {
		ct, nonce, _, found, err := st3.GetProbePool(role)
		if err != nil || !found {
			t.Fatalf("GetProbePool %s failed: found=%t err=%v", role, found, err)
		}
		pt, err := v2.Decrypt(ct, nonce, vault.ProbePoolAAD(role))
		if err != nil || len(pt) == 0 {
			t.Fatalf("decrypt %s after rotate failed: %v", role, err)
		}
	}
}

func TestMigrateSecretPresetsRoleKeyAndKnownAliases(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy_presets.db")

	// 1. 模拟旧版无 role_key 列的 secret_presets 与 role_templates
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacySQL := `
	CREATE TABLE meta_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
	CREATE TABLE secret_presets (
		name TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '',
		pwd_ciphertext BLOB NOT NULL, pwd_nonce BLOB NOT NULL,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE role_templates (
		role_key TEXT PRIMARY KEY, display_name TEXT NOT NULL, enabled_default INTEGER NOT NULL DEFAULT 1,
		username_pattern TEXT NOT NULL, password_strategy TEXT NOT NULL, password_preset TEXT NOT NULL DEFAULT '',
		mysql_spec_json TEXT NOT NULL DEFAULT '{}', oracle_spec_json TEXT NOT NULL DEFAULT '{}',
		description TEXT NOT NULL DEFAULT '', updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	INSERT INTO role_templates (role_key, display_name, username_pattern, password_strategy, password_preset)
	VALUES ('sync', '同步', 'sync_{tenant}', 'vault_preset', 'custom_oms_pwd');
	INSERT INTO secret_presets (name, description, pwd_ciphertext, pwd_nonce) VALUES
		('custom_oms_pwd', 'OMS绑定', X'01', X'02'),
		('admin_default', '管理员', X'01', X'02'),
		('ro_shared', '只读', X'01', X'02'),
		('shared_common', '通用', X'01', X'02');
	`
	if _, err := rawDB.Exec(legacySQL); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	// 2. Open 触发一次迁移并智能回填 role_key
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open legacy presets db failed: %v", err)
	}
	list, err := st.ListSecretPresets()
	if err != nil {
		t.Fatal(err)
	}
	roleByName := make(map[string]string, len(list))
	for _, p := range list {
		roleByName[p.Name] = p.RoleKey
	}
	if roleByName["custom_oms_pwd"] != "sync" || roleByName["admin_default"] != "admin" || roleByName["ro_shared"] != "readonly" || roleByName["shared_common"] != "" {
		t.Fatalf("unexpected backfilled roles: %+v", roleByName)
	}

	// 手工把 admin_default 改为通用("")，再次打开不应被迁移脚本覆盖复活
	if err := st.UpdateSecretPresetMeta("admin_default", "", "改为通用"); err != nil {
		t.Fatalf("UpdateSecretPresetMeta failed: %v", err)
	}
	_ = st.Close()

	st2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	info, err := st2.GetSecretPresetInfo("admin_default")
	if err != nil || info == nil || info.RoleKey != "" || info.Description != "改为通用" {
		t.Fatalf("expected user-modified role_key preserved across reopen, got %+v err=%v", info, err)
	}

	// 3. ListKnownSystemAliases 应合并 tenants.alias 与 provision_jobs.system_alias 并去重过滤 [SYS
	cid, _ := st2.UpsertCluster(ClusterRecord{ClusterName: "cl1", SourceType: "direct", OBVersion: "4.3.5.0"})
	_, _ = st2.UpsertTenant(TenantRecord{ClusterID: cid, TenantName: "sys", CompatMode: "mysql", Alias: "[SYS 系统租户]"})
	_, _ = st2.UpsertTenant(TenantRecord{ClusterID: cid, TenantName: "t_pay", CompatMode: "mysql", Alias: "支付核心系统"})
	_ = st2.CreateProvisionJob(ProvisionJobRecord{ID: "j1", ClusterName: "cl1", TenantName: "t_ord", SystemAlias: "订单中心", CompatMode: "mysql", Stage: "completed", PlanJSON: "{}"})
	_ = st2.CreateProvisionJob(ProvisionJobRecord{ID: "j2", ClusterName: "cl1", TenantName: "t_pay2", SystemAlias: "支付核心系统", CompatMode: "mysql", Stage: "completed", PlanJSON: "{}"})

	aliases, err := st2.ListKnownSystemAliases()
	if err != nil {
		t.Fatal(err)
	}
	if len(aliases) != 2 || aliases[0] != "支付核心系统" || aliases[1] != "订单中心" {
		t.Fatalf("unexpected known aliases: %+v", aliases)
	}
}

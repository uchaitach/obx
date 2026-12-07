package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obtool/internal/protocol"
	"obtool/internal/vault"
)

func TestTenantReconcileMigrationPreservesForeignKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	old := `(
		id INTEGER PRIMARY KEY AUTOINCREMENT, cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
		tenant_name TEXT NOT NULL, compat_mode TEXT NOT NULL, alias TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')), onboard_source TEXT NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(cluster_id, tenant_name)
	);`
	_, err = db.Exec(`PRAGMA foreign_keys=ON;` + strings.Replace(schemaDDL, tenantsTableColumns, old, 1) + `
		INSERT INTO clusters(id,cluster_name,source_type,ob_version,obproxy_host) VALUES (1,'c','direct','4.2','localhost');
		INSERT INTO tenants(id,cluster_id,tenant_name,compat_mode,onboard_source) VALUES (7,1,'t','mysql','onboarded'), (100,1,'old','mysql','onboarded');
		DELETE FROM tenants WHERE id = 100;
		INSERT INTO tenant_accounts(id,tenant_id,role_type,username) VALUES (8,7,'admin','root');
		INSERT INTO usage_history(os_uid,tenant_id,use_count) VALUES (1,7,3);
		INSERT INTO transfer_tasks(id,task_type,os_uid,os_user,tenant_id,account_id,tool_version,params_summary,output_or_input,status,log_path)
		VALUES ('job','dump',1,'root',7,8,'v1','{}','p','success','l');
	`)
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for table, count := range map[string]int{"tenants": 1, "tenant_accounts": 1, "usage_history": 1, "transfer_tasks": 1} {
			var found int
			if err := st.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&found); err != nil || found != count {
				t.Fatalf("%s count = %d, err = %v", table, found, err)
			}
		}
		var enabled int
		if err := st.db.QueryRow(`PRAGMA foreign_keys`).Scan(&enabled); err != nil || enabled != 1 {
			t.Fatalf("foreign_keys = %d, err = %v", enabled, err)
		}
		var marker int
		if err := st.db.QueryRow(`SELECT 1 FROM pragma_foreign_key_check LIMIT 1`).Scan(&marker); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("foreign_key_check: %v", err)
		}
		if done, ok, err := st.GetMeta(metaKeyMigrationTenantsReconcileV1); err != nil || !ok || done != "done" {
			t.Fatalf("migration marker %q, %t, %v", done, ok, err)
		}
		if i == 1 {
			id, err := st.UpsertTenant(TenantRecord{ClusterID: 1, TenantName: "new", CompatMode: "mysql"})
			if err != nil || id <= 100 {
				t.Fatalf("new tenant ID = %d, err = %v", id, err)
			}
		}
		_ = st.Close()
	}
}

func TestTenantReconcileSwapRotateAndPurge(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, err := vault.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	newVault, err := vault.New(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer newVault.Close()

	cid, err := st.UpsertCluster(ClusterRecord{ClusterName: "c", SourceType: "direct", OBVersion: "4.3", OBProxyHost: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"a", "b"} {
		id, err := st.UpsertTenant(TenantRecord{ClusterID: cid, TenantName: name, CompatMode: "mysql", OBTenantID: int64(1001 + i)})
		if err != nil {
			t.Fatal(err)
		}
		ct, nonce, err := v.Encrypt([]byte("password-"+name), vault.AccountAAD("c", name, "root"))
		if err != nil {
			t.Fatal(err)
		}
		accountID, err := st.UpsertTenantAccount(AccountRecord{TenantID: id, Username: "root", RoleType: "admin", PwdCiphertext: ct, PwdNonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.RecordUsage(42, id); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateTransferTask(TransferTaskRecord{ID: name, TaskType: "dump", TenantID: id, AccountID: accountID, Status: "success"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.RecordAuthFailure("c", name, "root", i+2, time.Minute, true, "failure"); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.InsertAuditLog(protocol.AuditLogEntry{Action: "old", TargetTenant: "a", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProvisionJob(ProvisionJobRecord{ID: "job", ClusterName: "c", TenantName: "a", CompatMode: "mysql", WorkloadType: "oltp", Stage: "completed", PlanJSON: "{}"}); err != nil {
		t.Fatal(err)
	}
	before, err := st.ListTenantIdentities(cid)
	if err != nil || len(before) != 2 {
		t.Fatalf("local identities = %+v, err = %v", before, err)
	}
	swap := []TenantChange{
		{Before: before[0], Name: "b", Status: "active", OBTenantID: 1001},
		{Before: before[1], Name: "a", Status: "active", OBTenantID: 1002},
	}
	if err := st.ApplyTenantChanges(ctx, newVault, swap); err == nil {
		t.Fatal("rename with the wrong key committed")
	}
	beforeFailure, err := st.ListTenantIdentities(cid)
	if err != nil || len(beforeFailure) != 2 || beforeFailure[0] != before[0] || beforeFailure[1] != before[1] {
		t.Fatalf("failed rename changed tenant rows: %+v, %v", beforeFailure, err)
	}
	if err := st.ApplyTenantChanges(ctx, v, swap); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyTenantChanges(ctx, v, swap); !errors.Is(err, ErrTenantReconcileStale) {
		t.Fatalf("replayed swap: %v", err)
	}
	for name, threshold := range map[string]int{"a": 3, "b": 2} {
		got, err := st.GetAuthBreaker("c", name, "root")
		if err != nil || got == nil || got.Threshold != threshold {
			t.Fatalf("cooldown after swap for %s: %+v, %v", name, got, err)
		}
	}
	after, err := st.ListTenantIdentities(cid)
	if err != nil || len(after) != 2 {
		t.Fatalf("local identities = %+v, err = %v", after, err)
	}
	if err := st.ApplyTenantChanges(ctx, v, []TenantChange{{Before: after[0], Name: "b", Status: "missing", OBTenantID: 1001, MissingReason: "recreated"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := st.RotateMasterKey(v, newVault); err != nil || n != 2 {
		t.Fatalf("key rotation counted %d, err = %v", n, err)
	}
	for i, name := range []string{"b", "a"} {
		account, err := st.GetAccount(before[i].ID, "root")
		if err != nil || account == nil {
			t.Fatalf("account %s: %+v, err = %v", name, account, err)
		}
		plain, err := newVault.Decrypt(account.PwdCiphertext, account.PwdNonce, vault.AccountAAD("c", name, "root"))
		if err != nil || string(plain) != "password-"+before[i].TenantName {
			t.Fatalf("password did not follow tenant identity %d: %v", before[i].ID, err)
		}
		vault.ZeroBytes(plain)
	}
	missing, _, err := st.GetTenantByID(before[0].ID)
	if err != nil || missing == nil || missing.MissingAt == nil || missing.MissingAt.Location() != time.UTC || missing.MissingReason != "recreated" {
		t.Fatalf("missing tenant record = %+v, err = %v", missing, err)
	}
	if tRec, _, err := st.GetTenantByKey("c", "b"); err != nil || tRec != nil {
		t.Fatalf("name lookup exposed missing tenant: %+v, %v", tRec, err)
	}
	if br, err := st.GetAuthBreaker("c", "b", "root"); err != nil || br != nil {
		t.Fatalf("missing tenant cooldown: %+v, %v", br, err)
	}
	replacement, err := st.UpsertTenant(TenantRecord{ClusterID: cid, TenantName: "b", CompatMode: "mysql", OBTenantID: 1003})
	if err != nil || replacement == before[0].ID {
		t.Fatalf("same-name replacement = %d, err = %v", replacement, err)
	}
	if _, err := st.RecordAuthFailure("c", "b", "root", 2, time.Minute, true, "failure"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PurgeMissingTenants(ctx, []int64{before[0].ID, replacement}); !errors.Is(err, ErrTenantPurgeIneligible) {
		t.Fatalf("mixed purge: %v", err)
	}
	purged, err := st.PurgeMissingTenants(ctx, []int64{before[0].ID})
	if err != nil || purged.DeletedTenants != 1 || purged.DeletedAccounts != 1 || purged.DeletedTasks != 1 {
		t.Fatalf("purge = %+v, err = %v", purged, err)
	}
	if br, err := st.GetAuthBreaker("c", "b", "root"); err != nil || br == nil {
		t.Fatalf("purge removed replacement cooldown: %+v, %v", br, err)
	}
	var count int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM usage_history WHERE tenant_id = ?`, before[0].ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("purge retained usage history: %d, %v", count, err)
	}
	audits, err := st.QueryAuditLogs(AuditFilter{Action: "old"})
	if err != nil || len(audits) != 1 || audits[0].TargetTenant != "a" {
		t.Fatalf("audit history changed: %+v, %v", audits, err)
	}
	job, err := st.GetProvisionJob("job")
	if err != nil || job == nil || job.TenantName != "a" {
		t.Fatalf("provision history changed: %+v, %v", job, err)
	}
}

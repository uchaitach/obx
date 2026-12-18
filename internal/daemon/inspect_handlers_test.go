package daemon

import (
	"context"
	"strings"
	"testing"

	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/vault"
)

type fakeInspectDBSession struct {
	execLog   []string
	queryLog  []string
	execErr   error
	execErrOn string // optional substring to fail only matching Exec SQL
	onQuery   func(sqlStr string) ([]string, [][]ob.Cell, error)
}

func (f *fakeInspectDBSession) Ping(context.Context) error { return nil }
func (f *fakeInspectDBSession) Close() error               { return nil }
func (f *fakeInspectDBSession) Exec(_ context.Context, sqlStr string) (int64, error) {
	f.execLog = append(f.execLog, sqlStr)
	if f.execErr != nil && (f.execErrOn == "" || strings.Contains(sqlStr, f.execErrOn)) {
		return 0, f.execErr
	}
	return 0, nil
}
func (f *fakeInspectDBSession) Query(ctx context.Context, sqlStr string) (*ob.QueryResult, error) {
	f.queryLog = append(f.queryLog, sqlStr)
	cols, rows, err := f.onQuery(sqlStr)
	if err != nil {
		return nil, err
	}
	return &ob.QueryResult{Columns: cols, Rows: rows}, nil
}
func (f *fakeInspectDBSession) QueryStream(_ context.Context, sqlStr string, fn func(columns []string, row []ob.Cell) error) error {
	f.queryLog = append(f.queryLog, sqlStr)
	cols, rows, err := f.onQuery(sqlStr)
	if err != nil {
		return err
	}
	if err := fn(cols, nil); err != nil {
		return err
	}
	for _, r := range rows {
		if err := fn(cols, r); err != nil {
			return err
		}
	}
	return nil
}

func TestInspectRBACVaultGateAndSysFallback(t *testing.T) {
	// 1. Admin server in PROD with vault passphrase enabled -> tests vault gate, policy, custom CRUD, SQL preview, audit
	srvAdmin, cliAdmin, stAdmin, _ := startTestServer(t, "admin", false)
	srvAdmin.cfg.Env = config.EnvProd
	hash, err := vault.HashPassphrase("Vault#2026!")
	if err != nil {
		t.Fatal(err)
	}
	if err := stAdmin.SetMeta(store.MetaKeyRevealPassphraseHash, hash); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Seed cluster with sys main cred (no sys_ro) to verify fallback to sys_admin with read-only guard
	ctSys, nonceSys, err := srvAdmin.vault.Encrypt([]byte("SysPass#1"), vault.ClusterSysAAD("ob_prod_01", "root"))
	if err != nil {
		t.Fatal(err)
	}
	cid, err := stAdmin.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_prod_01", SourceType: "direct", OBVersion: "4.3.5.0",
		OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
		SysUser: "root", SysPwdCiphertext: ctSys, SysPwdNonce: nonceSys,
	})
	if err != nil {
		t.Fatal(err)
	}
	tidMissing, err := stAdmin.UpsertTenant(store.TenantRecord{
		ClusterID: cid, TenantName: "t_missing", OBTenantID: 1009, CompatMode: "mysql", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeMissing, _, err := stAdmin.GetTenantByID(tidMissing)
	if err != nil || beforeMissing == nil {
		t.Fatalf("GetTenantByID: %v", err)
	}
	if err := stAdmin.ApplyTenantChanges(ctx, srvAdmin.vault, []store.TenantChange{{
		Before: store.TenantIdentity{
			ID: beforeMissing.ID, ClusterID: beforeMissing.ClusterID, ClusterName: beforeMissing.ClusterName,
			TenantName: beforeMissing.TenantName, Status: beforeMissing.Status, OBTenantID: beforeMissing.OBTenantID,
		},
		Name: "t_missing", Status: "missing", OBTenantID: 1009, MissingReason: "deleted",
	}}); err != nil {
		t.Fatal(err)
	}

	// Custom scenario upsert MUST require vault passphrase in prod
	customReq := protocol.InspectUpsertScenarioReq{
		Key: "custom_ping", Name: "自定义探活", Scope: "cluster", Channel: "sys", Consistency: "strong",
		AllowedRoles: []string{"admin", "viewer"},
		Variants:     []protocol.InspectSQLVariant{{Title: "ping", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 1 AS ok"}},
	}
	if _, err := cliAdmin.UpsertInspectScenario(ctx, customReq); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault passphrase required in prod, got: %v", err)
	}
	ctxVault := client.WithVaultPassphrase(ctx, "Vault#2026!")
	saved, err := cliAdmin.UpsertInspectScenario(ctxVault, customReq)
	if err != nil {
		t.Fatalf("UpsertInspectScenario with vault passphrase failed: %v", err)
	}
	if saved.Key != "custom_ping" || len(saved.Variants) != 1 {
		t.Fatalf("unexpected saved custom scenario: %+v", saved)
	}

	// Deleting a builtin scenario must be rejected
	if err := cliAdmin.DeleteInspectScenario(ctxVault, "cluster_topology"); err == nil {
		t.Fatal("expected rejection when deleting builtin cluster_topology scenario")
	}
	if err := cliAdmin.DeleteInspectScenario(ctxVault, "cluster_leader_dist"); err == nil {
		t.Fatal("expected rejection when deleting builtin scenario")
	}

	// Running against a missing tenant must be blocked
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "tenant_top_tables", ClusterName: "ob_prod_01", TenantName: "t_missing",
	}); err == nil {
		t.Fatalf("expected missing tenant error, got nil")
	}

	// Stub DB session opener to verify dual read-only guard and sys_admin fallback
	origOpen := openInspectSession
	t.Cleanup(func() { openInspectSession = origOpen })
	var capturedSess *fakeInspectDBSession
	var capturedCfg ob.ConnConfig
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		capturedCfg = cfg
		capturedSess = &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: "1"}}}, nil
			},
		}
		return capturedSess, nil
	}

	runResp, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_ping", ClusterName: "ob_prod_01",
	})
	if err != nil {
		t.Fatalf("RunInspectScenario custom_ping failed: %v", err)
	}
	if runResp.ExecutedChannel != "sys_admin" || capturedCfg.TenantName != "sys" {
		t.Fatalf("expected sys_admin fallback on sys tenant, got channel=%s cfg=%+v", runResp.ExecutedChannel, capturedCfg)
	}
	foundRO, foundTimeout := false, false
	for _, ex := range capturedSess.execLog {
		if strings.Contains(ex, "transaction_read_only = 1") {
			foundRO = true
		}
		if strings.Contains(ex, "ob_query_timeout = 30000000") {
			foundTimeout = true
		}
	}
	if !foundRO || !foundTimeout {
		t.Fatalf("expected SET SESSION transaction_read_only = 1 and ob_query_timeout = 30000000, execLog=%v", capturedSess.execLog)
	}

	// Verify per-run TimeoutSeconds override propagates to ob_query_timeout and invalid bounds are rejected
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_ping", ClusterName: "ob_prod_01", TimeoutSeconds: 90,
	}); err != nil {
		t.Fatalf("RunInspectScenario with TimeoutSeconds=90 failed: %v", err)
	}
	found90 := false
	for _, ex := range capturedSess.execLog {
		if strings.Contains(ex, "ob_query_timeout = 90000000") {
			found90 = true
		}
	}
	if !found90 {
		t.Fatalf("expected SET SESSION ob_query_timeout = 90000000 on override, execLog=%v", capturedSess.execLog)
	}
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_ping", ClusterName: "ob_prod_01", TimeoutSeconds: 121,
	}); err == nil {
		t.Fatal("expected rejection for TimeoutSeconds > 120")
	}

	// Verify Oracle mode prepends SET ob_query_timeout before SET TRANSACTION READ ONLY
	tidOra, err := stAdmin.UpsertTenant(store.TenantRecord{
		ClusterID: cid, TenantName: "t_ora_to", OBTenantID: 1011, CompatMode: "oracle", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctOra, nonceOra, err := srvAdmin.vault.Encrypt([]byte("OraPass#1"), vault.AccountAAD("ob_prod_01", "t_ora_to", "app_ro"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stAdmin.UpsertTenantAccount(store.AccountRecord{
		TenantID: tidOra, RoleType: "readonly", Username: "app_ro", IsDefault: true,
		CredentialStatus: "managed", PwdCiphertext: ctOra, PwdNonce: nonceOra,
	}); err != nil {
		t.Fatal(err)
	}
	oraCustomReq := protocol.InspectUpsertScenarioReq{
		Key: "custom_ora_to", Name: "Oracle超时验证", Scope: "tenant", Channel: "tenant_ro", Consistency: "weak",
		AllowedRoles: []string{"admin"},
		Variants:     []protocol.InspectSQLVariant{{Title: "ora", OBVersionRange: "4.x", CompatMode: "oracle", SQL: "SELECT 1 FROM DUAL"}},
	}
	if _, err := cliAdmin.UpsertInspectScenario(ctxVault, oraCustomReq); err != nil {
		t.Fatalf("UpsertInspectScenario custom_ora_to: %v", err)
	}
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_ora_to", ClusterName: "ob_prod_01", TenantName: "t_ora_to", TimeoutSeconds: 45,
	}); err != nil {
		t.Fatalf("RunInspectScenario custom_ora_to failed: %v", err)
	}
	if len(capturedSess.queryLog) == 0 ||
		!strings.Contains(capturedSess.queryLog[0], "SET ob_query_timeout = 45000000;") ||
		!strings.Contains(capturedSess.queryLog[0], "SET ob_read_consistency = 'WEAK';") ||
		!strings.Contains(capturedSess.queryLog[0], "SET TRANSACTION READ ONLY;") {
		t.Fatalf("expected Oracle session timeout+weak+readonly prefix, got: %v", capturedSess.queryLog)
	}
	if err := cliAdmin.DeleteInspectScenario(ctxVault, "custom_ora_to"); err != nil {
		t.Fatalf("cleanup custom_ora_to: %v", err)
	}

	// Verify SET SESSION ob_query_timeout failure aborts query
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		return &fakeInspectDBSession{
			execErr:   context.DeadlineExceeded,
			execErrOn: "ob_query_timeout",
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				t.Fatalf("query must not execute when SET SESSION ob_query_timeout fails")
				return nil, nil, nil
			},
		}, nil
	}
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_ping", ClusterName: "ob_prod_01",
	}); err == nil || !strings.Contains(err.Error(), "ob_query_timeout") {
		t.Fatalf("expected ob_query_timeout error propagation, got: %v", err)
	}
	// Restore stub for subsequent checks
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		capturedCfg = cfg
		capturedSess = &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: "1"}}}, nil
			},
		}
		return capturedSess, nil
	}

	// Admin SQL preview works
	prev, err := cliAdmin.PreviewInspectScenarioSQL(ctx, "cluster_leader_dist")
	if err != nil || len(prev.Items) < 2 {
		t.Fatalf("PreviewInspectScenarioSQL failed: %v %+v", err, prev)
	}

	// Verify SET SESSION transaction_read_only = 1 failure aborts query instead of executing unprotected
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		return &fakeInspectDBSession{
			execErr: context.DeadlineExceeded,
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				t.Fatalf("query must not execute when SET SESSION transaction_read_only fails")
				return nil, nil, nil
			},
		}, nil
	}
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_ping", ClusterName: "ob_prod_01",
	}); err == nil || !strings.Contains(err.Error(), "只读会话保护") {
		t.Fatalf("expected read-only session error propagation, got: %v", err)
	}

	// Verify SET SESSION ob_read_consistency = 'WEAK' failure aborts query instead of silently degrading to STRONG
	weakCustomReq := protocol.InspectUpsertScenarioReq{
		Key: "custom_weak_ping", Name: "弱读护栏校验", Scope: "cluster", Channel: "sys", Consistency: "weak",
		AllowedRoles: []string{"admin"},
		Variants:     []protocol.InspectSQLVariant{{Title: "weak", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 1"}},
	}
	if _, err := cliAdmin.UpsertInspectScenario(ctxVault, weakCustomReq); err != nil {
		t.Fatalf("UpsertInspectScenario custom_weak_ping: %v", err)
	}
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		return &fakeInspectDBSession{
			execErr:   context.DeadlineExceeded,
			execErrOn: "ob_read_consistency",
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				t.Fatalf("query must not execute when SET SESSION ob_read_consistency = 'WEAK' fails")
				return nil, nil, nil
			},
		}, nil
	}
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_weak_ping", ClusterName: "ob_prod_01",
	}); err == nil || !strings.Contains(err.Error(), "弱读会话保护") {
		t.Fatalf("expected weak-read session error propagation, got: %v", err)
	}
	if err := cliAdmin.DeleteInspectScenario(ctxVault, "custom_weak_ping"); err != nil {
		t.Fatalf("cleanup custom_weak_ping: %v", err)
	}

	// Verify tenant_ro channel NEVER silently escalates to tenant admin when readonly account is missing
	tidOnlyAdmin, err := stAdmin.UpsertTenant(store.TenantRecord{
		ClusterID: cid, TenantName: "t_admin_only", OBTenantID: 1010, CompatMode: "mysql", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctAdm, nonceAdm, err := srvAdmin.vault.Encrypt([]byte("AdmPass#1"), vault.AccountAAD("ob_prod_01", "t_admin_only", "root"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stAdmin.UpsertTenantAccount(store.AccountRecord{
		TenantID: tidOnlyAdmin, RoleType: "admin", Username: "root", IsDefault: true,
		CredentialStatus: "managed", PwdCiphertext: ctAdm, PwdNonce: nonceAdm,
	}); err != nil {
		t.Fatal(err)
	}
	roCustomReq := protocol.InspectUpsertScenarioReq{
		Key: "custom_ro_only", Name: "只读通道校验", Scope: "tenant", Channel: "tenant_ro", Consistency: "weak",
		AllowedRoles: []string{"admin", "viewer"},
		Variants:     []protocol.InspectSQLVariant{{Title: "ro", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 1"}},
	}
	if _, err := cliAdmin.UpsertInspectScenario(ctxVault, roCustomReq); err != nil {
		t.Fatalf("UpsertInspectScenario custom_ro_only: %v", err)
	}
	if _, err := cliAdmin.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_ro_only", ClusterName: "ob_prod_01", TenantName: "t_admin_only",
	}); err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Fatalf("expected tenant_ro to refuse escalation to admin, got: %v", err)
	}
	if err := cliAdmin.DeleteInspectScenario(ctxVault, "custom_ro_only"); err != nil {
		t.Fatalf("cleanup custom_ro_only: %v", err)
	}

	// Delete custom scenario requires vault passphrase and writes audit
	if err := cliAdmin.DeleteInspectScenario(ctx, "custom_ping"); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault passphrase required on delete, got: %v", err)
	}
	if err := cliAdmin.DeleteInspectScenario(ctxVault, "custom_ping"); err != nil {
		t.Fatalf("DeleteInspectScenario failed: %v", err)
	}
	logs, err := cliAdmin.ListAudit(ctx, "inspect.run", 10)
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected inspect.run audit log, got %+v err=%v", logs, err)
	}

	// 2. Viewer server -> strict RBAC isolation & SQL redaction
	srvViewer, cliViewer, stViewer, _ := startTestServer(t, "viewer", false)
	srvViewer.cfg.Env = config.EnvProd
	_, err = stViewer.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_prod_01", SourceType: "direct", OBVersion: "4.3.5.0",
		OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Viewer must NOT see cluster_topology or cluster_leader_dist (admin-only by default), and must see tenant builtins without SQL
	vList, err := cliViewer.ListInspectScenarios(ctx, true, "")
	if err != nil {
		t.Fatalf("viewer ListInspectScenarios: %v", err)
	}
	for _, sc := range vList {
		if sc.Key == "cluster_topology" || sc.Key == "cluster_leader_dist" {
			t.Fatalf("viewer should not see default admin-only cluster scenario %q", sc.Key)
		}
		if len(sc.Variants) > 0 {
			t.Fatalf("viewer must not receive raw SQL variants")
		}
	}
	// Viewer gets empty cluster targets when no cluster scenario is authorized
	targets, err := cliViewer.ListInspectTargets(ctx)
	if err != nil || len(targets.Clusters) != 0 {
		t.Fatalf("expected empty targets for viewer without cluster scenario access, got %+v err=%v", targets, err)
	}
	// Viewer blocked from running unauthorized cluster scenarios, viewing SQL, or managing policy
	if _, err := cliViewer.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "cluster_topology", ClusterName: "ob_prod_01",
	}); err == nil {
		t.Fatal("viewer must be denied unauthorized cluster_topology scenario")
	}
	if _, err := cliViewer.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "cluster_leader_dist", ClusterName: "ob_prod_01",
	}); err == nil {
		t.Fatal("viewer must be denied unauthorized cluster scenario")
	}
	if _, err := cliViewer.PreviewInspectScenarioSQL(ctx, "tenant_top_tables"); err == nil {
		t.Fatal("viewer must be denied SQL preview")
	}
	if _, err := cliViewer.UpdateInspectScenarioPolicy(ctx, "cluster_leader_dist", protocol.InspectPolicyUpdateReq{
		AllowedRoles: []string{"admin", "viewer"},
	}); err == nil {
		t.Fatal("viewer must be denied policy update")
	}

	// Once admin authorizes cluster_leader_dist for viewer, viewer sees targets and can run it
	if err := stViewer.UpsertInspectBuiltinOverride("cluster_leader_dist", true, []string{"admin", "viewer"}); err != nil {
		t.Fatal(err)
	}
	targetsAfter, err := cliViewer.ListInspectTargets(ctx)
	if err != nil || len(targetsAfter.Clusters) != 1 || targetsAfter.Clusters[0].ClusterName != "ob_prod_01" {
		t.Fatalf("expected viewer to see desensitized cluster target after authorization, got %+v err=%v", targetsAfter, err)
	}
}

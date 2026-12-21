package daemon

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	for _, bKey := range []string{"cluster_topology", "cluster_leader_dist", "cluster_health_ops", "cluster_recent_events"} {
		if err := cliAdmin.DeleteInspectScenario(ctxVault, bKey); err == nil {
			t.Fatalf("expected rejection when deleting builtin scenario %q", bKey)
		}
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

	// Verify SET SESSION ob_query_timeout failure aborts query (clear 10s debounce cache first)
	srvAdmin.inspectGuard.ClearCache()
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

	// Viewer must NOT see any default admin-only cluster scenarios, and must see tenant builtins without SQL
	vList, err := cliViewer.ListInspectScenarios(ctx, true, "")
	if err != nil {
		t.Fatalf("viewer ListInspectScenarios: %v", err)
	}
	for _, sc := range vList {
		if sc.Scope == "cluster" {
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
	// Viewer must NOT receive admin-only OBProxyHost/OBProxyPort, while still getting TenantCount.
	if err := stViewer.UpsertInspectBuiltinOverride("cluster_leader_dist", true, []string{"admin", "viewer"}); err != nil {
		t.Fatal(err)
	}
	targetsAfter, err := cliViewer.ListInspectTargets(ctx)
	if err != nil || len(targetsAfter.Clusters) != 1 || targetsAfter.Clusters[0].ClusterName != "ob_prod_01" {
		t.Fatalf("expected viewer to see desensitized cluster target after authorization, got %+v err=%v", targetsAfter, err)
	}
	if targetsAfter.Clusters[0].OBProxyHost != "" || targetsAfter.Clusters[0].OBProxyPort != 0 {
		t.Fatalf("viewer must not receive OBProxy endpoint in inspect targets, got: %+v", targetsAfter.Clusters[0])
	}
}

func TestInspectDebounceCacheAndClusterConcurrencyLimit(t *testing.T) {
	ctx := context.Background()
	srv, cli, st, _ := startTestServer(t, "admin", false)
	srv.cfg.Env = config.EnvTest
	srv.inspectGuard.cacheTTL = 200 * time.Millisecond

	ctSys, nonceSys, err := srv.vault.Encrypt([]byte("SysPass#1"), vault.ClusterSysAAD("ob_guard_01", "root"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_guard_01", SourceType: "direct", OBVersion: "4.3.5.0",
		OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
		SysUser: "root", SysPwdCiphertext: ctSys, SysPwdNonce: nonceSys,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := cli.UpsertInspectScenario(ctx, protocol.InspectUpsertScenarioReq{
		Key: "custom_guard_test", Name: "防冲击验证", Scope: "cluster", Channel: "sys", Consistency: "strong",
		AllowedRoles: []string{"admin", "viewer"},
		Variants:     []protocol.InspectSQLVariant{{Title: "v1", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 1 AS ok"}},
	}); err != nil {
		t.Fatalf("UpsertInspectScenario failed: %v", err)
	}

	// Reject parallel hint on custom scenario upsert
	if _, err := cli.UpsertInspectScenario(ctx, protocol.InspectUpsertScenarioReq{
		Key: "custom_parallel_bad", Name: "并行拦截", Scope: "cluster", Channel: "sys", Consistency: "strong",
		AllowedRoles: []string{"admin"},
		Variants:     []protocol.InspectSQLVariant{{Title: "bad", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT /*+ PARALLEL(8) */ 1"}},
	}); err == nil || !strings.Contains(err.Error(), "并行") {
		t.Fatalf("expected parallel hint rejection on custom scenario save, got: %v", err)
	}

	origOpen := openInspectSession
	t.Cleanup(func() { openInspectSession = origOpen })

	var dbCalls int64
	var failNext int32
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		atomic.AddInt64(&dbCalls, 1)
		if atomic.LoadInt32(&failNext) == 1 {
			return nil, errors.New("transient db error")
		}
		return &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: "1"}}}, nil
			},
		}, nil
	}

	// 1. First run hits DB; second immediate run hits debounce cache
	r1, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
	if err != nil || r1.Cached || atomic.LoadInt64(&dbCalls) != 1 {
		t.Fatalf("expected 1st run uncached with dbCalls=1, got cached=%v calls=%d err=%v", r1 != nil && r1.Cached, atomic.LoadInt64(&dbCalls), err)
	}
	r2, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
	if err != nil || !r2.Cached || atomic.LoadInt64(&dbCalls) != 1 {
		t.Fatalf("expected 2nd run cached with dbCalls=1, got cached=%v calls=%d err=%v", r2 != nil && r2.Cached, atomic.LoadInt64(&dbCalls), err)
	}

	// 2. Role isolation: cache key for viewer must NOT hit admin's cached entry
	adminKey := buildInspectCacheKey("admin", "custom_guard_test", "ob_guard_01", "", 0, map[string]string{})
	viewerKey := buildInspectCacheKey("viewer", "custom_guard_test", "ob_guard_01", "", 0, map[string]string{})
	if adminKey == viewerKey {
		t.Fatal("cache keys must isolate roles")
	}
	if _, hit := srv.inspectGuard.GetCached(viewerKey); hit {
		t.Fatal("viewer must not hit admin cached snapshot")
	}

	// 3. Updating scenario invalidates cache immediately
	if _, err := cli.UpsertInspectScenario(ctx, protocol.InspectUpsertScenarioReq{
		Key: "custom_guard_test", Name: "防冲击验证v2", Scope: "cluster", Channel: "sys", Consistency: "strong",
		AllowedRoles: []string{"admin", "viewer"},
		Variants:     []protocol.InspectSQLVariant{{Title: "v2", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 2 AS ok"}},
	}); err != nil {
		t.Fatalf("re-upsert failed: %v", err)
	}
	r3, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
	if err != nil || r3.Cached || atomic.LoadInt64(&dbCalls) != 2 {
		t.Fatalf("expected cache invalidation after upsert (dbCalls=2), got cached=%v calls=%d err=%v", r3 != nil && r3.Cached, atomic.LoadInt64(&dbCalls), err)
	}

	// 4. Wait past TTL -> cache expires; failed run must not be cached
	time.Sleep(250 * time.Millisecond)
	atomic.StoreInt32(&failNext, 1)
	if _, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"}); err == nil {
		t.Fatal("expected simulated DB failure")
	}
	atomic.StoreInt32(&failNext, 0)
	r4, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
	if err != nil || r4.Cached || atomic.LoadInt64(&dbCalls) != 4 {
		t.Fatalf("expected failed run not cached and next run succeeds (dbCalls=4), got cached=%v calls=%d err=%v", r4 != nil && r4.Cached, atomic.LoadInt64(&dbCalls), err)
	}

	// 5. Per-cluster concurrency limit = 2: 3rd concurrent run returns 429, and slots release cleanly afterward
	srv.inspectGuard.ClearCache()
	startedCh := make(chan struct{}, 4)
	releaseCh := make(chan struct{})
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		startedCh <- struct{}{}
		<-releaseCh
		return &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: "1"}}}, nil
			},
		}, nil
	}
	errCh := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(to int) {
			_, e := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01", TimeoutSeconds: to})
			errCh <- e
		}(20 + i)
	}
	<-startedCh
	<-startedCh
	// 3rd concurrent execution on the same cluster must be rejected with concurrency limit error
	if _, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01", TimeoutSeconds: 25}); err == nil || !strings.Contains(err.Error(), "并发上限") {
		t.Fatalf("expected 3rd concurrent inspect run to be rejected by concurrency cap, got: %v", err)
	}
	close(releaseCh)
	for i := 0; i < 2; i++ {
		if e := <-errCh; e != nil {
			t.Fatalf("expected in-flight run to finish cleanly, got: %v", e)
		}
	}
	// After release, subsequent run acquires slot normally
	srv.inspectGuard.ClearCache()
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		return &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: "1"}}}, nil
			},
		}, nil
	}
	if _, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01", TimeoutSeconds: 30}); err != nil {
		t.Fatalf("expected post-release inspect run to succeed, got: %v", err)
	}

	// 6. Concurrent scenario update during in-flight execution must block stale write-back into cache
	srv.inspectGuard.ClearCache()
	srv.inspectGuard.cacheTTL = 5 * time.Second
	inFlightEntered := make(chan struct{}, 1)
	inFlightRelease := make(chan struct{})
	var genCalls int64
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		n := atomic.AddInt64(&genCalls, 1)
		if n == 1 {
			inFlightEntered <- struct{}{}
			<-inFlightRelease
		}
		return &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				val := "old"
				if strings.Contains(sqlStr, "3") {
					val = "new"
				}
				return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: val}}}, nil
			},
		}, nil
	}
	doneA := make(chan error, 1)
	go func() {
		_, e := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
		doneA <- e
	}()
	<-inFlightEntered
	// Admin updates scenario SQL while Request A is still in-flight
	if _, err := cli.UpsertInspectScenario(ctx, protocol.InspectUpsertScenarioReq{
		Key: "custom_guard_test", Name: "防冲击验证v3", Scope: "cluster", Channel: "sys", Consistency: "strong",
		AllowedRoles: []string{"admin", "viewer"},
		Variants:     []protocol.InspectSQLVariant{{Title: "v3", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 3 AS ok"}},
	}); err != nil {
		t.Fatalf("concurrent upsert failed: %v", err)
	}
	close(inFlightRelease)
	if e := <-doneA; e != nil {
		t.Fatalf("in-flight Request A failed: %v", e)
	}
	// Request B immediately afterward must NOT hit Request A's stale cached snapshot
	rFresh, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
	if err != nil {
		t.Fatalf("Request B failed: %v", err)
	}
	if rFresh.Cached || atomic.LoadInt64(&genCalls) != 2 || len(rFresh.Tables) == 0 || rFresh.Tables[0].Rows[0][0] != "new" {
		t.Fatalf("expected Request B to bypass stale in-flight write-back and return 'new', got cached=%v calls=%d tables=%+v",
			rFresh.Cached, atomic.LoadInt64(&genCalls), rFresh.Tables)
	}

	// 7. Cancelled client request must NOT write degraded snapshot into cache
	srv.inspectGuard.ClearCache()
	cancelCtx, cancelFn := context.WithCancel(ctx)
	var cancelCalls int64
	openInspectSession = func(qctx context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		n := atomic.AddInt64(&cancelCalls, 1)
		return &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				if n == 1 {
					cancelFn()
					<-qctx.Done()
					return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: "1"}}}, nil
				}
				return []string{"ok"}, [][]ob.Cell{{{Valid: true, Text: "fresh"}}}, nil
			},
		}, nil
	}
	_, _ = cli.RunInspectScenario(cancelCtx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
	// Next healthy request must NOT hit a cached snapshot from the cancelled run
	rAfterCancel, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_guard_test", ClusterName: "ob_guard_01"})
	if err != nil {
		t.Fatalf("post-cancel request failed: %v", err)
	}
	if rAfterCancel.Cached || len(rAfterCancel.Tables) == 0 || rAfterCancel.Tables[0].Rows[0][0] != "fresh" {
		t.Fatalf("cancelled request must never populate debounce cache, got cached=%v tables=%+v", rAfterCancel.Cached, rAfterCancel.Tables)
	}
}

func TestInspectForceRefreshCooldownUserRateLimitAndTargets(t *testing.T) {
	srv, cli, st, _ := startTestServer(t, "admin", false)
	srv.cfg.Env = config.EnvProd
	ctx := context.Background()

	ctSys, nonceSys, err := srv.vault.Encrypt([]byte("SysPass#1"), vault.ClusterSysAAD("ob_rl_01", "root"))
	if err != nil {
		t.Fatal(err)
	}
	cid, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_rl_01", SourceType: "direct", OBVersion: "4.3.5.3",
		OBProxyHost: "10.10.1.5", OBProxyPort: 2883,
		SysUser: "root", SysPwdCiphertext: ctSys, SysPwdNonce: nonceSys,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertTenant(store.TenantRecord{
		ClusterID: cid, TenantName: "t_biz", OBTenantID: 1002, CompatMode: "mysql", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. ListInspectTargets must expose OBProxyHost, OBProxyPort, and TenantCount for searchable cluster picker
	targets, err := cli.ListInspectTargets(ctx)
	if err != nil || targets == nil || len(targets.Clusters) != 1 {
		t.Fatalf("ListInspectTargets failed: %v %+v", err, targets)
	}
	tc := targets.Clusters[0]
	if tc.OBProxyHost != "10.10.1.5" || tc.OBProxyPort != 2883 || tc.TenantCount != 1 {
		t.Fatalf("expected proxy & tenant_count in inspect targets, got: %+v", tc)
	}

	// Deterministic clock for inspectGuard
	fakeNow := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	srv.inspectGuard.nowFn = func() time.Time { return fakeNow }
	srv.inspectGuard.cacheTTL = 10 * time.Second

	if _, err := cli.UpsertInspectScenario(ctx, protocol.InspectUpsertScenarioReq{
		Key: "custom_rl_check", Name: "冷却频控测试", Scope: "cluster", Channel: "sys", Consistency: "strong",
		AllowedRoles: []string{"admin"},
		Params:       []protocol.InspectParamSpec{{Name: "seq", Label: "序号", Type: "int", Default: "1", Min: 1, Max: 100}},
		Variants:     []protocol.InspectSQLVariant{{Title: "v1", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT {{seq}} AS ok"}},
	}); err != nil {
		t.Fatalf("UpsertInspectScenario: %v", err)
	}

	origOpen := openInspectSession
	t.Cleanup(func() { openInspectSession = origOpen })
	var dbCalls int64
	openInspectSession = func(_ context.Context, cfg ob.ConnConfig) (ob.Session, error) {
		n := atomic.AddInt64(&dbCalls, 1)
		return &fakeInspectDBSession{
			onQuery: func(sqlStr string) ([]string, [][]ob.Cell, error) {
				return []string{"call"}, [][]ob.Cell{{{Valid: true, Text: strings.TrimSpace(time.Duration(n).String())}}}, nil
			},
		}, nil
	}

	// 2. Prod ForceRefresh min cooldown = 5s
	r1, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01"})
	if err != nil || r1.Cached || atomic.LoadInt64(&dbCalls) != 1 {
		t.Fatalf("first run failed: cached=%v calls=%d err=%v", r1 != nil && r1.Cached, atomic.LoadInt64(&dbCalls), err)
	}
	fakeNow = fakeNow.Add(3 * time.Second)
	rCooldown, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01", ForceRefresh: true,
	})
	if err != nil || !rCooldown.Cached || rCooldown.RefreshCooldownSeconds != 2 || atomic.LoadInt64(&dbCalls) != 1 {
		t.Fatalf("expected ForceRefresh within 5s prod cooldown to return cached with remain=2s, got cached=%v cooldown=%d calls=%d err=%v",
			rCooldown != nil && rCooldown.Cached, rCooldown.RefreshCooldownSeconds, atomic.LoadInt64(&dbCalls), err)
	}
	fakeNow = fakeNow.Add(3 * time.Second) // total age = 6s >= 5s
	rFresh, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01", ForceRefresh: true,
	})
	if err != nil || rFresh.Cached || rFresh.RefreshCooldownSeconds != 0 || atomic.LoadInt64(&dbCalls) != 2 {
		t.Fatalf("expected ForceRefresh after 5s prod cooldown to hit DB (calls=2), got cached=%v cooldown=%d calls=%d err=%v",
			rFresh != nil && rFresh.Cached, rFresh.RefreshCooldownSeconds, atomic.LoadInt64(&dbCalls), err)
	}

	// 3. Test env ForceRefresh min cooldown = 2s
	srv.cfg.Env = config.EnvTest
	fakeNow = fakeNow.Add(2 * time.Second)
	rTestFresh, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01", ForceRefresh: true,
	})
	if err != nil || rTestFresh.Cached || atomic.LoadInt64(&dbCalls) != 3 {
		t.Fatalf("expected ForceRefresh after 2s test cooldown to hit DB (calls=3), got cached=%v calls=%d err=%v",
			rTestFresh != nil && rTestFresh.Cached, atomic.LoadInt64(&dbCalls), err)
	}

	// 4. Prod per-user + per-cluster sliding 1-minute rate limit = 12 real DB hits (cache hits excluded)
	srv.cfg.Env = config.EnvProd
	fakeNow = fakeNow.Add(2 * time.Minute)
	srv.inspectGuard.ClearCache()
	beforeCalls := atomic.LoadInt64(&dbCalls)
	for i := 1; i <= 12; i++ {
		if _, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{
			ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01",
			Params: map[string]string{"seq": strconv.Itoa(i)},
			// Use distinct timeout to ensure 12 distinct cache misses
			TimeoutSeconds: 10 + i,
		}); err != nil {
			t.Fatalf("expected real DB run #%d/12 to succeed, got: %v", i, err)
		}
	}
	if atomic.LoadInt64(&dbCalls)-beforeCalls != 12 {
		t.Fatalf("expected 12 real DB calls, got %d", atomic.LoadInt64(&dbCalls)-beforeCalls)
	}
	// Cached hit must still succeed without consuming rate quota
	if cachedHit, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01",
		Params: map[string]string{"seq": "1"}, TimeoutSeconds: 11,
	}); err != nil || !cachedHit.Cached {
		t.Fatalf("expected cached hit to bypass rate limit, got cached=%v err=%v", cachedHit != nil && cachedHit.Cached, err)
	}
	// 13th real DB run within 60s must be rejected with rate-limit message
	if _, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01",
		TimeoutSeconds: 50,
	}); err == nil || !strings.Contains(err.Error(), "实时快查已达上限") {
		t.Fatalf("expected 13th real DB run in 60s to be rate-limited, got: %v", err)
	}
	// After 61s window slides, real DB runs succeed again
	fakeNow = fakeNow.Add(61 * time.Second)
	if _, err := cli.RunInspectScenario(ctx, protocol.InspectRunReq{
		ScenarioKey: "custom_rl_check", ClusterName: "ob_rl_01",
		TimeoutSeconds: 50,
	}); err != nil {
		t.Fatalf("expected run after 60s sliding window reset to succeed, got: %v", err)
	}
}

func TestInspectGuardConcurrencyEvictionAndClockSkew(t *testing.T) {
	g := newInspectGuard()
	base := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	var curNano int64 = base.UnixNano()
	g.nowFn = func() time.Time { return time.Unix(0, atomic.LoadInt64(&curNano)) }

	// 1. Concurrent access under -race must enforce exact limit and never race on nowFn / maps
	var allowedCount int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := g.CheckAndRecordUserClusterRun("alice", "prod_c1", 12, 60*time.Second); ok {
				atomic.AddInt64(&allowedCount, 1)
			}
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt64(&allowedCount); got != 12 {
		t.Fatalf("expected exactly 12 allowed runs under concurrency, got %d", got)
	}

	// 2. Clock skew backward must clamp retryAfter to <= window (60s)
	atomic.StoreInt64(&curNano, base.Add(-10*time.Minute).UnixNano())
	ok, retryAfter := g.CheckAndRecordUserClusterRun("alice", "prod_c1", 12, 60*time.Second)
	if ok || retryAfter < 1 || retryAfter > 60 {
		t.Fatalf("expected rate-limited with retryAfter clamped to [1,60], got ok=%v retryAfter=%d", ok, retryAfter)
	}

	// 3. Full active bucket map (> maxRateLimitBuckets within window) strictly bounds memory via stalest-bucket eviction
	g2 := newInspectGuard()
	tCur := base
	g2.nowFn = func() time.Time { return tCur }
	for i := 0; i < maxRateLimitBuckets+50; i++ {
		tCur = tCur.Add(10 * time.Millisecond)
		if ok, _ := g2.CheckAndRecordUserClusterRun("u_"+strconv.Itoa(i), "prod_c1", 12, 60*time.Second); !ok {
			t.Fatalf("expected bucket #%d to be allowed", i)
		}
	}
	g2.mu.Lock()
	bucketLen := len(g2.userClusterHits)
	g2.mu.Unlock()
	if bucketLen > maxRateLimitBuckets {
		t.Fatalf("expected userClusterHits strictly bounded <= %d, got %d", maxRateLimitBuckets, bucketLen)
	}
}

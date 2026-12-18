package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/vault"
)

func startTestServer(t *testing.T, roleForCurrentUser string, requirePassphrase bool) (*Server, *client.Client, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.DefaultConfig("test")
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("/tmp", "obx-*")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Daemon.SocketPath = filepath.Join(sockDir, "obxd.sock")
	cfg.Daemon.DBPath = filepath.Join(dir, "obx.db")
	cfg.Daemon.MasterKeyPath = filepath.Join(dir, "master.key")
	cfg.OSRoleMapping = config.OSRoleMapping{}
	switch roleForCurrentUser {
	case "admin":
		cfg.OSRoleMapping.Admin.Users = []string{u.Username}
	case "viewer":
		cfg.OSRoleMapping.Viewer.Users = []string{u.Username}
	case "operator":
		cfg.OSRoleMapping.Operator.Users = []string{u.Username}
	}

	key, err := vault.GenerateMasterKey(cfg.Daemon.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	vault.ZeroBytes(key)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if requirePassphrase {
		_ = st.SaveVaultPolicyOverride(store.VaultPolicyOverride{
			Guards: &protocol.VaultGuards{Reveal: true},
		})
	}

	srv := NewServer(cfg, st, v)
	startErrCh := make(chan error, 1)
	go func() {
		if serr := srv.Start(); serr != nil {
			startErrCh <- serr
		}
	}()

	cli := client.New(cfg.Daemon.SocketPath)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case serr := <-startErrCh:
			t.Fatalf("server failed to start: %v", serr)
		default:
		}
		if _, err := cli.SessionProfile(context.Background()); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = st.Close()
		srv.currentVault().Close()
		_ = os.RemoveAll(sockDir)
	})
	return srv, cli, st, dir
}

func TestDaemonRBACSecretRevealAndKeyRotate(t *testing.T) {
	_, cli, st, _ := startTestServer(t, "admin", true)
	ctx := context.Background()

	// Set reveal passphrase hash
	hash, err := vault.HashPassphrase("RevealPass!1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(store.MetaKeyRevealPassphraseHash, hash); err != nil {
		t.Fatal(err)
	}

	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		t.Fatalf("SessionProfile: %v", err)
	}
	if prof.Role != auth.RoleAdmin || len(prof.Menus) != 10 || prof.Menus[1].ID != "inspect" || prof.Menus[6].ID != "assets" || !prof.RequireRevealPassword {
		t.Fatalf("unexpected profile: %+v", prof)
	}

	// Upsert cluster + account (SkipVerify=true)
	if err := cli.UpsertCluster(ctx, protocol.ClusterUpsertReq{
		ClusterName: "ob_c1", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}
	if err := cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "ob_c1", TenantName: "t_pay", CompatMode: "mysql",
		RoleType: "readonly", Username: "ro_pay", Password: "SecretRo#2026", IsDefault: true, SkipVerify: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Wrong vault passphrase must fail 403
	_, err = cli.RevealSecret(ctx, protocol.SecretRevealReq{
		ClusterName: "ob_c1", TenantName: "t_pay", Username: "ro_pay", VaultPassphrase: "wrong", Mode: "tui_burn",
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 on wrong reveal passphrase, got %v", err)
	}

	// Correct vault passphrase succeeds
	rev, err := cli.RevealSecret(ctx, protocol.SecretRevealReq{
		ClusterName: "ob_c1", TenantName: "t_pay", Username: "ro_pay", VaultPassphrase: "RevealPass!1",
		Reason: "app-check", Ticket: "CHG001", Mode: "tui_burn",
	})
	if err != nil {
		t.Fatalf("RevealSecret failed: %v", err)
	}
	if rev.Password != "SecretRo#2026" {
		t.Fatalf("unexpected revealed password %q", rev.Password)
	}

	// Live key rotation
	rot, err := cli.RotateKey(ctx)
	if err != nil {
		t.Fatalf("RotateKey failed: %v", err)
	}
	if rot.RotatedCount != 1 {
		t.Fatalf("expected 1 rotated secret, got %d", rot.RotatedCount)
	}

	// Reveal again after rotation
	rev2, err := cli.RevealSecret(ctx, protocol.SecretRevealReq{
		ClusterName: "ob_c1", TenantName: "t_pay", Username: "ro_pay", VaultPassphrase: "RevealPass!1", Mode: "plain",
	})
	if err != nil || rev2.Password != "SecretRo#2026" {
		t.Fatalf("reveal after rotation failed: %+v err=%v", rev2, err)
	}

	// Verify audit logs never contain plaintext password
	logs, err := cli.ListAudit(ctx, "", 20)
	if err != nil || len(logs) == 0 {
		t.Fatalf("ListAudit failed: %v", err)
	}
	for _, l := range logs {
		if strings.Contains(l.DetailJSON, "SecretRo#2026") || strings.Contains(l.ErrorMessage, "SecretRo#2026") {
			t.Fatalf("audit log leaked plaintext password: %+v", l)
		}
	}
}

func TestDaemonViewerIsolation(t *testing.T) {
	_, cli, st, _ := startTestServer(t, "viewer", false)
	ctx := context.Background()

	// Seed cluster + admin + readonly directly in store
	cid, _ := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_prod", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "10.0.0.1", OBProxyPort: 2883,
	})
	tid, _ := st.UpsertTenant(store.TenantRecord{
		ClusterID: cid, TenantName: "t_core", CompatMode: "mysql", OnboardSource: "onboarded",
	})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "admin", Username: "root", CredentialStatus: "managed"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "readonly", Username: "ro_core", CredentialStatus: "managed"})

	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if prof.Role != auth.RoleViewer || len(prof.Menus) != 4 || prof.Menus[1].ID != "inspect" {
		t.Fatalf("unexpected viewer profile: %+v", prof)
	}

	// Viewer must only see readonly account, never admin account
	tenants, err := cli.ListTenants(ctx)
	if err != nil || len(tenants) != 1 {
		t.Fatalf("ListTenants failed: %v", err)
	}
	if len(tenants[0].Accounts) != 1 || tenants[0].Accounts[0].Username != "ro_core" {
		t.Fatalf("viewer saw unexpected accounts: %+v", tenants[0].Accounts)
	}

	// Viewer calling secret reveal must get 403 and log denied audit
	_, err = cli.RevealSecret(ctx, protocol.SecretRevealReq{
		ClusterName: "ob_prod", TenantName: "t_core", Username: "root",
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for viewer secret reveal, got %v", err)
	}

	logs, err := st.QueryAuditLogs(store.AuditFilter{Action: "auth.denied", Limit: 5})
	if err != nil || len(logs) != 1 || logs[0].Result != "denied" {
		t.Fatalf("expected denied audit log, got %+v err=%v", logs, err)
	}
	_ = http.StatusForbidden
}

func TestDaemonOCPSyncAndOnboardScan(t *testing.T) {
	_, cli, _, _ := startTestServer(t, "admin", false)
	ctx := context.Background()

	mockOCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/ob/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{"id": 101, "name": "ob_ocp_c1", "obClusterId": 1, "obVersion": "4.3.5.0", "status": "RUNNING", "type": "PRIMARY", "tenantCount": 2},
						{"id": 102, "name": "ob_ocp_c2", "obClusterId": 2, "obVersion": "3.2.4.4", "status": "RUNNING", "type": "PRIMARY", "tenantCount": 1},
					},
				},
			})
		case "/api/v2/obproxy/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{
							"id": 1, "name": "obp_1", "address": "10.88.1.100", "port": 2883,
							"obLinks": []map[string]any{{"clusterId": 101, "clusterName": "ob_ocp_c1"}},
						},
					},
				},
			})
		case "/api/v2/ob/clusters/101/tenants":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{"id": 1, "name": "sys", "mode": "MYSQL", "status": "NORMAL"},
						{"id": 2, "name": "t_app_mysql", "mode": "MYSQL", "status": "NORMAL"},
						{"id": 3, "name": "t_app_ora", "mode": "ORACLE", "status": "NORMAL"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockOCP.Close()

	// 1. Add OCP source
	if err := cli.UpsertOCPSource(ctx, protocol.OCPSourceUpsertReq{
		Name: "prod-ocp", Endpoint: mockOCP.URL, AuthType: "ak_sk",
		AKOrUser: "ak1", SKOrPass: "sk1", InsecureTLS: true,
	}); err != nil {
		t.Fatalf("UpsertOCPSource: %v", err)
	}

	// 2. Discover clusters
	discovered, err := cli.DiscoverOCPClusters(ctx, "prod-ocp")
	if err != nil || len(discovered) != 2 {
		t.Fatalf("DiscoverOCPClusters failed: len=%d err=%v", len(discovered), err)
	}

	// 3. Sync only cluster 101
	syncResp, err := cli.SyncOCPClusters(ctx, "prod-ocp", protocol.OCPSyncReq{ClusterIDs: []int64{101}})
	if err != nil || syncResp.SyncedCount != 1 || syncResp.Clusters[0] != "ob_ocp_c1" {
		t.Fatalf("SyncOCPClusters failed: %+v err=%v", syncResp, err)
	}

	// 4. Onboard scan on OCP-synced cluster WITHOUT sys password
	plan, err := cli.OnboardScan(ctx, protocol.OnboardScanReq{ClusterName: "ob_ocp_c1", ScanUsers: false})
	if err != nil {
		t.Fatalf("OnboardScan on OCP cluster failed: %v", err)
	}
	if len(plan.Tenants) != 2 || plan.Tenants[0].TenantName != "t_app_mysql" || plan.Tenants[1].CompatMode != "oracle" {
		t.Fatalf("unexpected OCP scanned plan: %+v", plan.Tenants)
	}

	// 5. Manual endpoint override
	if err := cli.SetClusterEndpoint(ctx, protocol.ClusterEndpointReq{
		ClusterName: "ob_ocp_c1", OBProxyHost: "vip.ob.internal", OBProxyPort: 2883,
	}); err != nil {
		t.Fatalf("SetClusterEndpoint failed: %v", err)
	}
}

type fakeSysProber struct {
	valid map[string]string            // "cluster:user" or "cluster:tenant:user" -> pwd
	users map[string][]ob.DiscoveredUser // "tenant" -> users
}

func (f *fakeSysProber) Ping(_ context.Context, c store.ClusterRecord, tenantName, _ string, username, password string) error {
	if want, ok := f.valid[c.ClusterName+":"+tenantName+":"+username]; ok {
		if want == password {
			return nil
		}
		return errors.New("access denied")
	}
	if tenantName == "sys" {
		if want, ok := f.valid[c.ClusterName+":"+username]; ok && want == password {
			return nil
		}
	}
	return errors.New("access denied")
}

func (f *fakeSysProber) LockoutThreshold(_ context.Context, _ store.ClusterRecord, _, _, _, _ string) int {
	return 6
}

func (f *fakeSysProber) ListUsers(_ context.Context, _ store.ClusterRecord, tenantName, _, _, _ string) ([]ob.DiscoveredUser, error) {
	return f.users[tenantName], nil
}

func TestDaemonSysTenantManagementAndIsolation(t *testing.T) {
	srv, cli, _, _ := startTestServer(t, "admin", false)
	srv.prober = &fakeSysProber{
		valid: map[string]string{
			"ob_c1:root": "RootSys#1",
			"ob_c1:view": "ViewSys#1",
		},
	}
	ctx := context.Background()

	if err := cli.UpsertCluster(ctx, protocol.ClusterUpsertReq{
		ClusterName: "ob_c1", SourceType: "ocp", OBVersion: "4.3.5.0", OBProxyHost: "10.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}

	// Probe both root@sys and custom read-only view@sys
	probeResp, err := cli.ProbeClusterSys(ctx, protocol.ClusterProbeSysReq{
		ClusterNames:      []string{"ob_c1"},
		SysUser:           "root",
		AdminPasswords:    []string{"Wrong1", "RootSys#1"},
		SysROUser:         "view",
		ReadonlyPasswords: []string{"ViewSys#1"},
	})
	if err != nil || probeResp.MatchedCount != 2 || probeResp.FailedCount != 0 {
		t.Fatalf("ProbeClusterSys unexpected result: %+v err=%v", probeResp, err)
	}

	// Admin must see virtual [SYS] entry with both root & view accounts
	tenants, err := cli.ListTenants(ctx)
	if err != nil || len(tenants) != 1 || !tenants[0].IsSystem || tenants[0].TenantName != "sys" || len(tenants[0].Accounts) != 2 {
		t.Fatalf("admin ListTenants expected 1 [SYS] tenant with 2 accounts, got %+v err=%v", tenants, err)
	}

	// Admin can reveal both root@sys and view@sys
	revRoot, err := cli.RevealSecret(ctx, protocol.SecretRevealReq{ClusterName: "ob_c1", TenantName: "sys", Username: "root", Mode: "plain"})
	if err != nil || revRoot.Password != "RootSys#1" {
		t.Fatalf("reveal root@sys failed: %+v err=%v", revRoot, err)
	}
	revView, err := cli.RevealSecret(ctx, protocol.SecretRevealReq{ClusterName: "ob_c1", TenantName: "sys", Username: "view", Mode: "plain"})
	if err != nil || revView.Password != "ViewSys#1" {
		t.Fatalf("reveal view@sys failed: %+v err=%v", revView, err)
	}

	// Key rotation preserves both root@sys and view@sys
	rot, err := cli.RotateKey(ctx)
	if err != nil || rot.RotatedCount != 2 {
		t.Fatalf("RotateKey expected 2 sys creds rotated, got %+v err=%v", rot, err)
	}
	revView2, err := cli.RevealSecret(ctx, protocol.SecretRevealReq{ClusterName: "ob_c1", TenantName: "sys", Username: "view", Mode: "plain"})
	if err != nil || revView2.Password != "ViewSys#1" {
		t.Fatalf("reveal view@sys after rotate failed: %+v err=%v", revView2, err)
	}

	// Viewer server must NOT see [SYS] tenant and gets 403 on exec/reveal
	_, viewCli, viewSt, _ := startTestServer(t, "viewer", false)
	_, _ = viewSt.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_c1", SourceType: "ocp", OBVersion: "4.3.5.0", OBProxyHost: "10.0.0.1", OBProxyPort: 2883,
	})
	vTenants, err := viewCli.ListTenants(ctx)
	if err != nil || len(vTenants) != 0 {
		t.Fatalf("viewer must not see sys tenant, got %+v err=%v", vTenants, err)
	}
	_, err = viewCli.ExecSQL(ctx, protocol.ExecReq{ClusterName: "ob_c1", TenantName: "sys", SQL: "SELECT 1"})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("viewer exec on sys must return 403, got %v", err)
	}
}

func TestDaemonClusterAndTenantDeleteWithRBAC(t *testing.T) {
	_, cli, _, _ := startTestServer(t, "admin", false)
	ctx := context.Background()

	if err := cli.UpsertCluster(ctx, protocol.ClusterUpsertReq{
		ClusterName: "ob_rm", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "10.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}
	if err := cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "ob_rm", TenantName: "t_a", CompatMode: "mysql",
		RoleType: "biz", Username: "biz_a", SkipVerify: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "ob_rm", TenantName: "t_b", CompatMode: "mysql",
		RoleType: "readonly", Username: "ro_b", SkipVerify: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Non-force cluster delete must return 409 Conflict
	_, err := cli.DeleteCluster(ctx, "ob_rm", false)
	if err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 Conflict when deleting cluster with tenants without force, got %v", err)
	}

	// Delete single tenant t_a
	tResp, err := cli.DeleteTenant(ctx, "ob_rm", "t_a")
	if err != nil || tResp.DeletedAccounts != 1 {
		t.Fatalf("DeleteTenant failed: %+v err=%v", tResp, err)
	}

	// Force delete cluster ob_rm cascades t_b
	cResp, err := cli.DeleteCluster(ctx, "ob_rm", true)
	if err != nil || cResp.DeletedTenants != 1 || cResp.DeletedAccounts != 1 {
		t.Fatalf("DeleteCluster(force=true) failed: %+v err=%v", cResp, err)
	}

	// Verify viewer cannot delete cluster or tenant (403)
	_, viewCli, viewSt, _ := startTestServer(t, "viewer", false)
	_, _ = viewSt.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_safe", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "10.0.0.1", OBProxyPort: 2883,
	})
	if _, err := viewCli.DeleteCluster(ctx, "ob_safe", true); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for viewer DeleteCluster, got %v", err)
	}
}

func TestDaemonThreeLayerOnboardPoolsCoverageAndMeta(t *testing.T) {
	srv, cli, _, _ := startTestServer(t, "admin", false)
	srv.prober = &fakeSysProber{
		valid: map[string]string{
			"aptv4:t_core:root":     "AdmSaved#1",
			"aptv4:t_core:ro_app":   "RoSaved#1",
			"aptv4:t_core:biz_same": "biz_same",
		},
		users: map[string][]ob.DiscoveredUser{
			"t_core": {
				{Username: "ro_app", SuggestedRole: "readonly"},
				{Username: "biz_same", SuggestedRole: "biz"},
				{Username: "ambig_u", SuggestedRole: "biz"},
			},
		},
	}
	ctx := context.Background()

	mockOCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/ob/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{"id": 101, "name": "aptv4", "obClusterId": 1, "obVersion": "4.2.5.3", "status": "RUNNING", "type": "PRIMARY", "tenantCount": 3},
					},
				},
			})
		case "/api/v2/obproxy/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{"successful": true, "data": map[string]any{"contents": []any{}}})
		case "/api/v2/ob/clusters/101/tenants":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{"id": 1, "name": "t_core", "mode": "MYSQL", "status": "NORMAL"},
						{"id": 2, "name": "t_unknown_adm", "mode": "MYSQL", "status": "NORMAL"},
						{"id": 3, "name": "t_bak_ignored", "mode": "MYSQL", "status": "NORMAL"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockOCP.Close()

	if err := cli.UpsertOCPSource(ctx, protocol.OCPSourceUpsertReq{
		Name: "ocp1", Endpoint: mockOCP.URL, AuthType: "basic", AKOrUser: "u", SKOrPass: "p", InsecureTLS: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SyncOCPClusters(ctx, "ocp1", protocol.OCPSyncReq{}); err != nil {
		t.Fatal(err)
	}

	// Ignore t_bak_ignored + save admin/readonly Vault probe pools
	if err := cli.IgnoreAsset(ctx, protocol.IgnoreAssetReq{AssetType: "tenant", ClusterName: "aptv4", TenantName: "t_bak_ignored", Reason: "备租户"}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SaveProbePool(ctx, protocol.ProbePoolSetReq{PoolType: "admin", Passwords: []string{"AdmSaved#1"}}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SaveProbePool(ctx, protocol.ProbePoolSetReq{PoolType: "readonly", Passwords: []string{"RoSaved#1"}}); err != nil {
		t.Fatal(err)
	}
	pools, err := cli.ListProbePools(ctx)
	if err != nil || len(pools) != 2 {
		t.Fatalf("ListProbePools unexpected: %+v err=%v", pools, err)
	}

	// RotateKey must preserve probe pools
	if _, err := cli.RotateKey(ctx); err != nil {
		t.Fatal(err)
	}

	// Coverage before onboarding: 2 unmanaged, 1 ignored
	covBefore, err := cli.GetClusterCoverage(ctx, "aptv4")
	if err != nil || covBefore.TotalRemote != 3 || covBefore.UnmanagedCount != 2 || covBefore.IgnoredCount != 1 {
		t.Fatalf("covBefore unexpected: %+v err=%v", covBefore, err)
	}

	// Onboard using saved pools + test-env username==biz password
	obResp, err := cli.OnboardCluster(ctx, protocol.OnboardClusterReq{
		ClusterName:          "aptv4",
		UseSavedAdminPool:    true,
		UseSavedReadonlyPool: true,
		TryUsernameAsBizPwd:  true,
		Concurrency:          4,
	})
	if err != nil {
		t.Fatalf("OnboardCluster failed: %v", err)
	}
	if obResp.OnboardedTenants != 1 || obResp.UnmatchedTenants != 1 || obResp.ManagedAccounts != 3 || obResp.UnmanagedAccounts != 1 {
		t.Fatalf("OnboardCluster unexpected counts: %+v", obResp)
	}

	// Coverage after: 1 managed, 1 unmatched_admin remains unmanaged, 1 ignored
	covAfter, err := cli.GetClusterCoverage(ctx, "aptv4")
	if err != nil || covAfter.ManagedCount != 1 || covAfter.UnmanagedCount != 1 || covAfter.IgnoredCount != 1 {
		t.Fatalf("covAfter unexpected: %+v err=%v", covAfter, err)
	}

	// Update role classification of ambig_u from biz -> readonly
	isDef := true
	if err := cli.UpdateAccountMeta(ctx, protocol.UpdateAccountMetaReq{
		ClusterName: "aptv4", TenantName: "t_core", Username: "ambig_u", RoleType: "readonly", IsDefault: &isDef,
	}); err != nil {
		t.Fatalf("UpdateAccountMeta failed: %v", err)
	}

	// Rescan t_core picks up newly added ro_extra
	srv.prober.(*fakeSysProber).users["t_core"] = append(srv.prober.(*fakeSysProber).users["t_core"], ob.DiscoveredUser{Username: "ro_extra", SuggestedRole: "readonly"})
	srv.prober.(*fakeSysProber).valid["aptv4:t_core:ro_extra"] = "RoSaved#1"
	rsResp, err := cli.RescanTenant(ctx, protocol.RescanTenantReq{
		ClusterName: "aptv4", TenantName: "t_core", UseSavedReadonlyPool: true,
	})
	if err != nil || rsResp.NewAccounts != 1 || rsResp.NewlyManaged != 1 {
		t.Fatalf("RescanTenant unexpected: %+v err=%v", rsResp, err)
	}

	// Viewer must be denied access to pools / coverage
	_, viewCli, _, _ := startTestServer(t, "viewer", false)
	if _, err := viewCli.ListProbePools(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for viewer ListProbePools, got %v", err)
	}
}

func TestTransferProdLoadGuardAndTaskIsolation(t *testing.T) {
	ctx := context.Background()
	srv, opCli, st, _ := startTestServer(t, "operator", false)
	srv.cfg.Env = config.EnvProd
	srv.cfg.Security.AllowOperatorLoadInProd = false

	prof, err := opCli.SessionProfile(ctx)
	if err != nil {
		t.Fatalf("SessionProfile: %v", err)
	}
	if prof.CanLoad {
		t.Fatalf("prod operator should have CanLoad=false by default")
	}
	for _, m := range prof.Menus {
		if m.ID == "load" {
			t.Fatalf("prod operator should NOT see load menu by default")
		}
	}
	if _, err := opCli.StartLoad(ctx, protocol.TransferLoadReq{
		ClusterName: "c1", TenantName: "t1", Database: "db1", InputPath: "/tmp/in", ConfirmTarget: "c1/t1",
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for prod operator StartLoad, got %v", err)
	}

	// Seed a cluster, tenant, and two tasks (one owned by other UID 99999, one by current user)
	cid, _ := st.UpsertCluster(store.ClusterRecord{ClusterName: "c_iso", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883})
	tid, _ := st.UpsertTenant(store.TenantRecord{ClusterID: cid, TenantName: "t_iso", CompatMode: "mysql"})
	_ = st.CreateTransferTask(store.TransferTaskRecord{
		ID: "dump-other-user", TaskType: "dump", OSUID: 99999, OSUser: "otheruser",
		TenantID: tid, ToolVersion: "quick-builtin", ParamsSummary: "obx dump c_iso/t_iso",
		OutputOrInput: "/tmp/other.xlsx", Status: "success", LogPath: "/tmp/other.log",
	})
	_ = st.CreateTransferTask(store.TransferTaskRecord{
		ID: "dump-self-user", TaskType: "dump", OSUID: prof.OSUID, OSUser: prof.OSUser,
		TenantID: tid, ToolVersion: "quick-builtin", ParamsSummary: "obx dump c_iso/t_iso",
		OutputOrInput: "/tmp/self.xlsx", Status: "success", LogPath: "/tmp/self.log",
	})

	tasks, err := opCli.ListTransferTasks(ctx, "", 20)
	if err != nil {
		t.Fatalf("ListTransferTasks: %v", err)
	}
	if len(tasks) != 1 || tasks[0].ID != "dump-self-user" {
		t.Fatalf("expected operator to see only own task, got: %+v", tasks)
	}
	if _, err := opCli.GetTransferTask(ctx, "dump-other-user"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when operator accesses other user's task, got: %v", err)
	}
	if err := opCli.CancelTransferTask(ctx, "dump-other-user"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when operator cancels other user's task, got: %v", err)
	}
	// Non-admin must be denied baseline diff/fix/workload endpoints
	if _, err := opCli.DiffBaseline(ctx, protocol.BaselineDiffReq{ClusterName: "c_iso", TenantName: "t_iso"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for operator DiffBaseline, got: %v", err)
	}
	if _, err := opCli.FixBaseline(ctx, protocol.BaselineFixReq{ClusterName: "c_iso", TenantName: "t_iso"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for operator FixBaseline, got: %v", err)
	}
	if err := opCli.UpdateTenantWorkload(ctx, protocol.UpdateTenantWorkloadReq{ClusterName: "c_iso", TenantName: "t_iso", WorkloadType: "oltp"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for operator UpdateTenantWorkload, got: %v", err)
	}
	if _, err := opCli.ImportBaselines(ctx, protocol.BaselineImportReq{
		Mode: "merge",
		Profiles: []protocol.BaselineProfileInfo{{
			Name: "ob4.3-mysql", Scope: "tenant", OBVersion: "4.3", CompatMode: "mysql",
			Items: []protocol.BaselineItemInfo{{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800"}},
		}},
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for operator ImportBaselines, got: %v", err)
	}
}

func TestGovernanceAPIsAndInventoryReconcile(t *testing.T) {
	srv, admCli, st, _ := startTestServer(t, "admin", false)
	_, opCli, _, _ := startTestServer(t, "operator", false)
	ctx := context.Background()

	impResp, err := admCli.ImportBaselines(ctx, protocol.BaselineImportReq{
		Mode: "merge",
		Profiles: []protocol.BaselineProfileInfo{{
			Name: "ob4.3-mysql", Scope: "tenant", OBVersion: "4.3", CompatMode: "mysql",
			Items: []protocol.BaselineItemInfo{{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "2400"}},
		}},
	})
	if err != nil || impResp.ProfilesUpdated != 1 || impResp.ItemsUpdated != 1 {
		t.Fatalf("admin ImportBaselines failed: %+v err=%v", impResp, err)
	}

	// Non-admin must be rejected
	if _, err := opCli.ListGlobalFilterRules(ctx, ""); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for non-admin ListGlobalFilterRules, got: %v", err)
	}
	if _, err := opCli.ReconcileAccounts(ctx, protocol.ReconcileAccountsReq{DryRun: true}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for non-admin ReconcileAccounts, got: %v", err)
	}

	// Admin filter CRUD
	fr, err := admCli.AddGlobalFilterRule(ctx, protocol.UpsertFilterRuleReq{
		RuleKind: "system_user", CompatMode: "all", Pattern: "bak_*", Remark: "backup user",
	})
	if err != nil || fr.ID == 0 {
		t.Fatalf("AddGlobalFilterRule failed: %+v err=%v", fr, err)
	}
	rr, err := admCli.AddAccountRoleRule(ctx, protocol.UpsertRoleRuleReq{
		RoleType: "monitor", Pattern: "prom_*", Priority: 18,
	})
	if err != nil || rr.ID == 0 {
		t.Fatalf("AddAccountRoleRule failed: %+v err=%v", rr, err)
	}

	// Seed inventory with misclassified / system unmanaged accounts + managed root
	cid, _ := st.UpsertCluster(store.ClusterRecord{ClusterName: "c_gov", OBVersion: "4.2.5.3", OBProxyHost: "127.0.0.1", OBProxyPort: 2883})
	tid, _ := st.UpsertTenant(store.TenantRecord{ClusterID: cid, TenantName: "t_gov", CompatMode: "mysql"})
	ct, nonce, _ := srv.currentVault().Encrypt([]byte("Adm#1"), vault.AccountAAD("c_gov", "t_gov", "root"))
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "admin", Username: "root", IsDefault: true, CredentialStatus: "managed", PwdCiphertext: ct, PwdNonce: nonce})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "biz", Username: "ORAAUDITOR", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "admin", Username: "abs", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "readonly", Username: "dbmon", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "readonly", Username: "dlm", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "readonly", Username: "oms", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "biz", Username: "prom_exp", CredentialStatus: "unmanaged"})

	srv.prober = &fakeSysProber{
		users: map[string][]ob.DiscoveredUser{
			"t_gov": {
				{Username: "abs", SuggestedRole: "biz", PrivilegeSummary: "GRANT ALL PRIVILEGES ON `abs`.* TO 'abs'@'%'"},
				{Username: "dbmon", SuggestedRole: "monitor", PrivilegeSummary: "GRANT SELECT ON *.* TO 'dbmon'@'%'"},
				{Username: "dlm", SuggestedRole: "archive", PrivilegeSummary: "GRANT SELECT ON *.* TO 'dlm'@'%'"},
				{Username: "oms", SuggestedRole: "sync", PrivilegeSummary: "GRANT SELECT ON *.* TO 'oms'@'%'"},
				{Username: "prom_exp", SuggestedRole: "monitor", PrivilegeSummary: "GRANT SELECT ON *.* TO 'prom_exp'@'%'"},
			},
		},
	}

	dryResp, err := admCli.ReconcileAccounts(ctx, protocol.ReconcileAccountsReq{ClusterName: "c_gov", TenantName: "t_gov", DryRun: true})
	if err != nil {
		t.Fatalf("ReconcileAccounts dry-run failed: %v", err)
	}
	if len(dryResp.PruneItems) != 1 || dryResp.PruneItems[0].Username != "ORAAUDITOR" {
		t.Fatalf("expected ORAAUDITOR in prune preview, got: %+v", dryResp.PruneItems)
	}
	if len(dryResp.RoleChanges) != 5 {
		t.Fatalf("expected 5 role corrections (abs/dbmon/dlm/oms/prom_exp), got %d: %+v", len(dryResp.RoleChanges), dryResp.RoleChanges)
	}

	applyResp, err := admCli.ReconcileAccounts(ctx, protocol.ReconcileAccountsReq{ClusterName: "c_gov", TenantName: "t_gov", DryRun: false})
	if err != nil {
		t.Fatalf("ReconcileAccounts apply failed: %v", err)
	}
	if applyResp.PrunedCount != 1 || applyResp.UpdatedCount != 5 {
		t.Fatalf("expected pruned=1 updated=5, got %+v", applyResp)
	}
	accsAfter, _ := st.ListAccountsByTenant(tid)
	roleByUser := make(map[string]string)
	for _, a := range accsAfter {
		roleByUser[a.Username] = a.RoleType
	}
	if _, exists := roleByUser["ORAAUDITOR"]; exists {
		t.Fatal("ORAAUDITOR should have been pruned")
	}
	if roleByUser["root"] != "admin" || roleByUser["abs"] != "biz" || roleByUser["dbmon"] != "monitor" || roleByUser["dlm"] != "archive" || roleByUser["oms"] != "sync" || roleByUser["prom_exp"] != "monitor" {
		t.Fatalf("unexpected post-reconcile roles: %+v", roleByUser)
	}
}

func TestTransferPolicyHotConfigAndRBAC(t *testing.T) {
	ctx := context.Background()
	_, admCli, _, _ := startTestServer(t, "admin", false)
	_, opCli, _, _ := startTestServer(t, "operator", false)
	_, vwCli, _, _ := startTestServer(t, "viewer", false)

	// 1. viewer / operator 可查询当前策略，但禁止修改或重置
	if _, err := vwCli.GetTransferPolicy(ctx); err != nil {
		t.Fatalf("viewer GetTransferPolicy failed: %v", err)
	}
	if _, err := opCli.GetTransferPolicy(ctx); err != nil {
		t.Fatalf("operator GetTransferPolicy failed: %v", err)
	}
	testDir := "/tmp/obx_test_exports/{user}"
	if _, err := vwCli.UpdateTransferPolicy(ctx, protocol.TransferPolicyUpdateReq{DefaultExportDir: &testDir}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for viewer UpdateTransferPolicy, got: %v", err)
	}
	if _, err := opCli.UpdateTransferPolicy(ctx, protocol.TransferPolicyUpdateReq{DefaultExportDir: &testDir}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for operator UpdateTransferPolicy, got: %v", err)
	}
	if _, err := opCli.ResetTransferPolicy(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for operator ResetTransferPolicy, got: %v", err)
	}

	// 2. admin 查询基线默认值
	basePol, err := admCli.GetTransferPolicy(ctx)
	if err != nil {
		t.Fatalf("admin GetTransferPolicy failed: %v", err)
	}
	if basePol.HasOverrides || basePol.MinFreeDiskMB != 2048 || basePol.MaxDiskUsagePercent != 90 {
		t.Fatalf("unexpected base policy: %+v", basePol)
	}

	// 3. admin 在线更新后 GetTransferPolicy 与 SessionProfile 同步实时更新
	enforce := true
	minFree := uint64(4096)
	maxPct := 85
	vThread := 2
	vMem := "1G"
	vMax := "512M"
	qRows := 50000
	retDays := 15
	updPol, err := admCli.UpdateTransferPolicy(ctx, protocol.TransferPolicyUpdateReq{
		DefaultExportDir:         &testDir,
		EnforceExportDirNonAdmin: &enforce,
		MinFreeDiskMB:            &minFree,
		MaxDiskUsagePercent:      &maxPct,
		ViewerMaxThread:          &vThread,
		ViewerMaxMem:             &vMem,
		ViewerMaxFileSize:        &vMax,
		QuickExportMaxRows:       &qRows,
		TaskRetentionDays:        &retDays,
	})
	if err != nil {
		t.Fatalf("admin UpdateTransferPolicy failed: %v", err)
	}
	if !updPol.HasOverrides || updPol.DefaultExportDir != testDir || updPol.MinFreeDiskMB != 4096 || updPol.MaxDiskUsagePercent != 85 || updPol.ViewerMaxFileSize != "512M" || updPol.ViewerMaxThread != 2 || updPol.ViewerMaxMem != "1G" || updPol.QuickExportMaxRows != 50000 || updPol.TaskRetentionDays != 15 {
		t.Fatalf("unexpected updated policy: %+v", updPol)
	}

	profAfterUpd, err := admCli.SessionProfile(ctx)
	if err != nil {
		t.Fatalf("SessionProfile after policy update failed: %v", err)
	}
	wantExpanded := strings.ReplaceAll(testDir, "{user}", profAfterUpd.OSUser)
	if profAfterUpd.DefaultExportDir != wantExpanded || !profAfterUpd.EnforceExportDir || profAfterUpd.QuickExportMaxRows != 50000 {
		t.Fatalf("SessionProfile not synced with hot policy (want dir=%q): %+v", wantExpanded, profAfterUpd)
	}

	// 4. 非法配置必须被服务端拒绝
	badDir := "/etc/obx/bad"
	if _, err := admCli.UpdateTransferPolicy(ctx, protocol.TransferPolicyUpdateReq{DefaultExportDir: &badDir}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 for sensitive default_export_dir, got: %v", err)
	}
	badPct := 100
	if _, err := admCli.UpdateTransferPolicy(ctx, protocol.TransferPolicyUpdateReq{MaxDiskUsagePercent: &badPct}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 for percent=100, got: %v", err)
	}

	// 5. admin 重置恢复默认配置
	rstPol, err := admCli.ResetTransferPolicy(ctx)
	if err != nil {
		t.Fatalf("ResetTransferPolicy failed: %v", err)
	}
	if rstPol.HasOverrides || rstPol.DefaultExportDir != "" || rstPol.MinFreeDiskMB != 2048 || rstPol.MaxDiskUsagePercent != 90 || rstPol.ViewerMaxFileSize != "2G" || rstPol.ViewerMaxThread != 4 || rstPol.TaskRetentionDays != 30 {
		t.Fatalf("reset policy did not restore baseline: %+v", rstPol)
	}
	profAfterRst, err := admCli.SessionProfile(ctx)
	if err != nil {
		t.Fatalf("SessionProfile after reset failed: %v", err)
	}
	if profAfterRst.DefaultExportDir != "" || profAfterRst.QuickExportMaxRows != 100000 {
		t.Fatalf("SessionProfile did not restore defaults: %+v", profAfterRst)
	}
}

func TestOCPSourceEditDualCredsTestAndProvisionIsolation(t *testing.T) {
	_, cli, _, _ := startTestServer(t, "admin", false)
	ctx := context.Background()

	var createCaller string
	mockOCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		isQueryAK := strings.HasPrefix(authHdr, "OCP-ACCESS-KEY-HMACSHA1 q-ak:")
		isQueryBasic := false
		isAdminBasic := false
		if u, p, ok := r.BasicAuth(); ok {
			if u == "q_ro" && p == "q_pass" {
				isQueryBasic = true
			}
			if u == "t_adm" && p == "adm_pass" {
				isAdminBasic = true
			}
		}

		// unverified-adm 故意拒绝集群列表以测试 SkipAdminVerify
		if u, p, ok := r.BasicAuth(); ok && u == "unverified_adm" && p == "adm_pass" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !isQueryAK && !isQueryBasic && !isAdminBasic {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		switch {
		case r.URL.Path == "/api/v2/ob/clusters" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{"id": 101, "name": "ob_c1", "obClusterId": 1, "obVersion": "4.3.5.0", "status": "RUNNING"},
					},
				},
			})
		case r.URL.Path == "/api/v2/obproxy/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{"id": 1, "name": "px1", "address": "10.0.0.10", "port": 2883, "obLinks": []map[string]any{{"clusterId": 101}}},
					},
				},
			})
		case r.URL.Path == "/api/v2/ob/clusters/101" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"id": 101, "name": "ob_c1", "obVersion": "4.3.5.0",
					"zones": []map[string]any{{"name": "zone1"}, {"name": "zone2"}, {"name": "zone3"}},
				},
			})
		case r.URL.Path == "/api/v2/ob/clusters/101/tenants" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"successful": true, "data": map[string]any{"contents": []any{}}})
		case r.URL.Path == "/api/v2/ob/unitSpecs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{{"name": "4C16G", "minCpuCores": 4, "maxCpuCores": 4, "minMemoryGb": 16, "maxMemoryGb": 16}},
				},
			})
		case r.URL.Path == "/api/v2/ob/clusters/101/tenants/createTenant" && r.Method == http.MethodPost:
			if isAdminBasic {
				createCaller = "admin_basic"
			} else {
				createCaller = "query"
			}
			w.WriteHeader(http.StatusInternalServerError) // 仅验证已用正确管理凭证路由到建租户接口即可
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockOCP.Close()

	// 0. 新增 OCP 数据源（仅查询凭证）并同步集群
	if err := cli.UpsertOCPSource(ctx, protocol.OCPSourceUpsertReq{
		Name: "ocp1", Endpoint: mockOCP.URL, AuthType: "ak_sk",
		AKOrUser: "q-ak", SKOrPass: "q-sk", InsecureTLS: false,
	}); err != nil {
		t.Fatalf("UpsertOCPSource failed: %v", err)
	}
	if _, err := cli.SyncOCPClusters(ctx, "ocp1", protocol.OCPSyncReq{}); err != nil {
		t.Fatalf("SyncOCPClusters failed: %v", err)
	}

	// 1. 仅修改 TLS 设置时留空密钥应沿用原查询密文
	insec := true
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{InsecureTLS: &insec}); err != nil {
		t.Fatalf("UpdateOCPSource TLS only failed: %v", err)
	}

	// 2. 切换查询鉴权方式不带新密码必须被拒绝
	bType := "basic"
	bUser := "q_ro"
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{AuthType: &bType, AKOrUser: &bUser}); err == nil {
		t.Fatalf("expected error when switching auth_type/ak without secret")
	}

	// 3. 切换查询鉴权方式带新密码成功
	bPass := "q_pass"
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{AuthType: &bType, AKOrUser: &bUser, SKOrPass: &bPass}); err != nil {
		t.Fatalf("UpdateOCPSource switch query auth failed: %v", err)
	}

	// 4. 未配管理凭证时：meta 标记 ocp_admin_configured=false，建租户严格拦截
	meta, err := cli.GetProvisionMeta(ctx, "ob_c1")
	if err != nil {
		t.Fatalf("GetProvisionMeta failed: %v", err)
	}
	if meta.OCPAdminConfigured || meta.OCPSourceName != "ocp1" {
		t.Fatalf("expected OCPAdminConfigured=false and OCPSourceName=ocp1, got %+v", meta)
	}
	_, execErr := cli.ExecuteProvision(ctx, protocol.ProvisionReq{
		ClusterName: "ob_c1", TenantName: "t_new", SystemAlias: "sys",
		CompatMode: "mysql", UnitSpecName: "4C16G", PrimaryZone: "zone1;zone2",
		BizUsers: []protocol.ProvisionBizUserSpec{{Username: "app_rw"}},
	})
	if execErr == nil || !strings.Contains(execErr.Error(), "尚未配置独立的管理/建租户凭证") {
		t.Fatalf("expected strict isolation error when admin cred missing, got: %v", execErr)
	}

	// 5. 无列表权限的专用管理账号：默认验通失败，开启 SkipAdminVerify 可保存
	admType := "basic"
	unvUser := "unverified_adm"
	admPass := "adm_pass"
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{
		AdminAuthType: &admType, AdminAKOrUser: &unvUser, AdminSKOrPass: &admPass,
	}); err == nil || !strings.Contains(err.Error(), "OCP 管理凭证连通性校验失败") {
		t.Fatalf("expected admin verify failure, got: %v", err)
	}
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{
		AdminAuthType: &admType, AdminAKOrUser: &unvUser, AdminSKOrPass: &admPass, SkipAdminVerify: true,
	}); err != nil {
		t.Fatalf("UpdateOCPSource with SkipAdminVerify failed: %v", err)
	}

	// 6. TestOCPSource 验证双凭证测试报告
	testResp1, err := cli.TestOCPSource(ctx, "ocp1")
	if err != nil {
		t.Fatalf("TestOCPSource failed: %v", err)
	}
	if !testResp1.QueryOK || !testResp1.AdminConfigured || testResp1.AdminOK {
		t.Fatalf("expected QueryOK=true, AdminConfigured=true, AdminOK=false, got: %+v", testResp1)
	}

	// 7. 改为有效管理凭证后 TestOCPSource 双通过，建租户请求实际携带管理凭证
	admUser := "t_adm"
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{
		AdminAuthType: &admType, AdminAKOrUser: &admUser, AdminSKOrPass: &admPass,
	}); err != nil {
		t.Fatalf("UpdateOCPSource valid admin failed: %v", err)
	}
	testResp2, err := cli.TestOCPSource(ctx, "ocp1")
	if err != nil || !testResp2.QueryOK || !testResp2.AdminOK {
		t.Fatalf("expected both query and admin OK, got: %+v err=%v", testResp2, err)
	}
	meta2, err := cli.GetProvisionMeta(ctx, "ob_c1")
	if err != nil || !meta2.OCPAdminConfigured {
		t.Fatalf("expected OCPAdminConfigured=true, got %+v err=%v", meta2, err)
	}
	_, _ = cli.ExecuteProvision(ctx, protocol.ProvisionReq{
		ClusterName: "ob_c1", TenantName: "t_new", SystemAlias: "sys",
		CompatMode: "mysql", UnitSpecName: "4C16G", PrimaryZone: "zone1;zone2",
		BizUsers: []protocol.ProvisionBizUserSpec{{Username: "app_rw"}},
	})
	if createCaller != "admin_basic" {
		t.Fatalf("expected POST /tenants called with admin credential, got %q", createCaller)
	}

	// 8. 清空管理凭证后再次恢复拦截
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{ClearAdmin: true}); err != nil {
		t.Fatalf("ClearAdmin failed: %v", err)
	}
	testResp3, _ := cli.TestOCPSource(ctx, "ocp1")
	if testResp3.AdminConfigured {
		t.Fatalf("expected AdminConfigured=false after ClearAdmin")
	}
}

func TestProbePools5RolesPresetImportAndBatchRescan(t *testing.T) {
	srv, cli, st, _ := startTestServer(t, "admin", false)
	ctx := context.Background()

	fp := &fakeSysProber{
		valid: map[string]string{
			"cl1:t1:root":     "Adm#1",
			"cl1:t1:ro_u":     "Ro#1",
			"cl1:t1:oms_sync": "SyncPreset#1",
			"cl1:t2:root":     "Adm#1",
			"cl1:t2:mon_u":    "MonPreset#1",
		},
		users: map[string][]ob.DiscoveredUser{
			"t1": {
				{Username: "ro_u", SuggestedRole: "readonly"},
				{Username: "oms_sync", SuggestedRole: "sync"},
			},
			"t2": {
				{Username: "mon_u", SuggestedRole: "monitor"},
			},
		},
	}
	srv.prober = fp

	cid, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "cl1", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 保存 sync_default 与 monitor_default 预设密码，并测试一键导入追加到 probe_pools
	if err := cli.SetPreset(ctx, protocol.SecretPresetReq{Name: "sync_default", Password: "SyncPreset#1"}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SetPreset(ctx, protocol.SecretPresetReq{Name: "monitor_default", Password: "MonPreset#1"}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SaveProbePool(ctx, protocol.ProbePoolSetReq{PoolType: "admin", Passwords: []string{"Adm#1"}}); err != nil {
		t.Fatal(err)
	}
	impResp, err := cli.ImportPresetsToProbePools(ctx, protocol.ProbePoolImportPresetsReq{Roles: []string{"sync", "monitor"}})
	if err != nil || len(impResp.Imported) != 2 {
		t.Fatalf("ImportPresetsToProbePools failed: %+v err=%v", impResp, err)
	}
	// 重复导入必须去重（Added=0）
	impAgain, err := cli.ImportPresetsToProbePools(ctx, protocol.ProbePoolImportPresetsReq{Roles: []string{"sync"}})
	if err != nil || len(impAgain.Imported) != 1 || impAgain.Imported[0].Added != 0 || impAgain.Imported[0].TotalCount != 1 {
		t.Fatalf("expected deduplicated import (Added=0, TotalCount=1), got %+v err=%v", impAgain, err)
	}

	// 2. 提前纳管 t1/t2，但暂不给 readonly/sync/monitor 密码使其保持 unmanaged
	t1ID, _ := st.UpsertTenant(store.TenantRecord{ClusterID: cid, TenantName: "t1", CompatMode: "mysql", OnboardSource: "onboarded"})
	t2ID, _ := st.UpsertTenant(store.TenantRecord{ClusterID: cid, TenantName: "t2", CompatMode: "mysql", OnboardSource: "onboarded"})
	admCT1, admN1, _ := srv.currentVault().Encrypt([]byte("Adm#1"), vault.AccountAAD("cl1", "t1", "root"))
	admCT2, admN2, _ := srv.currentVault().Encrypt([]byte("Adm#1"), vault.AccountAAD("cl1", "t2", "root"))
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: t1ID, RoleType: "admin", Username: "root", IsDefault: true, CredentialStatus: "managed", PwdCiphertext: admCT1, PwdNonce: admN1})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: t2ID, RoleType: "admin", Username: "root", IsDefault: true, CredentialStatus: "managed", PwdCiphertext: admCT2, PwdNonce: admN2})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: t1ID, RoleType: "sync", Username: "oms_sync", CredentialStatus: "unmanaged"})

	// 3. BatchRescanTenants: 先 probe_only 仅针对 sync 角色补探，t1 命中 oms_sync，t2 跳过
	probeBatch, err := cli.BatchRescanTenants(ctx, protocol.BatchRescanReq{
		ClusterName:      "cl1",
		GapFilter:        "ops_gaps",
		Mode:             "probe_only",
		TargetRoles:      []string{"sync"},
		UseSavedOpsPools: true,
		Concurrency:      2,
	})
	if err != nil {
		t.Fatalf("BatchRescanTenants probe_only failed: %v", err)
	}
	if probeBatch.TotalTenants != 2 || probeBatch.SucceededTenants != 1 || probeBatch.SkippedTenants != 1 || probeBatch.NewlyManaged != 1 {
		t.Fatalf("unexpected probeBatch result: %+v", probeBatch)
	}

	// 4. 保存 readonly 池并执行 rescan_and_probe 全运维角色批量重扫，发现并纳管 t1:ro_u 与 t2:mon_u
	if err := cli.SaveProbePool(ctx, protocol.ProbePoolSetReq{PoolType: "readonly", Passwords: []string{"Ro#1"}}); err != nil {
		t.Fatal(err)
	}
	rescanBatch, err := cli.BatchRescanTenants(ctx, protocol.BatchRescanReq{
		ClusterName:      "cl1",
		GapFilter:        "all_gaps",
		Mode:             "rescan_and_probe",
		UseSavedOpsPools: true,
		Concurrency:      2,
	})
	if err != nil {
		t.Fatalf("BatchRescanTenants rescan_and_probe failed: %v", err)
	}
	if rescanBatch.SucceededTenants != 2 || rescanBatch.NewAccounts != 2 || rescanBatch.NewlyManaged != 2 || rescanBatch.RemainingUnmanaged != 0 {
		t.Fatalf("unexpected rescanBatch result: %+v", rescanBatch)
	}
}

func TestOCPRoleWarningAndPresetRoleIsolationMeta(t *testing.T) {
	srv, cli, _, _ := startTestServer(t, "admin", false)
	ctx := context.Background()

	mockOCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/ob/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data":       map[string]any{"contents": []any{}},
			})
		case "/api/v2/obproxy/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data":       map[string]any{"contents": []any{}},
			})
		case "/api/v2/profiles/me":
			u, _, _ := r.BasicAuth()
			if u == "tenant_mgr_only" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"successful": true,
					"data": map[string]any{
						"username": u,
						"roles":    []map[string]any{{"name": "TENANT_MANAGER"}, {"name": "OB_CLUSTER_VIEWER"}},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"username": u,
					"roles":    []map[string]any{{"name": "CLUSTER_MANAGER"}, {"name": "TENANT_MANAGER"}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockOCP.Close()
	_ = srv

	if err := cli.UpsertOCPSource(ctx, protocol.OCPSourceUpsertReq{
		Name: "ocp_warn", Endpoint: mockOCP.URL,
		AuthType: "basic", AKOrUser: "ro", SKOrPass: "ro",
		AdminAuthType: "basic", AdminAKOrUser: "tenant_mgr_only", AdminSKOrPass: "tm",
	}); err != nil {
		t.Fatalf("UpsertOCPSource failed: %v", err)
	}

	testResp, err := cli.TestOCPSource(ctx, "ocp_warn")
	if err != nil {
		t.Fatalf("TestOCPSource failed: %v", err)
	}
	if !testResp.AdminOK || len(testResp.AdminRoles) != 2 || !strings.Contains(testResp.AdminRoleWarning, "CLUSTER_MANAGER") {
		t.Fatalf("expected AdminRoleWarning for TENANT_MANAGER-only user, got %+v", testResp)
	}

	// 验证 Preset role_key 与 KeepPassword=true 修改归属不丢失密码
	if err := cli.SetPreset(ctx, protocol.SecretPresetReq{
		Name: "adm_fixed", RoleKey: "admin", RoleKeySet: true, Description: "管理员", Password: "AdmFixed#2026",
	}); err != nil {
		t.Fatalf("SetPreset failed: %v", err)
	}
	if err := cli.SetPreset(ctx, protocol.SecretPresetReq{
		Name: "adm_fixed", RoleKey: "readonly", RoleKeySet: true, Description: "改归属", KeepPassword: true,
	}); err != nil {
		t.Fatalf("SetPreset KeepPassword failed: %v", err)
	}
	presets, err := cli.ListPresets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(presets) != 1 || presets[0].RoleKey != "readonly" || presets[0].Description != "改归属" {
		t.Fatalf("unexpected preset metadata after KeepPassword update: %+v", presets)
	}
}

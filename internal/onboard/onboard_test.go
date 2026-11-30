package onboard

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"obtool/internal/ob"
	"obtool/internal/store"
	"obtool/internal/vault"
)

type mockProber struct {
	threshold int
	valid     map[string]string            // "tenant:username" or "username" -> validPwd
	users     map[string][]ob.DiscoveredUser // tenant -> discovered users
	attempts  map[string]*int32
}

func (m *mockProber) Ping(_ context.Context, _ store.ClusterRecord, tenantName, _ string, username, password string) error {
	key := tenantName + ":" + username
	if m.attempts[username] == nil {
		var c int32
		m.attempts[username] = &c
	}
	atomic.AddInt32(m.attempts[username], 1)
	if want, ok := m.valid[key]; ok {
		if want == password {
			return nil
		}
		return errors.New("access denied")
	}
	if want, ok := m.valid[username]; ok && want == password {
		return nil
	}
	return errors.New("access denied")
}

func (m *mockProber) LockoutThreshold(_ context.Context, _ store.ClusterRecord, _, _, _, _ string) int {
	return m.threshold
}

func (m *mockProber) ListUsers(_ context.Context, _ store.ClusterRecord, tenantName, _, _, _ string) ([]ob.DiscoveredUser, error) {
	return m.users[tenantName], nil
}

func TestApplyPlanPartialAndAntiLockout(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key, err := vault.GenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob_prod_01", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}

	planYAML := `
version: "1"
cluster_name: ob_prod_01
tenants:
  - tenant_name: t_legacy
    compat_mode: mysql
    alias: 存量老租户
    action: onboard
    accounts:
      - role_type: admin
        username: root
        is_default: true
        action: probe
      - role_type: readonly
        username: ro_view
        is_default: true
        action: probe
      - role_type: biz
        username: app_rw
        is_default: true
        action: unmanaged
`
	prober := &mockProber{
		threshold: 4, // safe cap = min(4-2=2, maxConfigured=3) = 2
		valid: map[string]string{
			"root":    "AdminOk!",
			"ro_view": "ThirdPwd!", // index 2, beyond safe cap 2 -> should stop before locking!
		},
		attempts: make(map[string]*int32),
	}

	resp, err := ApplyPlan(context.Background(), st, v, prober, ApplyInput{
		PlanYAML:          planYAML,
		AdminPasswords:    []string{"AdminOk!"},
		ReadonlyPasswords: []string{"Wrong1", "Wrong2", "ThirdPwd!", "FourthPwd!"},
		MaxProbeAttempts:  3,
	})
	if err != nil {
		t.Fatalf("ApplyPlan error: %v", err)
	}
	if resp.ManagedCount != 1 || resp.UnmanagedCount != 1 || resp.FailedCount != 1 {
		t.Fatalf("unexpected counts: %+v", resp)
	}
	if got := atomic.LoadInt32(prober.attempts["ro_view"]); got != 2 {
		t.Fatalf("anti-lockout failed: expected at most 2 attempts for ro_view, got %d", got)
	}
	if resp.FailedPlanYAML == "" {
		t.Fatal("expected FailedPlanYAML to be generated for failed ro_view")
	}
}

func TestOnboardSingleTenantAndRescanStrategies(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key, _ := vault.GenerateMasterKey(filepath.Join(dir, "master.key"))
	v, _ := vault.New(key)
	defer v.Close()

	cid, _ := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "aptv4", SourceType: "ocp", OBVersion: "4.2.5.3", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	})
	cluster, _ := st.GetClusterByName("aptv4")

	prober := &mockProber{
		threshold: 6,
		valid: map[string]string{
			"t_ok:root":     "AdmPass!",
			"t_ok:ro_user":  "RoPass!",
			"t_ok:app_same": "app_same", // test-env same-name biz pwd
		},
		users: map[string][]ob.DiscoveredUser{
			"t_ok": {
				{Username: "ro_user", SuggestedRole: "readonly"},
				{Username: "ro_unknown", SuggestedRole: "readonly"},
				{Username: "app_same", SuggestedRole: "biz"},
				{Username: "app_prod", SuggestedRole: "biz"},
			},
		},
		attempts: make(map[string]*int32),
	}

	// 1. Tenant without matching admin password must NOT be inserted into tenants table
	rFail := onboardSingleTenant(context.Background(), st, v, prober, *cluster, ob.DiscoveredTenant{TenantName: "t_noadm", CompatMode: "mysql"}, OnboardClusterInput{
		ClusterName:      "aptv4",
		AdminPasswords:   []string{"WrongAdm"},
		MaxProbeAttempts: 3,
	})
	if rFail.Status != "unmatched_admin" {
		t.Fatalf("expected unmatched_admin, got %+v", rFail)
	}
	if rec, _, _ := st.GetTenantByKey("aptv4", "t_noadm"); rec != nil {
		t.Fatalf("tenant with unmatched admin should not pollute tenants table: %+v", rec)
	}

	// 2. Test-env strategy: admin probed, readonly probed (unmatched becomes unmanaged), biz tries username==pwd
	rTest := onboardSingleTenant(context.Background(), st, v, prober, *cluster, ob.DiscoveredTenant{TenantName: "t_ok", CompatMode: "mysql"}, OnboardClusterInput{
		ClusterName:         "aptv4",
		AdminPasswords:      []string{"AdmPass!"},
		ReadonlyPasswords:   []string{"RoPass!"},
		TryUsernameAsBizPwd: true,
		MaxProbeAttempts:    3,
	})
	if rTest.Status != "onboarded" || rTest.ManagedAccounts != 3 || rTest.UnmanagedAccounts != 2 {
		t.Fatalf("unexpected test onboard result: %+v", rTest)
	}

	// 3. Prod-env strategy: never tries username as biz pwd
	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "ap_prod", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}
	prodCluster, _ := st.GetClusterByName("ap_prod")
	_ = cid
	rProd := onboardSingleTenant(context.Background(), st, v, &mockProber{
		threshold: 6,
		valid:     map[string]string{"t_ok:root": "AdmPass!", "t_ok:app_same": "app_same"},
		users:     map[string][]ob.DiscoveredUser{"t_ok": {{Username: "app_same", SuggestedRole: "biz"}}},
		attempts:  make(map[string]*int32),
	}, *prodCluster, ob.DiscoveredTenant{TenantName: "t_ok", CompatMode: "mysql"}, OnboardClusterInput{
		ClusterName:         "ap_prod",
		AdminPasswords:      []string{"AdmPass!"},
		TryUsernameAsBizPwd: false,
		MaxProbeAttempts:    3,
	})
	if rProd.ManagedAccounts != 1 || rProd.UnmanagedAccounts != 1 {
		t.Fatalf("prod must skip biz probing (only admin managed): %+v", rProd)
	}

	// 4. RescanManagedTenant picks up newly created users inside t_ok
	prober.users["t_ok"] = append(prober.users["t_ok"], ob.DiscoveredUser{Username: "ro_new", SuggestedRole: "readonly"})
	prober.valid["t_ok:ro_new"] = "RoPass!"
	rescanResp, err := RescanManagedTenant(context.Background(), st, v, prober, RescanTenantInput{
		ClusterName:       "aptv4",
		TenantName:        "t_ok",
		ReadonlyPasswords: []string{"RoPass!"},
		MaxProbeAttempts:  3,
	})
	if err != nil || rescanResp.NewAccounts != 1 || rescanResp.NewlyManaged != 1 {
		t.Fatalf("RescanManagedTenant unexpected: %+v err=%v", rescanResp, err)
	}
}

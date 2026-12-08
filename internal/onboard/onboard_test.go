package onboard

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"obtool/internal/ob"
	"obtool/internal/protocol"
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

func TestMultiRoleOnboardAndBatchGovernance(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key, _ := vault.GenerateMasterKey(filepath.Join(dir, "master.key"))
	v, _ := vault.New(key)
	defer v.Close()

	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "aptv4", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}
	cluster, _ := st.GetClusterByName("aptv4")

	prober := &mockProber{
		threshold: 6,
		valid: map[string]string{
			"t1:root":      "AdmPass!",
			"t1:ro_u":      "RoPass!",
			"t1:oms_sync":  "SyncPass!",
			"t1:dbmon_u":   "MonPass!",
			"t1:dlm_arch":  "ArchPass!",
			"t2:root":      "AdmPass!",
			"t2:oms_sync2": "SyncPass!",
		},
		users: map[string][]ob.DiscoveredUser{
			"t1": {
				{Username: "ro_u", SuggestedRole: "readonly"},
				{Username: "oms_sync", SuggestedRole: "sync"},
				{Username: "dbmon_u", SuggestedRole: "monitor"},
				{Username: "dlm_arch", SuggestedRole: "archive"},
			},
			"t2": {
				{Username: "oms_sync2", SuggestedRole: "sync"},
			},
		},
		attempts: make(map[string]*int32),
	}

	// 1. 第 2 层按各运维角色池精确路由纳管（仅提供 readonly + sync + monitor，故意留空 archive 使其成 unmanaged）
	r1 := onboardSingleTenant(context.Background(), st, v, prober, *cluster, ob.DiscoveredTenant{TenantName: "t1", CompatMode: "mysql"}, OnboardClusterInput{
		ClusterName:    "aptv4",
		AdminPasswords: []string{"AdmPass!"},
		RolePools: map[string][]string{
			"readonly": {"RoPass!"},
			"sync":     {"SyncPass!"},
			"monitor":  {"MonPass!"},
		},
		MaxProbeAttempts: 3,
	})
	if r1.ManagedAccounts != 4 || r1.UnmanagedAccounts != 1 {
		t.Fatalf("expected 4 managed (admin+ro+sync+monitor) and 1 unmanaged (archive), got %+v", r1)
	}

	// 预先纳管 t2（不给 sync 池，使 oms_sync2 先处于 unmanaged）
	r2 := onboardSingleTenant(context.Background(), st, v, prober, *cluster, ob.DiscoveredTenant{TenantName: "t2", CompatMode: "mysql"}, OnboardClusterInput{
		ClusterName:      "aptv4",
		AdminPasswords:   []string{"AdmPass!"},
		MaxProbeAttempts: 3,
	})
	if r2.ManagedAccounts != 1 || r2.UnmanagedAccounts != 1 {
		t.Fatalf("expected t2 1 managed + 1 unmanaged, got %+v", r2)
	}

	// 2. 第 3 层批量 probe_only 仅针对 sync 角色补探，t1 无需补探应 skipped，t2 应命中 oms_sync2
	batchProbe, err := BatchGovManagedTenants(context.Background(), st, v, prober, BatchGovInput{
		Targets: []protocol.TenantKeyTarget{
			{ClusterName: "aptv4", TenantName: "t1"},
			{ClusterName: "aptv4", TenantName: "t2"},
		},
		Mode:             "probe_only",
		TargetRoles:      []string{"sync"},
		RolePools:        map[string][]string{"sync": {"SyncPass!"}},
		MaxProbeAttempts: 3,
		Concurrency:      2,
	})
	if err != nil {
		t.Fatalf("BatchGovManagedTenants probe_only failed: %v", err)
	}
	if batchProbe.SucceededTenants != 1 || batchProbe.SkippedTenants != 1 || batchProbe.NewlyManaged != 1 {
		t.Fatalf("unexpected batch probe_only result: %+v", batchProbe)
	}

	// 3. 第 3 层批量 rescan_and_probe 发现 t2 新加的 monitor 用户并同时补齐 t1 的 archive 账号
	prober.users["t2"] = append(prober.users["t2"], ob.DiscoveredUser{Username: "mon_new", SuggestedRole: "monitor"})
	prober.valid["t2:mon_new"] = "MonPass!"
	batchRescan, err := BatchGovManagedTenants(context.Background(), st, v, prober, BatchGovInput{
		Targets: []protocol.TenantKeyTarget{
			{ClusterName: "aptv4", TenantName: "t1"},
			{ClusterName: "aptv4", TenantName: "t2"},
		},
		Mode: "rescan_and_probe",
		RolePools: map[string][]string{
			"monitor": {"MonPass!"},
			"archive": {"ArchPass!"},
		},
		MaxProbeAttempts: 3,
		Concurrency:      2,
	})
	if err != nil {
		t.Fatalf("BatchGovManagedTenants rescan_and_probe failed: %v", err)
	}
	if batchRescan.SucceededTenants != 2 || batchRescan.NewAccounts != 1 || batchRescan.NewlyManaged != 2 || batchRescan.RemainingUnmanaged != 0 {
		t.Fatalf("unexpected batch rescan_and_probe result: %+v", batchRescan)
	}
}

type guardAwareProber struct {
	errByKey       map[string]error
	usersByTenant  map[string][]ob.DiscoveredUser
	pingCallsByKey map[string]int
	listCalls      int
	lockCalls      int
}

func (p *guardAwareProber) Ping(_ context.Context, _ store.ClusterRecord, tenantName, _ string, username, _ string) error {
	if p.pingCallsByKey == nil {
		p.pingCallsByKey = make(map[string]int)
	}
	k := tenantName + ":" + username
	p.pingCallsByKey[k]++
	if err, ok := p.errByKey[k]; ok {
		return err
	}
	return nil
}

func (p *guardAwareProber) LockoutThreshold(_ context.Context, _ store.ClusterRecord, _ string, _ string, _ string, _ string) int {
	p.lockCalls++
	return 5
}

func (p *guardAwareProber) ListUsers(_ context.Context, _ store.ClusterRecord, tenantName, _ string, _ string, _ string) ([]ob.DiscoveredUser, error) {
	p.listCalls++
	return p.usersByTenant[tenantName], nil
}

func (p *guardAwareProber) InspectTenantWithAdmin(_ context.Context, _ store.ClusterRecord, tenantName, _ string, _ string, _ string) ([]ob.DiscoveredUser, int, error) {
	p.listCalls++
	return p.usersByTenant[tenantName], 5, nil
}

func TestOnboardConnectivityShortCircuitAndCooldownSkip(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, _ := vault.New([]byte("01234567890123456789012345678901"))
	_, _ = st.UpsertCluster(store.ClusterRecord{
		ClusterName: "cg", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	})
	c, _ := st.GetClusterByName("cg")
	tid, _ := st.UpsertTenant(store.TenantRecord{
		ClusterID: c.ID, TenantName: "t_gov", CompatMode: "mysql", Status: "active", OnboardSource: "onboarded",
	})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "readonly", Username: "ro1", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "sync", Username: "sync1", CredentialStatus: "unmanaged"})
	_, _ = st.UpsertTenantAccount(store.AccountRecord{TenantID: tid, RoleType: "monitor", Username: "mon1", CredentialStatus: "unmanaged"})

	// 1. 网络超时短路：任意首个账号遇到 i/o timeout 时，不应继续试其第2/3个密码，且应直接短路中止同租户下的其余账号
	gp := &guardAwareProber{
		errByKey: map[string]error{
			"t_gov:mon1":  context.DeadlineExceeded,
			"t_gov:ro1":   context.DeadlineExceeded,
			"t_gov:sync1": context.DeadlineExceeded,
		},
	}
	_, err = BatchGovManagedTenants(context.Background(), st, v, gp, BatchGovInput{
		Targets: []protocol.TenantKeyTarget{{ClusterName: "cg", TenantName: "t_gov"}},
		Mode:    "probe_only",
		RolePools: map[string][]string{
			"readonly": {"p1", "p2", "p3"},
			"sync":     {"s1", "s2"},
			"monitor":  {"m1", "m2"},
		},
		MaxProbeAttempts: 3,
	})
	if err != nil {
		t.Fatalf("BatchGovManagedTenants unexpected top-level err: %v", err)
	}
	totalPings := 0
	for _, cnt := range gp.pingCallsByKey {
		totalPings += cnt
	}
	if totalPings != 1 {
		t.Fatalf("expected connectivity short-circuit after exactly 1st timeout ping, got total=%d calls=%+v", totalPings, gp.pingCallsByKey)
	}

	// 2. 冷却跳过：ro1 命中 CooldownError 时跳过且继续探测 sync1，并在结果中体现冷却跳过提示
	gp2 := &guardAwareProber{
		errByKey: map[string]error{
			"t_gov:ro1": &ob.CooldownError{ClusterName: "cg", TenantName: "t_gov", Username: "ro1", FailCount: 3, CooldownUntil: "2099-01-01T00:00:00Z"},
		},
	}
	batchResp, err := BatchGovManagedTenants(context.Background(), st, v, gp2, BatchGovInput{
		Targets: []protocol.TenantKeyTarget{{ClusterName: "cg", TenantName: "t_gov"}},
		Mode:    "probe_only",
		RolePools: map[string][]string{
			"readonly": {"p1", "p2"},
			"sync":     {"s1"},
			"monitor":  {"m1"},
		},
		MaxProbeAttempts: 3,
	})
	if err != nil || batchResp.NewlyManaged != 2 || len(batchResp.Results) != 1 {
		t.Fatalf("expected sync1+mon1 managed while skipping cooled ro1, got resp=%+v err=%v", batchResp, err)
	}
	if gp2.pingCallsByKey["t_gov:ro1"] != 1 {
		t.Fatalf("cooled account must stop after first CooldownError without trying remaining pool, got %d", gp2.pingCallsByKey["t_gov:ro1"])
	}
}

type recordingBizProber struct {
	threshold int
	valid     map[string]string
	users     map[string][]ob.DiscoveredUser
	tried     map[string][]string
}

func (p *recordingBizProber) Ping(_ context.Context, _ store.ClusterRecord, tenantName, _ string, username, password string) error {
	if p.tried == nil {
		p.tried = make(map[string][]string)
	}
	key := tenantName + ":" + username
	p.tried[key] = append(p.tried[key], password)
	if want, ok := p.valid[key]; ok && want == password {
		return nil
	}
	return errors.New("access denied")
}

func (p *recordingBizProber) LockoutThreshold(_ context.Context, _ store.ClusterRecord, _, _, _, _ string) int {
	return p.threshold
}

func (p *recordingBizProber) ListUsers(_ context.Context, _ store.ClusterRecord, tenantName, _, _, _ string) ([]ob.DiscoveredUser, error) {
	return p.users[tenantName], nil
}

func TestSameNameBizPasswordCaseVariantsAndSafeCap(t *testing.T) {
	// 1. 候选生成顺序与去重校验
	cases := []struct {
		name       string
		username   string
		compatMode string
		want       []string
	}{
		{name: "oracle_upper", username: "APP_USER", compatMode: "oracle", want: []string{"app_user", "APP_USER"}},
		{name: "oracle_mixed", username: "AppUser", compatMode: "ORACLE", want: []string{"appuser", "AppUser", "APPUSER"}},
		{name: "mysql_lower", username: "app_user", compatMode: "mysql", want: []string{"app_user", "APP_USER"}},
		{name: "mysql_mixed", username: "AppUser", compatMode: "mysql", want: []string{"AppUser", "appuser", "APPUSER"}},
		{name: "digits_only", username: "12345", compatMode: "mysql", want: []string{"12345"}},
	}
	for _, tc := range cases {
		got := sameNameBizPasswordCandidates(tc.username, tc.compatMode)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("%s[%d]: got %q, want %q (all=%v)", tc.name, i, got[i], tc.want[i], got)
			}
		}
	}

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
		ClusterName: "ob_test_case", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}
	cluster, _ := st.GetClusterByName("ob_test_case")

	// 2. Oracle 租户：APP_USER 优先命中全小写 app_user（1 次即中），APP_UPPER 第 2 次命中原样大写，MixedUser 命中全大写（第 3 次）
	oraProber := &recordingBizProber{
		threshold: 6, // safeCap = min(4, 3) = 3
		valid: map[string]string{
			"t_ora:SYS":       "AdmPass!",
			"t_ora:APP_USER":  "app_user",
			"t_ora:APP_UPPER": "APP_UPPER",
			"t_ora:MixedUser": "MIXEDUSER",
		},
		users: map[string][]ob.DiscoveredUser{
			"t_ora": {
				{Username: "APP_USER", SuggestedRole: "biz"},
				{Username: "APP_UPPER", SuggestedRole: "biz"},
				{Username: "MixedUser", SuggestedRole: "biz"},
			},
		},
	}
	rOra := onboardSingleTenant(context.Background(), st, v, oraProber, *cluster, ob.DiscoveredTenant{TenantName: "t_ora", CompatMode: "oracle"}, OnboardClusterInput{
		ClusterName:         "ob_test_case",
		AdminPasswords:      []string{"AdmPass!"},
		TryUsernameAsBizPwd: true,
		MaxProbeAttempts:    3,
	})
	if rOra.Status != "onboarded" || rOra.ManagedAccounts != 4 || rOra.UnmanagedAccounts != 0 {
		t.Fatalf("unexpected oracle onboard result: %+v", rOra)
	}
	if got := oraProber.tried["t_ora:APP_USER"]; len(got) != 1 || got[0] != "app_user" {
		t.Fatalf("expected Oracle APP_USER to hit lowercase first in 1 try, got %v", got)
	}
	if got := oraProber.tried["t_ora:APP_UPPER"]; len(got) != 2 || got[0] != "app_upper" || got[1] != "APP_UPPER" {
		t.Fatalf("expected Oracle APP_UPPER tries [app_upper APP_UPPER], got %v", got)
	}
	if got := oraProber.tried["t_ora:MixedUser"]; len(got) != 3 || got[0] != "mixeduser" || got[1] != "MixedUser" || got[2] != "MIXEDUSER" {
		t.Fatalf("expected Oracle MixedUser tries [mixeduser MixedUser MIXEDUSER], got %v", got)
	}

	// 3. MySQL 租户：app_upper 优先试原样后第 2 次命中全大写，且 probe_only 模式同样生效
	myProber := &recordingBizProber{
		threshold: 6,
		valid: map[string]string{
			"t_my:root":      "AdmPass!",
			"t_my:app_upper": "APP_UPPER",
		},
		users: map[string][]ob.DiscoveredUser{
			"t_my": {
				{Username: "app_upper", SuggestedRole: "biz"},
			},
		},
	}
	// 先不开启同名探测使其保持 unmanaged，再通过 probe_only 补探命中
	rMy := onboardSingleTenant(context.Background(), st, v, myProber, *cluster, ob.DiscoveredTenant{TenantName: "t_my", CompatMode: "mysql"}, OnboardClusterInput{
		ClusterName:         "ob_test_case",
		AdminPasswords:      []string{"AdmPass!"},
		TryUsernameAsBizPwd: false,
		MaxProbeAttempts:    3,
	})
	if rMy.ManagedAccounts != 1 || rMy.UnmanagedAccounts != 1 {
		t.Fatalf("expected initial mysql onboard 1 managed + 1 unmanaged, got %+v", rMy)
	}
	probeResp, err := RescanManagedTenant(context.Background(), st, v, myProber, RescanTenantInput{
		ClusterName:         "ob_test_case",
		TenantName:          "t_my",
		Mode:                "probe_only",
		TryUsernameAsBizPwd: true,
		MaxProbeAttempts:    3,
	})
	if err != nil || probeResp.NewlyManaged != 1 || probeResp.RemainingUnmanaged != 0 {
		t.Fatalf("probe_only should match uppercase biz pwd, got resp=%+v err=%v", probeResp, err)
	}
	if got := myProber.tried["t_my:app_upper"]; len(got) != 2 || got[0] != "app_upper" || got[1] != "APP_UPPER" {
		t.Fatalf("expected MySQL app_upper tries [app_upper APP_UPPER], got %v", got)
	}

	// 4. 低锁号阈值护栏校验：threshold=3 => safeCap=1，Oracle 仅尝试最高优先级全小写，绝不突破护栏
	strictProber := &recordingBizProber{
		threshold: 3, // safeCap = 3 - 2 = 1
		valid: map[string]string{
			"t_strict:SYS":      "AdmPass!",
			"t_strict:APP_ONLY": "APP_ONLY", // 第 2 个候选，safeCap=1 下不得尝试
		},
		users: map[string][]ob.DiscoveredUser{
			"t_strict": {
				{Username: "APP_ONLY", SuggestedRole: "biz"},
			},
		},
	}
	rStrict := onboardSingleTenant(context.Background(), st, v, strictProber, *cluster, ob.DiscoveredTenant{TenantName: "t_strict", CompatMode: "oracle"}, OnboardClusterInput{
		ClusterName:         "ob_test_case",
		AdminPasswords:      []string{"AdmPass!"},
		TryUsernameAsBizPwd: true,
		MaxProbeAttempts:    3,
	})
	if rStrict.ManagedAccounts != 1 || rStrict.UnmanagedAccounts != 1 {
		t.Fatalf("strict lockout tenant should stop after 1st candidate, got %+v", rStrict)
	}
	if got := strictProber.tried["t_strict:APP_ONLY"]; len(got) != 1 || got[0] != "app_only" {
		t.Fatalf("expected exactly 1 try [app_only] under safeCap=1, got %v", got)
	}
}


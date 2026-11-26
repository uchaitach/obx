package onboard

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"obtool/internal/store"
	"obtool/internal/vault"
)

type mockProber struct {
	threshold int
	valid     map[string]string // username -> validPwd
	attempts  map[string]*int32
}

func (m *mockProber) Ping(_ context.Context, _ store.ClusterRecord, _, username, password string) error {
	if m.attempts[username] == nil {
		var c int32
		m.attempts[username] = &c
	}
	atomic.AddInt32(m.attempts[username], 1)
	if want, ok := m.valid[username]; ok && want == password {
		return nil
	}
	return errors.New("access denied")
}

func (m *mockProber) LockoutThreshold(_ context.Context, _ store.ClusterRecord, _, _, _, _ string) int {
	return m.threshold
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

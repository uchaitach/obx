package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/vault"
)

func TestTenantReconcileRoutesAndVault(t *testing.T) {
	ctx := context.Background()
	const pass = "TestVault#123"
	srv, cli, st, _ := startVaultPolicyTestServer(t, config.EnvProd, pass)
	authCtx := client.WithVaultPassphrase(ctx, pass)
	var state atomic.Int32
	var secondPage atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		type tenant struct {
			ID     int64  `json:"id"`
			OB     int64  `json:"obTenantId"`
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		rows := []tenant{{ID: 101, OB: 1001, Name: "old", Status: "NORMAL"}}
		if r.URL.Query().Get("page") == "2" {
			secondPage.Add(1)
			rows = []tenant{{ID: 102, OB: 1002, Name: "stable", Status: "LOCKED"}}
		} else {
			switch state.Load() {
			case 1:
				rows[0].Name = "new"
			case 2:
				rows[0].Name, rows[0].Status = "recycle_name", "DROPPING"
			case 3:
				rows[0].Name, rows[0].Status = "restored", "RESTORING"
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"successful": true, "data": map[string]any{
			"contents": rows, "page": map[string]int{"totalPages": 2, "totalElements": 2},
		}})
	}))
	defer mock.Close()
	ct, nonce, err := srv.currentVault().Encrypt([]byte("test-key"), vault.OCPSourceAAD("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := st.UpsertOCPSource(store.OCPSourceRecord{Name: "fixture", Endpoint: mock.URL, AuthType: "basic", AKOrUser: "user", SKCiphertext: ct, SKNonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "c", SourceType: "ocp", OCPSourceID: source, OCPClusterID: 123, OBProxyHost: "localhost", OBVersion: "4.3",
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.UpsertTenant(store.TenantRecord{ClusterID: cid, TenantName: "old", CompatMode: "mysql"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "c", TenantName: "old", CompatMode: "mysql", RoleType: "admin", Username: "root", Password: "TenantPass#1", SkipVerify: true,
	}); err != nil {
		t.Fatal(err)
	}
	req := protocol.TenantReconcileReq{ClusterName: "c"}
	preview, err := cli.ReconcileTenants(ctx, req)
	if err != nil || len(preview.Clusters) != 1 || len(preview.Clusters[0].Items) != 2 || preview.Clusters[0].Items[0].Action != "backfill" || secondPage.Load() != 1 {
		t.Fatalf("preview = %+v, err = %v, page 2 calls = %d", preview, err, secondPage.Load())
	}
	dry := false
	req.DryRun = &dry
	if _, err := cli.ReconcileTenants(ctx, req); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("apply missing Vault gate: %v", err)
	}
	apply := func() {
		t.Helper()
		out, err := cli.ReconcileTenants(authCtx, req)
		if err != nil || out.Applied != 1 {
			t.Fatalf("apply = %+v, err = %v", out, err)
		}
	}
	apply()
	state.Store(1)
	apply()
	state.Store(2)
	apply()
	if _, err := cli.ExecSQL(ctx, protocol.ExecReq{ClusterName: "c", TenantName: "new", AccountTarget: "root", SQL: "SELECT 1"}); err == nil {
		t.Fatal("exec resolved a missing tenant")
	}
	list, err := cli.ListTenantsByStatus(ctx, "missing")
	if err != nil || len(list) != 1 || list[0].ID != id || list[0].MissingReason != "dropping" {
		t.Fatalf("missing view: %+v, %v", list, err)
	}
	reveal := protocol.SecretRevealReq{TenantID: id, Username: "root"}
	if _, err := cli.RevealSecret(ctx, reveal); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("historical reveal missing Vault gate: %v", err)
	}
	reveal.VaultPassphrase = pass
	history, err := cli.RevealSecret(authCtx, reveal)
	if err != nil || history.Password != "TenantPass#1" || history.ConnectStr != "" {
		t.Fatalf("historical reveal did not resolve the credential: %v", err)
	}
	state.Store(3)
	apply()
	restored, _, err := st.GetTenantByKey("c", "restored")
	if err != nil || restored == nil || restored.ID != id || restored.Status != "active" || restored.MissingAt != nil {
		t.Fatalf("restored tenant = %+v, err = %v", restored, err)
	}
	state.Store(2)
	apply()
	if _, err := cli.PurgeMissingTenants(ctx, []int64{id}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("purge missing Vault gate: %v", err)
	}
	purged, err := cli.PurgeMissingTenants(authCtx, []int64{id})
	if err != nil || purged.DeletedTenants != 1 || purged.DeletedAccounts != 1 {
		t.Fatalf("purge = %+v, err = %v", purged, err)
	}
	for _, action := range []string{"tenant.reconcile", "tenant.purge", "secret.reveal"} {
		entries, err := st.QueryAuditLogs(store.AuditFilter{Action: action})
		if err != nil || len(entries) == 0 || entries[0].Result != "success" {
			t.Fatalf("audit action %s: %+v, %v", action, entries, err)
		}
	}
}

func TestTenantReconcileRBAC(t *testing.T) {
	for _, role := range []string{"operator", "viewer"} {
		t.Run(role, func(t *testing.T) {
			_, cli, _, _ := startTestServer(t, role, false)
			ctx := context.Background()
			assertForbidden := func(err error) {
				t.Helper()
				var apiErr *client.APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
					t.Fatalf("expected forbidden, got %v", err)
				}
			}
			_, err := cli.ListTenantsByStatus(ctx, "all")
			assertForbidden(err)
			_, err = cli.ReconcileTenants(ctx, protocol.TenantReconcileReq{})
			assertForbidden(err)
			_, err = cli.PurgeMissingTenants(ctx, []int64{1})
			assertForbidden(err)
			_, err = cli.RevealSecret(ctx, protocol.SecretRevealReq{TenantID: 1, Username: "root"})
			assertForbidden(err)
		})
	}
}

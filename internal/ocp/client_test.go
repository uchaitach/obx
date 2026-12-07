package ocp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOCPAKSigningDiscoveryAnd429Retry(t *testing.T) {
	const testAK = "ak_obx_test"
	const testSK = "sk_secret_123456"
	var clusterCalls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify HMAC-SHA1 signature on every call
		authHdr := r.Header.Get("Authorization")
		dateHdr := r.Header.Get("Date")
		if !strings.HasPrefix(authHdr, "OCP-ACCESS-KEY-HMACSHA1 "+testAK+":") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gotSig := strings.TrimPrefix(authHdr, "OCP-ACCESS-KEY-HMACSHA1 "+testAK+":")
		cq := buildCanonicalQuery(r.URL.RawQuery)
		wantSig := SignMessage(r.Method, "", "", dateHdr, r.Host, "", r.URL.Path, cq, testSK)
		if gotSig != wantSig {
			t.Fatalf("signature mismatch: got %s want %s", gotSig, wantSig)
		}

		switch r.URL.Path {
		case "/api/v2/ob/clusters":
			n := atomic.AddInt32(&clusterCalls, 1)
			if n == 1 {
				w.Header().Set("RateLimit-Reset", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"status":     200,
				"data": map[string]any{
					"contents": []map[string]any{
						{
							"id": 10, "name": "ob_prod_01", "obClusterId": 1, "obVersion": "4.3.5.0",
							"status": "RUNNING", "type": "PRIMARY", "tenantCount": 3,
						},
						{
							"id": 11, "name": "ob_test_01", "obClusterId": 2, "obVersion": "3.2.4.4",
							"status": "RUNNING", "type": "PRIMARY", "tenantCount": 2,
						},
						{
							"id": 12, "name": "ob_standalone", "obClusterId": 3, "obVersion": "4.2.5.0",
							"status": "RUNNING", "type": "PRIMARY", "tenantCount": 1,
							"rootServers": []map[string]any{{"address": "10.0.9.5:2882", "role": "LEADER", "sql_port": 2881}},
						},
					},
				},
			})
		case "/api/v2/obproxy/clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"status":     200,
				"data": map[string]any{
					"contents": []map[string]any{
						{
							"id": 1, "name": "proxy_prod", "address": "10.10.10.100", "port": 2883,
							"obLinks": []map[string]any{{"clusterId": 10, "clusterName": "ob_prod_01"}},
						},
						{
							"id": 2, "name": "proxy_test", "address": "", "port": 2883,
							"obLinks": []map[string]any{{"clusterName": "ob_test_01"}},
							"obproxies": []map[string]any{
								{"id": 201, "ip": "10.20.20.11", "sqlPort": 2883, "status": "UNAVAILABLE"},
								{"id": 202, "ip": "10.20.20.12", "sqlPort": 2883, "status": "RUNNING"},
							},
						},
					},
				},
			})
		case "/api/v2/ob/clusters/10/tenants":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"status":     200,
				"data": map[string]any{
					"contents": []map[string]any{
						{"id": 1, "name": "sys", "mode": "MYSQL", "status": "NORMAL"},
						{"id": 2, "name": "t_pay", "mode": "MYSQL", "status": "NORMAL"},
						{"id": 3, "name": "t_core_ora", "mode": "ORACLE", "status": "NORMAL"},
						{"id": 4, "name": "t_creating", "mode": "MYSQL", "status": "CREATING"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, AuthAKSK, testAK, testSK, true)
	cli.retryBase = 10 * time.Millisecond
	ctx := context.Background()

	// Ensure retry on 429 succeeded
	discovered, err := cli.DiscoverClusters(ctx)
	if err != nil {
		t.Fatalf("DiscoverClusters failed: %v", err)
	}
	if len(discovered) != 3 {
		t.Fatalf("expected 3 clusters, got %d", len(discovered))
	}
	if discovered[0].OBProxyHost != "10.10.10.100" || discovered[0].EndpointSource != "obproxy_vip" {
		t.Fatalf("cluster 0 endpoint mismatch: %+v", discovered[0])
	}
	if discovered[1].OBProxyHost != "10.20.20.12" || discovered[1].EndpointSource != "obproxy_node" {
		t.Fatalf("cluster 1 endpoint mismatch: %+v", discovered[1])
	}
	if discovered[2].OBProxyHost != "10.0.9.5" || discovered[2].OBProxyPort != 2881 || discovered[2].EndpointSource != "rootserver_fallback" {
		t.Fatalf("cluster 2 endpoint mismatch: %+v", discovered[2])
	}

	tenants, err := cli.ListClusterTenants(ctx, 10)
	if err != nil {
		t.Fatalf("ListClusterTenants failed: %v", err)
	}
	if len(tenants) != 2 || tenants[0].Name != "t_pay" || tenants[1].Mode != "oracle" {
		t.Fatalf("unexpected filtered tenants: %+v", tenants)
	}
}

func TestOCPBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "ocp_admin" || p != "BasicPwd!" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"successful": true,
			"data":       map[string]any{"contents": []any{}},
		})
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, AuthBasic, "ocp_admin", "BasicPwd!", true)
	if _, err := cli.ListClusters(context.Background()); err != nil {
		t.Fatalf("Basic auth ListClusters failed: %v", err)
	}
	_ = url.URL{}
}

func TestOCPProvisionAPIsAndPostSignature(t *testing.T) {
	const testAK = "ak_prov"
	const testSK = "sk_prov_secret"
	var polls int32
	var lastBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "OCP-ACCESS-KEY-HMACSHA1 "+testAK+":") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gotSig := strings.TrimPrefix(authHdr, "OCP-ACCESS-KEY-HMACSHA1 "+testAK+":")
		cq := buildCanonicalQuery(r.URL.RawQuery)
		wantSig := SignMessage(r.Method, r.Header.Get("Content-MD5"), r.Header.Get("Content-Type"), r.Header.Get("Date"), r.Host, "", r.URL.Path, cq, testSK)
		if gotSig != wantSig {
			t.Fatalf("POST/GET signature mismatch on %s %s: got %s want %s", r.Method, r.URL.Path, gotSig, wantSig)
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/ob/clusters/10":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"id": 10, "name": "apv4", "obVersion": "4.3.5.3", "status": "RUNNING",
					"zones": []map[string]any{
						{"name": "zone1", "status": "RUNNING"},
						{"name": "zone2", "status": "RUNNING"},
						{"name": "zone3", "status": "RUNNING"},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/ob/unitSpecs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"contents": []map[string]any{
						{"name": "4C16G", "minCpuCoreCount": 4, "maxCpuCoreCount": 4, "minMemorySize": 16, "maxMemorySize": 16},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/ob/clusters/10/tenants/createTenant":
			lastBody = nil
			_ = json.NewDecoder(r.Body).Decode(&lastBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data":       map[string]any{"id": 7001, "name": "Create tenant", "status": "RUNNING"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/ob/clusters/10/tenants":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"successful":false,"status":400,"error":{"code":"OBE22101","message":"当前接口不支持创建 4.4.2.3 版本的租户，请使用新版创建租户接口"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tasks/instances/7001":
			st := "RUNNING"
			if atomic.AddInt32(&polls, 1) >= 2 {
				st = "SUCCESSFUL"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data":       map[string]any{"id": 7001, "name": "Create tenant", "status": st},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, AuthAKSK, testAK, testSK, true)
	ctx := context.Background()

	detail, err := cli.GetClusterDetail(ctx, 10)
	if err != nil || len(detail.Zones) != 3 {
		t.Fatalf("GetClusterDetail failed: %+v err=%v", detail, err)
	}
	specs, err := cli.ListUnitSpecs(ctx)
	if err != nil || len(specs) != 1 || specs[0].Name != "4C16G" {
		t.Fatalf("ListUnitSpecs failed: %+v err=%v", specs, err)
	}

	// Verify loadType omitted when empty (OB < 4.3)
	task, err := cli.CreateTenant(ctx, 10, CreateTenantReq{
		Name: "t_42", Mode: "MYSQL", Charset: "utf8mb4", PrimaryZone: "zone2;zone1", Whitelist: "%", RootPassword: "Pwd",
	})
	if err != nil || task.ID != 7001 {
		t.Fatalf("CreateTenant 4.2 failed: %+v err=%v", task, err)
	}
	if _, hasLT := lastBody["loadType"]; hasLT {
		t.Fatalf("expected loadType omitted when empty, got %+v", lastBody)
	}

	// Verify loadType sent when set (OB >= 4.3)
	_, err = cli.CreateTenant(ctx, 10, CreateTenantReq{
		Name: "t_43", Mode: "MYSQL", Charset: "utf8mb4", PrimaryZone: "zone1;zone2", Whitelist: "%", RootPassword: "Pwd", LoadType: "EXPRESS_OLTP",
	})
	if err != nil {
		t.Fatalf("CreateTenant 4.3 failed: %v", err)
	}
	if lastBody["loadType"] != "EXPRESS_OLTP" {
		t.Fatalf("expected loadType=EXPRESS_OLTP, got %+v", lastBody)
	}

	done, err := cli.WaitTask(ctx, 7001, 10*time.Millisecond)
	if err != nil || done.Status != "SUCCESSFUL" {
		t.Fatalf("WaitTask failed: %+v err=%v", done, err)
	}
}

func TestWaitTaskDateAuthentication(t *testing.T) {
	const dateError = "invalid accessKey authentication param Date/x-ocp-date"
	for _, tc := range []struct {
		name                string
		message             string
		failures, wantCalls int
		wantSuccess         bool
	}{
		{"temporary date rejection", dateError, 1, 2, true},
		{"persistent date rejection", dateError, 5, 3, false},
		{"other authentication failure", "invalid accessKey", 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v2/tasks/instances/42" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if int(calls.Add(1)) <= tc.failures {
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": tc.message}})
					return
				}
				_, _ = w.Write([]byte(`{"successful":true,"data":{"id":42,"status":"SUCCESSFUL"}}`))
			}))
			defer srv.Close()
			cli := NewClient(srv.URL, AuthAKSK, "key", "secret", true)
			if got := cli.dateAuthRetryWait(time.Second); got != 1350*time.Millisecond {
				t.Fatalf("expected non-whole-second shift 1350ms, got %v", got)
			}
			if got := cli.dateAuthRetryWait(2 * time.Second); got != 2350*time.Millisecond {
				t.Fatalf("expected non-whole-second shift 2350ms, got %v", got)
			}
			cli.retryBase = time.Millisecond
			result, err := cli.WaitTask(context.Background(), 42, time.Millisecond)
			if (err == nil) != tc.wantSuccess || int(calls.Load()) != tc.wantCalls {
				t.Fatalf("calls=%d result=%+v err=%v", calls.Load(), result, err)
			}
			if err != nil && (!strings.Contains(err.Error(), "#42") || !strings.Contains(err.Error(), tc.message)) {
				t.Fatalf("missing task or OCP error: %v", err)
			}
		})
	}
}

func TestOCPProfileRolesAndCreateTenant403Hint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/profiles/me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"successful": true,
				"data": map[string]any{
					"username": "op_user",
					"roles": []map[string]any{
						{"name": "TENANT_MANAGER"},
						{"roleName": "OB_CLUSTER_VIEWER"},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/ob/clusters/10/tenants/createTenant":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"successful":false,"status":403,"error":{"message":"Access Denied"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, AuthBasic, "op_user", "pwd", true)
	ctx := context.Background()

	prof, err := cli.GetMyProfile(ctx)
	if err != nil {
		t.Fatalf("GetMyProfile failed: %v", err)
	}
	roles := prof.RoleNames()
	if len(roles) != 2 || HasClusterCreateRole(roles) {
		t.Fatalf("expected TENANT_MANAGER+VIEWER without cluster create privilege, got %+v", roles)
	}
	if !HasClusterCreateRole([]string{"TENANT_MANAGER", "CLUSTER_MANAGER"}) || !HasClusterCreateRole([]string{"ROLE_ADMIN"}) {
		t.Fatalf("expected CLUSTER_MANAGER and ROLE_ADMIN recognized as cluster create role")
	}

	_, err = cli.CreateTenant(ctx, 10, CreateTenantReq{Name: "t_403", Mode: "MYSQL", Charset: "utf8mb4", PrimaryZone: "zone1"})
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "CLUSTER_MANAGER") {
		t.Fatalf("expected 403 error with CLUSTER_MANAGER hint, got %v", err)
	}
}

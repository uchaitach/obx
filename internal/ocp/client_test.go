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

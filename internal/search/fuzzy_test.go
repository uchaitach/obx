package search

import (
	"testing"
	"time"

	"obtool/internal/protocol"
)

func TestDuplicateTenantDisambiguationAndFrecency(t *testing.T) {
	now := time.Now()
	recent := now.Add(-1 * time.Hour)
	old := now.Add(-200 * time.Hour)

	items := []protocol.TenantSummary{
		{ID: 1, ClusterName: "ob_test_01", TenantName: "t_pay", CompatMode: "mysql", Alias: "支付测试一", UseCount: 1, LastUsed: &old},
		{ID: 2, ClusterName: "ob_test_02", TenantName: "t_pay", CompatMode: "mysql", Alias: "支付测试二", UseCount: 15, LastUsed: &recent},
		{ID: 3, ClusterName: "ob_test_02", TenantName: "t_order", CompatMode: "oracle", Alias: "订单核心", UseCount: 2, LastUsed: &recent},
	}

	// Duplicate tenant name must return ResolveAmbiguous
	kind, single, cands := ResolveTarget(items, "t_pay")
	if kind != ResolveAmbiguous || single != nil || len(cands) != 2 {
		t.Fatalf("expected ResolveAmbiguous with 2 candidates, got kind=%v len=%d", kind, len(cands))
	}

	for _, query := range []string{"ob_test_01/t_pay", "t_pay#ob_test_01", "T_PAY#OB_TEST_01"} {
		kind, single, _ = ResolveTarget(items, query)
		if kind != ResolveSingle || single == nil || single.ID != 1 {
			t.Fatalf("ResolveTarget(%q) = %v, %+v; want a single match for ID=1", query, kind, single)
		}
	}
	if kind, _, _ := ResolveTarget(items, "t_pay#ob_test_0"); kind != ResolveNone {
		t.Fatalf("an inexact qualified CLI target must not select a tenant, got %v", kind)
	}

	for _, query := range []string{"ob_test_01/t_pay", "t_pay#ob_test_01", "t_pay#ob_test_0", "pay 01", "支付测试一"} {
		matches := MatchTenants(items, query, now)
		found := false
		for _, match := range matches {
			found = found || match.Tenant.ID == 1
		}
		if !found {
			t.Fatalf("MatchTenants(%q) did not find ID=1: %+v", query, matches)
		}
	}

	// Frecency ranking puts ob_test_02/t_pay above ob_test_01/t_pay
	matches := MatchTenants(items, "pay", now)
	if len(matches) != 2 || matches[0].Tenant.ID != 2 {
		t.Fatalf("expected ID=2 first due to frecency, got %+v", matches)
	}
}

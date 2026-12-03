package provision

import (
	"path/filepath"
	"strings"
	"testing"

	"obtool/internal/protocol"
	"obtool/internal/store"
)

func TestValuesEquivalentSemanticNormalization(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"true", "ON", true},
		{"true", "1", true},
		{"false", "OFF", true},
		{"false", "0", true},
		{"1G", "1024M", true},
		{"1GB", "1073741824", true},
		{"10s", "10000ms", true},
		{"10s", "10000000", true},
		{"1800", "1800s", true},
		{"WDIAG", "wdiag", true},
		{"+08:00", "+08:00", true},
		{"1800", "900", false},
		{"true", "false", false},
		{"1G", "2G", false},
	}
	for _, tc := range cases {
		if got := ValuesEquivalent(tc.a, tc.b); got != tc.want {
			t.Errorf("ValuesEquivalent(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestEvaluateDiffItemAndEditLevelGuards(t *testing.T) {
	it := protocol.BaselineItemInfo{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800"}

	// Match with equivalent unit
	m := evaluateDiffItem(it, liveParamValue{Value: "1800s", EditLevel: "DYNAMIC_EFFECTIVE", Found: true})
	if m.Status != "MATCH" {
		t.Fatalf("expected MATCH, got %+v", m)
	}

	// Drift DYNAMIC_EFFECTIVE -> fixable
	dDyn := evaluateDiffItem(it, liveParamValue{Value: "900", EditLevel: "DYNAMIC_EFFECTIVE", Found: true})
	if dDyn.Status != "DRIFT" || !dDyn.CanOnlineFix || !strings.Contains(dDyn.FixSQL, "1800") || !strings.Contains(dDyn.RollbackSQL, "900") {
		t.Fatalf("expected fixable DRIFT, got %+v", dDyn)
	}

	// Drift STATIC_EFFECTIVE -> blocked from online fix, still produces FixSQL for script export
	dStat := evaluateDiffItem(it, liveParamValue{Value: "900", EditLevel: "STATIC_EFFECTIVE", Found: true})
	if dStat.Status != "DRIFT" || dStat.CanOnlineFix || dStat.FixSQL == "" || !strings.Contains(dStat.BlockReason, "STATIC_EFFECTIVE") {
		t.Fatalf("expected STATIC_EFFECTIVE to block online fix while keeping SQL, got %+v", dStat)
	}

	// Drift READONLY -> blocked
	dRO := evaluateDiffItem(it, liveParamValue{Value: "900", EditLevel: "READONLY", Found: true})
	if dRO.Status != "DRIFT" || dRO.CanOnlineFix || !strings.Contains(dRO.BlockReason, "READONLY") {
		t.Fatalf("expected READONLY to block online fix, got %+v", dRO)
	}

	// Global var SQL quoting
	if sql := buildParamFixSQL("global_var", "time_zone", "+08:00"); sql != "SET GLOBAL time_zone = '+08:00';" {
		t.Fatalf("unexpected time_zone SQL: %s", sql)
	}
	if sql := buildParamFixSQL("global_var", "wait_timeout", "28800"); sql != "SET GLOBAL wait_timeout = 28800;" {
		t.Fatalf("unexpected wait_timeout SQL: %s", sql)
	}
}

func TestVersionBasedBaselineMatchingRules(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// OB 4.2 (< 4.4): matches common ob4.2-mysql regardless of unset workload_type
	bp42, needs42, err := st.MatchTenantBaselineForDiff("4.2.5.3", "mysql", "")
	if err != nil || needs42 || bp42 == nil || bp42.Name != "ob4.2-mysql" {
		t.Fatalf("OB 4.2 should match ob4.2-mysql without workload_type: bp=%+v needs=%v err=%v", bp42, needs42, err)
	}

	// OB 4.3 (< 4.4): matches common ob4.3-oracle regardless of unset workload_type
	bp43, needs43, err := st.MatchTenantBaselineForDiff("4.3.5.3", "oracle", "")
	if err != nil || needs43 || bp43 == nil || bp43.Name != "ob4.3-oracle" {
		t.Fatalf("OB 4.3 should match ob4.3-oracle without workload_type: bp=%+v needs=%v err=%v", bp43, needs43, err)
	}

	// OB 4.4 (>= 4.4): unset workload_type MUST prompt instead of guessing
	bp44Unset, needs44, err := st.MatchTenantBaselineForDiff("4.4.0.0", "mysql", "")
	if err != nil || !needs44 || bp44Unset != nil {
		t.Fatalf("OB 4.4 without workload_type should require prompt: bp=%+v needs=%v err=%v", bp44Unset, needs44, err)
	}

	// OB 4.4 with explicit tenant workload_type='olap' / 'htap' matches ob4.4-mysql-olap / ob4.4-mysql-htap
	bp44AP, needs44AP, err := st.MatchTenantBaselineForDiff("4.4.0.0", "mysql", "olap")
	if err != nil || needs44AP || bp44AP == nil || bp44AP.Name != "ob4.4-mysql-olap" {
		t.Fatalf("OB 4.4 with workload=olap should match ob4.4-mysql-olap: bp=%+v needs=%v err=%v", bp44AP, needs44AP, err)
	}
	bp44HTAP, needs44HTAP, err := st.MatchTenantBaselineForDiff("4.4.0.0", "mysql", "htap")
	if err != nil || needs44HTAP || bp44HTAP == nil || bp44HTAP.Name != "ob4.4-mysql-htap" {
		t.Fatalf("OB 4.4 with workload=htap should match ob4.4-mysql-htap: bp=%+v needs=%v err=%v", bp44HTAP, needs44HTAP, err)
	}
}

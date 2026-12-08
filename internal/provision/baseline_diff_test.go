package provision

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

func TestProductionBaselineFixRequiresExactTargetConfirmation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "baseline.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg, _ := config.DefaultConfig(config.EnvProd)
	for _, tc := range []struct{ scope, input, want string }{
		{"tenant", "pay#prod", "租户 pay#prod 不存在"},
		{"tenant", "prod/pay", "租户 pay#prod 不存在"},
		{"tenant", "pay#test", "生产环境安全拦截"},
		{"tenant", "test/pay", "生产环境安全拦截"},
		{"tenant", "", "生产环境安全拦截"},
		{"cluster", "prod", "集群 \"prod\" 不存在"},
		{"cluster", "pay#prod", "生产环境安全拦截"},
	} {
		_, err := ExecuteBaselineFix(context.Background(), cfg, st, nil, protocol.BaselineFixReq{
			Scope: tc.scope, ClusterName: "prod", TenantName: "pay", ConfirmTarget: tc.input,
			Items: []protocol.BaselineFixSelection{{ParamName: "undo_retention"}},
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ExecuteBaselineFix %s confirm %q: got %v, want %q", tc.scope, tc.input, err, tc.want)
		}
	}
}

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
	m := evaluateDiffItem("mysql", it, liveParamValue{Value: "1800s", EditLevel: "DYNAMIC_EFFECTIVE", Found: true})
	if m.Status != "MATCH" {
		t.Fatalf("expected MATCH, got %+v", m)
	}

	// Drift DYNAMIC_EFFECTIVE -> fixable
	dDyn := evaluateDiffItem("mysql", it, liveParamValue{Value: "900", EditLevel: "DYNAMIC_EFFECTIVE", Found: true})
	if dDyn.Status != "DRIFT" || !dDyn.CanOnlineFix || !strings.Contains(dDyn.FixSQL, "1800") || !strings.Contains(dDyn.RollbackSQL, "900") {
		t.Fatalf("expected fixable DRIFT, got %+v", dDyn)
	}

	// Drift STATIC_EFFECTIVE -> blocked from online fix, still produces FixSQL for script export
	dStat := evaluateDiffItem("mysql", it, liveParamValue{Value: "900", EditLevel: "STATIC_EFFECTIVE", Found: true})
	if dStat.Status != "DRIFT" || dStat.CanOnlineFix || dStat.FixSQL == "" || !strings.Contains(dStat.BlockReason, "STATIC_EFFECTIVE") {
		t.Fatalf("expected STATIC_EFFECTIVE to block online fix while keeping SQL, got %+v", dStat)
	}

	// Drift READONLY -> blocked
	dRO := evaluateDiffItem("mysql", it, liveParamValue{Value: "900", EditLevel: "READONLY", Found: true})
	if dRO.Status != "DRIFT" || dRO.CanOnlineFix || !strings.Contains(dRO.BlockReason, "READONLY") {
		t.Fatalf("expected READONLY to block online fix, got %+v", dRO)
	}

	// Global var SQL quoting (unquoted for numeric/bool literals, single-quoted for strings)
	if sql := buildParamFixSQL("mysql", "global_var", "time_zone", "+08:00"); sql != "SET GLOBAL time_zone = '+08:00';" {
		t.Fatalf("unexpected time_zone SQL: %s", sql)
	}
	if sql := buildParamFixSQL("mysql", "global_var", "nls_date_format", "YYYY-MM-DD HH24:MI:SS"); sql != "SET GLOBAL nls_date_format = 'YYYY-MM-DD HH24:MI:SS';" {
		t.Fatalf("unexpected nls_date_format SQL: %s", sql)
	}
	if sql := buildParamFixSQL("mysql", "global_var", "wait_timeout", "28800"); sql != "SET GLOBAL wait_timeout = 28800;" {
		t.Fatalf("unexpected wait_timeout SQL: %s", sql)
	}
	if sql := buildParamFixSQL("mysql", "global_var", "ob_query_timeout", "10000000"); sql != "SET GLOBAL ob_query_timeout = 10000000;" {
		t.Fatalf("unexpected ob_query_timeout SQL: %s", sql)
	}
	if sql := buildParamFixSQL("mysql", "global_var", "parallel_servers_target", "32"); sql != "SET GLOBAL parallel_servers_target = 32;" {
		t.Fatalf("unexpected parallel_servers_target SQL: %s", sql)
	}
	if sql := buildParamFixSQL("mysql", "global_var", "ob_enable_sql_audit", "true"); sql != "SET GLOBAL ob_enable_sql_audit = true;" {
		t.Fatalf("unexpected ob_enable_sql_audit SQL: %s", sql)
	}
	// Hidden underscore parameter quoting
	if sql := buildParamFixSQL("mysql", "tenant_param", "_enable_parallel_minor_merge", "FALSE"); sql != `ALTER SYSTEM SET _enable_parallel_minor_merge = 'FALSE';` {
		t.Fatalf("unexpected hidden tenant_param SQL: %s", sql)
	}
	if sql := buildParamFixSQL("mysql", "cluster_param", `"_stream_rpc_max_wait_timeout"`, "1200s"); sql != `ALTER SYSTEM SET _stream_rpc_max_wait_timeout = '1200s';` {
		t.Fatalf("unexpected hidden cluster_param SQL: %s", sql)
	}
	if sql := buildParamFixSQL("oracle", "tenant_param", "_enable_parallel_minor_merge", "FALSE"); sql != `ALTER SYSTEM SET "_enable_parallel_minor_merge" = 'FALSE';` {
		t.Fatalf("unexpected Oracle hidden parameter SQL: %s", sql)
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

type batchCountingSession struct {
	queries []string
}

func (f *batchCountingSession) Ping(context.Context) error                       { return nil }
func (f *batchCountingSession) Exec(context.Context, string) (int64, error)      { return 0, nil }
func (f *batchCountingSession) Close() error                                     { return nil }
func (f *batchCountingSession) QueryStream(context.Context, string, func([]string, []ob.Cell) error) error {
	return nil
}
func (f *batchCountingSession) Query(_ context.Context, sqlStr string) (*ob.QueryResult, error) {
	f.queries = append(f.queries, sqlStr)
	u := strings.ToUpper(sqlStr)
	if strings.Contains(u, "GV$OB_PARAMETERS") && strings.Contains(u, "NAME IN (") {
		return &ob.QueryResult{
			Columns: []string{"NAME", "VALUE", "EDIT_LEVEL"},
			Rows: [][]ob.Cell{
				{{Valid: true, Text: "undo_retention"}, {Valid: true, Text: "900"}, {Valid: true, Text: "DYNAMIC_EFFECTIVE"}},
				{{Valid: true, Text: "enable_sql_audit"}, {Valid: true, Text: "ON"}, {Valid: true, Text: "DYNAMIC_EFFECTIVE"}},
			},
		}, nil
	}
	if strings.TrimSpace(u) == "SHOW GLOBAL VARIABLES" {
		return &ob.QueryResult{
			Columns: []string{"Variable_name", "Value"},
			Rows: [][]ob.Cell{
				{{Valid: true, Text: "ob_query_timeout"}, {Valid: true, Text: "30000000"}},
				{{Valid: true, Text: "time_zone"}, {Valid: true, Text: "+08:00"}},
			},
		}, nil
	}
	return &ob.QueryResult{}, nil
}

func TestBatchQueryOBParametersAndGlobalVarsCompressQueries(t *testing.T) {
	sess := &batchCountingSession{}
	params := batchQueryOBParameters(context.Background(), sess, 4, "oracle", []string{"undo_retention", "enable_sql_audit"}, "TENANT")
	vars := batchQueryGlobalVars(context.Background(), sess, []string{"ob_query_timeout", "time_zone"})
	if len(sess.queries) != 2 {
		t.Fatalf("expected exactly 2 batch queries for params+vars, got %d (%v)", len(sess.queries), sess.queries)
	}
	if !params["undo_retention"].Found || params["undo_retention"].Value != "900" {
		t.Fatalf("unexpected batch param result: %+v", params)
	}
	if !vars["ob_query_timeout"].Found || vars["time_zone"].Value != "+08:00" {
		t.Fatalf("unexpected batch var result: %+v", vars)
	}
}

type baselineFixSession struct {
	batchCountingSession
	values   map[string][]string
	readings map[string]int
	writes   []string
}

func (s *baselineFixSession) Exec(_ context.Context, query string) (int64, error) {
	s.writes = append(s.writes, query)
	return 0, nil
}

func (s *baselineFixSession) Query(_ context.Context, query string) (*ob.QueryResult, error) {
	for name, values := range s.values {
		if strings.Contains(query, "'"+name+"'") {
			read := s.readings[name]
			s.readings[name]++
			value := values[min(read, len(values)-1)]
			return &ob.QueryResult{Rows: [][]ob.Cell{{
				{Valid: true, Text: value}, {Valid: true, Text: "DYNAMIC_EFFECTIVE"},
			}}}, nil
		}
	}
	return &ob.QueryResult{}, nil
}

func TestBaselineFixRechecksDelayedVisibility(t *testing.T) {
	// The first read is the rollback value, followed by the reads after ALTER.
	const delayed = "_io_callback_thread_count"
	const immediate = "undo_retention"
	sess := &baselineFixSession{
		values: map[string][]string{
			delayed:   {"0", "0", "64"},
			immediate: {"900", "1800"},
		},
		readings: make(map[string]int),
	}
	resp := executeBaselineFixItems(t.Context(), sess, 4, "mysql", "tenant", protocol.BaselineFixReq{
		ClusterName: "cluster",
		TenantName:  "app",
		Items: []protocol.BaselineFixSelection{
			{ItemKind: "tenant_param", ParamName: delayed, ExpectedValue: "64"},
			{ItemKind: "tenant_param", ParamName: immediate, ExpectedValue: "1800"},
		},
	})
	if got := resp.Results[0]; !got.Verified || got.ActualAfter != "64" || got.OldValue != "0" {
		t.Fatalf("delayed parameter did not verify: %+v", got)
	}
	if got := resp.Results[1]; !got.Verified || sess.readings[immediate] != 2 {
		t.Fatalf("immediate parameter was unnecessarily rechecked: result=%+v reads=%d", got, sess.readings[immediate])
	}
	if len(sess.writes) != 2 || !strings.Contains(resp.RollbackScript, "SET "+delayed+" = '0';") {
		t.Fatalf("verification changed the writes or rollback: writes=%v rollback=%s", sess.writes, resp.RollbackScript)
	}
}

func TestBaselineFixSharesTheRecheckDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sess := &baselineFixSession{
			values:   map[string][]string{"first_param": {"0"}, "second_param": {"0"}},
			readings: make(map[string]int),
		}
		start := time.Now()
		resp := executeBaselineFixItems(t.Context(), sess, 4, "mysql", "tenant", protocol.BaselineFixReq{
			Items: []protocol.BaselineFixSelection{
				{ItemKind: "tenant_param", ParamName: "first_param", ExpectedValue: "64"},
				{ItemKind: "tenant_param", ParamName: "second_param", ExpectedValue: "64"},
			},
		})
		if elapsed := time.Since(start); elapsed != 5*time.Second {
			t.Fatalf("verification elapsed %s, want one shared 5s window", elapsed)
		}
		for _, result := range resp.Results {
			if result.Status != "success" || result.Verified || result.ActualAfter != "0" || sess.readings[result.ParamName] <= 2 {
				t.Errorf("persistent mismatch was not rechecked and retained: %+v", result)
			}
		}
		if len(sess.writes) != 2 {
			t.Fatalf("rechecks repeated writes: %v", sess.writes)
		}
	})
}

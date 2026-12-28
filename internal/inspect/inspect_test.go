package inspect

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"obtool/internal/protocol"
	"obtool/internal/store"
)

func TestValidateReadOnlySQL(t *testing.T) {
	validCases := []string{
		"SELECT 1",
		"SELECT /*+ READ_CONSISTENCY(WEAK) */ * FROM oceanbase.DBA_OB_TENANTS;",
		"SELECT /*+ NO_PARALLEL */ * FROM oceanbase.DBA_OB_TENANTS;",
		"SELECT '/*+ PARALLEL(8) */' AS literal_hint FROM DUAL",
		"-- leading comment\nWITH t AS (SELECT 1 AS a) SELECT REPLACE(CAST(a AS CHAR), '1', '2') FROM t",
		"SHOW GLOBAL VARIABLES LIKE 'ob_%'",
		"DESC oceanbase.DBA_OB_TENANTS",
		"SELECT 'DELETE FROM users; DROP TABLE x' AS sample_txt FROM DUAL",
		`SELECT ID, "USER", STATE FROM SYS.GV$OB_PROCESSLIST WHERE COMMAND <> 'Sleep'`,
		"SELECT N'abc', X'01' FROM DUAL",
	}
	for _, sql := range validCases {
		if _, err := ValidateReadOnlySQL(sql); err != nil {
			t.Errorf("expected valid read-only SQL %q, got err: %v", sql, err)
		}
	}

	invalidCases := []string{
		"",
		"   -- only comment",
		"INSERT INTO t VALUES (1)",
		"UPDATE t SET a = 1",
		"DELETE FROM t",
		"DROP TABLE t",
		"ALTER SYSTEM SET a = 1",
		"CREATE INDEX i1 ON t(a)",
		"TRUNCATE TABLE t",
		"GRANT SELECT ON *.* TO u1",
		"SET GLOBAL ob_query_timeout = 100",
		"KILL 12345",
		"SELECT 1; SELECT 2",
		"SELECT 1; DROP TABLE t",
		"SELECT * FROM t FOR UPDATE",
		"SELECT * FROM t FOR SHARE",
		"SELECT * INTO OUTFILE '/tmp/a.txt' FROM t",
		"SELECT /*!50000 1 */ FROM t",
		"SELECT 'unterminated",
		"SELECT /* unterminated",
		"BEGIN NULL; END;",
		// Cross-dialect bypass payloads (Round 1 security hardening)
		`SELECT '\'; COMMIT; DROP TABLE t; -- ' FROM DUAL`,
		`SELECT '\' FROM DUAL; DROP TABLE t; -- '`,
		"SELECT 1 FROM DUAL t# ; COMMIT; DROP TABLE t;\n/* ok */",
		"SELECT 1 --1 INTO OUTFILE '/tmp/pwn'\n/* ok */",
		"SELECT * FROM t WHERE id = 1 --1 FOR UPDATE\n/* ok */",
		"SELECT /*+ ; DROP TABLE t */ 1 FROM DUAL",
		// Round 2 security hardening: MySQL \", Oracle q'/nq', obclient \ / newline / control escapes, \v
		`SELECT "a\"" INTO OUTFILE '/tmp/pwn' -- `,
		`SELECT "\", " FROM t FOR UPDATE -- `,
		`SELECT q'[a']' FROM DUAL; COMMIT; DROP TABLE t; -- '`,
		`SELECT Q'[a'b]' FROM DUAL`,
		`SELECT nq'(a)' FROM DUAL`,
		`SELECT NQ'(a)' FROM DUAL`,
		"SELECT 1 FROM DUAL\n\\! id",
		"SELECT 1 FROM DUAL \\g\nSOURCE /tmp/evil.sql",
		"SELECT 1 FROM DUAL \\T /tmp/out",
		"SELECT '\n\\! id\n' FROM DUAL",
		"SELECT 1\x00 FROM DUAL",
		"SELECT * FROM t FOR\vSHARE",
		"SELECT * FROM t FOR\vUPDATE",
		// Production anti-impact: block parallel execution hints
		"SELECT /*+ PARALLEL(8) */ * FROM oceanbase.DBA_OB_TENANTS",
		"SELECT /*+ parallel(t 16) */ * FROM t",
		"SELECT /*+ USE_PX */ * FROM t",
		"SELECT /*+ PQ_DISTRIBUTE(t HASH HASH) */ * FROM t",
		"SELECT /*+ ENABLE_PARALLEL_DML */ * FROM t",
	}
	for _, sql := range invalidCases {
		if _, err := ValidateReadOnlySQL(sql); err == nil {
			t.Errorf("expected read-only rejection for %q, got nil", sql)
		}
	}

	// Verify plain comments are stripped, multiline whitespace folds to a single line, and optimizer hints stay intact
	cleaned, err := ValidateReadOnlySQL("-- header note\nSELECT /*+ READ_CONSISTENCY(WEAK) */\n/* hidden */\n  1\tFROM DUAL;")
	if err != nil {
		t.Fatalf("expected valid SQL with hint & comments, got %v", err)
	}
	if strings.Contains(cleaned, "header note") || strings.Contains(cleaned, "hidden") {
		t.Fatalf("expected plain comments stripped from cleaned SQL, got %q", cleaned)
	}
	if strings.ContainsAny(cleaned, "\r\n\v") {
		t.Fatalf("expected single-line normalized SQL without newlines, got %q", cleaned)
	}
	if !strings.Contains(cleaned, "/*+ READ_CONSISTENCY(WEAK) */") {
		t.Fatalf("expected optimizer hint preserved, got %q", cleaned)
	}
}

func TestValidateParamsAndRenderTemplateSQL(t *testing.T) {
	specs := []protocol.InspectParamSpec{
		{Name: "top_n", Label: "条数", Type: "int", Default: "20", Min: 1, Max: 100},
		{Name: "kw", Label: "关键字", Type: "string", Default: ""},
	}
	target := TargetContext{
		Scope:       "tenant",
		ClusterName: "ob_prod_01",
		TenantName:  "t_pay",
		OBTenantID:  1004,
		CompatMode:  "mysql",
		OBVersion:   "4.3.5",
	}

	resolved, err := ValidateAndResolveParams(specs, map[string]string{"kw": "order_2026"})
	if err != nil {
		t.Fatalf("ValidateAndResolveParams: %v", err)
	}
	if resolved["top_n"] != "20" || resolved["kw"] != "order_2026" {
		t.Fatalf("unexpected resolved params: %+v", resolved)
	}

	sqlOut, err := RenderTemplateSQL(
		"SELECT * FROM oceanbase.DBA_OB_TABLE_LOCATIONS WHERE TENANT_ID = {{tenant_id}} AND TABLE_NAME LIKE '%{{kw}}%' LIMIT {{top_n}}",
		target, specs, resolved,
	)
	if err != nil {
		t.Fatalf("RenderTemplateSQL: %v", err)
	}
	if !strings.Contains(sqlOut, "TENANT_ID = 1004") || !strings.Contains(sqlOut, "LIMIT 20") {
		t.Fatalf("unexpected rendered SQL: %s", sqlOut)
	}

	// Reject SQL injection attempts in string params (including spaces and '#')
	for _, bad := range []string{"a' OR '1'='1", "a;DROP TABLE x", "a--comment", `a\"b`, "a/*x*/", "1 OR 1=1", "tbl#1"} {
		if _, err := ValidateAndResolveParams(specs, map[string]string{"kw": bad}); err == nil {
			t.Errorf("expected param rejection for %q", bad)
		}
	}
	// Reject invalid int Min/Max bounds in ValidateCustomScenario
	badRangeReq := protocol.InspectUpsertScenarioReq{
		Key: "custom_bad_range", Name: "范围错误", Scope: "cluster", Channel: "sys", Consistency: "strong",
		Params:   []protocol.InspectParamSpec{{Name: "n", Label: "N", Type: "int", Min: 50, Max: 10, Default: "20"}},
		Variants: []protocol.InspectSQLVariant{{OBVersionRange: "*", CompatMode: "all", SQL: "SELECT {{n}}"}},
	}
	if _, err := ValidateCustomScenario(badRangeReq, IsBuiltinKey); err == nil {
		t.Errorf("expected Min > Max rejection in ValidateCustomScenario")
	}
	badMinDefReq := protocol.InspectUpsertScenarioReq{
		Key: "custom_bad_def", Name: "默认值小于下界", Scope: "cluster", Channel: "sys", Consistency: "strong",
		Params:   []protocol.InspectParamSpec{{Name: "n", Label: "N", Type: "int", Min: 10, Max: 0, Default: "5"}},
		Variants: []protocol.InspectSQLVariant{{OBVersionRange: "*", CompatMode: "all", SQL: "SELECT {{n}}"}},
	}
	if _, err := ValidateCustomScenario(badMinDefReq, IsBuiltinKey); err == nil {
		t.Errorf("expected Default < Min rejection when Max == 0")
	}
	badNegDefReq := protocol.InspectUpsertScenarioReq{
		Key: "custom_bad_neg", Name: "负数默认值", Scope: "cluster", Channel: "sys", Consistency: "strong",
		Params:   []protocol.InspectParamSpec{{Name: "n", Label: "N", Type: "int", Min: 0, Max: 100, Default: "-5"}},
		Variants: []protocol.InspectSQLVariant{{OBVersionRange: "*", CompatMode: "all", SQL: "SELECT {{n}}"}},
	}
	if _, err := ValidateCustomScenario(badNegDefReq, IsBuiltinKey); err == nil {
		t.Errorf("expected negative Default rejection when Min == 0 && Max > 0")
	}
	// Reject out-of-range int
	if _, err := ValidateAndResolveParams(specs, map[string]string{"top_n": "500"}); err == nil {
		t.Errorf("expected int max rejection")
	}
	// Reject undeclared placeholder
	if _, err := RenderTemplateSQL("SELECT {{unknown_var}}", target, specs, resolved); err == nil {
		t.Errorf("expected undeclared placeholder error")
	}
}

func TestSelectCustomVariantsSpecificity(t *testing.T) {
	variants := []protocol.InspectSQLVariant{
		{Title: "generic", OBVersionRange: "*", CompatMode: "all", SQL: "SELECT 1"},
		{Title: "ob4_all", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 2"},
		{Title: "ob4_ora_1", OBVersionRange: "4.x", CompatMode: "oracle", SQL: "SELECT 3 FROM DUAL"},
		{Title: "ob4_ora_2", OBVersionRange: "4.x", CompatMode: "oracle", SQL: "SELECT 4 FROM DUAL"},
		{Title: "ob3_all", OBVersionRange: "3.x", CompatMode: "all", SQL: "SELECT 5"},
	}

	got := SelectCustomVariants(variants, "4.3.5.0", "oracle")
	if len(got) != 2 || got[0].Title != "ob4_ora_1" || got[1].Title != "ob4_ora_2" {
		t.Fatalf("expected both ob4_ora variants, got %+v", got)
	}
	got3 := SelectCustomVariants(variants, "3.2.4.7", "mysql")
	if len(got3) != 1 || got3[0].Title != "ob3_all" {
		t.Fatalf("expected ob3_all, got %+v", got3)
	}
}

type fakeInspectRunner struct {
	hasSys         bool
	hasTenantAdmin bool
	resolvedTID    int64
	queries        []string
	optsLog        []QueryOptions
	handler        func(opts QueryOptions, sqlStr string) (*QueryOutcome, error)
}

func (f *fakeInspectRunner) HasSysCred() bool         { return f.hasSys }
func (f *fakeInspectRunner) HasTenantAdminCred() bool { return f.hasTenantAdmin }
func (f *fakeInspectRunner) ResolveTenantID(context.Context) (int64, error) {
	return f.resolvedTID, nil
}
func (f *fakeInspectRunner) Query(_ context.Context, opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
	if _, err := ValidateReadOnlySQL(sqlStr); err != nil {
		return nil, err
	}
	f.queries = append(f.queries, sqlStr)
	f.optsLog = append(f.optsLog, opts)
	return f.handler(opts, sqlStr)
}

func TestBuiltinClusterTopologyOB4AndOB3(t *testing.T) {
	sc, ok := FindBuiltin("cluster_topology")
	if !ok {
		t.Fatal("cluster_topology not found")
	}
	if len(sc.Params) != 0 {
		t.Fatalf("expected cluster_topology to have zero params, got %+v", sc.Params)
	}

	// Missing sys cred must fail with clear guidance
	noSys := &fakeInspectRunner{hasSys: false}
	if _, err := sc.Run(context.Background(), TargetContext{ClusterName: "c1", OBVersion: "4.3.5", OBMajor: 4}, nil, noSys); err == nil {
		t.Fatal("expected error when sys cred is missing")
	}

	// OB 4.x multi-region/multi-zone/multi-node:
	// - zone1 has 2 ACTIVE nodes: n1 (85% CPU, 85% MEM, 85% DATA, 30% LOG) & n2 (25% CPU, 25% MEM, 20% DATA, 10% LOG) -> high watermark + >=20% imbalance
	// - zone2 has 1 INACTIVE node with a different build version -> inactive node + build version drift + "-" max buildable
	r4 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "CDB_OB_TABLE_LOCATIONS") {
				t.Fatalf("cluster_topology must not scan CDB_OB_TABLE_LOCATIONS")
			}
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ZONES"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"zone1", "region_a", "ACTIVE"},
						{"zone2", "region_b", "INACTIVE"},
					},
				}, nil
			case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"zone1", "10.0.1.1", "2882", "ACTIVE", "YES", "4.3.5.3_20250613-aaaa1111bbbb(Jun 13 2025)", "80", "68", "274877906944", "233646220902", "1099511627776", "934584883609", "549755813888", "164926744166"},
						{"zone1", "10.0.1.2", "2882", "ACTIVE", "NO", "4.3.5.3_20250613-aaaa1111bbbb(Jun 13 2025)", "80", "20", "274877906944", "68719476736", "1099511627776", "219902325555", "549755813888", "54975581388"},
						{"zone2", "10.0.2.1", "2882", "INACTIVE", "NO", "4.3.5.4_20250701-cccc2222dddd(Jul 01 2025)", "80", "10", "274877906944", "34359738368", "1099511627776", "109951162777", "549755813888", "54975581388"},
					},
				}, nil
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1004", "t_pay", "MYSQL", "zone1;zone2", "FULL{1}@zone1, FULL{1}@zone2", "NORMAL"},
						{"1006", "t_crm", "ORACLE", "zone1;zone2", "FULL{1}@zone1, FULL{1}@zone2", "NORMAL"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_UNITS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1004", "zone1", "10.0.1.1", "2882", "2", "16", "16", "34359738368"},
						{"1006", "zone1", "10.0.1.2", "2882", "1", "8", "8", "17179869184"},
					},
				}, nil
			case strings.Contains(sqlStr, "CDB_OB_LS_LOCATIONS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1004", "zone1", "10.0.1.1", "2882", "LEADER", "4"},
						{"1006", "zone1", "10.0.1.2", "2882", "LEADER", "2"},
						{"1004", "zone2", "10.0.2.1", "2882", "FOLLOWER", "4"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_PROCESSLIST"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"10.0.1.1", "2882", "45", "5"},
						{"10.0.1.2", "2882", "30", "2"},
					},
				}, nil
			default:
				t.Fatalf("unexpected OB4 cluster_topology SQL: %s", sqlStr)
				return nil, nil
			}
		},
	}
	resp4, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4", OBVersion: "4.3.5", OBMajor: 4}, nil, r4)
	if err != nil {
		t.Fatalf("OB4 cluster_topology failed: %v", err)
	}
	if len(resp4.Sections) != 1 {
		t.Fatalf("expected 1 topology section, got %d", len(resp4.Sections))
	}
	grid := resp4.Sections[0].Body
	if !strings.Contains(grid, "region_a / zone1 (ACTIVE · 2节点)") || !strings.Contains(grid, "region_b / zone2 (INACTIVE · 1节点)") {
		t.Fatalf("expected region/zone headers with status & node count:\n%s", grid)
	}
	if strings.Contains(grid, "t_pay") || strings.Contains(grid, "t_crm") {
		t.Fatalf("cluster_topology card must NOT list tenant names:\n%s", grid)
	}
	if !strings.Contains(grid, "█") || !strings.Contains(grid, "!") || !strings.Contains(grid, "承载: 1 租户 · 2 Unit · L:4 F:0") {
		t.Fatalf("expected progress bars, >=80%% '!' marker, and compact load line:\n%s", grid)
	}
	warnAll := strings.Join(resp4.Warnings, "\n")
	for _, want := range []string{"非活跃可用区", "非活跃 OBServer", "≥80%", "分配差异 ≥20%", "构建版本不一致"} {
		if !strings.Contains(warnAll, want) {
			t.Fatalf("expected diagnostic warning %q, got:\n%s", want, warnAll)
		}
	}
	if len(resp4.Tables) != 2 || len(resp4.Tables[0].Rows) != 2 || len(resp4.Tables[1].Rows) != 3 {
		t.Fatalf("expected 2 tables (2 zone rows, 3 node rows), got: %+v", resp4.Tables)
	}
	// zone1 best active single node is 10.0.1.2: free CPU 60C, free MEM 192G
	if resp4.Tables[0].Rows[0][7] != "60C/192G" {
		t.Fatalf("expected zone1 max single-node buildable 60C/192G, got %q", resp4.Tables[0].Rows[0][7])
	}
	// zone2 has only an INACTIVE node -> max buildable must be "-"
	if resp4.Tables[0].Rows[1][7] != "-" {
		t.Fatalf("expected inactive zone2 max buildable '-', got %q", resp4.Tables[0].Rows[1][7])
	}
	// Node table column 10: 连接(总/活)
	if resp4.Tables[1].Rows[0][10] != "45/5" {
		t.Fatalf("expected node1 connections '45/5', got %q", resp4.Tables[1].Rows[0][10])
	}
	if len(resp4.HealthChecks) != 4 {
		t.Fatalf("expected 4 structured health checks from cluster_topology, got %+v", resp4.HealthChecks)
	}

	// Dual auxiliary failure (!hasUnits && !hasReplicas) + capacity fallback + processlist failure must show "-" everywhere instead of "0"
	rFail := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ZONES"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "r1", "ACTIVE"}}}, nil
			case strings.Contains(sqlStr, "GV$OB_SERVERS"):
				return nil, errors.New("gv_servers timeout")
			case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "10.0.0.1", "2882", "ACTIVE", "YES", "4.3.5.3"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "t1", "MYSQL", "zone1", "FULL{1}@zone1", "NORMAL"}}}, nil
			case strings.Contains(sqlStr, "GV$OB_UNITS"), strings.Contains(sqlStr, "CDB_OB_LS_LOCATIONS"), strings.Contains(sqlStr, "GV$OB_PROCESSLIST"):
				return nil, errors.New("timeout")
			default:
				return &QueryOutcome{}, nil
			}
		},
	}
	respFail, err := sc.Run(context.Background(), TargetContext{ClusterName: "fail", OBVersion: "4.3.5", OBMajor: 4}, nil, rFail)
	if err != nil {
		t.Fatalf("degraded cluster_topology failed: %v", err)
	}
	if !strings.Contains(respFail.Sections[0].Body, "CPU  -") || !strings.Contains(respFail.Sections[0].Body, "承载: - 租户 · - Unit · L:- F:-") {
		t.Fatalf("expected '-' markers on degraded card:\n%s", respFail.Sections[0].Body)
	}
	// Node table columns 4..15: CPU, MEM, disk, conn, tenant, Unit, L, F, ratio
	nodeRow := respFail.Tables[1].Rows[0]
	for _, idx := range []int{4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15} {
		if nodeRow[idx] != "-" {
			t.Fatalf("expected degraded node col[%d] to be '-', got %q (row=%+v)", idx, nodeRow[idx], nodeRow)
		}
	}

	// OB 3.x path (including optional __all_virtual_disk_stat, LOG disk degrades to "-")
	r3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "__all_zone"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"z1", "region", "reg_sh"},
					{"z1", "status", "ACTIVE"},
				}}, nil
			case strings.Contains(sqlStr, "__all_server"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"z1", "10.0.1.1", "2882", "ACTIVE", "1", "3.2.4_20240101-abc", "64", "16", "137438953472", "34359738368"},
				}}, nil
			case strings.Contains(sqlStr, "__all_virtual_disk_stat"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"10.0.1.1", "2882", "1099511627776", "439804651110"},
				}}, nil
			case strings.Contains(sqlStr, "__all_tenant"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "t_old", "1", "z1", "FULL{1}@z1", "TENANT_STATUS_NORMAL"},
				}}, nil
			case strings.Contains(sqlStr, "gv$unit"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "z1", "10.0.1.1", "2882", "1", "4", "4", "8589934592"},
				}}, nil
			case strings.Contains(sqlStr, "gv$partition"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "z1", "10.0.1.1", "2882", "1", "35"},
					{"1002", "z1", "10.0.1.1", "2882", "2", "5"},
				}}, nil
			case strings.Contains(sqlStr, "__all_virtual_processlist"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"10.0.1.1", "2882", "18", "3"},
				}}, nil
			default:
				t.Fatalf("unexpected OB3 cluster_topology SQL: %s", sqlStr)
				return nil, nil
			}
		},
	}
	resp3, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob3", OBVersion: "3.2.4", OBMajor: 3}, nil, r3)
	if err != nil {
		t.Fatalf("OB3 cluster_topology failed: %v", err)
	}
	if !strings.Contains(resp3.Sections[0].Body, "DATA [████░░░░░░]") || !strings.Contains(resp3.Sections[0].Body, "LOG  -") || !strings.Contains(resp3.Sections[0].Body, "分区") {
		t.Fatalf("expected OB3 disk bar, LOG '-', and 分区 legend:\n%s", resp3.Sections[0].Body)
	}
}

func TestBuiltinClusterLeaderDistOB4AndOB3(t *testing.T) {
	sc, ok := FindBuiltin("cluster_leader_dist")
	if !ok {
		t.Fatal("cluster_leader_dist not found")
	}

	// Missing sys cred must fail with clear guidance
	noSys := &fakeInspectRunner{hasSys: false}
	if _, err := sc.Run(context.Background(), TargetContext{ClusterName: "c1", OBVersion: "4.3.5", OBMajor: 4}, nil, noSys); err == nil {
		t.Fatal("expected error when sys cred is missing")
	}

	// OB 4.x multi-Zone cluster with 6 tenants (>5):
	// - must NOT touch CDB_OB_TABLE_LOCATIONS or GV$OB_SERVERS
	// - without tenant_filter: ONLY 1 matrix table (1 row per tenant, abnormal tenant first, then alphabetical)
	// - with tenant_filter: 2 tables (filtered matrix + node-level drilldown)
	makeOB4Runner := func() *fakeInspectRunner {
		return &fakeInspectRunner{
			hasSys: true,
			handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
				if strings.Contains(sqlStr, "CDB_OB_TABLE_LOCATIONS") || strings.Contains(sqlStr, "GV$OB_SERVERS") {
					t.Fatalf("cluster_leader_dist must not scan CDB_OB_TABLE_LOCATIONS or GV$OB_SERVERS: %s", sqlStr)
				}
				switch {
				case strings.Contains(sqlStr, "DBA_OB_ZONES"):
					return &QueryOutcome{
						ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
						Rows: [][]string{
							{"zone1", "region_a", "ACTIVE"},
							{"zone2", "region_a", "ACTIVE"},
							{"zone3", "region_b", "ACTIVE"},
						},
					}, nil
				case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
					return &QueryOutcome{
						ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
						Rows: [][]string{
							{"zone1", "10.0.1.1", "2882", "ACTIVE"},
							{"zone2", "10.0.2.1", "2882", "ACTIVE"},
							{"zone3", "10.0.3.1", "2882", "ACTIVE"},
						},
					}, nil
				case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
					return &QueryOutcome{
						ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
						Rows: [][]string{
							{"1004", "t_pay", "MYSQL", "zone1;zone2", "FULL{1}@zone1, FULL{1}@zone2, READONLY{1}@zone3", "NORMAL"},
							{"1006", "t_crm", "ORACLE", "RANDOM", "FULL{1}@zone1, FULL{1}@zone2, FULL{1}@zone3", "NORMAL"},
							{"1008", "t_z_restore", "MYSQL", "zone1;zone2", "FULL{1}@zone1, FULL{1}@zone2, FULL{1}@zone3", "RESTORE"},
							{"1010", "t_alpha", "MYSQL", "zone1;zone2", "FULL{1}@zone1, FULL{1}@zone2, FULL{1}@zone3", "NORMAL"},
							{"1012", "t_beta", "ORACLE", "zone1;zone2", "FULL{1}@zone1, FULL{1}@zone2, FULL{1}@zone3", "NORMAL"},
							{"1014", "t_gamma", "MYSQL", "zone1;zone2", "FULL{1}@zone1, FULL{1}@zone2, FULL{1}@zone3", "NORMAL"},
						},
					}, nil
				case strings.Contains(sqlStr, "GV$OB_UNITS"):
					return &QueryOutcome{
						ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
						Rows: [][]string{
							{"1004", "zone1", "10.0.1.1", "2882", "1", "4", "4", "8589934592"},
							{"1004", "zone2", "10.0.2.1", "2882", "1", "4", "4", "8589934592"},
							{"1004", "zone3", "10.0.3.1", "2882", "1", "4", "4", "8589934592"},
							{"1006", "zone1", "10.0.1.1", "2882", "2", "8", "8", "17179869184"},
						},
					}, nil
				case strings.Contains(sqlStr, "CDB_OB_LS_LOCATIONS"):
					return &QueryOutcome{
						ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
						Rows: [][]string{
							{"1004", "zone1", "10.0.1.1", "2882", "LEADER", "4"},
							{"1004", "zone2", "10.0.2.1", "2882", "FOLLOWER", "4"},
							{"1004", "zone3", "10.0.3.1", "2882", "FOLLOWER", "4"},
							{"1006", "zone1", "10.0.1.1", "2882", "LEADER", "4"},
							{"1006", "zone2", "10.0.2.1", "2882", "LEADER", "1"},
						},
					}, nil
				default:
					t.Fatalf("unexpected OB4 cluster_leader_dist SQL: %s", sqlStr)
					return nil, nil
				}
			},
		}
	}

	respAll, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{}, makeOB4Runner())
	if err != nil {
		t.Fatalf("OB4 cluster_leader_dist (all) failed: %v", err)
	}
	if len(respAll.Sections) != 0 {
		t.Fatalf("cluster_leader_dist should not render ASCII topology grid section, got %d", len(respAll.Sections))
	}
	if len(respAll.Tables) != 1 || len(respAll.Tables[0].Rows) != 6 {
		t.Fatalf("expected 1 matrix table with 6 rows (>5 tenants hides node drilldown), got %d tables / %d rows", len(respAll.Tables), len(respAll.Tables[0].Rows))
	}
	// Abnormal RESTORE tenant must be sorted first, then t_alpha
	if respAll.Tables[0].Rows[0][0] != "t_z_restore" || respAll.Tables[0].Rows[1][0] != "t_alpha" {
		t.Fatalf("expected abnormal tenant first then alphabetical, got: %q, %q", respAll.Tables[0].Rows[0][0], respAll.Tables[0].Rows[1][0])
	}
	// Check t_pay row: condensed locality + single-zone spec "2F1R · 4C/8G x1" and zone cells
	var payRow []string
	for _, r := range respAll.Tables[0].Rows {
		if r[0] == "t_pay" {
			payRow = r
			break
		}
	}
	if len(payRow) != 8 || payRow[4] != "2F1R · 4C/8G x1" || payRow[5] != "[L] L:4 F:0" || payRow[6] != "[F] L:0 F:4" {
		t.Fatalf("unexpected t_pay matrix row: %+v", payRow)
	}
	warnText := strings.Join(respAll.Warnings, "\n")
	for _, want := range []string{"非正常状态", "RANDOM", "承载了"} {
		if !strings.Contains(warnText, want) {
			t.Fatalf("expected warning containing %q, got:\n%s", want, warnText)
		}
	}

	// With tenant_filter="pay": auto-expands Table 2 (node-level drilldown)
	respFiltered, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{"tenant_filter": "pay"}, makeOB4Runner())
	if err != nil {
		t.Fatalf("OB4 cluster_leader_dist (filtered) failed: %v", err)
	}
	if len(respFiltered.Tables) != 2 || len(respFiltered.Tables[0].Rows) != 1 || len(respFiltered.Tables[1].Rows) != 3 {
		t.Fatalf("expected 2 tables (1 matrix row + 3 node placement rows), got: %+v", respFiltered.Tables)
	}

	// Single-Zone cluster with <=5 tenants and PRIMARY_ZONE=RANDOM:
	// - auto-expands node detail (<=5 tenants)
	// - must NOT emit RANDOM or leader skew warnings
	// - degraded replica query shows "[U]" in matrix and "-" in node detail
	rSingle := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ZONES"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "region1", "ACTIVE"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "10.0.0.1", "2882", "ACTIVE"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "t_single", "MYSQL", "RANDOM", "FULL{1}@zone1", "NORMAL"}}}, nil
			case strings.Contains(sqlStr, "GV$OB_UNITS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "zone1", "10.0.0.1", "2882", "1", "2", "2", "4294967296"}}}, nil
			case strings.Contains(sqlStr, "CDB_OB_LS_LOCATIONS"):
				return nil, errors.New("timeout")
			default:
				return &QueryOutcome{}, nil
			}
		},
	}
	respSingle, err := sc.Run(context.Background(), TargetContext{ClusterName: "single", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{}, rSingle)
	if err != nil {
		t.Fatalf("single-zone cluster_leader_dist failed: %v", err)
	}
	for _, w := range respSingle.Warnings {
		if strings.Contains(w, "RANDOM") || strings.Contains(w, "承载了") {
			t.Fatalf("single-zone cluster must not warn on RANDOM or leader skew, got: %+v", respSingle.Warnings)
		}
	}
	if len(respSingle.Tables) != 2 || respSingle.Tables[0].Rows[0][5] != "[U]" || respSingle.Tables[1].Rows[0][6] != "-" || respSingle.Tables[1].Rows[0][7] != "-" {
		t.Fatalf("unexpected single-zone degraded tables: %+v", respSingle.Tables)
	}

	// >5 Zones (6 zones) must automatically fold into 8-column summary instead of wide matrix
	rWide := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ZONES"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"z1", "r1", "ACTIVE"}, {"z2", "r1", "ACTIVE"}, {"z3", "r2", "ACTIVE"},
					{"z4", "r2", "ACTIVE"}, {"z5", "r3", "ACTIVE"}, {"z6", "r3", "ACTIVE"},
				}}, nil
			case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"z1", "10.0.0.1", "2882", "ACTIVE"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "t_wide", "MYSQL", "z1;z2", "FULL{1}@z1", "NORMAL"}}}, nil
			case strings.Contains(sqlStr, "GV$OB_UNITS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "z1", "10.0.0.1", "2882", "1", "2", "2", "4294967296"}}}, nil
			case strings.Contains(sqlStr, "CDB_OB_LS_LOCATIONS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "z1", "10.0.0.1", "2882", "LEADER", "2"}}}, nil
			default:
				return &QueryOutcome{}, nil
			}
		},
	}
	respWide, err := sc.Run(context.Background(), TargetContext{ClusterName: "wide6", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{}, rWide)
	if err != nil {
		t.Fatalf("6-zone cluster_leader_dist failed: %v", err)
	}
	if len(respWide.Tables[0].Columns) != 8 || respWide.Tables[0].Columns[5] != "主副本可用区" {
		t.Fatalf("expected >5 zones to fold into 8-column table, got cols=%+v", respWide.Tables[0].Columns)
	}

	// OB 3.x path: TENANT_STATUS_NORMAL must be normalized to NORMAL and not flagged abnormal
	r3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "__all_zone"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"z1", "region", "reg_sh"}}}, nil
			case strings.Contains(sqlStr, "__all_server"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"z1", "10.0.1.1", "2882", "ACTIVE"}}}, nil
			case strings.Contains(sqlStr, "__all_tenant"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"1002", "t_old", "1", "z1", "FULL{1}@z1", "TENANT_STATUS_NORMAL"}}}, nil
			case strings.Contains(sqlStr, "gv$unit"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"1002", "z1", "10.0.1.1", "2882", "1", "4", "4", "8589934592"}}}, nil
			case strings.Contains(sqlStr, "gv$partition"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "z1", "10.0.1.1", "2882", "1", "35"},
					{"1002", "z1", "10.0.1.1", "2882", "2", "5"},
				}}, nil
			default:
				t.Fatalf("unexpected OB3 cluster_leader_dist SQL: %s", sqlStr)
				return nil, nil
			}
		},
	}
	resp3, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob3", OBVersion: "3.2.4", OBMajor: 3}, map[string]string{}, r3)
	if err != nil {
		t.Fatalf("OB3 cluster_leader_dist failed: %v", err)
	}
	for _, w := range resp3.Warnings {
		if strings.Contains(w, "非正常状态") {
			t.Fatalf("OB3 TENANT_STATUS_NORMAL must not trigger abnormal tenant warning, got: %+v", resp3.Warnings)
		}
	}
	if resp3.Tables[0].Rows[0][1] != "ORACLE" || resp3.Tables[0].Rows[0][2] != "NORMAL" || resp3.Tables[0].Rows[0][5] != "[L+F] L:35 F:5" {
		t.Fatalf("unexpected OB3 matrix row: %+v", resp3.Tables[0].Rows[0])
	}
	if len(resp3.Tables) != 2 || resp3.Tables[1].Rows[0][6] != "35" || resp3.Tables[1].Rows[0][7] != "5" {
		t.Fatalf("unexpected OB3 node detail rows: %+v", resp3.Tables)
	}
}

func TestBuildClusterTopologyGridAlignment(t *testing.T) {
	cols := []topoZoneColumn{
		{
			region: "华东一区", zone: "zone1", zoneStatus: "ACTIVE",
			servers: []topoServerCard{
				{
					region: "华东一区", zone: "zone1", addr: "10.0.0.1:2882", status: "ACTIVE", isRS: true,
					hasCap: true, cpuCap: 80, cpuAssigned: 68, memCap: 256 << 30, memAssigned: 220 << 30,
					hasDataDisk: true, dataDiskCap: 2000 << 30, dataDiskInUse: 800 << 30,
					hasLogDisk: true, logDiskCap: 1000 << 30, logDiskInUse: 300 << 30,
					hasTenants: true, tenantCount: 22, hasUnits: true, unitCount: 24, hasReplicas: true, leaderCnt: 38, followerCnt: 10,
				},
			},
		},
		{
			region: "华东一区", zone: "zone2", zoneStatus: "ACTIVE",
			servers: []topoServerCard{
				{
					region: "华东一区", zone: "zone2", addr: "10.0.0.2:2882", status: "ACTIVE",
					hasCap: false,
				},
			},
		},
		{
			region: "华南二区", zone: "zone3", zoneStatus: "ACTIVE",
			servers: []topoServerCard{
				{
					region: "华南二区", zone: "zone3", addr: "10.0.0.3:2882", status: "ACTIVE",
					hasCap: true, cpuCap: 64, cpuAssigned: 32, memCap: 128 << 30, memAssigned: 64 << 30,
				},
			},
		},
		{
			region: "华北三区", zone: "zone4", zoneStatus: "ACTIVE",
			servers: []topoServerCard{
				{
					region: "华北三区", zone: "zone4", addr: "10.0.0.4:2882", status: "INACTIVE",
				},
			},
		},
	}
	grid := buildClusterTopologyGrid(cols, "日志流 LS")
	// 4 zones wrap into 2 groups separated by "\n\n"
	parts := strings.Split(grid, "\n\n")
	if len(parts) != 2 {
		t.Fatalf("expected 2 row groups for 4 zones (3+1), got %d:\n%s", len(parts), grid)
	}
	// First row group: top border and bottom border must have exact same terminal display width
	g1Lines := strings.Split(parts[0], "\n")
	if len(g1Lines) != 8 { // 1 top + 6 card lines + 1 bottom
		t.Fatalf("expected 8 lines for single-node row group (fixed 6-line card), got %d:\n%s", len(g1Lines), parts[0])
	}
	topW := lipgloss.Width(g1Lines[0])
	for i, line := range g1Lines {
		if w := lipgloss.Width(line); w != topW {
			t.Fatalf("row group 1 line %d width mismatch: got %d want %d\nline: %q\nfull:\n%s", i, w, topW, line, parts[0])
		}
	}
}

func TestSummarizeLocalityAndBuildVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"FULL{1}@zone1, FULL{1}@zone2, FULL{1}@zone3", "3F"},
		{"FULL{1}@z1, FULL{1}@z2, READONLY{1}@z3", "2F1R"},
		{"FULL{1}@z1, FULL{1}@z2, LOGONLY{1}@z3", "2F1L"},
		{"F@z1, R{ALL_SERVER}@z2", "1F1R"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := summarizeLocality(tc.in); got != tc.want {
			t.Errorf("summarizeLocality(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if !isTenantStatusNormal("NORMAL") || !isTenantStatusNormal("TENANT_STATUS_NORMAL") || isTenantStatusNormal("RESTORE") {
		t.Fatal("isTenantStatusNormal mismatch")
	}
	v1 := normalizeBuildVersion("4.3.5.3_200000162025061317-ee7cf795b6b9ef2b(Jun 13 2025 17:57:16)")
	if got := shortBuildVersion(v1); got != "4.3.5.3_200000162025061317-ee7cf795" {
		t.Fatalf("shortBuildVersion(%q) = %q", v1, got)
	}
}

func TestBuiltinClusterHealthOpsOB4AndOB3(t *testing.T) {
	sc, ok := FindBuiltin("cluster_health_ops")
	if !ok {
		t.Fatal("cluster_health_ops not found")
	}
	if len(sc.Params) != 0 {
		t.Fatalf("expected zero params for cluster_health_ops, got %+v", sc.Params)
	}
	if _, err := sc.Run(context.Background(), TargetContext{ClusterName: "c1", OBVersion: "4.3.5", OBMajor: 4}, nil, &fakeInspectRunner{hasSys: false}); err == nil {
		t.Fatal("expected error when sys cred is missing")
	}

	// 1. OB 4.x healthy cluster (no archive/backup configured, 0 replica anomalies -> concise output without empty tables)
	rHealthy := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1", "sys", "SYS"}, {"1001", "META$1002", "META"}, {"1002", "t_pay", "USER"},
				}}, nil
			case strings.Contains(sqlStr, "GV$OB_LOG_STAT"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "1001", "10.0.1.1", "2882", "LEADER", "3", "YES", "1748455203800778000"},
					{"1002", "1001", "10.0.2.1", "2882", "FOLLOWER", "3", "YES", "1748455203800778000"},
					{"1002", "1001", "10.0.3.1", "2882", "FOLLOWER", "3", "YES", "1748455203800778000"},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_LS_REPLICA_TASKS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
			case strings.Contains(sqlStr, "CDB_OB_MAJOR_COMPACTION"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1", "1748", "2026-12-18 02:00:00", "1748", "2026-12-18 02:00:01", "2026-12-18 02:05:00", "IDLE", "NO", "NO", ""},
					{"1001", "1748", "2026-12-18 02:00:00", "1748", "2026-12-18 02:00:01", "2026-12-18 02:05:00", "IDLE", "NO", "NO", ""},
					{"1002", "1748", "2026-12-18 02:00:00", "1748", "2026-12-18 02:00:01", "2026-12-18 02:05:00", "IDLE", "NO", "NO", ""},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_ARCHIVELOG"), strings.Contains(sqlStr, "CDB_OB_BACKUP_JOBS"), strings.Contains(sqlStr, "CDB_OB_BACKUP_JOB_HISTORY"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
			default:
				t.Fatalf("unexpected SQL in healthy OB4 cluster_health_ops: %s", sqlStr)
				return nil, nil
			}
		},
	}
	respHealthy, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4_ok", OBVersion: "4.3.5", OBMajor: 4}, nil, rHealthy)
	if err != nil {
		t.Fatalf("healthy cluster_health_ops failed: %v", err)
	}
	// Only 1 table (每日合并状态); healthy IDLE META tenant skipped -> 2 rows (sys + t_pay)
	if len(respHealthy.Tables) != 1 || respHealthy.Tables[0].Title != "每日合并状态" || len(respHealthy.Tables[0].Rows) != 2 {
		t.Fatalf("expected only 1 compaction table with 2 rows, got: %+v", respHealthy.Tables)
	}
	if len(respHealthy.HealthChecks) != 4 {
		t.Fatalf("expected 4 health checks, got %+v", respHealthy.HealthChecks)
	}
	for _, hc := range respHealthy.HealthChecks {
		if hc.Status != "ok" {
			t.Fatalf("expected all health checks 'ok', got %+v", hc)
		}
	}

	// 2. OB 4.x abnormal cluster: leaderless + out-of-sync + lag + ongoing task + compaction error + archive INTERRUPTED/STOP + failed backup
	rAbn := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1", "sys", "SYS"}, {"1002", "t_pay", "USER"}, {"1004", "t_crm", "USER"},
				}}, nil
			case strings.Contains(sqlStr, "GV$OB_LOG_STAT"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "1001", "10.0.1.1", "2882", "FOLLOWER", "3", "NO", "1748455200000000000"},
					{"1004", "1001", "10.0.1.1", "2882", "LEADER", "3", "YES", "1748455220000000000"},
					{"1004", "1001", "10.0.2.1", "2882", "FOLLOWER", "3", "YES", "1748455200000000000"},
					{"1004", "1001", "10.0.3.1", "2882", "FOLLOWER", "3", "YES", "1748455220000000000"},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_LS_REPLICA_TASKS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "1001", "MIGRATE REPLICA", "INPROGRESS", "HIGH", "10.0.2.1", "2882"},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_MAJOR_COMPACTION"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "1748", "2026-12-18 02:00:00", "1747", "2026-12-18 02:00:01", "", "COMPACTION", "YES", "NO", "checksum err"},
					{"1004", "1748", "2026-12-18 02:00:00", "1748", "2026-12-18 02:00:01", "2026-12-18 02:04:00", "IDLE", "NO", "NO", ""},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_ARCHIVELOG"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "INTERRUPTED", "2026-12-18 01:00:00", "3600", "1"},
					{"1004", "STOP", "2026-12-18 01:00:00", "0", "1"},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_BACKUP_JOBS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
			case strings.Contains(sqlStr, "CDB_OB_BACKUP_JOB_HISTORY"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "99", "FULL", "FAILED", "2026-12-18 01:00:00", "2026-12-18 01:05:00", "-4016", "io error"},
				}}, nil
			default:
				return &QueryOutcome{}, nil
			}
		},
	}
	respAbn, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4_abn", OBVersion: "4.3.5", OBMajor: 4}, nil, rAbn)
	if err != nil {
		t.Fatalf("abnormal cluster_health_ops failed: %v", err)
	}
	if len(respAbn.Tables) != 4 {
		t.Fatalf("expected 4 tables (replica abn + tasks + compaction + backup/archive), got %d", len(respAbn.Tables))
	}
	for _, hc := range respAbn.HealthChecks {
		if hc.Status != "err" {
			t.Fatalf("expected all 4 health checks 'err' on abnormal cluster, got %+v", hc)
		}
	}

	// 3. OB 3.x path
	r3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "__all_tenant"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"1002", "t_old", "USER"}}}, nil
			case strings.Contains(sqlStr, "__all_virtual_clog_stat"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"10.0.1.1", "2882", "1100611139453888", "0", "FOLLOWER", "ACTIVE", "0", "0"},
				}}, nil
			case strings.Contains(sqlStr, "__all_virtual_rebalance_task_stat"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG"}, nil
			case strings.Contains(sqlStr, "__all_zone"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"zone1", "merge_status", "0", "MERGING"},
					{"zone1", "frozen_version", "25", ""},
					{"zone1", "last_merged_version", "24", ""},
					{"zone1", "is_merge_error", "1", ""},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_BACKUP_ARCHIVELOG"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"1002", "INTERRUPTED", "2026-12-18 01:00:00", "1"}}}, nil
			case strings.Contains(sqlStr, "CDB_OB_BACKUP_PROGRESS"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG"}, nil
			case strings.Contains(sqlStr, "CDB_OB_BACKUP_SET_FILES"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"1002", "5", "D", "FAILED", "2026-12-18 01:00:00", "2026-12-18 01:02:00"}}}, nil
			default:
				t.Fatalf("unexpected OB3 cluster_health_ops SQL: %s", sqlStr)
				return nil, nil
			}
		},
	}
	resp3, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob3_abn", OBVersion: "3.2.4", OBMajor: 3}, nil, r3)
	if err != nil {
		t.Fatalf("OB3 cluster_health_ops failed: %v", err)
	}
	if len(resp3.Tables) != 3 {
		t.Fatalf("expected 3 tables for OB3 abnormal cluster, got %d", len(resp3.Tables))
	}
	if resp3.HealthChecks[0].Status != "err" || resp3.HealthChecks[1].Status != "err" || resp3.HealthChecks[2].Status != "err" || resp3.HealthChecks[3].Status != "err" {
		t.Fatalf("expected OB3 health checks to flag err, got %+v", resp3.HealthChecks)
	}

	// 4. Truncated GV$OB_LOG_STAT must drop trailing split LS (no false leaderless alert) & DOING with 1970-01-01 checkpoint must not false-error
	rEdge := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1002", "t_ok", "USER"}, {"1004", "t_split", "USER"}}}, nil
			case strings.Contains(sqlStr, "GV$OB_LOG_STAT"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Truncated: true,
					Rows: [][]string{
						{"1002", "1001", "10.0.1.1", "2882", "LEADER", "3", "YES", "1748455200000000000"},
						{"1002", "1001", "10.0.2.1", "2882", "FOLLOWER", "3", "YES", "1748455200000000000"},
						{"1002", "1001", "10.0.3.1", "2882", "FOLLOWER", "3", "YES", "1748455200000000000"},
						// Trailing split LS: only 1 FOLLOWER row made it before 2000-row cutoff
						{"1004", "1001", "10.0.2.1", "2882", "FOLLOWER", "3", "YES", "1748455200000000000"},
					},
				}, nil
			case strings.Contains(sqlStr, "CDB_OB_LS_REPLICA_TASKS"), strings.Contains(sqlStr, "CDB_OB_BACKUP_JOBS"), strings.Contains(sqlStr, "CDB_OB_BACKUP_JOB_HISTORY"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
			case strings.Contains(sqlStr, "CDB_OB_MAJOR_COMPACTION"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "1748", "2026-12-18 02:00:00", "1748", "2026-12-18 02:00:01", "2026-12-18 02:05:00", "IDLE", "NO", "NO", ""},
				}}, nil
			case strings.Contains(sqlStr, "CDB_OB_ARCHIVELOG"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"1002", "DOING", "1970-01-01 08:00:00", "1790000000", "1"},
				}}, nil
			default:
				return &QueryOutcome{}, nil
			}
		},
	}
	respEdge, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4_edge", OBVersion: "4.3.5", OBMajor: 4}, nil, rEdge)
	if err != nil {
		t.Fatalf("edge cluster_health_ops failed: %v", err)
	}
	if respEdge.HealthChecks[0].Status != "warn" {
		t.Fatalf("expected truncated GV$OB_LOG_STAT to produce 'warn' (not false 'err'), got %+v", respEdge.HealthChecks[0])
	}
	if respEdge.HealthChecks[2].Status != "ok" {
		t.Fatalf("expected DOING archive with 1970-01-01 checkpoint to be 'ok' (not false 'err'), got %+v", respEdge.HealthChecks[2])
	}
	for _, tbl := range respEdge.Tables {
		if tbl.Title == "副本与日志同步异常明细" {
			t.Fatalf("truncated split LS must not generate false replica anomaly table: %+v", tbl)
		}
	}

	// 5. Client cancellation mid-scenario must abort and return ctx.Err() instead of degraded report
	cctx, cancel := context.WithCancel(context.Background())
	rCancel := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "DBA_OB_TENANTS") {
				cancel()
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1", "sys", "SYS"}}}, nil
			}
			return nil, cctx.Err()
		},
	}
	if _, err := sc.Run(cctx, TargetContext{ClusterName: "ob4_cancel", OBVersion: "4.3.5", OBMajor: 4}, nil, rCancel); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on client cancel mid-run, got: %v", err)
	}
}

func TestBuiltinClusterRecentEventsOB4AndOB3(t *testing.T) {
	sc, ok := FindBuiltin("cluster_recent_events")
	if !ok {
		t.Fatal("cluster_recent_events not found")
	}

	// Invalid only_critical rejected
	if _, err := sc.Run(context.Background(), TargetContext{ClusterName: "c1", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{"hours": "12", "only_critical": "bad"}, &fakeInspectRunner{hasSys: true}); err == nil {
		t.Fatal("expected error for invalid only_critical")
	}

	makeOB4EventRunner := func() *fakeInspectRunner {
		return &fakeInspectRunner{
			hasSys: true,
			handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
				if !strings.Contains(sqlStr, "INTERVAL 12 HOUR") || !strings.Contains(sqlStr, "LIMIT") {
					t.Fatalf("expected bounded time window INTERVAL 12 HOUR and LIMIT in SQL: %s", sqlStr)
				}
				switch {
				case strings.Contains(sqlStr, "DBA_OB_ROOTSERVICE_EVENT_HISTORY"):
					return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
						{"2026-12-18 19:00:00.123456", "disaster_recovery", "remove_ls_paxos_replica", "ret", "-4038", "ls_id", "1001", "", "", "", "10.0.1.1", "2882"},
						{"2026-12-18 18:30:00.000000", "unit", "create_unit", "unit_id", "10", "", "", "", "", "", "10.0.1.1", "2882"},
						{"2026-12-18 18:00:00.000000", "schema_refresh", "refresh_schema", "ret", "0", "", "", "", "", "", "10.0.1.1", "2882"},
					}}, nil
				case strings.Contains(sqlStr, "DBA_OB_SERVER_EVENT_HISTORY"):
					return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
						{"2026-12-18 19:10:00.000000", "10.0.2.1", "2882", "FAILURE_DETECTOR", "switch_leader", "reason", "CLOG_DISK_FULL", "", "", "", "", ""},
					}}, nil
				case strings.Contains(sqlStr, "DBA_OB_CLUSTER_EVENT_HISTORY"):
					return nil, errors.New("table doesn't exist on 4.0")
				default:
					t.Fatalf("unexpected OB4 event SQL: %s", sqlStr)
					return nil, nil
				}
			},
		}
	}

	respAll, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{"hours": "12", "only_critical": "all"}, makeOB4EventRunner())
	if err != nil {
		t.Fatalf("OB4 cluster_recent_events (all) failed: %v", err)
	}
	// Noise (schema_refresh with ret=0) filtered out -> 3 retained events (2 critical + 1 change)
	if len(respAll.Tables) != 2 || len(respAll.Tables[1].Rows) != 3 {
		t.Fatalf("expected 2 tables and 3 retained events, got: %+v", respAll.Tables)
	}
	if respAll.Tables[1].Rows[0][1] != "高危" || respAll.Tables[1].Rows[0][4] != "FAILURE_DETECTOR" {
		t.Fatalf("expected newest critical FAILURE_DETECTOR first, got: %+v", respAll.Tables[1].Rows[0])
	}
	if len(respAll.HealthChecks) != 1 || respAll.HealthChecks[0].Status != "err" {
		t.Fatalf("expected critical health check err, got: %+v", respAll.HealthChecks)
	}

	// only_critical=critical filters timeline strictly to high-severity rows (2 rows)
	respCrit, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{"hours": "12", "only_critical": "critical"}, makeOB4EventRunner())
	if err != nil {
		t.Fatalf("OB4 cluster_recent_events (critical) failed: %v", err)
	}
	if len(respCrit.Tables[1].Rows) != 2 {
		t.Fatalf("expected 2 critical rows, got %d: %+v", len(respCrit.Tables[1].Rows), respCrit.Tables[1].Rows)
	}

	// OB 3.x path
	r3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "__all_rootservice_event_history"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"2026-12-18 19:00:00", "server", "server_offline", "server", "10.0.1.2:2882", "", "", "", "", "", "10.0.1.1", "2882"},
				}}, nil
			case strings.Contains(sqlStr, "__all_server_event_history"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG"}, nil
			case strings.Contains(sqlStr, "__all_virtual_election_event_history"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{
					{"2026-12-18 19:05:00", "10.0.1.1", "2882", "leader_revoke", "false", "lease expired"},
				}}, nil
			default:
				t.Fatalf("unexpected OB3 event SQL: %s", sqlStr)
				return nil, nil
			}
		},
	}
	resp3, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob3", OBVersion: "3.2.4", OBMajor: 3}, map[string]string{"hours": "24", "only_critical": "all"}, r3)
	if err != nil {
		t.Fatalf("OB3 cluster_recent_events failed: %v", err)
	}
	if len(resp3.Tables[1].Rows) != 2 || resp3.HealthChecks[0].Status != "err" {
		t.Fatalf("unexpected OB3 events result: tables=%+v hc=%+v", resp3.Tables, resp3.HealthChecks)
	}

	// Partial view degradation (RS fails, OBServer succeeds with 0 critical) must mark HealthCheck "warn" instead of "ok"
	rPartial := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ROOTSERVICE_EVENT_HISTORY"):
				return nil, errors.New("rs view timeout")
			case strings.Contains(sqlStr, "DBA_OB_SERVER_EVENT_HISTORY"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{
					{"2026-12-18 19:00:00", "10.0.1.1", "2882", "unit", "create_unit", "unit_id", "1", "", "", "", "", ""},
				}}, nil
			default:
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
			}
		},
	}
	respPartial, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4_partial", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{"hours": "24", "only_critical": "all"}, rPartial)
	if err != nil {
		t.Fatalf("partial degraded cluster_recent_events failed: %v", err)
	}
	if len(respPartial.HealthChecks) != 1 || respPartial.HealthChecks[0].Status != "warn" {
		t.Fatalf("expected HealthCheck status 'warn' when RS view degraded, got: %+v", respPartial.HealthChecks)
	}
}

func TestBuiltinTopTablesDDLAndLockWaits(t *testing.T) {
	// 1. Top tables OB 4.x Oracle fallback without sys: table-level rollup + NUM_ROWS + DB rollup + 60s default timeout
	topSc, _ := FindBuiltin("tenant_top_tables")
	if topSc.TimeoutSeconds != StorageTimeoutSeconds {
		t.Fatalf("expected tenant_top_tables default timeout=%d, got %d", StorageTimeoutSeconds, topSc.TimeoutSeconds)
	}
	rTop := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "SYS.DBA_OB_TABLE_SPACE_USAGE") {
				return nil, fmt.Errorf("ORA-00942: table or view does not exist")
			}
			if strings.Contains(sqlStr, "SYS.DBA_TABLES") {
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"APP", "ORDERS", "1250000"},
					},
				}, nil
			}
			if !strings.Contains(sqlStr, "SYS.DBA_OB_TABLE_LOCATIONS") || !strings.Contains(sqlStr, "COALESCE(loc.DATA_TABLE_ID, loc.TABLE_ID)") || !strings.Contains(sqlStr, "ROWNUM <= 2000") {
				t.Errorf("expected OB4 Oracle table-level rollup with DATA_TABLE_ID & ROWNUM, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
				Rows: [][]string{
					{"500001", "APP", "ORDERS", "8", "4194304", "2097152", "6291456", "3145728"},
					{"500002", "LOGDB", "AUDIT_LOG", "4", "2097152", "0", "2097152", "1048576"},
				},
			}, nil
		},
	}
	topResp, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c1", TenantName: "t_ora", CompatMode: "oracle", OBVersion: "4.2.5", OBMajor: 4,
	}, map[string]string{"top_n": "1"}, rTop)
	if err != nil {
		t.Fatalf("tenant_top_tables failed: %v", err)
	}
	if rTop.optsLog[0].TimeoutSec != StorageTimeoutSeconds {
		t.Fatalf("expected 60s query timeout, got %d", rTop.optsLog[0].TimeoutSec)
	}
	// Must have 2 tables: TOP 1 table + DB/Schema summary table (since db_name filter is empty)
	if len(topResp.Tables) != 2 || len(topResp.Tables[0].Rows) != 1 || len(topResp.Tables[1].Rows) != 2 {
		t.Fatalf("expected Top 1 table + 2-DB rollup table, got %+v", topResp.Tables)
	}
	row0 := topResp.Tables[0].Rows[0]
	// [排名, 库/Schema, 表名, 估算行数, 数据占用(磁盘), 索引占用(磁盘), 总占用(磁盘), 压缩数据量, Tablet 数]
	if row0[2] != "ORDERS" || row0[3] != "1,250,000" || row0[4] != "4.00 MiB" || row0[5] != "2.00 MiB" || row0[6] != "6.00 MiB" || row0[7] != "3.00 MiB" {
		t.Fatalf("unexpected OB4 top table row: %+v", row0)
	}
	// Scope total = 6MiB + 2MiB = 8MiB, Top 1 = 6MiB -> 75.0%
	if !strings.Contains(topResp.Summary[2].Value, "8.00 MiB") || topResp.Summary[4].Value != "75.0%" {
		t.Fatalf("unexpected scope summary: %+v", topResp.Summary)
	}

	// 1b. OB 4.3.5 MySQL fallback without sys uses DBA_OB_TABLE_SPACE_USAGE + oceanbase.DBA_TAB_STATISTICS (V4.0.0+), NOT DBA_TABLES (V4.4.2+ only)
	rTopMy4 := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("runtime SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			if strings.Contains(sqlStr, "DBA_TABLES") {
				t.Errorf("OB 4.x MySQL fallback must not query DBA_TABLES (missing on 4.2/4.3), got: %s", sqlStr)
			}
			if strings.Contains(sqlStr, "DBA_TAB_STATISTICS") {
				if !strings.Contains(sqlStr, "OBJECT_TYPE = 'TABLE'") {
					t.Errorf("expected OBJECT_TYPE = 'TABLE' on DBA_TAB_STATISTICS, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
					Rows: [][]string{{"shop", "orders", "88000"}},
				}, nil
			}
			if !strings.Contains(sqlStr, "DBA_OB_TABLE_SPACE_USAGE") || !strings.Contains(sqlStr, "__RECYCLEBIN") {
				t.Errorf("expected OB 4.3.5 MySQL fallback to query DBA_OB_TABLE_SPACE_USAGE excluding recyclebin, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
				Rows: [][]string{{"500010", "shop", "orders", "4194304", "1048576", "5242880", "2097152"}},
			}, nil
		},
	}
	topMy4Resp, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_my4", CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"top_n": "10"}, rTopMy4)
	if err != nil {
		t.Fatalf("OB4 MySQL fallback tenant_top_tables failed: %v", err)
	}
	if topMy4Resp.Tables[0].Rows[0][3] != "88,000" || topMy4Resp.Tables[0].Rows[0][5] != "1.00 MiB" {
		t.Fatalf("expected NUM_ROWS from DBA_TAB_STATISTICS and index size 1.00 MiB, got: %+v", topMy4Resp.Tables[0].Rows[0])
	}

	// 1c. OB 3.x sys channel excludes recyclebin, supplements index sizes via __all_virtual_storage_stat, and respects TimeoutSeconds override
	rTop3 := &fakeInspectRunner{
		hasSys: true, resolvedTID: 1002,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB3 runtime SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			if strings.Contains(sqlStr, "__all_virtual_storage_stat") {
				if !strings.Contains(sqlStr, "idx.table_type = 5") || !strings.Contains(sqlStr, "__RECYCLE_$_") {
					t.Errorf("expected OB3 index supplement excluding recyclebin, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{{"110001", "2097152", "1048576"}},
				}, nil
			}
			if !strings.Contains(sqlStr, "table_type IN (3, 5)") || !strings.Contains(sqlStr, "LEFT(t.table_name, 6) = '__idx_'") || !strings.Contains(sqlStr, "__RECYCLEBIN") {
				t.Errorf("expected OB3 main query using LEFT() and excluding recyclebin, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{
					{"110001", "biz", "t_orders", "4", "50000", "4194304", "0", "4194304", "2097152", "2097152"},
				},
			}, nil
		},
	}
	top3Resp, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_my3", CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3, TimeoutSeconds: 95,
	}, map[string]string{"top_n": "10", "db_name": "biz"}, rTop3)
	if err != nil {
		t.Fatalf("OB3 tenant_top_tables failed: %v", err)
	}
	if rTop3.optsLog[0].TimeoutSec != 95 {
		t.Fatalf("expected timeout override 95s, got %d", rTop3.optsLog[0].TimeoutSec)
	}
	// With db_name filter set, DB rollup table is omitted; supplemented index size = 2.00 MiB, total = 6.00 MiB
	if len(top3Resp.Tables) != 1 || top3Resp.Tables[0].Rows[0][3] != "50,000" || top3Resp.Tables[0].Rows[0][5] != "2.00 MiB" || top3Resp.Tables[0].Rows[0][6] != "6.00 MiB" {
		t.Fatalf("unexpected OB3 top table output: %+v", top3Resp.Tables)
	}

	// 2. DDL progress OB 4.x pushes TENANT_ID filter down to SQL and keeps exact client-side filtering (1004 != 10040)
	ddlSc, _ := FindBuiltin("tenant_ddl_progress")
	rDDL := &fakeInspectRunner{
		hasSys: true, resolvedTID: 1004,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if !strings.Contains(sqlStr, "TENANT_ID: 1004") {
				t.Errorf("expected TENANT_ID pushdown in OB4 DDL query, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
				Rows: [][]string{
					{"1", "tr1", "create index", "__idx_1", "10.0.0.1", "2882", "2026-12-18 10:00:00", "45", "15", "2026-12-18 10:00:45",
						"TENANT_ID: 1004, TASK_ID: 88, STATUS: REPLICA BUILD, ROW_SCANNED: 12000, ROW_INSERTED: 8000"},
					{"2", "tr2", "create index", "__idx_2", "10.0.0.1", "2882", "2026-12-18 10:00:00", "10", "5", "2026-12-18 10:00:10",
						"TENANT_ID: 10040, TASK_ID: 99, STATUS: WAIT TRANS END, PENDING_TX_ID: 77"},
				},
			}, nil
		},
	}
	ddlResp, err := ddlSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c1", TenantName: "t_pay", CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, rDDL)
	if err != nil {
		t.Fatalf("tenant_ddl_progress failed: %v", err)
	}
	if len(ddlResp.Tables[0].Rows) != 1 || ddlResp.Tables[0].Rows[0][0] != "88" || ddlResp.Tables[0].Rows[0][3] != "REPLICA BUILD" {
		t.Fatalf("expected exact TENANT_ID=1004 match only, got %+v", ddlResp.Tables[0].Rows)
	}

	oldTxTime := time.Now().Add(-10 * time.Minute).Format("2006-01-02 15:04:05")
	skewTxTime := time.Now().Add(2 * time.Hour).Format("2006-01-02 15:04:05")
	expTxTime := time.Now().Add(1 * time.Hour).Format("2006-01-02 15:04:05")

	// 3. Active sessions aggregates exact total connections, total active sessions, live queue waits, filters out self query, and prioritizes hanging tx in SQL
	sessSc, _ := FindBuiltin("tenant_active_sessions")
	rSess := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GV$SESSION_WAIT") {
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{{"2", "25000"}},
				}, nil
			}
			if strings.Contains(sqlStr, "GROUP BY USER") {
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"app", "80", "12", "45"},
						{"report", "20", "3", "18"},
					},
				}, nil
			}
			if strings.Contains(sqlStr, "GV$OB_PROCESSLIST") {
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"101", "app", "pay", "10.0.0.9:1234", "10.0.0.9", "10.0.0.1", "Query", "ACTIVE", "12", "12", "501", "ACTIVE", "sql1", "SELECT * FROM orders"},
						{"102", "root", "", "127.0.0.1:99", "", "10.0.0.1", "Query", "ACTIVE", "0", "0", "0", "IDLE", "sql2", "SELECT ... /* obx:inspect_tenant_active_sessions user=root */"},
					},
				}, nil
			}
			if !strings.Contains(sqlStr, "UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT')") {
				t.Errorf("expected hanging tx SQL filter/priority, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
				Rows: [][]string{
					{"501", "101", "10.0.0.1", "1001", "PREPARE", "NONE", oldTxTime, expTxTime, oldTxTime, "1024", "2048"},
				},
			}, nil
		},
	}
	sessResp, err := sessSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c1", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"min_seconds": "0", "long_tx_seconds": "60", "top_n": "50"}, rSess)
	if err != nil {
		t.Fatalf("tenant_active_sessions failed: %v", err)
	}
	if sessResp.Summary[0].Value != "100 个" || !strings.Contains(sessResp.Summary[1].Value, "共 15 个") || !strings.Contains(sessResp.Summary[2].Value, "2 个") {
		t.Fatalf("expected total conns 100, active 15, live queue 2 in summary, got: %+v", sessResp.Summary)
	}
	if len(sessResp.HealthChecks) != 3 {
		t.Fatalf("expected 3 health checks in tenant_active_sessions, got: %+v", sessResp.HealthChecks)
	}
	if len(sessResp.Tables[0].Rows) != 1 || sessResp.Tables[0].Rows[0][0] != "101" {
		t.Fatalf("expected self query filtered out, got %+v", sessResp.Tables[0].Rows)
	}
	if len(sessResp.Tables[1].Rows) != 1 || sessResp.Tables[1].Rows[0][3] != "悬挂事务" {
		t.Fatalf("expected hanging tx detected, got %+v", sessResp.Tables[1].Rows)
	}

	// 3b. Active sessions OB 4.x Oracle fallback uses TO_CHAR on timestamps and preserves non-hanging long txs
	// even under jumpbox/DB timezone skew or unparsed NLS formats (never silently dropped).
	rSessOra := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GV$SESSION_WAIT") {
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: [][]string{{"0", "0"}}}, nil
			}
			if strings.Contains(sqlStr, "GROUP BY") {
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: [][]string{{"APP", "10", "1", "120"}}}, nil
			}
			if strings.Contains(sqlStr, "GV$OB_PROCESSLIST") {
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG",
					Rows: [][]string{{"201", "APP", "APP", "10.0.0.9", "10.0.0.9", "10.0.0.1", "Query", "ACTIVE", "120", "120", "801", "ACTIVE", "s1", "UPDATE orders SET st=1"}},
				}, nil
			}
			if !strings.Contains(sqlStr, "TO_CHAR(CTX_CREATE_TIME, 'YYYY-MM-DD HH24:MI:SS')") {
				t.Errorf("expected Oracle txSQL to format CTX_CREATE_TIME with TO_CHAR, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG",
				Rows: [][]string{
					{"801", "201", "10.0.0.1", "1001", "ACTIVE", "NONE", oldTxTime, expTxTime, oldTxTime, "1024", "0"},
					{"802", "202", "10.0.0.1", "1001", "ACTIVE", "NONE", "26-MAR-25 03.26.35.414104 PM", "", "", "512", "0"},
					{"803", "203", "10.0.0.1", "1001", "ACTIVE", "NONE", skewTxTime, "", "", "256", "0"},
				},
			}, nil
		},
	}
	sessOraResp, err := sessSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c1", TenantName: "t_ora", CompatMode: "oracle", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"min_seconds": "0", "long_tx_seconds": "60", "top_n": "50"}, rSessOra)
	if err != nil {
		t.Fatalf("OB4 Oracle tenant_active_sessions failed: %v", err)
	}
	if len(sessOraResp.Tables[1].Rows) != 3 || sessOraResp.Summary[3].Value != "3 个" {
		t.Fatalf("expected formatted, unparsed, and timezone-skewed Oracle long txs preserved, got summary=%+v rows=%+v", sessOraResp.Summary, sessOraResp.Tables[1].Rows)
	}
	if sessOraResp.Tables[1].Rows[2][6] != "-" {
		t.Fatalf("expected timezone-skewed tx duration to render '-', got: %+v", sessOraResp.Tables[1].Rows[2])
	}

	// 3c. Active sessions OB 3.x sys channel uses integer enums (state <> 0 OR part_trans_action = 3) for hanging tx
	rSess3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "gv$session_wait") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"0", "0"}}}, nil
			}
			if strings.Contains(sqlStr, "GROUP BY user") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: nil}, nil
			}
			if strings.Contains(sqlStr, "__all_virtual_processlist") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: nil}, nil
			}
			if !strings.Contains(sqlStr, "state <> 0 OR part_trans_action = 3") {
				t.Errorf("expected OB3 integer enum hanging-tx predicate, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
				Rows: [][]string{
					{"tx_hang_3", "301", "10.0.1.1", "1", "3", oldTxTime, expTxTime, "2048", "4096"},
				},
			}, nil
		},
	}
	sess3Resp, err := sessSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_old", OBTenantID: 1002, CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3,
	}, map[string]string{"min_seconds": "0", "long_tx_seconds": "60", "top_n": "50"}, rSess3)
	if err != nil {
		t.Fatalf("OB3 tenant_active_sessions failed: %v", err)
	}
	if len(sess3Resp.Tables[1].Rows) != 1 || sess3Resp.Tables[1].Rows[0][3] != "悬挂事务" || sess3Resp.Summary[4].Value != "1 个" {
		t.Fatalf("expected OB3 integer-enum hanging tx detected, got summary=%+v rows=%+v", sess3Resp.Summary, sess3Resp.Tables[1].Rows)
	}

	// 4. Lock waits OB 4.x uses targeted IN (...) lookups for TX and PROCESSLIST instead of blind LIMIT 500
	lockSc, _ := FindBuiltin("tenant_lock_waits")
	rLock := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "GV$OB_LOCKS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"10.0.0.1", "2882", "9002", "TX", "9001", "NONE", "X", "5000000", "1"},
						{"10.0.0.1", "2882", "9003", "TX", "9002", "NONE", "X", "2000000", "1"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_TRANSACTION_PARTICIPANTS"):
				if !strings.Contains(sqlStr, "TX_ID IN (9002, 9001, 9003)") {
					t.Errorf("expected priority-ordered targeted TX_ID IN (...) lookup, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"9001", "11", "ACTIVE", "2026-12-18 10:00:00"},
						{"9002", "12", "ACTIVE", "2026-12-18 10:00:01"},
						{"9003", "13", "ACTIVE", "2026-12-18 10:00:04"},
					},
				}, nil
			case strings.Contains(sqlStr, "CDB_OB_DEADLOCK_EVENT_HISTORY"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: nil}, nil
			default:
				if !strings.Contains(sqlStr, "ID IN (11, 12, 13)") || !strings.Contains(sqlStr, "TRANS_ID IN (9002, 9001, 9003)") {
					t.Errorf("expected targeted PROCESSLIST IN (...) lookup, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"11", "app_rw", "10.0.0.5", "SLEEP", "10", "9001", "UPDATE acct SET bal=bal-1 WHERE id=1"},
						{"12", "app_rw", "10.0.0.6", "ACTIVE", "5", "9002", "UPDATE acct SET bal=bal+1 WHERE id=1"},
						{"13", "app_rw", "10.0.0.7", "ACTIVE", "2", "9003", "UPDATE acct SET bal=bal+2 WHERE id=1"},
					},
				}, nil
			}
		},
	}
	lockResp, err := lockSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c1", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"top_n": "50"}, rLock)
	if err != nil {
		t.Fatalf("tenant_lock_waits failed: %v", err)
	}
	// Root blocker is 9001 only (9002 is both waiter and holder) -> 1 root blocker; 0 deadlocks -> no extra deadlock table
	if lockResp.Summary[2].Value != "1 个" || len(lockResp.Tables) != 2 || len(lockResp.Tables[0].Rows) != 2 {
		t.Fatalf("unexpected lock chain summary/tables: summary=%+v tables=%+v", lockResp.Summary, lockResp.Tables)
	}

	// 4b. Lock waits OB 3.x uses targeted id IN (...) lookup for __all_virtual_processlist
	rLock3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "__all_virtual_lock_wait_stat") {
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"10.0.1.1", "500001", "201", "200", "3", "3500000", "200", "tx_root", "2026-12-18 10:00:00"},
					},
				}, nil
			}
			if strings.Contains(sqlStr, "__all_virtual_deadlock_event_history") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: nil}, nil
			}
			if !strings.Contains(sqlStr, "id IN (201, 200)") {
				t.Errorf("expected OB3 priority-ordered id IN (201, 200) lookup, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
				Rows: [][]string{
					{"200", "root_holder", "10.0.1.9", "Sleep", "20", "UPDATE t SET v=1"},
					{"201", "app_waiter", "10.0.1.8", "Query", "3", "UPDATE t SET v=2"},
				},
			}, nil
		},
	}
	lock3Resp, err := lockSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_old", OBTenantID: 1002, CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3,
	}, map[string]string{"top_n": "50"}, rLock3)
	if err != nil {
		t.Fatalf("OB3 tenant_lock_waits failed: %v", err)
	}
	if len(lock3Resp.Tables[0].Rows) != 1 || lock3Resp.Tables[0].Rows[0][7] != "root_holder" {
		t.Fatalf("unexpected OB3 lock chain row: %+v", lock3Resp.Tables[0].Rows)
	}
}

func TestBuiltinTenantResourceLoadOB4AndOB3(t *testing.T) {
	sc, ok := FindBuiltin("tenant_resource_load")
	if !ok {
		t.Fatal("tenant_resource_load builtin not registered")
	}

	// 1. OB 4.x sys channel: MemStore hits write throttling + live queue waits + 15m SQL audit queue + memory modules
	r4 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "GV$OB_MEMSTORE"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"10.0.0.1", "2882", "1073741824", "1610612736", "3", "2684354560", "4294967296"}, // 62.5% > 60% throttle
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_UNITS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"10.0.0.1", "2882", "zone1", "2", "4", "8589934592"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_PARAMETERS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{{"60"}},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_MEMORY"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"MEMSTORE_CTX_ID", "2684354560", "2500000000"},
						{"PLAN_CACHE_CTX_ID", "536870912", "400000000"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_PROCESSLIST"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"10.0.0.1", "app_rw", "120", "15", "105"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$SESSION_WAIT"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"10.0.0.1", "4", "32000"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_SQL_AUDIT"):
				if !strings.Contains(sqlStr, "IS_INNER_SQL = 0") || !strings.Contains(sqlStr, "TENANT_ID = 1004") {
					t.Errorf("expected exact tenant & non-inner SQL audit filter, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"10.0.0.1", "1000", "80", "25000", "1500000", "25000000"},
					},
				}, nil
			default:
				return nil, fmt.Errorf("unexpected SQL: %s", sqlStr)
			}
		},
	}
	resp4, err := sc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5.3", OBMajor: 4,
	}, nil, r4)
	if err != nil {
		t.Fatalf("OB4 tenant_resource_load failed: %v", err)
	}
	if len(resp4.Tables) != 4 {
		t.Fatalf("expected 4 tables (memstore, conns, mem_modules, queue), got %d", len(resp4.Tables))
	}
	if !strings.Contains(resp4.Tables[0].Rows[0][9], "已触发限流") {
		t.Fatalf("expected write throttling triggered cell, got: %+v", resp4.Tables[0].Rows[0])
	}
	hcMap := make(map[string]protocol.InspectHealthCheck)
	for _, hc := range resp4.HealthChecks {
		hcMap[hc.Key] = hc
	}
	if hcMap["tenant_memstore"].Status != "err" || hcMap["tenant_request_queue"].Status != "warn" {
		t.Fatalf("unexpected health checks: %+v", resp4.HealthChecks)
	}

	// 2. OB 4.x Oracle fallback without sys: skips SYS.GV$OB_MEMORY with explicit warning and uses SYS.* + ROWNUM + SYS_EXTRACT_UTC
	sawMemMod := false
	rOra := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GV$OB_MEMORY") {
				sawMemMod = true
			}
			switch {
			case strings.Contains(sqlStr, "SYS.GV$OB_MEMSTORE"):
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG",
					Rows: [][]string{{"10.0.0.2", "2882", "104857600", "1073741824", "0", "104857600", "4294967296"}},
				}, nil
			case strings.Contains(sqlStr, "SYS.GV$OB_UNITS"):
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: [][]string{{"10.0.0.2", "2882", "zone1", "4", "4", "8589934592"}}}, nil
			case strings.Contains(sqlStr, "SYS.GV$OB_PARAMETERS"):
				if !strings.Contains(sqlStr, "ROWNUM <= 1") {
					t.Errorf("expected ROWNUM in Oracle parameters query, got: %s", sqlStr)
				}
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: [][]string{{"60"}}}, nil
			case strings.Contains(sqlStr, "SYS.GV$OB_PROCESSLIST"):
				if !strings.Contains(sqlStr, `"USER"`) || !strings.Contains(sqlStr, "ROWNUM <= 200") {
					t.Errorf("expected quoted USER and ROWNUM in Oracle processlist query, got: %s", sqlStr)
				}
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: [][]string{{"10.0.0.2", "APP", "20", "2", "18"}}}, nil
			case strings.Contains(sqlStr, "SYS.GV$SESSION_WAIT"):
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: nil}, nil
			case strings.Contains(sqlStr, "SYS.GV$OB_SQL_AUDIT"):
				if !strings.Contains(sqlStr, "SYS_EXTRACT_UTC(SYSTIMESTAMP)") {
					t.Errorf("expected Oracle UTC timestamp window in SQL audit, got: %s", sqlStr)
				}
				return nil, fmt.Errorf("enable_sql_audit disabled")
			default:
				return nil, fmt.Errorf("unexpected Oracle SQL: %s", sqlStr)
			}
		},
	}
	respOra, err := sc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_ora", CompatMode: "oracle", OBVersion: "4.3.5.0", OBMajor: 4,
	}, nil, rOra)
	if err != nil {
		t.Fatalf("OB4 Oracle fallback tenant_resource_load failed: %v", err)
	}
	if sawMemMod {
		t.Fatal("expected Oracle tenant fallback to skip GV$OB_MEMORY")
	}
	if len(respOra.Tables) != 3 {
		t.Fatalf("expected 3 tables when GV$OB_MEMORY skipped, got %d", len(respOra.Tables))
	}
	// SQL audit degraded -> summary should show '-' and queue health check must not be false 'ok'
	if respOra.Summary[4].Value != "-" {
		t.Fatalf("expected degraded 15m queue summary '-', got: %+v", respOra.Summary)
	}
	for _, hc := range respOra.HealthChecks {
		if hc.Key == "tenant_request_queue" && hc.Status == "ok" {
			t.Fatalf("degraded queue check must not report ok: %+v", hc)
		}
	}

	// 3. OB 3.x sys channel + OB 3.x Oracle fallback + ctx.Cancel fast-abort check
	r3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB3 runtime SQL failed read-only check: %v\nSQL: %s", verr, sqlStr)
			}
			switch {
			case strings.Contains(sqlStr, "gv$memstore"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{{"10.0.1.1", "2882", "536870912", "1073741824", "1", "536870912", "4294967296"}},
				}, nil
			case strings.Contains(sqlStr, "gv$unit"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"10.0.1.1", "2882", "zone1", "2", "2", "8589934592"}}}, nil
			case strings.Contains(sqlStr, "__all_virtual_tenant_parameter_info"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"100"}}}, nil
			case strings.Contains(sqlStr, "gv$memory"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"MEMSTORE", "536870912", "536870912"}}}, nil
			case strings.Contains(sqlStr, "__all_virtual_processlist"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"10.0.1.1", "root", "10", "1", "9"}}}, nil
			case strings.Contains(sqlStr, "gv$session_wait"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: nil}, nil
			case strings.Contains(sqlStr, "gv$sql_audit"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: [][]string{{"10.0.1.1", "500", "0", "200", "5000", "100000"}}}, nil
			default:
				return nil, fmt.Errorf("unexpected OB3 SQL: %s", sqlStr)
			}
		},
	}
	resp3, err := sc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_old", OBTenantID: 1002, CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3,
	}, nil, r3)
	if err != nil {
		t.Fatalf("OB3 tenant_resource_load failed: %v", err)
	}
	if !strings.Contains(resp3.Tables[0].Rows[0][9], "未开启") || len(resp3.Tables[2].Columns) != 3 {
		t.Fatalf("unexpected OB3 memstore/memory output: tbl0=%+v tbl2=%+v", resp3.Tables[0].Rows, resp3.Tables[2].Columns)
	}

	// 3b. OB 3.x Oracle fallback without sys MUST query SYS.GV$MEMSTORE with SVR_IP, SVR_PORT (not IP, PORT)
	r3Ora := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB3 Oracle runtime SQL failed read-only check: %v\nSQL: %s", verr, sqlStr)
			}
			switch {
			case strings.Contains(sqlStr, "SYS.GV$MEMSTORE"):
				if !strings.Contains(sqlStr, "SELECT SVR_IP, SVR_PORT,") {
					t.Errorf("expected OB3 Oracle SYS.GV$MEMSTORE to select SVR_IP, SVR_PORT, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG",
					Rows: [][]string{{"10.0.1.2", "2882", "268435456", "1073741824", "0", "268435456", "4294967296"}},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_SESSION"):
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: [][]string{{"10.0.1.2", "APP", "8", "1", "7"}}}, nil
			case strings.Contains(sqlStr, "SYS.gv$session_wait"):
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: nil}, nil
			case strings.Contains(sqlStr, "SYS.gv$sql_audit"):
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK", Rows: [][]string{{"10.0.1.2", "100", "0", "100", "1000", "10000"}}}, nil
			default:
				return nil, fmt.Errorf("unexpected OB3 Oracle SQL: %s", sqlStr)
			}
		},
	}
	resp3Ora, err := sc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_ora3", CompatMode: "oracle", OBVersion: "3.2.4", OBMajor: 3,
	}, nil, r3Ora)
	if err != nil {
		t.Fatalf("OB3 Oracle fallback tenant_resource_load failed: %v", err)
	}
	if len(resp3Ora.Tables[0].Rows) != 1 || resp3Ora.Tables[0].Rows[0][0] != "10.0.1.2:2882" {
		t.Fatalf("unexpected OB3 Oracle memstore row: %+v", resp3Ora.Tables[0].Rows)
	}

	// Cancel during auxiliary query must return ctx.Err() instead of degraded snapshot
	cctx, cancel := context.WithCancel(context.Background())
	rCancel := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GV$OB_MEMSTORE") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"10.0.0.1", "2882", "100", "200", "0", "100", "1000"}}}, nil
			}
			cancel()
			return nil, context.Canceled
		},
	}
	if _, err := sc.Run(cctx, TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, rCancel); err != context.Canceled {
		t.Fatalf("expected context.Canceled fast-abort, got %v", err)
	}
}

func TestBuiltinTenantSlowSQLOB4AndOB3(t *testing.T) {
	sc, ok := FindBuiltin("tenant_slow_sql")
	if !ok {
		t.Fatal("tenant_slow_sql builtin not registered")
	}
	baseTarget := TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5.3", OBMajor: 4,
	}

	// 1. Strict parameter validation (bounded window 1..60, top_n 1..50, sort_by whitelist, safe db_name)
	for _, bad := range []map[string]string{
		{"minutes": "0"},
		{"minutes": "61"},
		{"top_n": "51"},
		{"sort_by": "elapsed_time; DROP TABLE t"},
		{"db_name": "pay' OR 1=1"},
	} {
		if _, err := sc.Run(context.Background(), baseTarget, bad, &fakeInspectRunner{hasSys: true}); err == nil {
			t.Fatalf("expected invalid params %+v to fail", bad)
		}
	}

	// 2. OB 4.x sys channel: raw SQL preserved without redaction, negative OB error code preserved, 4000-char cap marker, after_tables section
	longSQL := "SELECT id, amt, memo FROM pay.orders WHERE user_id = 987654321 AND status = 'PAID' AND remark = '" + strings.Repeat("A", 3950) + "'"
	r4 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if !strings.Contains(sqlStr, "TENANT_ID = 1004") || !strings.Contains(sqlStr, "INTERVAL 30 MINUTE") {
				t.Errorf("expected exact TENANT_ID and 30m window, got: %s", sqlStr)
			}
			if strings.Contains(sqlStr, "GROUP BY SQL_ID") {
				if !strings.Contains(sqlStr, "LEFT(COALESCE(QUERY_SQL, ''), 4000)") || !strings.Contains(sqlStr, "UPPER(DB_NAME) LIKE UPPER('%pay%')") {
					t.Errorf("expected 4000-char LEFT cap and db filter, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"SQLID_001", "pay", "app_rw", "50", "3", "-4012", "125000000", "2500000", "8000000", "15000000", "10", "5", longSQL},
					},
				}, nil
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{{"200", "3", "250000000", "20000000", "8000000"}},
			}, nil
		},
	}
	resp4, err := sc.Run(context.Background(), baseTarget, map[string]string{
		"minutes": "30", "sort_by": "total_time", "top_n": "10", "db_name": "pay",
	}, r4)
	if err != nil {
		t.Fatalf("OB4 tenant_slow_sql failed: %v", err)
	}
	if len(resp4.Tables) != 1 || len(resp4.Tables[0].Rows) != 1 {
		t.Fatalf("expected 1 slow SQL row, got %+v", resp4.Tables)
	}
	row := resp4.Tables[0].Rows[0]
	if row[0] != "#1" || row[1] != "SQLID_001" || row[4] != "3(-4012)" || row[9] != "10/5" {
		t.Fatalf("unexpected slow SQL row formatting: %+v", row)
	}
	if len(resp4.Sections) != 1 || resp4.Sections[0].Position != "after_tables" {
		t.Fatalf("expected trailing after_tables SQL appendix section, got: %+v", resp4.Sections)
	}
	body := resp4.Sections[0].Body
	if !strings.Contains(body, "#1 [SQLID_001]") || !strings.Contains(body, "987654321") || !strings.Contains(body, "已达4000字符上限截断") {
		t.Fatalf("expected raw literal preserved and 4000-char cap tag in appendix, got: %.220s", body)
	}
	if len(resp4.HealthChecks) != 2 || resp4.HealthChecks[0].Status != "warn" || resp4.HealthChecks[1].Status != "warn" {
		t.Fatalf("unexpected slow SQL health checks: %+v", resp4.HealthChecks)
	}

	// 3. OB 4.x Oracle fallback with sort_by=errors uses DBMS_LOB.SUBSTR + ROWNUM + HAVING error filter
	// and MUST NOT emit `SQL_ID <> ''` (which evaluates to UNKNOWN in Oracle mode).
	rOra := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("Oracle slow SQL failed read-only check: %v\nSQL: %s", verr, sqlStr)
			}
			if strings.Contains(sqlStr, "SQL_ID <> ''") {
				t.Errorf("Oracle mode SQL MUST NOT contain SQL_ID <> '' (evaluates to UNKNOWN): %s", sqlStr)
			}
			if !strings.Contains(sqlStr, "SQL_ID IS NOT NULL") {
				t.Errorf("expected SQL_ID IS NOT NULL in Oracle SQL: %s", sqlStr)
			}
			if strings.Contains(sqlStr, "GROUP BY SQL_ID") {
				if !strings.Contains(sqlStr, "SYS.GV$OB_SQL_AUDIT") ||
					!strings.Contains(sqlStr, "DBMS_LOB.SUBSTR(QUERY_SQL, 4000, 1)") ||
					!strings.Contains(sqlStr, "HAVING SUM(CASE WHEN RET_CODE <> 0 THEN 1 ELSE 0 END) > 0") ||
					!strings.Contains(sqlStr, "ROWNUM <= 20") {
					t.Errorf("unexpected Oracle errors SQL: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"ORA_ERR_1", "FIN", "FIN_APP", "12", "12", "-5001", "6000000", "500000", "900000", "0", "0", "0", "INSERT INTO FIN.TXN VALUES (1)"},
					},
				}, nil
			}
			return nil, fmt.Errorf("overview query failed")
		},
	}
	respOra, err := sc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_ora", CompatMode: "oracle", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"sort_by": "errors"}, rOra)
	if err != nil {
		t.Fatalf("OB4 Oracle tenant_slow_sql failed: %v", err)
	}
	if respOra.Summary[1].Value != "-" || len(respOra.Warnings) < 2 {
		t.Fatalf("expected degraded overview '-' and warnings, got summary=%+v warnings=%+v", respOra.Summary, respOra.Warnings)
	}
	if respOra.HealthChecks[0].Status == "ok" || respOra.HealthChecks[1].Status == "ok" {
		t.Fatalf("degraded overview under filtered sort_by=errors must not report ok health checks: %+v", respOra.HealthChecks)
	}

	// 4. OB 3.x sys channel uses oceanbase.gv$sql_audit
	r3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if !strings.Contains(sqlStr, "oceanbase.gv$sql_audit") {
				t.Errorf("expected OB3 gv$sql_audit view, got: %s", sqlStr)
			}
			return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: nil}, nil
		},
	}
	resp3, err := sc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_old", OBTenantID: 1002, CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3,
	}, nil, r3)
	if err != nil {
		t.Fatalf("OB3 tenant_slow_sql failed: %v", err)
	}
	if len(resp3.Sections) != 0 || len(resp3.Warnings) == 0 {
		t.Fatalf("expected empty slow SQL warning and no appendix section, got sections=%d warnings=%+v", len(resp3.Sections), resp3.Warnings)
	}
}

func TestBuiltinTenantDeadlocks24hAndCancelFastAbort(t *testing.T) {
	lockSc, _ := FindBuiltin("tenant_lock_waits")

	// 1. OB 4.x: 0 live lock waits + 1 deadlock event (2 cycle rows) -> expands deadlock detail table
	rDL4 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GV$OB_LOCKS") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: nil}, nil
			}
			if !strings.Contains(sqlStr, "CDB_OB_DEADLOCK_EVENT_HISTORY") {
				t.Errorf("expected CDB_OB_DEADLOCK_EVENT_HISTORY, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{
					{"90001", "2026-12-18 11:00:00", "10.0.0.1", "0", "2", "victim", "transaction", "tx_1001", "table:orders row:1", "sql:UPDATE orders"},
					{"90001", "2026-12-18 11:00:00", "10.0.0.2", "1", "2", "witness", "transaction", "tx_1002", "table:orders row:2", "sql:UPDATE orders"},
				},
			}, nil
		},
	}
	respDL4, err := lockSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, rDL4)
	if err != nil {
		t.Fatalf("OB4 deadlock query failed: %v", err)
	}
	if len(respDL4.Tables) != 2 || respDL4.Tables[1].Title != "近 24 小时死锁冲突明细" || len(respDL4.Tables[1].Rows) != 2 {
		t.Fatalf("expected deadlock detail table appended, got: %+v", respDL4.Tables)
	}
	if !strings.Contains(respDL4.Summary[2].Value, "1 次（2 条节点记录）") {
		t.Fatalf("expected 1 distinct deadlock event in summary, got: %+v", respDL4.Summary)
	}

	// 2. OB 3.x sys: queries __all_virtual_deadlock_event_history (resource col + microsecond report_time)
	rDL3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "__all_virtual_lock_wait_stat") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: nil}, nil
			}
			if !strings.Contains(sqlStr, "__all_virtual_deadlock_event_history") || !strings.Contains(sqlStr, "resource") {
				t.Errorf("expected OB3 deadlock table with resource col, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{
					{"7001", "1766041200000000", "10.0.1.1", "0", "2", "victim", "transaction", "tx_301", "rowkey_1", "extra"},
				},
			}, nil
		},
	}
	respDL3, err := lockSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_old", OBTenantID: 1002, CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3,
	}, nil, rDL3)
	if err != nil {
		t.Fatalf("OB3 deadlock query failed: %v", err)
	}
	if len(respDL3.Tables) != 2 || !strings.Contains(respDL3.Tables[1].Rows[0][1], "-") {
		t.Fatalf("expected OB3 deadlock detail table with parsed timestamp, got: %+v", respDL3.Tables)
	}

	// 3. Cancel during deadlock auxiliary query returns context.Canceled
	cctx, cancel := context.WithCancel(context.Background())
	rCancel := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GV$OB_LOCKS") {
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: nil}, nil
			}
			cancel()
			return nil, context.Canceled
		},
	}
	if _, err := lockSc.Run(cctx, TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, rCancel); err != context.Canceled {
		t.Fatalf("expected context.Canceled on deadlock aux cancel, got %v", err)
	}
}

func TestAllTenBuiltinScenariosMetadataAndZeroParallelHint(t *testing.T) {
	all := BuiltinScenarios()
	if len(all) != 10 {
		t.Fatalf("expected exactly 10 builtin scenarios (4 cluster + 6 tenant), got %d", len(all))
	}
	clusterCnt, tenantCnt := 0, 0
	for _, sc := range all {
		if sc.Scope == "cluster" {
			clusterCnt++
		} else if sc.Scope == "tenant" {
			tenantCnt++
		}
		if sc.PreviewSQL == nil {
			t.Fatalf("scenario %s missing PreviewSQL", sc.Key)
		}
		items := sc.PreviewSQL(TargetContext{Scope: sc.Scope, ClusterName: "c1", TenantName: "t1", OBVersion: "4.3.5", OBMajor: 4})
		if len(items) == 0 {
			t.Fatalf("scenario %s PreviewSQL returned empty items", sc.Key)
		}
		for _, it := range items {
			sanitized := strings.NewReplacer(
				"<tenant_id>", "1004",
				"<tenant_name>", "t_pay",
			).Replace(it.SQL)
			if _, err := ValidateReadOnlySQL(sanitized); err != nil {
				t.Fatalf("scenario %s preview %q failed read-only/zero-parallel check: %v", sc.Key, it.Title, err)
			}
		}
	}
	if clusterCnt != 4 || tenantCnt != 6 {
		t.Fatalf("expected 4 cluster + 6 tenant scenarios, got %d cluster + %d tenant", clusterCnt, tenantCnt)
	}
}

func TestAuxiliaryDegradationNeverReportsFalseOK(t *testing.T) {
	// 1. tenant_active_sessions: sessAggSQL fails while active sessions have low latency -> HealthCheck must be warn, not ok
	sessSc, _ := FindBuiltin("tenant_active_sessions")
	rSessDeg := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "GROUP BY USER"):
				return nil, fmt.Errorf("agg query timeout")
			case strings.Contains(sqlStr, "GV$OB_PROCESSLIST"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{{"101", "app", "pay", "10.0.0.9:1234", "10.0.0.9", "10.0.0.1", "Query", "ACTIVE", "1", "1", "0", "IDLE", "s1", "SELECT 1"}},
				}, nil
			case strings.Contains(sqlStr, "GV$SESSION_WAIT"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"0", "0"}}}, nil
			default:
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: nil}, nil
			}
		},
	}
	sessResp, err := sessSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, rSessDeg)
	if err != nil {
		t.Fatalf("tenant_active_sessions degraded run failed: %v", err)
	}
	if sessResp.HealthChecks[0].Key != "tenant_active_sessions" || sessResp.HealthChecks[0].Status != "warn" {
		t.Fatalf("expected tenant_active_sessions health check warn on agg degradation, got: %+v", sessResp.HealthChecks)
	}

	// 2. tenant_top_tables: row count lookup fails -> tenant_storage_top health check must be warn, not ok
	topSc, _ := FindBuiltin("tenant_top_tables")
	rTopDeg := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "CDB_TABLES") {
				return nil, fmt.Errorf("cdb_tables query failed")
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{{"500001", "pay", "orders", "8", "1073741824", "268435456", "1342177280", "536870912"}},
			}, nil
		},
	}
	topResp, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, rTopDeg)
	if err != nil {
		t.Fatalf("tenant_top_tables degraded run failed: %v", err)
	}
	if len(topResp.HealthChecks) != 1 || topResp.HealthChecks[0].Status != "warn" {
		t.Fatalf("expected tenant_storage_top health check warn on row count degradation, got: %+v", topResp.HealthChecks)
	}
}

func TestTopTablesOB435SpaceUsageFallbackSortAndRecyclebin(t *testing.T) {
	topSc, _ := FindBuiltin("tenant_top_tables")

	// 1. OB 4.3.5 sys channel: prefers CDB_OB_TABLE_SPACE_USAGE, excludes recyclebin, supports sort_by=row_count & index_size
	r435 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("runtime SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			if strings.Contains(sqlStr, "CDB_TABLES") {
				if !strings.Contains(sqlStr, "ORDER BY NUM_ROWS DESC") {
					t.Errorf("expected row_count sort to query CDB_TABLES ORDER BY NUM_ROWS DESC, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"biz", "small_many_rows", "9000000"},
						{"biz", "big_idx_tbl", "50000"},
					},
				}, nil
			}
			if !strings.Contains(sqlStr, "CDB_OB_TABLE_SPACE_USAGE") || !strings.Contains(sqlStr, "__RECYCLEBIN") || !strings.Contains(sqlStr, "__RECYCLE_$_") {
				t.Errorf("expected OB 4.3.5 to query CDB_OB_TABLE_SPACE_USAGE excluding recyclebin, got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{
					{"500001", "biz", "big_idx_tbl", "4194304", "8388608", "12582912", "6291456"},
					{"500002", "biz", "small_many_rows", "2097152", "1048576", "3145728", "1572864"},
				},
			}, nil
		},
	}
	respRows, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5.3", OBMajor: 4,
	}, map[string]string{"sort_by": "row_count", "top_n": "10"}, r435)
	if err != nil {
		t.Fatalf("tenant_top_tables sort_by=row_count failed: %v", err)
	}
	if len(respRows.Tables) < 1 || len(respRows.Tables[0].Rows) != 2 || respRows.Tables[0].Rows[0][2] != "small_many_rows" {
		t.Fatalf("expected small_many_rows ranked #1 when sort_by=row_count, got: %+v", respRows.Tables)
	}
	if respRows.Tables[0].Rows[1][5] != "8.00 MiB" {
		t.Fatalf("expected non-zero index size 8.00 MiB, got: %+v", respRows.Tables[0].Rows[1])
	}

	// 2. OB 4.2.5 (< 4.3.4) sys channel: uses CDB_OB_TABLE_LOCATIONS + __all_virtual_table(table_type=5) index supplement and sort_by=index_size
	r425 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB 4.2.5 SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			switch {
			case strings.Contains(sqlStr, "CDB_OB_TABLE_SPACE_USAGE"):
				t.Errorf("OB 4.2.5 must not query CDB_OB_TABLE_SPACE_USAGE (4.3.4+ only)")
			case strings.Contains(sqlStr, "__all_virtual_table"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"500001", "1048576", "524288"},
						{"500002", "10485760", "5242880"},
					},
				}, nil
			case strings.Contains(sqlStr, "CDB_TABLES"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK"}, nil
			case strings.Contains(sqlStr, "CDB_OB_TABLE_LOCATIONS"):
				if !strings.Contains(sqlStr, "__RECYCLEBIN") {
					t.Errorf("expected recyclebin exclusion in CDB_OB_TABLE_LOCATIONS, got: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"500001", "biz", "big_data", "8", "20971520", "0", "20971520", "10485760", "10485760"},
						{"500002", "biz", "big_idx", "4", "4194304", "0", "4194304", "2097152", "2097152"},
					},
				}, nil
			}
			return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK"}, nil
		},
	}
	respIdx, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.2.5", OBMajor: 4,
	}, map[string]string{"sort_by": "index_size"}, r425)
	if err != nil {
		t.Fatalf("OB 4.2.5 sort_by=index_size failed: %v", err)
	}
	if respIdx.Tables[0].Rows[0][2] != "big_idx" || respIdx.Tables[0].Rows[0][5] != "10.00 MiB" || respIdx.Tables[0].Rows[0][6] != "14.00 MiB" {
		t.Fatalf("expected big_idx ranked #1 with supplemented 10 MiB index / 14 MiB total, got: %+v", respIdx.Tables[0].Rows)
	}

	// 3. OB 4.3.5 Oracle tenant fallback (no sys): validates Oracle REGEXP_LIKE / SUBSTR / COALESCE(col, ' ') read-only safety
	rOra435 := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB 4.3.5 Oracle SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			if strings.Contains(sqlStr, "SYS.DBA_OB_TABLE_SPACE_USAGE") {
				if strings.Contains(sqlStr, "COALESCE(DATABASE_NAME, '')") {
					t.Errorf("Oracle SQL must not use COALESCE(..., '') since '' is NULL in Oracle mode: %s", sqlStr)
				}
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
					Rows: [][]string{{"500011", "APP", "T_LEDGER", "8388608", "4194304", "12582912", "6291456"}},
				}, nil
			}
			return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK"}, nil
		},
	}
	respOra435, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_ora", CompatMode: "oracle", OBVersion: "4.3.5.3", OBMajor: 4,
	}, nil, rOra435)
	if err != nil {
		t.Fatalf("OB 4.3.5 Oracle fallback failed: %v", err)
	}
	if len(respOra435.Tables[0].Rows) != 1 || respOra435.Tables[0].Rows[0][5] != "4.00 MiB" {
		t.Fatalf("unexpected OB 4.3.5 Oracle fallback rows: %+v", respOra435.Tables[0].Rows)
	}
}

func TestSlowSQLUserFilterMaxTimeAndActiveSessionsFilters(t *testing.T) {
	// 1. tenant_slow_sql: user_name + max_time + overview degradation under executions -> warn (not false ok)
	slowSc, _ := FindBuiltin("tenant_slow_sql")
	if _, err := ValidateAndResolveParams(slowSc.Params, map[string]string{"sort_by": "invalid_sort"}); err == nil {
		t.Fatal("expected strict enum validation to reject invalid sort_by")
	}
	if res, err := ValidateAndResolveParams(slowSc.Params, map[string]string{"minutes": "45", "sort_by": "max_time", "user_name": "app_ro"}); err != nil || res["minutes"] != "45" || res["sort_by"] != "max_time" {
		t.Fatalf("expected preset allow_custom minutes=45 & sort_by=max_time valid, got res=%v err=%v", res, err)
	}
	rSlow := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("slow SQL failed ValidateReadOnlySQL: %v", verr)
			}
			if !strings.Contains(sqlStr, "UPPER(USER_NAME) LIKE UPPER('%app_ro%')") {
				t.Errorf("expected user_name filter pushed down, got: %s", sqlStr)
			}
			if opts.Op == "inspect_tenant_slow_sql_overview" {
				return nil, fmt.Errorf("overview timeout")
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{{"SQLID1", "biz", "app_ro", "500", "0", "", "500000", "1000", "5000", "0", "0", "0", "SELECT 1"}},
			}, nil
		},
	}
	slowResp, err := slowSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"sort_by": "executions", "user_name": "app_ro"}, rSlow)
	if err != nil {
		t.Fatalf("tenant_slow_sql failed: %v", err)
	}
	if len(slowResp.HealthChecks) < 1 || slowResp.HealthChecks[0].Status != "warn" {
		t.Fatalf("expected tenant_slow_sql health check warn when overview fails under sort_by=executions, got: %+v", slowResp.HealthChecks)
	}

	// 2. tenant_active_sessions: db_name & user_name filters in Oracle fallback (quoted "USER")
	sessSc, _ := FindBuiltin("tenant_active_sessions")
	rSessOra := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("active sessions Oracle SQL failed ValidateReadOnlySQL: %v", verr)
			}
			if strings.Contains(sqlStr, "GV$OB_PROCESSLIST") {
				if !strings.Contains(sqlStr, `UPPER("USER") LIKE UPPER('%APP%')`) || !strings.Contains(sqlStr, "UPPER(DB) LIKE UPPER('%FIN%')") {
					t.Errorf("expected quoted \"USER\" and DB filter in Oracle GV$OB_PROCESSLIST, got: %s", sqlStr)
				}
			}
			return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG"}, nil
		},
	}
	sessResp, err := sessSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_ora", CompatMode: "oracle", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"db_name": "FIN", "user_name": "APP"}, rSessOra)
	if err != nil {
		t.Fatalf("tenant_active_sessions Oracle filtered run failed: %v", err)
	}
	if !strings.Contains(sessResp.Tables[0].Subtitle, "FIN") || !strings.Contains(sessResp.Tables[0].Subtitle, "APP") {
		t.Fatalf("expected filter summary in active sessions subtitle, got: %q", sessResp.Tables[0].Subtitle)
	}
}

func TestRunCustomScenarioMultiVariantAndTruncation(t *testing.T) {
	rec := store.InspectCustomScenarioRecord{
		Key: "custom_check", Name: "自定义校验", Scope: "tenant", Channel: "sys", Consistency: "weak",
		TimeoutSeconds: 30, MaxRows: 2, Enabled: true, AllowedRoles: []string{"admin", "viewer"},
		Params: []protocol.InspectParamSpec{{Name: "top_n", Label: "条数", Type: "int", Default: "2", Min: 1, Max: 10}},
		Variants: []protocol.InspectSQLVariant{
			{Title: "区块A", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT '{{tenant_name}}' AS tn LIMIT {{top_n}}"},
			{Title: "区块B", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT {{tenant_id}} AS tid LIMIT {{top_n}}"},
		},
	}
	r := &fakeInspectRunner{
		hasSys: true, resolvedTID: 1008,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Columns: []string{"c1"}, Rows: [][]string{{"v1"}, {"v2"}}, Truncated: true,
			}, nil
		},
	}
	resp, err := RunCustomScenario(context.Background(), rec, TargetContext{
		Scope: "tenant", ClusterName: "c1", TenantName: "t_demo", CompatMode: "mysql", OBVersion: "4.3.5",
	}, nil, r)
	if err != nil {
		t.Fatalf("RunCustomScenario failed: %v", err)
	}
	if len(resp.Tables) != 2 || len(resp.Warnings) != 2 {
		t.Fatalf("expected 2 tables and 2 truncation warnings, got tables=%d warnings=%v", len(resp.Tables), resp.Warnings)
	}
}

func TestTopTablesRound1RegressionsBINIndexRollupTruncationAndStrictIntEnum(t *testing.T) {
	topSc, _ := FindBuiltin("tenant_top_tables")

	// 1. Strict int enum validation when AllowCustom == false
	intEnumSpecs := []protocol.InspectParamSpec{
		{
			Name: "bucket", Label: "档位", Type: "int", Default: "10", Min: 1, Max: 100,
			Options: []protocol.InspectParamOption{{Value: "10", Label: "10"}, {Value: "30", Label: "30"}},
		},
	}
	if _, err := ValidateAndResolveParams(intEnumSpecs, map[string]string{"bucket": "20"}); err == nil {
		t.Fatal("expected strict int enum validation to reject unlisted value 20")
	}
	if res, err := ValidateAndResolveParams(intEnumSpecs, map[string]string{"bucket": "30"}); err != nil || res["bucket"] != "30" {
		t.Fatalf("expected valid int enum option 30 to pass, got res=%v err=%v", res, err)
	}

	// 2. OB 3.x Oracle DBA_SEGMENTS fallback: excludes BIN$ and NEVER uses COALESCE(..., '') in Oracle mode
	rOra3 := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB3 Oracle SQL failed ValidateReadOnlySQL: %v", verr)
			}
			if !strings.Contains(sqlStr, "BIN$") || !strings.Contains(sqlStr, "UPPER(SUBSTR(COALESCE(OWNER, ' '), 1, 12)) <> '__RECYCLE_$_'") || !strings.Contains(sqlStr, "COALESCE(SEGMENT_NAME, ' ')") {
				t.Errorf("expected OB3 Oracle DBA_SEGMENTS to exclude dropped DB/table recyclebin and use COALESCE(..., ' '), got: %s", sqlStr)
			}
			if strings.Contains(sqlStr, "COALESCE(OWNER, '')") || strings.Contains(sqlStr, "COALESCE(SEGMENT_NAME, '')") {
				t.Errorf("OB3 Oracle DBA_SEGMENTS must not use COALESCE(..., ''): %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
				Rows: [][]string{{"APP", "T_BIG", "TABLE", "2", "10485760"}},
			}, nil
		},
	}
	if _, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_ora3", CompatMode: "oracle", OBVersion: "3.2.4", OBMajor: 3,
	}, nil, rOra3); err != nil {
		t.Fatalf("OB3 Oracle tenant_top_tables failed: %v", err)
	}

	// 3. OB 4.2.5 sys channel: index supplement verifies BIN$, tl.ls_id = r.LS_ID, ORDER BY ... LIMIT 2000,
	//    truncation warning -> HealthCheck "warn", scopeTruncated exact DB rollup + DB index rollup merge,
	//    and Top N share clamped to <= 100.0%.
	var sawOB4IdxSQL, sawOB4DBIdxRollupSQL bool
	r425Trunc := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB 4.2.5 SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			switch opts.Op {
			case "inspect_tenant_top_tables":
				for _, want := range []string{"BIN$", "UPPER(LEFT(COALESCE(loc.DATABASE_NAME, ''), 12)) <> '__RECYCLE_$_'"} {
					if !strings.Contains(sqlStr, want) {
						t.Errorf("expected %q in OB 4.2.5 main query: %s", want, sqlStr)
					}
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Truncated: true,
					Rows: [][]string{
						{"500001", "biz", "orders", "8", "10485760", "0", "10485760", "5242880", "5242880"},
					},
				}, nil
			case "inspect_top_tables_ob4_idx":
				sawOB4IdxSQL = true
				for _, want := range []string{"tl.ls_id = r.LS_ID", "BIN$", "UPPER(LEFT(COALESCE(db.database_name, ''), 12)) <> '__RECYCLE_$_'", "ORDER BY IDX_REQ_BYTES DESC", "LIMIT 2000"} {
					if !strings.Contains(sqlStr, want) {
						t.Errorf("expected %q in OB4 index supplement SQL: %s", want, sqlStr)
					}
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Truncated: true,
					Rows: [][]string{
						{"500001", "8388608", "4194304"},
					},
				}, nil
			case "inspect_top_tables_db_rollup":
				// Exact DB rollup returns table data bytes (10 MiB); index bytes come from inspect_top_tables_db_idx_rollup.
				// Intentionally return smaller scope data than top item to also verify Top N share clamps at 100.0%.
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"biz", "2500", "10485760", "0", "10485760", "5242880", "5242880"},
					},
				}, nil
			case "inspect_top_tables_db_idx_rollup":
				sawOB4DBIdxRollupSQL = true
				for _, want := range []string{"tl.ls_id = r.LS_ID", "BIN$", "ORDER BY IDX_REQ_BYTES DESC"} {
					if !strings.Contains(sqlStr, want) {
						t.Errorf("expected %q in OB4 DB index rollup SQL: %s", want, sqlStr)
					}
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"biz", "6291456", "3145728"},
					},
				}, nil
			case "inspect_top_tables_rows":
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK"}, nil
			default:
				t.Fatalf("unexpected op %q: %s", opts.Op, sqlStr)
				return nil, nil
			}
		},
	}
	resp425, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.2.5", OBMajor: 4,
	}, map[string]string{"top_n": "10"}, r425Trunc)
	if err != nil {
		t.Fatalf("OB 4.2.5 truncated run failed: %v", err)
	}
	if !sawOB4IdxSQL || !sawOB4DBIdxRollupSQL {
		t.Fatalf("expected both OB4 index supplement and exact DB index rollup queries to run, got idx=%v dbIdx=%v", sawOB4IdxSQL, sawOB4DBIdxRollupSQL)
	}
	if len(resp425.HealthChecks) != 1 || resp425.HealthChecks[0].Status != "warn" {
		t.Fatalf("expected tenant_storage_top health check 'warn' on truncated index supplement, got: %+v", resp425.HealthChecks)
	}
	// Exact DB rollup merged 10 MiB data + 6 MiB index = 16 MiB total; top item had 10+8 = 18 MiB -> clamped to 100.0%
	if len(resp425.Tables) < 2 || resp425.Tables[1].Rows[0][3] != "6.00 MiB" || resp425.Tables[1].Rows[0][4] != "16.00 MiB" {
		t.Fatalf("expected merged DB index rollup (6 MiB index / 16 MiB total), got: %+v", resp425.Tables)
	}
	if resp425.Summary[4].Value != "100.0%" {
		t.Fatalf("expected Top N share clamped to 100.0%%, got: %+v", resp425.Summary)
	}

	// 4. OB 3.x sys channel: verifies st.table_id IN (idx.data_table_id, idx.table_id), BIN$, ORDER BY ... LIMIT 2000,
	//    and exact DB index rollup merge on scopeTruncated.
	var sawOB3IdxSQL, sawOB3DBIdxRollupSQL bool
	r3Trunc := &fakeInspectRunner{
		hasSys: true, resolvedTID: 1002,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB3 SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			switch opts.Op {
			case "inspect_tenant_top_tables":
				for _, want := range []string{"BIN$", "UPPER(LEFT(COALESCE(t.database_name, ''), 12)) <> '__RECYCLE_$_'"} {
					if !strings.Contains(sqlStr, want) {
						t.Errorf("expected %q in OB3 main query: %s", want, sqlStr)
					}
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Truncated: true,
					Rows: [][]string{
						{"110001", "biz", "t_orders", "4", "50000", "4194304", "0", "4194304", "2097152", "2097152"},
					},
				}, nil
			case "inspect_top_tables_ob3_idx":
				sawOB3IdxSQL = true
				for _, want := range []string{"st.table_id IN (idx.data_table_id, idx.table_id)", "BIN$", "UPPER(LEFT(COALESCE(base.database_name, ''), 12)) <> '__RECYCLE_$_'", "ORDER BY idx_req_bytes DESC", "LIMIT 2000"} {
					if !strings.Contains(sqlStr, want) {
						t.Errorf("expected %q in OB3 index supplement SQL: %s", want, sqlStr)
					}
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{{"110001", "2097152", "1048576"}},
				}, nil
			case "inspect_top_tables_db_rollup":
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{{"biz", "2100", "10485760", "0", "10485760", "5242880", "5242880"}},
				}, nil
			case "inspect_top_tables_db_idx_rollup":
				sawOB3DBIdxRollupSQL = true
				for _, want := range []string{"st.table_id IN (idx.data_table_id, idx.table_id)", "BIN$", "ORDER BY idx_req_bytes DESC"} {
					if !strings.Contains(sqlStr, want) {
						t.Errorf("expected %q in OB3 DB index rollup SQL: %s", want, sqlStr)
					}
				}
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{{"biz", "4194304", "2097152"}},
				}, nil
			default:
				t.Fatalf("unexpected OB3 op %q: %s", opts.Op, sqlStr)
				return nil, nil
			}
		},
	}
	resp3, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_my3", CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3,
	}, map[string]string{"top_n": "10"}, r3Trunc)
	if err != nil {
		t.Fatalf("OB3 truncated run failed: %v", err)
	}
	if !sawOB3IdxSQL || !sawOB3DBIdxRollupSQL {
		t.Fatalf("expected OB3 index supplement and DB index rollup to run, got idx=%v dbIdx=%v", sawOB3IdxSQL, sawOB3DBIdxRollupSQL)
	}
	if len(resp3.Tables) < 2 || resp3.Tables[1].Rows[0][3] != "4.00 MiB" || resp3.Tables[1].Rows[0][4] != "14.00 MiB" {
		t.Fatalf("expected OB3 merged DB index rollup (4 MiB index / 14 MiB total), got: %+v", resp3.Tables)
	}
}

func TestInspectOBKBAlignmentSlowSQLAndTopTables(t *testing.T) {
	// 1. tenant_slow_sql and tenant_resource_load must filter IS_EXECUTOR_RPC = 0,
	// and OB 4.x non-sys fallback warns about _enable_sql_audit_query_sql when all QUERY_SQL are empty.
	slowSc, ok := FindBuiltin("tenant_slow_sql")
	if !ok {
		t.Fatal("tenant_slow_sql not registered")
	}
	rSlowNoSys := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("slow SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			if !strings.Contains(sqlStr, "IS_INNER_SQL = 0") || !strings.Contains(sqlStr, "IS_EXECUTOR_RPC = 0") {
				t.Errorf("expected IS_INNER_SQL = 0 and IS_EXECUTOR_RPC = 0 in slow SQL query: %s", sqlStr)
			}
			if strings.Contains(sqlStr, "GROUP BY SQL_ID") {
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"SQL_EMPTY_1", "biz", "app", "10", "0", "", "5000000", "500000", "800000", "0", "0", "2", ""},
					},
				}, nil
			}
			return &QueryOutcome{
				ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
				Rows: [][]string{{"10", "0", "5000000", "0", "800000"}},
			}, nil
		},
	}
	slowResp, err := slowSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_my", CompatMode: "mysql", OBVersion: "4.2.5.3", OBMajor: 4,
	}, nil, rSlowNoSys)
	if err != nil {
		t.Fatalf("tenant_slow_sql non-sys failed: %v", err)
	}
	joinedWarn := strings.Join(slowResp.Warnings, "\n")
	if !strings.Contains(joinedWarn, "_enable_sql_audit_query_sql") {
		t.Fatalf("expected _enable_sql_audit_query_sql hint warning when all QUERY_SQL empty on OB4 non-sys, got: %v", slowResp.Warnings)
	}

	resSc, ok := FindBuiltin("tenant_resource_load")
	if !ok {
		t.Fatal("tenant_resource_load not registered")
	}
	sawAuditQueueRPCFilter := false
	rRes := &fakeInspectRunner{
		hasSys: true, resolvedTID: 1004,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if opts.Op == "inspect_tenant_audit_queue" {
				if !strings.Contains(sqlStr, "IS_EXECUTOR_RPC = 0") {
					t.Errorf("expected IS_EXECUTOR_RPC = 0 in audit queue query: %s", sqlStr)
				}
				sawAuditQueueRPCFilter = true
			}
			if opts.Op == "inspect_tenant_memstore" {
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{{"10.0.0.1", "2882", "100", "500", "0", "100", "1000"}},
				}, nil
			}
			return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
		},
	}
	if _, err := resSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_my", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, rRes); err != nil {
		t.Fatalf("tenant_resource_load failed: %v", err)
	}
	if !sawAuditQueueRPCFilter {
		t.Fatal("expected inspect_tenant_audit_queue to execute")
	}

	// 2. OB 4.2.5 non-sys tenant fallback tries DBA_OB_TABLE_SPACE_USAGE (introduced in 4.2.5 BP3)
	// and surfaces multi-version baseline note when OCCUPY_SIZE > REQUIRED_SIZE.
	topSc, _ := FindBuiltin("tenant_top_tables")
	saw425DBAUsage := false
	r425NoSys := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB 4.2.5 non-sys SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			if strings.Contains(sqlStr, "oceanbase.DBA_OB_TABLE_SPACE_USAGE") {
				saw425DBAUsage = true
				return &QueryOutcome{
					ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
					Rows: [][]string{{"500001", "biz", "t_mv", "4194304", "2097152", "6291456", "8388608"}},
				}, nil
			}
			return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK"}, nil
		},
	}
	top425Resp, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_my", CompatMode: "mysql", OBVersion: "4.2.5", OBMajor: 4,
	}, nil, r425NoSys)
	if err != nil {
		t.Fatalf("OB 4.2.5 non-sys tenant_top_tables failed: %v", err)
	}
	if !saw425DBAUsage {
		t.Fatal("expected OB 4.2.5 non-sys fallback to try DBA_OB_TABLE_SPACE_USAGE")
	}
	if !strings.Contains(top425Resp.Tables[0].Subtitle, "OCCUPY_SIZE") || !strings.Contains(top425Resp.Tables[0].Subtitle, "REQUIRED_SIZE") {
		t.Fatalf("expected multi-version OCCUPY_SIZE > REQUIRED_SIZE note in subtitle, got: %s", top425Resp.Tables[0].Subtitle)
	}

	// 3. OB 3.x __all_virtual_storage_stat index supplement & DB rollup filter store_type=1 and latest major_version.
	sawOB3StoreType := false
	sawOB3RollupStoreType := false
	rOB3 := &fakeInspectRunner{
		hasSys: true, resolvedTID: 1002,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if _, verr := ValidateReadOnlySQL(sqlStr); verr != nil {
				t.Errorf("OB3 SQL failed ValidateReadOnlySQL: %v\nSQL: %s", verr, sqlStr)
			}
			switch opts.Op {
			case "inspect_tenant_top_tables":
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Truncated: true,
					Rows: [][]string{{"110001", "biz", "t_orders", "4", "50000", "4194304", "0", "4194304", "2097152", "2097152"}},
				}, nil
			case "inspect_top_tables_ob3_idx":
				if !strings.Contains(sqlStr, "store_type = 1") || !strings.Contains(sqlStr, "MAX(major_version)") {
					t.Errorf("expected store_type = 1 and MAX(major_version) in OB3 idx SQL: %s", sqlStr)
				}
				sawOB3StoreType = true
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: [][]string{{"110001", "2097152", "1048576"}}}, nil
			case "inspect_top_tables_db_rollup":
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: [][]string{{"biz", "2100", "4194304", "0", "4194304", "2097152", "2097152"}}}, nil
			case "inspect_top_tables_db_idx_rollup":
				if !strings.Contains(sqlStr, "store_type = 1") || !strings.Contains(sqlStr, "MAX(major_version)") {
					t.Errorf("expected store_type = 1 and MAX(major_version) in OB3 DB idx rollup SQL: %s", sqlStr)
				}
				sawOB3RollupStoreType = true
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: [][]string{{"biz", "2097152", "1048576"}}}, nil
			}
			return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK"}, nil
		},
	}
	if _, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c3", TenantName: "t_my3", CompatMode: "mysql", OBVersion: "3.2.4", OBMajor: 3,
	}, nil, rOB3); err != nil {
		t.Fatalf("OB3 tenant_top_tables failed: %v", err)
	}
	if !sawOB3StoreType || !sawOB3RollupStoreType {
		t.Fatalf("expected OB3 store_type=1 + MAX(major_version) checks to run, got idx=%v rollup=%v", sawOB3StoreType, sawOB3RollupStoreType)
	}
}

func TestInspectStructuredSQLItemsAcrossThreeScenarios(t *testing.T) {
	// 1. tenant_slow_sql: populates SQLItems with raw SQL & Truncated flag; omits empty-only appendix.
	slowSc, _ := FindBuiltin("tenant_slow_sql")
	longSQL := "SELECT id, amount FROM pay.orders WHERE remark = '" + strings.Repeat("X", 3960) + "'"
	slowResp, err := slowSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_pay", OBTenantID: 1004, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GROUP BY SQL_ID") {
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
					Rows: [][]string{
						{"SQL_LONG", "pay", "app", "12", "1", "-4012", "20000000", "1666666", "4000000", "100000", "2", "1", longSQL},
						{"SQL_EMPTY", "pay", "app", "5", "0", "", "1000000", "200000", "300000", "0", "0", "0", ""},
					},
				}, nil
			}
			return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "WEAK", Rows: [][]string{{"17", "1", "21000000", "100000", "4000000"}}}, nil
		},
	})
	if err != nil {
		t.Fatalf("tenant_slow_sql failed: %v", err)
	}
	if len(slowResp.SQLItems) != 1 {
		t.Fatalf("expected 1 non-empty SQLItem, got %d: %+v", len(slowResp.SQLItems), slowResp.SQLItems)
	}
	if slowResp.SQLItems[0].Label != "#1" || slowResp.SQLItems[0].SQLID != "SQL_LONG" || !slowResp.SQLItems[0].Truncated || slowResp.SQLItems[0].SQL != longSQL {
		t.Fatalf("unexpected slow SQLItem: %+v", slowResp.SQLItems[0])
	}

	// 2. tenant_active_sessions: populates SQLItems + after_tables with full untruncated SQL.
	sessSc, _ := FindBuiltin("tenant_active_sessions")
	sessLongSQL := "SELECT order_no, payload FROM biz.orders WHERE status = 'RUNNING' AND trace_id = '" + strings.Repeat("S", 180) + "'"
	sessResp, err := sessSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_biz", OBTenantID: 1005, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch opts.Op {
			case "inspect_tenant_active_sessions":
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"3221487654", "biz_rw", "biz", "10.0.0.1:41234", "10.0.0.1", "10.1.0.1", "Query", "ACTIVE", "12", "12", "9001", "ACTIVE", "SESS_SQL_1", sessLongSQL},
						{"3221487655", "biz_rw", "biz", "10.0.0.2:41235", "10.0.0.2", "10.1.0.1", "Query", "ACTIVE", "2", "2", "0", "", "", ""},
					},
				}, nil
			default:
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("tenant_active_sessions failed: %v", err)
	}
	if len(sessResp.SQLItems) != 1 || sessResp.SQLItems[0].SQL != sessLongSQL || sessResp.SQLItems[0].SQLID != "SESS_SQL_1" || sessResp.SQLItems[0].Label != "会话 3221487654" {
		t.Fatalf("unexpected active session SQLItems: %+v", sessResp.SQLItems)
	}
	if len(sessResp.Sections) != 1 || sessResp.Sections[0].Position != "after_tables" || !strings.Contains(sessResp.Sections[0].Body, sessLongSQL) {
		t.Fatalf("expected active session after_tables section preserving full SQL: %+v", sessResp.Sections)
	}

	// 3. tenant_lock_waits: deduplicates sessions and orders 根阻塞源 -> 阻塞源(亦在等待) -> 等待方.
	lockSc, _ := FindBuiltin("tenant_lock_waits")
	rootSQL := "UPDATE biz.accounts SET balance = balance - 100 WHERE id = 1 AND note = '" + strings.Repeat("R", 120) + "'"
	midSQL := "UPDATE biz.accounts SET balance = balance + 50 WHERE id = 1 AND step = 'mid'"
	waitSQL := "UPDATE biz.accounts SET status = 'LOCKED' WHERE id = 1 AND step = 'waiter'"
	lockResp, err := lockSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_biz", OBTenantID: 1005, CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, nil, &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch opts.Op {
			case "inspect_tenant_lock_waits":
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						// Waiter tx 300 blocked by mid tx 200 (15s), and mid tx 200 blocked by root tx 100 (20s),
						// plus another wait row on root tx 100 to verify root blocker deduplication.
						{"10.1.0.1", "2882", "300", "TX", "200", "NONE", "EXCLUSIVE", "15000000"},
						{"10.1.0.1", "2882", "200", "TX", "100", "NONE", "EXCLUSIVE", "20000000"},
						{"10.1.0.1", "2882", "300", "TX", "100", "NONE", "EXCLUSIVE", "18000000"},
					},
				}, nil
			case "inspect_lock_tx":
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"100", "1001", "ACTIVE", "2026-12-28 12:00:00"},
						{"200", "2002", "ACTIVE", "2026-12-28 12:00:05"},
						{"300", "3003", "ACTIVE", "2026-12-28 12:00:10"},
					},
				}, nil
			case "inspect_lock_sess":
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1001", "app_root", "10.0.0.1", "ACTIVE", "25", "100", rootSQL},
						{"2002", "app_mid", "10.0.0.2", "ACTIVE", "20", "200", midSQL},
						{"3003", "app_wait", "10.0.0.3", "ACTIVE", "18", "300", waitSQL},
					},
				}, nil
			default:
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG"}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("tenant_lock_waits failed: %v", err)
	}
	if len(lockResp.SQLItems) != 3 {
		t.Fatalf("expected 3 deduplicated lock SQLItems, got %d: %+v", len(lockResp.SQLItems), lockResp.SQLItems)
	}
	if lockResp.SQLItems[0].Role != "根阻塞源" || lockResp.SQLItems[0].Label != "会话 1001" || lockResp.SQLItems[0].SQL != rootSQL {
		t.Fatalf("expected root blocker first: %+v", lockResp.SQLItems[0])
	}
	if lockResp.SQLItems[1].Role != "阻塞源(亦在等待)" || lockResp.SQLItems[1].Label != "会话 2002" || lockResp.SQLItems[1].SQL != midSQL {
		t.Fatalf("expected mid blocker second: %+v", lockResp.SQLItems[1])
	}
	if lockResp.SQLItems[2].Role != "等待方" || lockResp.SQLItems[2].Label != "会话 3003" || lockResp.SQLItems[2].SQL != waitSQL {
		t.Fatalf("expected waiter third: %+v", lockResp.SQLItems[2])
	}
	if len(lockResp.Sections) != 1 || lockResp.Sections[0].Position != "after_tables" || !strings.Contains(lockResp.Sections[0].Body, rootSQL) {
		t.Fatalf("expected lock after_tables section preserving full SQL: %+v", lockResp.Sections)
	}
}

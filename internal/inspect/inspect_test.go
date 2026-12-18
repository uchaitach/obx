package inspect

import (
	"context"
	"errors"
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

	// OB 4.x multi-Zone happy path: must NOT touch slow CDB_OB_TABLE_LOCATIONS, renders ASCII topology grid
	r4 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "CDB_OB_TABLE_LOCATIONS") {
				t.Fatalf("cluster_leader_dist must not scan slow CDB_OB_TABLE_LOCATIONS")
			}
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ZONES"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"zone1", "region1", "ACTIVE"},
						{"zone2", "region1", "ACTIVE"},
					},
				}, nil
			case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"zone1", "10.0.0.1", "2882", "ACTIVE", "YES", "32", "16", "137438953472", "68719476736", "1099511627776", "439804651110", "536870912000", "107374182400"},
						{"zone2", "10.0.0.2", "2882", "ACTIVE", "NO", "32", "16", "137438953472", "68719476736", "1099511627776", "418381529088", "536870912000", "107374182400"},
					},
				}, nil
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1004", "t_pay", "MYSQL", "zone1;zone2", "NORMAL"},
						{"1006", "t_crm", "ORACLE", "RANDOM", "NORMAL"},
					},
				}, nil
			case strings.Contains(sqlStr, "GV$OB_UNITS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1004", "zone1", "10.0.0.1", "2882", "1", "4", "4", "8589934592"},
						{"1004", "zone2", "10.0.0.2", "2882", "1", "4", "4", "8589934592"},
						{"1006", "zone1", "10.0.0.1", "2882", "1", "2", "2", "4294967296"},
						{"1006", "zone2", "10.0.0.2", "2882", "1", "2", "2", "4294967296"},
					},
				}, nil
			case strings.Contains(sqlStr, "CDB_OB_LS_LOCATIONS"):
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1004", "zone1", "10.0.0.1", "2882", "LEADER", "2"},
						{"1004", "zone2", "10.0.0.2", "2882", "FOLLOWER", "2"},
						{"1006", "zone1", "10.0.0.1", "2882", "FOLLOWER", "1"},
						{"1006", "zone2", "10.0.0.2", "2882", "LEADER", "1"},
					},
				}, nil
			default:
				t.Fatalf("unexpected OB4 SQL: %s", sqlStr)
				return nil, nil
			}
		},
	}
	resp4, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob4", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{}, r4)
	if err != nil {
		t.Fatalf("OB4 cluster_leader_dist failed: %v", err)
	}
	if len(resp4.Sections) != 1 || !strings.Contains(resp4.Sections[0].Body, "region1 / zone1") || !strings.Contains(resp4.Sections[0].Body, "region1 / zone2") {
		t.Fatalf("expected Region/Zone topology grid section, got: %+v", resp4.Sections)
	}
	if !strings.Contains(resp4.Sections[0].Body, "[L]") || !strings.Contains(resp4.Sections[0].Body, "[F]") || !strings.Contains(resp4.Sections[0].Body, "4C/8G") {
		t.Fatalf("expected L/F badges and unit spec in topology grid:\n%s", resp4.Sections[0].Body)
	}
	if len(resp4.Tables) != 2 || len(resp4.Tables[0].Rows) != 2 || len(resp4.Tables[1].Rows) != 4 {
		t.Fatalf("unexpected OB4 tables: %+v", resp4.Tables)
	}
	if len(resp4.Warnings) == 0 || !strings.Contains(resp4.Warnings[0], "RANDOM") {
		t.Fatalf("expected RANDOM primary_zone warning in multi-zone cluster, got %+v", resp4.Warnings)
	}

	// Single-Zone cluster with PRIMARY_ZONE=RANDOM must NOT emit RANDOM warning, and degraded replica view shows "-" not "0"
	rSingle := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ZONES"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "region1", "ACTIVE"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "10.0.0.1", "2882", "ACTIVE", "YES", "16", "4", "68719476736", "17179869184", "0", "0", "0", "0"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "t_single", "MYSQL", "RANDOM", "NORMAL"}}}, nil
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
		if strings.Contains(w, "RANDOM") {
			t.Fatalf("single-zone cluster should NOT warn on PRIMARY_ZONE=RANDOM, got: %+v", respSingle.Warnings)
		}
	}
	if respSingle.Tables[0].Rows[0][9] != "-" || respSingle.Tables[0].Rows[0][10] != "-" {
		t.Fatalf("expected degraded replica counts to show '-', got: %+v", respSingle.Tables[0].Rows[0])
	}

	// Dual auxiliary failure (!hasUnits && !hasReplicas) must render "-" for tenant count too
	rDualFail := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "DBA_OB_ZONES"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "region1", "ACTIVE"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_SERVERS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"zone1", "10.0.0.1", "2882", "ACTIVE", "YES", "16", "4", "68719476736", "17179869184", "0", "0", "0", "0"}}}, nil
			case strings.Contains(sqlStr, "DBA_OB_TENANTS"):
				return &QueryOutcome{ExecutedChannel: "sys_ro", ReadConsistency: "STRONG", Rows: [][]string{{"1004", "t_single", "MYSQL", "RANDOM", "NORMAL"}}}, nil
			case strings.Contains(sqlStr, "GV$OB_UNITS"), strings.Contains(sqlStr, "CDB_OB_LS_LOCATIONS"):
				return nil, errors.New("timeout")
			default:
				return &QueryOutcome{}, nil
			}
		},
	}
	respDualFail, err := sc.Run(context.Background(), TargetContext{ClusterName: "dual_fail", OBVersion: "4.3.5", OBMajor: 4}, map[string]string{}, rDualFail)
	if err != nil {
		t.Fatalf("dual-fail cluster_leader_dist failed: %v", err)
	}
	if respDualFail.Tables[0].Rows[0][8] != "-" || respDualFail.Tables[0].Rows[0][9] != "-" || respDualFail.Tables[0].Rows[0][10] != "-" {
		t.Fatalf("expected '-' for tenant/leader/follower counts when both units and replicas fail, got: %+v", respDualFail.Tables[0].Rows[0])
	}

	// OB 3.x path (region + __all_virtual_server_stat + gv$unit + gv$partition L/F)
	r3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			switch {
			case strings.Contains(sqlStr, "__all_zone"):
				return &QueryOutcome{ExecutedChannel: "sys_admin", ReadConsistency: "STRONG", Rows: [][]string{{"z1", "region", "reg_sh"}}}, nil
			case strings.Contains(sqlStr, "__all_server"):
				return &QueryOutcome{
					ExecutedChannel: "sys_admin", ReadConsistency: "STRONG",
					Rows: [][]string{{"z1", "10.0.1.1", "2882", "ACTIVE", "1", "64", "16", "137438953472", "34359738368"}},
				}, nil
			case strings.Contains(sqlStr, "__all_tenant"):
				return &QueryOutcome{
					ExecutedChannel: "sys_admin", ReadConsistency: "STRONG",
					Rows: [][]string{{"1002", "t_old", "1", "z1", "TENANT_STATUS_NORMAL"}},
				}, nil
			case strings.Contains(sqlStr, "gv$unit"):
				return &QueryOutcome{
					ExecutedChannel: "sys_admin", ReadConsistency: "STRONG",
					Rows: [][]string{{"1002", "z1", "10.0.1.1", "2882", "1", "4", "4", "8589934592"}},
				}, nil
			case strings.Contains(sqlStr, "gv$partition"):
				return &QueryOutcome{
					ExecutedChannel: "sys_admin", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"1002", "z1", "10.0.1.1", "2882", "1", "35"},
						{"1002", "z1", "10.0.1.1", "2882", "2", "5"},
					},
				}, nil
			default:
				t.Fatalf("unexpected OB3 SQL: %s", sqlStr)
				return nil, nil
			}
		},
	}
	resp3, err := sc.Run(context.Background(), TargetContext{ClusterName: "ob3", OBVersion: "3.2.4", OBMajor: 3}, map[string]string{}, r3)
	if err != nil {
		t.Fatalf("OB3 cluster_leader_dist failed: %v", err)
	}
	if len(resp3.Sections) != 1 || !strings.Contains(resp3.Sections[0].Body, "reg_sh / z1") || !strings.Contains(resp3.Sections[0].Body, "[L+F]") {
		t.Fatalf("expected OB3 topology grid with region and [L+F], got: %+v", resp3.Sections)
	}
	if resp3.Tables[1].Rows[0][1] != "ORACLE" || resp3.Tables[1].Rows[0][8] != "35" || resp3.Tables[1].Rows[0][9] != "5" {
		t.Fatalf("unexpected OB3 row mapping: %+v", resp3.Tables[1].Rows)
	}
}

func TestBuildClusterTopologyGridAlignment(t *testing.T) {
	cols := []topoZoneColumn{
		{
			region: "华东一区",
			zone:   "zone1",
			servers: []topoServerCard{
				{
					region: "华东一区", zone: "zone1", addr: "10.0.0.1:2882", status: "ACTIVE", isRS: true,
					hasCap: true, cpuCap: 32, cpuAssigned: 12, memCap: 128 << 30, memAssigned: 48 << 30,
					hasDataDisk: true, dataDiskCap: 1000 << 30, dataDiskInUse: 420 << 30,
					replicas: []topoTenantReplica{
						{tenantName: "very_long_business_tenant_name_01", maxCPU: 4, memBytes: 8 << 30, hasUnit: true, leaderCnt: 2, followerCnt: 0, hasReplicas: true},
					},
				},
			},
		},
		{
			region: "华东一区",
			zone:   "zone2",
			servers: []topoServerCard{
				{
					region: "华东一区", zone: "zone2", addr: "10.0.0.2:2882", status: "ACTIVE",
					hasCap: false,
					replicas: []topoTenantReplica{
						{tenantName: "t_short", maxCPU: 2, memBytes: 4 << 30, hasUnit: true, leaderCnt: 0, followerCnt: 2, hasReplicas: true},
					},
				},
			},
		},
	}
	grid := buildClusterTopologyGrid(cols, "日志流 LS", "")
	lines := strings.Split(grid, "\n")
	// All box lines (excluding trailing legend line) should have consistent width across the top/bottom borders.
	topW := lipgloss.Width(lines[0])
	botW := lipgloss.Width(lines[len(lines)-2])
	if topW != botW {
		t.Fatalf("topology grid border width mismatch: top=%d bot=%d\n%s", topW, botW, grid)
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

	// 1b. OB 4.x MySQL fallback without sys MUST use oceanbase.DBA_TAB_STATISTICS (V4.0.0+), NOT DBA_TABLES (V4.4.2+ only)
	rTopMy4 := &fakeInspectRunner{
		hasSys: false, hasTenantAdmin: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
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
			return &QueryOutcome{
				ExecutedChannel: "tenant_admin", ReadConsistency: "WEAK",
				Rows: [][]string{{"500010", "shop", "orders", "4", "4194304", "1048576", "5242880", "2097152"}},
			}, nil
		},
	}
	topMy4Resp, err := topSc.Run(context.Background(), TargetContext{
		Scope: "tenant", ClusterName: "c4", TenantName: "t_my4", CompatMode: "mysql", OBVersion: "4.3.5", OBMajor: 4,
	}, map[string]string{"top_n": "10"}, rTopMy4)
	if err != nil {
		t.Fatalf("OB4 MySQL fallback tenant_top_tables failed: %v", err)
	}
	if topMy4Resp.Tables[0].Rows[0][3] != "88,000" {
		t.Fatalf("expected NUM_ROWS from DBA_TAB_STATISTICS, got: %+v", topMy4Resp.Tables[0].Rows[0])
	}

	// 1c. OB 3.x sys channel merges index space via LEFT(table_name, 6) = '__idx_' and respects TimeoutSeconds override
	rTop3 := &fakeInspectRunner{
		hasSys: true, resolvedTID: 1002,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if !strings.Contains(sqlStr, "table_type IN (3, 5)") || !strings.Contains(sqlStr, "LEFT(t.table_name, 6) = '__idx_'") {
				t.Errorf("expected OB3 index-to-table merge SQL using LEFT(), got: %s", sqlStr)
			}
			return &QueryOutcome{
				ExecutedChannel: "sys_ro", ReadConsistency: "WEAK",
				Rows: [][]string{
					{"110001", "biz", "t_orders", "4", "50000", "4194304", "1048576", "5242880", "2097152"},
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
	// With db_name filter set, DB rollup table is omitted
	if len(top3Resp.Tables) != 1 || top3Resp.Tables[0].Rows[0][3] != "50,000" || top3Resp.Tables[0].Rows[0][5] != "1.00 MiB" {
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

	// 3. Active sessions aggregates exact total active sessions, filters out self query, and prioritizes hanging tx in SQL
	sessSc, _ := FindBuiltin("tenant_active_sessions")
	rSess := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
			if strings.Contains(sqlStr, "GROUP BY USER") {
				return &QueryOutcome{
					ExecutedChannel: "sys_ro", ReadConsistency: "STRONG",
					Rows: [][]string{
						{"app", "12", "45"},
						{"report", "3", "18"},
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
	if !strings.Contains(sessResp.Summary[0].Value, "共 15 个") {
		t.Fatalf("expected exact active session count 15 in summary, got: %+v", sessResp.Summary)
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
			if strings.Contains(sqlStr, "GROUP BY") {
				return &QueryOutcome{ExecutedChannel: "tenant_admin", ReadConsistency: "STRONG", Rows: [][]string{{"APP", "1", "120"}}}, nil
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
	if len(sessOraResp.Tables[1].Rows) != 3 || sessOraResp.Summary[1].Value != "3 个" {
		t.Fatalf("expected formatted, unparsed, and timezone-skewed Oracle long txs preserved, got summary=%+v rows=%+v", sessOraResp.Summary, sessOraResp.Tables[1].Rows)
	}
	if sessOraResp.Tables[1].Rows[2][6] != "-" {
		t.Fatalf("expected timezone-skewed tx duration to render '-', got: %+v", sessOraResp.Tables[1].Rows[2])
	}

	// 3c. Active sessions OB 3.x sys channel uses integer enums (state <> 0 OR part_trans_action = 3) for hanging tx
	rSess3 := &fakeInspectRunner{
		hasSys: true,
		handler: func(opts QueryOptions, sqlStr string) (*QueryOutcome, error) {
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
	if len(sess3Resp.Tables[1].Rows) != 1 || sess3Resp.Tables[1].Rows[0][3] != "悬挂事务" || sess3Resp.Summary[2].Value != "1 个" {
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
	// Root blocker is 9001 only (9002 is both waiter and holder) -> 1 root blocker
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

package ob

import (
	"context"
	"strings"
	"testing"
)

func TestMatchWildcard(t *testing.T) {
	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"oraauditor", "ORAAUDITOR", true},
		{"oraauditor", "ORAAUDITOR2", false},
		{"oms*", "OMS_PAY", true},
		{"oms*", "pay_oms", false},
		{"*dbmon*", "app_DBMON_01", true},
		{"*view*", "u_view", true},
		{"__*", "__recyclebin", true},
		{"a*b*c", "axxxbyyyc", true},
		{"a*b*c", "axxxbyyy", false},
	}
	for _, tc := range cases {
		if got := MatchWildcard(tc.pattern, tc.value); got != tc.want {
			t.Fatalf("MatchWildcard(%q, %q) = %v, want %v", tc.pattern, tc.value, got, tc.want)
		}
	}
}

func TestClassifyUserRoleWithPolicy_RealWorldSamples(t *testing.T) {
	policy := DefaultGovernancePolicy()

	// Must filter ORAAUDITOR in both mysql & oracle
	if ok, _ := policy.ShouldFilterUser("mysql", "ORAAUDITOR"); !ok {
		t.Fatal("expected ORAAUDITOR to be filtered in mysql mode")
	}
	if ok, _ := policy.ShouldFilterUser("oracle", "ORAAUDITOR"); !ok {
		t.Fatal("expected ORAAUDITOR to be filtered in oracle mode")
	}

	// Custom user rule also cascades into Oracle schema filtering
	customPolicy := DefaultGovernancePolicy()
	customPolicy.Filters = append(customPolicy.Filters, FilterRule{
		RuleKind: "system_user", CompatMode: "all", Pattern: "custom_sys_*", Enabled: true,
	})
	if ok, pat := customPolicy.ShouldFilterDB("oracle", "CUSTOM_SYS_MON"); !ok || pat != "custom_sys_*" {
		t.Fatalf("expected Oracle schema filter to inherit system_user rule, got ok=%v pat=%q", ok, pat)
	}
	if ok, _ := customPolicy.ShouldFilterDB("mysql", "CUSTOM_SYS_MON"); ok {
		t.Fatal("mysql DB filter must NOT inherit system_user rule")
	}

	tests := []struct {
		user string
		priv string
		want string
	}{
		{"root", "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION", "admin"},
		{"dba_adm", "GRANT ALL PRIVILEGES ON *.* TO 'dba_adm'@'%' WITH GRANT OPTION", "admin"},
		// Single-DB ALL PRIVILEGES must classify as biz, NOT admin (even when paired with USAGE ON *.*)
		{"abs", "GRANT USAGE ON *.* TO 'abs'@'%'; GRANT ALL PRIVILEGES ON `abs_db`.* TO 'abs'@'%'", "biz"},
		{"cscp", "GRANT USAGE ON *.* TO 'cscp'@'10.%'; GRANT ALL PRIVILEGES ON `cscp`.* TO 'cscp'@'10.%'", "biz"},
		// Rule-matched roles win over bare SELECT privilege
		{"dbmon", "GRANT SELECT ON *.* TO 'dbmon'@'%'", "monitor"},
		{"dlm", "GRANT SELECT, INSERT, DELETE ON `arch_db`.* TO 'dlm'@'%'", "archive"},
		{"oms", "GRANT SELECT ON *.* TO 'oms'@'%'", "sync"},
		{"u_view", "GRANT SELECT ON `app`.* TO 'u_view'@'%'", "readonly"},
		// Fallback by grant when username has no special pattern
		{"billing_rw", "GRANT SELECT, INSERT, UPDATE ON `bill`.* TO 'billing_rw'@'%'", "biz"},
		{"audit_ro_x", "GRANT SELECT ON `bill`.* TO 'audit_ro_x'@'%'", "readonly"},
	}
	for _, tc := range tests {
		got, reason := ClassifyUserRoleWithPolicy(tc.user, tc.priv, policy)
		if got != tc.want {
			t.Fatalf("ClassifyUserRoleWithPolicy(%q, %q) = (%q, %q), want %q", tc.user, tc.priv, got, reason, tc.want)
		}
	}
}

type fakeGovernanceSess struct {
	queries []string
}

func (f *fakeGovernanceSess) Ping(context.Context) error { return nil }
func (f *fakeGovernanceSess) Exec(context.Context, string) (int64, error) {
	return 0, nil
}
func (f *fakeGovernanceSess) Close() error { return nil }
func (f *fakeGovernanceSess) QueryStream(context.Context, string, func([]string, []Cell) error) error {
	return nil
}
func (f *fakeGovernanceSess) Query(_ context.Context, sqlStr string) (*QueryResult, error) {
	f.queries = append(f.queries, sqlStr)
	if strings.Contains(sqlStr, "FROM mysql.user") {
		return &QueryResult{
			Columns: []string{"User", "Host"},
			Rows: [][]Cell{
				{{Valid: true, Text: "root"}, {Valid: true, Text: "%"}},
				{{Valid: true, Text: "ORAAUDITOR"}, {Valid: true, Text: "%"}},
				{{Valid: true, Text: "abs"}, {Valid: true, Text: "10.0.%"}},
				{{Valid: true, Text: "dbmon"}, {Valid: true, Text: "%"}},
				{{Valid: true, Text: "dlm"}, {Valid: true, Text: "%"}},
				{{Valid: true, Text: "oms"}, {Valid: true, Text: "%"}},
				{{Valid: true, Text: "u_view"}, {Valid: true, Text: "%"}},
			},
		}, nil
	}
	switch {
	case strings.Contains(sqlStr, "'abs'@'10.0.%'"):
		return &QueryResult{Columns: []string{"Grant"}, Rows: [][]Cell{
			{{Valid: true, Text: "GRANT USAGE ON *.* TO 'abs'@'10.0.%'"}},
			{{Valid: true, Text: "GRANT ALL PRIVILEGES ON `abs`.* TO 'abs'@'10.0.%'"}},
		}}, nil
	case strings.Contains(sqlStr, "'dbmon'@'%'"), strings.Contains(sqlStr, "'dlm'@'%'"), strings.Contains(sqlStr, "'oms'@'%'"), strings.Contains(sqlStr, "'u_view'@'%'"):
		return &QueryResult{Columns: []string{"Grant"}, Rows: [][]Cell{
			{{Valid: true, Text: "GRANT SELECT ON *.* TO 'u'@'%'"}},
		}}, nil
	}
	return &QueryResult{}, nil
}

func TestListUsersInTenant_MultiHostAndFiltering(t *testing.T) {
	sess := &fakeGovernanceSess{}
	users, err := ListUsersInTenant(context.Background(), sess, "mysql")
	if err != nil {
		t.Fatal(err)
	}
	gotRoles := make(map[string]string)
	for _, u := range users {
		gotRoles[u.Username] = u.SuggestedRole
	}
	if _, exists := gotRoles["root"]; exists {
		t.Fatal("root should be filtered by default system_user rule")
	}
	if _, exists := gotRoles["ORAAUDITOR"]; exists {
		t.Fatal("ORAAUDITOR should be filtered by default system_user rule")
	}
	expected := map[string]string{
		"abs":    "biz",
		"dbmon":  "monitor",
		"dlm":    "archive",
		"oms":    "sync",
		"u_view": "readonly",
	}
	for k, want := range expected {
		if gotRoles[k] != want {
			t.Fatalf("user %q SuggestedRole = %q, want %q", k, gotRoles[k], want)
		}
	}
}

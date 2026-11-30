package ob

import (
	"sort"
	"strings"
)

// FilterRule defines a configurable global exclusion pattern for tenant users or databases/schemas.
type FilterRule struct {
	RuleKind   string // system_user | system_db
	CompatMode string // all | mysql | oracle
	Pattern    string
	Enabled    bool
	Remark     string
}

// RoleRule defines a username-based classification pattern applied before permission fallback.
type RoleRule struct {
	RoleType string // sync | monitor | archive | readonly | biz
	Pattern  string
	Priority int
	Enabled  bool
	Remark   string
}

// GovernancePolicy holds runtime filter and role-classification rules.
type GovernancePolicy struct {
	Filters   []FilterRule
	RoleRules []RoleRule
}

// DefaultFilterRules returns the built-in system user and system database/schema filter rules.
func DefaultFilterRules() []FilterRule {
	return []FilterRule{
		// Built-in system users across all compat modes
		{RuleKind: "system_user", CompatMode: "all", Pattern: "oraauditor", Enabled: true, Remark: "OB 内置安全审计用户"},
		{RuleKind: "system_user", CompatMode: "all", Pattern: "lbacsys", Enabled: true, Remark: "OB 内置标签安全用户"},
		{RuleKind: "system_user", CompatMode: "all", Pattern: "oceanbase", Enabled: true, Remark: "OB 内置系统管理用户"},
		{RuleKind: "system_user", CompatMode: "all", Pattern: "obproxy", Enabled: true, Remark: "OBProxy 系统探测账号"},
		{RuleKind: "system_user", CompatMode: "all", Pattern: "proxyro", Enabled: true, Remark: "OBProxy 路由只读账号"},
		{RuleKind: "system_user", CompatMode: "all", Pattern: "ocp_monitor", Enabled: true, Remark: "OCP 监控采集账号"},
		{RuleKind: "system_user", CompatMode: "all", Pattern: "__public", Enabled: true, Remark: "OB 公共隐藏用户"},

		// Built-in MySQL mode system users
		{RuleKind: "system_user", CompatMode: "mysql", Pattern: "root", Enabled: true, Remark: "MySQL 默认超级管理员（仅用于跳过重复用户扫描）"},
		{RuleKind: "system_user", CompatMode: "mysql", Pattern: "mysql.sys", Enabled: true, Remark: "MySQL 内置系统视图账号"},
		{RuleKind: "system_user", CompatMode: "mysql", Pattern: "mysql.session", Enabled: true, Remark: "MySQL 内部会话账号"},
		{RuleKind: "system_user", CompatMode: "mysql", Pattern: "mysql.infoschema", Enabled: true, Remark: "MySQL 内部元数据账号"},

		// Built-in Oracle mode system users
		{RuleKind: "system_user", CompatMode: "oracle", Pattern: "sys", Enabled: true, Remark: "Oracle 默认超级管理员（仅用于跳过重复用户扫描）"},
		{RuleKind: "system_user", CompatMode: "oracle", Pattern: "public", Enabled: true, Remark: "Oracle 公共角色/Schema"},
		{RuleKind: "system_user", CompatMode: "oracle", Pattern: "sysbackup", Enabled: true, Remark: "Oracle 备份内置账号"},
		{RuleKind: "system_user", CompatMode: "oracle", Pattern: "sysdg", Enabled: true, Remark: "Oracle DG 内置账号"},
		{RuleKind: "system_user", CompatMode: "oracle", Pattern: "syskm", Enabled: true, Remark: "Oracle 密钥管理内置账号"},
		{RuleKind: "system_user", CompatMode: "oracle", Pattern: "oradba", Enabled: true, Remark: "OB Oracle 内置运维账号"},

		// Built-in MySQL system databases
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "information_schema", Enabled: true, Remark: "MySQL 元数据系统库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "mysql", Enabled: true, Remark: "MySQL 权限系统库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "oceanbase", Enabled: true, Remark: "OceanBase 内核字典库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "performance_schema", Enabled: true, Remark: "性能监控系统库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "sys", Enabled: true, Remark: "系统诊断库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "__recyclebin", Enabled: true, Remark: "OceanBase 回收站内部库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "__public", Enabled: true, Remark: "OceanBase 公共内部库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "__all_dummy", Enabled: true, Remark: "OceanBase 虚拟内部库"},
		{RuleKind: "system_db", CompatMode: "mysql", Pattern: "test", Enabled: true, Remark: "MySQL 默认空测试库（可按需禁用放开）"},

		// Built-in Oracle system schemas
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "sys", Enabled: true, Remark: "Oracle 系统字典 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "public", Enabled: true, Remark: "Oracle 公共 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "oraauditor", Enabled: true, Remark: "OB 安全审计 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "lbacsys", Enabled: true, Remark: "OB 标签安全 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "oceanbase", Enabled: true, Remark: "OceanBase 内核 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "sysbackup", Enabled: true, Remark: "Oracle 备份 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "sysdg", Enabled: true, Remark: "Oracle DG Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "syskm", Enabled: true, Remark: "Oracle 密钥管理 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "oradba", Enabled: true, Remark: "OB Oracle 内置 Schema"},
		{RuleKind: "system_db", CompatMode: "oracle", Pattern: "__public", Enabled: true, Remark: "OceanBase 公共 Schema"},
	}
}

// DefaultRoleRules returns the built-in username wildcard classification rules ordered by priority.
func DefaultRoleRules() []RoleRule {
	return []RoleRule{
		{RoleType: "sync", Pattern: "sync*", Priority: 10, Enabled: true, Remark: "同步前缀账号"},
		{RoleType: "sync", Pattern: "*_sync", Priority: 10, Enabled: true, Remark: "同步后缀账号"},
		{RoleType: "sync", Pattern: "oms*", Priority: 10, Enabled: true, Remark: "OMS 数据同步账号"},
		{RoleType: "sync", Pattern: "*_oms", Priority: 10, Enabled: true, Remark: "OMS 后缀同步账号"},
		{RoleType: "sync", Pattern: "cdc*", Priority: 10, Enabled: true, Remark: "CDC 增量订阅账号"},
		{RoleType: "sync", Pattern: "drc*", Priority: 10, Enabled: true, Remark: "DRC 数据复制账号"},
		{RoleType: "sync", Pattern: "canal*", Priority: 10, Enabled: true, Remark: "Canal 同步账号"},

		{RoleType: "monitor", Pattern: "mon*", Priority: 20, Enabled: true, Remark: "监控前缀账号"},
		{RoleType: "monitor", Pattern: "*monitor*", Priority: 20, Enabled: true, Remark: "监控关键字账号"},
		{RoleType: "monitor", Pattern: "*dbmon*", Priority: 20, Enabled: true, Remark: "数据库监控采集账号"},
		{RoleType: "monitor", Pattern: "*_mon", Priority: 20, Enabled: true, Remark: "监控后缀账号"},

		{RoleType: "archive", Pattern: "arch*", Priority: 30, Enabled: true, Remark: "归档前缀账号"},
		{RoleType: "archive", Pattern: "*archive*", Priority: 30, Enabled: true, Remark: "归档关键字账号"},
		{RoleType: "archive", Pattern: "dlm*", Priority: 30, Enabled: true, Remark: "DLM 数据生命周期归档账号"},
		{RoleType: "archive", Pattern: "*_dlm", Priority: 30, Enabled: true, Remark: "DLM 后缀归档账号"},

		{RoleType: "readonly", Pattern: "ro*", Priority: 40, Enabled: true, Remark: "只读前缀账号"},
		{RoleType: "readonly", Pattern: "*_ro", Priority: 40, Enabled: true, Remark: "只读后缀账号"},
		{RoleType: "readonly", Pattern: "*view*", Priority: 40, Enabled: true, Remark: "视图/查询只读账号"},
		{RoleType: "readonly", Pattern: "*read*", Priority: 40, Enabled: true, Remark: "只读关键字账号"},
	}
}

// DefaultGovernancePolicy returns the built-in filter and role-classification policy.
func DefaultGovernancePolicy() GovernancePolicy {
	return GovernancePolicy{
		Filters:   DefaultFilterRules(),
		RoleRules: DefaultRoleRules(),
	}
}

// GetGovernancePolicy resolves the active GovernancePolicy from runtime provider or built-in defaults.
func GetGovernancePolicy() GovernancePolicy {
	rt := getRuntimeConfig()
	if rt.GovernanceProvider != nil {
		return rt.GovernanceProvider()
	}
	return DefaultGovernancePolicy()
}

// MatchWildcard checks whether value matches pattern (case-insensitive, '*' matches zero or more chars).
func MatchWildcard(pattern, value string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	v := strings.ToLower(strings.TrimSpace(value))
	if p == "" {
		return false
	}
	if !strings.ContainsRune(p, '*') {
		return p == v
	}

	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0
	for vi < len(v) {
		if pi < len(p) && p[pi] == v[vi] {
			pi++
			vi++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = vi
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			vi = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func normCompat(compatMode string) string {
	if IsOracleCompat(compatMode) {
		return "oracle"
	}
	return "mysql"
}

func matchCompat(ruleMode, targetMode string) bool {
	rm := strings.ToLower(strings.TrimSpace(ruleMode))
	if rm == "" || rm == "all" {
		return true
	}
	return rm == normCompat(targetMode)
}

// ShouldFilterUser reports whether username matches an enabled system_user filter rule.
func (p GovernancePolicy) ShouldFilterUser(compatMode, username string) (bool, string) {
	for _, r := range p.Filters {
		if !r.Enabled || r.RuleKind != "system_user" {
			continue
		}
		if matchCompat(r.CompatMode, compatMode) && MatchWildcard(r.Pattern, username) {
			return true, r.Pattern
		}
	}
	return false, ""
}

// ShouldFilterDB reports whether dbName matches an enabled system_db rule (and system_user rules in Oracle mode).
func (p GovernancePolicy) ShouldFilterDB(compatMode, dbName string) (bool, string) {
	isOracle := IsOracleCompat(compatMode)
	for _, r := range p.Filters {
		if !r.Enabled {
			continue
		}
		if r.RuleKind == "system_db" && matchCompat(r.CompatMode, compatMode) && MatchWildcard(r.Pattern, dbName) {
			return true, r.Pattern
		}
		if isOracle && r.RuleKind == "system_user" && matchCompat(r.CompatMode, compatMode) && MatchWildcard(r.Pattern, dbName) {
			return true, r.Pattern
		}
	}
	return false, ""
}

// MatchRoleRule matches username against enabled role classification rules ordered by priority ASC.
func (p GovernancePolicy) MatchRoleRule(username string) (roleType, pattern string, ok bool) {
	if len(p.RoleRules) == 0 {
		return "", "", false
	}
	rules := make([]RoleRule, 0, len(p.RoleRules))
	for _, r := range p.RoleRules {
		if r.Enabled && strings.TrimSpace(r.Pattern) != "" {
			rules = append(rules, r)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Priority < rules[j].Priority
	})
	for _, r := range rules {
		if MatchWildcard(r.Pattern, username) {
			return r.RoleType, r.Pattern, true
		}
	}
	return "", "", false
}

// ClassifyUserRoleWithPolicy determines the role label and decision reason for a tenant user.
// Precedence: built-in/global admin -> configurable role naming rules -> OB grant summary fallback.
func ClassifyUserRoleWithPolicy(username, privSummary string, policy GovernancePolicy) (string, string) {
	lowerName := strings.ToLower(strings.TrimSpace(username))
	if lowerName == "root" || lowerName == "sys" {
		return "admin", "builtin_super_user"
	}
	if hasGlobalAllPrivileges(privSummary) {
		return "admin", "global_all_privileges"
	}
	if role, pat, ok := policy.MatchRoleRule(username); ok {
		return role, "role_rule:" + pat
	}

	upperPriv := strings.ToUpper(privSummary)
	hasWrite := strings.Contains(upperPriv, "ALL PRIVILEGES") ||
		strings.Contains(upperPriv, "INSERT") ||
		strings.Contains(upperPriv, "UPDATE") ||
		strings.Contains(upperPriv, "DELETE") ||
		strings.Contains(upperPriv, "CREATE") ||
		strings.Contains(upperPriv, "ALTER") ||
		strings.Contains(upperPriv, "DROP")
	if hasWrite {
		return "biz", "grant_write_or_db_all"
	}
	if strings.Contains(upperPriv, "SELECT") {
		return "readonly", "grant_select_only"
	}
	return "biz", "default_biz"
}

func hasGlobalAllPrivileges(privSummary string) bool {
	if strings.TrimSpace(privSummary) == "" {
		return false
	}
	for _, rawStmt := range strings.Split(privSummary, ";") {
		norm := strings.Join(strings.Fields(strings.ToUpper(strings.ReplaceAll(rawStmt, "`", ""))), " ")
		if strings.Contains(norm, "ALL PRIVILEGES ON *.*") || strings.Contains(norm, "ALL ON *.*") {
			return true
		}
	}
	return false
}

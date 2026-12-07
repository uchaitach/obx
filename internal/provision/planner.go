package provision

import (
	"fmt"
	"regexp"
	"strings"

	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

var validIdentRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
var validCollationRe = regexp.MustCompile(`^[a-z0-9_]+$`)

var supportedCharsets = []string{"utf8mb4", "gbk", "gb18030"}

var presetCollationsByCharset = map[string][]string{
	"utf8mb4": {"utf8mb4_general_ci", "utf8mb4_bin", "utf8mb4_unicode_ci", "utf8mb4_0900_ai_ci"},
	"gbk":     {"gbk_chinese_ci", "gbk_bin"},
	"gb18030": {"gb18030_chinese_ci", "gb18030_bin"},
}

// ValidateIdentifier 校验租户名、业务库名或用户名的标识符规范。
func ValidateIdentifier(kind, val string) error {
	val = strings.TrimSpace(val)
	if !validIdentRe.MatchString(val) {
		return fmt.Errorf("%s %q 不合法（须以字母开头，仅含字母/数字/下划线且不超过 64 字符）", kind, val)
	}
	return nil
}

// SupportedCharsets 返回租户标准化创建支持的字符集列表。
func SupportedCharsets() []string {
	return append([]string(nil), supportedCharsets...)
}

// PresetCollations 返回指定字符集对应的常用 MySQL 字符序列表（首项为推荐默认）。
func PresetCollations(charset string) []string {
	cs := strings.ToLower(strings.TrimSpace(charset))
	cols := presetCollationsByCharset[cs]
	return append([]string(nil), cols...)
}

// DefaultCollation 返回指定兼容模式与字符集对应的默认字符序（Oracle 返回空字符串）。
func DefaultCollation(compatMode, charset string) string {
	if strings.EqualFold(strings.TrimSpace(compatMode), "oracle") {
		return ""
	}
	cols := PresetCollations(charset)
	if len(cols) > 0 {
		return cols[0]
	}
	return ""
}

// ValidateCharsetCollation 校验并规范化兼容模式下的字符集与字符序组合。
func ValidateCharsetCollation(compatMode, charset, collation string) (string, string, error) {
	mode := strings.ToLower(strings.TrimSpace(compatMode))
	cs := strings.ToLower(strings.TrimSpace(charset))
	if cs == "" {
		cs = "utf8mb4"
	}
	supported := false
	for _, item := range supportedCharsets {
		if cs == item {
			supported = true
			break
		}
	}
	if !supported {
		return "", "", fmt.Errorf("不支持的字符集 %q（仅支持 %s）", cs, strings.Join(supportedCharsets, ", "))
	}

	col := strings.ToLower(strings.TrimSpace(collation))
	if mode == "oracle" {
		if col != "" {
			return "", "", fmt.Errorf("Oracle 兼容模式不支持指定字符序 %q，请留空由 OCP 自动使用默认配置", collation)
		}
		return cs, "", nil
	}
	if col == "" {
		return cs, DefaultCollation(mode, cs), nil
	}
	if !validCollationRe.MatchString(col) {
		return "", "", fmt.Errorf("字符序 %q 不合法（仅支持小写字母、数字和下划线）", collation)
	}
	if !strings.HasPrefix(col, cs+"_") {
		return "", "", fmt.Errorf("字符序 %q 与字符集 %q 不匹配（须以 %s_ 开头）", col, cs, cs)
	}
	return cs, col, nil
}

// BuildPlan validates the provisioning request and generates a plaintext-free dry-run plan + SQL preview.
func BuildPlan(st *store.Store, cluster store.ClusterRecord, zones []string, req protocol.ProvisionReq) (*protocol.ProvisionPlanResp, error) {
	req.TenantName = strings.TrimSpace(req.TenantName)
	req.SystemAlias = strings.TrimSpace(req.SystemAlias)
	req.CompatMode = strings.ToLower(strings.TrimSpace(req.CompatMode))
	req.WorkloadType = strings.ToLower(strings.TrimSpace(req.WorkloadType))
	req.UnitSpecName = strings.TrimSpace(req.UnitSpecName)
	req.PrimaryZone = strings.TrimSpace(req.PrimaryZone)

	if err := ValidateIdentifier("租户名", req.TenantName); err != nil {
		return nil, err
	}
	if strings.EqualFold(req.TenantName, "sys") {
		return nil, fmt.Errorf("租户名不能为保留名称 sys")
	}
	if req.CompatMode != "mysql" && req.CompatMode != "oracle" {
		return nil, fmt.Errorf("compat_mode 必须为 mysql 或 oracle")
	}
	if req.WorkloadType == "common" {
		req.WorkloadType = ""
	}
	is44 := store.IsVersionAtLeast44(cluster.OBVersion)
	rawWorkloadForLT := req.WorkloadType
	if is44 {
		switch req.WorkloadType {
		case "oltp", "htap", "olap":
		default:
			return nil, fmt.Errorf("OB %s (>= 4.4) 租户创建必须指定 workload_type (oltp / htap / olap)", cluster.OBVersion)
		}
	} else {
		if req.WorkloadType != "" && req.WorkloadType != "oltp" && req.WorkloadType != "htap" && req.WorkloadType != "olap" {
			return nil, fmt.Errorf("workload_type %q 不合法（OB < 4.4 请留空或使用 oltp/htap/olap）", req.WorkloadType)
		}
		req.WorkloadType = ""
	}
	if req.UnitSpecName == "" {
		return nil, fmt.Errorf("unit_spec_name 必填（须从 OCP 规格列表选择）")
	}
	if req.PrimaryZone == "" {
		return nil, fmt.Errorf("primary_zone 必填")
	}
	if strings.EqualFold(req.PrimaryZone, "RANDOM") {
		return nil, fmt.Errorf("规范禁止将 primary_zone 设为 RANDOM，请按分号指定主 Zone 顺序（如 zone1;zone2）")
	}
	if strings.Contains(req.PrimaryZone, ",") {
		return nil, fmt.Errorf("primary_zone %q 不能包含逗号，Zone 之间必须使用分号分隔（如 zone1;zone2）", req.PrimaryZone)
	}
	if len(zones) == 0 {
		return nil, fmt.Errorf("集群 %s 未发现可用 Zone", cluster.ClusterName)
	}
	zoneSet := make(map[string]bool, len(zones))
	for _, z := range zones {
		zoneSet[z] = true
	}
	for _, pz := range strings.Split(req.PrimaryZone, ";") {
		pz = strings.TrimSpace(pz)
		if pz == "" || !zoneSet[pz] {
			return nil, fmt.Errorf("primary_zone 中的 %q 不在集群 %s 的 Zone 列表 (%s) 内", pz, cluster.ClusterName, strings.Join(zones, ", "))
		}
	}

	charset, collation, err := ValidateCharsetCollation(req.CompatMode, req.Charset, req.Collation)
	if err != nil {
		return nil, err
	}

	// Normalize business databases & business users
	var bizDBs []string
	if req.CompatMode == "mysql" {
		seenDB := make(map[string]bool)
		for _, db := range req.BizDatabases {
			db = strings.TrimSpace(db)
			if db == "" || seenDB[db] {
				continue
			}
			if err := ValidateIdentifier("业务库名", db); err != nil {
				return nil, err
			}
			seenDB[db] = true
			bizDBs = append(bizDBs, db)
		}
		if len(bizDBs) == 0 {
			bizDBs = []string{req.TenantName}
		}
	}

	bizUsers := make([]protocol.ProvisionBizUserSpec, 0, len(req.BizUsers))
	if len(req.BizUsers) == 0 {
		defaultUser := req.TenantName
		if req.CompatMode == "oracle" {
			defaultUser = strings.ToUpper(defaultUser)
		}
		bizUsers = append(bizUsers, protocol.ProvisionBizUserSpec{
			Username:         defaultUser,
			Databases:        append([]string(nil), bizDBs...),
			PasswordStrategy: "random",
		})
	} else {
		seenU := make(map[string]bool)
		for _, bu := range req.BizUsers {
			u := strings.TrimSpace(bu.Username)
			if u == "" {
				continue
			}
			if req.CompatMode == "oracle" {
				u = strings.ToUpper(u)
			}
			if err := ValidateIdentifier("业务用户名", u); err != nil {
				return nil, err
			}
			if seenU[strings.ToLower(u)] {
				return nil, fmt.Errorf("业务用户名 %q 重复", u)
			}
			seenU[strings.ToLower(u)] = true

			strat := strings.TrimSpace(bu.PasswordStrategy)
			if strat == "" {
				strat = "random"
			}
			var bound []string
			if req.CompatMode == "mysql" {
				if len(bu.Databases) == 0 {
					bound = append([]string(nil), bizDBs...)
				} else {
					for _, d := range bu.Databases {
						d = strings.TrimSpace(d)
						if d != "" {
							bound = append(bound, d)
						}
					}
				}
			}
			bizUsers = append(bizUsers, protocol.ProvisionBizUserSpec{
				Username:         u,
				Databases:        bound,
				PasswordStrategy: strat,
			})
		}
		if len(bizUsers) == 0 {
			return nil, fmt.Errorf("至少需要配置 1 个业务用户")
		}
	}

	// Load role templates from DB
	roleTpls, err := st.ListRoleTemplates()
	if err != nil {
		return nil, fmt.Errorf("load role templates: %w", err)
	}
	roleMap := make(map[string]protocol.RoleTemplateInfo, len(roleTpls))
	for _, rt := range roleTpls {
		roleMap[rt.RoleKey] = rt
	}
	overrideMap := make(map[string]protocol.ProvisionRoleOverride, len(req.RoleOverrides))
	for _, ov := range req.RoleOverrides {
		overrideMap[ov.RoleKey] = ov
	}

	// Match baseline profile
	var baseline *protocol.BaselineProfileInfo
	if req.SkipBaseline && strings.TrimSpace(req.BaselineName) != "" {
		return nil, fmt.Errorf("不能同时指定 baseline_name 与 skip_baseline=true")
	}
	if !req.SkipBaseline {
		if strings.TrimSpace(req.BaselineName) != "" {
			baseline, err = st.GetBaselineProfileByName(strings.TrimSpace(req.BaselineName))
			if err != nil {
				return nil, err
			}
			if baseline == nil {
				return nil, fmt.Errorf("基线模板 %q 不存在", req.BaselineName)
			}
		} else {
			baseline, err = st.MatchTenantBaseline(cluster.OBVersion, req.CompatMode, req.WorkloadType)
			if err != nil {
				return nil, err
			}
		}
	}

	ocpLoadType := ""
	if req.SkipLoadType && strings.TrimSpace(req.OCPLoadType) != "" {
		return nil, fmt.Errorf("不能同时指定 ocp_load_type 与 skip_load_type=true")
	}
	if SupportsLoadType(cluster.OBVersion) && !req.SkipLoadType {
		if strings.TrimSpace(req.OCPLoadType) != "" {
			ocpLoadType = strings.ToUpper(strings.TrimSpace(req.OCPLoadType))
		} else if baseline != nil && strings.TrimSpace(baseline.OCPLoadType) != "" {
			ocpLoadType = strings.ToUpper(strings.TrimSpace(baseline.OCPLoadType))
		} else {
			ocpLoadType = store.DefaultOCPLoadType(cluster.OBVersion, rawWorkloadForLT)
		}
	}

	// Build planned account list
	var accounts []protocol.ProvisionPlannedAccount
	var sqlPreview []string

	// 1) Admin account
	adminUser := "root"
	if req.CompatMode == "oracle" {
		adminUser = "SYS"
	}
	adminTpl := roleMap["admin"]
	adminStrat := firstNonEmpty(req.AdminPwdStrategy, adminTpl.PasswordStrategy, "random")
	adminPreset := firstNonEmpty(req.AdminPwdPreset, adminTpl.PasswordPreset, "")
	accounts = append(accounts, protocol.ProvisionPlannedAccount{
		RoleType:         "admin",
		Username:         adminUser,
		OBUserThreePart:  ob.BuildOBProxyUser(adminUser, req.TenantName, cluster.ClusterName),
		PasswordStrategy: adminStrat,
		PasswordPreset:   adminPreset,
		GrantSummary:     "租户内置超级管理员 (通过 OCP 建租户时初始化)",
	})

	// 2) Business databases (MySQL)
	if req.CompatMode == "mysql" {
		for _, dbName := range bizDBs {
			sqlPreview = append(sqlPreview, buildCreateDatabaseSQL(dbName, charset, collation)+";")
		}
	}

	// 3) Business users
	for _, bu := range bizUsers {
		grantDesc := ""
		if req.CompatMode == "mysql" {
			grantDesc = fmt.Sprintf("库 [%s] ALL PRIVILEGES + 全租户 SELECT ON *.*", strings.Join(bu.Databases, ", "))
			sqlPreview = append(sqlPreview, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '******';", bu.Username))
			for _, dbName := range bu.Databases {
				sqlPreview = append(sqlPreview, fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%';", dbName, bu.Username))
			}
			sqlPreview = append(sqlPreview, fmt.Sprintf("GRANT SELECT ON *.* TO '%s'@'%%';", bu.Username))
		} else {
			grantDesc = "CONNECT, RESOURCE, CREATE VIEW + 全租户 SELECT ANY TABLE, SELECT ANY DICTIONARY"
			sqlPreview = append(sqlPreview, fmt.Sprintf(`CREATE USER "%s" IDENTIFIED BY "******";`, bu.Username))
			sqlPreview = append(sqlPreview, buildOracleBizGrantStatements(bu.Username, true)...)
		}
		accounts = append(accounts, protocol.ProvisionPlannedAccount{
			RoleType:         "biz",
			Username:         bu.Username,
			OBUserThreePart:  ob.BuildOBProxyUser(bu.Username, req.TenantName, cluster.ClusterName),
			PasswordStrategy: bu.PasswordStrategy,
			BoundDatabases:   bu.Databases,
			GrantSummary:     grantDesc,
		})
	}

	// 4) Ops role accounts (readonly / sync / monitor / archive)
	for _, rt := range roleTpls {
		if rt.RoleKey == "admin" {
			continue
		}
		enabled := rt.EnabledDefault
		uPattern := rt.UsernamePattern
		strat := rt.PasswordStrategy
		preset := rt.PasswordPreset
		if ov, ok := overrideMap[rt.RoleKey]; ok {
			enabled = ov.Enabled
			if strings.TrimSpace(ov.Username) != "" {
				uPattern = strings.TrimSpace(ov.Username)
			}
			if strings.TrimSpace(ov.PasswordStrategy) != "" {
				strat = strings.TrimSpace(ov.PasswordStrategy)
			}
			if strings.TrimSpace(ov.PasswordPreset) != "" {
				preset = strings.TrimSpace(ov.PasswordPreset)
			}
		}
		if !enabled {
			continue
		}
		uname := strings.ReplaceAll(uPattern, "{tenant}", req.TenantName)
		if req.CompatMode == "oracle" {
			uname = strings.ToUpper(uname)
		}
		if err := ValidateIdentifier("运维账号名("+rt.RoleKey+")", uname); err != nil {
			return nil, err
		}

		stmts, summary := buildRoleAccountSQL(req.CompatMode, uname, bizDBs, rt, true)
		sqlPreview = append(sqlPreview, stmts...)

		accounts = append(accounts, protocol.ProvisionPlannedAccount{
			RoleType:         rt.RoleKey,
			Username:         uname,
			OBUserThreePart:  ob.BuildOBProxyUser(uname, req.TenantName, cluster.ClusterName),
			PasswordStrategy: strat,
			PasswordPreset:   preset,
			GrantSummary:     summary,
		})
	}

	// 5) Baseline tenant parameters & global variables
	var tenantParams, globalVars []protocol.BaselineItemInfo
	baseName := ""
	if baseline != nil {
		baseName = baseline.Name
		for _, it := range baseline.Items {
			switch it.ItemKind {
			case "tenant_param":
				tenantParams = append(tenantParams, it)
				sqlPreview = append(sqlPreview, buildParamFixSQL(req.CompatMode, it.ItemKind, it.ParamName, it.ParamValue))
			case "global_var":
				globalVars = append(globalVars, it)
				sqlPreview = append(sqlPreview, buildParamFixSQL(req.CompatMode, it.ItemKind, it.ParamName, it.ParamValue))
			}
		}
	}

	return &protocol.ProvisionPlanResp{
		ClusterName:      cluster.ClusterName,
		OBVersion:        cluster.OBVersion,
		TenantName:       req.TenantName,
		SystemAlias:      req.SystemAlias,
		CompatMode:       req.CompatMode,
		WorkloadType:     req.WorkloadType,
		UnitSpecName:     req.UnitSpecName,
		UnitCount:        1,
		Zones:            append([]string(nil), zones...),
		PrimaryZone:      req.PrimaryZone,
		Whitelist:        "%",
		Charset:          charset,
		Collation:        collation,
		OCPLoadType:      ocpLoadType,
		BaselineName:     baseName,
		BizDatabases:     bizDBs,
		Accounts:         accounts,
		TenantParams:     tenantParams,
		GlobalVars:       globalVars,
		DryRunSQLPreview: sqlPreview,
	}, nil
}

func buildRoleAccountSQL(compatMode, username string, bizDBs []string, rt protocol.RoleTemplateInfo, masked bool) ([]string, string) {
	pwdDisplay := "******"
	var stmts []string
	var parts []string

	if compatMode == "mysql" {
		stmts = append(stmts, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s';", username, pwdDisplay))
		if len(rt.MySQLSpec.GlobalPrivileges) > 0 {
			privs := strings.Join(rt.MySQLSpec.GlobalPrivileges, ", ")
			stmts = append(stmts, fmt.Sprintf("GRANT %s ON *.* TO '%s'@'%%';", privs, username))
			parts = append(parts, fmt.Sprintf("%s ON *.*", privs))
		}
		if len(rt.MySQLSpec.DBPrivileges) > 0 {
			privs := strings.Join(rt.MySQLSpec.DBPrivileges, ", ")
			for _, db := range bizDBs {
				stmts = append(stmts, fmt.Sprintf("GRANT %s ON `%s`.* TO '%s'@'%%';", privs, db, username))
			}
			parts = append(parts, fmt.Sprintf("%s ON [%s]", privs, strings.Join(bizDBs, ",")))
		}
		for _, eg := range rt.MySQLSpec.ExtraGrants {
			g := strings.ReplaceAll(eg, "{user}", username)
			if !strings.HasSuffix(strings.TrimSpace(g), ";") {
				g += ";"
			}
			stmts = append(stmts, g)
		}
	} else {
		stmts = append(stmts, fmt.Sprintf(`CREATE USER "%s" IDENTIFIED BY "%s";`, username, pwdDisplay))
		stmts = append(stmts, buildOracleRoleGrantStatements(username, rt.OracleSpec, true)...)
		roles, privs := splitOracleRolesAndPrivileges(rt.OracleSpec.SystemPrivileges)
		if len(roles) > 0 {
			parts = append(parts, strings.Join(roles, ", "))
		}
		if len(privs) > 0 {
			parts = append(parts, strings.Join(privs, ", "))
		}
	}

	_ = masked
	summary := strings.Join(parts, " + ")
	if summary == "" {
		summary = rt.Description
	}
	return stmts, summary
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func escapeSQLQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func buildCreateDatabaseSQL(dbName, charset, collation string) string {
	if collation != "" {
		return fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` DEFAULT CHARACTER SET %s COLLATE %s", dbName, charset, collation)
	}
	return fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` DEFAULT CHARACTER SET %s", dbName, charset)
}

func buildOracleBizGrantStatements(username string, withSemicolon bool) []string {
	suffix := ""
	if withSemicolon {
		suffix = ";"
	}
	return []string{
		fmt.Sprintf(`GRANT CONNECT, RESOURCE TO "%s"%s`, username, suffix),
		fmt.Sprintf(`GRANT CREATE VIEW TO "%s"%s`, username, suffix),
		fmt.Sprintf(`GRANT SELECT ANY TABLE, SELECT ANY DICTIONARY TO "%s"%s`, username, suffix),
	}
}

// splitOracleRolesAndPrivileges separates Oracle built-in roles (CONNECT/RESOURCE/DBA) from system privileges.
func splitOracleRolesAndPrivileges(items []string) (roles, privs []string) {
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		switch strings.ToUpper(item) {
		case "CONNECT", "RESOURCE", "DBA":
			roles = append(roles, strings.ToUpper(item))
		default:
			privs = append(privs, item)
		}
	}
	return roles, privs
}

func buildOracleRoleGrantStatements(username string, spec protocol.RoleDialectSpec, withSemicolon bool) []string {
	roles, privs := splitOracleRolesAndPrivileges(spec.SystemPrivileges)
	suffix := ""
	if withSemicolon {
		suffix = ";"
	}
	var stmts []string
	if len(roles) > 0 {
		stmts = append(stmts, fmt.Sprintf(`GRANT %s TO "%s"%s`, strings.Join(roles, ", "), username, suffix))
	}
	if len(privs) > 0 {
		stmts = append(stmts, fmt.Sprintf(`GRANT %s TO "%s"%s`, strings.Join(privs, ", "), username, suffix))
	}
	for _, eg := range spec.ExtraGrants {
		g := strings.TrimSuffix(strings.TrimSpace(strings.ReplaceAll(eg, "{user}", username)), ";")
		if g == "" {
			continue
		}
		stmts = append(stmts, g+suffix)
	}
	return stmts
}

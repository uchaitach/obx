package inspect

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"obtool/internal/protocol"
)

const (
	DefaultTimeoutSeconds = 30
	StorageTimeoutSeconds = 60
	MinTimeoutSeconds     = 1
	MaxTimeoutSeconds     = 120

	DefaultMaxRows = 500
	MinMaxRows     = 1
	MaxMaxRows     = 2000
)

var (
	scenarioKeyRe      = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
	paramNameRe        = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	placeholderRe      = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_]+)\s*\}\}`)
	forbiddenHintToken = regexp.MustCompile(`(?i)\b(PARALLEL|USE_PX|PQ_DISTRIBUTE|ENABLE_PARALLEL_DML)\b`)

	// System context placeholders available to custom SQL variants.
	systemPlaceholders = map[string]string{
		"cluster_name": "string",
		"tenant_name":  "string",
		"tenant_id":    "int",
		"compat_mode":  "string",
		"ob_version":   "string",
	}

	// Forbidden standalone keywords anywhere outside string literals/identifiers in a read-only SQL.
	forbiddenReadOnlyKeywords = map[string]bool{
		"INSERT":     true,
		"UPDATE":     true,
		"DELETE":     true,
		"MERGE":      true,
		"UPSERT":     true,
		"CREATE":     true,
		"ALTER":      true,
		"DROP":       true,
		"TRUNCATE":   true,
		"RENAME":     true,
		"GRANT":      true,
		"REVOKE":     true,
		"COMMIT":     true,
		"ROLLBACK":   true,
		"SAVEPOINT":  true,
		"LOCK":       true,
		"UNLOCK":     true,
		"CALL":       true,
		"EXEC":       true,
		"EXECUTE":    true,
		"PREPARE":    true,
		"DEALLOCATE": true,
		"SET":        true,
		"KILL":       true,
		"FLUSH":      true,
		"RESET":      true,
		"PURGE":      true,
		"LOAD":       true,
		"OUTFILE":    true,
		"DUMPFILE":   true,
		"HANDLER":    true,
		"BEGIN":      true,
		"DECLARE":    true,
		"DO":         true,
		"SHUTDOWN":   true,
		"INSTALL":    true,
		"UNINSTALL":  true,
		"INTO":       true,
	}
)

type sqlToken struct {
	kind  string // "word", "semi", "other"
	upper string
}

// ValidateReadOnlySQL enforces strict single-statement read-only SQL safety using a lexical scanner.
// Returns the trimmed SQL with any trailing semicolon removed.
func ValidateReadOnlySQL(sqlStr string) (string, error) {
	trimmed := strings.TrimSpace(sqlStr)
	if trimmed == "" {
		return "", fmt.Errorf("SQL 语句不能为空")
	}

	tokens, cleaned, err := scanSQLTokens(trimmed)
	if err != nil {
		return "", err
	}
	if len(tokens) == 0 {
		return "", fmt.Errorf("SQL 语句不能为空")
	}

	// Reject multi-statement SQL: semicolon is only permitted as the final token.
	for i, tok := range tokens {
		if tok.kind == "semi" {
			if i != len(tokens)-1 {
				return "", fmt.Errorf("只读巡检仅允许单条 SQL 语句，禁止使用分号拼接多条语句")
			}
		}
	}

	// First non-comment token must be an allowed read-only statement starter.
	first := tokens[0]
	if first.kind != "word" {
		return "", fmt.Errorf("只读 SQL 必须以 SELECT / WITH / SHOW / DESC / DESCRIBE 开头")
	}
	switch first.upper {
	case "SELECT", "WITH", "SHOW", "DESC", "DESCRIBE":
	default:
		return "", fmt.Errorf("禁止执行非只读语句 %q（仅允许 SELECT / WITH / SHOW / DESC / DESCRIBE）", first.upper)
	}

	// Scan all tokens for forbidden keywords and dangerous clauses.
	for i, tok := range tokens {
		if tok.kind != "word" {
			continue
		}
		if forbiddenReadOnlyKeywords[tok.upper] {
			return "", fmt.Errorf("只读校验拦截到禁止关键字 %q", tok.upper)
		}
		if i+1 < len(tokens) && tokens[i+1].kind == "word" {
			next := tokens[i+1].upper
			if tok.upper == "FOR" && (next == "UPDATE" || next == "SHARE" || next == "NO") {
				return "", fmt.Errorf("只读校验拦截到加锁子句 FOR %s", next)
			}
			if tok.upper == "START" && next == "TRANSACTION" {
				return "", fmt.Errorf("只读校验拦截到事务控制语句 START TRANSACTION")
			}
		}
	}

	return cleaned, nil
}

// scanSQLTokens tokenizes SQL while respecting ANSI single/double/backtick quotes and SQL comments.
// It rejects cross-dialect lexical ambiguities (\', \", Oracle q'/nq' alternative quotes, '#' outside
// quotes, '--' comments without whitespace, /*! ... */ conditional comments, bare '\' and control chars)
// and normalizes output to a single comment-free line (preserving only safe optimizer hints /*+ ... */).
func scanSQLTokens(s string) ([]sqlToken, string, error) {
	var tokens []sqlToken
	var cleanedBuf strings.Builder
	cleanedBuf.Grow(len(s))
	n := len(s)
	lastWasSpace := false
	writeSpace := func() {
		if !lastWasSpace && cleanedBuf.Len() > 0 {
			cleanedBuf.WriteByte(' ')
			lastWasSpace = true
		}
	}

	for i := 0; i < n; {
		ch := s[i]
		// Whitespace (including \v = 0x0B): fold all whitespace outside quotes into a single ASCII space.
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v' {
			writeSpace()
			i++
			continue
		}
		// Reject other control characters outside quotes.
		if ch < 0x20 || ch == 0x7f {
			return nil, "", fmt.Errorf("只读校验拦截到非法控制字符 0x%02x", ch)
		}
		// Line comment: -- (must be followed by whitespace or EOF to avoid MySQL '--1' vs Oracle comment ambiguity)
		if ch == '-' && i+1 < n && s[i+1] == '-' {
			if i+2 < n {
				next := s[i+2]
				if next != ' ' && next != '\t' && next != '\n' && next != '\r' && next != '\f' && next != '\v' {
					return nil, "", fmt.Errorf("只读校验禁止无空白分隔的 -- 注释（防跨方言解析歧义）")
				}
			}
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			writeSpace()
			continue
		}
		// Block comment: /* ... */
		if ch == '/' && i+1 < n && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return nil, "", fmt.Errorf("SQL 存在未闭合的块注释 /*")
			}
			body := s[i+2 : i+2+end]
			// Reject MySQL conditional execution comments /*! ... */
			if strings.HasPrefix(body, "!") {
				return nil, "", fmt.Errorf("只读校验禁止使用 MySQL 条件执行注释 /*! ... */")
			}
			// Preserve only safe optimizer hints /*+ ... */ (must not contain nested /*, ;, quotes, \, newlines, or parallel hints)
			if strings.HasPrefix(body, "+") {
				if strings.Contains(body, "/*") || strings.ContainsAny(body, ";'\"\\\r\n\x00") {
					return nil, "", fmt.Errorf("优化器 Hint /*+ ... */ 包含非法字符")
				}
				if m := forbiddenHintToken.FindString(body[1:]); m != "" {
					return nil, "", fmt.Errorf("只读巡检禁止使用并行执行 Hint %q（防止高并发查询冲击生产环境）", strings.ToUpper(m))
				}
				cleanedBuf.WriteString(s[i : i+2+end+2])
				lastWasSpace = false
			} else {
				// Strip plain block comments completely so no hidden text reaches the DB engine.
				writeSpace()
			}
			i = i + 2 + end + 2
			continue
		}
		// Single-quoted string literal (ANSI '' escape only; reject \' cross-dialect ambiguity and raw newlines)
		if ch == '\'' {
			start := i
			i++
			closed := false
			for i < n {
				if s[i] == '\n' || s[i] == '\r' || s[i] == 0 {
					return nil, "", fmt.Errorf("只读校验禁止在字符串字面量内包含原始换行或空字节")
				}
				if s[i] == '\\' && i+1 < n && s[i+1] == '\'' {
					return nil, "", fmt.Errorf("单引号字符串内禁止使用反斜杠转义 \\'（请使用标准 SQL 双写单引号 ''）")
				}
				if s[i] == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, "", fmt.Errorf("SQL 存在未闭合的单引号字符串")
			}
			tokens = append(tokens, sqlToken{kind: "other"})
			cleanedBuf.WriteString(s[start:i])
			lastWasSpace = false
			continue
		}
		// Double-quoted or backtick-quoted identifier/literal (reject \" in double quotes and raw newlines)
		if ch == '"' || ch == '`' {
			start := i
			quote := ch
			i++
			closed := false
			for i < n {
				if s[i] == '\n' || s[i] == '\r' || s[i] == 0 {
					return nil, "", fmt.Errorf("只读校验禁止在引号字面量内包含原始换行或空字节")
				}
				if quote == '"' && s[i] == '\\' && i+1 < n && s[i+1] == '"' {
					return nil, "", fmt.Errorf("双引号内禁止使用反斜杠转义 \\\"（防 MySQL 默认模式词法歧义）")
				}
				if s[i] == quote {
					if i+1 < n && s[i+1] == quote {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, "", fmt.Errorf("SQL 存在未闭合的标识符引号 %c", quote)
			}
			tokens = append(tokens, sqlToken{kind: "other"})
			cleanedBuf.WriteString(s[start:i])
			lastWasSpace = false
			continue
		}
		// Semicolon
		if ch == ';' {
			tokens = append(tokens, sqlToken{kind: "semi"})
			cleanedBuf.WriteByte(';')
			lastWasSpace = false
			i++
			continue
		}
		// Reject '#' and bare '\' outside quotes (prevent MySQL/Oracle comment & obclient command escapes)
		if ch == '#' {
			return nil, "", fmt.Errorf("只读校验禁止在引号外使用 # 符号（防 MySQL 注释与 Oracle 标识符跨方言歧义）")
		}
		if ch == '\\' {
			return nil, "", fmt.Errorf("只读校验禁止在引号外使用反斜杠 \\（防客户端命令逃逸）")
		}
		// Identifier / keyword word
		if isWordStart(ch) {
			start := i
			i++
			for i < n && isWordPart(s[i]) {
				i++
			}
			upper := strings.ToUpper(s[start:i])
			// Reject Oracle alternative quoting syntax q'...' / Q'...' / nq'...' / NQ'...'
			if (upper == "Q" || upper == "NQ") && i < n && s[i] == '\'' {
				return nil, "", fmt.Errorf("只读校验禁止使用 Oracle 替代引号语法 %s'...'（请使用标准 SQL 单引号）", s[start:i])
			}
			tokens = append(tokens, sqlToken{
				kind:  "word",
				upper: upper,
			})
			cleanedBuf.WriteString(s[start:i])
			lastWasSpace = false
			continue
		}
		// Other punctuation / operator
		tokens = append(tokens, sqlToken{kind: "other"})
		cleanedBuf.WriteByte(ch)
		lastWasSpace = false
		i++
	}

	cleaned := strings.TrimSpace(cleanedBuf.String())
	cleaned = strings.TrimSpace(strings.TrimSuffix(cleaned, ";"))
	return tokens, cleaned, nil
}

func isWordStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isWordPart(b byte) bool {
	return isWordStart(b) || (b >= '0' && b <= '9') || b == '$'
}

// ValidateScenarioKey checks that a scenario key is a clean lowercase slug.
func ValidateScenarioKey(key string) error {
	if !scenarioKeyRe.MatchString(strings.TrimSpace(key)) {
		return fmt.Errorf("场景标识 %q 不合法（须以小写字母开头，仅含小写字母/数字/下划线/短横线，长度 2-64）", key)
	}
	return nil
}

// NormalizeAllowedRoles validates role names and guarantees admin is always included.
func NormalizeAllowedRoles(roles []string, defaultRoles []string) ([]string, error) {
	if len(roles) == 0 {
		roles = defaultRoles
	}
	has := map[string]bool{"admin": true}
	for _, r := range roles {
		norm := strings.ToLower(strings.TrimSpace(r))
		if norm == "" {
			continue
		}
		switch norm {
		case "admin", "operator", "viewer":
			has[norm] = true
		default:
			return nil, fmt.Errorf("不支持的授权角色 %q（仅支持 admin / operator / viewer）", r)
		}
	}
	var out []string
	for _, canonical := range []string{"admin", "operator", "viewer"} {
		if has[canonical] {
			out = append(out, canonical)
		}
	}
	return out, nil
}

// RoleAllowed checks whether role is present in allowedRoles.
func RoleAllowed(role string, allowedRoles []string) bool {
	norm := strings.ToLower(strings.TrimSpace(role))
	if norm == "admin" {
		return true
	}
	for _, r := range allowedRoles {
		if strings.EqualFold(strings.TrimSpace(r), norm) {
			return true
		}
	}
	return false
}

// ValidateSafeParamString rejects any characters that could break SQL string/identifier boundaries.
func ValidateSafeParamString(name, val string) error {
	if len(val) > 128 {
		return fmt.Errorf("参数 %s 长度不能超过 128 字符", name)
	}
	if strings.Contains(val, "--") || strings.Contains(val, "/*") || strings.Contains(val, "*/") {
		return fmt.Errorf("参数 %s 包含非法注释序列", name)
	}
	for _, r := range val {
		if unicode.IsControl(r) {
			return fmt.Errorf("参数 %s 包含非法控制字符", name)
		}
		switch r {
		case '\'', '"', '`', ';', '\\':
			return fmt.Errorf("参数 %s 禁止包含引号、分号或反斜杠字符", name)
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) ||
			r == '_' || r == '-' || r == '.' || r == '$' || r == '%' || r == ':' {
			continue
		}
		return fmt.Errorf("参数 %s 包含非法字符 %q", name, r)
	}
	return nil
}

// ValidateAndResolveParams validates user-supplied parameters against specs and fills defaults.
func ValidateAndResolveParams(specs []protocol.InspectParamSpec, provided map[string]string) (map[string]string, error) {
	resolved := make(map[string]string, len(specs))
	specByName := make(map[string]protocol.InspectParamSpec, len(specs))
	for _, sp := range specs {
		specByName[sp.Name] = sp
	}
	for k := range provided {
		if _, ok := specByName[k]; !ok {
			return nil, fmt.Errorf("未知查询参数 %q", k)
		}
	}

	for _, sp := range specs {
		raw := strings.TrimSpace(provided[sp.Name])
		if raw == "" {
			raw = strings.TrimSpace(sp.Default)
		}
		if raw == "" {
			if sp.Required {
				return nil, fmt.Errorf("缺少必填参数 %s（%s）", sp.Name, sp.Label)
			}
			resolved[sp.Name] = ""
			continue
		}
		switch sp.Type {
		case "int":
			v, err := strconv.Atoi(raw)
			if err != nil {
				return nil, fmt.Errorf("参数 %s 必须为整数（收到 %q）", sp.Name, raw)
			}
			if sp.Min != 0 || sp.Max != 0 {
				if v < sp.Min {
					return nil, fmt.Errorf("参数 %s 不能小于 %d", sp.Name, sp.Min)
				}
				if sp.Max > 0 && v > sp.Max {
					return nil, fmt.Errorf("参数 %s 不能大于 %d", sp.Name, sp.Max)
				}
			}
			if len(sp.Options) > 0 && !sp.AllowCustom {
				canonical := strconv.Itoa(v)
				matched := false
				allowed := make([]string, 0, len(sp.Options))
				for _, opt := range sp.Options {
					allowed = append(allowed, opt.Value)
					if opt.Value == canonical {
						matched = true
					}
				}
				if !matched {
					return nil, fmt.Errorf("参数 %s 值 %q 非法，仅支持 %s", sp.Name, raw, strings.Join(allowed, " / "))
				}
			}
			resolved[sp.Name] = strconv.Itoa(v)
		case "string":
			if err := ValidateSafeParamString(sp.Name, raw); err != nil {
				return nil, err
			}
			if len(sp.Options) > 0 && !sp.AllowCustom {
				matched := ""
				allowed := make([]string, 0, len(sp.Options))
				for _, opt := range sp.Options {
					allowed = append(allowed, opt.Value)
					if strings.EqualFold(opt.Value, raw) {
						matched = opt.Value
					}
				}
				if matched == "" {
					return nil, fmt.Errorf("参数 %s 值 %q 非法，仅支持 %s", sp.Name, raw, strings.Join(allowed, " / "))
				}
				raw = matched
			}
			resolved[sp.Name] = raw
		default:
			return nil, fmt.Errorf("不支持的参数类型 %q", sp.Type)
		}
	}
	return resolved, nil
}

// RenderTemplateSQL replaces declared {{placeholder}} tokens with validated values and re-validates read-only safety.
func RenderTemplateSQL(sqlTpl string, target TargetContext, specs []protocol.InspectParamSpec, resolvedParams map[string]string) (string, error) {
	values := map[string]string{
		"cluster_name": target.ClusterName,
		"tenant_name":  target.TenantName,
		"tenant_id":    strconv.FormatInt(target.OBTenantID, 10),
		"compat_mode":  target.CompatMode,
		"ob_version":   target.OBVersion,
	}
	for _, ctxKey := range []string{"cluster_name", "tenant_name", "compat_mode", "ob_version"} {
		if values[ctxKey] != "" {
			if err := ValidateSafeParamString(ctxKey, values[ctxKey]); err != nil {
				return "", err
			}
		}
	}
	for _, sp := range specs {
		values[sp.Name] = resolvedParams[sp.Name]
	}

	var missingErr error
	rendered := placeholderRe.ReplaceAllStringFunc(sqlTpl, func(match string) string {
		if missingErr != nil {
			return match
		}
		sub := placeholderRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		key := sub[1]
		val, ok := values[key]
		if !ok {
			missingErr = fmt.Errorf("SQL 模板包含未声明的占位符 {{%s}}", key)
			return match
		}
		if key == "tenant_id" && target.Scope == "tenant" && target.OBTenantID <= 0 {
			missingErr = fmt.Errorf("未能解析目标租户的 OceanBase 租户编号 (tenant_id)，无法渲染 {{tenant_id}}")
			return match
		}
		return val
	})
	if missingErr != nil {
		return "", missingErr
	}
	return ValidateReadOnlySQL(rendered)
}

// MatchOBVersionRange checks whether obVersion matches a comma-separated range expression (*, 4.x, 3.x, 4.2, 4.2.5)
// and returns (matched, specificityScore). Higher specificity wins when selecting variants.
func MatchOBVersionRange(obVersion, rangeExpr string) (bool, int) {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(obVersion)), "v")
	expr := strings.TrimSpace(rangeExpr)
	if expr == "" || expr == "*" {
		return true, 1
	}
	if v == "" {
		return false, 0
	}
	vMajor := strings.Split(v, ".")[0]
	best := 0
	for _, rawPart := range strings.Split(expr, ",") {
		p := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rawPart)), "v")
		if p == "" {
			continue
		}
		if p == "*" {
			if best < 1 {
				best = 1
			}
			continue
		}
		if strings.HasSuffix(p, ".x") || strings.HasSuffix(p, ".*") {
			prefix := strings.TrimSuffix(strings.TrimSuffix(p, ".x"), ".*")
			if strings.HasPrefix(v, prefix+".") || vMajor == prefix {
				score := 10 + len(prefix)
				if score > best {
					best = score
				}
			}
			continue
		}
		if v == p || strings.HasPrefix(v, p+".") {
			score := 20 + len(p)
			if score > best {
				best = score
			}
		}
	}
	return best > 0, best
}

// ValidateCustomScenario validates and normalizes an admin custom scenario upsert request.
func ValidateCustomScenario(req protocol.InspectUpsertScenarioReq, isBuiltinKey func(string) bool) (protocol.InspectUpsertScenarioReq, error) {
	req.Key = strings.TrimSpace(req.Key)
	if err := ValidateScenarioKey(req.Key); err != nil {
		return req, err
	}
	if isBuiltinKey != nil && isBuiltinKey(req.Key) {
		return req, fmt.Errorf("场景标识 %q 为内置场景保留标识，请使用其他标识", req.Key)
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return req, fmt.Errorf("场景名称不能为空")
	}
	req.Scope = strings.ToLower(strings.TrimSpace(req.Scope))
	if req.Scope != "cluster" && req.Scope != "tenant" {
		return req, fmt.Errorf("场景作用域必须为 cluster 或 tenant")
	}
	req.Category = strings.TrimSpace(req.Category)
	if req.Category == "" {
		req.Category = "自定义"
	}
	req.Description = strings.TrimSpace(req.Description)

	req.Channel = strings.ToLower(strings.TrimSpace(req.Channel))
	if req.Channel == "" {
		if req.Scope == "cluster" {
			req.Channel = "sys"
		} else {
			req.Channel = "tenant_admin"
		}
	}
	switch req.Channel {
	case "sys", "tenant_admin", "tenant_ro":
	default:
		return req, fmt.Errorf("执行通道必须为 sys / tenant_admin / tenant_ro")
	}
	if req.Scope == "cluster" && req.Channel != "sys" {
		return req, fmt.Errorf("集群级场景仅支持使用 sys 执行通道")
	}

	req.Consistency = strings.ToLower(strings.TrimSpace(req.Consistency))
	if req.Consistency == "" {
		req.Consistency = "auto"
	}
	switch req.Consistency {
	case "strong", "weak", "auto":
	default:
		return req, fmt.Errorf("读写一致性策略必须为 strong / weak / auto")
	}

	if req.TimeoutSeconds == 0 {
		req.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if req.TimeoutSeconds < MinTimeoutSeconds || req.TimeoutSeconds > MaxTimeoutSeconds {
		return req, fmt.Errorf("查询超时须在 %d~%d 秒之间", MinTimeoutSeconds, MaxTimeoutSeconds)
	}
	if req.MaxRows == 0 {
		req.MaxRows = DefaultMaxRows
	}
	if req.MaxRows < MinMaxRows || req.MaxRows > MaxMaxRows {
		return req, fmt.Errorf("返回行数上限须在 %d~%d 之间", MinMaxRows, MaxMaxRows)
	}

	defaultRoles := []string{"admin"}
	if req.Scope == "tenant" {
		defaultRoles = []string{"admin", "operator", "viewer"}
	}
	roles, err := NormalizeAllowedRoles(req.AllowedRoles, defaultRoles)
	if err != nil {
		return req, err
	}
	req.AllowedRoles = roles

	seenParams := make(map[string]bool, len(req.Params))
	dummyParams := make(map[string]string, len(req.Params))
	for i := range req.Params {
		p := &req.Params[i]
		p.Name = strings.TrimSpace(p.Name)
		if !paramNameRe.MatchString(p.Name) {
			return req, fmt.Errorf("参数名 %q 不合法（须以小写字母开头，仅含小写字母/数字/下划线）", p.Name)
		}
		if _, reserved := systemPlaceholders[p.Name]; reserved {
			return req, fmt.Errorf("参数名 %q 与系统内置上下文变量冲突", p.Name)
		}
		if seenParams[p.Name] {
			return req, fmt.Errorf("参数名 %q 重复", p.Name)
		}
		seenParams[p.Name] = true
		p.Type = strings.ToLower(strings.TrimSpace(p.Type))
		if p.Type != "int" && p.Type != "string" {
			return req, fmt.Errorf("参数 %s 类型必须为 int 或 string", p.Name)
		}
		if strings.TrimSpace(p.Label) == "" {
			p.Label = p.Name
		}
		if p.Type == "int" {
			if p.Max > 0 && p.Min > p.Max {
				return req, fmt.Errorf("整数参数 %s 的最小值 %d 不能大于最大值 %d", p.Name, p.Min, p.Max)
			}
			if p.Default != "" {
				dv, err := strconv.Atoi(strings.TrimSpace(p.Default))
				if err != nil {
					return req, fmt.Errorf("整数参数 %s 的默认值 %q 非法", p.Name, p.Default)
				}
				if (p.Min != 0 || p.Max != 0) && dv < p.Min {
					return req, fmt.Errorf("整数参数 %s 的默认值 %d 不能小于最小值 %d", p.Name, dv, p.Min)
				}
				if p.Max > 0 && dv > p.Max {
					return req, fmt.Errorf("整数参数 %s 的默认值 %d 不能大于最大值 %d", p.Name, dv, p.Max)
				}
			}
			if p.Min > 0 {
				dummyParams[p.Name] = strconv.Itoa(p.Min)
			} else {
				dummyParams[p.Name] = "10"
			}
		} else {
			if p.Default != "" {
				if err := ValidateSafeParamString(p.Name, p.Default); err != nil {
					return req, err
				}
			}
			dummyParams[p.Name] = "sample"
		}
	}

	if len(req.Variants) == 0 {
		return req, fmt.Errorf("自定义场景至少需要配置 1 条只读 SQL 变体")
	}
	dummyTarget := TargetContext{
		Scope:       req.Scope,
		ClusterName: "ob_cluster",
		TenantName:  "t_sample",
		OBTenantID:  1002,
		CompatMode:  "mysql",
		OBVersion:   "4.2.5",
		OBMajor:     4,
	}
	for i := range req.Variants {
		v := &req.Variants[i]
		v.Title = strings.TrimSpace(v.Title)
		v.OBVersionRange = strings.TrimSpace(v.OBVersionRange)
		if v.OBVersionRange == "" {
			v.OBVersionRange = "*"
		}
		v.CompatMode = strings.ToLower(strings.TrimSpace(v.CompatMode))
		if v.CompatMode == "" {
			v.CompatMode = "all"
		}
		if v.CompatMode != "all" && v.CompatMode != "mysql" && v.CompatMode != "oracle" {
			return req, fmt.Errorf("第 %d 条 SQL 变体的兼容模式必须为 all / mysql / oracle", i+1)
		}
		v.Channel = strings.ToLower(strings.TrimSpace(v.Channel))
		if v.Channel != "" {
			if v.Channel != "sys" && v.Channel != "tenant_admin" && v.Channel != "tenant_ro" {
				return req, fmt.Errorf("第 %d 条 SQL 变体的执行通道非法: %q", i+1, v.Channel)
			}
			if req.Scope == "cluster" && v.Channel != "sys" {
				return req, fmt.Errorf("集群级场景第 %d 条变体仅允许使用 sys 通道", i+1)
			}
		}
		v.SQL = strings.TrimSpace(v.SQL)
		if _, err := RenderTemplateSQL(v.SQL, dummyTarget, req.Params, dummyParams); err != nil {
			return req, fmt.Errorf("第 %d 条 SQL 变体校验失败: %w", i+1, err)
		}
	}
	return req, nil
}

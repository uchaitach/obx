package inspect

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"obtool/internal/protocol"
	"obtool/internal/store"
)

// TargetContext carries normalized execution target metadata into builtin and custom scenarios.
type TargetContext struct {
	Env            string // prod | test
	Role           string // admin | operator | viewer
	OSUser         string
	Scope          string // cluster | tenant
	ClusterName    string
	OBVersion      string
	OBMajor        int
	TenantName     string
	OBTenantID     int64
	CompatMode     string // mysql | oracle (empty for cluster scope)
	TimeoutSeconds int    // optional per-run timeout override (1..MaxTimeoutSeconds); 0 uses scenario default
}

// ResolveQueryTimeout returns the effective timeout in seconds for a scenario query,
// honoring any per-run override while enforcing [MinTimeoutSeconds, MaxTimeoutSeconds].
func ResolveQueryTimeout(target TargetContext, scenarioDefault int) int {
	sec := target.TimeoutSeconds
	if sec <= 0 {
		sec = scenarioDefault
	}
	if sec <= 0 {
		sec = DefaultTimeoutSeconds
	}
	if sec < MinTimeoutSeconds {
		sec = MinTimeoutSeconds
	}
	if sec > MaxTimeoutSeconds {
		sec = MaxTimeoutSeconds
	}
	return sec
}

// QueryOptions controls how a single read-only SQL statement is executed by the daemon runner.
type QueryOptions struct {
	Channel     string // sys | tenant_admin | tenant_ro
	Consistency string // strong | weak | auto
	TimeoutSec  int
	MaxRows     int
	Op          string
}

// QueryOutcome holds bounded tabular rows and metadata returned by Runner.Query.
type QueryOutcome struct {
	Columns         []string
	Rows            [][]string
	Truncated       bool
	ExecutedChannel string // sys_ro | sys_admin | tenant_admin | tenant_ro
	ReadConsistency string // STRONG | WEAK
}

// Runner abstracts secure credential resolution and read-only SQL execution in obxd.
type Runner interface {
	Query(ctx context.Context, opts QueryOptions, sqlStr string) (*QueryOutcome, error)
	HasSysCred() bool
	HasTenantAdminCred() bool
	ResolveTenantID(ctx context.Context) (int64, error)
}

// BuiltinScenario registers a code-backed deep inspect scenario with multi-query aggregation.
type BuiltinScenario struct {
	Key            string
	Name           string
	Scope          string // cluster | tenant
	Category       string
	Description    string
	Channel        string // sys | tenant_admin | tenant_ro
	Consistency    string // strong | weak | auto
	TimeoutSeconds int
	MaxRows        int
	DefaultRoles   []string
	Params         []protocol.InspectParamSpec
	PreviewSQL     func(target TargetContext) []protocol.InspectSQLPreviewItem
	Run            func(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error)
}

// ToInfo converts a builtin scenario + optional override into a protocol.InspectScenarioInfo.
func (b BuiltinScenario) ToInfo(ov *store.InspectBuiltinOverride) protocol.InspectScenarioInfo {
	enabled := true
	roles := append([]string(nil), b.DefaultRoles...)
	updatedAt := ""
	if ov != nil {
		enabled = ov.Enabled
		if len(ov.AllowedRoles) > 0 {
			roles = append([]string(nil), ov.AllowedRoles...)
		}
		updatedAt = ov.UpdatedAt
	}
	return protocol.InspectScenarioInfo{
		Key:            b.Key,
		Name:           b.Name,
		Scope:          b.Scope,
		Source:         "builtin",
		Category:       b.Category,
		Description:    b.Description,
		Channel:        b.Channel,
		Consistency:    b.Consistency,
		TimeoutSeconds: b.TimeoutSeconds,
		MaxRows:        b.MaxRows,
		AllowedRoles:   roles,
		Enabled:        enabled,
		Params:         append([]protocol.InspectParamSpec(nil), b.Params...),
		UpdatedAt:      updatedAt,
	}
}

// CustomRecordToInfo converts a persisted custom scenario into protocol.InspectScenarioInfo.
// Variants (raw SQL) are only populated when includeSQL is true (admin only).
func CustomRecordToInfo(rec store.InspectCustomScenarioRecord, includeSQL bool) protocol.InspectScenarioInfo {
	info := protocol.InspectScenarioInfo{
		Key:            rec.Key,
		Name:           rec.Name,
		Scope:          rec.Scope,
		Source:         "custom",
		Category:       rec.Category,
		Description:    rec.Description,
		Channel:        rec.Channel,
		Consistency:    rec.Consistency,
		TimeoutSeconds: rec.TimeoutSeconds,
		MaxRows:        rec.MaxRows,
		AllowedRoles:   append([]string(nil), rec.AllowedRoles...),
		Enabled:        rec.Enabled,
		Params:         append([]protocol.InspectParamSpec(nil), rec.Params...),
		UpdatedAt:      rec.UpdatedAt,
	}
	if includeSQL {
		info.Variants = append([]protocol.InspectSQLVariant(nil), rec.Variants...)
	}
	return info
}

// SelectCustomVariants picks all custom SQL variants that match target OB version and compat mode
// at the highest combined specificity tier (mode match + version match).
func SelectCustomVariants(variants []protocol.InspectSQLVariant, obVersion, compatMode string) []protocol.InspectSQLVariant {
	compat := strings.ToLower(strings.TrimSpace(compatMode))
	type scored struct {
		v     protocol.InspectSQLVariant
		score int
	}
	var matched []scored
	bestScore := -1
	for _, v := range variants {
		vMode := strings.ToLower(strings.TrimSpace(v.CompatMode))
		if vMode == "" {
			vMode = "all"
		}
		modeScore := 0
		if vMode == "all" {
			modeScore = 1
		} else if compat != "" && vMode == compat {
			modeScore = 100
		} else if compat == "" && vMode == "all" {
			modeScore = 1
		} else {
			continue
		}
		ok, verScore := MatchOBVersionRange(obVersion, v.OBVersionRange)
		if !ok {
			continue
		}
		total := modeScore + verScore
		if total > bestScore {
			bestScore = total
		}
		matched = append(matched, scored{v: v, score: total})
	}
	var out []protocol.InspectSQLVariant
	for _, item := range matched {
		if item.score == bestScore {
			out = append(out, item.v)
		}
	}
	return out
}

// RunCustomScenario validates parameters, matches version/mode variants, executes each read-only SQL,
// and compiles a unified InspectRunResp.
func RunCustomScenario(
	ctx context.Context,
	rec store.InspectCustomScenarioRecord,
	target TargetContext,
	rawParams map[string]string,
	runner Runner,
) (*protocol.InspectRunResp, error) {
	start := time.Now()
	resolvedParams, err := ValidateAndResolveParams(rec.Params, rawParams)
	if err != nil {
		return nil, err
	}

	variants := SelectCustomVariants(rec.Variants, target.OBVersion, target.CompatMode)
	if len(variants) == 0 {
		return nil, fmt.Errorf("自定义场景 %q 没有匹配当前目标（OB %s / %s）的 SQL 变体", rec.Name, target.OBVersion, target.CompatMode)
	}

	// Lazily resolve OB tenant_id if any selected variant uses {{tenant_id}}.
	if target.Scope == "tenant" && target.OBTenantID <= 0 {
		needsTID := false
		for _, v := range variants {
			if strings.Contains(v.SQL, "tenant_id") {
				needsTID = true
				break
			}
		}
		if needsTID && runner != nil {
			if tid, rerr := runner.ResolveTenantID(ctx); rerr == nil && tid > 0 {
				target.OBTenantID = tid
			}
		}
	}

	resp := &protocol.InspectRunResp{
		ScenarioKey:  rec.Key,
		ScenarioName: rec.Name,
		Scope:        rec.Scope,
		Source:       "custom",
		ClusterName:  target.ClusterName,
		TenantName:   target.TenantName,
		OBVersion:    target.OBVersion,
		CompatMode:   target.CompatMode,
		ExecutedAt:   time.Now().UTC(),
	}

	totalRows := 0
	for i, v := range variants {
		sqlText, err := RenderTemplateSQL(v.SQL, target, rec.Params, resolvedParams)
		if err != nil {
			return nil, fmt.Errorf("渲染第 %d 条 SQL 失败: %w", i+1, err)
		}
		ch := v.Channel
		if ch == "" {
			ch = rec.Channel
		}
		outcome, err := runner.Query(ctx, QueryOptions{
			Channel:     ch,
			Consistency: rec.Consistency,
			TimeoutSec:  ResolveQueryTimeout(target, rec.TimeoutSeconds),
			MaxRows:     rec.MaxRows,
			Op:          "inspect_" + rec.Key,
		}, sqlText)
		if err != nil {
			return nil, err
		}
		if resp.ExecutedChannel == "" {
			resp.ExecutedChannel = outcome.ExecutedChannel
		}
		if resp.ReadConsistency == "" {
			resp.ReadConsistency = outcome.ReadConsistency
		}
		title := v.Title
		if title == "" {
			if len(variants) == 1 {
				title = rec.Name
			} else {
				title = fmt.Sprintf("查询结果 #%d", i+1)
			}
		}
		tbl := protocol.InspectTable{
			Title:     title,
			Columns:   outcome.Columns,
			Rows:      outcome.Rows,
			Truncated: outcome.Truncated,
			TotalRows: len(outcome.Rows),
		}
		if outcome.Truncated {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("「%s」结果已达单次展示上限 %d 行，已截断返回", title, rec.MaxRows))
		}
		resp.Tables = append(resp.Tables, tbl)
		totalRows += len(outcome.Rows)
	}

	resp.Summary = []protocol.InspectKV{
		{Label: "查询区块", Value: fmt.Sprintf("%d 项", len(resp.Tables))},
		{Label: "返回行数", Value: fmt.Sprintf("%d 行", totalRows)},
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

// FormatBytes formats a byte count into human-readable binary units.
func FormatBytes(b int64) string {
	if b < 0 {
		return "-"
	}
	const (
		kib = 1024.0
		mib = kib * 1024
		gib = mib * 1024
		tib = gib * 1024
	)
	f := float64(b)
	switch {
	case f >= tib:
		return fmt.Sprintf("%.2f TiB", f/tib)
	case f >= gib:
		return fmt.Sprintf("%.2f GiB", f/gib)
	case f >= mib:
		return fmt.Sprintf("%.2f MiB", f/mib)
	case f >= kib:
		return fmt.Sprintf("%.1f KiB", f/kib)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// FormatCompactBytes formats a byte count into a short unit suitable for compact topology cards.
func FormatCompactBytes(b int64) string {
	if b < 0 {
		return "-"
	}
	const (
		kib = 1024.0
		mib = kib * 1024
		gib = mib * 1024
		tib = gib * 1024
	)
	f := float64(b)
	trim := func(val float64, unit string) string {
		s := fmt.Sprintf("%.1f", val)
		s = strings.TrimSuffix(s, ".0")
		return s + unit
	}
	switch {
	case f >= tib:
		return trim(f/tib, "T")
	case f >= gib:
		return trim(f/gib, "G")
	case f >= mib:
		return trim(f/mib, "M")
	case f >= kib:
		return trim(f/kib, "K")
	default:
		return fmt.Sprintf("%dB", b)
	}
}

// FormatCount formats a non-negative integer with comma thousands separators.
func FormatCount(n int64) string {
	if n < 0 {
		return "-"
	}
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return s
	}
	var out strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		out.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if out.Len() > 0 {
			out.WriteByte(',')
		}
		out.WriteString(s[i : i+3])
	}
	return out.String()
}

// FormatSeconds formats seconds into a compact human-readable duration.
func FormatSeconds(sec float64) string {
	if math.IsNaN(sec) || sec < 0 {
		return "-"
	}
	if sec < 60 {
		if sec == math.Trunc(sec) {
			return fmt.Sprintf("%.0fs", sec)
		}
		return fmt.Sprintf("%.1fs", sec)
	}
	total := int64(sec)
	h := total / 3600
	m := (total % 3600) / 60
	s := total % 60
	if h > 0 {
		return fmt.Sprintf("%dh%dm%ds", h, m, s)
	}
	return fmt.Sprintf("%dm%ds", m, s)
}

// FormatMicros formats microseconds into a compact human-readable duration (us/ms/s/m/h).
func FormatMicros(us float64) string {
	if math.IsNaN(us) || math.IsInf(us, 0) || us < 0 {
		return "-"
	}
	if us < 1000 {
		return fmt.Sprintf("%.0fus", us)
	}
	if us < 1_000_000 {
		return fmt.Sprintf("%.1fms", us/1000.0)
	}
	if us < 60_000_000 {
		return fmt.Sprintf("%.2fs", us/1_000_000.0)
	}
	return FormatSeconds(us / 1_000_000.0)
}

// TruncateSingleLine collapses whitespace/newlines and truncates long SQL snippets cleanly.
func TruncateSingleLine(s string, maxRunes int) string {
	collapsed := strings.Join(strings.Fields(s), " ")
	if maxRunes <= 0 {
		return collapsed
	}
	runes := []rune(collapsed)
	if len(runes) <= maxRunes {
		return collapsed
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func parseInt64Safe(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "NULL") {
		return 0
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f)
	}
	return 0
}

func parseFloat64Safe(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "NULL") {
		return 0
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return f
}

func cellAt(row []string, idx int) string {
	if idx < 0 || idx >= len(row) {
		return ""
	}
	v := strings.TrimSpace(row[idx])
	if strings.EqualFold(v, "NULL") {
		return ""
	}
	return v
}

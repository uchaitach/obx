package protocol

import "time"

// InspectParamOption defines one selectable option or quick preset for a scenario parameter.
type InspectParamOption struct {
	Value       string `json:"value"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// InspectParamSpec defines a strongly-typed input parameter for an inspect scenario.
type InspectParamSpec struct {
	Name        string               `json:"name"`
	Label       string               `json:"label"`
	Type        string               `json:"type"` // int | string
	Required    bool                 `json:"required,omitempty"`
	Default     string               `json:"default,omitempty"`
	Min         int                  `json:"min,omitempty"`
	Max         int                  `json:"max,omitempty"`
	Description string               `json:"description,omitempty"`
	Options     []InspectParamOption `json:"options,omitempty"`      // selectable choices or quick presets
	AllowCustom bool                 `json:"allow_custom,omitempty"` // true when Options are presets and arbitrary valid values are also allowed
}

// InspectSQLVariant defines one version/mode-matched SQL entry for a custom scenario.
type InspectSQLVariant struct {
	Title          string `json:"title,omitempty"`
	OBVersionRange string `json:"ob_version_range"` // *, 4.x, 3.x, 4.2,4.3
	CompatMode     string `json:"compat_mode"`      // all | mysql | oracle
	Channel        string `json:"channel,omitempty"` // "" inherits scenario channel; else sys | tenant_admin | tenant_ro
	SQL            string `json:"sql"`
}

// InspectScenarioInfo describes a builtin or custom inspect scenario returned to clients.
type InspectScenarioInfo struct {
	Key            string              `json:"key"`
	Name           string              `json:"name"`
	Scope          string              `json:"scope"`       // cluster | tenant
	Source         string              `json:"source"`      // builtin | custom
	Category       string              `json:"category"`
	Description    string              `json:"description"`
	Channel        string              `json:"channel"`     // sys | tenant_admin | tenant_ro
	Consistency    string              `json:"consistency"` // strong | weak | auto
	TimeoutSeconds int                 `json:"timeout_seconds"`
	MaxRows        int                 `json:"max_rows"`
	AllowedRoles   []string            `json:"allowed_roles"`
	Enabled        bool                `json:"enabled"`
	Params         []InspectParamSpec  `json:"params,omitempty"`
	Variants       []InspectSQLVariant `json:"variants,omitempty"` // admin-only; omitted for non-admin
	UpdatedAt      string              `json:"updated_at,omitempty"`
}

// InspectTargetCluster is a desensitized cluster summary for inspect target picking.
type InspectTargetCluster struct {
	ClusterName string `json:"cluster_name"`
	OBVersion   string `json:"ob_version"`
	HasSysCred  bool   `json:"has_sys_cred"`
	OBProxyHost string `json:"obproxy_host,omitempty"`
	OBProxyPort int    `json:"obproxy_port,omitempty"`
	TenantCount int    `json:"tenant_count,omitempty"`
}

// InspectTargetsResp lists clusters visible to the current role for inspect execution.
type InspectTargetsResp struct {
	Clusters []InspectTargetCluster `json:"clusters"`
}

// InspectRunReq triggers a single on-demand read-only inspect scenario.
type InspectRunReq struct {
	ScenarioKey    string            `json:"scenario_key"`
	ClusterName    string            `json:"cluster_name"`
	TenantName     string            `json:"tenant_name,omitempty"`
	Params         map[string]string `json:"params,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"` // optional per-run override (1..120)
	ForceRefresh   bool              `json:"force_refresh,omitempty"`   // explicit refresh; still bounded by daemon min cooldown
}

// InspectTextSection is a preformatted visual text section (e.g., cluster topology grid or full SQL appendix).
type InspectTextSection struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Body     string `json:"body"`
	Position string `json:"position,omitempty"` // "" | "before_tables" | "after_tables"
}

// InspectKV is one summary metric item rendered at the top of an inspect result.
type InspectKV struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Tone  string `json:"tone,omitempty"` // "" | ok | warn | err
}

// InspectHealthCheck is a structured health-check anchor emitted by inspect scenarios
// for reuse in future emergency quick-health-check orchestration.
type InspectHealthCheck struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Status  string `json:"status"` // ok | warn | err
	Value   string `json:"value"`
	Summary string `json:"summary,omitempty"`
}

// InspectTable is one tabular section in an inspect result.
type InspectTable struct {
	Title     string     `json:"title"`
	Subtitle  string     `json:"subtitle,omitempty"`
	Columns   []string   `json:"columns"`
	Align     []string   `json:"align,omitempty"` // optional per-column alignment: "left" | "right"
	Rows      [][]string `json:"rows"`
	Truncated bool       `json:"truncated,omitempty"`
	TotalRows int        `json:"total_rows,omitempty"`
}

// InspectSQLItem describes one structured full-SQL entry attached to an inspect result
// (e.g., slow SQL top list, active sessions, lock-wait blockers/waiters) for on-demand viewing,
// clipboard copy, single-.sql export, and lossless batch export.
type InspectSQLItem struct {
	ID        string `json:"id"`                  // stable selector key e.g. "#1:SQLID", "sess:123"
	Label     string `json:"label"`               // concise identifier e.g. "#1", "会话 12345"
	Role      string `json:"role,omitempty"`      // optional semantic role e.g. "根阻塞源", "等待方"
	SQLID     string `json:"sql_id,omitempty"`    // OceanBase SQL_ID when available
	DB        string `json:"db,omitempty"`        // database / schema name
	User      string `json:"user,omitempty"`      // DB user name
	Metrics   string `json:"metrics,omitempty"`   // concise key metrics summary
	Summary   string `json:"summary,omitempty"`   // single-line truncated SQL summary
	SQL       string `json:"sql"`                 // preserved original full SQL text
	Truncated bool   `json:"truncated,omitempty"` // true when DB-side length cap (e.g. 4000 chars) was reached
}

// InspectRunResp holds the structured output of an inspect scenario run.
type InspectRunResp struct {
	ScenarioKey            string               `json:"scenario_key"`
	ScenarioName           string               `json:"scenario_name"`
	Scope                  string               `json:"scope"`
	Source                 string               `json:"source"`
	ClusterName            string               `json:"cluster_name"`
	TenantName             string               `json:"tenant_name,omitempty"`
	OBVersion              string               `json:"ob_version"`
	CompatMode             string               `json:"compat_mode,omitempty"`
	ExecutedChannel        string               `json:"executed_channel"` // sys_ro | sys_admin | tenant_admin | tenant_ro
	ReadConsistency        string               `json:"read_consistency"` // STRONG | WEAK
	ExecutedAt             time.Time            `json:"executed_at"`
	Duration               string               `json:"duration"`
	Cached                 bool                 `json:"cached,omitempty"`
	CacheAgeSeconds        int                  `json:"cache_age_seconds,omitempty"`
	RefreshCooldownSeconds int                  `json:"refresh_cooldown_seconds,omitempty"`
	Summary                []InspectKV          `json:"summary,omitempty"`
	HealthChecks           []InspectHealthCheck `json:"health_checks,omitempty"`
	Sections               []InspectTextSection `json:"sections,omitempty"`
	Tables                 []InspectTable       `json:"tables,omitempty"`
	SQLItems               []InspectSQLItem     `json:"sql_items,omitempty"`
	Warnings               []string             `json:"warnings,omitempty"`
}

// InspectUpsertScenarioReq creates or updates a custom read-only inspect scenario (admin only).
type InspectUpsertScenarioReq struct {
	Key             string              `json:"key"`
	Name            string              `json:"name"`
	Scope           string              `json:"scope"`       // cluster | tenant
	Category        string              `json:"category,omitempty"`
	Description     string              `json:"description,omitempty"`
	Channel         string              `json:"channel"`     // sys | tenant_admin | tenant_ro
	Consistency     string              `json:"consistency"` // strong | weak | auto
	TimeoutSeconds  int                 `json:"timeout_seconds,omitempty"`
	MaxRows         int                 `json:"max_rows,omitempty"`
	AllowedRoles    []string            `json:"allowed_roles,omitempty"`
	Enabled         *bool               `json:"enabled,omitempty"`
	Params          []InspectParamSpec  `json:"params,omitempty"`
	Variants        []InspectSQLVariant `json:"variants"`
	VaultPassphrase string              `json:"vault_passphrase,omitempty"`
}

// InspectPolicyUpdateReq updates enabled state and role visibility for any scenario (admin only).
type InspectPolicyUpdateReq struct {
	Enabled         *bool    `json:"enabled,omitempty"`
	AllowedRoles    []string `json:"allowed_roles,omitempty"`
	VaultPassphrase string   `json:"vault_passphrase,omitempty"`
}

// InspectSQLPreviewItem describes one underlying SQL query for admin inspection.
type InspectSQLPreviewItem struct {
	Title          string `json:"title"`
	OBVersionRange string `json:"ob_version_range"`
	CompatMode     string `json:"compat_mode"`
	Channel        string `json:"channel"`
	SQL            string `json:"sql"`
	Notes          string `json:"notes,omitempty"`
}

// InspectSQLPreviewResp returns underlying read-only SQL templates for an inspect scenario (admin only).
type InspectSQLPreviewResp struct {
	ScenarioKey  string                  `json:"scenario_key"`
	ScenarioName string                  `json:"scenario_name"`
	Scope        string                  `json:"scope"`
	Source       string                  `json:"source"`
	Channel      string                  `json:"channel"`
	Consistency  string                  `json:"consistency"`
	Items        []InspectSQLPreviewItem `json:"items"`
}

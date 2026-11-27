package protocol

import (
	"time"

	"obtool/internal/auth"
)

type ErrorResponse struct {
	Error string `json:"error"`
}

type SessionProfile struct {
	Env                   string          `json:"env"`
	OSUser                string          `json:"os_user"`
	OSUID                 uint32          `json:"os_uid"`
	Role                  auth.Role       `json:"role"`
	Menus                 []auth.MenuItem `json:"menus"`
	AllowedAccountRoles   []string        `json:"allowed_account_roles"`
	RequireRevealPassword bool            `json:"require_reveal_passphrase"`
	RevealBurnSeconds     int             `json:"reveal_burn_seconds"`
	AllowManualPwdInTest  bool            `json:"allow_manual_pwd_in_test"`
}

type ClusterInfo struct {
	ID               int64  `json:"id"`
	ClusterName      string `json:"cluster_name"`
	SourceType       string `json:"source_type"`
	OCPSourceID      int64  `json:"ocp_source_id,omitempty"`
	OCPClusterID     int64  `json:"ocp_cluster_id,omitempty"`
	OBVersion        string `json:"ob_version"`
	OBProxyHost      string `json:"obproxy_host"`
	OBProxyPort      int    `json:"obproxy_port"`
	SysUser          string `json:"sys_user"`
	HasSysPwd        bool   `json:"has_sys_pwd"`
	SysROUser        string `json:"sys_ro_user,omitempty"`
	HasSysROPwd      bool   `json:"has_sys_ro_pwd"`
	BoundToolVersion string `json:"bound_tool_version"`
	TenantCount      int    `json:"tenant_count"`
	AccountCount     int    `json:"account_count"`
}

type ClusterDeleteResp struct {
	ClusterName     string `json:"cluster_name"`
	DeletedTenants  int    `json:"deleted_tenants"`
	DeletedAccounts int    `json:"deleted_accounts"`
	DeletedTasks    int    `json:"deleted_tasks"`
	Status          string `json:"status"`
}

type TenantDeleteResp struct {
	ClusterName     string `json:"cluster_name"`
	TenantName      string `json:"tenant_name"`
	DeletedAccounts int    `json:"deleted_accounts"`
	DeletedTasks    int    `json:"deleted_tasks"`
	Status          string `json:"status"`
}

type ClusterEndpointReq struct {
	ClusterName string `json:"cluster_name"`
	OBProxyHost string `json:"obproxy_host"`
	OBProxyPort int    `json:"obproxy_port"`
}

type ClusterSetSysReq struct {
	ClusterName string `json:"cluster_name"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	IsReadOnly  bool   `json:"is_readonly"`
	SkipVerify  bool   `json:"skip_verify,omitempty"`
}

type ClusterProbeSysReq struct {
	ClusterNames      []string `json:"cluster_names,omitempty"` // empty = probe all clusters missing sys pwd
	SysUser           string   `json:"sys_user,omitempty"`      // default "root"
	AdminPasswords    []string `json:"admin_passwords,omitempty"`
	SysROUser         string   `json:"sys_ro_user,omitempty"` // optional custom read-only sys user e.g. "view"
	ReadonlyPasswords []string `json:"readonly_passwords,omitempty"`
}

type ClusterProbeSysItem struct {
	ClusterName string `json:"cluster_name"`
	Username    string `json:"username"`
	IsReadOnly  bool   `json:"is_readonly"`
	Status      string `json:"status"` // matched | failed | skipped
	Message     string `json:"message,omitempty"`
}

type ClusterProbeSysResp struct {
	Results      []ClusterProbeSysItem `json:"results"`
	MatchedCount int                   `json:"matched_count"`
	FailedCount  int                   `json:"failed_count"`
}

type OCPSourceUpsertReq struct {
	Name        string `json:"name"`
	Endpoint    string `json:"endpoint"`
	AuthType    string `json:"auth_type"` // ak_sk | basic
	AKOrUser    string `json:"ak_or_user"`
	SKOrPass    string `json:"sk_or_pass"`
	InsecureTLS bool   `json:"insecure_tls"`
}

type OCPSourceInfo struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Endpoint    string     `json:"endpoint"`
	AuthType    string     `json:"auth_type"`
	AKOrUser    string     `json:"ak_or_user"`
	InsecureTLS bool       `json:"insecure_tls"`
	Enabled     bool       `json:"enabled"`
	LastSyncAt  *time.Time `json:"last_sync_at,omitempty"`
}

type OCPDiscoveredCluster struct {
	OCPClusterID   int64  `json:"ocp_cluster_id"`
	ClusterName    string `json:"cluster_name"`
	OBClusterID    int64  `json:"ob_cluster_id"`
	OBVersion      string `json:"ob_version"`
	Status         string `json:"status"`
	ClusterType    string `json:"cluster_type"`
	TenantCount    int    `json:"tenant_count"`
	OBProxyHost    string `json:"obproxy_host"`
	OBProxyPort    int    `json:"obproxy_port"`
	EndpointSource string `json:"endpoint_source"` // obproxy_vip | obproxy_node | rootserver_fallback | unresolved
}

type OCPSyncReq struct {
	ClusterIDs        []int64 `json:"cluster_ids,omitempty"` // empty = sync all discovered clusters
	OverwriteEndpoint bool    `json:"overwrite_endpoint,omitempty"`
}

type OCPSyncResp struct {
	SyncedCount int      `json:"synced_count"`
	Clusters    []string `json:"clusters"`
}

type ClusterUpsertReq struct {
	ClusterName      string `json:"cluster_name"`
	SourceType       string `json:"source_type"`
	OBVersion        string `json:"ob_version"`
	OBProxyHost      string `json:"obproxy_host"`
	OBProxyPort      int    `json:"obproxy_port"`
	SysUser          string `json:"sys_user"`
	SysPassword      string `json:"sys_password,omitempty"`
	BoundToolVersion string `json:"bound_tool_version,omitempty"`
}

type AccountSummary struct {
	ID               int64      `json:"id"`
	RoleType         string     `json:"role_type"`
	Username         string     `json:"username"`
	IsDefault        bool       `json:"is_default"`
	CredentialStatus string     `json:"credential_status"`
	LastVerifiedAt   *time.Time `json:"last_verified_at,omitempty"`
}

type TenantSummary struct {
	ID            int64            `json:"id"`
	ClusterID     int64            `json:"cluster_id"`
	ClusterName   string           `json:"cluster_name"`
	TenantName    string           `json:"tenant_name"`
	IsSystem      bool             `json:"is_system,omitempty"`
	OBVersion     string           `json:"ob_version"`
	CompatMode    string           `json:"compat_mode"`
	Alias         string           `json:"alias"`
	Tags          string           `json:"tags"`
	Status        string           `json:"status"`
	OnboardSource string           `json:"onboard_source"`
	UseCount      int              `json:"use_count"`
	LastUsed      *time.Time       `json:"last_used,omitempty"`
	Accounts      []AccountSummary `json:"accounts"`
}

type OnboardScanReq struct {
	ClusterName    string   `json:"cluster_name"`
	AdminPasswords []string `json:"admin_passwords,omitempty"`
	ScanUsers      bool     `json:"scan_users"`
}

type OnboardApplyReq struct {
	PlanYAML          string   `json:"plan_yaml"`
	AdminPasswords    []string `json:"admin_passwords,omitempty"`
	ReadonlyPasswords []string `json:"readonly_passwords,omitempty"`
	BizPasswords      []string `json:"biz_passwords,omitempty"`
	SkipVerify        bool     `json:"skip_verify,omitempty"`
}

type OnboardApplyItemResult struct {
	ClusterName string `json:"cluster_name"`
	TenantName  string `json:"tenant_name"`
	Username    string `json:"username,omitempty"`
	RoleType    string `json:"role_type,omitempty"`
	Status      string `json:"status"` // managed | unmanaged | failed | skipped
	Message     string `json:"message,omitempty"`
}

type OnboardApplyResp struct {
	Results        []OnboardApplyItemResult `json:"results"`
	FailedPlanYAML string                   `json:"failed_plan_yaml,omitempty"`
	ManagedCount   int                      `json:"managed_count"`
	UnmanagedCount int                      `json:"unmanaged_count"`
	FailedCount    int                      `json:"failed_count"`
}

type AddAccountReq struct {
	ClusterName string `json:"cluster_name"`
	TenantName  string `json:"tenant_name"`
	CompatMode  string `json:"compat_mode"`
	Alias       string `json:"alias,omitempty"`
	Tags        string `json:"tags,omitempty"`
	RoleType    string `json:"role_type"`
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"`
	IsDefault   bool   `json:"is_default"`
	SkipVerify  bool   `json:"skip_verify,omitempty"`
}

type ConnectPTYReq struct {
	ClusterName    string `json:"cluster_name"`
	TenantName     string `json:"tenant_name"`
	AccountTarget  string `json:"account_target"`
	ManualPassword string `json:"manual_password,omitempty"`
	Rows           uint16 `json:"rows"`
	Cols           uint16 `json:"cols"`
}

type ExecReq struct {
	ClusterName    string `json:"cluster_name"`
	TenantName     string `json:"tenant_name"`
	AccountTarget  string `json:"account_target"`
	ManualPassword string `json:"manual_password,omitempty"`
	Database       string `json:"database,omitempty"`
	SQL            string `json:"sql"`
}

type ExecResp struct {
	Columns  []string   `json:"columns,omitempty"`
	Rows     [][]string `json:"rows,omitempty"`
	Affected int64      `json:"affected,omitempty"`
	Message  string     `json:"message,omitempty"`
	Duration string     `json:"duration"`
}

type SecretRevealReq struct {
	ClusterName     string `json:"cluster_name"`
	TenantName      string `json:"tenant_name"`
	Username        string `json:"username"`
	VaultPassphrase string `json:"vault_passphrase,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Ticket          string `json:"ticket,omitempty"`
	Mode            string `json:"mode"` // tui_burn | plain
}

type SecretRevealResp struct {
	ClusterName string `json:"cluster_name"`
	TenantName  string `json:"tenant_name"`
	CompatMode  string `json:"compat_mode"`
	OBProxyHost string `json:"obproxy_host"`
	OBProxyPort int    `json:"obproxy_port"`
	Username    string `json:"username"`
	RoleType    string `json:"role_type"`
	Password    string `json:"password"`
	ConnectStr  string `json:"connect_str"`
	BurnSeconds int    `json:"burn_seconds"`
}

type SecretPresetReq struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Password    string `json:"password"`
}

type SecretPresetInfo struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AuditLogEntry struct {
	ID            int64     `json:"id"`
	CreatedAt     time.Time `json:"created_at"`
	OSUID         uint32    `json:"os_uid"`
	OSUser        string    `json:"os_user"`
	Role          string    `json:"role"`
	Action        string    `json:"action"`
	TargetCluster string    `json:"target_cluster"`
	TargetTenant  string    `json:"target_tenant"`
	TargetUser    string    `json:"target_user"`
	Reason        string    `json:"reason"`
	Ticket        string    `json:"ticket"`
	DetailJSON    string    `json:"detail_json"`
	Result        string    `json:"result"`
	ErrorMessage  string    `json:"error_message"`
}

type ToolVersionInfo struct {
	ID              int64  `json:"id"`
	ToolKind        string `json:"tool_kind"`
	VersionTag      string `json:"version_tag"`
	InstallDir      string `json:"install_dir"`
	JavaHome        string `json:"java_home"`
	GCOpts          string `json:"gc_opts"`
	OBVersionRange  string `json:"ob_version_range"`
	IsDefault       bool   `json:"is_default"`
	Enabled         bool   `json:"enabled"`
}

type ToolCheckResult struct {
	ToolKind   string `json:"tool_kind"`
	VersionTag string `json:"version_tag"`
	InstallDir string `json:"install_dir"`
	Healthy    bool   `json:"healthy"`
	Detail     string `json:"detail"`
}

type KeyRotateResp struct {
	RotatedCount int    `json:"rotated_count"`
	Message      string `json:"message"`
}

type IgnoredAssetInfo struct {
	AssetType   string    `json:"asset_type"` // cluster | tenant
	ClusterName string    `json:"cluster_name"`
	TenantName  string    `json:"tenant_name,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type IgnoreAssetReq struct {
	AssetType   string `json:"asset_type"` // cluster | tenant
	ClusterName string `json:"cluster_name"`
	TenantName  string `json:"tenant_name,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type ProbePoolInfo struct {
	PoolType  string    `json:"pool_type"` // admin | readonly
	ItemCount int       `json:"item_count"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ProbePoolSetReq struct {
	PoolType  string   `json:"pool_type"` // admin | readonly
	Passwords []string `json:"passwords"`
	Append    bool     `json:"append,omitempty"`
}

type ClusterTenantGapItem struct {
	TenantName     string `json:"tenant_name"`
	CompatMode     string `json:"compat_mode"`
	Status         string `json:"status"` // managed | unmanaged | ignored
	IgnoreReason   string `json:"ignore_reason,omitempty"`
	AccountCount   int    `json:"account_count"`
	HasAdmin       bool   `json:"has_admin"`
	HasReadonly    bool   `json:"has_readonly"`
	UnmanagedCount int    `json:"unmanaged_count"`
}

type ClusterTenantCoverageResp struct {
	ClusterName    string                 `json:"cluster_name"`
	Source         string                 `json:"source"` // ocp | sys
	TotalRemote    int                    `json:"total_remote"`
	ManagedCount   int                    `json:"managed_count"`
	UnmanagedCount int                    `json:"unmanaged_count"`
	IgnoredCount   int                    `json:"ignored_count"`
	Items          []ClusterTenantGapItem `json:"items"`
}

type OnboardClusterReq struct {
	ClusterName          string   `json:"cluster_name"`
	TenantNames          []string `json:"tenant_names,omitempty"` // empty = all unmanaged non-ignored tenants
	AdminPasswords       []string `json:"admin_passwords,omitempty"`
	ReadonlyPasswords    []string `json:"readonly_passwords,omitempty"`
	UseSavedAdminPool    bool     `json:"use_saved_admin_pool,omitempty"`
	UseSavedReadonlyPool bool     `json:"use_saved_readonly_pool,omitempty"`
	TryUsernameAsBizPwd  bool     `json:"try_username_as_biz_pwd,omitempty"`
	Concurrency          int      `json:"concurrency,omitempty"`
}

type OnboardClusterTenantResult struct {
	TenantName        string `json:"tenant_name"`
	CompatMode        string `json:"compat_mode"`
	Status            string `json:"status"` // onboarded | unmatched_admin | failed
	AdminUser         string `json:"admin_user,omitempty"`
	ManagedAccounts   int    `json:"managed_accounts"`
	UnmanagedAccounts int    `json:"unmanaged_accounts"`
	Message           string `json:"message,omitempty"`
}

type OnboardClusterResp struct {
	ClusterName       string                       `json:"cluster_name"`
	OnboardedTenants  int                          `json:"onboarded_tenants"`
	UnmatchedTenants  int                          `json:"unmatched_tenants"`
	ManagedAccounts   int                          `json:"managed_accounts"`
	UnmanagedAccounts int                          `json:"unmanaged_accounts"`
	Results           []OnboardClusterTenantResult `json:"results"`
}

type UpdateAccountMetaReq struct {
	ClusterName string `json:"cluster_name"`
	TenantName  string `json:"tenant_name"`
	Username    string `json:"username"`
	RoleType    string `json:"role_type"`
	IsDefault   *bool  `json:"is_default,omitempty"`
}

type RescanTenantReq struct {
	ClusterName          string   `json:"cluster_name"`
	TenantName           string   `json:"tenant_name"`
	ReadonlyPasswords    []string `json:"readonly_passwords,omitempty"`
	UseSavedReadonlyPool bool     `json:"use_saved_readonly_pool,omitempty"`
	TryUsernameAsBizPwd  bool     `json:"try_username_as_biz_pwd,omitempty"`
}

type RescanTenantResp struct {
	ClusterName   string `json:"cluster_name"`
	TenantName    string `json:"tenant_name"`
	NewAccounts   int    `json:"new_accounts"`
	NewlyManaged  int    `json:"newly_managed"`
	TotalAccounts int    `json:"total_accounts"`
	Message       string `json:"message,omitempty"`
}

// --- Database-backed Role Templates & Baselines ---

type RoleDialectSpec struct {
	DBPrivileges     []string `json:"db_privileges,omitempty" yaml:"db_privileges,omitempty"`
	GlobalPrivileges []string `json:"global_privileges,omitempty" yaml:"global_privileges,omitempty"`
	SystemPrivileges []string `json:"system_privileges,omitempty" yaml:"system_privileges,omitempty"`
	ExtraGrants      []string `json:"extra_grants,omitempty" yaml:"extra_grants,omitempty"`
}

type RoleTemplateInfo struct {
	RoleKey          string          `json:"role_key" yaml:"role_key"`
	DisplayName      string          `json:"display_name" yaml:"display_name"`
	EnabledDefault   bool            `json:"enabled_default" yaml:"enabled_default"`
	UsernamePattern  string          `json:"username_pattern" yaml:"username_pattern"`
	PasswordStrategy string          `json:"password_strategy" yaml:"password_strategy"` // vault_preset | random | prompt
	PasswordPreset   string          `json:"password_preset,omitempty" yaml:"password_preset,omitempty"`
	MySQLSpec        RoleDialectSpec `json:"mysql_spec" yaml:"mysql_spec"`
	OracleSpec       RoleDialectSpec `json:"oracle_spec" yaml:"oracle_spec"`
	Description      string          `json:"description,omitempty" yaml:"description,omitempty"`
	UpdatedAt        time.Time       `json:"updated_at,omitempty" yaml:"-"`
}

type BaselineItemInfo struct {
	ItemKind   string `json:"item_kind" yaml:"item_kind"` // cluster_param | tenant_param | global_var
	ParamName  string `json:"param_name" yaml:"param_name"`
	ParamValue string `json:"param_value" yaml:"param_value"`
	Comment    string `json:"comment,omitempty" yaml:"comment,omitempty"`
}

type BaselineProfileInfo struct {
	ID           int64              `json:"id,omitempty" yaml:"-"`
	Name         string             `json:"name" yaml:"name"`
	Scope        string             `json:"scope" yaml:"scope"`                 // cluster | tenant
	OBVersion    string             `json:"ob_version" yaml:"ob_version"`       // e.g. 4.2, 4.3, 4.4
	CompatMode   string             `json:"compat_mode" yaml:"compat_mode"`     // common | mysql | oracle
	WorkloadType string             `json:"workload_type" yaml:"workload_type"` // common | tp | ap
	OCPLoadType  string             `json:"ocp_load_type,omitempty" yaml:"ocp_load_type,omitempty"`
	IsDefault    bool               `json:"is_default" yaml:"is_default"`
	Description  string             `json:"description,omitempty" yaml:"description,omitempty"`
	Items        []BaselineItemInfo `json:"items,omitempty" yaml:"items,omitempty"`
	UpdatedAt    time.Time          `json:"updated_at,omitempty" yaml:"-"`
}

type BaselineCaptureReq struct {
	ClusterName  string `json:"cluster_name"`
	TenantName   string `json:"tenant_name"`
	ProfileName  string `json:"profile_name"`
	OBVersion    string `json:"ob_version,omitempty"`
	WorkloadType string `json:"workload_type"` // tp | ap
	OCPLoadType  string `json:"ocp_load_type,omitempty"`
	Description  string `json:"description,omitempty"`
}

type TemplateBundle struct {
	RoleTemplates []RoleTemplateInfo    `json:"role_templates" yaml:"role_templates"`
	Baselines     []BaselineProfileInfo `json:"baselines" yaml:"baselines"`
}

type TemplateBundleImportResp struct {
	RolesImported     int `json:"roles_imported"`
	BaselinesImported int `json:"baselines_imported"`
}

// --- Standardized Tenant Provisioning (OCP API + Idempotent Init + Handoff) ---

type OCPZoneInfo struct {
	Name        string  `json:"name"`
	RegionName  string  `json:"region_name,omitempty"`
	IDCName     string  `json:"idc_name,omitempty"`
	Status      string  `json:"status,omitempty"`
	ServerCount int     `json:"server_count,omitempty"`
	FreeCPU     float64 `json:"free_cpu,omitempty"`
	FreeMemGB   float64 `json:"free_mem_gb,omitempty"`
}

type OCPUnitSpecInfo struct {
	Name      string  `json:"name"`
	MinCPU    float64 `json:"min_cpu"`
	MaxCPU    float64 `json:"max_cpu"`
	MinMemGB  float64 `json:"min_mem_gb"`
	MaxMemGB  float64 `json:"max_mem_gb"`
	Type      string  `json:"type,omitempty"`
	Supported bool    `json:"supported,omitempty"`
}

type PrimaryZoneOption struct {
	PrimaryZone string `json:"primary_zone"`
	Recommended bool   `json:"recommended"`
	Reason      string `json:"reason"`
}

type ProvisionMetaResp struct {
	ClusterName        string                `json:"cluster_name"`
	OBVersion          string                `json:"ob_version"`
	SupportsLoadType   bool                  `json:"supports_load_type"` // true when OB >= 4.3
	OCPClusterID       int64                 `json:"ocp_cluster_id"`
	Zones              []OCPZoneInfo         `json:"zones"`
	PrimaryZoneOptions []PrimaryZoneOption   `json:"primary_zone_options"`
	ZoneTenantCounts   map[string]int        `json:"zone_tenant_counts"`
	UnitSpecs          []OCPUnitSpecInfo     `json:"unit_specs"`
	RoleTemplates      []RoleTemplateInfo    `json:"role_templates"`
	Baselines          []BaselineProfileInfo `json:"baselines"`
	Presets            []SecretPresetInfo    `json:"presets"`
}

type ProvisionBizUserSpec struct {
	Username         string   `json:"username"`
	Databases        []string `json:"databases,omitempty"`         // MySQL only: bound business databases
	PasswordStrategy string   `json:"password_strategy,omitempty"` // random | same_as_username | prompt
	ManualPassword   string   `json:"manual_password,omitempty"`   // never persisted in plan_json
}

type ProvisionRoleOverride struct {
	RoleKey          string `json:"role_key"`
	Enabled          bool   `json:"enabled"`
	Username         string `json:"username,omitempty"`
	PasswordStrategy string `json:"password_strategy,omitempty"` // vault_preset | random | prompt
	PasswordPreset   string `json:"password_preset,omitempty"`
	ManualPassword   string `json:"manual_password,omitempty"` // never persisted in plan_json
}

type ProvisionReq struct {
	ClusterName      string                  `json:"cluster_name"`
	TenantName       string                  `json:"tenant_name"`
	SystemAlias      string                  `json:"system_alias"`
	CompatMode       string                  `json:"compat_mode"`       // mysql | oracle
	WorkloadType     string                  `json:"workload_type"`     // tp | ap
	UnitSpecName     string                  `json:"unit_spec_name"`    // selected OCP Unit spec
	PrimaryZone      string                  `json:"primary_zone"`      // semicolon-separated, e.g. zone2;zone1
	Charset          string                  `json:"charset,omitempty"` // default utf8mb4
	Collation        string                  `json:"collation,omitempty"`
	OCPLoadType      string                  `json:"ocp_load_type,omitempty"` // OB >= 4.3 optional override
	BaselineName     string                  `json:"baseline_name,omitempty"`
	BizDatabases     []string                `json:"biz_databases,omitempty"` // MySQL only
	BizUsers         []ProvisionBizUserSpec  `json:"biz_users"`
	RoleOverrides    []ProvisionRoleOverride `json:"role_overrides,omitempty"`
	AdminPwdStrategy string                  `json:"admin_pwd_strategy,omitempty"` // vault_preset | random | prompt
	AdminPwdPreset   string                  `json:"admin_pwd_preset,omitempty"`
	AdminManualPwd   string                  `json:"admin_manual_pwd,omitempty"` // never persisted in plan_json
	Verbose          bool                    `json:"verbose,omitempty"`
}

type ProvisionPlannedAccount struct {
	RoleType         string   `json:"role_type"`
	Username         string   `json:"username"`
	OBUserThreePart  string   `json:"ob_user_three_part"`
	PasswordStrategy string   `json:"password_strategy"`
	PasswordPreset   string   `json:"password_preset,omitempty"`
	BoundDatabases   []string `json:"bound_databases,omitempty"`
	GrantSummary     string   `json:"grant_summary"`
}

type ProvisionPlanResp struct {
	ClusterName      string                    `json:"cluster_name"`
	OBVersion        string                    `json:"ob_version"`
	TenantName       string                    `json:"tenant_name"`
	SystemAlias      string                    `json:"system_alias"`
	CompatMode       string                    `json:"compat_mode"`
	WorkloadType     string                    `json:"workload_type"`
	UnitSpecName     string                    `json:"unit_spec_name"`
	UnitCount        int                       `json:"unit_count"`
	Zones            []string                  `json:"zones"`
	PrimaryZone      string                    `json:"primary_zone"`
	Whitelist        string                    `json:"whitelist"`
	Charset          string                    `json:"charset"`
	Collation        string                    `json:"collation,omitempty"`
	OCPLoadType      string                    `json:"ocp_load_type,omitempty"`
	BaselineName     string                    `json:"baseline_name,omitempty"`
	BizDatabases     []string                  `json:"biz_databases,omitempty"`
	Accounts         []ProvisionPlannedAccount `json:"accounts"`
	TenantParams     []BaselineItemInfo        `json:"tenant_params,omitempty"`
	GlobalVars       []BaselineItemInfo        `json:"global_vars,omitempty"`
	DryRunSQLPreview []string                  `json:"dry_run_sql_preview"`
}

type ProvisionStepStatus struct {
	StepKey   string `json:"step_key"`
	Category  string `json:"category"` // ocp | route | database | biz_user | ops_user | tenant_param | global_var
	Target    string `json:"target"`
	Status    string `json:"status"` // pending | success | skipped | failed
	Detail    string `json:"detail,omitempty"`
	SQLMasked string `json:"sql_masked,omitempty"`
}

type ProvisionJobInfo struct {
	ID           string                `json:"id"`
	OSUser       string                `json:"os_user"`
	ClusterName  string                `json:"cluster_name"`
	TenantName   string                `json:"tenant_name"`
	SystemAlias  string                `json:"system_alias"`
	CompatMode   string                `json:"compat_mode"`
	WorkloadType string                `json:"workload_type"`
	OCPTaskID    int64                 `json:"ocp_task_id"`
	Stage        string                `json:"stage"` // ocp_creating | ocp_ready | initializing | completed | failed
	Plan         *ProvisionPlanResp    `json:"plan,omitempty"`
	Steps        []ProvisionStepStatus `json:"steps,omitempty"`
	ErrorMessage string                `json:"error_message,omitempty"`
	CreatedAt    time.Time             `json:"created_at"`
	UpdatedAt    time.Time             `json:"updated_at"`
}

type ProvisionHandoffReq struct {
	VaultPassphrase string `json:"vault_passphrase,omitempty"`
	IncludeROPass   bool   `json:"include_ro_pass"`
}

type ProvisionHandoffResp struct {
	JobID        string `json:"job_id"`
	ClusterName  string `json:"cluster_name"`
	TenantName   string `json:"tenant_name"`
	SystemAlias  string `json:"system_alias"`
	SecurityText string `json:"security_text"` // ONLY biz users (system name + 3-part user + password)
	DevText      string `json:"dev_text"`      // biz users (NO password) + readonly users + obx conn commands
}

type ProvisionExecResp struct {
	Job          ProvisionJobInfo      `json:"job"`
	OCPDuration  string                `json:"ocp_duration,omitempty"`
	InitDuration string                `json:"init_duration,omitempty"`
	Handoff      *ProvisionHandoffResp `json:"handoff,omitempty"`
}

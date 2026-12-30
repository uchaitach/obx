package protocol

import (
	"fmt"
	"time"

	"obtool/internal/auth"
)

const (
	HeaderVaultPassphrase          = "X-OBX-Vault-Passphrase"
	ErrCodeVaultPassphraseRequired = "vault_passphrase_required"
	ErrCodeInvalidVaultPassphrase  = "invalid_vault_passphrase"
)

type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// VaultGuards 定义 Vault 密码门禁的 4 个高危功能域分组开关。
type VaultGuards struct {
	Reveal       bool `json:"reveal"`
	SecretMutate bool `json:"secret_mutate"`
	RemoteChange bool `json:"remote_change"`
	LocalAdmin   bool `json:"local_admin"`
}

// VaultPolicyInfo 表示当前生效的 Vault 密码门禁策略。
type VaultPolicyInfo struct {
	Enabled           bool        `json:"enabled"`
	HasPassphrase     bool        `json:"has_passphrase"`
	Guards            VaultGuards `json:"guards"`
	RevealBurnSeconds int         `json:"reveal_burn_seconds"`
	HasOverrides      bool        `json:"has_overrides"`
	UpdatedAt         string      `json:"updated_at,omitempty"`
}

// VaultPolicyUpdateReq 用于在线更新 Vault 密码门禁开关、启停门禁、阅后即焚倒计时或修改 Vault 口令。
type VaultPolicyUpdateReq struct {
	Action            string       `json:"action"` // update_guards | enable | disable | change_passphrase | reset
	Guards            *VaultGuards `json:"guards,omitempty"`
	RevealBurnSeconds *int         `json:"reveal_burn_seconds,omitempty"`
	NewPassphrase     string       `json:"new_passphrase,omitempty"`
	ResetOverrides    bool         `json:"reset_overrides,omitempty"`
}

type SessionProfile struct {
	Env                   string          `json:"env"`
	OSUser                string          `json:"os_user"`
	OSUID                 uint32          `json:"os_uid"`
	Role                  auth.Role       `json:"role"`
	Menus                 []auth.MenuItem `json:"menus"`
	AllowedAccountRoles   []string        `json:"allowed_account_roles"`
	RequireRevealPassword bool            `json:"require_reveal_passphrase"`
	VaultPolicy           VaultPolicyInfo `json:"vault_policy"`
	RevealBurnSeconds     int             `json:"reveal_burn_seconds"`
	AllowManualPwdInTest  bool            `json:"allow_manual_pwd_in_test"`
	CanLoad               bool            `json:"can_load"`
	QuickExportMaxRows    int             `json:"quick_export_max_rows"`
	DefaultExportDir      string          `json:"default_export_dir,omitempty"`
	EnforceExportDir      bool            `json:"enforce_export_dir"`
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
	Name            string `json:"name"`
	Endpoint        string `json:"endpoint"`
	AuthType        string `json:"auth_type"` // ak_sk | basic
	AKOrUser        string `json:"ak_or_user"`
	SKOrPass        string `json:"sk_or_pass"`
	InsecureTLS     bool   `json:"insecure_tls"`
	AdminAuthType   string `json:"admin_auth_type,omitempty"`   // ak_sk | basic
	AdminAKOrUser   string `json:"admin_ak_or_user,omitempty"`
	AdminSKOrPass   string `json:"admin_sk_or_pass,omitempty"`
	SkipAdminVerify bool   `json:"skip_admin_verify,omitempty"`
}

type OCPSourceUpdateReq struct {
	Endpoint        *string `json:"endpoint,omitempty"`
	InsecureTLS     *bool   `json:"insecure_tls,omitempty"`
	AuthType        *string `json:"auth_type,omitempty"`
	AKOrUser        *string `json:"ak_or_user,omitempty"`
	SKOrPass        *string `json:"sk_or_pass,omitempty"`
	AdminAuthType   *string `json:"admin_auth_type,omitempty"`
	AdminAKOrUser   *string `json:"admin_ak_or_user,omitempty"`
	AdminSKOrPass   *string `json:"admin_sk_or_pass,omitempty"`
	ClearAdmin      bool    `json:"clear_admin,omitempty"`
	SkipAdminVerify bool    `json:"skip_admin_verify,omitempty"`
}

type OCPSourceInfo struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Endpoint        string     `json:"endpoint"`
	AuthType        string     `json:"auth_type"`
	AKOrUser        string     `json:"ak_or_user"`
	AdminConfigured bool       `json:"admin_configured"`
	AdminAuthType   string     `json:"admin_auth_type,omitempty"`
	AdminAKOrUser   string     `json:"admin_ak_or_user,omitempty"`
	InsecureTLS     bool       `json:"insecure_tls"`
	Enabled         bool       `json:"enabled"`
	LastSyncAt      *time.Time `json:"last_sync_at,omitempty"`
}

type OCPSourceTestResp struct {
	Name            string                 `json:"name"`
	Endpoint        string                 `json:"endpoint"`
	QueryOK         bool                   `json:"query_ok"`
	QueryAuthType   string                 `json:"query_auth_type"`
	QueryAKOrUser   string                 `json:"query_ak_or_user"`
	QueryError      string                 `json:"query_error,omitempty"`
	ClusterCount    int                    `json:"cluster_count"`
	AdminConfigured  bool                   `json:"admin_configured"`
	AdminOK          bool                   `json:"admin_ok"`
	AdminAuthType    string                 `json:"admin_auth_type,omitempty"`
	AdminAKOrUser    string                 `json:"admin_ak_or_user,omitempty"`
	AdminError       string                 `json:"admin_error,omitempty"`
	AdminRoles       []string               `json:"admin_roles,omitempty"`
	AdminRoleWarning string                 `json:"admin_role_warning,omitempty"`
	Clusters         []OCPDiscoveredCluster `json:"clusters,omitempty"`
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
	OBTenantID    int64            `json:"ob_tenant_id,omitempty"`
	OCPTenantID   int64            `json:"ocp_tenant_id,omitempty"`
	MissingAt     *time.Time       `json:"missing_at,omitempty"`
	MissingReason string           `json:"missing_reason,omitempty"`
	ID            int64            `json:"id"`
	ClusterID     int64            `json:"cluster_id"`
	ClusterName   string           `json:"cluster_name"`
	TenantName    string           `json:"tenant_name"`
	IsSystem      bool             `json:"is_system,omitempty"`
	OBVersion     string           `json:"ob_version"`
	CompatMode    string           `json:"compat_mode"`
	WorkloadType  string           `json:"workload_type,omitempty"`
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
	StrongRead     bool   `json:"strong_read,omitempty"`
}

type ExecResp struct {
	Columns  []string   `json:"columns,omitempty"`
	Rows     [][]string `json:"rows,omitempty"`
	Affected int64      `json:"affected,omitempty"`
	Message  string     `json:"message,omitempty"`
	Duration string     `json:"duration"`
}

type SecretRevealReq struct {
	TenantID        int64  `json:"tenant_id,omitempty"`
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
	Name         string `json:"name"`
	RoleKey      string `json:"role_key,omitempty"`
	RoleKeySet   bool   `json:"role_key_set,omitempty"`
	Description  string `json:"description"`
	Password     string `json:"password,omitempty"`
	KeepPassword bool   `json:"keep_password,omitempty"`
}

type SecretPresetInfo struct {
	Name        string    `json:"name"`
	RoleKey     string    `json:"role_key,omitempty"`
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
	PoolType  string    `json:"pool_type"` // admin | readonly | sync | monitor | archive
	ItemCount int       `json:"item_count"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ProbePoolSetReq struct {
	PoolType  string   `json:"pool_type"` // admin | readonly | sync | monitor | archive
	Passwords []string `json:"passwords"`
	Append    bool     `json:"append,omitempty"`
}

type ProbePoolImportPresetsReq struct {
	Roles []string `json:"roles,omitempty"` // empty = all 5 ops roles (admin, readonly, sync, monitor, archive)
}

type ProbePoolImportItem struct {
	PoolType   string `json:"pool_type"`
	PresetName string `json:"preset_name"`
	Added      int    `json:"added"`
	TotalCount int    `json:"total_count"`
}

type ProbePoolImportPresetsResp struct {
	Imported []ProbePoolImportItem `json:"imported"`
	Skipped  []string              `json:"skipped,omitempty"`
}

type ClusterTenantGapItem struct {
	TenantName     string `json:"tenant_name"`
	CompatMode     string `json:"compat_mode"`
	Status         string `json:"status"` // managed | unmanaged | ignored | drift
	IgnoreReason   string `json:"ignore_reason,omitempty"`
	AccountCount   int    `json:"account_count"`
	HasAdmin       bool   `json:"has_admin"`
	HasReadonly    bool   `json:"has_readonly"`
	UnmanagedCount int    `json:"unmanaged_count"`
}

type ClusterTenantCoverageResp struct {
	DriftCount     int                    `json:"drift_count"`
	DriftWarning   string                 `json:"drift_warning,omitempty"`
	ClusterName    string                 `json:"cluster_name"`
	Source         string                 `json:"source"` // ocp | sys
	TotalRemote    int                    `json:"total_remote"`
	ManagedCount   int                    `json:"managed_count"`
	UnmanagedCount int                    `json:"unmanaged_count"`
	IgnoredCount   int                    `json:"ignored_count"`
	Items          []ClusterTenantGapItem `json:"items"`
}

type OnboardClusterReq struct {
	ClusterName          string              `json:"cluster_name"`
	TenantNames          []string            `json:"tenant_names,omitempty"` // empty = all unmanaged non-ignored tenants
	AdminPasswords       []string            `json:"admin_passwords,omitempty"`
	ReadonlyPasswords    []string            `json:"readonly_passwords,omitempty"`
	RolePasswords        map[string][]string `json:"role_passwords,omitempty"`
	UseSavedAdminPool    bool                `json:"use_saved_admin_pool,omitempty"`
	UseSavedReadonlyPool bool                `json:"use_saved_readonly_pool,omitempty"`
	UseSavedOpsPools     bool                `json:"use_saved_ops_pools,omitempty"`
	TryUsernameAsBizPwd  bool                `json:"try_username_as_biz_pwd,omitempty"`
	Concurrency          int                 `json:"concurrency,omitempty"`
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
	ClusterName          string              `json:"cluster_name"`
	TenantName           string              `json:"tenant_name"`
	ReadonlyPasswords    []string            `json:"readonly_passwords,omitempty"`
	RolePasswords        map[string][]string `json:"role_passwords,omitempty"`
	TargetRoles          []string            `json:"target_roles,omitempty"` // empty = all ops roles (readonly, sync, monitor, archive)
	Mode                 string              `json:"mode,omitempty"`         // rescan_and_probe (default) | probe_only
	UseSavedReadonlyPool bool                `json:"use_saved_readonly_pool,omitempty"`
	UseSavedOpsPools     bool                `json:"use_saved_ops_pools,omitempty"`
	TryUsernameAsBizPwd  bool                `json:"try_username_as_biz_pwd,omitempty"`
}

type RescanTenantResp struct {
	ClusterName        string `json:"cluster_name"`
	TenantName         string `json:"tenant_name"`
	NewAccounts        int    `json:"new_accounts"`
	NewlyManaged       int    `json:"newly_managed"`
	TotalAccounts      int    `json:"total_accounts"`
	RemainingUnmanaged int    `json:"remaining_unmanaged"`
	Message            string `json:"message,omitempty"`
}

type TenantKeyTarget struct {
	ClusterName string `json:"cluster_name"`
	TenantName  string `json:"tenant_name"`
}

type BatchRescanReq struct {
	ClusterName         string              `json:"cluster_name,omitempty"`
	Targets             []TenantKeyTarget   `json:"targets,omitempty"`
	GapFilter           string              `json:"gap_filter,omitempty"` // all_gaps | ops_gaps | missing_ro | all
	Mode                string              `json:"mode,omitempty"`       // rescan_and_probe | probe_only
	TargetRoles         []string            `json:"target_roles,omitempty"`
	UseSavedOpsPools    bool                `json:"use_saved_ops_pools,omitempty"`
	RolePasswords       map[string][]string `json:"role_passwords,omitempty"`
	TryUsernameAsBizPwd bool                `json:"try_username_as_biz_pwd,omitempty"`
	Concurrency         int                 `json:"concurrency,omitempty"`
}

type BatchRescanItem struct {
	ClusterName        string `json:"cluster_name"`
	TenantName         string `json:"tenant_name"`
	Status             string `json:"status"` // success | skipped | failed
	NewAccounts        int    `json:"new_accounts"`
	NewlyManaged       int    `json:"newly_managed"`
	RemainingUnmanaged int    `json:"remaining_unmanaged"`
	Message            string `json:"message,omitempty"`
}

type BatchRescanResp struct {
	Mode               string            `json:"mode"`
	TotalTenants       int               `json:"total_tenants"`
	SucceededTenants   int               `json:"succeeded_tenants"`
	SkippedTenants     int               `json:"skipped_tenants"`
	FailedTenants      int               `json:"failed_tenants"`
	NewAccounts        int               `json:"new_accounts"`
	NewlyManaged       int               `json:"newly_managed"`
	RemainingUnmanaged int               `json:"remaining_unmanaged"`
	Results            []BatchRescanItem `json:"results"`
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
	CompatMode   string             `json:"compat_mode" yaml:"compat_mode"`     // "" (cluster) | mysql | oracle
	WorkloadType string             `json:"workload_type" yaml:"workload_type"` // "" (<4.4 or cluster) | oltp | htap | olap
	OCPLoadType  string             `json:"ocp_load_type,omitempty" yaml:"ocp_load_type,omitempty"`
	IsDefault    bool               `json:"is_default" yaml:"is_default"`
	Description  string             `json:"description,omitempty" yaml:"description,omitempty"`
	Items        []BaselineItemInfo `json:"items,omitempty" yaml:"items,omitempty"`
	UpdatedAt    time.Time          `json:"updated_at,omitempty" yaml:"-"`
}

type BaselineImportReq struct {
	Mode     string                `json:"mode"` // merge | replace
	DryRun   bool                  `json:"dry_run,omitempty"`
	Profiles []BaselineProfileInfo `json:"profiles"`
}

type BaselineImportProfilePreview struct {
	Name         string `json:"name"`
	Scope        string `json:"scope"`
	OBVersion    string `json:"ob_version"`
	CompatMode   string `json:"compat_mode"`
	WorkloadType string `json:"workload_type"`
	Action       string `json:"action"` // create | update
	ItemsAdded   int    `json:"items_added"`
	ItemsUpdated int    `json:"items_updated"`
	ItemsKept    int    `json:"items_kept"`
	ItemsRemoved int    `json:"items_removed"`
}

type BaselineImportResp struct {
	Mode            string                         `json:"mode"`
	DryRun          bool                           `json:"dry_run"`
	ProfilesCreated int                            `json:"profiles_created"`
	ProfilesUpdated int                            `json:"profiles_updated"`
	ItemsAdded      int                            `json:"items_added"`
	ItemsUpdated    int                            `json:"items_updated"`
	ItemsKept       int                            `json:"items_kept"`
	ItemsRemoved    int                            `json:"items_removed"`
	Previews        []BaselineImportProfilePreview `json:"previews,omitempty"`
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
	OCPSourceName      string                `json:"ocp_source_name,omitempty"`
	OCPAdminConfigured bool                  `json:"ocp_admin_configured"`
	Zones              []OCPZoneInfo         `json:"zones"`
	ExistingTenants    []string              `json:"existing_tenants,omitempty"`
	KnownSystemAliases []string              `json:"known_system_aliases,omitempty"`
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
	SkipLoadType     bool                    `json:"skip_load_type,omitempty"`
	BaselineName     string                  `json:"baseline_name,omitempty"`
	SkipBaseline     bool                    `json:"skip_baseline,omitempty"`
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
	Status    string `json:"status"` // pending | success | skipped | warning | failed
	Detail    string `json:"detail,omitempty"`
	SQLMasked string `json:"sql_masked,omitempty"`
}

// WarningSteps returns non-blocking warning steps (e.g., tenant_param / global_var failures).
func (j ProvisionJobInfo) WarningSteps() []ProvisionStepStatus {
	var out []ProvisionStepStatus
	for _, st := range j.Steps {
		if st.Status == "warning" {
			out = append(out, st)
		}
	}
	return out
}

// FailedSteps returns blocking failed steps.
func (j ProvisionJobInfo) FailedSteps() []ProvisionStepStatus {
	var out []ProvisionStepStatus
	for _, st := range j.Steps {
		if st.Status == "failed" {
			out = append(out, st)
		}
	}
	return out
}

// DisplayStage returns a concise stage label that surfaces warning counts on completed jobs.
func (j ProvisionJobInfo) DisplayStage() string {
	if j.Stage == "completed" {
		if n := len(j.WarningSteps()); n > 0 {
			return fmt.Sprintf("completed (⚠%d)", n)
		}
	}
	return j.Stage
}

type ProvisionJobInfo struct {
	ID           string                `json:"id"`
	OSUser       string                `json:"os_user"`
	ClusterName  string                `json:"cluster_name"`
	TenantName   string                `json:"tenant_name"`
	SystemAlias  string                `json:"system_alias"`
	CompatMode   string                `json:"compat_mode"`
	WorkloadType string                `json:"workload_type"`
	OCPTaskID         int64                 `json:"ocp_task_id"`
	Stage             string                `json:"stage"` // ocp_creating | ocp_ready | initializing | completed | failed | abandoned
	CanResume         bool                  `json:"can_resume"`
	ResumeBlockReason string                `json:"resume_block_reason,omitempty"`
	Plan              *ProvisionPlanResp    `json:"plan,omitempty"`
	Steps             []ProvisionStepStatus `json:"steps,omitempty"`
	ErrorMessage      string                `json:"error_message,omitempty"`
	CreatedAt         time.Time             `json:"created_at"`
	UpdatedAt         time.Time             `json:"updated_at"`
}

type CloseProvisionJobReq struct {
	Reason string `json:"reason,omitempty"`
}

type ProvisionHandoffReq struct {
	VaultPassphrase string `json:"vault_passphrase,omitempty"`
	IncludeROPass   bool   `json:"include_ro_pass"`
}

type ProvisionHandoffResp struct {
	JobID                string `json:"job_id"`
	ClusterName          string `json:"cluster_name"`
	TenantName           string `json:"tenant_name"`
	SystemAlias          string `json:"system_alias"`
	SecurityText         string `json:"security_text"` // prod: ONLY biz users (system name + 3-part user + password); test: empty
	SecurityTextRedacted bool   `json:"security_text_redacted,omitempty"`
	DevText              string `json:"dev_text"` // prod: biz users (NO password) + readonly users; test: biz users (WITH password) + readonly users
}

type ProvisionExecResp struct {
	Job          ProvisionJobInfo      `json:"job"`
	OCPDuration  string                `json:"ocp_duration,omitempty"`
	InitDuration string                `json:"init_duration,omitempty"`
	Handoff      *ProvisionHandoffResp `json:"handoff,omitempty"`
}

// --- Safe Data Transfer (Quick Export + Pro obdumper/obloader) & Task Center ---

type InspectDatabasesReq struct {
	ClusterName     string `json:"cluster_name"`
	TenantName      string `json:"tenant_name"`
	AccountTarget   string `json:"account_target,omitempty"`
	IncludeFiltered bool   `json:"include_filtered,omitempty"`
}

type InspectDatabasesResp struct {
	ClusterName   string   `json:"cluster_name"`
	TenantName    string   `json:"tenant_name"`
	CompatMode    string   `json:"compat_mode"`
	Databases     []string `json:"databases"`
	FilteredCount int      `json:"filtered_count,omitempty"`
}

type DBObjectInfo struct {
	ObjectType string `json:"object_type"` // TABLE | VIEW | PROCEDURE | FUNCTION | TRIGGER | SEQUENCE | SYNONYM | TYPE | PACKAGE ...
	ObjectName string `json:"object_name"`
	EstRows    int64  `json:"est_rows,omitempty"`
}

type InspectObjectsReq struct {
	ClusterName   string   `json:"cluster_name"`
	TenantName    string   `json:"tenant_name"`
	AccountTarget string   `json:"account_target,omitempty"`
	Database      string   `json:"database"`
	ObjectTypes   []string `json:"object_types,omitempty"` // empty = TABLE
}

type InspectObjectsResp struct {
	Database string         `json:"database"`
	Objects  []DBObjectInfo `json:"objects"`
}

type ValidateObjectsReq struct {
	ClusterName   string   `json:"cluster_name"`
	TenantName    string   `json:"tenant_name"`
	AccountTarget string   `json:"account_target,omitempty"`
	Database      string   `json:"database"`
	ObjectType    string   `json:"object_type,omitempty"` // default TABLE
	ObjectNames   []string `json:"object_names"`
}

type ValidateObjectsResp struct {
	Valid   []DBObjectInfo `json:"valid"`
	Missing []string       `json:"missing"`
}

type DumpSourceMeta struct {
	Version      string    `json:"version"`
	ClusterName  string    `json:"cluster_name"`
	TenantName   string    `json:"tenant_name"`
	SystemAlias  string    `json:"system_alias,omitempty"`
	CompatMode   string    `json:"compat_mode"`
	Database     string    `json:"database"`
	ContentMode  string    `json:"content_mode"` // data | ddl | ddl_data
	Format       string    `json:"format"`       // csv | sql | cut | ddl
	Objects      []string  `json:"objects,omitempty"`
	ObjectTypes  []string  `json:"object_types,omitempty"`
	ExportedBy   string    `json:"exported_by"`
	ExportedAt   time.Time `json:"exported_at"`
}

type TransferDumpReq struct {
	Engine              string   `json:"engine"`                        // quick | obdumper
	ClusterName         string   `json:"cluster_name"`
	TenantName          string   `json:"tenant_name"`
	AccountTarget       string   `json:"account_target,omitempty"`
	Database            string   `json:"database"`
	ContentMode         string   `json:"content_mode"`                  // data | ddl | ddl_data | query
	Format              string   `json:"format"`                        // quick: xlsx|csv|sql|md|txt|json ; pro: csv|sql|cut|ddl
	AllObjects          bool     `json:"all_objects,omitempty"`         // --all
	ObjectTypes         []string `json:"object_types,omitempty"`        // TABLE, VIEW, PROCEDURE, FUNCTION, TRIGGER, SEQUENCE...
	ObjectNames         []string `json:"object_names,omitempty"`        // specific object names
	ExcludeTables       []string `json:"exclude_tables,omitempty"`      // --exclude-table
	QuerySQL            string   `json:"query_sql,omitempty"`           // --query-sql or quick SQL export
	Where               string   `json:"where,omitempty"`               // --where
	Partition           string   `json:"partition,omitempty"`           // --partition
	IncludeColumns      []string `json:"include_columns,omitempty"`
	ExcludeColumns      []string `json:"exclude_columns,omitempty"`
	OutputPath          string   `json:"output_path"`                   // file path for quick, dir path for obdumper
	ColumnSplitter      string   `json:"column_splitter,omitempty"`     // CSV/CUT splitter
	ColumnQuote         string   `json:"column_quote,omitempty"`        // CSV quote / <4.3.5 delimiter
	FileEncoding        string   `json:"file_encoding,omitempty"`       // UTF-8 | GBK
	BlockSizeMB         int      `json:"block_size_mb,omitempty"`       // --block-size
	SkipHeader          bool     `json:"skip_header,omitempty"`
	Compress            bool     `json:"compress,omitempty"`
	WeakRead            bool     `json:"weak_read,omitempty"`
	WeakReadOverride    *bool    `json:"weak_read_override,omitempty"`
	Thread              int      `json:"thread,omitempty"`
	Mem                 string   `json:"mem,omitempty"`
	ToolVersion         string   `json:"tool_version,omitempty"`        // admin override only
	IncludeDDLInSQL     bool     `json:"include_ddl_in_sql,omitempty"`  // quick .sql option
	Background          bool     `json:"background,omitempty"`
	Verbose             bool     `json:"verbose,omitempty"`
}

type TransferLoadReq struct {
	ClusterName     string            `json:"cluster_name"`
	TenantName      string            `json:"tenant_name"`
	AccountTarget   string            `json:"account_target,omitempty"`
	Database        string            `json:"database"`
	SourceType      string            `json:"source_type"`               // dump_dir | external_csv | sql_file
	InputPath       string            `json:"input_path"`
	ContentMode     string            `json:"content_mode"`              // data | ddl | ddl_data
	Format          string            `json:"format"`                    // csv | sql | cut | ddl
	TableNames      []string          `json:"table_names,omitempty"`     // target table(s)
	RemapTables     map[string]string `json:"remap_tables,omitempty"`    // old->new (--remap-table)
	ColumnSplitter  string            `json:"column_splitter,omitempty"`
	ColumnQuote     string            `json:"column_quote,omitempty"`
	FileEncoding    string            `json:"file_encoding,omitempty"`
	SkipHeader      int               `json:"skip_header,omitempty"`
	SkipFooter      int               `json:"skip_footer,omitempty"`
	DateFormat      string            `json:"date_format,omitempty"`
	MaxErrors       int               `json:"max_errors,omitempty"`
	MaxDiscards     int               `json:"max_discards,omitempty"`
	MaxTPS          int               `json:"max_tps,omitempty"`
	BatchSize       int               `json:"batch_size,omitempty"`
	Thread          int               `json:"thread,omitempty"`
	Mem             string            `json:"mem,omitempty"`
	ToolVersion     string            `json:"tool_version,omitempty"`
	ConfirmTarget   string            `json:"confirm_target"`            // MUST equal "<cluster>/<tenant>"
	Background      bool              `json:"background,omitempty"`
	Verbose         bool              `json:"verbose,omitempty"`
}

type TransferPreflightReq struct {
	TaskType string           `json:"task_type"` // dump | load
	Dump     *TransferDumpReq `json:"dump,omitempty"`
	Load     *TransferLoadReq `json:"load,omitempty"`
}

type TransferPreflightCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok | warn | error
	Message string `json:"message"`
}

type TransferPreflightResp struct {
	OK                 bool                     `json:"ok"`
	HasWarnings        bool                     `json:"has_warnings"`
	ResolvedToolTag    string                   `json:"resolved_tool_tag,omitempty"`
	ResolvedToolDir    string                   `json:"resolved_tool_dir,omitempty"`
	EffectiveThread    int                      `json:"effective_thread,omitempty"`
	EffectiveMem       string                   `json:"effective_mem,omitempty"`
	EffectiveWeakRead  bool                     `json:"effective_weak_read,omitempty"`
	EstimatedRows      int64                    `json:"estimated_rows,omitempty"`
	SuggestSwitchToPro bool                     `json:"suggest_switch_to_pro,omitempty"`
	SourceMeta         *DumpSourceMeta          `json:"source_meta,omitempty"`
	CrossTenantWarning string                   `json:"cross_tenant_warning,omitempty"`
	EquivalentCLI      string                   `json:"equivalent_cli"`
	Checks             []TransferPreflightCheck `json:"checks"`
}

type TransferTaskInfo struct {
	ID            string     `json:"id"`
	TaskType      string     `json:"task_type"` // dump | load
	Engine        string     `json:"engine"`    // quick | obdumper | obloader
	OSUID         uint32     `json:"os_uid"`
	OSUser        string     `json:"os_user"`
	ClusterName   string     `json:"cluster_name"`
	TenantName    string     `json:"tenant_name"`
	AccountUser   string     `json:"account_user"`
	ToolVersion   string     `json:"tool_version"`
	ParamsSummary string     `json:"params_summary"`
	OutputOrInput string     `json:"output_or_input"`
	Status        string     `json:"status"` // running | success | failed | canceled
	LogPath       string     `json:"log_path"`
	ProgressLine  string     `json:"progress_line,omitempty"`
	RowsProcessed int64      `json:"rows_processed,omitempty"`
	BytesWritten  int64      `json:"bytes_written,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

type TransferTaskLogsResp struct {
	TaskID       string `json:"task_id"`
	Status       string `json:"status"`
	ProgressLine string `json:"progress_line,omitempty"`
	Content      string `json:"content"`
	Truncated    bool   `json:"truncated,omitempty"`
}

// --- Baseline Drift Inspection (Diff) & Controlled Alignment Fix ---

type UpdateTenantWorkloadReq struct {
	ClusterName  string `json:"cluster_name"`
	TenantName   string `json:"tenant_name"`
	WorkloadType string `json:"workload_type"` // tp | ap | common
}

type BaselineDiffReq struct {
	Scope        string `json:"scope"`                   // tenant | cluster (default: tenant)
	ClusterName  string `json:"cluster_name"`
	TenantName   string `json:"tenant_name,omitempty"`   // required when scope == tenant
	BaselineName string `json:"baseline_name,omitempty"` // optional explicit override
	WorkloadType string `json:"workload_type,omitempty"` // optional temporary override for OB >= 4.4
}

type BaselineDiffItem struct {
	ItemKind      string `json:"item_kind"`                // cluster_param | tenant_param | global_var
	ParamName     string `json:"param_name"`
	ExpectedValue string `json:"expected_value"`
	ActualValue   string `json:"actual_value"`
	Status        string `json:"status"`                   // MATCH | DRIFT | MISSING
	EditLevel     string `json:"edit_level"`               // DYNAMIC_EFFECTIVE | STATIC_EFFECTIVE | READONLY | DYNAMIC_GLOBAL_VAR
	CanOnlineFix  bool   `json:"can_online_fix"`
	BlockReason   string `json:"block_reason,omitempty"`
	FixSQL        string `json:"fix_sql,omitempty"`
	RollbackSQL   string `json:"rollback_sql,omitempty"`
	Comment       string `json:"comment,omitempty"`
}

type BaselineDiffResp struct {
	Scope               string             `json:"scope"` // tenant | cluster
	ClusterName         string             `json:"cluster_name"`
	TenantName          string             `json:"tenant_name,omitempty"`
	SystemAlias         string             `json:"system_alias,omitempty"`
	OBVersion           string             `json:"ob_version"`
	CompatMode          string             `json:"compat_mode,omitempty"`
	WorkloadType        string             `json:"workload_type,omitempty"`
	NeedsWorkloadPrompt bool               `json:"needs_workload_prompt,omitempty"`
	BaselineName        string             `json:"baseline_name"`
	MatchCount          int                `json:"match_count"`
	DriftCount          int                `json:"drift_count"`
	MissingCount        int                `json:"missing_count"`
	FixableCount        int                `json:"fixable_count"`
	Items               []BaselineDiffItem `json:"items"`
	FullFixSQL          string             `json:"full_fix_sql,omitempty"`
	FullRollbackSQL     string             `json:"full_rollback_sql,omitempty"`
	ErrorMessage        string             `json:"error_message,omitempty"`
}

type BaselineBatchDiffReq struct {
	ClusterName    string `json:"cluster_name,omitempty"` // empty = all managed clusters/tenants
	IncludeCluster bool   `json:"include_cluster"`        // also inspect cluster-level params
	BaselineName   string `json:"baseline_name,omitempty"`
}

type BaselineBatchDiffResp struct {
	TotalTargets int                `json:"total_targets"`
	CleanTargets int                `json:"clean_targets"`
	DriftTargets int                `json:"drift_targets"`
	ErrorTargets int                `json:"error_targets"`
	Results      []BaselineDiffResp `json:"results"`
}

type BaselineFixSelection struct {
	ItemKind      string `json:"item_kind"`
	ParamName     string `json:"param_name"`
	ExpectedValue string `json:"expected_value"`
}

type BaselineFixReq struct {
	Scope         string                 `json:"scope"` // tenant | cluster
	ClusterName   string                 `json:"cluster_name"`
	TenantName    string                 `json:"tenant_name,omitempty"`
	BaselineName  string                 `json:"baseline_name,omitempty"`
	ConfirmTarget string                 `json:"confirm_target"` // required in prod: "<cluster>" or "<cluster>/<tenant>"
	Items         []BaselineFixSelection `json:"items"`
}

type BaselineFixItemResult struct {
	ItemKind    string `json:"item_kind"`
	ParamName   string `json:"param_name"`
	OldValue    string `json:"old_value"`
	NewValue    string `json:"new_value"`
	ActualAfter string `json:"actual_after,omitempty"`
	Status      string `json:"status"` // success | blocked | failed
	Verified    bool   `json:"verified"`
	FixSQL      string `json:"fix_sql,omitempty"`
	RollbackSQL string `json:"rollback_sql,omitempty"`
	Message     string `json:"message,omitempty"`
}

type BaselineFixResp struct {
	Scope           string                  `json:"scope"`
	ClusterName     string                  `json:"cluster_name"`
	TenantName      string                  `json:"tenant_name,omitempty"`
	BaselineName    string                  `json:"baseline_name,omitempty"`
	Succeeded       int                     `json:"succeeded"`
	Failed          int                     `json:"failed"`
	Blocked         int                     `json:"blocked"`
	HasGlobalVar    bool                    `json:"has_global_var,omitempty"`
	Results         []BaselineFixItemResult `json:"results"`
	RollbackScript  string                  `json:"rollback_script,omitempty"`
}

// --- Global Filter Rules, Account Role Rules & Existing Inventory Reconcile ---

type GlobalFilterRuleInfo struct {
	ID         int64  `json:"id"`
	RuleKind   string `json:"rule_kind"`   // system_user | system_db
	CompatMode string `json:"compat_mode"` // all | mysql | oracle
	Pattern    string `json:"pattern"`
	Enabled    bool   `json:"enabled"`
	IsBuiltin  bool   `json:"is_builtin"`
	Remark     string `json:"remark,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

type AccountRoleRuleInfo struct {
	ID        int64  `json:"id"`
	RoleType  string `json:"role_type"` // sync | monitor | archive | readonly | biz
	Pattern   string `json:"pattern"`
	Priority  int    `json:"priority"`
	Enabled   bool   `json:"enabled"`
	IsBuiltin bool   `json:"is_builtin"`
	Remark    string `json:"remark,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type UpsertFilterRuleReq struct {
	RuleKind   string `json:"rule_kind"`
	CompatMode string `json:"compat_mode"`
	Pattern    string `json:"pattern"`
	Remark     string `json:"remark,omitempty"`
}

type UpsertRoleRuleReq struct {
	RoleType string `json:"role_type"`
	Pattern  string `json:"pattern"`
	Priority int    `json:"priority,omitempty"`
	Remark   string `json:"remark,omitempty"`
}

type ToggleRuleReq struct {
	Enabled bool `json:"enabled"`
}

type ReconcileAccountsReq struct {
	ClusterName         string `json:"cluster_name,omitempty"`
	TenantName          string `json:"tenant_name,omitempty"`
	DryRun              bool   `json:"dry_run"`
	IncludeManagedRoles bool   `json:"include_managed_roles,omitempty"`
}

type ReconcilePruneItem struct {
	AccountID        int64  `json:"account_id"`
	ClusterName      string `json:"cluster_name"`
	TenantName       string `json:"tenant_name"`
	CompatMode       string `json:"compat_mode"`
	Username         string `json:"username"`
	OldRole          string `json:"old_role"`
	CredentialStatus string `json:"credential_status"`
	MatchedPattern   string `json:"matched_pattern"`
}

type ReconcileRoleChangeItem struct {
	AccountID        int64  `json:"account_id"`
	ClusterName      string `json:"cluster_name"`
	TenantName       string `json:"tenant_name"`
	CompatMode       string `json:"compat_mode"`
	Username         string `json:"username"`
	CredentialStatus string `json:"credential_status"`
	OldRole          string `json:"old_role"`
	NewRole          string `json:"new_role"`
	Reason           string `json:"reason"`
}

type ReconcileAccountsResp struct {
	DryRun          bool                      `json:"dry_run"`
	TenantsScanned  int                       `json:"tenants_scanned"`
	LiveGrantHits   int                       `json:"live_grant_hits"`
	OfflineFallback int                       `json:"offline_fallback"`
	PruneItems      []ReconcilePruneItem      `json:"prune_items"`
	RoleChanges     []ReconcileRoleChangeItem `json:"role_changes"`
	PrunedCount     int                       `json:"pruned_count"`
	UpdatedCount    int                       `json:"updated_count"`
	Warnings        []string                  `json:"warnings,omitempty"`
}

// --- 导数与磁盘保护策略配置 ---

type TransferPolicyInfo struct {
	DefaultExportDir         string `json:"default_export_dir"`
	EffectiveExportDir       string `json:"effective_export_dir,omitempty"`
	EnforceExportDirNonAdmin bool   `json:"enforce_export_dir_for_non_admin"`
	MinFreeDiskMB            uint64 `json:"min_free_disk_mb"`
	MaxDiskUsagePercent      int    `json:"max_disk_usage_percent"`
	ViewerMaxThread          int    `json:"viewer_max_thread"`
	OperatorMaxThread        int    `json:"operator_max_thread"`
	AdminMaxThread           int    `json:"admin_max_thread"`
	ViewerMaxMem             string `json:"viewer_max_mem"`
	OperatorMaxMem           string `json:"operator_max_mem"`
	AdminMaxMem              string `json:"admin_max_mem"`
	ViewerMaxFileSize        string `json:"viewer_max_file_size"`
	OperatorMaxFileSize      string `json:"operator_max_file_size"`
	AdminMaxFileSize         string `json:"admin_max_file_size"`
	QuickExportMaxRows       int    `json:"quick_export_max_rows"`
	TaskRetentionDays        int    `json:"task_retention_days"`
	HasOverrides             bool   `json:"has_overrides"`
	UpdatedAt                string `json:"updated_at,omitempty"`
}

type TransferPolicyUpdateReq struct {
	DefaultExportDir         *string `json:"default_export_dir,omitempty"`
	EnforceExportDirNonAdmin *bool   `json:"enforce_export_dir_for_non_admin,omitempty"`
	MinFreeDiskMB            *uint64 `json:"min_free_disk_mb,omitempty"`
	MaxDiskUsagePercent      *int    `json:"max_disk_usage_percent,omitempty"`
	ViewerMaxThread          *int    `json:"viewer_max_thread,omitempty"`
	OperatorMaxThread        *int    `json:"operator_max_thread,omitempty"`
	AdminMaxThread           *int    `json:"admin_max_thread,omitempty"`
	ViewerMaxMem             *string `json:"viewer_max_mem,omitempty"`
	OperatorMaxMem           *string `json:"operator_max_mem,omitempty"`
	AdminMaxMem              *string `json:"admin_max_mem,omitempty"`
	ViewerMaxFileSize        *string `json:"viewer_max_file_size,omitempty"`
	OperatorMaxFileSize      *string `json:"operator_max_file_size,omitempty"`
	AdminMaxFileSize         *string `json:"admin_max_file_size,omitempty"`
	QuickExportMaxRows       *int    `json:"quick_export_max_rows,omitempty"`
	TaskRetentionDays        *int    `json:"task_retention_days,omitempty"`
}

// --- 生产连接安全与性能护栏策略及熔断观测 ---

type GuardPolicyInfo struct {
	Env                         string `json:"env"`
	SysMaxConcurrency           int    `json:"sys_max_concurrency"`
	ClusterMaxConcurrency       int    `json:"cluster_max_concurrency"`
	TenantMaxConcurrency        int    `json:"tenant_max_concurrency"`
	QueueWaitSeconds            int    `json:"queue_wait_seconds"`
	TransferGlobalMax           int    `json:"transfer_global_max"`
	TransferTenantMax           int    `json:"transfer_tenant_max"`
	AuthFailThresholdSys        int    `json:"auth_fail_threshold_sys"`
	AuthFailThresholdTenant     int    `json:"auth_fail_threshold_tenant"`
	AuthCooldownMinutes         int    `json:"auth_cooldown_minutes"`
	MaxOnboardProbeAttempts     int    `json:"max_onboard_probe_attempts"`
	InternalQueryTimeoutSeconds int    `json:"internal_query_timeout_seconds"`
	ExecMaxRows                 int    `json:"exec_max_rows"`
	PTYIdleTimeoutMinutes       int    `json:"pty_idle_timeout_minutes"`
	HasOverrides                bool   `json:"has_overrides"`
	UpdatedAt                   string `json:"updated_at,omitempty"`
}

type GuardPolicyUpdateReq struct {
	SysMaxConcurrency           *int `json:"sys_max_concurrency,omitempty"`
	ClusterMaxConcurrency       *int `json:"cluster_max_concurrency,omitempty"`
	TenantMaxConcurrency        *int `json:"tenant_max_concurrency,omitempty"`
	QueueWaitSeconds            *int `json:"queue_wait_seconds,omitempty"`
	TransferGlobalMax           *int `json:"transfer_global_max,omitempty"`
	TransferTenantMax           *int `json:"transfer_tenant_max,omitempty"`
	AuthFailThresholdSys        *int `json:"auth_fail_threshold_sys,omitempty"`
	AuthFailThresholdTenant     *int `json:"auth_fail_threshold_tenant,omitempty"`
	AuthCooldownMinutes         *int `json:"auth_cooldown_minutes,omitempty"`
	MaxOnboardProbeAttempts     *int `json:"max_onboard_probe_attempts,omitempty"`
	InternalQueryTimeoutSeconds *int `json:"internal_query_timeout_seconds,omitempty"`
	ExecMaxRows                 *int `json:"exec_max_rows,omitempty"`
	PTYIdleTimeoutMinutes       *int `json:"pty_idle_timeout_minutes,omitempty"`
}

type AuthCircuitBreakerItem struct {
	ClusterName   string `json:"cluster_name"`
	TenantName    string `json:"tenant_name"`
	Username      string `json:"username"`
	FailCount     int    `json:"fail_count"`
	Threshold     int    `json:"threshold"`
	LastError     string `json:"last_error,omitempty"`
	CooldownUntil string `json:"cooldown_until,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
	IsActive      bool   `json:"is_active"`
}

type ActiveSessionItem struct {
	Kind        string `json:"kind"` // query | pty | transfer
	ID          string `json:"id"`
	ClusterName string `json:"cluster_name"`
	TenantName  string `json:"tenant_name"`
	Username    string `json:"username,omitempty"`
	OSUser      string `json:"os_user,omitempty"`
	Op          string `json:"op,omitempty"`
	StartedAt   string `json:"started_at"`
}

type GuardStatusResp struct {
	Policy          GuardPolicyInfo          `json:"policy"`
	ActiveQueries   int                      `json:"active_queries"`
	ActivePTYs      int                      `json:"active_ptys"`
	ActiveTransfers int                      `json:"active_transfers"`
	ActiveItems     []ActiveSessionItem      `json:"active_items"`
	Breakers        []AuthCircuitBreakerItem `json:"breakers"`
}

type GuardUnlockReq struct {
	ClusterName string `json:"cluster_name,omitempty"`
	TenantName  string `json:"tenant_name,omitempty"`
	Username    string `json:"username,omitempty"`
	All         bool   `json:"all,omitempty"`
}

type GuardUnlockResp struct {
	UnlockedCount int    `json:"unlocked_count"`
	Message       string `json:"message"`
}

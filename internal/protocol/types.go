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

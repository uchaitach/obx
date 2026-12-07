package protocol

type TenantReconcileReq struct {
	ClusterName      string                `json:"cluster_name,omitempty"`
	DryRun           *bool                 `json:"dry_run,omitempty"`
	TenantIDs        []int64               `json:"tenant_ids,omitempty"`
	ExpectedChanges  []TenantReconcileItem `json:"expected_changes,omitempty"`
	AllowEmptyRemote bool                  `json:"allow_empty_remote,omitempty"`
	VaultPassphrase  string                `json:"vault_passphrase,omitempty"`
}

type TenantReconcileItem struct {
	TenantID      int64  `json:"tenant_id,omitempty"`
	TenantName    string `json:"tenant_name"`
	NewName       string `json:"new_name,omitempty"`
	Action        string `json:"action"`
	OBTenantID    int64  `json:"ob_tenant_id,omitempty"`
	OCPTenantID   int64  `json:"ocp_tenant_id,omitempty"`
	RemoteStatus  string `json:"remote_status,omitempty"`
	MissingReason string `json:"missing_reason,omitempty"`
	DependsOn     int64  `json:"depends_on,omitempty"`
}

type TenantReconcileCluster struct {
	EmptyRemoteBlocked bool                  `json:"empty_remote_blocked,omitempty"`
	ClusterName        string                `json:"cluster_name"`
	Source             string                `json:"source,omitempty"`
	Warnings           []string              `json:"warnings,omitempty"`
	Error              string                `json:"error,omitempty"`
	Items              []TenantReconcileItem `json:"items"`
}

type TenantReconcileResp struct {
	Clusters []TenantReconcileCluster `json:"clusters"`
	Applied  int                      `json:"applied"`
}

type TenantPurgeReq struct {
	TenantIDs       []int64 `json:"tenant_ids"`
	VaultPassphrase string  `json:"vault_passphrase,omitempty"`
}

type TenantPurgeResp struct {
	DeletedTenants  int `json:"deleted_tenants"`
	DeletedAccounts int `json:"deleted_accounts"`
	DeletedTasks    int `json:"deleted_tasks"`
}

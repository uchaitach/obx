package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"obtool/internal/onboard"
	"obtool/internal/protocol"
	"obtool/internal/ptyrunner"
)

type ctxVaultPassKey struct{}

// APIError 表示服务端返回的结构化 HTTP 错误。
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
}

// WithVaultPassphrase 将 Vault 密码附着到请求上下文，供服务端安全门禁校验。
func WithVaultPassphrase(ctx context.Context, pass string) context.Context {
	return context.WithValue(ctx, ctxVaultPassKey{}, pass)
}

// VaultPassphraseFromContext 提取附着在上下文中的 Vault 密码。
func VaultPassphraseFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(ctxVaultPassKey{}).(string)
	return v, ok && v != ""
}

// IsVaultPassphraseRequired 判断错误是否为服务端要求输入 Vault 密码。
func IsVaultPassphraseRequired(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == protocol.ErrCodeVaultPassphraseRequired
}

// IsInvalidVaultPassphrase 判断错误是否为 Vault 密码校验失败。
func IsInvalidVaultPassphrase(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == protocol.ErrCodeInvalidVaultPassphrase
}

type Client struct {
	socketPath string
	httpClient *http.Client
}

func New(socketPath string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
		},
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, respOut any) error {
	return c.doJSONWithClient(ctx, c.httpClient, method, path, reqBody, respOut)
}

func (c *Client) doJSONWithTimeout(ctx context.Context, timeout time.Duration, method, path string, reqBody, respOut any) error {
	hc := &http.Client{
		Transport: c.httpClient.Transport,
		Timeout:   timeout,
	}
	return c.doJSONWithClient(ctx, hc, method, path, reqBody, respOut)
}

func (c *Client) doJSONWithClient(ctx context.Context, hc *http.Client, method, path string, reqBody, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://obxd"+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if pass, ok := VaultPassphraseFromContext(ctx); ok {
		req.Header.Set(protocol.HeaderVaultPassphrase, pass)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("connect obxd (%s): %w", c.socketPath, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var er protocol.ErrorResponse
		if json.Unmarshal(raw, &er) == nil && er.Error != "" {
			return &APIError{StatusCode: resp.StatusCode, Code: er.Code, Message: er.Error}
		}
		return &APIError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	if respOut != nil && len(raw) > 0 {
		return json.Unmarshal(raw, respOut)
	}
	return nil
}

func (c *Client) SessionProfile(ctx context.Context) (*protocol.SessionProfile, error) {
	var out protocol.SessionProfile
	err := c.doJSON(ctx, http.MethodGet, "/v1/session/profile", nil, &out)
	return &out, err
}

func (c *Client) ListTenants(ctx context.Context) ([]protocol.TenantSummary, error) {
	return c.ListTenantsByStatus(ctx, "")
}

func (c *Client) ListTenantsByStatus(ctx context.Context, status string) ([]protocol.TenantSummary, error) {
	path := "/v1/tenants"
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	var out []protocol.TenantSummary
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ReconcileTenants(ctx context.Context, req protocol.TenantReconcileReq) (*protocol.TenantReconcileResp, error) {
	req.VaultPassphrase, _ = VaultPassphraseFromContext(ctx)
	var out protocol.TenantReconcileResp
	err := c.doJSONWithTimeout(ctx, 0, http.MethodPost, "/v1/tenants/reconcile", req, &out)
	return &out, err
}

func (c *Client) PurgeMissingTenants(ctx context.Context, ids []int64) (*protocol.TenantPurgeResp, error) {
	passphrase, _ := VaultPassphraseFromContext(ctx)
	var out protocol.TenantPurgeResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/tenants/purge", protocol.TenantPurgeReq{TenantIDs: ids, VaultPassphrase: passphrase}, &out)
	return &out, err
}

func (c *Client) ListClusters(ctx context.Context) ([]protocol.ClusterInfo, error) {
	var out []protocol.ClusterInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/clusters", nil, &out)
	return out, err
}

func (c *Client) UpsertCluster(ctx context.Context, req protocol.ClusterUpsertReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/clusters", req, nil)
}

func (c *Client) DeleteCluster(ctx context.Context, clusterName string, force bool) (*protocol.ClusterDeleteResp, error) {
	path := "/v1/clusters/" + url.PathEscape(clusterName)
	if force {
		path += "?force=true"
	}
	var out protocol.ClusterDeleteResp
	err := c.doJSON(ctx, http.MethodDelete, path, nil, &out)
	return &out, err
}

func (c *Client) DeleteTenant(ctx context.Context, clusterName, tenantName string) (*protocol.TenantDeleteResp, error) {
	path := "/v1/tenants/" + url.PathEscape(clusterName) + "/" + url.PathEscape(tenantName)
	var out protocol.TenantDeleteResp
	err := c.doJSON(ctx, http.MethodDelete, path, nil, &out)
	return &out, err
}

func (c *Client) OnboardScan(ctx context.Context, req protocol.OnboardScanReq) (*onboard.Plan, error) {
	var out onboard.Plan
	err := c.doJSONWithTimeout(ctx, 10*time.Minute, http.MethodPost, "/v1/onboard/scan", req, &out)
	return &out, err
}

func (c *Client) OnboardApply(ctx context.Context, req protocol.OnboardApplyReq) (*protocol.OnboardApplyResp, error) {
	var out protocol.OnboardApplyResp
	err := c.doJSONWithTimeout(ctx, 10*time.Minute, http.MethodPost, "/v1/onboard/apply", req, &out)
	return &out, err
}

func (c *Client) ListIgnoredAssets(ctx context.Context, assetType string) ([]protocol.IgnoredAssetInfo, error) {
	path := "/v1/assets/ignored"
	if assetType != "" {
		path += "?asset_type=" + url.QueryEscape(assetType)
	}
	var out []protocol.IgnoredAssetInfo
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) IgnoreAsset(ctx context.Context, req protocol.IgnoreAssetReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/assets/ignored", req, nil)
}

func (c *Client) UnignoreAsset(ctx context.Context, assetType, clusterName, tenantName string) error {
	q := url.Values{}
	q.Set("asset_type", assetType)
	q.Set("cluster", clusterName)
	if tenantName != "" {
		q.Set("tenant", tenantName)
	}
	return c.doJSON(ctx, http.MethodDelete, "/v1/assets/ignored?"+q.Encode(), nil, nil)
}

func (c *Client) ListProbePools(ctx context.Context) ([]protocol.ProbePoolInfo, error) {
	var out []protocol.ProbePoolInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/onboard/pools", nil, &out)
	return out, err
}

func (c *Client) SaveProbePool(ctx context.Context, req protocol.ProbePoolSetReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/onboard/pools", req, nil)
}

func (c *Client) DeleteProbePool(ctx context.Context, poolType string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/onboard/pools?pool_type="+url.QueryEscape(poolType), nil, nil)
}

func (c *Client) ImportPresetsToProbePools(ctx context.Context, req protocol.ProbePoolImportPresetsReq) (*protocol.ProbePoolImportPresetsResp, error) {
	var out protocol.ProbePoolImportPresetsResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/onboard/pools/import-presets", req, &out)
	return &out, err
}

func (c *Client) BatchRescanTenants(ctx context.Context, req protocol.BatchRescanReq) (*protocol.BatchRescanResp, error) {
	var out protocol.BatchRescanResp
	err := c.doJSONWithTimeout(ctx, 10*time.Minute, http.MethodPost, "/v1/onboard/rescan-batch", req, &out)
	return &out, err
}

func (c *Client) GetClusterCoverage(ctx context.Context, clusterName string) (*protocol.ClusterTenantCoverageResp, error) {
	var out protocol.ClusterTenantCoverageResp
	err := c.doJSON(ctx, http.MethodGet, "/v1/onboard/coverage?cluster="+url.QueryEscape(clusterName), nil, &out)
	return &out, err
}

func (c *Client) OnboardCluster(ctx context.Context, req protocol.OnboardClusterReq) (*protocol.OnboardClusterResp, error) {
	var out protocol.OnboardClusterResp
	err := c.doJSONWithTimeout(ctx, 10*time.Minute, http.MethodPost, "/v1/onboard/cluster", req, &out)
	return &out, err
}

func (c *Client) RescanTenant(ctx context.Context, req protocol.RescanTenantReq) (*protocol.RescanTenantResp, error) {
	var out protocol.RescanTenantResp
	err := c.doJSONWithTimeout(ctx, 3*time.Minute, http.MethodPost, "/v1/onboard/rescan-tenant", req, &out)
	return &out, err
}

func (c *Client) UpdateAccountMeta(ctx context.Context, req protocol.UpdateAccountMetaReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/tenants/account-meta", req, nil)
}

func (c *Client) AddAccount(ctx context.Context, req protocol.AddAccountReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/onboard/account", req, nil)
}

func (c *Client) ExecSQL(ctx context.Context, req protocol.ExecReq) (*protocol.ExecResp, error) {
	var out protocol.ExecResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/exec", req, &out)
	return &out, err
}

func (c *Client) RevealSecret(ctx context.Context, req protocol.SecretRevealReq) (*protocol.SecretRevealResp, error) {
	var out protocol.SecretRevealResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/secret/reveal", req, &out)
	return &out, err
}

func (c *Client) ListPresets(ctx context.Context) ([]protocol.SecretPresetInfo, error) {
	var out []protocol.SecretPresetInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/secret/presets", nil, &out)
	return out, err
}

func (c *Client) SetPreset(ctx context.Context, req protocol.SecretPresetReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/secret/presets", req, nil)
}

func (c *Client) DeletePreset(ctx context.Context, name string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/secret/presets/"+url.PathEscape(name), nil, nil)
}

func (c *Client) RotateKey(ctx context.Context) (*protocol.KeyRotateResp, error) {
	var out protocol.KeyRotateResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/key/rotate", nil, &out)
	return &out, err
}

func (c *Client) ListAudit(ctx context.Context, action string, limit int) ([]protocol.AuditLogEntry, error) {
	q := url.Values{}
	if action != "" {
		q.Set("action", action)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out []protocol.AuditLogEntry
	err := c.doJSON(ctx, http.MethodGet, "/v1/audit?"+q.Encode(), nil, &out)
	return out, err
}

func (c *Client) ListTools(ctx context.Context) ([]protocol.ToolVersionInfo, error) {
	var out []protocol.ToolVersionInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/tools", nil, &out)
	return out, err
}

func (c *Client) RegisterTool(ctx context.Context, tv protocol.ToolVersionInfo) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/tools", tv, nil)
}

func (c *Client) CheckTools(ctx context.Context) ([]protocol.ToolCheckResult, error) {
	var out []protocol.ToolCheckResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/tools/check", nil, &out)
	return out, err
}

func (c *Client) ValidateTemplates(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/templates/validate", nil, nil)
}

func (c *Client) SetClusterEndpoint(ctx context.Context, req protocol.ClusterEndpointReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/clusters/endpoint", req, nil)
}

func (c *Client) SetClusterSys(ctx context.Context, req protocol.ClusterSetSysReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/clusters/sys", req, nil)
}

func (c *Client) ProbeClusterSys(ctx context.Context, req protocol.ClusterProbeSysReq) (*protocol.ClusterProbeSysResp, error) {
	var out protocol.ClusterProbeSysResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/clusters/probe-sys", req, &out)
	return &out, err
}

func (c *Client) ListOCPSources(ctx context.Context) ([]protocol.OCPSourceInfo, error) {
	var out []protocol.OCPSourceInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/ocp/sources", nil, &out)
	return out, err
}

func (c *Client) UpsertOCPSource(ctx context.Context, req protocol.OCPSourceUpsertReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/ocp/sources", req, nil)
}

func (c *Client) UpdateOCPSource(ctx context.Context, name string, req protocol.OCPSourceUpdateReq) error {
	return c.doJSON(ctx, http.MethodPut, "/v1/ocp/sources/"+url.PathEscape(name), req, nil)
}

func (c *Client) TestOCPSource(ctx context.Context, name string) (*protocol.OCPSourceTestResp, error) {
	var out protocol.OCPSourceTestResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/ocp/sources/"+url.PathEscape(name)+"/test", nil, &out)
	return &out, err
}

func (c *Client) DeleteOCPSource(ctx context.Context, name string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/ocp/sources/"+url.PathEscape(name), nil, nil)
}

func (c *Client) DiscoverOCPClusters(ctx context.Context, ocpName string) ([]protocol.OCPDiscoveredCluster, error) {
	var out []protocol.OCPDiscoveredCluster
	err := c.doJSON(ctx, http.MethodPost, "/v1/ocp/sources/"+url.PathEscape(ocpName)+"/discover", nil, &out)
	return out, err
}

func (c *Client) SyncOCPClusters(ctx context.Context, ocpName string, req protocol.OCPSyncReq) (*protocol.OCPSyncResp, error) {
	var out protocol.OCPSyncResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/ocp/sources/"+url.PathEscape(ocpName)+"/sync", req, &out)
	return &out, err
}

func (c *Client) ListRoleTemplates(ctx context.Context) ([]protocol.RoleTemplateInfo, error) {
	var out []protocol.RoleTemplateInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/templates/roles", nil, &out)
	return out, err
}

func (c *Client) SaveRoleTemplate(ctx context.Context, req protocol.RoleTemplateInfo) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/templates/roles", req, nil)
}

func (c *Client) ListBaselines(ctx context.Context, scope, obVersion, compatMode, workloadType string) ([]protocol.BaselineProfileInfo, error) {
	q := url.Values{}
	if scope != "" {
		q.Set("scope", scope)
	}
	if obVersion != "" {
		q.Set("ob_version", obVersion)
	}
	if compatMode != "" {
		q.Set("compat_mode", compatMode)
	}
	if workloadType != "" {
		q.Set("workload_type", workloadType)
	}
	path := "/v1/baselines"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []protocol.BaselineProfileInfo
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) GetBaseline(ctx context.Context, name string) (*protocol.BaselineProfileInfo, error) {
	var out protocol.BaselineProfileInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/baselines/"+url.PathEscape(name), nil, &out)
	return &out, err
}

func (c *Client) SaveBaseline(ctx context.Context, req protocol.BaselineProfileInfo) (*protocol.BaselineProfileInfo, error) {
	var out protocol.BaselineProfileInfo
	err := c.doJSON(ctx, http.MethodPost, "/v1/baselines", req, &out)
	return &out, err
}

func (c *Client) DeleteBaseline(ctx context.Context, name string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/baselines/"+url.PathEscape(name), nil, nil)
}

func (c *Client) ImportBaselines(ctx context.Context, req protocol.BaselineImportReq) (*protocol.BaselineImportResp, error) {
	var out protocol.BaselineImportResp
	err := c.doJSONWithTimeout(ctx, 2*time.Minute, http.MethodPost, "/v1/baselines/import", req, &out)
	return &out, err
}

func (c *Client) DiffBaseline(ctx context.Context, req protocol.BaselineDiffReq) (*protocol.BaselineDiffResp, error) {
	var out protocol.BaselineDiffResp
	err := c.doJSONWithTimeout(ctx, 2*time.Minute, http.MethodPost, "/v1/baselines/diff", req, &out)
	return &out, err
}

func (c *Client) BatchDiffBaseline(ctx context.Context, req protocol.BaselineBatchDiffReq) (*protocol.BaselineBatchDiffResp, error) {
	var out protocol.BaselineBatchDiffResp
	err := c.doJSONWithTimeout(ctx, 5*time.Minute, http.MethodPost, "/v1/baselines/diff-batch", req, &out)
	return &out, err
}

func (c *Client) FixBaseline(ctx context.Context, req protocol.BaselineFixReq) (*protocol.BaselineFixResp, error) {
	var out protocol.BaselineFixResp
	err := c.doJSONWithTimeout(ctx, 3*time.Minute, http.MethodPost, "/v1/baselines/fix", req, &out)
	return &out, err
}

func (c *Client) UpdateTenantWorkload(ctx context.Context, req protocol.UpdateTenantWorkloadReq) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/tenants/workload", req, nil)
}

func (c *Client) GetProvisionMeta(ctx context.Context, clusterName string) (*protocol.ProvisionMetaResp, error) {
	var out protocol.ProvisionMetaResp
	err := c.doJSON(ctx, http.MethodGet, "/v1/provision/meta?cluster="+url.QueryEscape(clusterName), nil, &out)
	return &out, err
}

func (c *Client) PlanProvision(ctx context.Context, req protocol.ProvisionReq) (*protocol.ProvisionPlanResp, error) {
	var out protocol.ProvisionPlanResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/provision/plan", req, &out)
	return &out, err
}

func (c *Client) ExecuteProvision(ctx context.Context, req protocol.ProvisionReq) (*protocol.ProvisionExecResp, error) {
	var out protocol.ProvisionExecResp
	err := c.doJSONWithTimeout(ctx, 15*time.Minute, http.MethodPost, "/v1/provision/execute", req, &out)
	return &out, err
}

func (c *Client) ListProvisionJobs(ctx context.Context, limit int) ([]protocol.ProvisionJobInfo, error) {
	path := "/v1/provision/jobs"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out []protocol.ProvisionJobInfo
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) GetProvisionJob(ctx context.Context, jobID string) (*protocol.ProvisionJobInfo, error) {
	var out protocol.ProvisionJobInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/provision/jobs/"+url.PathEscape(jobID), nil, &out)
	return &out, err
}

func (c *Client) ResumeProvisionJob(ctx context.Context, jobID string) (*protocol.ProvisionExecResp, error) {
	var out protocol.ProvisionExecResp
	err := c.doJSONWithTimeout(ctx, 10*time.Minute, http.MethodPost, "/v1/provision/jobs/"+url.PathEscape(jobID)+"/resume", nil, &out)
	return &out, err
}

func (c *Client) RenderProvisionHandoff(ctx context.Context, jobID string, req protocol.ProvisionHandoffReq) (*protocol.ProvisionHandoffResp, error) {
	var out protocol.ProvisionHandoffResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/provision/jobs/"+url.PathEscape(jobID)+"/handoff", req, &out)
	return &out, err
}

func (c *Client) CloseProvisionJob(ctx context.Context, jobID, reason string) (*protocol.ProvisionJobInfo, error) {
	var out protocol.ProvisionJobInfo
	err := c.doJSON(ctx, http.MethodPost, "/v1/provision/jobs/"+url.PathEscape(jobID)+"/close", protocol.CloseProvisionJobReq{Reason: reason}, &out)
	return &out, err
}

func (c *Client) InspectDatabases(ctx context.Context, req protocol.InspectDatabasesReq) (*protocol.InspectDatabasesResp, error) {
	var out protocol.InspectDatabasesResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/transfer/inspect/databases", req, &out)
	return &out, err
}

func (c *Client) InspectObjects(ctx context.Context, req protocol.InspectObjectsReq) (*protocol.InspectObjectsResp, error) {
	var out protocol.InspectObjectsResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/transfer/inspect/objects", req, &out)
	return &out, err
}

func (c *Client) ValidateObjects(ctx context.Context, req protocol.ValidateObjectsReq) (*protocol.ValidateObjectsResp, error) {
	var out protocol.ValidateObjectsResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/transfer/validate-objects", req, &out)
	return &out, err
}

func (c *Client) TransferPreflight(ctx context.Context, req protocol.TransferPreflightReq) (*protocol.TransferPreflightResp, error) {
	var out protocol.TransferPreflightResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/transfer/preflight", req, &out)
	return &out, err
}

func (c *Client) StartDump(ctx context.Context, req protocol.TransferDumpReq) (*protocol.TransferTaskInfo, error) {
	var out protocol.TransferTaskInfo
	err := c.doJSONWithTimeout(ctx, 2*time.Minute, http.MethodPost, "/v1/transfer/dump", req, &out)
	return &out, err
}

func (c *Client) StartLoad(ctx context.Context, req protocol.TransferLoadReq) (*protocol.TransferTaskInfo, error) {
	var out protocol.TransferTaskInfo
	err := c.doJSONWithTimeout(ctx, 2*time.Minute, http.MethodPost, "/v1/transfer/load", req, &out)
	return &out, err
}

func (c *Client) ListTransferTasks(ctx context.Context, status string, limit int) ([]protocol.TransferTaskInfo, error) {
	q := url.Values{}
	if status != "" {
		q.Set("status", status)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/v1/transfer/tasks"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []protocol.TransferTaskInfo
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) GetTransferTask(ctx context.Context, taskID string) (*protocol.TransferTaskInfo, error) {
	var out protocol.TransferTaskInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/transfer/tasks/"+url.PathEscape(taskID), nil, &out)
	return &out, err
}

func (c *Client) GetTransferTaskLogs(ctx context.Context, taskID string, tailLines int) (*protocol.TransferTaskLogsResp, error) {
	path := "/v1/transfer/tasks/" + url.PathEscape(taskID) + "/logs"
	if tailLines > 0 {
		path += "?tail=" + strconv.Itoa(tailLines)
	}
	var out protocol.TransferTaskLogsResp
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return &out, err
}

func (c *Client) CancelTransferTask(ctx context.Context, taskID string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/transfer/tasks/"+url.PathEscape(taskID)+"/cancel", nil, nil)
}

func (c *Client) GetTransferPolicy(ctx context.Context) (*protocol.TransferPolicyInfo, error) {
	var out protocol.TransferPolicyInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/transfer/policy", nil, &out)
	return &out, err
}

func (c *Client) UpdateTransferPolicy(ctx context.Context, req protocol.TransferPolicyUpdateReq) (*protocol.TransferPolicyInfo, error) {
	var out protocol.TransferPolicyInfo
	err := c.doJSON(ctx, http.MethodPut, "/v1/transfer/policy", req, &out)
	return &out, err
}

func (c *Client) ResetTransferPolicy(ctx context.Context) (*protocol.TransferPolicyInfo, error) {
	var out protocol.TransferPolicyInfo
	err := c.doJSON(ctx, http.MethodPost, "/v1/transfer/policy/reset", nil, &out)
	return &out, err
}

func (c *Client) GetGuardStatus(ctx context.Context) (*protocol.GuardStatusResp, error) {
	var out protocol.GuardStatusResp
	err := c.doJSON(ctx, http.MethodGet, "/v1/guard/status", nil, &out)
	return &out, err
}

func (c *Client) GetGuardPolicy(ctx context.Context) (*protocol.GuardPolicyInfo, error) {
	var out protocol.GuardPolicyInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/guard/policy", nil, &out)
	return &out, err
}

func (c *Client) UpdateGuardPolicy(ctx context.Context, req protocol.GuardPolicyUpdateReq) (*protocol.GuardPolicyInfo, error) {
	var out protocol.GuardPolicyInfo
	err := c.doJSON(ctx, http.MethodPut, "/v1/guard/policy", req, &out)
	return &out, err
}

func (c *Client) ResetGuardPolicy(ctx context.Context) (*protocol.GuardPolicyInfo, error) {
	var out protocol.GuardPolicyInfo
	err := c.doJSON(ctx, http.MethodPost, "/v1/guard/policy/reset", nil, &out)
	return &out, err
}

func (c *Client) UnlockGuardBreakers(ctx context.Context, req protocol.GuardUnlockReq) (*protocol.GuardUnlockResp, error) {
	var out protocol.GuardUnlockResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/guard/unlock", req, &out)
	return &out, err
}

// ConnectPTY opens an interactive PTY bridge over the UDS socket.
func (c *Client) ConnectPTY(req protocol.ConnectPTYReq) (int, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		if cols, rows, err := term.GetSize(fd); err == nil {
			req.Rows = uint16(rows)
			req.Cols = uint16(cols)
		}
	}
	if req.Rows == 0 {
		req.Rows = 24
	}
	if req.Cols == 0 {
		req.Cols = 80
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return 1, err
	}

	conn, err := net.Dial("unix", c.socketPath)
	if err != nil {
		return 1, fmt.Errorf("dial obxd %s: %w", c.socketPath, err)
	}
	defer conn.Close()

	httpReq := fmt.Sprintf("POST /v1/connect/pty HTTP/1.1\r\nHost: obxd\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: Upgrade\r\n\r\n", len(payload))
	if _, err := conn.Write([]byte(httpReq)); err != nil {
		return 1, err
	}
	if _, err := conn.Write(payload); err != nil {
		return 1, err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return 1, err
	}
	var headers []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 1, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		headers = append(headers, line)
	}

	if !strings.Contains(statusLine, "101") && !strings.Contains(statusLine, "200") {
		rest, _ := io.ReadAll(br)
		var er protocol.ErrorResponse
		if json.Unmarshal(rest, &er) == nil && er.Error != "" {
			return 1, fmt.Errorf("%s", er.Error)
		}
		return 1, fmt.Errorf("%s %s", strings.TrimSpace(statusLine), strings.TrimSpace(string(rest)))
	}

	if term.IsTerminal(fd) {
		oldState, err := term.MakeRaw(fd)
		if err == nil {
			defer func() { _ = term.Restore(fd, oldState) }()
		}
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGWINCH)
		defer signal.Stop(sigCh)
		go func() {
			for range sigCh {
				if cols, rows, err := term.GetSize(fd); err == nil {
					var sz [4]byte
					binary.BigEndian.PutUint16(sz[0:2], uint16(rows))
					binary.BigEndian.PutUint16(sz[2:4], uint16(cols))
					_ = ptyrunner.WriteFrame(conn, ptyrunner.FrameResize, sz[:])
				}
			}
		}()
	}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := os.Stdin.Read(buf)
			if n > 0 {
				if werr := ptyrunner.WriteFrame(conn, ptyrunner.FrameData, buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
	}()

	exitCode := 0
	for {
		typ, frameData, rerr := ptyrunner.ReadFrame(br)
		if rerr != nil {
			break
		}
		switch typ {
		case ptyrunner.FrameData:
			_, _ = os.Stdout.Write(frameData)
		case ptyrunner.FrameExit:
			if len(frameData) == 4 {
				exitCode = int(int32(binary.BigEndian.Uint32(frameData)))
			}
			return exitCode, nil
		}
	}
	return exitCode, nil
}

func (c *Client) ListGlobalFilterRules(ctx context.Context, ruleKind string) ([]protocol.GlobalFilterRuleInfo, error) {
	path := "/v1/governance/filters"
	if ruleKind != "" {
		path += "?kind=" + url.QueryEscape(ruleKind)
	}
	var out []protocol.GlobalFilterRuleInfo
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) AddGlobalFilterRule(ctx context.Context, req protocol.UpsertFilterRuleReq) (*protocol.GlobalFilterRuleInfo, error) {
	var out protocol.GlobalFilterRuleInfo
	err := c.doJSON(ctx, http.MethodPost, "/v1/governance/filters", req, &out)
	return &out, err
}

func (c *Client) ToggleGlobalFilterRule(ctx context.Context, id int64, enabled bool) error {
	return c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/v1/governance/filters/%d", id), protocol.ToggleRuleReq{Enabled: enabled}, nil)
}

func (c *Client) DeleteGlobalFilterRule(ctx context.Context, id int64) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/v1/governance/filters/%d", id), nil, nil)
}

func (c *Client) ResetGlobalFilterRules(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/governance/filters/reset", nil, nil)
}

func (c *Client) ListAccountRoleRules(ctx context.Context) ([]protocol.AccountRoleRuleInfo, error) {
	var out []protocol.AccountRoleRuleInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/governance/role-rules", nil, &out)
	return out, err
}

func (c *Client) AddAccountRoleRule(ctx context.Context, req protocol.UpsertRoleRuleReq) (*protocol.AccountRoleRuleInfo, error) {
	var out protocol.AccountRoleRuleInfo
	err := c.doJSON(ctx, http.MethodPost, "/v1/governance/role-rules", req, &out)
	return &out, err
}

func (c *Client) ToggleAccountRoleRule(ctx context.Context, id int64, enabled bool) error {
	return c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/v1/governance/role-rules/%d", id), protocol.ToggleRuleReq{Enabled: enabled}, nil)
}

func (c *Client) DeleteAccountRoleRule(ctx context.Context, id int64) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/v1/governance/role-rules/%d", id), nil, nil)
}

func (c *Client) ResetAccountRoleRules(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/governance/role-rules/reset", nil, nil)
}

func (c *Client) ReconcileAccounts(ctx context.Context, req protocol.ReconcileAccountsReq) (*protocol.ReconcileAccountsResp, error) {
	var out protocol.ReconcileAccountsResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/governance/reconcile", req, &out)
	return &out, err
}

func (c *Client) GetVaultPolicy(ctx context.Context) (*protocol.VaultPolicyInfo, error) {
	var out protocol.VaultPolicyInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/secret/policy", nil, &out)
	return &out, err
}

func (c *Client) UpdateVaultPolicy(ctx context.Context, req protocol.VaultPolicyUpdateReq) (*protocol.VaultPolicyInfo, error) {
	var out protocol.VaultPolicyInfo
	err := c.doJSON(ctx, http.MethodPut, "/v1/secret/policy", req, &out)
	return &out, err
}

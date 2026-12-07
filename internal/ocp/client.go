package ocp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"obtool/internal/protocol"
)

type AuthType string

const (
	AuthAKSK  AuthType = "ak_sk"
	AuthBasic AuthType = "basic"
)

type Client struct {
	endpoint   string
	authType   AuthType
	akOrUser   string
	skOrPass   string
	httpClient *http.Client
	retryBase  time.Duration
}

func NewClient(endpoint string, authType AuthType, akOrUser, skOrPass string, insecureTLS bool) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureTLS}, //nolint:gosec
	}
	return &Client{
		endpoint: strings.TrimRight(strings.TrimSpace(endpoint), "/"),
		authType: authType,
		akOrUser: akOrUser,
		skOrPass: skOrPass,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   20 * time.Second,
		},
		retryBase: 500 * time.Millisecond,
	}
}

type RootServer struct {
	Address string `json:"address"`
	Role    string `json:"role"`
	SQLPort int    `json:"sql_port"`
}

type ClusterItem struct {
	ID          int64        `json:"id"`
	Name        string       `json:"name"`
	OBClusterID int64        `json:"obClusterId"`
	OBVersion   string       `json:"obVersion"`
	Status      string       `json:"status"`
	Type        string       `json:"type"`
	TenantCount int          `json:"tenantCount"`
	RootServers []RootServer `json:"rootServers"`
}

type OBLink struct {
	ClusterID   int64  `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	OBClusterID int64  `json:"obClusterId"`
}

type OBProxyServer struct {
	ID      int64  `json:"id"`
	IP      string `json:"ip"`
	SQLPort int    `json:"sqlPort"`
	Status  string `json:"status"`
}

type OBProxyClusterItem struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Address   string          `json:"address"`
	Port      int             `json:"port"`
	OBLinks   []OBLink        `json:"obLinks"`
	OBProxies []OBProxyServer `json:"obproxies"`
}

type TenantItem struct {
	Locked       bool            `json:"locked"`
	OBTenantID   int64           `json:"obTenantId"`
	InRecycleBin json.RawMessage `json:"inRecyclebin"`
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	ClusterID    int64           `json:"clusterId"`
	ClusterName  string          `json:"clusterName"`
	Mode         string          `json:"mode"`
	Status       string          `json:"status"`
	PrimaryZone  string          `json:"primaryZone"`
	Description  string          `json:"description"`
	OBVersion    string          `json:"obVersion"`
}

type ClusterZoneItem struct {
	Name       string `json:"name"`
	RegionName string `json:"regionName"`
	IDCName    string `json:"idcName"`
	Status     string `json:"status"`
	Servers    []struct {
		ID int64 `json:"id"`
	} `json:"servers"`
	Stats *struct {
		CPUCoresTotal    float64 `json:"cpuCoreTotal"`
		CPUCoresAssigned float64 `json:"cpuCoreAssigned"`
		MemInBytesTotal  float64 `json:"memoryInBytesTotal"`
		MemInBytesUsed   float64 `json:"memoryInBytesAssigned"`
	} `json:"stats,omitempty"`
}

type ClusterDetail struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	OBClusterID int64             `json:"obClusterId"`
	OBVersion   string            `json:"obVersion"`
	Status      string            `json:"status"`
	Zones       []ClusterZoneItem `json:"zones"`
}

type UnitSpecItem struct {
	Name        string  `json:"name"`
	MinCPUCores float64 `json:"minCpuCoreCount"`
	MaxCPUCores float64 `json:"maxCpuCoreCount"`
	MinMemoryGB float64 `json:"minMemorySize"`
	MaxMemoryGB float64 `json:"maxMemorySize"`
	Type        string  `json:"type"`
}

type CreateTenantResourcePool struct {
	UnitSpecName string `json:"unitSpecName"`
	UnitCount    int    `json:"unitCount"`
}

type CreateTenantZoneParam struct {
	Name         string                   `json:"name"`
	ReplicaType  string                   `json:"replicaType"`
	ResourcePool CreateTenantResourcePool `json:"resourcePool"`
}

type CreateTenantReq struct {
	Name         string                  `json:"name"`
	Mode         string                  `json:"mode"` // MYSQL | ORACLE
	Charset      string                  `json:"charset"`
	Collation    string                  `json:"collation,omitempty"`
	PrimaryZone  string                  `json:"primaryZone"`
	Whitelist    string                  `json:"whitelist"`
	RootPassword string                  `json:"rootPassword"`
	LoadType     string                  `json:"loadType,omitempty"` // OB >= 4.2.5.0 required (EXPRESS_OLTP|COMPLEX_OLTP|HTAP|OLAP|KV)
	Description  string                  `json:"description,omitempty"`
	Zones        []CreateTenantZoneParam `json:"zones"`
}

type TaskInstance struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status"` // RUNNING | SUCCESSFUL | FAILED
	Description string `json:"description,omitempty"`
}

type UserRole struct {
	Name     string `json:"name"`
	RoleName string `json:"roleName"`
}

type UserProfile struct {
	Username string     `json:"username"`
	Name     string     `json:"name"`
	Roles    []UserRole `json:"roles"`
}

func (p *UserProfile) RoleNames() []string {
	if p == nil {
		return nil
	}
	seen := make(map[string]bool, len(p.Roles))
	var out []string
	for _, r := range p.Roles {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = strings.TrimSpace(r.RoleName)
		}
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// HasClusterCreateRole reports whether the OCP role list includes cluster-level tenant creation privileges.
func HasClusterCreateRole(roles []string) bool {
	for _, r := range roles {
		norm := strings.ToUpper(strings.TrimSpace(r))
		norm = strings.TrimPrefix(norm, "ROLE_")
		switch norm {
		case "ADMIN", "SUPER_ADMIN", "SYSADMIN", "CLUSTER_MANAGER", "OB_MANAGER", "OB_CLUSTER_MANAGER":
			return true
		}
	}
	return false
}

type apiEnvelope[T any] struct {
	Successful bool `json:"successful"`
	Success    bool `json:"success"`
	Status     int  `json:"status"`
	Data       T    `json:"data"`
	Error      *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type pagedData[T any] struct {
	Contents []T `json:"contents"`
	Page     *struct {
		TotalPages    int  `json:"totalPages"`
		TotalPage     int  `json:"totalPage"`
		TotalElements *int `json:"totalElements"`
	} `json:"page,omitempty"`
}

// SignMessage computes the canonical OCP HMAC-SHA1 signature per OCP V4.1 API Reference §3.
func SignMessage(method, contentMD5, contentType, dateStr, host, xOcpHeaders, uri, canonicalQuery, sk string) string {
	msg := strings.Join([]string{
		strings.ToUpper(method),
		contentMD5,
		contentType,
		dateStr,
		host,
		xOcpHeaders,
		uri + canonicalQuery,
	}, "\n")
	mac := hmac.New(sha1.New, []byte(sk))
	_, _ = mac.Write([]byte(msg))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func buildCanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil || len(vals) == 0 {
		return ""
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vlist := append([]string(nil), vals[k]...)
		sort.Strings(vlist)
		joined := strings.Join(vlist, ",")
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(joined))
	}
	return "?" + strings.Join(parts, "&")
}

func (c *Client) doRequest(ctx context.Context, method, pathWithQuery string, body []byte, out any) error {
	fullURL := c.endpoint + pathWithQuery
	parsed, err := url.Parse(fullURL)
	if err != nil {
		return fmt.Errorf("invalid ocp url %s: %w", fullURL, err)
	}

	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		var bodyReader io.Reader
		contentMD5 := ""
		contentType := ""
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
			sum := md5.Sum(body)
			contentMD5 = strings.ToUpper(hex.EncodeToString(sum[:]))
			contentType = "application/json"
		}

		req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if contentMD5 != "" {
			req.Header.Set("Content-MD5", contentMD5)
		}

		if c.authType == AuthBasic {
			req.SetBasicAuth(c.akOrUser, c.skOrPass)
		} else {
			dateStr := time.Now().UTC().Format(http.TimeFormat)
			req.Header.Set("Date", dateStr)
			cq := buildCanonicalQuery(parsed.RawQuery)
			sig := SignMessage(method, contentMD5, contentType, dateStr, parsed.Host, "", parsed.Path, cq, c.skOrPass)
			req.Header.Set("Authorization", fmt.Sprintf("OCP-ACCESS-KEY-HMACSHA1 %s:%s", c.akOrUser, sig))
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("request OCP %s: %w", pathWithQuery, err)
		}
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}

		if resp.StatusCode == http.StatusTooManyRequests && attempt < 3 {
			wait := c.retryBase * time.Duration(attempt+1)
			if resetStr := resp.Header.Get("RateLimit-Reset"); resetStr != "" {
				if sec, serr := strconv.Atoi(resetStr); serr == nil && sec > 0 && sec <= 5 {
					wait = time.Duration(sec) * time.Second
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			lastErr = fmt.Errorf("OCP rate limited (429)")
			continue
		}

		if resp.StatusCode >= 400 {
			return &HTTPError{
				StatusCode: resp.StatusCode,
				Body:       strings.TrimSpace(string(raw)),
			}
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("decode OCP response: %w", err)
			}
		}
		return nil
	}
	return lastErr
}

// HTTPError captures an HTTP >= 400 response returned by OCP.
type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("OCP HTTP %d: %s", e.StatusCode, e.Body)
}

func (c *Client) ListClusters(ctx context.Context) ([]ClusterItem, error) {
	var env apiEnvelope[pagedData[ClusterItem]]
	if err := c.doRequest(ctx, http.MethodGet, "/api/v2/ob/clusters?page=1&size=2000", nil, &env); err != nil {
		return nil, err
	}
	if !env.Successful && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	return env.Data.Contents, nil
}

func (c *Client) ListOBProxyClusters(ctx context.Context) ([]OBProxyClusterItem, error) {
	var env apiEnvelope[pagedData[OBProxyClusterItem]]
	if err := c.doRequest(ctx, http.MethodGet, "/api/v2/obproxy/clusters?page=1&size=2000", nil, &env); err != nil {
		return nil, err
	}
	if !env.Successful && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	return env.Data.Contents, nil
}

func (c *Client) ListClusterTenants(ctx context.Context, ocpClusterID int64) ([]TenantItem, error) {
	all, err := c.ListClusterTenantsAllStates(ctx, ocpClusterID)
	if err != nil {
		return nil, err
	}
	var out []TenantItem
	for _, t := range all {
		if (t.Status == "" || strings.EqualFold(t.Status, "NORMAL")) && !t.IsInRecycleBin() {
			out = append(out, t)
		}
	}
	return out, nil
}

func (t TenantItem) IsInRecycleBin() bool {
	value := strings.Trim(strings.ToUpper(string(t.InRecycleBin)), `"`)
	return value == "TRUE" || value == "YES" || value == "1"
}

func (c *Client) ListClusterTenantsAllStates(ctx context.Context, ocpClusterID int64) ([]TenantItem, error) {
	const size = 2000
	var out []TenantItem
	var previousPages, previousTotal, count int
	var knownTotal bool
	for page := 1; ; page++ {
		path := fmt.Sprintf("/api/v2/ob/clusters/%d/tenants?page=%d&size=%d", ocpClusterID, page, size)
		var env apiEnvelope[pagedData[TenantItem]]
		if err := c.doRequest(ctx, http.MethodGet, path, nil, &env); err != nil {
			return nil, err
		}
		if !env.Successful && !env.Success {
			if env.Error != nil {
				return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
			}
			return nil, fmt.Errorf("OCP tenant listing did not report success")
		}
		if env.Data.Contents == nil && env.Data.Page == nil {
			return nil, fmt.Errorf("OCP tenant listing did not return a page")
		}
		pages := 0
		if meta := env.Data.Page; meta != nil {
			pages = max(meta.TotalPages, meta.TotalPage)
			if meta.TotalElements != nil {
				if knownTotal && previousTotal != *meta.TotalElements {
					return nil, fmt.Errorf("OCP tenant count changed during pagination")
				}
				previousTotal, knownTotal = *meta.TotalElements, true
			}
		}
		if page > 1 && pages != previousPages {
			return nil, fmt.Errorf("OCP tenant page count changed during pagination")
		}
		previousPages = pages
		for _, t := range env.Data.Contents {
			if strings.EqualFold(t.Name, "sys") {
				continue
			}
			t.Mode = strings.ToLower(t.Mode)
			if t.Mode != "oracle" {
				t.Mode = "mysql"
			}
			out = append(out, t)
		}
		count += len(env.Data.Contents)
		more := page < pages || (pages == 0 && len(env.Data.Contents) == size)
		if pages == 0 && knownTotal && count < previousTotal {
			more = true
		}
		if !more {
			if knownTotal && count != previousTotal {
				return nil, fmt.Errorf("OCP tenant listing returned %d of %d records", count, previousTotal)
			}
			return out, nil
		}
		if len(env.Data.Contents) == 0 {
			return nil, fmt.Errorf("OCP tenant listing returned an empty intermediate page")
		}
	}
}

// DiscoverClusters retrieves all OB clusters from OCP and resolves their OBProxy access endpoints.
func (c *Client) DiscoverClusters(ctx context.Context) ([]protocol.OCPDiscoveredCluster, error) {
	clusters, err := c.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	// OBProxy cluster lookup is best-effort; fallback to RootServer if unavailable.
	proxies, _ := c.ListOBProxyClusters(ctx)

	out := make([]protocol.OCPDiscoveredCluster, 0, len(clusters))
	for _, cl := range clusters {
		host, port, src := resolveClusterEndpoint(cl, proxies)
		out = append(out, protocol.OCPDiscoveredCluster{
			OCPClusterID:   cl.ID,
			ClusterName:    cl.Name,
			OBClusterID:    cl.OBClusterID,
			OBVersion:      cl.OBVersion,
			Status:         cl.Status,
			ClusterType:    cl.Type,
			TenantCount:    cl.TenantCount,
			OBProxyHost:    host,
			OBProxyPort:    port,
			EndpointSource: src,
		})
	}
	return out, nil
}

func resolveClusterEndpoint(cl ClusterItem, proxies []OBProxyClusterItem) (string, int, string) {
	for _, p := range proxies {
		linked := false
		for _, link := range p.OBLinks {
			if (link.ClusterID != 0 && link.ClusterID == cl.ID) ||
				(link.ClusterName != "" && link.ClusterName == cl.Name) ||
				(link.OBClusterID != 0 && cl.OBClusterID != 0 && link.OBClusterID == cl.OBClusterID) {
				linked = true
				break
			}
		}
		if !linked {
			continue
		}
		if strings.TrimSpace(p.Address) != "" {
			port := p.Port
			if port <= 0 {
				port = 2883
			}
			return strings.TrimSpace(p.Address), port, "obproxy_vip"
		}
		for _, srv := range p.OBProxies {
			if strings.EqualFold(srv.Status, "RUNNING") && srv.IP != "" {
				port := srv.SQLPort
				if port <= 0 {
					port = 2883
				}
				return srv.IP, port, "obproxy_node"
			}
		}
		for _, srv := range p.OBProxies {
			if srv.IP != "" {
				port := srv.SQLPort
				if port <= 0 {
					port = 2883
				}
				return srv.IP, port, "obproxy_node"
			}
		}
	}

	if len(cl.RootServers) > 0 && cl.RootServers[0].Address != "" {
		addr := cl.RootServers[0].Address
		if idx := strings.Index(addr, ":"); idx > 0 {
			addr = addr[:idx]
		}
		port := cl.RootServers[0].SQLPort
		if port <= 0 {
			port = 2881
		}
		return addr, port, "rootserver_fallback"
	}
	return "", 2883, "unresolved"
}

func (c *Client) GetClusterDetail(ctx context.Context, ocpClusterID int64) (*ClusterDetail, error) {
	path := fmt.Sprintf("/api/v2/ob/clusters/%d", ocpClusterID)
	var env apiEnvelope[ClusterDetail]
	if err := c.doRequest(ctx, http.MethodGet, path, nil, &env); err != nil {
		return nil, err
	}
	if !env.Successful && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	return &env.Data, nil
}

func (c *Client) ListUnitSpecs(ctx context.Context) ([]protocol.OCPUnitSpecInfo, error) {
	var env apiEnvelope[pagedData[UnitSpecItem]]
	if err := c.doRequest(ctx, http.MethodGet, "/api/v2/ob/unitSpecs?page=1&size=200", nil, &env); err != nil {
		return nil, err
	}
	if !env.Successful && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	out := make([]protocol.OCPUnitSpecInfo, 0, len(env.Data.Contents))
	for _, u := range env.Data.Contents {
		out = append(out, protocol.OCPUnitSpecInfo{
			Name:      u.Name,
			MinCPU:    u.MinCPUCores,
			MaxCPU:    u.MaxCPUCores,
			MinMemGB:  u.MinMemoryGB,
			MaxMemGB:  u.MaxMemoryGB,
			Type:      u.Type,
			Supported: true,
		})
	}
	return out, nil
}

func (c *Client) GetMyProfile(ctx context.Context) (*UserProfile, error) {
	var env apiEnvelope[UserProfile]
	if err := c.doRequest(ctx, http.MethodGet, "/api/v2/profiles/me", nil, &env); err != nil {
		return nil, err
	}
	if !env.Successful && !env.Success && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	return &env.Data, nil
}

func (c *Client) CreateTenant(ctx context.Context, ocpClusterID int64, req CreateTenantReq) (*TaskInstance, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/api/v2/ob/clusters/%d/tenants/createTenant", ocpClusterID)
	var env apiEnvelope[TaskInstance]
	if err := c.doRequest(ctx, http.MethodPost, path, body, &env); err != nil {
		var httpErr *HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("%w — 权限提示: OCP 创建租户属于集群级变更操作，仅具备 TENANT_MANAGER + VIEWER 角色通常权限不足；请在 OCP 为当前管理凭证补充 CLUSTER_MANAGER 角色（或含目标集群新建租户权限的自定义角色），并确认已授权该目标集群资源范围", err)
		}
		return nil, err
	}
	if !env.Successful && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	return &env.Data, nil
}

func (c *Client) GetTaskInstance(ctx context.Context, taskID int64) (*TaskInstance, error) {
	path := fmt.Sprintf("/api/v2/tasks/instances/%d", taskID)
	var env apiEnvelope[TaskInstance]
	if err := c.doRequest(ctx, http.MethodGet, path, nil, &env); err != nil {
		return nil, err
	}
	if !env.Successful && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	return &env.Data, nil
}

// isDateAuthError identifies OCP's specific AK/SK date rejection. Other
// authentication failures require operator attention.
func isDateAuthError(err error) bool {
	var httpErr *HTTPError
	return errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusUnauthorized &&
		strings.Contains(httpErr.Body, "invalid accessKey authentication param Date/x-ocp-date")
}

// dateAuthRetryWait shifts consecutive retries off whole-second boundaries so
// sub-second clock skew does not repeatedly hit the same edge.
func (c *Client) dateAuthRetryWait(pollInterval time.Duration) time.Duration {
	if c.retryBase > 0 && c.retryBase < 50*time.Millisecond {
		return c.retryBase
	}
	wait := max(pollInterval, time.Second)
	rem := wait % time.Second
	if rem < 200*time.Millisecond || rem > 800*time.Millisecond {
		wait += 350 * time.Millisecond
	}
	return wait
}

func (c *Client) WaitTask(ctx context.Context, taskID int64, pollInterval time.Duration) (*TaskInstance, error) {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	dateRetries := 0
	for {
		ti, err := c.GetTaskInstance(ctx, taskID)
		if err != nil {
			if c.authType != AuthAKSK || !isDateAuthError(err) || dateRetries >= 2 {
				return nil, fmt.Errorf("查询 OCP 任务 #%d 状态失败，请核对该任务的最终结果: %w", taskID, err)
			}
			dateRetries++
			// A fresh GET after a non-whole-second shift gets a new signed HTTP Date.
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(c.dateAuthRetryWait(pollInterval)):
			}
			continue
		}
		dateRetries = 0
		switch strings.ToUpper(strings.TrimSpace(ti.Status)) {
		case "SUCCESSFUL", "SUCCESS", "COMPLETED":
			return ti, nil
		case "FAILED", "ERROR", "CANCELED":
			return ti, fmt.Errorf("OCP task #%d failed (%s): %s", taskID, ti.Status, ti.Description)
		}
		select {
		case <-ctx.Done():
			return ti, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

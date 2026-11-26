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
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	ClusterID   int64  `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	Mode        string `json:"mode"`
	Status      string `json:"status"`
	Description string `json:"description"`
	OBVersion   string `json:"obVersion"`
}

type apiEnvelope[T any] struct {
	Successful bool   `json:"successful"`
	Status     int    `json:"status"`
	Data       T      `json:"data"`
	Error      *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type pagedData[T any] struct {
	Contents []T `json:"contents"`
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
			return fmt.Errorf("OCP HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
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
	path := fmt.Sprintf("/api/v2/ob/clusters/%d/tenants?page=1&size=2000", ocpClusterID)
	var env apiEnvelope[pagedData[TenantItem]]
	if err := c.doRequest(ctx, http.MethodGet, path, nil, &env); err != nil {
		return nil, err
	}
	if !env.Successful && env.Error != nil {
		return nil, fmt.Errorf("OCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	var out []TenantItem
	for _, t := range env.Data.Contents {
		if strings.EqualFold(t.Name, "sys") {
			continue
		}
		if t.Status != "" && !strings.EqualFold(t.Status, "NORMAL") {
			continue
		}
		t.Mode = strings.ToLower(t.Mode)
		if t.Mode != "oracle" {
			t.Mode = "mysql"
		}
		out = append(out, t)
	}
	return out, nil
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

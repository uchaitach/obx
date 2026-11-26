package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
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
	resp, err := c.httpClient.Do(req)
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
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, er.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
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
	var out []protocol.TenantSummary
	err := c.doJSON(ctx, http.MethodGet, "/v1/tenants", nil, &out)
	return out, err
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
	err := c.doJSON(ctx, http.MethodPost, "/v1/onboard/scan", req, &out)
	return &out, err
}

func (c *Client) OnboardApply(ctx context.Context, req protocol.OnboardApplyReq) (*protocol.OnboardApplyResp, error) {
	var out protocol.OnboardApplyResp
	err := c.doJSON(ctx, http.MethodPost, "/v1/onboard/apply", req, &out)
	return &out, err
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

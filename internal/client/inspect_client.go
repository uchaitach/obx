package client

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"obtool/internal/protocol"
)

func (c *Client) ListInspectScenarios(ctx context.Context, includeAll bool, scope string) ([]protocol.InspectScenarioInfo, error) {
	q := url.Values{}
	if includeAll {
		q.Set("all", "true")
	}
	if strings.TrimSpace(scope) != "" {
		q.Set("scope", strings.TrimSpace(scope))
	}
	path := "/v1/inspect/scenarios"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []protocol.InspectScenarioInfo
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ListInspectTargets(ctx context.Context) (*protocol.InspectTargetsResp, error) {
	var out protocol.InspectTargetsResp
	if err := c.doJSON(ctx, http.MethodGet, "/v1/inspect/targets", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) RunInspectScenario(ctx context.Context, req protocol.InspectRunReq) (*protocol.InspectRunResp, error) {
	timeout := 130 * time.Second
	if req.TimeoutSeconds > 0 {
		cand := time.Duration(req.TimeoutSeconds)*2*time.Second + 20*time.Second
		if cand > timeout {
			timeout = cand
		}
		if timeout > 260*time.Second {
			timeout = 260 * time.Second
		}
	}
	var out protocol.InspectRunResp
	if err := c.doJSONWithTimeout(ctx, timeout, http.MethodPost, "/v1/inspect/run", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpsertInspectScenario(ctx context.Context, req protocol.InspectUpsertScenarioReq) (*protocol.InspectScenarioInfo, error) {
	var out protocol.InspectScenarioInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/inspect/scenarios", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateInspectScenarioPolicy(ctx context.Context, key string, req protocol.InspectPolicyUpdateReq) (*protocol.InspectScenarioInfo, error) {
	var out protocol.InspectScenarioInfo
	path := "/v1/inspect/scenarios/" + url.PathEscape(strings.TrimSpace(key)) + "/policy"
	if err := c.doJSON(ctx, http.MethodPut, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteInspectScenario(ctx context.Context, key string) error {
	path := "/v1/inspect/scenarios/" + url.PathEscape(strings.TrimSpace(key))
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil)
}

func (c *Client) PreviewInspectScenarioSQL(ctx context.Context, key string) (*protocol.InspectSQLPreviewResp, error) {
	var out protocol.InspectSQLPreviewResp
	path := "/v1/inspect/scenarios/" + url.PathEscape(strings.TrimSpace(key)) + "/sql"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

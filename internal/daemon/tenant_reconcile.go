package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/ob"
	"obtool/internal/onboard"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

func (s *Server) handleTenantReconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionTenantReconcile, "", "", "")
	if !ok {
		return
	}
	var req protocol.TenantReconcileReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.ClusterName = strings.TrimSpace(req.ClusterName)
	dryRun := req.DryRun == nil || *req.DryRun
	if !dryRun {
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, req.VaultPassphrase, "tenant.reconcile", req.ClusterName, "", ""); !ok {
			return
		}
	}
	resp, err := s.reconcileTenants(ob.WithOpContext(r.Context(), "tenant_reconcile", pc.Identity.Username), req, dryRun)
	if !dryRun {
		type auditCluster struct {
			Cluster string                         `json:"cluster_name"`
			Items   []protocol.TenantReconcileItem `json:"items,omitempty"`
			Error   string                         `json:"error,omitempty"`
		}
		detail := struct {
			Applied          int            `json:"applied"`
			AllowEmptyRemote bool           `json:"allow_empty_remote"`
			Clusters         []auditCluster `json:"clusters"`
		}{Applied: resp.Applied, AllowEmptyRemote: req.AllowEmptyRemote}
		result := "success"
		errMsg := ""
		for _, report := range resp.Clusters {
			entry := auditCluster{Cluster: report.ClusterName, Error: report.Error}
			for _, item := range report.Items {
				if item.TenantID != 0 && item.Action != "remote_status" && (len(req.TenantIDs) == 0 || containsTenantID(req.TenantIDs, item.TenantID)) {
					entry.Items = append(entry.Items, item)
				}
			}
			detail.Clusters = append(detail.Clusters, entry)
			if report.Error != "" {
				result = "failed"
				if resp.Applied > 0 {
					result = "partial"
				}
			}
		}
		if err != nil {
			result, errMsg = "failed", err.Error()
		}
		detailJSON, _ := json.Marshal(detail)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "tenant.reconcile", TargetCluster: req.ClusterName, DetailJSON: string(detailJSON), Result: result, ErrorMessage: errMsg,
		})
	}
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) reconcileTenants(ctx context.Context, req protocol.TenantReconcileReq, dryRun bool) (protocol.TenantReconcileResp, error) {
	var resp protocol.TenantReconcileResp
	names := []string{req.ClusterName}
	if req.ClusterName == "" {
		clusters, err := s.st.ListClusters()
		if err != nil {
			return resp, err
		}
		names = nil
		for _, c := range clusters {
			names = append(names, c.ClusterName)
		}
	}
	selected := make(map[int64]bool)
	for _, id := range req.TenantIDs {
		if id <= 0 {
			return resp, fmt.Errorf("无效的租户编号 %d", id)
		}
		selected[id] = true
	}
	expected := make(map[int64]protocol.TenantReconcileItem)
	for _, item := range req.ExpectedChanges {
		if item.TenantID <= 0 || expected[item.TenantID].TenantID != 0 {
			return resp, fmt.Errorf("预览包含无效或重复的租户编号 %d", item.TenantID)
		}
		expected[item.TenantID] = item
	}

	var apply []store.TenantChange
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return resp, err
		}
		report := protocol.TenantReconcileCluster{ClusterName: name}
		clusterContext, cancel := context.WithTimeout(ctx, s.guard.InternalQueryTimeout())
		s.vaultMu.RLock()
		remote, source, cluster, err := onboard.DiscoverClusterTenantsAllStates(clusterContext, s.st, s.vault, name)
		s.vaultMu.RUnlock()
		cancel()
		report.Source = source
		if err == nil {
			var local []store.TenantIdentity
			local, err = s.st.ListTenantIdentities(cluster.ID)
			if err == nil {
				var changes []store.TenantChange
				report.Items, changes, report.Warnings, err = onboard.PlanTenantReconcile(local, remote, req.AllowEmptyRemote)
				report.EmptyRemoteBlocked = len(remote) == 0 && !req.AllowEmptyRemote && len(report.Warnings) != 0
				for _, ch := range changes {
					if len(selected) == 0 || selected[ch.Before.ID] {
						apply = append(apply, ch)
					}
				}
			}
		}
		if err != nil {
			report.Error = err.Error()
		}
		resp.Clusters = append(resp.Clusters, report)
	}
	if dryRun {
		return resp, nil
	}

	applyIDs := make(map[int64]bool)
	for _, ch := range apply {
		applyIDs[ch.Before.ID] = true
	}
	for id := range selected {
		if !applyIDs[id] {
			return resp, fmt.Errorf("%w（租户编号 %d）", store.ErrTenantReconcileStale, id)
		}
	}
	if len(expected) > 0 && len(expected) != len(apply) {
		return resp, store.ErrTenantReconcileStale
	}
	for _, report := range resp.Clusters {
		for _, item := range report.Items {
			if !applyIDs[item.TenantID] || item.Action == "remote_status" {
				continue
			}
			if len(expected) > 0 && expected[item.TenantID] != item {
				return resp, fmt.Errorf("%w（租户编号 %d）", store.ErrTenantReconcileStale, item.TenantID)
			}
			if item.DependsOn != 0 && !applyIDs[item.DependsOn] {
				return resp, fmt.Errorf("改名 %s → %s 需同时应用租户编号 %d 的变更", item.TenantName, item.NewName, item.DependsOn)
			}
		}
	}
	if len(apply) == 0 {
		return resp, nil
	}
	s.tenantMu.Lock()
	defer s.tenantMu.Unlock()
	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	if err := s.st.ApplyTenantChanges(ctx, s.vault, apply); err != nil {
		return resp, err
	}
	resp.Applied = len(apply)
	return resp, nil
}

func containsTenantID(ids []int64, id int64) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

func (s *Server) handleTenantPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionTenantReconcile, "", "", "")
	if !ok {
		return
	}
	var req protocol.TenantPurgeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.TenantIDs) == 0 {
		writeError(w, http.StatusBadRequest, "请选择至少一个已失效租户")
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, req.VaultPassphrase, "tenant.purge", "", "", ""); !ok {
		return
	}
	s.tenantMu.Lock()
	resp, err := s.st.PurgeMissingTenants(r.Context(), req.TenantIDs)
	s.tenantMu.Unlock()
	detailJSON, _ := json.Marshal(struct {
		TenantIDs []int64 `json:"tenant_ids"`
		protocol.TenantPurgeResp
	}{req.TenantIDs, resp})
	result, errMsg := "success", ""
	if err != nil {
		result, errMsg = "failed", err.Error()
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "tenant.purge", DetailJSON: string(detailJSON), Result: result, ErrorMessage: errMsg,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrTenantPurgeIneligible) || errors.Is(err, store.ErrTenantHasRunningTransfers) {
			status = http.StatusConflict
		}
		writeError(w, status, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

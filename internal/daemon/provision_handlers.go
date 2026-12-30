package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"obtool/internal/auth"
	"obtool/internal/ob"
	"obtool/internal/ocp"
	"obtool/internal/protocol"
	"obtool/internal/provision"
	"obtool/internal/store"
	"obtool/internal/vault"
)

func (s *Server) ocpSourceForCluster(c *store.ClusterRecord) (*store.OCPSourceRecord, error) {
	if c == nil || c.OCPSourceID <= 0 || c.OCPClusterID <= 0 {
		return nil, fmt.Errorf("集群 %q 未关联 OCP 数据源（租户标准化创建当前仅支持 OCP 纳管集群）", func() string {
			if c != nil {
				return c.ClusterName
			}
			return ""
		}())
	}
	src, err := s.st.GetOCPSourceByID(c.OCPSourceID)
	if err != nil {
		return nil, err
	}
	if src == nil {
		return nil, fmt.Errorf("集群 %q 绑定的 OCP 数据源不存在", c.ClusterName)
	}
	return src, nil
}

func (s *Server) ocpQueryClientForCluster(c *store.ClusterRecord) (*ocp.Client, *store.OCPSourceRecord, error) {
	src, err := s.ocpSourceForCluster(c)
	if err != nil {
		return nil, nil, err
	}
	skBytes, err := s.currentVault().Decrypt(src.SKCiphertext, src.SKNonce, vault.OCPSourceAAD(src.Name))
	if err != nil {
		return nil, nil, fmt.Errorf("解密 OCP 查询凭证失败: %w", err)
	}
	sk := string(skBytes)
	vault.ZeroBytes(skBytes)
	cli := ocp.NewClient(src.Endpoint, ocp.AuthType(src.AuthType), src.AKOrUser, sk, src.InsecureTLS)
	return cli, src, nil
}

func (s *Server) ocpAdminClientForCluster(c *store.ClusterRecord) (*ocp.Client, *store.OCPSourceRecord, error) {
	src, err := s.ocpSourceForCluster(c)
	if err != nil {
		return nil, nil, err
	}
	if !src.HasAdminCredential() {
		return nil, nil, fmt.Errorf("OCP 数据源 %q 尚未配置独立的管理/建租户凭证，无法执行建租户操作（请先执行 obx ocp edit %s 或在 obx ocp 菜单中配置管理凭证）", src.Name, src.Name)
	}
	skBytes, err := s.currentVault().Decrypt(src.AdminSKCiphertext, src.AdminSKNonce, vault.OCPSourceAdminAAD(src.Name))
	if err != nil {
		return nil, nil, fmt.Errorf("解密 OCP 管理凭证失败: %w", err)
	}
	sk := string(skBytes)
	vault.ZeroBytes(skBytes)
	cli := ocp.NewClient(src.Endpoint, ocp.AuthType(src.AdminAuthType), src.AdminAKOrUser, sk, src.InsecureTLS)
	return cli, src, nil
}

func (s *Server) handleRoleTemplates(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
			return
		}
		list, err := s.st.ListRoleTemplates()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)

	case http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
		if !ok {
			return
		}
		var req protocol.RoleTemplateInfo
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.st.UpsertRoleTemplate(req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "template.role.save", TargetUser: req.RoleKey,
			DetailJSON: fmt.Sprintf(`{"pattern":%q,"strategy":%q,"preset":%q}`, req.UsernamePattern, req.PasswordStrategy, req.PasswordPreset),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleBaselines(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionBaseline, "", "", ""); !ok {
			return
		}
		q := r.URL.Query()
		list, err := s.st.ListBaselineProfiles(q.Get("scope"), q.Get("ob_version"), q.Get("compat_mode"), q.Get("workload_type"))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)

	case http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionBaseline, "", "", "")
		if !ok {
			return
		}
		var req protocol.BaselineProfileInfo
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		saved, err := s.st.UpsertBaselineProfile(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "baseline.save", TargetCluster: saved.Name,
			DetailJSON: fmt.Sprintf(`{"scope":%q,"ob_version":%q,"mode":%q,"workload":%q,"items":%d}`, saved.Scope, saved.OBVersion, saved.CompatMode, saved.WorkloadType, len(saved.Items)),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, saved)

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleBaselineByName(w http.ResponseWriter, r *http.Request) {
	rawName := strings.TrimPrefix(r.URL.Path, "/v1/baselines/")
	name, err := url.PathUnescape(rawName)
	if err != nil || strings.TrimSpace(name) == "" {
		writeError(w, http.StatusBadRequest, "baseline name required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionBaseline, "", "", ""); !ok {
			return
		}
		bp, err := s.st.GetBaselineProfileByName(name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if bp == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("baseline %q not found", name))
			return
		}
		writeJSON(w, http.StatusOK, bp)

	case http.MethodDelete:
		pc, ok := s.requireRole(w, r, auth.ActionBaseline, "", "", "")
		if !ok {
			return
		}
		if err := s.st.DeleteBaselineProfile(name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "baseline.delete", TargetCluster: name, Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleBaselineImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionBaseline, "", "", "")
	if !ok {
		return
	}
	var req protocol.BaselineImportReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := s.st.BatchImportBaselines(req.Profiles, req.Mode, req.DryRun)
	if err != nil {
		if !req.DryRun {
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "baseline.import", Result: "failed", ErrorMessage: err.Error(),
			})
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !req.DryRun {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "baseline.import",
			DetailJSON: fmt.Sprintf(
				`{"mode":%q,"profiles_created":%d,"profiles_updated":%d,"items_added":%d,"items_updated":%d,"items_kept":%d,"items_removed":%d}`,
				resp.Mode, resp.ProfilesCreated, resp.ProfilesUpdated, resp.ItemsAdded, resp.ItemsUpdated, resp.ItemsKept, resp.ItemsRemoved,
			),
			Result: "success",
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBaselineDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.BaselineDiffReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionBaseline, req.ClusterName, req.TenantName, "")
	if !ok {
		return
	}
	pctx := ob.WithOpContext(r.Context(), "baseline_diff", pc.Identity.Username)
	resp, err := provision.DiffBaseline(pctx, s.st, s.currentVault(), req)
	if err != nil {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "baseline.diff", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
			Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "baseline.diff", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
		DetailJSON: fmt.Sprintf(`{"scope":%q,"baseline":%q,"match":%d,"drift":%d,"missing":%d}`,
			resp.Scope, resp.BaselineName, resp.MatchCount, resp.DriftCount, resp.MissingCount),
		Result: "success",
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBaselineBatchDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.BaselineBatchDiffReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionBaseline, req.ClusterName, "", "")
	if !ok {
		return
	}
	pctx := ob.WithOpContext(r.Context(), "baseline_batch", pc.Identity.Username)
	resp, err := provision.BatchDiffBaselines(pctx, s.st, s.currentVault(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "baseline.diff_batch", TargetCluster: req.ClusterName,
		DetailJSON: fmt.Sprintf(`{"total":%d,"clean":%d,"drift":%d,"error":%d}`,
			resp.TotalTargets, resp.CleanTargets, resp.DriftTargets, resp.ErrorTargets),
		Result: "success",
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBaselineFix(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.BaselineFixReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionBaseline, req.ClusterName, req.TenantName, "")
	if !ok {
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardRemoteChange, "", "baseline.fix", req.ClusterName, req.TenantName, ""); !ok {
		return
	}
	pctx := ob.WithOpContext(r.Context(), "baseline_fix", pc.Identity.Username)
	resp, err := provision.ExecuteBaselineFix(pctx, s.cfg, s.st, s.currentVault(), req)
	if err != nil {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "baseline.fix", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
			Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var changedNames []string
	for _, item := range resp.Results {
		if item.Status == "success" {
			changedNames = append(changedNames, fmt.Sprintf("%s:%s→%s", item.ParamName, item.OldValue, item.NewValue))
		}
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "baseline.fix", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
		DetailJSON: fmt.Sprintf(`{"scope":%q,"baseline":%q,"succeeded":%d,"blocked":%d,"failed":%d,"changes":%q}`,
			resp.Scope, resp.BaselineName, resp.Succeeded, resp.Blocked, resp.Failed, strings.Join(changedNames, ",")),
		Result: "success",
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateTenantWorkload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.UpdateTenantWorkloadReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionBaseline, req.ClusterName, req.TenantName, "")
	if !ok {
		return
	}
	if err := s.st.UpdateTenantWorkloadType(req.ClusterName, req.TenantName, req.WorkloadType); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "tenant.workload", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
		DetailJSON: fmt.Sprintf(`{"workload_type":%q}`, req.WorkloadType),
		Result:     "success",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) fetchClusterZonesAndTenants(ctx context.Context, cluster *store.ClusterRecord) (*store.OCPSourceRecord, []protocol.OCPZoneInfo, []string, []ocp.TenantItem, []protocol.OCPUnitSpecInfo, error) {
	ocpCli, src, err := s.ocpQueryClientForCluster(cluster)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	detail, err := ocpCli.GetClusterDetail(ctx, cluster.OCPClusterID)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("查询 OCP 集群拓扑失败: %w", err)
	}
	var zones []protocol.OCPZoneInfo
	var zoneNames []string
	for _, z := range detail.Zones {
		info := protocol.OCPZoneInfo{
			Name:        z.Name,
			RegionName:  z.RegionName,
			IDCName:     z.IDCName,
			Status:      z.Status,
			ServerCount: len(z.Servers),
		}
		if z.Stats != nil {
			info.FreeCPU = z.Stats.CPUCoresTotal - z.Stats.CPUCoresAssigned
			if z.Stats.MemInBytesTotal > 0 {
				info.FreeMemGB = (z.Stats.MemInBytesTotal - z.Stats.MemInBytesUsed) / (1024 * 1024 * 1024)
			}
		}
		zones = append(zones, info)
		zoneNames = append(zoneNames, z.Name)
	}
	tenants, _ := ocpCli.ListClusterTenants(ctx, cluster.OCPClusterID)
	specs, err := ocpCli.ListUnitSpecs(ctx)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("拉取 OCP Unit 规格列表失败: %w", err)
	}
	return src, zones, zoneNames, tenants, specs, nil
}

func (s *Server) handleProvisionMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	clusterName := strings.TrimSpace(r.URL.Query().Get("cluster"))
	if _, ok := s.requireRole(w, r, auth.ActionTenantCreate, clusterName, "", ""); !ok {
		return
	}
	if clusterName == "" {
		writeError(w, http.StatusBadRequest, "cluster query parameter is required")
		return
	}
	cluster, err := s.st.GetClusterByName(clusterName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cluster == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("集群 %q 不存在", clusterName))
		return
	}

	src, zones, zoneNames, tenants, specs, err := s.fetchClusterZonesAndTenants(r.Context(), cluster)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pzOpts, zoneCounts := provision.RecommendPrimaryZones(zoneNames, tenants)
	existingNames := make([]string, 0, len(tenants))
	for _, t := range tenants {
		if n := strings.TrimSpace(t.Name); n != "" {
			existingNames = append(existingNames, n)
		}
	}
	roleTpls, _ := s.st.ListRoleTemplates()
	baselines, _ := s.st.ListBaselineProfiles("tenant", "", "", "")
	presets, _ := s.st.ListSecretPresets()
	aliases, _ := s.st.ListKnownSystemAliases()

	writeJSON(w, http.StatusOK, protocol.ProvisionMetaResp{
		ClusterName:        cluster.ClusterName,
		OBVersion:          cluster.OBVersion,
		SupportsLoadType:   provision.SupportsLoadType(cluster.OBVersion),
		OCPClusterID:       cluster.OCPClusterID,
		OCPSourceName:      src.Name,
		OCPAdminConfigured: src.HasAdminCredential(),
		Zones:              zones,
		ExistingTenants:    existingNames,
		KnownSystemAliases: aliases,
		PrimaryZoneOptions: pzOpts,
		ZoneTenantCounts:   zoneCounts,
		UnitSpecs:          specs,
		RoleTemplates:      roleTpls,
		Baselines:          baselines,
		Presets:            presets,
	})
}

func (s *Server) handleProvisionPlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ProvisionReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := s.requireRole(w, r, auth.ActionTenantCreate, req.ClusterName, req.TenantName, ""); !ok {
		return
	}
	cluster, err := s.st.GetClusterByName(req.ClusterName)
	if err != nil || cluster == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("集群 %q 不存在", req.ClusterName))
		return
	}
	_, _, zoneNames, _, _, err := s.fetchClusterZonesAndTenants(r.Context(), cluster)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	plan, err := provision.BuildPlan(s.st, *cluster, zoneNames, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleProvisionExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ProvisionReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionTenantCreate, req.ClusterName, req.TenantName, "")
	if !ok {
		return
	}
	vaultVerified, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardRemoteChange, "", "tenant.create", req.ClusterName, req.TenantName, "")
	if !ok {
		return
	}
	cluster, err := s.st.GetClusterByName(req.ClusterName)
	if err != nil || cluster == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("集群 %q 不存在", req.ClusterName))
		return
	}
	adminCli, _, err := s.ocpAdminClientForCluster(cluster)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	queryCli, _, err := s.ocpQueryClientForCluster(cluster)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	detail, err := queryCli.GetClusterDetail(r.Context(), cluster.OCPClusterID)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("查询 OCP 集群拓扑失败: %v", err))
		return
	}
	var zoneNames []string
	for _, z := range detail.Zones {
		zoneNames = append(zoneNames, z.Name)
	}

	resp, execErr := provision.Execute(r.Context(), provision.ExecuteInput{
		Store:          s.st,
		Vault:          s.currentVault(),
		OCPClient:      adminCli,
		OCPQueryClient: queryCli,
		SQLOpener:      provision.LiveSQLOpener{},
		Cluster:        *cluster,
		Zones:          zoneNames,
		Request:        req,
		OSUID:          pc.Identity.UID,
		OSUser:         pc.Identity.Username,
		Env:            s.cfg.Env,
		PollInterval:   1 * time.Second,
		RouteWaitStep:  500 * time.Millisecond,
		RouteRetries:   10,
	})
	if execErr != nil {
		jobID := ""
		if resp != nil {
			jobID = resp.Job.ID
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "tenant.create", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
			DetailJSON: fmt.Sprintf(`{"job_id":%q,"mode":%q,"workload":%q,"primary_zone":%q,"unit_spec":%q}`, jobID, req.CompatMode, req.WorkloadType, req.PrimaryZone, req.UnitSpecName),
			Result:     "failed", ErrorMessage: execErr.Error(),
		})
		if resp != nil {
			errMsg := formatProvisionFailureMessage(resp, execErr)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(protocol.ErrorResponse{Error: errMsg})
			return
		}
		writeError(w, http.StatusBadRequest, execErr.Error())
		return
	}

	s.applyProvisionHandoffGuard(resp, vaultVerified)
	warnCount := len(resp.Job.WarningSteps())
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "tenant.create", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
		DetailJSON:   fmt.Sprintf(`{"job_id":%q,"mode":%q,"workload":%q,"primary_zone":%q,"unit_spec":%q,"ocp_task":%d,"warning_count":%d}`, resp.Job.ID, req.CompatMode, req.WorkloadType, req.PrimaryZone, req.UnitSpecName, resp.Job.OCPTaskID, warnCount),
		Result:       "success",
		ErrorMessage: resp.Job.ErrorMessage,
	})
	writeJSON(w, http.StatusOK, resp)
}

func formatProvisionFailureMessage(resp *protocol.ProvisionExecResp, execErr error) string {
	if resp == nil || resp.Job.ID == "" {
		return execErr.Error()
	}
	var b strings.Builder
	b.WriteString(execErr.Error())
	b.WriteString(fmt.Sprintf(" (任务编号: %s", resp.Job.ID))
	var failedParts, warnParts []string
	for _, st := range resp.Job.Steps {
		detail := strings.TrimSpace(st.Detail)
		label := st.StepKey
		if detail != "" {
			label = fmt.Sprintf("%s: %s", st.StepKey, detail)
		}
		switch st.Status {
		case "failed":
			failedParts = append(failedParts, label)
		case "warning":
			warnParts = append(warnParts, label)
		}
	}
	if len(failedParts) > 0 {
		b.WriteString(" | 失败步骤: ")
		b.WriteString(strings.Join(failedParts, "; "))
	}
	if len(warnParts) > 0 {
		b.WriteString(" | 基线告警: ")
		b.WriteString(strings.Join(warnParts, "; "))
	}
	if resp.Job.CanResume {
		b.WriteString(fmt.Sprintf(" | 可执行续跑: obx tenant resume %s", resp.Job.ID))
	}
	b.WriteString(")")
	return b.String()
}

func (s *Server) handleProvisionJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireRole(w, r, auth.ActionTenantCreate, "", "", ""); !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	recs, err := s.st.ListProvisionJobs(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]protocol.ProvisionJobInfo, 0, len(recs))
	for i := range recs {
		out = append(out, provision.JobRecordToInfo(&recs[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleProvisionJobAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/provision/jobs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusBadRequest, "job id required")
		return
	}
	jobID, _ := url.PathUnescape(parts[0])
	action := ""
	if len(parts) >= 2 {
		action = parts[1]
	}

	// GET /v1/provision/jobs/{id}
	if action == "" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if _, ok := s.requireRole(w, r, auth.ActionTenantCreate, "", "", ""); !ok {
			return
		}
		rec, err := s.st.GetProvisionJob(jobID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rec == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("job %q not found", jobID))
			return
		}
		writeJSON(w, http.StatusOK, provision.JobRecordToInfo(rec))
		return
	}

	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	switch action {
	case "resume":
		pc, ok := s.requireRole(w, r, auth.ActionTenantCreate, "", "", "")
		if !ok {
			return
		}
		vaultVerified, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardRemoteChange, "", "tenant.resume", "", "", "")
		if !ok {
			return
		}
		resp, err := provision.Resume(r.Context(), s.st, s.currentVault(), provision.LiveSQLOpener{}, jobID, s.cfg.Env, 6, 500*time.Millisecond)
		if err != nil {
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "tenant.resume", DetailJSON: fmt.Sprintf(`{"job_id":%q}`, jobID),
				Result: "failed", ErrorMessage: err.Error(),
			})
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.applyProvisionHandoffGuard(resp, vaultVerified)
		warnCount := len(resp.Job.WarningSteps())
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "tenant.resume", TargetCluster: resp.Job.ClusterName, TargetTenant: resp.Job.TenantName,
			DetailJSON:   fmt.Sprintf(`{"job_id":%q,"warning_count":%d}`, jobID, warnCount),
			Result:       "success",
			ErrorMessage: resp.Job.ErrorMessage,
		})
		writeJSON(w, http.StatusOK, resp)

	case "handoff":
		pc, ok := s.requireRole(w, r, auth.ActionSecretReveal, "", "", "")
		if !ok {
			return
		}
		var req protocol.ProvisionHandoffReq
		_ = json.NewDecoder(r.Body).Decode(&req)

		rec, err := s.st.GetProvisionJob(jobID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rec == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("job %q not found", jobID))
			return
		}
		info := provision.JobRecordToInfo(rec)
		ocpDone := false
		for _, st := range info.Steps {
			if st.StepKey == "ocp:create" && (st.Status == "success" || st.Status == "skipped") {
				ocpDone = true
				break
			}
		}
		if !ocpDone {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("部署任务 %s 阶段 1 租户尚未创建成功，无法生成交付单", jobID))
			return
		}

		// Enforce Vault reveal passphrase when generating plaintext handoff
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardReveal, req.VaultPassphrase, "secret.reveal", rec.ClusterName, rec.TenantName, ""); !ok {
			return
		}

		handoff, err := provision.RenderHandoff(s.st, s.currentVault(), rec, req.IncludeROPass, s.cfg.Env)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "secret.reveal", TargetCluster: rec.ClusterName, TargetTenant: rec.TenantName,
			DetailJSON: fmt.Sprintf(`{"mode":"provision_handoff","job_id":%q}`, jobID),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, handoff)

	case "close":
		pc, ok := s.requireRole(w, r, auth.ActionTenantCreate, "", "", "")
		if !ok {
			return
		}
		var req protocol.CloseProvisionJobReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := s.st.CloseProvisionJob(jobID, req.Reason); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		rec, err := s.st.GetProvisionJob(jobID)
		if err != nil || rec == nil {
			writeError(w, http.StatusInternalServerError, "读取已关闭任务失败")
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "tenant.provision.close", TargetCluster: rec.ClusterName, TargetTenant: rec.TenantName,
			DetailJSON: fmt.Sprintf(`{"job_id":%q,"reason":%q}`, jobID, req.Reason),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, provision.JobRecordToInfo(rec))

	default:
		writeError(w, http.StatusNotFound, "unknown provision job action: "+action)
	}
}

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
	"obtool/internal/config"
	"obtool/internal/inspect"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

var (
	openInspectSession  = ob.OpenSession
	errInspectTruncated = errors.New("inspect max rows reached")
)

func (s *Server) listMergedInspectScenarios(includeAll bool, role auth.Role, includeSQL bool) ([]protocol.InspectScenarioInfo, error) {
	overrides, err := s.st.ListInspectBuiltinOverrides()
	if err != nil {
		return nil, err
	}
	customs, err := s.st.ListInspectCustomScenarios()
	if err != nil {
		return nil, err
	}

	var out []protocol.InspectScenarioInfo
	for _, b := range inspect.BuiltinScenarios() {
		var ovPtr *store.InspectBuiltinOverride
		if ov, ok := overrides[b.Key]; ok {
			cp := ov
			ovPtr = &cp
		}
		info := b.ToInfo(ovPtr)
		if !includeAll {
			if !info.Enabled || !inspect.RoleAllowed(string(role), info.AllowedRoles) {
				continue
			}
		}
		out = append(out, info)
	}
	for _, rec := range customs {
		info := inspect.CustomRecordToInfo(rec, includeSQL)
		if !includeAll {
			if !info.Enabled || !inspect.RoleAllowed(string(role), info.AllowedRoles) {
				continue
			}
		}
		out = append(out, info)
	}
	return out, nil
}

func (s *Server) handleInspectScenarios(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		pc, ok := s.requireRole(w, r, auth.ActionInspectRun, "", "", "")
		if !ok {
			return
		}
		isAdmin := pc.Role == auth.RoleAdmin
		includeAll := isAdmin && strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("all")), "true")
		scopeFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))

		items, err := s.listMergedInspectScenarios(includeAll, pc.Role, isAdmin)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if scopeFilter != "" {
			var filtered []protocol.InspectScenarioInfo
			for _, it := range items {
				if it.Scope == scopeFilter {
					filtered = append(filtered, it)
				}
			}
			items = filtered
		}
		if items == nil {
			items = []protocol.InspectScenarioInfo{}
		}
		writeJSON(w, http.StatusOK, items)

	case http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionInspectManage, "", "", "")
		if !ok {
			return
		}
		var req protocol.InspectUpsertScenarioReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		norm, err := inspect.ValidateCustomScenario(req, inspect.IsBuiltinKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, req.VaultPassphrase, "inspect.scenario.save", "", "", norm.Key); !ok {
			return
		}
		enabled := true
		if norm.Enabled != nil {
			enabled = *norm.Enabled
		}
		saved, err := s.st.UpsertInspectCustomScenario(store.InspectCustomScenarioRecord{
			Key:            norm.Key,
			Name:           norm.Name,
			Scope:          norm.Scope,
			Category:       norm.Category,
			Description:    norm.Description,
			Channel:        norm.Channel,
			Consistency:    norm.Consistency,
			TimeoutSeconds: norm.TimeoutSeconds,
			MaxRows:        norm.MaxRows,
			AllowedRoles:   norm.AllowedRoles,
			Enabled:        enabled,
			Params:         norm.Params,
			Variants:       norm.Variants,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.inspectGuard.InvalidateScenario(saved.Key)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action:     "inspect.scenario.save",
			TargetUser: saved.Key,
			DetailJSON: fmt.Sprintf(`{"key":%q,"scope":%q,"channel":%q,"variants":%d,"roles":%q,"enabled":%v}`,
				saved.Key, saved.Scope, saved.Channel, len(saved.Variants), strings.Join(saved.AllowedRoles, ","), saved.Enabled),
			Result: "success",
		})
		writeJSON(w, http.StatusOK, inspect.CustomRecordToInfo(*saved, true))

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleInspectScenarioAction(w http.ResponseWriter, r *http.Request) {
	pc, ok := s.requireRole(w, r, auth.ActionInspectManage, "", "", "")
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/inspect/scenarios/")
	rest = strings.Trim(rest, "/")
	if rest == "" {
		writeError(w, http.StatusBadRequest, "missing scenario key")
		return
	}
	parts := strings.Split(rest, "/")
	key, err := url.PathUnescape(parts[0])
	if err != nil || strings.TrimSpace(key) == "" {
		writeError(w, http.StatusBadRequest, "invalid scenario key")
		return
	}
	key = strings.TrimSpace(key)

	// GET /v1/inspect/scenarios/{key}/sql
	if len(parts) == 2 && parts[1] == "sql" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleInspectScenarioSQLPreview(w, key)
		return
	}

	// PUT /v1/inspect/scenarios/{key}/policy
	if len(parts) == 2 && parts[1] == "policy" {
		if r.Method != http.MethodPut {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req protocol.InspectPolicyUpdateReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, req.VaultPassphrase, "inspect.scenario.policy", "", "", key); !ok {
			return
		}
		if b, isBuiltin := inspect.FindBuiltin(key); isBuiltin {
			overrides, err := s.st.ListInspectBuiltinOverrides()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			var ovPtr *store.InspectBuiltinOverride
			if ov, exists := overrides[key]; exists {
				cp := ov
				ovPtr = &cp
			}
			cur := b.ToInfo(ovPtr)
			newEnabled := cur.Enabled
			if req.Enabled != nil {
				newEnabled = *req.Enabled
			}
			newRoles := cur.AllowedRoles
			if len(req.AllowedRoles) > 0 {
				normRoles, rerr := inspect.NormalizeAllowedRoles(req.AllowedRoles, b.DefaultRoles)
				if rerr != nil {
					writeError(w, http.StatusBadRequest, rerr.Error())
					return
				}
				newRoles = normRoles
			}
			if err := s.st.UpsertInspectBuiltinOverride(key, newEnabled, newRoles); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.inspectGuard.InvalidateScenario(key)
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action:     "inspect.scenario.policy",
				TargetUser: key,
				DetailJSON: fmt.Sprintf(`{"source":"builtin","enabled":%v,"roles":%q}`, newEnabled, strings.Join(newRoles, ",")),
				Result:     "success",
			})
			ovAfter := store.InspectBuiltinOverride{ScenarioKey: key, Enabled: newEnabled, AllowedRoles: newRoles}
			writeJSON(w, http.StatusOK, b.ToInfo(&ovAfter))
			return
		}

		rec, err := s.st.GetInspectCustomScenario(key)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rec == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("未找到场景 %q", key))
			return
		}
		newEnabled := rec.Enabled
		if req.Enabled != nil {
			newEnabled = *req.Enabled
		}
		newRoles := rec.AllowedRoles
		if len(req.AllowedRoles) > 0 {
			normRoles, rerr := inspect.NormalizeAllowedRoles(req.AllowedRoles, rec.AllowedRoles)
			if rerr != nil {
				writeError(w, http.StatusBadRequest, rerr.Error())
				return
			}
			newRoles = normRoles
		}
		if err := s.st.UpdateInspectCustomPolicy(key, newEnabled, newRoles); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.inspectGuard.InvalidateScenario(key)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action:     "inspect.scenario.policy",
			TargetUser: key,
			DetailJSON: fmt.Sprintf(`{"source":"custom","enabled":%v,"roles":%q}`, newEnabled, strings.Join(newRoles, ",")),
			Result:     "success",
		})
		updated, err := s.st.GetInspectCustomScenario(key)
		if err != nil || updated == nil {
			writeJSON(w, http.StatusOK, map[string]any{"key": key, "enabled": newEnabled, "allowed_roles": newRoles})
			return
		}
		writeJSON(w, http.StatusOK, inspect.CustomRecordToInfo(*updated, true))
		return
	}

	// DELETE /v1/inspect/scenarios/{key}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		if inspect.IsBuiltinKey(key) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("内置场景 %q 不允许删除，可通过策略管理停用", key))
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "inspect.scenario.delete", "", "", key); !ok {
			return
		}
		if err := s.st.DeleteInspectCustomScenario(key); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		s.inspectGuard.InvalidateScenario(key)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action:     "inspect.scenario.delete",
			TargetUser: key,
			DetailJSON: fmt.Sprintf(`{"key":%q}`, key),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"key": key, "status": "deleted"})
		return
	}

	writeError(w, http.StatusNotFound, "unknown inspect scenario endpoint")
}

func (s *Server) handleInspectScenarioSQLPreview(w http.ResponseWriter, key string) {
	if b, ok := inspect.FindBuiltin(key); ok {
		var items []protocol.InspectSQLPreviewItem
		if b.PreviewSQL != nil {
			items = b.PreviewSQL(inspect.TargetContext{Scope: b.Scope})
		}
		writeJSON(w, http.StatusOK, protocol.InspectSQLPreviewResp{
			ScenarioKey:  b.Key,
			ScenarioName: b.Name,
			Scope:        b.Scope,
			Source:       "builtin",
			Channel:      b.Channel,
			Consistency:  b.Consistency,
			Items:        items,
		})
		return
	}
	rec, err := s.st.GetInspectCustomScenario(key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("未找到场景 %q", key))
		return
	}
	items := make([]protocol.InspectSQLPreviewItem, 0, len(rec.Variants))
	for i, v := range rec.Variants {
		title := v.Title
		if title == "" {
			title = fmt.Sprintf("SQL 变体 #%d", i+1)
		}
		ch := v.Channel
		if ch == "" {
			ch = rec.Channel
		}
		items = append(items, protocol.InspectSQLPreviewItem{
			Title:          title,
			OBVersionRange: v.OBVersionRange,
			CompatMode:     v.CompatMode,
			Channel:        ch,
			SQL:            v.SQL,
		})
	}
	writeJSON(w, http.StatusOK, protocol.InspectSQLPreviewResp{
		ScenarioKey:  rec.Key,
		ScenarioName: rec.Name,
		Scope:        rec.Scope,
		Source:       "custom",
		Channel:      rec.Channel,
		Consistency:  rec.Consistency,
		Items:        items,
	})
}

func (s *Server) handleInspectTargets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionInspectRun, "", "", "")
	if !ok {
		return
	}
	// Non-admin roles only receive desensitized cluster names if at least one enabled cluster scenario is authorized for them.
	if pc.Role != auth.RoleAdmin {
		visible, err := s.listMergedInspectScenarios(false, pc.Role, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		hasCluster := false
		for _, sc := range visible {
			if sc.Scope == "cluster" {
				hasCluster = true
				break
			}
		}
		if !hasCluster {
			writeJSON(w, http.StatusOK, protocol.InspectTargetsResp{Clusters: []protocol.InspectTargetCluster{}})
			return
		}
	}

	clusters, err := s.st.ListClusters()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]protocol.InspectTargetCluster, 0, len(clusters))
	for _, c := range clusters {
		item := protocol.InspectTargetCluster{
			ClusterName: c.ClusterName,
			OBVersion:   c.OBVersion,
			HasSysCred:  c.HasSysPwd || c.HasSysROPwd,
			TenantCount: c.TenantCount,
		}
		if pc.Role == auth.RoleAdmin {
			item.OBProxyHost = c.OBProxyHost
			item.OBProxyPort = c.OBProxyPort
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, protocol.InspectTargetsResp{Clusters: out})
}

func (s *Server) handleInspectRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.InspectRunReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.ScenarioKey = strings.TrimSpace(req.ScenarioKey)
	req.ClusterName = strings.TrimSpace(req.ClusterName)
	req.TenantName = strings.TrimSpace(req.TenantName)

	pc, ok := s.requireRole(w, r, auth.ActionInspectRun, req.ClusterName, req.TenantName, req.ScenarioKey)
	if !ok {
		return
	}
	if req.ScenarioKey == "" {
		writeError(w, http.StatusBadRequest, "scenario_key is required")
		return
	}

	// Resolve scenario (builtin or custom) and check enabled & role authorization.
	var (
		builtinSc  *inspect.BuiltinScenario
		customRec  *store.InspectCustomScenarioRecord
		info       protocol.InspectScenarioInfo
		found      bool
	)
	if b, exists := inspect.FindBuiltin(req.ScenarioKey); exists {
		found = true
		cp := b
		builtinSc = &cp
		overrides, err := s.st.ListInspectBuiltinOverrides()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		var ovPtr *store.InspectBuiltinOverride
		if ov, hasOv := overrides[b.Key]; hasOv {
			ovCp := ov
			ovPtr = &ovCp
		}
		info = b.ToInfo(ovPtr)
	} else {
		rec, err := s.st.GetInspectCustomScenario(req.ScenarioKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rec != nil {
			found = true
			customRec = rec
			info = inspect.CustomRecordToInfo(*rec, false)
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, fmt.Sprintf("未找到运维快查场景 %q", req.ScenarioKey))
		return
	}
	if !info.Enabled {
		writeError(w, http.StatusForbidden, fmt.Sprintf("场景 %q 已被管理员停用", info.Name))
		return
	}
	if !inspect.RoleAllowed(string(pc.Role), info.AllowedRoles) {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "auth.denied", TargetCluster: req.ClusterName, TargetTenant: req.TenantName, TargetUser: req.ScenarioKey,
			Result: "denied", ErrorMessage: fmt.Sprintf("role %s is not authorized for inspect scenario %s", pc.Role, req.ScenarioKey),
		})
		writeError(w, http.StatusForbidden, fmt.Sprintf("当前角色 (%s) 未被授权运行场景「%s」", pc.Role, info.Name))
		return
	}

	if req.ClusterName == "" {
		writeError(w, http.StatusBadRequest, "必须指定目标集群 (cluster_name)")
		return
	}
	clusterRec, err := s.st.GetClusterByName(req.ClusterName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if clusterRec == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("未找到集群 %q", req.ClusterName))
		return
	}

	var tenantRec *store.TenantRecord
	if info.Scope == "tenant" {
		if req.TenantName == "" {
			writeError(w, http.StatusBadRequest, "租户级场景必须指定目标租户 (tenant_name)")
			return
		}
		t, _, err := s.st.GetTenantByKey(req.ClusterName, req.TenantName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if t == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("未找到租户 %s", tenantref.Format(req.ClusterName, req.TenantName)))
			return
		}
		if strings.EqualFold(t.Status, "missing") {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("租户 %s 已失效，无法执行快查（请管理员执行 obx tenant reconcile）", tenantref.Format(req.ClusterName, req.TenantName)))
			return
		}
		tenantRec = t
	}

	if req.TimeoutSeconds < 0 || req.TimeoutSeconds > inspect.MaxTimeoutSeconds {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("查询超时必须在 1 ~ %d 秒之间", inspect.MaxTimeoutSeconds))
		return
	}

	target := inspect.TargetContext{
		Env:            s.cfg.Env,
		Role:           string(pc.Role),
		OSUser:         pc.Identity.Username,
		Scope:          info.Scope,
		ClusterName:    clusterRec.ClusterName,
		OBVersion:      clusterRec.OBVersion,
		OBMajor:        ob.ParseMajorVersion(clusterRec.OBVersion),
		TimeoutSeconds: req.TimeoutSeconds,
	}
	if tenantRec != nil {
		target.TenantName = tenantRec.TenantName
		target.OBTenantID = tenantRec.OBTenantID
		target.CompatMode = tenantRec.CompatMode
	}

	var resolvedParams map[string]string
	if builtinSc != nil {
		var perr error
		resolvedParams, perr = inspect.ValidateAndResolveParams(builtinSc.Params, req.Params)
		if perr != nil {
			writeError(w, http.StatusBadRequest, perr.Error())
			return
		}
	} else {
		var perr error
		resolvedParams, perr = inspect.ValidateAndResolveParams(customRec.Params, req.Params)
		if perr != nil {
			writeError(w, http.StatusBadRequest, perr.Error())
			return
		}
	}

	// 10s short-term snapshot debounce cache (role + target + scenario + timeout + resolved params).
	// Explicit force_refresh bypasses cache only after minimum cooldown (prod 5s / test 2s).
	minRefreshCooldown := testForceRefreshMinCooldown
	if s.cfg.Env == config.EnvProd {
		minRefreshCooldown = prodForceRefreshMinCooldown
	}
	cacheKey := buildInspectCacheKey(string(pc.Role), info.Key, clusterRec.ClusterName, target.TenantName, req.TimeoutSeconds, resolvedParams)
	if cachedResp, hit := s.inspectGuard.GetCachedWithCooldown(cacheKey, req.ForceRefresh, minRefreshCooldown); hit {
		detail := fmt.Sprintf(`{"scenario":%q,"scope":%q,"source":%q,"cached":true,"cache_age_sec":%d,"force_refresh":%v,"cooldown_sec":%d}`,
			info.Key, info.Scope, info.Source, cachedResp.CacheAgeSeconds, req.ForceRefresh, cachedResp.RefreshCooldownSeconds)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "inspect.run", TargetCluster: clusterRec.ClusterName, TargetTenant: target.TenantName, TargetUser: info.Key,
			DetailJSON: detail, Result: "success",
		})
		writeJSON(w, http.StatusOK, cachedResp)
		return
	}

	// Enforce per-cluster concurrent inspect cap (max 2) to protect production clusters.
	releaseSlot, curInFlight, slotOK := s.inspectGuard.AcquireClusterSlot(clusterRec.ClusterName)
	if !slotOK {
		msg := fmt.Sprintf("集群 %s 当前已有 %d 个运维快查正在执行（已达并发上限 %d），为避免冲击生产环境请稍后重试",
			clusterRec.ClusterName, curInFlight, s.inspectGuard.maxPerCluster)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "inspect.run", TargetCluster: clusterRec.ClusterName, TargetTenant: target.TenantName, TargetUser: info.Key,
			DetailJSON: fmt.Sprintf(`{"scenario":%q,"rate_limited":true,"in_flight":%d}`, info.Key, curInFlight),
			Result:     "denied", ErrorMessage: msg,
		})
		writeError(w, http.StatusTooManyRequests, msg)
		return
	}
	defer releaseSlot()

	// Production per-user + per-cluster sliding 1-minute rate limit for real DB executions (cache hits excluded).
	if s.cfg.Env == config.EnvProd {
		if allowed, retrySec := s.inspectGuard.CheckAndRecordUserClusterRun(pc.Identity.Username, clusterRec.ClusterName, prodUserClusterRateLimit, userClusterRateWindow); !allowed {
			msg := fmt.Sprintf("您在最近 60 秒内对集群 %s 的实时快查已达上限（%d 次/分钟），为保护生产环境请在 %d 秒后重试（命中缓存的查询不计入配额）",
				clusterRec.ClusterName, prodUserClusterRateLimit, retrySec)
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "inspect.run", TargetCluster: clusterRec.ClusterName, TargetTenant: target.TenantName, TargetUser: info.Key,
				DetailJSON: fmt.Sprintf(`{"scenario":%q,"user_rate_limited":true,"retry_after_sec":%d}`, info.Key, retrySec),
				Result:     "denied", ErrorMessage: msg,
			})
			writeError(w, http.StatusTooManyRequests, msg)
			return
		}
	}

	// Capture invalidation generations before execution to prevent stale write-back on concurrent policy/SQL edits.
	snapGlobalGen, snapScenarioGen := s.inspectGuard.SnapshotGen(info.Key)

	runner := &daemonInspectRunner{
		server:  s,
		pc:      pc,
		cluster: clusterRec,
		tenant:  tenantRec,
		obMajor: target.OBMajor,
	}

	var runResp *protocol.InspectRunResp
	if builtinSc != nil {
		runResp, err = builtinSc.Run(r.Context(), target, resolvedParams, runner)
	} else {
		runResp, err = inspect.RunCustomScenario(r.Context(), *customRec, target, resolvedParams, runner)
	}
	// Never treat a cancelled/expired client request as a valid cacheable snapshot, even if auxiliary subqueries degraded.
	if err == nil && r.Context().Err() != nil {
		err = r.Context().Err()
	}

	auditRes := "success"
	auditErr := ""
	detail := fmt.Sprintf(`{"scenario":%q,"scope":%q,"source":%q}`, info.Key, info.Scope, info.Source)
	if err != nil {
		auditRes = "failed"
		auditErr = ob.WithTenantReconcileHint(err.Error())
	} else {
		s.inspectGuard.PutCached(cacheKey, info.Key, snapGlobalGen, snapScenarioGen, runResp)
		detail = fmt.Sprintf(`{"scenario":%q,"scope":%q,"source":%q,"channel":%q,"consistency":%q,"duration":%q,"tables":%d}`,
			info.Key, info.Scope, info.Source, runResp.ExecutedChannel, runResp.ReadConsistency, runResp.Duration, len(runResp.Tables))
		if tenantRec != nil && tenantRec.ID > 0 {
			_ = s.st.RecordUsage(pc.Identity.UID, tenantRec.ID)
		}
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "inspect.run", TargetCluster: clusterRec.ClusterName, TargetTenant: target.TenantName, TargetUser: info.Key,
		DetailJSON: detail, Result: auditRes, ErrorMessage: auditErr,
	})

	if err != nil {
		writeError(w, http.StatusBadRequest, auditErr)
		return
	}
	writeJSON(w, http.StatusOK, runResp)
}

type daemonInspectRunner struct {
	server  *Server
	pc      peerContext
	cluster *store.ClusterRecord
	tenant  *store.TenantRecord
	obMajor int
}

func (r *daemonInspectRunner) HasSysCred() bool {
	if r.cluster == nil {
		return false
	}
	return (r.cluster.SysROUser != "" && len(r.cluster.SysROPwdCiphertext) > 0) || len(r.cluster.SysPwdCiphertext) > 0
}

func (r *daemonInspectRunner) HasTenantAdminCred() bool {
	if r.tenant == nil {
		return false
	}
	acc, err := r.server.st.GetAccount(r.tenant.ID, "admin")
	return err == nil && acc != nil && acc.CredentialStatus == "managed" && len(acc.PwdCiphertext) > 0
}

func (r *daemonInspectRunner) resolveSysCred() (user, pwd, channelLabel string, err error) {
	if r.cluster == nil {
		return "", "", "", fmt.Errorf("未找到集群元数据")
	}
	r.server.vaultMu.RLock()
	defer r.server.vaultMu.RUnlock()
	c, gerr := r.server.st.GetClusterByName(r.cluster.ClusterName)
	if gerr != nil {
		return "", "", "", fmt.Errorf("读取集群 %s 元数据失败: %w", r.cluster.ClusterName, gerr)
	}
	if c == nil {
		return "", "", "", fmt.Errorf("未找到集群 %s", r.cluster.ClusterName)
	}
	if c.SysROUser != "" && len(c.SysROPwdCiphertext) > 0 {
		pt, derr := r.server.currentVault().Decrypt(c.SysROPwdCiphertext, c.SysROPwdNonce, vault.ClusterSysAAD(c.ClusterName, c.SysROUser))
		if derr != nil {
			return "", "", "", fmt.Errorf("解密集群 %s 的 sys 只读凭证 (%s) 失败: %w", c.ClusterName, c.SysROUser, derr)
		}
		p := string(pt)
		vault.ZeroBytes(pt)
		return c.SysROUser, p, "sys_ro", nil
	}
	if len(c.SysPwdCiphertext) > 0 {
		u := c.SysUser
		if u == "" {
			u = "root"
		}
		pt, derr := r.server.currentVault().Decrypt(c.SysPwdCiphertext, c.SysPwdNonce, vault.ClusterSysAAD(c.ClusterName, u))
		if derr != nil {
			return "", "", "", fmt.Errorf("解密集群 %s 的 sys 凭证 (%s) 失败: %w", c.ClusterName, u, derr)
		}
		p := string(pt)
		vault.ZeroBytes(pt)
		return u, p, "sys_admin", nil
	}
	return "", "", "", fmt.Errorf("集群 %s 尚未纳管 sys 凭证，请管理员先执行 obx cluster set-sys %s", c.ClusterName, c.ClusterName)
}

func (r *daemonInspectRunner) resolveTenantCred(preferredChannel string) (user, pwd, channelLabel string, err error) {
	if r.tenant == nil {
		return "", "", "", fmt.Errorf("缺少目标租户信息")
	}
	var tryOrder []string
	switch preferredChannel {
	case "tenant_ro":
		// Strict least privilege: tenant_ro MUST NEVER silently escalate to admin.
		tryOrder = []string{"readonly"}
	default:
		tryOrder = []string{"admin", "readonly"}
	}
	r.server.vaultMu.RLock()
	defer r.server.vaultMu.RUnlock()
	for _, roleType := range tryOrder {
		acc, gerr := r.server.st.GetAccount(r.tenant.ID, roleType)
		if gerr != nil || acc == nil || acc.CredentialStatus != "managed" || len(acc.PwdCiphertext) == 0 {
			continue
		}
		pt, derr := r.server.currentVault().Decrypt(acc.PwdCiphertext, acc.PwdNonce, vault.AccountAAD(r.cluster.ClusterName, r.tenant.TenantName, acc.Username))
		if derr != nil {
			return "", "", "", fmt.Errorf("解密租户账号 %s 凭证失败: %w", acc.Username, derr)
		}
		p := string(pt)
		vault.ZeroBytes(pt)
		ch := "tenant_ro"
		if roleType == "admin" {
			ch = "tenant_admin"
		}
		return acc.Username, p, ch, nil
	}
	if preferredChannel == "tenant_ro" {
		return "", "", "", fmt.Errorf("租户 %s 未纳管可用于只读通道的 readonly 凭证（严禁提权使用管理员账号），请联系管理员补齐只读账号纳管", tenantref.Format(r.cluster.ClusterName, r.tenant.TenantName))
	}
	return "", "", "", fmt.Errorf("租户 %s 未纳管可用于快查的管理员或只读凭证，请联系管理员补齐纳管", tenantref.Format(r.cluster.ClusterName, r.tenant.TenantName))
}

func (r *daemonInspectRunner) ResolveTenantID(ctx context.Context) (int64, error) {
	if r.tenant == nil {
		return 0, nil
	}
	if r.tenant.OBTenantID > 0 {
		return r.tenant.OBTenantID, nil
	}
	if !r.HasSysCred() {
		return 0, fmt.Errorf("未配置 sys 凭证")
	}
	if err := inspect.ValidateSafeParamString("tenant_name", r.tenant.TenantName); err != nil {
		return 0, err
	}
	sqlStr := fmt.Sprintf("SELECT TENANT_ID FROM oceanbase.DBA_OB_TENANTS WHERE TENANT_NAME = '%s' AND IN_RECYCLEBIN = 'NO' LIMIT 1", r.tenant.TenantName)
	if r.obMajor > 0 && r.obMajor < 4 {
		sqlStr = fmt.Sprintf("SELECT tenant_id FROM oceanbase.__all_tenant WHERE tenant_name = '%s' AND in_recyclebin = 0 LIMIT 1", r.tenant.TenantName)
	}
	out, err := r.Query(ctx, inspect.QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: 10, MaxRows: 5, Op: "inspect_resolve_tid",
	}, sqlStr)
	if err != nil {
		return 0, err
	}
	if len(out.Rows) == 0 || len(out.Rows[0]) == 0 {
		return 0, nil
	}
	tid, err := strconv.ParseInt(strings.TrimSpace(out.Rows[0][0]), 10, 64)
	if err != nil {
		return 0, err
	}
	return tid, nil
}

func (r *daemonInspectRunner) Query(ctx context.Context, opts inspect.QueryOptions, sqlStr string) (*inspect.QueryOutcome, error) {
	cleanedSQL, err := inspect.ValidateReadOnlySQL(sqlStr)
	if err != nil {
		return nil, err
	}
	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = inspect.DefaultTimeoutSeconds
	}
	if timeoutSec > inspect.MaxTimeoutSeconds {
		timeoutSec = inspect.MaxTimeoutSeconds
	}
	maxRows := opts.MaxRows
	if maxRows <= 0 {
		maxRows = inspect.DefaultMaxRows
	}
	if maxRows > inspect.MaxMaxRows {
		maxRows = inspect.MaxMaxRows
	}

	var (
		targetTenant string
		compatMode   string
		username     string
		password     string
		execChannel  string
	)
	if opts.Channel == "sys" {
		targetTenant = "sys"
		compatMode = "mysql"
		username, password, execChannel, err = r.resolveSysCred()
	} else {
		if r.tenant == nil {
			return nil, fmt.Errorf("租户级通道缺少目标租户上下文")
		}
		targetTenant = r.tenant.TenantName
		compatMode = r.tenant.CompatMode
		username, password, execChannel, err = r.resolveTenantCred(opts.Channel)
	}
	if err != nil {
		return nil, err
	}

	weakRead := false
	switch strings.ToLower(strings.TrimSpace(opts.Consistency)) {
	case "weak":
		weakRead = true
	case "strong":
		weakRead = false
	default: // "auto"
		if r.server.cfg.Env == config.EnvProd && opts.Channel != "sys" && (r.pc.Role == auth.RoleViewer || execChannel == "tenant_ro") {
			weakRead = true
		}
	}
	// Never run weak read on sys metadata views unless explicitly requested; prod sys metadata stays strong by default.
	readConsistency := "STRONG"
	if weakRead {
		readConsistency = "WEAK"
	}

	qctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	op := strings.TrimSpace(opts.Op)
	if op == "" {
		op = "inspect"
	}
	qctx = ob.WithOpContext(qctx, op, r.pc.Identity.Username)

	sess, err := openInspectSession(qctx, ob.ConnConfig{
		Host:        r.cluster.OBProxyHost,
		Port:        r.cluster.OBProxyPort,
		ClusterName: r.cluster.ClusterName,
		TenantName:  targetTenant,
		CompatMode:  compatMode,
		Username:    username,
		Password:    password,
		Op:          op,
		OSUser:      r.pc.Identity.Username,
		ReadTimeout: time.Duration(timeoutSec) * time.Second,
	})
	password = ""
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	// Enforce database-level read-only session guard and synchronize ob_query_timeout
	// (OceanBase defaults ob_query_timeout to 10s, which would otherwise prematurely abort 30s/60s queries).
	// Tag the SQL before prepending Oracle session statements so self-query filtering works in Oracle mode too.
	timeoutUS := int64(timeoutSec) * 1_000_000
	taggedSQL := ob.TagReadOnlySQL(cleanedSQL, op, r.pc.Identity.Username)
	querySQL := taggedSQL
	if ob.IsOracleCompat(compatMode) {
		var pre []string
		pre = append(pre, fmt.Sprintf("SET ob_query_timeout = %d;", timeoutUS))
		if weakRead {
			pre = append(pre, "SET ob_read_consistency = 'WEAK';")
		}
		pre = append(pre, "SET TRANSACTION READ ONLY;")
		querySQL = strings.Join(pre, "\n") + "\n" + taggedSQL
	} else {
		if _, roErr := sess.Exec(qctx, `SET SESSION transaction_read_only = 1`); roErr != nil {
			return nil, fmt.Errorf("启用数据库只读会话保护失败: %w", roErr)
		}
		if _, toErr := sess.Exec(qctx, fmt.Sprintf(`SET SESSION ob_query_timeout = %d`, timeoutUS)); toErr != nil {
			return nil, fmt.Errorf("同步数据库会话查询超时 (ob_query_timeout) 失败: %w", toErr)
		}
		if weakRead {
			if _, weakErr := sess.Exec(qctx, `SET SESSION ob_read_consistency = 'WEAK'`); weakErr != nil {
				return nil, fmt.Errorf("启用数据库弱读会话保护失败: %w", weakErr)
			}
		}
	}

	outcome := &inspect.QueryOutcome{
		ExecutedChannel: execChannel,
		ReadConsistency: readConsistency,
	}
	rowCount := 0
	streamErr := sess.QueryStream(qctx, querySQL, func(cols []string, row []ob.Cell) error {
		if len(outcome.Columns) == 0 && len(cols) > 0 {
			outcome.Columns = append([]string(nil), cols...)
		}
		if row == nil {
			return nil
		}
		if rowCount >= maxRows {
			outcome.Truncated = true
			return errInspectTruncated
		}
		rowStr := make([]string, len(outcome.Columns))
		for i := range outcome.Columns {
			if i >= len(row) || !row[i].Valid {
				rowStr[i] = ""
			} else {
				rowStr[i] = row[i].Text
			}
		}
		outcome.Rows = append(outcome.Rows, rowStr)
		rowCount++
		return nil
	})
	if streamErr != nil && !errors.Is(streamErr, errInspectTruncated) {
		return nil, streamErr
	}
	return outcome, nil
}

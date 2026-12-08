package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

func (s *Server) handleGovernanceFilters(w http.ResponseWriter, r *http.Request) {
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		kind := strings.TrimSpace(r.URL.Query().Get("kind"))
		list, err := s.st.ListGlobalFilterRules(kind)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var req protocol.UpsertFilterRuleReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		item, err := s.st.UpsertGlobalFilterRule(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action:     "governance.filter.add",
			DetailJSON: fmt.Sprintf(`{"id":%d,"kind":%q,"mode":%q,"pattern":%q}`, item.ID, item.RuleKind, item.CompatMode, item.Pattern),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, item)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGovernanceFilterAction(w http.ResponseWriter, r *http.Request) {
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
	if !ok {
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/v1/governance/filters/")
	if sub == "reset" && r.Method == http.MethodPost {
		if err := s.st.ResetGlobalFilterRules(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "governance.filter.reset", Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
		return
	}
	id, err := strconv.ParseInt(strings.TrimSuffix(sub, "/"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid filter rule id")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req protocol.ToggleRuleReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.st.SetGlobalFilterRuleEnabled(id, req.Enabled); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "governance.filter.toggle", DetailJSON: fmt.Sprintf(`{"id":%d,"enabled":%v}`, id, req.Enabled), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": req.Enabled})
	case http.MethodDelete:
		if err := s.st.DeleteGlobalFilterRule(id); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "governance.filter.delete", DetailJSON: fmt.Sprintf(`{"id":%d}`, id), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGovernanceRoleRules(w http.ResponseWriter, r *http.Request) {
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := s.st.ListAccountRoleRules()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var req protocol.UpsertRoleRuleReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		item, err := s.st.UpsertAccountRoleRule(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action:     "governance.role_rule.add",
			DetailJSON: fmt.Sprintf(`{"id":%d,"role":%q,"pattern":%q,"priority":%d}`, item.ID, item.RoleType, item.Pattern, item.Priority),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, item)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGovernanceRoleRuleAction(w http.ResponseWriter, r *http.Request) {
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
	if !ok {
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/v1/governance/role-rules/")
	if sub == "reset" && r.Method == http.MethodPost {
		if err := s.st.ResetAccountRoleRules(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "governance.role_rule.reset", Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
		return
	}
	id, err := strconv.ParseInt(strings.TrimSuffix(sub, "/"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid role rule id")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req protocol.ToggleRuleReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.st.SetAccountRoleRuleEnabled(id, req.Enabled); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "governance.role_rule.toggle", DetailJSON: fmt.Sprintf(`{"id":%d,"enabled":%v}`, id, req.Enabled), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": req.Enabled})
	case http.MethodDelete:
		if err := s.st.DeleteAccountRoleRule(id); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "governance.role_rule.delete", DetailJSON: fmt.Sprintf(`{"id":%d}`, id), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGovernanceReconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ReconcileAccountsReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, req.ClusterName, req.TenantName, "")
	if !ok {
		return
	}

	tenants, err := s.st.ListTenantsWithAccounts(pc.Identity.UID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	policy := s.st.LoadGovernancePolicy()
	resp := protocol.ReconcileAccountsResp{
		DryRun: req.DryRun,
	}

	for _, ts := range tenants {
		if req.ClusterName != "" && ts.ClusterName != req.ClusterName {
			continue
		}
		if req.TenantName != "" && ts.TenantName != req.TenantName {
			continue
		}
		resp.TenantsScanned++

		tRec, cRec, err := s.st.GetTenantByKey(ts.ClusterName, ts.TenantName)
		if err != nil || tRec == nil || cRec == nil {
			continue
		}
		accs, err := s.st.ListAccountsByTenant(tRec.ID)
		if err != nil {
			continue
		}

		// Try querying live grants via managed admin account so privilege-dependent roles (e.g. DB-level ALL PRIVILEGES -> biz) update accurately.
		liveUsers := make(map[string]ob.DiscoveredUser)
		hasLiveGrants := false
		for _, a := range accs {
			if a.RoleType != "admin" || a.CredentialStatus != "managed" || len(a.PwdCiphertext) == 0 {
				continue
			}
			pt, derr := s.currentVault().Decrypt(a.PwdCiphertext, a.PwdNonce, vault.AccountAAD(cRec.ClusterName, tRec.TenantName, a.Username))
			if derr != nil {
				continue
			}
			adminPwd := string(pt)
			vault.ZeroBytes(pt)

			qctx, cancel := context.WithTimeout(ob.WithOpContext(r.Context(), "reconcile", pc.Identity.Username), s.guard.InternalQueryTimeout())
			discovered, lerr := s.prober.ListUsers(qctx, *cRec, tRec.TenantName, tRec.CompatMode, a.Username, adminPwd)
			cancel()
			adminPwd = ""
			if lerr == nil {
				hasLiveGrants = true
				for _, du := range discovered {
					liveUsers[strings.ToLower(du.Username)] = du
				}
			} else {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("%s 无法连库拉权（已降级按命名规则重算）: %v", tenantref.Format(ts.ClusterName, ts.TenantName), lerr))
			}
			break
		}
		if hasLiveGrants {
			resp.LiveGrantHits++
		} else {
			resp.OfflineFallback++
		}

		for _, a := range accs {
			// Never prune built-in default superuser placeholders (root / sys)
			isSuperName := strings.EqualFold(a.Username, "root") || strings.EqualFold(a.Username, "sys")
			if !isSuperName && a.CredentialStatus == "unmanaged" {
				if filtered, pat := policy.ShouldFilterUser(tRec.CompatMode, a.Username); filtered {
					resp.PruneItems = append(resp.PruneItems, protocol.ReconcilePruneItem{
						AccountID:        a.ID,
						ClusterName:      cRec.ClusterName,
						TenantName:       tRec.TenantName,
						CompatMode:       tRec.CompatMode,
						Username:         a.Username,
						OldRole:          a.RoleType,
						CredentialStatus: a.CredentialStatus,
						MatchedPattern:   pat,
					})
					continue
				}
			}

			if isSuperName {
				continue
			}
			if a.CredentialStatus == "managed" && !req.IncludeManagedRoles {
				continue
			}

			var newRole, reason string
			if hasLiveGrants {
				if du, ok := liveUsers[strings.ToLower(a.Username)]; ok && du.PrivilegeSummary != "" {
					newRole, reason = ob.ClassifyUserRoleWithPolicy(a.Username, du.PrivilegeSummary, policy)
				} else if role, pat, ok := policy.MatchRoleRule(a.Username); ok {
					newRole, reason = role, "role_rule:"+pat
				} else if du, ok := liveUsers[strings.ToLower(a.Username)]; ok && du.SuggestedRole != "" {
					newRole, reason = du.SuggestedRole, "live_scan"
				}
			} else {
				if role, pat, ok := policy.MatchRoleRule(a.Username); ok {
					newRole, reason = role, "offline_rule:"+pat
				}
			}

			if newRole != "" && newRole != a.RoleType {
				resp.RoleChanges = append(resp.RoleChanges, protocol.ReconcileRoleChangeItem{
					AccountID:        a.ID,
					ClusterName:      cRec.ClusterName,
					TenantName:       tRec.TenantName,
					CompatMode:       tRec.CompatMode,
					Username:         a.Username,
					CredentialStatus: a.CredentialStatus,
					OldRole:          a.RoleType,
					NewRole:          newRole,
					Reason:           reason,
				})
			}
		}
	}

	if !req.DryRun {
		for _, item := range resp.PruneItems {
			if err := s.st.DeleteUnmanagedTenantAccount(item.AccountID); err == nil {
				resp.PrunedCount++
			}
		}
		for _, ch := range resp.RoleChanges {
			if err := s.st.UpdateTenantAccountMeta(ch.ClusterName, ch.TenantName, ch.Username, ch.NewRole, nil); err == nil {
				resp.UpdatedCount++
			}
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "governance.reconcile", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
			DetailJSON: fmt.Sprintf(`{"tenants_scanned":%d,"pruned":%d,"updated":%d}`, resp.TenantsScanned, resp.PrunedCount, resp.UpdatedCount),
			Result:     "success",
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

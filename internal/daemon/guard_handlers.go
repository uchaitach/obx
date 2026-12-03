package daemon

import (
	"encoding/json"
	"net/http"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/protocol"
)

func (s *Server) handleGuardStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
		return
	}
	resp, err := s.guard.StatusSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGuardPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
			return
		}
		writeJSON(w, http.StatusOK, s.guard.ResolvePolicy())

	case http.MethodPut, http.MethodPatch, http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
		if !ok {
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "guard.policy.update", "", "", ""); !ok {
			return
		}
		var req protocol.GuardPolicyUpdateReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "请求 JSON 无效")
			return
		}
		if err := ValidateGuardPolicyUpdate(req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.st.SaveGuardPolicyOverride(req); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		pol := s.guard.ResolvePolicy()
		detail, _ := json.Marshal(req)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "guard.policy.update", DetailJSON: string(detail), Result: "success",
		})
		writeJSON(w, http.StatusOK, pol)

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGuardPolicyReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
	if !ok {
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "guard.policy.reset", "", "", ""); !ok {
		return
	}
	if err := s.st.ResetGuardPolicyOverride(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pol := s.guard.ResolvePolicy()
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "guard.policy.reset", DetailJSON: `{"reset_to":"env_defaults"}`, Result: "success",
	})
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleGuardUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
	if !ok {
		return
	}
	var req protocol.GuardUnlockReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求 JSON 无效")
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "guard.unlock", strings.TrimSpace(req.ClusterName), strings.TrimSpace(req.TenantName), strings.TrimSpace(req.Username)); !ok {
		return
	}
	n, err := s.st.UnlockAuthBreakers(req.ClusterName, req.TenantName, req.Username, req.All)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	detail, _ := json.Marshal(req)
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "guard.unlock", TargetCluster: req.ClusterName, TargetTenant: req.TenantName, TargetUser: req.Username,
		DetailJSON: string(detail), Result: "success",
	})
	writeJSON(w, http.StatusOK, protocol.GuardUnlockResp{
		UnlockedCount: int(n),
		Message:       "已解除指定认证冷却状态",
	})
}

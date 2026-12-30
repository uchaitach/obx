package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/vault"
)

const (
	vaultGuardReveal       = "reveal"
	vaultGuardSecretMutate = "secret_mutate"
	vaultGuardRemoteChange = "remote_change"
	vaultGuardLocalAdmin   = "local_admin"
	vaultGuardPolicyManage = "policy_manage"

	DefaultRevealBurnSeconds = 30
)

// ValidateRevealBurnSeconds 校验查密阅后即焚倒计时配置（5 ~ 300 秒）。
func ValidateRevealBurnSeconds(sec int) error {
	if sec < 5 || sec > 300 {
		return fmt.Errorf("reveal_burn_seconds 超出允许范围 (5 ~ 300 秒)")
	}
	return nil
}

func defaultVaultGuardsForEnv(env string) protocol.VaultGuards {
	if env == config.EnvProd {
		return protocol.VaultGuards{
			Reveal:       true,
			SecretMutate: true,
			RemoteChange: true,
			LocalAdmin:   true,
		}
	}
	return protocol.VaultGuards{
		Reveal:       false,
		SecretMutate: false,
		RemoteChange: false,
		LocalAdmin:   false,
	}
}

func (s *Server) resolveVaultPolicy() (protocol.VaultPolicyInfo, error) {
	guards := defaultVaultGuardsForEnv(s.cfg.Env)
	burnSeconds := DefaultRevealBurnSeconds

	_, hasHash, err := s.st.GetMeta(store.MetaKeyRevealPassphraseHash)
	if err != nil {
		return protocol.VaultPolicyInfo{}, err
	}
	enabledFlag := true

	ov, updatedAt, err := s.st.GetVaultPolicyOverride()
	if err != nil {
		return protocol.VaultPolicyInfo{}, err
	}
	hasOverrides := false
	if ov != nil {
		hasOverrides = true
		if ov.Enabled != nil {
			enabledFlag = *ov.Enabled
		}
		if ov.Guards != nil {
			guards = *ov.Guards
		}
		if ov.RevealBurnSeconds != nil && *ov.RevealBurnSeconds > 0 {
			burnSeconds = *ov.RevealBurnSeconds
		}
	}

	return protocol.VaultPolicyInfo{
		Enabled:           hasHash && enabledFlag,
		HasPassphrase:     hasHash,
		Guards:            guards,
		RevealBurnSeconds: burnSeconds,
		HasOverrides:      hasOverrides,
		UpdatedAt:         updatedAt,
	}, nil
}

func (s *Server) effectiveRevealBurnSeconds() int {
	pol, err := s.resolveVaultPolicy()
	if err != nil || pol.RevealBurnSeconds <= 0 {
		return DefaultRevealBurnSeconds
	}
	return pol.RevealBurnSeconds
}

func isVaultGuardActive(pol protocol.VaultPolicyInfo, guard string) bool {
	if !pol.Enabled {
		return false
	}
	switch guard {
	case vaultGuardPolicyManage:
		return true
	case vaultGuardReveal:
		return pol.Guards.Reveal
	case vaultGuardSecretMutate:
		return pol.Guards.SecretMutate
	case vaultGuardRemoteChange:
		return pol.Guards.RemoteChange
	case vaultGuardLocalAdmin:
		return pol.Guards.LocalAdmin
	default:
		return false
	}
}

func extractVaultPassphrase(r *http.Request, bodyFallback string) string {
	if h := r.Header.Get(protocol.HeaderVaultPassphrase); h != "" {
		return h
	}
	return bodyFallback
}

func writeErrorWithCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: msg, Code: code})
}

// requireVaultPassphrase 按分组策略校验 Vault 独立口令。
// 若未启用或对应分组关闭，不拦截请求；但若请求恰好携带了有效口令，也会返回 verified=true 供复合操作流复用。
func (s *Server) requireVaultPassphrase(
	w http.ResponseWriter,
	r *http.Request,
	pc peerContext,
	guard string,
	bodyFallback string,
	auditAction string,
	cluster string,
	tenant string,
	targetUser string,
) (verified bool, ok bool) {
	pol, err := s.resolveVaultPolicy()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false, false
	}
	hash, hasHash, err := s.st.GetMeta(store.MetaKeyRevealPassphraseHash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false, false
	}

	pass := extractVaultPassphrase(r, bodyFallback)
	active := isVaultGuardActive(pol, guard)

	if !active {
		if pol.Enabled && hasHash && pass != "" {
			if okPass, verr := vault.VerifyPassphrase(pass, hash); verr == nil && okPass {
				return true, true
			}
		}
		return false, true
	}

	if !hasHash {
		return false, true
	}
	if pass == "" {
		writeErrorWithCode(w, http.StatusForbidden, protocol.ErrCodeVaultPassphraseRequired, "vault passphrase required")
		return false, false
	}
	okPass, verr := vault.VerifyPassphrase(pass, hash)
	if verr != nil || !okPass {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID:         pc.Identity.UID,
			OSUser:        pc.Identity.Username,
			Role:          string(pc.Role),
			Action:        auditAction,
			TargetCluster: cluster,
			TargetTenant:  tenant,
			TargetUser:    targetUser,
			DetailJSON:    fmt.Sprintf(`{"guard":%q}`, guard),
			Result:        "denied",
			ErrorMessage:  "invalid vault passphrase",
		})
		writeErrorWithCode(w, http.StatusForbidden, protocol.ErrCodeInvalidVaultPassphrase, "invalid vault passphrase")
		return false, false
	}
	return true, true
}

func (s *Server) applyProvisionHandoffGuard(resp *protocol.ProvisionExecResp, vaultVerified bool) {
	if resp == nil || resp.Handoff == nil || vaultVerified {
		return
	}
	hasPlaintextBizPass := resp.Handoff.SecurityText != "" || (s.cfg.Env == config.EnvTest && resp.Handoff.DevText != "")
	if !hasPlaintextBizPass {
		return
	}
	pol, err := s.resolveVaultPolicy()
	if err != nil {
		return
	}
	if pol.Enabled && pol.Guards.Reveal {
		resp.Handoff.SecurityText = ""
		if s.cfg.Env == config.EnvTest {
			resp.Handoff.DevText = ""
		}
		resp.Handoff.SecurityTextRedacted = true
	}
}

func (s *Server) handleSecretPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionSecretReveal, "", "", ""); !ok {
			return
		}
		pol, err := s.resolveVaultPolicy()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, pol)

	case http.MethodPut, http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionSecretReveal, "", "", "")
		if !ok {
			return
		}
		var req protocol.VaultPolicyUpdateReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		curPol, err := s.resolveVaultPolicy()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if curPol.Enabled {
			if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardPolicyManage, "", "vault.policy.manage", "", "", ""); !ok {
				return
			}
		}

		action := strings.TrimSpace(req.Action)
		if action == "" {
			if req.ResetOverrides {
				action = "reset"
			} else {
				action = "update_guards"
			}
		}

		switch action {
		case "enable":
			newPass := req.NewPassphrase
			if newPass == "" {
				writeError(w, http.StatusBadRequest, "new_passphrase is required to enable vault passphrase")
				return
			}
			hash, err := vault.HashPassphrase(newPass)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := s.st.SetMeta(store.MetaKeyRevealPassphraseHash, hash); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			ov, _, _ := s.st.GetVaultPolicyOverride()
			if ov == nil {
				ov = &store.VaultPolicyOverride{}
			}
			en := true
			ov.Enabled = &en
			if req.Guards != nil {
				g := *req.Guards
				ov.Guards = &g
			}
			if err := s.st.SaveVaultPolicyOverride(*ov); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "vault.policy.enable", Result: "success",
			})

		case "disable":
			if err := s.st.DeleteMeta(store.MetaKeyRevealPassphraseHash); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			ov, _, _ := s.st.GetVaultPolicyOverride()
			if ov == nil {
				ov = &store.VaultPolicyOverride{}
			}
			en := false
			ov.Enabled = &en
			if err := s.st.SaveVaultPolicyOverride(*ov); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "vault.policy.disable", Result: "success",
			})

		case "change_passphrase":
			if !curPol.HasPassphrase {
				writeError(w, http.StatusBadRequest, "vault passphrase is not set; enable it first")
				return
			}
			if req.NewPassphrase == "" {
				writeError(w, http.StatusBadRequest, "new_passphrase is required")
				return
			}
			hash, err := vault.HashPassphrase(req.NewPassphrase)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := s.st.SetMeta(store.MetaKeyRevealPassphraseHash, hash); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "vault.passphrase.change", Result: "success",
			})

		case "update_guards":
			if req.Guards == nil && req.RevealBurnSeconds == nil {
				writeError(w, http.StatusBadRequest, "guards or reveal_burn_seconds is required")
				return
			}
			if req.RevealBurnSeconds != nil {
				if err := ValidateRevealBurnSeconds(*req.RevealBurnSeconds); err != nil {
					writeError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			ov, _, _ := s.st.GetVaultPolicyOverride()
			if ov == nil {
				ov = &store.VaultPolicyOverride{}
			}
			if req.Guards != nil {
				g := *req.Guards
				ov.Guards = &g
			}
			if req.RevealBurnSeconds != nil {
				sec := *req.RevealBurnSeconds
				ov.RevealBurnSeconds = &sec
			}
			if err := s.st.SaveVaultPolicyOverride(*ov); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			detail, _ := json.Marshal(ov)
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "vault.policy.update", DetailJSON: string(detail), Result: "success",
			})

		case "reset":
			ov, _, _ := s.st.GetVaultPolicyOverride()
			if ov != nil && ov.Enabled != nil {
				ov.Guards = nil
				ov.RevealBurnSeconds = nil
				if err := s.st.SaveVaultPolicyOverride(*ov); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
			} else {
				if err := s.st.ResetVaultPolicyOverride(); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "vault.policy.reset", Result: "success",
			})

		default:
			writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown action %q", req.Action))
			return
		}

		updated, err := s.resolveVaultPolicy()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, updated)

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

package daemon

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"obtool/internal/auth"
	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/ocp"
	"obtool/internal/onboard"
	"obtool/internal/protocol"
	"obtool/internal/ptyrunner"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/transfer"
	"obtool/internal/vault"
)

type ctxKey string

const peerCtxKey ctxKey = "peer_ctx"

type peerContext struct {
	Identity auth.PeerIdentity
	Role     auth.Role
}

type Server struct {
	cfg         *config.Config
	st          *store.Store
	resolver    *auth.Resolver
	prober       onboard.Prober
	transferMgr  *transfer.Manager
	guard        *GuardManager
	inspectGuard *inspectGuard

	vaultMu  sync.RWMutex
	tenantMu sync.RWMutex
	vault    *vault.Vault

	httpSrv       *http.Server
	listener      net.Listener
	cleanupCancel context.CancelFunc
}

func NewServer(cfg *config.Config, st *store.Store, v *vault.Vault) *Server {
	guard := NewGuardManager(cfg, st)
	tm := transfer.NewManager(cfg, st)
	tm.SetSlotGuard(guard.AcquireTransferSlot)

	s := &Server{
		cfg:         cfg,
		st:          st,
		vault:       v,
		resolver:    auth.NewResolver(cfg.OSRoleMapping),
		prober:       onboard.LiveProber{},
		transferMgr:  tm,
		guard:        guard,
		inspectGuard: newInspectGuard(),
	}
	ob.ConfigureRuntime(ob.RuntimeConfig{
		RunnerUser: cfg.Daemon.RunnerUser,
		OBClientResolver: func() string {
			return s.resolveOBClientBin("")
		},
		GovernanceProvider: func() ob.GovernancePolicy {
			return st.LoadGovernancePolicy()
		},
		Guard: guard,
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/session/profile", s.handleSessionProfile)
	mux.HandleFunc("/v1/tenants", s.handleTenants)
	mux.HandleFunc("/v1/tenants/", s.handleTenantByKey)
	mux.HandleFunc("/v1/tenants/reconcile", s.handleTenantReconcile)
	mux.HandleFunc("/v1/tenants/purge", s.handleTenantPurge)
	mux.HandleFunc("/v1/tenants/account-meta", s.handleUpdateAccountMeta)
	mux.HandleFunc("/v1/tenants/workload", s.handleUpdateTenantWorkload)
	mux.HandleFunc("/v1/clusters", s.handleClusters)
	mux.HandleFunc("/v1/clusters/", s.handleClusterByName)
	mux.HandleFunc("/v1/clusters/endpoint", s.handleClusterEndpoint)
	mux.HandleFunc("/v1/clusters/sys", s.handleClusterSetSys)
	mux.HandleFunc("/v1/clusters/probe-sys", s.handleClusterProbeSys)
	mux.HandleFunc("/v1/ocp/sources", s.handleOCPSources)
	mux.HandleFunc("/v1/ocp/sources/", s.handleOCPSourceAction)
	mux.HandleFunc("/v1/assets/ignored", s.handleIgnoredAssets)
	mux.HandleFunc("/v1/onboard/pools", s.handleOnboardPools)
	mux.HandleFunc("/v1/onboard/pools/import-presets", s.handleOnboardPoolsImportPresets)
	mux.HandleFunc("/v1/onboard/coverage", s.handleOnboardCoverage)
	mux.HandleFunc("/v1/onboard/cluster", s.handleOnboardCluster)
	mux.HandleFunc("/v1/onboard/rescan-tenant", s.handleOnboardRescanTenant)
	mux.HandleFunc("/v1/onboard/rescan-batch", s.handleOnboardRescanBatch)
	mux.HandleFunc("/v1/onboard/scan", s.handleOnboardScan)
	mux.HandleFunc("/v1/onboard/apply", s.handleOnboardApply)
	mux.HandleFunc("/v1/onboard/account", s.handleAddAccount)
	mux.HandleFunc("/v1/connect/pty", s.handleConnectPTY)
	mux.HandleFunc("/v1/exec", s.handleExec)
	mux.HandleFunc("/v1/secret/reveal", s.handleSecretReveal)
	mux.HandleFunc("/v1/secret/policy", s.handleSecretPolicy)
	mux.HandleFunc("/v1/secret/presets", s.handleSecretPresets)
	mux.HandleFunc("/v1/secret/presets/", s.handleSecretPresetDelete)
	mux.HandleFunc("/v1/key/rotate", s.handleKeyRotate)
	mux.HandleFunc("/v1/audit", s.handleAudit)
	mux.HandleFunc("/v1/tools", s.handleTools)
	mux.HandleFunc("/v1/tools/check", s.handleToolsCheck)
	mux.HandleFunc("/v1/templates/validate", s.handleTemplatesValidate)
	mux.HandleFunc("/v1/templates/roles", s.handleRoleTemplates)
	mux.HandleFunc("/v1/baselines", s.handleBaselines)
	mux.HandleFunc("/v1/baselines/", s.handleBaselineByName)
	mux.HandleFunc("/v1/baselines/import", s.handleBaselineImport)
	mux.HandleFunc("/v1/baselines/diff", s.handleBaselineDiff)
	mux.HandleFunc("/v1/baselines/diff-batch", s.handleBaselineBatchDiff)
	mux.HandleFunc("/v1/baselines/fix", s.handleBaselineFix)
	mux.HandleFunc("/v1/provision/meta", s.handleProvisionMeta)
	mux.HandleFunc("/v1/provision/plan", s.handleProvisionPlan)
	mux.HandleFunc("/v1/provision/execute", s.handleProvisionExecute)
	mux.HandleFunc("/v1/provision/jobs", s.handleProvisionJobs)
	mux.HandleFunc("/v1/provision/jobs/", s.handleProvisionJobAction)
	mux.HandleFunc("/v1/transfer/inspect/databases", s.handleTransferInspectDatabases)
	mux.HandleFunc("/v1/transfer/inspect/objects", s.handleTransferInspectObjects)
	mux.HandleFunc("/v1/transfer/validate-objects", s.handleTransferValidateObjects)
	mux.HandleFunc("/v1/transfer/preflight", s.handleTransferPreflight)
	mux.HandleFunc("/v1/transfer/dump", s.handleTransferDump)
	mux.HandleFunc("/v1/transfer/load", s.handleTransferLoad)
	mux.HandleFunc("/v1/transfer/tasks", s.handleTransferTasks)
	mux.HandleFunc("/v1/transfer/tasks/", s.handleTransferTaskAction)
	mux.HandleFunc("/v1/transfer/policy", s.handleTransferPolicy)
	mux.HandleFunc("/v1/transfer/policy/reset", s.handleTransferPolicyReset)
	mux.HandleFunc("/v1/guard/status", s.handleGuardStatus)
	mux.HandleFunc("/v1/guard/policy", s.handleGuardPolicy)
	mux.HandleFunc("/v1/guard/policy/reset", s.handleGuardPolicyReset)
	mux.HandleFunc("/v1/guard/unlock", s.handleGuardUnlock)
	mux.HandleFunc("/v1/governance/filters", s.handleGovernanceFilters)
	mux.HandleFunc("/v1/governance/filters/", s.handleGovernanceFilterAction)
	mux.HandleFunc("/v1/governance/role-rules", s.handleGovernanceRoleRules)
	mux.HandleFunc("/v1/governance/role-rules/", s.handleGovernanceRoleRuleAction)
	mux.HandleFunc("/v1/governance/reconcile", s.handleGovernanceReconcile)
	mux.HandleFunc("/v1/inspect/scenarios", s.handleInspectScenarios)
	mux.HandleFunc("/v1/inspect/scenarios/", s.handleInspectScenarioAction)
	mux.HandleFunc("/v1/inspect/targets", s.handleInspectTargets)
	mux.HandleFunc("/v1/inspect/run", s.handleInspectRun)

	s.httpSrv = &http.Server{
		Handler: mux,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uc, ok := c.(*net.UnixConn)
			if !ok {
				return context.WithValue(ctx, peerCtxKey, peerContext{Role: auth.RoleDenied})
			}
			id, err := auth.LookupPeerIdentity(uc)
			if err != nil {
				return context.WithValue(ctx, peerCtxKey, peerContext{Role: auth.RoleDenied})
			}
			role := s.resolver.ResolveRole(id)
			return context.WithValue(ctx, peerCtxKey, peerContext{Identity: id, Role: role})
		},
	}
	return s
}

func (s *Server) Start() error {
	sock := s.cfg.Daemon.SocketPath
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		return fmt.Errorf("mkdir socket dir: %w", err)
	}
	_ = os.Remove(sock)

	ln, err := net.Listen("unix", sock)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", sock, err)
	}
	if err := os.Chmod(sock, 0o666); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket %s: %w", sock, err)
	}
	s.listener = ln
	cleanupCtx, cleanupCancel := context.WithCancel(context.Background())
	s.cleanupCancel = cleanupCancel
	s.transferMgr.StartCleanupLoop(cleanupCtx)
	err = s.httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.cleanupCancel != nil {
		s.cleanupCancel()
	}
	err := s.httpSrv.Shutdown(ctx)
	_ = os.Remove(s.cfg.Daemon.SocketPath)
	return err
}

func (s *Server) currentVault() *vault.Vault {
	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	return s.vault
}

func getPeer(r *http.Request) peerContext {
	pc, _ := r.Context().Value(peerCtxKey).(peerContext)
	return pc
}

func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, action auth.Action, cluster, tenant, targetUser string) (peerContext, bool) {
	pc := getPeer(r)
	if !auth.CanAccess(pc.Role, action) {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID:         pc.Identity.UID,
			OSUser:        pc.Identity.Username,
			Role:          string(pc.Role),
			Action:        "auth.denied",
			TargetCluster: cluster,
			TargetTenant:  tenant,
			TargetUser:    targetUser,
			DetailJSON:    fmt.Sprintf(`{"requested_action":%q}`, action),
			Result:        "denied",
			ErrorMessage:  "permission denied for role " + string(pc.Role),
		})
		writeError(w, http.StatusForbidden, fmt.Sprintf("permission denied: role %q cannot perform %s", pc.Role, action))
		return pc, false
	}
	return pc, true
}

func (s *Server) handleSessionProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionSessionProfile, "", "", "")
	if !ok {
		return
	}
	pol, _ := s.resolveVaultPolicy()
	canLoad := auth.CanLoadInEnv(pc.Role, s.cfg.Env, s.cfg.Security.AllowOperatorLoadInProd)
	policy, _ := transfer.ResolveTransferPolicy(s.st)
	burnSec := pol.RevealBurnSeconds
	if burnSec <= 0 {
		burnSec = DefaultRevealBurnSeconds
	}
	resp := protocol.SessionProfile{
		Env:                   s.cfg.Env,
		OSUser:                pc.Identity.Username,
		OSUID:                 pc.Identity.UID,
		Role:                  pc.Role,
		Menus:                 auth.VisibleMenusForEnv(pc.Role, s.cfg.Env, s.cfg.Security.AllowOperatorLoadInProd),
		AllowedAccountRoles:   auth.AllowedAccountRoles(pc.Role),
		RequireRevealPassword: pol.Enabled && pol.Guards.Reveal,
		VaultPolicy:           pol,
		RevealBurnSeconds:     burnSec,
		AllowManualPwdInTest:  s.cfg.Env == config.EnvTest && s.cfg.Security.AllowManualPwdForUnmanagedTest,
		CanLoad:               canLoad,
		QuickExportMaxRows:    policy.QuickExportMaxRows,
		DefaultExportDir:      transfer.ExpandExportDir(policy.DefaultExportDir, pc.Identity.Username),
		EnforceExportDir:      policy.EnforceExportDirNonAdmin,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTenants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionTenantList, "", "", "")
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", "active", "missing", "all":
	default:
		writeError(w, http.StatusBadRequest, "status must be active, missing or all")
		return
	}
	if (status == "missing" || status == "all") && pc.Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "missing tenant status is restricted to admin role")
		return
	}
	list, err := s.st.ListTenantsWithStatus(pc.Identity.UID, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Filter accounts visible to caller's role
	for i := range list {
		var filtered []protocol.AccountSummary
		for _, a := range list[i].Accounts {
			if auth.IsAccountRoleAllowed(pc.Role, a.RoleType) {
				filtered = append(filtered, a)
			}
		}
		list[i].Accounts = filtered
	}
	// Admin exclusively sees each cluster's virtual [SYS] tenant entry (never visible to operator/viewer)
	if pc.Role == auth.RoleAdmin && status != "missing" {
		clusters, cerr := s.st.ListClusters()
		if cerr == nil {
			for _, c := range clusters {
				sysAdminStatus := "unmanaged"
				if c.HasSysPwd {
					sysAdminStatus = "managed"
				}
				sysUser := c.SysUser
				if sysUser == "" {
					sysUser = "root"
				}
				accs := []protocol.AccountSummary{
					{RoleType: "admin", Username: sysUser, IsDefault: true, CredentialStatus: sysAdminStatus},
				}
				if c.SysROUser != "" {
					roStatus := "unmanaged"
					if c.HasSysROPwd {
						roStatus = "managed"
					}
					accs = append(accs, protocol.AccountSummary{
						RoleType: "readonly", Username: c.SysROUser, IsDefault: true, CredentialStatus: roStatus,
					})
				}
				list = append(list, protocol.TenantSummary{
					ID:            0,
					ClusterID:     c.ID,
					ClusterName:   c.ClusterName,
					TenantName:    "sys",
					IsSystem:      true,
					OBVersion:     c.OBVersion,
					CompatMode:    "mysql",
					Alias:         "[SYS 系统租户]",
					Tags:          "sys,system",
					Status:        "active",
					OnboardSource: c.SourceType,
					Accounts:      accs,
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleClusters(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
			return
		}
		list, err := s.st.ListClusters()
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
		var req protocol.ClusterUpsertReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.ClusterName == "" || req.OBProxyHost == "" {
			writeError(w, http.StatusBadRequest, "cluster_name and obproxy_host are required")
			return
		}
		if req.SysUser == "" {
			req.SysUser = "root"
		}
		if req.SysPassword != "" {
			if existing, _ := s.st.GetClusterByName(req.ClusterName); existing != nil && len(existing.SysPwdCiphertext) > 0 {
				if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "cluster.upsert", req.ClusterName, "sys", req.SysUser); !ok {
					return
				}
			}
		}
		var ct, nonce []byte
		if req.SysPassword != "" {
			var err error
			ct, nonce, err = s.currentVault().Encrypt([]byte(req.SysPassword), vault.ClusterSysAAD(req.ClusterName, req.SysUser))
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		id, err := s.st.UpsertCluster(store.ClusterRecord{
			ClusterName:      req.ClusterName,
			SourceType:       req.SourceType,
			OBVersion:        req.OBVersion,
			OBProxyHost:      req.OBProxyHost,
			OBProxyPort:      req.OBProxyPort,
			SysUser:          req.SysUser,
			SysPwdCiphertext: ct,
			SysPwdNonce:      nonce,
			BoundToolVersion: req.BoundToolVersion,
		})
		res := "success"
		errMsg := ""
		if err != nil {
			res = "failed"
			errMsg = err.Error()
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "cluster.upsert", TargetCluster: req.ClusterName, Result: res, ErrorMessage: errMsg,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if req.SysPassword != "" {
			_ = s.st.ClearAuthBreaker(req.ClusterName, "sys", req.SysUser)
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "cluster_name": req.ClusterName})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleClusterByName(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rawName := strings.TrimPrefix(r.URL.Path, "/v1/clusters/")
	rawName = strings.Trim(rawName, "/")
	if rawName == "" || strings.Contains(rawName, "/") {
		writeError(w, http.StatusBadRequest, "cluster name required")
		return
	}
	clusterName, err := url.PathUnescape(rawName)
	if err != nil {
		clusterName = rawName
	}

	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, clusterName, "", "")
	if !ok {
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "cluster.delete", clusterName, "", ""); !ok {
		return
	}
	force := r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1"
	delTenants, delAccounts, delTasks, err := s.st.DeleteCluster(clusterName, force)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, store.ErrClusterHasTenants) {
			status = http.StatusConflict
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "cluster.delete", TargetCluster: clusterName,
			DetailJSON: fmt.Sprintf(`{"force":%v}`, force), Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, status, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "cluster.delete", TargetCluster: clusterName,
		DetailJSON: fmt.Sprintf(`{"force":%v,"deleted_tenants":%d,"deleted_accounts":%d,"deleted_tasks":%d}`, force, delTenants, delAccounts, delTasks),
		Result:     "success",
	})
	writeJSON(w, http.StatusOK, protocol.ClusterDeleteResp{
		ClusterName:     clusterName,
		DeletedTenants:  delTenants,
		DeletedAccounts: delAccounts,
		DeletedTasks:    delTasks,
		Status:          "deleted",
	})
}

func (s *Server) handleTenantByKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/tenants/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeError(w, http.StatusBadRequest, "path must be /v1/tenants/{cluster}/{tenant}")
		return
	}
	clusterName, err := url.PathUnescape(parts[0])
	if err != nil {
		clusterName = parts[0]
	}
	tenantName, err := url.PathUnescape(parts[1])
	if err != nil {
		tenantName = parts[1]
	}

	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, clusterName, tenantName, "")
	if !ok {
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "tenant.delete", clusterName, tenantName, ""); !ok {
		return
	}
	delAccounts, delTasks, err := s.st.DeleteTenant(clusterName, tenantName)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "tenant.delete", TargetCluster: clusterName, TargetTenant: tenantName,
			Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, status, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "tenant.delete", TargetCluster: clusterName, TargetTenant: tenantName,
		DetailJSON: fmt.Sprintf(`{"deleted_accounts":%d,"deleted_tasks":%d}`, delAccounts, delTasks),
		Result:     "success",
	})
	writeJSON(w, http.StatusOK, protocol.TenantDeleteResp{
		ClusterName:     clusterName,
		TenantName:      tenantName,
		DeletedAccounts: delAccounts,
		DeletedTasks:    delTasks,
		Status:          "deleted",
	})
}

func (s *Server) handleOnboardScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.OnboardScanReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionOnboard, req.ClusterName, "", "")
	if !ok {
		return
	}
	pctx := ob.WithOpContext(r.Context(), "onboard_scan", pc.Identity.Username)
	plan, err := onboard.ScanCluster(pctx, s.st, s.currentVault(), req.ClusterName, req.AdminPasswords, req.ScanUsers)
	res := "success"
	errMsg := ""
	if err != nil {
		res = "failed"
		errMsg = err.Error()
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "onboard.scan", TargetCluster: req.ClusterName, Result: res, ErrorMessage: errMsg,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) effectiveMaxOnboardProbeAttempts() int {
	if s.guard != nil {
		if n := s.guard.ResolvePolicy().MaxOnboardProbeAttempts; n > 0 {
			return n
		}
	}
	return 3
}

func (s *Server) handleOnboardApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.OnboardApplyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionOnboard, "", "", "")
	if !ok {
		return
	}
	pctx := ob.WithOpContext(r.Context(), "onboard_apply", pc.Identity.Username)
	resp, err := onboard.ApplyPlan(pctx, s.st, s.currentVault(), s.prober, onboard.ApplyInput{
		PlanYAML:          req.PlanYAML,
		AdminPasswords:    req.AdminPasswords,
		ReadonlyPasswords: req.ReadonlyPasswords,
		BizPasswords:      req.BizPasswords,
		SkipVerify:        req.SkipVerify,
		MaxProbeAttempts:  s.effectiveMaxOnboardProbeAttempts(),
	})
	res := "success"
	errMsg := ""
	detail := "{}"
	if err != nil {
		res = "failed"
		errMsg = err.Error()
	} else {
		detail = fmt.Sprintf(`{"managed":%d,"unmanaged":%d,"failed":%d}`, resp.ManagedCount, resp.UnmanagedCount, resp.FailedCount)
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "onboard.apply", DetailJSON: detail, Result: res, ErrorMessage: errMsg,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAddAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.AddAccountReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionOnboard, req.ClusterName, req.TenantName, req.Username)
	if !ok {
		return
	}
	if req.ClusterName == "" || req.TenantName == "" || req.Username == "" || req.RoleType == "" {
		writeError(w, http.StatusBadRequest, "cluster_name, tenant_name, role_type, username are required")
		return
	}
	cluster, err := s.st.GetClusterByName(req.ClusterName)
	if err != nil || cluster == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("cluster %q not found", req.ClusterName))
		return
	}
	t, _, err := s.st.GetTenantByKey(req.ClusterName, req.TenantName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if t != nil {
		existingAcc, gerr := s.st.GetTenantAccount(req.ClusterName, req.TenantName, req.Username)
		if gerr != nil {
			writeError(w, http.StatusInternalServerError, gerr.Error())
			return
		}
		if existingAcc != nil && len(existingAcc.PwdCiphertext) > 0 {
			if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "onboard.add_account", req.ClusterName, req.TenantName, req.Username); !ok {
				return
			}
		}
	}
	var tenantID int64
	var compatMode string
	if t == nil {
		mode := req.CompatMode
		if mode == "" {
			mode = "mysql"
		}
		compatMode = mode
		tenantID, err = s.st.UpsertTenant(store.TenantRecord{
			ClusterID:     cluster.ID,
			TenantName:    req.TenantName,
			CompatMode:    mode,
			Alias:         req.Alias,
			Tags:          req.Tags,
			Status:        "active",
			OnboardSource: "onboarded",
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		tenantID = t.ID
		compatMode = t.CompatMode
	}

	var ct, nonce []byte
	credStatus := "unmanaged"
	var verifiedAt *time.Time
	if req.Password != "" {
		if !req.SkipVerify {
			pctx, cancel := context.WithTimeout(ob.WithBypassCooldown(ob.WithOpContext(r.Context(), "add_account", pc.Identity.Username)), s.guard.InternalQueryTimeout())
			perr := s.prober.Ping(pctx, *cluster, req.TenantName, compatMode, req.Username, req.Password)
			cancel()
			if perr != nil {
				_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
					OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
					Action: "onboard.add_account", TargetCluster: req.ClusterName, TargetTenant: req.TenantName, TargetUser: req.Username,
					Result: "failed", ErrorMessage: perr.Error(),
				})
				writeError(w, http.StatusBadRequest, fmt.Sprintf("credential verification failed: %v", perr))
				return
			}
			now := time.Now()
			verifiedAt = &now
		}
		ct, nonce, err = s.currentVault().Encrypt([]byte(req.Password), vault.AccountAAD(req.ClusterName, req.TenantName, req.Username))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		credStatus = "managed"
	}

	accID, err := s.st.UpsertTenantAccount(store.AccountRecord{
		ExpectedTenantName: req.TenantName,
		TenantID:           tenantID,
		RoleType:           req.RoleType,
		Username:           req.Username,
		IsDefault:          req.IsDefault,
		CredentialStatus:   credStatus,
		PwdCiphertext:      ct,
		PwdNonce:           nonce,
		LastVerifiedAt:     verifiedAt,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if credStatus == "managed" {
		_ = s.st.ClearAuthBreaker(req.ClusterName, req.TenantName, req.Username)
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "onboard.add_account", TargetCluster: req.ClusterName, TargetTenant: req.TenantName, TargetUser: req.Username,
		DetailJSON: fmt.Sprintf(`{"role_type":%q,"status":%q}`, req.RoleType, credStatus), Result: "success",
	})
	writeJSON(w, http.StatusOK, map[string]any{"account_id": accID, "status": credStatus})
}

func (s *Server) resolveSessionCredential(pc peerContext, clusterName, tenantName, accountTarget, manualPwd string) (*store.TenantRecord, *store.ClusterRecord, *store.AccountRecord, string, error) {
	s.tenantMu.RLock()
	defer s.tenantMu.RUnlock()
	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	if strings.EqualFold(tenantName, "sys") {
		if pc.Role != auth.RoleAdmin {
			return nil, nil, nil, "", fmt.Errorf("FORBIDDEN: sys tenant is restricted to admin role")
		}
		c, err := s.st.GetClusterByName(clusterName)
		if err != nil {
			return nil, nil, nil, "", err
		}
		if c == nil {
			return nil, nil, nil, "", fmt.Errorf("cluster %q not found", clusterName)
		}
		targetLower := strings.ToLower(strings.TrimSpace(accountTarget))
		useRO := false
		if c.SysROUser != "" && (targetLower == "ro" || targetLower == "readonly" || accountTarget == c.SysROUser) {
			useRO = true
		}
		var username, roleType string
		var ct, nonce []byte
		if useRO {
			username = c.SysROUser
			roleType = "readonly"
			ct, nonce = c.SysROPwdCiphertext, c.SysROPwdNonce
		} else {
			username = c.SysUser
			if username == "" {
				username = "root"
			}
			roleType = "admin"
			ct, nonce = c.SysPwdCiphertext, c.SysPwdNonce
		}
		if len(ct) == 0 {
			return nil, nil, nil, "", fmt.Errorf("sys account %s@sys on cluster %s is unmanaged; run 'obx cluster set-sys %s'", username, clusterName, clusterName)
		}
		pt, err := s.vault.Decrypt(ct, nonce, vault.ClusterSysAAD(c.ClusterName, username))
		if err != nil {
			return nil, nil, nil, "", fmt.Errorf("decrypt sys credential failed: %w", err)
		}
		pwd := string(pt)
		vault.ZeroBytes(pt)
		tRec := &store.TenantRecord{ID: 0, ClusterID: c.ID, ClusterName: c.ClusterName, TenantName: "sys", CompatMode: "mysql"}
		accRec := &store.AccountRecord{RoleType: roleType, Username: username, CredentialStatus: "managed"}
		return tRec, c, accRec, pwd, nil
	}

	t, c, err := s.st.GetTenantByKey(clusterName, tenantName)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if t == nil || c == nil {
		return nil, nil, nil, "", fmt.Errorf("tenant %s not found", tenantref.Format(clusterName, tenantName))
	}
	if accountTarget == "" {
		if pc.Role == auth.RoleViewer {
			accountTarget = "readonly"
		} else {
			accountTarget = "biz"
		}
	}
	acc, err := s.st.GetAccount(t.ID, accountTarget)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if acc == nil && accountTarget == "biz" && pc.Role != auth.RoleViewer {
		acc, err = s.st.GetAccount(t.ID, "readonly")
		if err != nil {
			return nil, nil, nil, "", err
		}
	}
	if acc == nil {
		return nil, nil, nil, "", fmt.Errorf("no matching account %q in %s", accountTarget, tenantref.Format(clusterName, tenantName))
	}
	if !auth.IsAccountRoleAllowed(pc.Role, acc.RoleType) {
		return nil, nil, nil, "", fmt.Errorf("FORBIDDEN: role %q cannot use account %q (role_type=%s)", pc.Role, acc.Username, acc.RoleType)
	}

	if acc.CredentialStatus == "unmanaged" {
		if s.cfg.Env == config.EnvTest && s.cfg.Security.AllowManualPwdForUnmanagedTest && manualPwd != "" {
			return t, c, acc, manualPwd, nil
		}
		return nil, nil, nil, "", fmt.Errorf("account %s in %s is unmanaged; contact DBA to onboard credentials", acc.Username, tenantref.Format(clusterName, tenantName))
	}

	pt, err := s.vault.Decrypt(acc.PwdCiphertext, acc.PwdNonce, vault.AccountAAD(c.ClusterName, t.TenantName, acc.Username))
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("decrypt credential failed: %w", err)
	}
	pwd := string(pt)
	vault.ZeroBytes(pt)
	return t, c, acc, pwd, nil
}

func (s *Server) handleConnectPTY(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ConnectPTYReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionConnect, req.ClusterName, req.TenantName, req.AccountTarget)
	if !ok {
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.ClusterName, req.TenantName, req.AccountTarget, req.ManualPassword)
	if err != nil {
		status := http.StatusBadRequest
		res := "failed"
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
			res = "denied"
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "conn.open", TargetCluster: req.ClusterName, TargetTenant: req.TenantName, TargetUser: req.AccountTarget,
			Result: res, ErrorMessage: err.Error(),
		})
		writeError(w, status, err.Error())
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "connection hijacking unsupported")
		return
	}
	w.Header().Set("X-OBX-PTY", "ready")
	w.WriteHeader(http.StatusSwitchingProtocols)
	conn, bufRW, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = bufRW.Flush()

	if t.ID > 0 {
		_ = s.st.RecordUsage(pc.Identity.UID, t.ID)
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "conn.open", TargetCluster: c.ClusterName, TargetTenant: t.TenantName, TargetUser: acc.Username,
		DetailJSON: fmt.Sprintf(`{"role_type":%q,"compat_mode":%q}`, acc.RoleType, t.CompatMode),
		Result:     "success",
	})

	obclientBin := s.resolveOBClientBin(c.OBVersion)
	weakRead := shouldDefaultWeakRead(s.cfg.Env, pc.Role, acc.RoleType)
	unregisterPTY := s.guard.RegisterPTY(c.ClusterName, t.TenantName, acc.Username, pc.Identity.Username)
	defer unregisterPTY()
	pol := s.guard.ResolvePolicy()
	exitCode := ptyrunner.RunOBClientPTY(conn, ptyrunner.ConnectParams{
		Env:         s.cfg.Env,
		RunnerUser:  s.cfg.Daemon.RunnerUser,
		OSUID:       pc.Identity.UID,
		HistoryDir:  s.historyDir(),
		OBClientBin: obclientBin,
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
		CompatMode:  t.CompatMode,
		Username:    acc.Username,
		Password:    pwd,
		IsViewer:    pc.Role == auth.RoleViewer,
		WeakRead:    weakRead,
		Rows:        req.Rows,
		Cols:        req.Cols,
		IdleTimeout: time.Duration(pol.PTYIdleTimeoutMinutes) * time.Minute,
	})
	pwd = ""

	var exitPayload [4]byte
	binary.BigEndian.PutUint32(exitPayload[:], uint32(int32(exitCode)))
	_ = ptyrunner.WriteFrame(conn, ptyrunner.FrameExit, exitPayload[:])
}

func (s *Server) historyDir() string {
	if s.cfg == nil {
		return ""
	}
	dbPath := strings.TrimSpace(s.cfg.Daemon.DBPath)
	if dbPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(dbPath), "history")
}

func (s *Server) resolveOBClientBin(_ string) string {
	tools, err := s.st.ListToolVersions()
	if err == nil {
		for _, tv := range tools {
			if tv.ToolKind == "obclient" && tv.Enabled && tv.IsDefault {
				cand := filepath.Join(tv.InstallDir, "bin", "obclient")
				if _, serr := os.Stat(cand); serr == nil {
					return cand
				}
				cand2 := filepath.Join(tv.InstallDir, "obclient")
				if _, serr := os.Stat(cand2); serr == nil {
					return cand2
				}
			}
		}
	}
	return ""
}

func shouldDefaultWeakRead(env string, role auth.Role, accountRoleType string) bool {
	if env != config.EnvProd {
		return false
	}
	return role == auth.RoleViewer || strings.EqualFold(strings.TrimSpace(accountRoleType), "readonly")
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ExecReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionExecRead, req.ClusterName, req.TenantName, req.AccountTarget)
	if !ok {
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.ClusterName, req.TenantName, req.AccountTarget, req.ManualPassword)
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}

	weakRead := shouldDefaultWeakRead(s.cfg.Env, pc.Role, acc.RoleType)
	if pc.Role != auth.RoleViewer && req.StrongRead {
		weakRead = false
	}
	execCtx := ob.WithOpContext(r.Context(), "exec_sql", pc.Identity.Username)
	maxRows := s.guard.ResolvePolicy().ExecMaxRows
	resp, err := ptyrunner.ExecSQLWithLimit(execCtx, c.OBProxyHost, c.OBProxyPort, c.ClusterName, t.TenantName, t.CompatMode, acc.Username, pwd, req.Database, req.SQL, pc.Role == auth.RoleViewer, weakRead, maxRows)
	pwd = ""
	res := "success"
	errMsg := ""
	if err != nil {
		res = "failed"
		errMsg = ob.WithTenantReconcileHint(err.Error())
	} else if t.ID > 0 {
		_ = s.st.RecordUsage(pc.Identity.UID, t.ID)
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "exec.sql", TargetCluster: c.ClusterName, TargetTenant: t.TenantName, TargetUser: acc.Username,
		DetailJSON: fmt.Sprintf(`{"database":%q,"sql_len":%d}`, req.Database, len(req.SQL)),
		Result:     res, ErrorMessage: errMsg,
	})
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "restricted to read-only") {
			status = http.StatusForbidden
		}
		writeError(w, status, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSecretReveal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.SecretRevealReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionSecretReveal, req.ClusterName, req.TenantName, req.Username)
	if !ok {
		return
	}
	if req.TenantID < 0 || req.Username == "" || (req.TenantID == 0 && (req.ClusterName == "" || req.TenantName == "")) {
		writeError(w, http.StatusBadRequest, "username and either tenant_id or cluster_name and tenant_name are required (single account only)")
		return
	}
	if req.Mode == "" {
		req.Mode = "tui_burn"
	}

	s.tenantMu.RLock()
	defer s.tenantMu.RUnlock()
	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	var byID *store.TenantRecord
	var clusterByID *store.ClusterRecord
	if req.TenantID > 0 {
		var err error
		byID, clusterByID, err = s.st.GetTenantByID(req.TenantID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if byID == nil || strings.EqualFold(byID.TenantName, "sys") ||
			(req.ClusterName != "" && req.ClusterName != byID.ClusterName) ||
			(req.TenantName != "" && req.TenantName != byID.TenantName) {
			writeError(w, http.StatusNotFound, "tenant_id does not match a registered business tenant")
			return
		}
		req.ClusterName, req.TenantName = byID.ClusterName, byID.TenantName
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardReveal, req.VaultPassphrase, "secret.reveal", req.ClusterName, req.TenantName, req.Username); !ok {
		return
	}

	var c *store.ClusterRecord
	var tCompat, accRole, accUsername string
	var ct, nonce []byte
	var aad string

	if strings.EqualFold(req.TenantName, "sys") {
		c, err := s.st.GetClusterByName(req.ClusterName)
		if err != nil || c == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("cluster %q not found", req.ClusterName))
			return
		}
		tCompat = "mysql"
		if req.Username == c.SysUser || (c.SysUser == "" && req.Username == "root") {
			accUsername = req.Username
			accRole = "admin"
			ct, nonce = c.SysPwdCiphertext, c.SysPwdNonce
		} else if c.SysROUser != "" && req.Username == c.SysROUser {
			accUsername = c.SysROUser
			accRole = "readonly"
			ct, nonce = c.SysROPwdCiphertext, c.SysROPwdNonce
		} else {
			writeError(w, http.StatusNotFound, fmt.Sprintf("sys user %q not registered on cluster %s", req.Username, req.ClusterName))
			return
		}
		if len(ct) == 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("sys account %q is unmanaged", accUsername))
			return
		}
		aad = vault.ClusterSysAAD(c.ClusterName, accUsername)
		pt, derr := s.vault.Decrypt(ct, nonce, aad)
		if derr != nil {
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "secret.reveal", TargetCluster: c.ClusterName, TargetTenant: "sys", TargetUser: accUsername,
				Reason: req.Reason, Ticket: req.Ticket, Result: "failed", ErrorMessage: derr.Error(),
			})
			writeError(w, http.StatusInternalServerError, derr.Error())
			return
		}
		pwd := string(pt)
		vault.ZeroBytes(pt)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "secret.reveal", TargetCluster: c.ClusterName, TargetTenant: "sys", TargetUser: accUsername,
			Reason: req.Reason, Ticket: req.Ticket,
			DetailJSON: fmt.Sprintf(`{"mode":%q,"role_type":%q,"is_system":true}`, req.Mode, accRole),
			Result:     "success",
		})
		connStr := fmt.Sprintf("obclient -h%s -P%d -u%s -p'<hidden>'", c.OBProxyHost, c.OBProxyPort, ob.BuildOBProxyUser(accUsername, "sys", c.ClusterName))
		writeJSON(w, http.StatusOK, protocol.SecretRevealResp{
			ClusterName: c.ClusterName,
			TenantName:  "sys",
			CompatMode:  tCompat,
			OBProxyHost: c.OBProxyHost,
			OBProxyPort: c.OBProxyPort,
			Username:    accUsername,
			RoleType:    accRole,
			Password:    pwd,
			ConnectStr:  connStr,
			BurnSeconds: s.effectiveRevealBurnSeconds(),
		})
		return
	}

	var t *store.TenantRecord
	var err error
	if byID != nil {
		t, c = byID, clusterByID
	} else {
		t, c, err = s.st.GetTenantByKey(req.ClusterName, req.TenantName)
	}
	if err != nil || t == nil || c == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("tenant %s not found", tenantref.Format(req.ClusterName, req.TenantName)))
		return
	}
	acc, err := s.st.GetAccount(t.ID, req.Username)
	if err != nil || acc == nil || acc.Username != req.Username {
		writeError(w, http.StatusNotFound, fmt.Sprintf("exact user %q not found in %s", req.Username, tenantref.Format(req.ClusterName, req.TenantName)))
		return
	}
	if acc.CredentialStatus != "managed" || len(acc.PwdCiphertext) == 0 {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("account %q is unmanaged", req.Username))
		return
	}
	tCompat, accRole, accUsername = t.CompatMode, acc.RoleType, acc.Username
	ct, nonce = acc.PwdCiphertext, acc.PwdNonce
	aad = vault.AccountAAD(c.ClusterName, t.TenantName, accUsername)

	pt, err := s.vault.Decrypt(ct, nonce, aad)
	if err != nil {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "secret.reveal", TargetCluster: c.ClusterName, TargetTenant: t.TenantName, TargetUser: accUsername,
			Reason: req.Reason, Ticket: req.Ticket, Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pwd := string(pt)
	vault.ZeroBytes(pt)

	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "secret.reveal", TargetCluster: c.ClusterName, TargetTenant: t.TenantName, TargetUser: accUsername,
		Reason: req.Reason, Ticket: req.Ticket,
		DetailJSON: fmt.Sprintf(`{"mode":%q,"role_type":%q,"tenant_id":%d,"tenant_status":%q}`, req.Mode, accRole, t.ID, t.Status),
		Result:     "success",
	})

	connStr := ""
	if t.Status != "missing" {
		connStr = fmt.Sprintf("obclient -h%s -P%d -u%s -p'<hidden>'", c.OBProxyHost, c.OBProxyPort, ob.BuildOBProxyUser(accUsername, t.TenantName, c.ClusterName))
	}
	writeJSON(w, http.StatusOK, protocol.SecretRevealResp{
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
		CompatMode:  tCompat,
		OBProxyHost: c.OBProxyHost,
		OBProxyPort: c.OBProxyPort,
		Username:    accUsername,
		RoleType:    accRole,
		Password:    pwd,
		ConnectStr:  connStr,
		BurnSeconds: s.effectiveRevealBurnSeconds(),
	})
}

func (s *Server) handleSecretPresets(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionSecretPreset, "", "", ""); !ok {
			return
		}
		list, err := s.st.ListSecretPresets()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionSecretPreset, "", "", "")
		if !ok {
			return
		}
		var req protocol.SecretPresetReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "preset name is required")
			return
		}
		if !req.KeepPassword && req.Password == "" {
			writeError(w, http.StatusBadRequest, "preset name and password are required")
			return
		}
		normRole, err := store.NormalizePresetRoleKey(req.RoleKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !req.RoleKeySet && normRole == "" {
			if existing, gerr := s.st.GetSecretPresetInfo(req.Name); gerr == nil && existing != nil {
				normRole = existing.RoleKey
			}
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "secret.preset.set", "", "", req.Name); !ok {
			return
		}
		if req.KeepPassword {
			if err := s.st.UpdateSecretPresetMeta(req.Name, normRole, req.Description); err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
		} else {
			ct, nonce, err := s.currentVault().Encrypt([]byte(req.Password), vault.PresetAAD(req.Name))
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if err := s.st.UpsertSecretPresetWithRole(req.Name, normRole, req.Description, ct, nonce); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "secret.preset.set", TargetUser: req.Name,
			DetailJSON: fmt.Sprintf(`{"role_key":%q,"keep_password":%t}`, normRole, req.KeepPassword),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"name": req.Name, "role_key": normRole, "status": "saved"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleSecretPresetDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/v1/secret/presets/")
	pc, ok := s.requireRole(w, r, auth.ActionSecretPreset, "", "", name)
	if !ok {
		return
	}
	if name == "" {
		writeError(w, http.StatusBadRequest, "preset name required")
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "secret.preset.delete", "", "", name); !ok {
		return
	}
	if err := s.st.DeleteSecretPreset(name); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "secret.preset.delete", TargetUser: name, Result: "success",
	})
	writeJSON(w, http.StatusOK, map[string]string{"name": name, "status": "deleted"})
}

func (s *Server) handleKeyRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionKeyRotate, "", "", "")
	if !ok {
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "key.rotate", "", "", ""); !ok {
		return
	}

	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()

	tmpKeyPath := s.cfg.Daemon.MasterKeyPath + ".new"
	newKey, err := vault.GenerateMasterKey(tmpKeyPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	newVault, err := vault.New(newKey)
	vault.ZeroBytes(newKey)
	if err != nil {
		_ = os.Remove(tmpKeyPath)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	rotated, err := s.st.RotateMasterKey(s.vault, newVault)
	if err != nil {
		newVault.Close()
		_ = os.Remove(tmpKeyPath)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "key.rotate", Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := os.Rename(tmpKeyPath, s.cfg.Daemon.MasterKeyPath); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("rotated DB but failed to replace key file: %v", err))
		return
	}
	old := s.vault
	s.vault = newVault
	old.Close()

	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "key.rotate", DetailJSON: fmt.Sprintf(`{"rotated_count":%d}`, rotated), Result: "success",
	})
	writeJSON(w, http.StatusOK, protocol.KeyRotateResp{
		RotatedCount: rotated,
		Message:      fmt.Sprintf("master key rotated successfully (%d secrets re-encrypted)", rotated),
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireRole(w, r, auth.ActionAuditRead, "", "", ""); !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := s.st.QueryAuditLogs(store.AuditFilter{
		Action: r.URL.Query().Get("action"),
		OSUser: r.URL.Query().Get("os_user"),
		Limit:  limit,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleTools(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
			return
		}
		list, err := s.st.ListToolVersions()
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
		var tv protocol.ToolVersionInfo
		if err := json.NewDecoder(r.Body).Decode(&tv); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if tv.ToolKind == "" || tv.VersionTag == "" || tv.InstallDir == "" {
			writeError(w, http.StatusBadRequest, "tool_kind, version_tag, and install_dir are required")
			return
		}
		if err := s.st.UpsertToolVersion(tv); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "tool.register", DetailJSON: fmt.Sprintf(`{"kind":%q,"tag":%q}`, tv.ToolKind, tv.VersionTag), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "registered"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleToolsCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
		return
	}
	list, err := s.st.ListToolVersions()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var results []protocol.ToolCheckResult
	for _, tv := range list {
		res := protocol.ToolCheckResult{
			ToolKind:   tv.ToolKind,
			VersionTag: tv.VersionTag,
			InstallDir: tv.InstallDir,
		}
		if tv.ToolKind == "ob-loader-dumper" {
			dumper := filepath.Join(tv.InstallDir, "bin", "obdumper")
			loader := filepath.Join(tv.InstallDir, "bin", "obloader")
			if _, err1 := os.Stat(dumper); err1 == nil {
				if _, err2 := os.Stat(loader); err2 == nil {
					res.Healthy = true
					res.Detail = "obdumper & obloader found"
				} else {
					res.Detail = "missing bin/obloader"
				}
			} else {
				res.Detail = "missing bin/obdumper"
			}
			if tv.JavaHome != "" {
				javaBin := filepath.Join(tv.JavaHome, "bin", "java")
				if _, jerr := os.Stat(javaBin); jerr != nil {
					res.Healthy = false
					res.Detail += "; java not found at " + javaBin
				} else {
					res.Detail += "; JAVA_HOME=" + tv.JavaHome
				}
			} else if autoJH := transfer.ResolveJavaHome(""); autoJH != "" {
				res.Detail += "; JAVA_HOME(auto)=" + autoJH
			} else if !transfer.IsNativeExecutable(dumper) {
				res.Healthy = false
				res.Detail += "; JAVA_HOME not found in env/system"
			}
			if res.Healthy {
				if hideOK, hideHint := transfer.CheckProcHidePID(); !hideOK {
					res.Detail += "; " + hideHint
				}
			}
		} else {
			cand := filepath.Join(tv.InstallDir, "bin", "obclient")
			if _, err := os.Stat(cand); err == nil {
				res.Healthy = true
				res.Detail = "obclient ready"
			} else if path, lerr := exec.LookPath("obclient"); lerr == nil && tv.InstallDir == "PATH" {
				res.Healthy = true
				res.Detail = "obclient in PATH: " + path
			} else {
				res.Detail = "missing bin/obclient"
			}
		}
		results = append(results, res)
	}
	writeJSON(w, http.StatusOK, results)
}

func (s *Server) handleTemplatesValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
		return
	}
	if err := config.ValidateTemplates(s.cfg.Templates.RolesFile, s.cfg.Templates.BaselinesDir); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "valid"})
}

func (s *Server) handleClusterEndpoint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ClusterEndpointReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, req.ClusterName, "", "")
	if !ok {
		return
	}
	if req.ClusterName == "" || req.OBProxyHost == "" {
		writeError(w, http.StatusBadRequest, "cluster_name and obproxy_host are required")
		return
	}
	if err := s.st.UpdateClusterEndpoint(req.ClusterName, req.OBProxyHost, req.OBProxyPort); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "cluster.set_endpoint", TargetCluster: req.ClusterName,
		DetailJSON: fmt.Sprintf(`{"host":%q,"port":%d}`, req.OBProxyHost, req.OBProxyPort), Result: "success",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleClusterSetSys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ClusterSetSysReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, req.ClusterName, "sys", req.Username)
	if !ok {
		return
	}
	if req.ClusterName == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "cluster_name and password are required")
		return
	}
	if req.Username == "" {
		if req.IsReadOnly {
			writeError(w, http.StatusBadRequest, "username is required for sys read-only account (e.g. view)")
			return
		}
		req.Username = "root"
	}
	cluster, err := s.st.GetClusterByName(req.ClusterName)
	if err != nil || cluster == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("cluster %q not found", req.ClusterName))
		return
	}

	isOverwrite := (!req.IsReadOnly && len(cluster.SysPwdCiphertext) > 0) || (req.IsReadOnly && len(cluster.SysROPwdCiphertext) > 0)
	if isOverwrite {
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "cluster.set_sys", cluster.ClusterName, "sys", req.Username); !ok {
			return
		}
	}

	if !req.SkipVerify {
		pctx, cancel := context.WithTimeout(ob.WithBypassCooldown(ob.WithOpContext(r.Context(), "set_sys", pc.Identity.Username)), s.guard.InternalQueryTimeout())
		perr := s.prober.Ping(pctx, *cluster, "sys", "mysql", req.Username, req.Password)
		cancel()
		if perr != nil {
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "cluster.set_sys", TargetCluster: req.ClusterName, TargetTenant: "sys", TargetUser: req.Username,
				Result: "failed", ErrorMessage: perr.Error(),
			})
			writeError(w, http.StatusBadRequest, fmt.Sprintf("sys credential verification failed: %v", perr))
			return
		}
	}

	ct, nonce, err := s.currentVault().Encrypt([]byte(req.Password), vault.ClusterSysAAD(cluster.ClusterName, req.Username))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.st.UpdateClusterSysCred(cluster.ClusterName, req.Username, ct, nonce, req.IsReadOnly); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.st.ClearAuthBreaker(cluster.ClusterName, "sys", req.Username)
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "cluster.set_sys", TargetCluster: cluster.ClusterName, TargetTenant: "sys", TargetUser: req.Username,
		DetailJSON: fmt.Sprintf(`{"is_readonly":%v,"skip_verify":%v}`, req.IsReadOnly, req.SkipVerify), Result: "success",
	})
	writeJSON(w, http.StatusOK, map[string]any{"cluster_name": cluster.ClusterName, "username": req.Username, "is_readonly": req.IsReadOnly, "status": "saved"})
}

func (s *Server) handleClusterProbeSys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ClusterProbeSysReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer func() {
		for i := range req.AdminPasswords {
			req.AdminPasswords[i] = ""
		}
		for i := range req.ReadonlyPasswords {
			req.ReadonlyPasswords[i] = ""
		}
	}()
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "sys", "")
	if !ok {
		return
	}
	if req.SysUser == "" {
		req.SysUser = "root"
	}

	allClusters, err := s.st.ListClusters()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	targetSet := make(map[string]bool, len(req.ClusterNames))
	for _, n := range req.ClusterNames {
		targetSet[n] = true
	}

	maxAttempts := s.effectiveMaxOnboardProbeAttempts()

	resp := protocol.ClusterProbeSysResp{}
	probeAccount := func(c *store.ClusterRecord, username string, pool []string, isRO bool) {
		if len(pool) == 0 || username == "" {
			return
		}
		tries := len(pool)
		if tries > maxAttempts {
			tries = maxAttempts
		}
		var lastErr error
		matched := ""
		for i := 0; i < tries; i++ {
			pctx, cancel := context.WithTimeout(ob.WithOpContext(r.Context(), "probe_sys", pc.Identity.Username), s.guard.InternalQueryTimeout())
			perr := s.prober.Ping(pctx, *c, "sys", "mysql", username, pool[i])
			cancel()
			if perr == nil {
				matched = pool[i]
				break
			}
			lastErr = perr
			kind := ob.ClassifyConnError(perr)
			if ob.IsCooldownError(perr) || ob.IsConcurrencyLimitError(perr) || kind == ob.ErrKindLocked || kind == ob.ErrKindConnectivity {
				break
			}
		}
		if matched == "" {
			msg := "no candidate password matched"
			if lastErr != nil {
				msg = lastErr.Error()
			}
			resp.FailedCount++
			resp.Results = append(resp.Results, protocol.ClusterProbeSysItem{
				ClusterName: c.ClusterName, Username: username, IsReadOnly: isRO, Status: "failed", Message: msg,
			})
			return
		}
		ct, nonce, err := s.currentVault().Encrypt([]byte(matched), vault.ClusterSysAAD(c.ClusterName, username))
		if err != nil {
			resp.FailedCount++
			resp.Results = append(resp.Results, protocol.ClusterProbeSysItem{
				ClusterName: c.ClusterName, Username: username, IsReadOnly: isRO, Status: "failed", Message: err.Error(),
			})
			return
		}
		if err := s.st.UpdateClusterSysCred(c.ClusterName, username, ct, nonce, isRO); err != nil {
			resp.FailedCount++
			resp.Results = append(resp.Results, protocol.ClusterProbeSysItem{
				ClusterName: c.ClusterName, Username: username, IsReadOnly: isRO, Status: "failed", Message: err.Error(),
			})
			return
		}
		resp.MatchedCount++
		resp.Results = append(resp.Results, protocol.ClusterProbeSysItem{
			ClusterName: c.ClusterName, Username: username, IsReadOnly: isRO, Status: "matched",
		})
	}

	for _, ci := range allClusters {
		if len(targetSet) > 0 && !targetSet[ci.ClusterName] {
			continue
		}
		c, err := s.st.GetClusterByName(ci.ClusterName)
		if err != nil || c == nil {
			continue
		}
		if len(req.AdminPasswords) > 0 && (len(targetSet) > 0 || !ci.HasSysPwd) {
			probeAccount(c, req.SysUser, req.AdminPasswords, false)
		}
		if req.SysROUser != "" && len(req.ReadonlyPasswords) > 0 && (len(targetSet) > 0 || !ci.HasSysROPwd) {
			probeAccount(c, req.SysROUser, req.ReadonlyPasswords, true)
		}
	}

	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "cluster.probe_sys", TargetTenant: "sys",
		DetailJSON: fmt.Sprintf(`{"matched":%d,"failed":%d}`, resp.MatchedCount, resp.FailedCount), Result: "success",
	})
	writeJSON(w, http.StatusOK, resp)
}

func isValidOCPAuthType(t string) bool {
	return t == "ak_sk" || t == "basic"
}

func (s *Server) handleOCPSources(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", ""); !ok {
			return
		}
		list, err := s.st.ListOCPSources()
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
		var req protocol.OCPSourceUpsertReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Endpoint = strings.TrimRight(strings.TrimSpace(req.Endpoint), "/")
		req.AKOrUser = strings.TrimSpace(req.AKOrUser)
		req.AdminAKOrUser = strings.TrimSpace(req.AdminAKOrUser)
		if req.Name == "" || req.Endpoint == "" || req.AKOrUser == "" || req.SKOrPass == "" {
			writeError(w, http.StatusBadRequest, "name, endpoint, ak_or_user, sk_or_pass are required")
			return
		}
		if req.AuthType == "" {
			req.AuthType = "ak_sk"
		}
		if !isValidOCPAuthType(req.AuthType) {
			writeError(w, http.StatusBadRequest, "auth_type must be ak_sk or basic")
			return
		}

		hasAdminInput := req.AdminAKOrUser != "" || req.AdminSKOrPass != "" || req.AdminAuthType != ""
		if hasAdminInput {
			if req.AdminAKOrUser == "" || req.AdminSKOrPass == "" {
				writeError(w, http.StatusBadRequest, "配置管理凭证时，admin_ak_or_user 与 admin_sk_or_pass 必须同时提供")
				return
			}
			if req.AdminAuthType == "" {
				req.AdminAuthType = "ak_sk"
			}
			if !isValidOCPAuthType(req.AdminAuthType) {
				writeError(w, http.StatusBadRequest, "admin_auth_type must be ak_sk or basic")
				return
			}
		}

		if existing, _ := s.st.GetOCPSourceByName(req.Name); existing != nil && len(existing.SKCiphertext) > 0 {
			if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "ocp.add", req.Name, "", ""); !ok {
				return
			}
		}

		// Connectivity + credential test before saving
		ocpCli := ocp.NewClient(req.Endpoint, ocp.AuthType(req.AuthType), req.AKOrUser, req.SKOrPass, req.InsecureTLS)
		if _, err := ocpCli.ListClusters(r.Context()); err != nil {
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "ocp.add", TargetCluster: req.Name, Result: "failed", ErrorMessage: err.Error(),
			})
			writeError(w, http.StatusBadRequest, fmt.Sprintf("OCP connectivity check failed: %v", err))
			return
		}
		if hasAdminInput && !req.SkipAdminVerify {
			adminCli := ocp.NewClient(req.Endpoint, ocp.AuthType(req.AdminAuthType), req.AdminAKOrUser, req.AdminSKOrPass, req.InsecureTLS)
			if _, err := adminCli.ListClusters(r.Context()); err != nil {
				_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
					OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
					Action: "ocp.add", TargetCluster: req.Name, Result: "failed", ErrorMessage: "admin verify: " + err.Error(),
				})
				writeError(w, http.StatusBadRequest, fmt.Sprintf("OCP 管理凭证连通性校验失败: %v（如需跳过校验可开启 --skip-admin-verify）", err))
				return
			}
		}

		ct, nonce, err := s.currentVault().Encrypt([]byte(req.SKOrPass), vault.OCPSourceAAD(req.Name))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		var adminCT, adminNonce []byte
		if hasAdminInput {
			adminCT, adminNonce, err = s.currentVault().Encrypt([]byte(req.AdminSKOrPass), vault.OCPSourceAdminAAD(req.Name))
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		id, err := s.st.UpsertOCPSource(store.OCPSourceRecord{
			Name:              req.Name,
			Endpoint:          req.Endpoint,
			AuthType:          req.AuthType,
			AKOrUser:          req.AKOrUser,
			SKCiphertext:      ct,
			SKNonce:           nonce,
			AdminAuthType:     req.AdminAuthType,
			AdminAKOrUser:     req.AdminAKOrUser,
			AdminSKCiphertext: adminCT,
			AdminSKNonce:      adminNonce,
			InsecureTLS:       req.InsecureTLS,
			Enabled:           true,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "ocp.add", TargetCluster: req.Name, DetailJSON: fmt.Sprintf(`{"endpoint":%q,"auth_type":%q,"admin_configured":%t,"admin_auth_type":%q}`, req.Endpoint, req.AuthType, hasAdminInput, req.AdminAuthType), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "name": req.Name})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleOCPSourceAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/ocp/sources/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusBadRequest, "ocp source name required")
		return
	}
	name := parts[0]

	if len(parts) == 1 && r.Method == http.MethodPut {
		s.handleUpdateOCPSource(w, r, name)
		return
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		pc, ok := s.requireRole(w, r, auth.ActionConfigManage, name, "", "")
		if !ok {
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "ocp.delete", name, "", ""); !ok {
			return
		}
		if err := s.st.DeleteOCPSource(name); err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "ocp.delete", TargetCluster: name, Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"name": name, "status": "deleted"})
		return
	}

	if len(parts) != 2 || r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid ocp action path or method")
		return
	}
	action := parts[1]

	if action == "test" {
		s.handleTestOCPSource(w, r, name)
		return
	}

	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, name, "", "")
	if !ok {
		return
	}
	src, err := s.st.GetOCPSourceByName(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if src == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("ocp source %q not found", name))
		return
	}

	skBytes, err := s.currentVault().Decrypt(src.SKCiphertext, src.SKNonce, vault.OCPSourceAAD(src.Name))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sk := string(skBytes)
	vault.ZeroBytes(skBytes)
	ocpCli := ocp.NewClient(src.Endpoint, ocp.AuthType(src.AuthType), src.AKOrUser, sk, src.InsecureTLS)
	sk = ""

	discovered, err := ocpCli.DiscoverClusters(r.Context())
	if err != nil {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "ocp." + action, TargetCluster: name, Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	if action == "discover" {
		writeJSON(w, http.StatusOK, discovered)
		return
	}
	if action != "sync" {
		writeError(w, http.StatusNotFound, "unknown ocp action: "+action)
		return
	}

	var req protocol.OCPSyncReq
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	selectedSet := make(map[int64]bool, len(req.ClusterIDs))
	for _, cid := range req.ClusterIDs {
		selectedSet[cid] = true
	}

	var syncedNames []string
	for _, dc := range discovered {
		if len(selectedSet) > 0 && !selectedSet[dc.OCPClusterID] {
			continue
		}
		existing, err := s.st.GetClusterByName(dc.ClusterName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		host := dc.OBProxyHost
		port := dc.OBProxyPort
		if existing != nil && existing.OBProxyHost != "" && !req.OverwriteEndpoint {
			host = existing.OBProxyHost
			port = existing.OBProxyPort
		}
		if _, err := s.st.UpsertCluster(store.ClusterRecord{
			ClusterName:  dc.ClusterName,
			SourceType:   "ocp",
			OCPSourceID:  src.ID,
			OCPClusterID: dc.OCPClusterID,
			OBVersion:    dc.OBVersion,
			OBProxyHost:  host,
			OBProxyPort:  port,
			SysUser:      "root",
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		syncedNames = append(syncedNames, dc.ClusterName)
	}
	_ = s.st.UpdateOCPLastSync(src.ID)
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "ocp.sync", TargetCluster: name, DetailJSON: fmt.Sprintf(`{"synced":%d}`, len(syncedNames)), Result: "success",
	})
	writeJSON(w, http.StatusOK, protocol.OCPSyncResp{
		SyncedCount: len(syncedNames),
		Clusters:    syncedNames,
	})
}

func (s *Server) handleUpdateOCPSource(w http.ResponseWriter, r *http.Request, name string) {
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, name, "", "")
	if !ok {
		return
	}
	var req protocol.OCPSourceUpdateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	src, err := s.st.GetOCPSourceByName(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if src == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("ocp source %q not found", name))
		return
	}

	if req.ClearAdmin && (req.AdminAuthType != nil || req.AdminAKOrUser != nil || req.AdminSKOrPass != nil) {
		writeError(w, http.StatusBadRequest, "clear_admin 不能与管理凭证参数同时使用")
		return
	}

	targetEndpoint := src.Endpoint
	if req.Endpoint != nil {
		targetEndpoint = strings.TrimRight(strings.TrimSpace(*req.Endpoint), "/")
		if targetEndpoint == "" {
			writeError(w, http.StatusBadRequest, "endpoint 不能为空")
			return
		}
	}
	changesEndpoint := targetEndpoint != src.Endpoint

	targetInsecure := src.InsecureTLS
	if req.InsecureTLS != nil {
		targetInsecure = *req.InsecureTLS
	}
	changesTLS := targetInsecure != src.InsecureTLS

	targetAuthType := src.AuthType
	if req.AuthType != nil {
		targetAuthType = strings.TrimSpace(*req.AuthType)
		if !isValidOCPAuthType(targetAuthType) {
			writeError(w, http.StatusBadRequest, "auth_type must be ak_sk or basic")
			return
		}
	}
	targetAK := src.AKOrUser
	if req.AKOrUser != nil {
		targetAK = strings.TrimSpace(*req.AKOrUser)
		if targetAK == "" {
			writeError(w, http.StatusBadRequest, "ak_or_user 不能为空")
			return
		}
	}
	queryIdentityChanged := (targetAuthType != src.AuthType) || (targetAK != src.AKOrUser)
	querySecretChanged := req.SKOrPass != nil && *req.SKOrPass != ""
	if queryIdentityChanged && !querySecretChanged {
		writeError(w, http.StatusBadRequest, "修改查询鉴权方式或账号时必须同时提供新的 SecretKey / 密码")
		return
	}

	targetAdminAuthType := src.AdminAuthType
	targetAdminAK := src.AdminAKOrUser
	targetAdminCT := src.AdminSKCiphertext
	targetAdminNonce := src.AdminSKNonce
	adminSKProvided := req.AdminSKOrPass != nil && *req.AdminSKOrPass != ""
	hasAdminInput := req.AdminAuthType != nil || req.AdminAKOrUser != nil || adminSKProvided

	var adminFirstSet, adminMutatedExisting bool
	if req.ClearAdmin {
		targetAdminAuthType = ""
		targetAdminAK = ""
		targetAdminCT = nil
		targetAdminNonce = nil
		adminMutatedExisting = src.HasAdminCredential()
	} else if hasAdminInput {
		if req.AdminAuthType != nil {
			targetAdminAuthType = strings.TrimSpace(*req.AdminAuthType)
		}
		if targetAdminAuthType == "" {
			targetAdminAuthType = "ak_sk"
		}
		if !isValidOCPAuthType(targetAdminAuthType) {
			writeError(w, http.StatusBadRequest, "admin_auth_type must be ak_sk or basic")
			return
		}
		if req.AdminAKOrUser != nil {
			targetAdminAK = strings.TrimSpace(*req.AdminAKOrUser)
		}
		if targetAdminAK == "" {
			writeError(w, http.StatusBadRequest, "admin_ak_or_user 不能为空")
			return
		}
		if !src.HasAdminCredential() {
			if !adminSKProvided {
				writeError(w, http.StatusBadRequest, "首次配置管理凭证时必须同时提供 admin_ak_or_user 与 admin_sk_or_pass")
				return
			}
			adminFirstSet = true
		} else {
			adminIdentityChanged := (targetAdminAuthType != src.AdminAuthType) || (targetAdminAK != src.AdminAKOrUser)
			if adminIdentityChanged && !adminSKProvided {
				writeError(w, http.StatusBadRequest, "修改管理鉴权方式或账号时必须同时提供新的 SecretKey / 密码")
				return
			}
			adminMutatedExisting = adminIdentityChanged || adminSKProvided
		}
	}

	mutatesQuerySecret := querySecretChanged || queryIdentityChanged
	if mutatesQuerySecret || adminMutatedExisting || changesEndpoint {
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "ocp.edit", name, "", ""); !ok {
			return
		}
	}

	// Verify query credential connectivity if endpoint/TLS or query credentials changed.
	if changesEndpoint || changesTLS || mutatesQuerySecret {
		var querySK string
		if querySecretChanged {
			querySK = *req.SKOrPass
		} else {
			skBytes, decErr := s.currentVault().Decrypt(src.SKCiphertext, src.SKNonce, vault.OCPSourceAAD(src.Name))
			if decErr != nil {
				writeError(w, http.StatusInternalServerError, decErr.Error())
				return
			}
			querySK = string(skBytes)
			vault.ZeroBytes(skBytes)
		}
		queryCli := ocp.NewClient(targetEndpoint, ocp.AuthType(targetAuthType), targetAK, querySK, targetInsecure)
		querySK = ""
		if _, err := queryCli.ListClusters(r.Context()); err != nil {
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "ocp.edit", TargetCluster: name, Result: "failed", ErrorMessage: "query verify: " + err.Error(),
			})
			writeError(w, http.StatusBadRequest, fmt.Sprintf("OCP 查询凭证连通性校验失败: %v", err))
			return
		}
	}

	// Verify admin credential connectivity if configured/updated or endpoint/TLS changed, unless skipped.
	needAdminVerify := !req.ClearAdmin && !req.SkipAdminVerify &&
		(adminFirstSet || adminMutatedExisting || ((changesEndpoint || changesTLS) && src.HasAdminCredential()))
	if needAdminVerify {
		var adminSK string
		if adminSKProvided {
			adminSK = *req.AdminSKOrPass
		} else {
			askBytes, decErr := s.currentVault().Decrypt(src.AdminSKCiphertext, src.AdminSKNonce, vault.OCPSourceAdminAAD(src.Name))
			if decErr != nil {
				writeError(w, http.StatusInternalServerError, decErr.Error())
				return
			}
			adminSK = string(askBytes)
			vault.ZeroBytes(askBytes)
		}
		adminCli := ocp.NewClient(targetEndpoint, ocp.AuthType(targetAdminAuthType), targetAdminAK, adminSK, targetInsecure)
		adminSK = ""
		if _, err := adminCli.ListClusters(r.Context()); err != nil {
			_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
				OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
				Action: "ocp.edit", TargetCluster: name, Result: "failed", ErrorMessage: "admin verify: " + err.Error(),
			})
			writeError(w, http.StatusBadRequest, fmt.Sprintf("OCP 管理凭证连通性校验失败: %v（如该账号无集群列表只读权限，可传 --skip-verify 跳过校验）", err))
			return
		}
	}

	targetCT := src.SKCiphertext
	targetNonce := src.SKNonce
	if querySecretChanged {
		ct, nonce, err := s.currentVault().Encrypt([]byte(*req.SKOrPass), vault.OCPSourceAAD(name))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		targetCT, targetNonce = ct, nonce
	}

	if !req.ClearAdmin && hasAdminInput && adminSKProvided {
		act, anonce, err := s.currentVault().Encrypt([]byte(*req.AdminSKOrPass), vault.OCPSourceAdminAAD(name))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		targetAdminCT, targetAdminNonce = act, anonce
	}

	if err := s.st.UpdateOCPSource(store.OCPSourceRecord{
		Name:              name,
		Endpoint:          targetEndpoint,
		AuthType:          targetAuthType,
		AKOrUser:          targetAK,
		SKCiphertext:      targetCT,
		SKNonce:           targetNonce,
		AdminAuthType:     targetAdminAuthType,
		AdminAKOrUser:     targetAdminAK,
		AdminSKCiphertext: targetAdminCT,
		AdminSKNonce:      targetAdminNonce,
		InsecureTLS:       targetInsecure,
		Enabled:           src.Enabled,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "ocp.edit", TargetCluster: name,
		DetailJSON: fmt.Sprintf(`{"endpoint":%q,"auth_type":%q,"admin_configured":%t,"admin_auth_type":%q,"clear_admin":%t,"skip_admin_verify":%t}`,
			targetEndpoint, targetAuthType, targetAdminAK != "" && len(targetAdminCT) > 0, targetAdminAuthType, req.ClearAdmin, req.SkipAdminVerify),
		Result: "success",
	})
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "status": "updated"})
}

func (s *Server) handleTestOCPSource(w http.ResponseWriter, r *http.Request, name string) {
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, name, "", "")
	if !ok {
		return
	}
	src, err := s.st.GetOCPSourceByName(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if src == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("ocp source %q not found", name))
		return
	}

	resp := protocol.OCPSourceTestResp{
		Name:            src.Name,
		Endpoint:        src.Endpoint,
		QueryAuthType:   src.AuthType,
		QueryAKOrUser:   src.AKOrUser,
		AdminConfigured: src.HasAdminCredential(),
		AdminAuthType:   src.AdminAuthType,
		AdminAKOrUser:   src.AdminAKOrUser,
	}

	skBytes, err := s.currentVault().Decrypt(src.SKCiphertext, src.SKNonce, vault.OCPSourceAAD(src.Name))
	if err != nil {
		resp.QueryError = err.Error()
	} else {
		sk := string(skBytes)
		vault.ZeroBytes(skBytes)
		qCli := ocp.NewClient(src.Endpoint, ocp.AuthType(src.AuthType), src.AKOrUser, sk, src.InsecureTLS)
		sk = ""
		discovered, derr := qCli.DiscoverClusters(r.Context())
		if derr != nil {
			resp.QueryError = derr.Error()
		} else {
			resp.QueryOK = true
			resp.Clusters = discovered
			resp.ClusterCount = len(discovered)
		}
	}

	if resp.AdminConfigured {
		askBytes, decErr := s.currentVault().Decrypt(src.AdminSKCiphertext, src.AdminSKNonce, vault.OCPSourceAdminAAD(src.Name))
		if decErr != nil {
			resp.AdminError = decErr.Error()
		} else {
			ask := string(askBytes)
			vault.ZeroBytes(askBytes)
			aCli := ocp.NewClient(src.Endpoint, ocp.AuthType(src.AdminAuthType), src.AdminAKOrUser, ask, src.InsecureTLS)
			ask = ""
			if _, aerr := aCli.ListClusters(r.Context()); aerr != nil {
				resp.AdminError = aerr.Error()
			} else {
				resp.AdminOK = true
				if prof, perr := aCli.GetMyProfile(r.Context()); perr == nil && prof != nil {
					roles := prof.RoleNames()
					if len(roles) > 0 {
						resp.AdminRoles = roles
						if !ocp.HasClusterCreateRole(roles) {
							resp.AdminRoleWarning = fmt.Sprintf("管理凭证当前 OCP 角色 [%s] 中未检测到 CLUSTER_MANAGER / ADMIN；创建租户可能返回 HTTP 403，请在 OCP 为该账号补充 CLUSTER_MANAGER 角色并授权目标集群", strings.Join(roles, ", "))
						}
					}
				}
			}
		}
	}

	result := "success"
	errMsg := ""
	if !resp.QueryOK || (resp.AdminConfigured && !resp.AdminOK) {
		result = "failed"
		errMsg = strings.TrimSpace(strings.Trim(resp.QueryError+"; "+resp.AdminError, "; "))
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "ocp.test", TargetCluster: name,
		DetailJSON:   fmt.Sprintf(`{"query_ok":%t,"admin_configured":%t,"admin_ok":%t,"cluster_count":%d}`, resp.QueryOK, resp.AdminConfigured, resp.AdminOK, resp.ClusterCount),
		Result:       result,
		ErrorMessage: errMsg,
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleIgnoredAssets(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionOnboard, "", "", ""); !ok {
			return
		}
		assetType := r.URL.Query().Get("asset_type")
		list, err := s.st.ListIgnoredAssets(assetType)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)

	case http.MethodPost:
		var req protocol.IgnoreAssetReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		pc, ok := s.requireRole(w, r, auth.ActionOnboard, req.ClusterName, req.TenantName, "")
		if !ok {
			return
		}
		if req.ClusterName == "" || (req.AssetType != "cluster" && req.AssetType != "tenant") {
			writeError(w, http.StatusBadRequest, "asset_type (cluster|tenant) and cluster_name are required")
			return
		}
		if req.AssetType == "tenant" && req.TenantName == "" {
			writeError(w, http.StatusBadRequest, "tenant_name is required when asset_type is tenant")
			return
		}
		if err := s.st.SetIgnoredAsset(req.AssetType, req.ClusterName, req.TenantName, req.Reason); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "asset.ignore", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
			Reason: req.Reason, DetailJSON: fmt.Sprintf(`{"asset_type":%q}`, req.AssetType), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})

	case http.MethodDelete:
		assetType := r.URL.Query().Get("asset_type")
		clusterName := r.URL.Query().Get("cluster")
		tenantName := r.URL.Query().Get("tenant")
		pc, ok := s.requireRole(w, r, auth.ActionOnboard, clusterName, tenantName, "")
		if !ok {
			return
		}
		if err := s.st.RemoveIgnoredAsset(assetType, clusterName, tenantName); err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "asset.unignore", TargetCluster: clusterName, TargetTenant: tenantName,
			DetailJSON: fmt.Sprintf(`{"asset_type":%q}`, assetType), Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleOnboardPools(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.requireRole(w, r, auth.ActionOnboard, "", "", ""); !ok {
			return
		}
		list, err := s.st.ListProbePools()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)

	case http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionOnboard, "", "", "")
		if !ok {
			return
		}
		var req protocol.ProbePoolSetReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		defer wipeStrings(req.Passwords)

		if !store.IsValidProbePoolType(req.PoolType) {
			writeError(w, http.StatusBadRequest, "pool_type must be one of admin, readonly, sync, monitor, archive")
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "onboard.pool.set", "", "", req.PoolType); !ok {
			return
		}
		_, total, err := s.upsertMergedProbePool(req.PoolType, req.Passwords, req.Append)
		if err != nil {
			if strings.Contains(err.Error(), "at least one password is required") {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "onboard.pool.set", TargetUser: req.PoolType,
			DetailJSON: fmt.Sprintf(`{"pool_type":%q,"item_count":%d,"append":%v}`, req.PoolType, total, req.Append),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{"pool_type": req.PoolType, "item_count": total, "status": "saved"})

	case http.MethodDelete:
		poolType := r.URL.Query().Get("pool_type")
		pc, ok := s.requireRole(w, r, auth.ActionOnboard, "", "", poolType)
		if !ok {
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "onboard.pool.delete", "", "", poolType); !ok {
			return
		}
		if err := s.st.DeleteProbePool(poolType); err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "onboard.pool.delete", TargetUser: poolType, Result: "success",
		})
		writeJSON(w, http.StatusOK, map[string]string{"pool_type": poolType, "status": "deleted"})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleOnboardPoolsImportPresets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionOnboard, "", "", "")
	if !ok {
		return
	}
	var req protocol.ProbePoolImportPresetsReq
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	targetRoles := store.AllProbePoolTypes
	if len(req.Roles) > 0 {
		seen := make(map[string]bool)
		var custom []string
		for _, role := range req.Roles {
			nr := strings.ToLower(strings.TrimSpace(role))
			if !store.IsValidProbePoolType(nr) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid role %q: must be one of admin, readonly, sync, monitor, archive", role))
				return
			}
			if !seen[nr] {
				seen[nr] = true
				custom = append(custom, nr)
			}
		}
		targetRoles = custom
	}

	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardSecretMutate, "", "onboard.pool.import_presets", "", "", ""); !ok {
		return
	}

	templates, err := s.st.ListRoleTemplates()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	presetByRole := make(map[string]string)
	for _, rt := range templates {
		if strings.TrimSpace(rt.PasswordPreset) != "" {
			presetByRole[rt.RoleKey] = strings.TrimSpace(rt.PasswordPreset)
		}
	}
	if presetByRole["admin"] == "" {
		presetByRole["admin"] = "admin_default"
	}

	resp := protocol.ProbePoolImportPresetsResp{}
	for _, role := range targetRoles {
		presetName := presetByRole[role]
		if presetName == "" {
			resp.Skipped = append(resp.Skipped, role+"(未绑定预设)")
			continue
		}
		ct, nonce, found, err := s.st.GetSecretPreset(presetName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			resp.Skipped = append(resp.Skipped, fmt.Sprintf("%s(预设 %s 未配置)", role, presetName))
			continue
		}
		pt, err := s.currentVault().Decrypt(ct, nonce, vault.PresetAAD(presetName))
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("decrypt preset %s: %v", presetName, err))
			return
		}
		pwd := string(pt)
		vault.ZeroBytes(pt)
		added, total, err := s.upsertMergedProbePool(role, []string{pwd}, true)
		pwd = ""
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		resp.Imported = append(resp.Imported, protocol.ProbePoolImportItem{
			PoolType:   role,
			PresetName: presetName,
			Added:      added,
			TotalCount: total,
		})
	}

	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action:     "onboard.pool.import_presets",
		DetailJSON: fmt.Sprintf(`{"imported":%d,"skipped":%d}`, len(resp.Imported), len(resp.Skipped)),
		Result:     "success",
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOnboardCoverage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	clusterName := r.URL.Query().Get("cluster")
	pc, ok := s.requireRole(w, r, auth.ActionOnboard, clusterName, "", "")
	if !ok {
		return
	}
	if clusterName == "" {
		writeError(w, http.StatusBadRequest, "cluster query parameter is required")
		return
	}
	pctx, cancel := context.WithTimeout(ob.WithOpContext(r.Context(), "onboard_coverage", pc.Identity.Username), s.guard.InternalQueryTimeout())
	defer cancel()
	resp, err := onboard.InspectClusterTenantCoverage(pctx, s.st, s.currentVault(), clusterName)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOnboardCluster(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.OnboardClusterReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer wipeStrings(req.AdminPasswords)
	defer wipeStrings(req.ReadonlyPasswords)
	defer wipeRoleStrings(req.RolePasswords)

	pc, ok := s.requireRole(w, r, auth.ActionOnboard, req.ClusterName, "", "")
	if !ok {
		return
	}
	if req.ClusterName == "" {
		writeError(w, http.StatusBadRequest, "cluster_name is required")
		return
	}

	adminPool := mergeDistinctPools(req.AdminPasswords, nil)
	defer wipeStrings(adminPool)
	if req.UseSavedAdminPool {
		saved, err := s.loadSavedPool("admin")
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		adminPool = mergeDistinctPools(adminPool, saved)
		wipeStrings(saved)
	}
	rolePools, err := s.buildOpsRolePools(req.UseSavedReadonlyPool, req.UseSavedOpsPools, req.ReadonlyPasswords, req.RolePasswords, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer wipeRoleStrings(rolePools)

	// Enforce environment rule server-side: prod MUST NEVER blindly probe biz usernames as passwords.
	trySameNameBiz := s.cfg.Env == config.EnvTest && req.TryUsernameAsBizPwd

	conc := req.Concurrency
	maxClusterConc := s.guard.ResolvePolicy().ClusterMaxConcurrency
	if conc <= 0 || conc > maxClusterConc {
		conc = maxClusterConc
	}
	pctx := ob.WithOpContext(r.Context(), "onboard_cluster", pc.Identity.Username)

	resp, err := onboard.OnboardClusterTenants(pctx, s.st, s.currentVault(), s.prober, onboard.OnboardClusterInput{
		ClusterName:         req.ClusterName,
		TenantNames:         req.TenantNames,
		AdminPasswords:      adminPool,
		RolePools:           rolePools,
		TryUsernameAsBizPwd: trySameNameBiz,
		MaxProbeAttempts:    s.effectiveMaxOnboardProbeAttempts(),
		Concurrency:         conc,
	})
	res := "success"
	errMsg := ""
	detail := "{}"
	if err != nil {
		res = "failed"
		errMsg = err.Error()
	} else {
		detail = fmt.Sprintf(`{"onboarded":%d,"unmatched":%d,"managed_acc":%d,"unmanaged_acc":%d,"try_biz_same_name":%v}`,
			resp.OnboardedTenants, resp.UnmatchedTenants, resp.ManagedAccounts, resp.UnmanagedAccounts, trySameNameBiz)
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "onboard.cluster", TargetCluster: req.ClusterName, DetailJSON: detail, Result: res, ErrorMessage: errMsg,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOnboardRescanTenant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.RescanTenantReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer wipeStrings(req.ReadonlyPasswords)
	defer wipeRoleStrings(req.RolePasswords)

	pc, ok := s.requireRole(w, r, auth.ActionOnboard, req.ClusterName, req.TenantName, "")
	if !ok {
		return
	}
	if req.ClusterName == "" || req.TenantName == "" {
		writeError(w, http.StatusBadRequest, "cluster_name and tenant_name are required")
		return
	}
	rolePools, err := s.buildOpsRolePools(req.UseSavedReadonlyPool, req.UseSavedOpsPools, req.ReadonlyPasswords, req.RolePasswords, req.TargetRoles)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer wipeRoleStrings(rolePools)
	trySameNameBiz := s.cfg.Env == config.EnvTest && req.TryUsernameAsBizPwd

	pctx := ob.WithOpContext(r.Context(), "rescan_tenant", pc.Identity.Username)
	resp, err := onboard.RescanManagedTenant(pctx, s.st, s.currentVault(), s.prober, onboard.RescanTenantInput{
		ClusterName:         req.ClusterName,
		TenantName:          req.TenantName,
		RolePools:           rolePools,
		TargetRoles:         req.TargetRoles,
		Mode:                req.Mode,
		TryUsernameAsBizPwd: trySameNameBiz,
		MaxProbeAttempts:    s.effectiveMaxOnboardProbeAttempts(),
	})
	res := "success"
	errMsg := ""
	if err != nil {
		res = "failed"
		errMsg = err.Error()
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "onboard.rescan_tenant", TargetCluster: req.ClusterName, TargetTenant: req.TenantName,
		Result: res, ErrorMessage: errMsg,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOnboardRescanBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.BatchRescanReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer wipeRoleStrings(req.RolePasswords)

	pc, ok := s.requireRole(w, r, auth.ActionOnboard, req.ClusterName, "", "")
	if !ok {
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" || mode == "rescan" {
		mode = "rescan_and_probe"
	}
	if mode != "rescan_and_probe" && mode != "probe_only" {
		writeError(w, http.StatusBadRequest, "mode must be rescan_and_probe or probe_only")
		return
	}

	var validRoles []string
	for _, role := range req.TargetRoles {
		nr := strings.ToLower(strings.TrimSpace(role))
		if nr == "" {
			continue
		}
		switch nr {
		case "readonly", "sync", "monitor", "archive":
			validRoles = append(validRoles, nr)
		default:
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid target_role %q: must be readonly, sync, monitor, or archive", role))
			return
		}
	}

	var targets []protocol.TenantKeyTarget
	if len(req.Targets) > 0 {
		seen := make(map[string]bool, len(req.Targets))
		for _, tgt := range req.Targets {
			cn := strings.TrimSpace(tgt.ClusterName)
			tn := strings.TrimSpace(tgt.TenantName)
			if cn == "" || tn == "" {
				continue
			}
			key := cn + "/" + tn
			if !seen[key] {
				seen[key] = true
				targets = append(targets, protocol.TenantKeyTarget{ClusterName: cn, TenantName: tn})
			}
		}
	} else {
		gapFilter := strings.ToLower(strings.TrimSpace(req.GapFilter))
		if gapFilter == "" {
			gapFilter = "all_gaps"
		}
		switch gapFilter {
		case "all_gaps", "ops_gaps", "missing_ro", "all":
		default:
			writeError(w, http.StatusBadRequest, "gap_filter must be all_gaps, ops_gaps, missing_ro, or all")
			return
		}
		allTenants, err := s.st.ListTenantsWithAccounts(0)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, t := range allTenants {
			if t.IsSystem {
				continue
			}
			if req.ClusterName != "" && t.ClusterName != req.ClusterName {
				continue
			}
			hasRO := false
			hasAnyUnmanaged := false
			hasOpsUnmanaged := false
			for _, a := range t.Accounts {
				if a.RoleType == "readonly" && a.CredentialStatus == "managed" {
					hasRO = true
				}
				if a.CredentialStatus != "managed" {
					hasAnyUnmanaged = true
					switch a.RoleType {
					case "readonly", "sync", "monitor", "archive":
						hasOpsUnmanaged = true
					}
				}
			}
			matched := false
			switch gapFilter {
			case "all":
				matched = true
			case "missing_ro":
				matched = !hasRO
			case "ops_gaps":
				matched = !hasRO || hasOpsUnmanaged
			case "all_gaps":
				matched = !hasRO || hasAnyUnmanaged
			}
			if matched {
				targets = append(targets, protocol.TenantKeyTarget{ClusterName: t.ClusterName, TenantName: t.TenantName})
			}
		}
	}

	rolePools, err := s.buildOpsRolePools(false, req.UseSavedOpsPools, nil, req.RolePasswords, validRoles)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer wipeRoleStrings(rolePools)

	trySameNameBiz := s.cfg.Env == config.EnvTest && req.TryUsernameAsBizPwd
	conc := req.Concurrency
	maxClusterConc := s.guard.ResolvePolicy().ClusterMaxConcurrency
	if conc <= 0 || conc > maxClusterConc {
		conc = maxClusterConc
	}
	pctx := ob.WithOpContext(r.Context(), "rescan_batch", pc.Identity.Username)
	resp, err := onboard.BatchGovManagedTenants(pctx, s.st, s.currentVault(), s.prober, onboard.BatchGovInput{
		Targets:             targets,
		Mode:                mode,
		TargetRoles:         validRoles,
		RolePools:           rolePools,
		TryUsernameAsBizPwd: trySameNameBiz,
		MaxProbeAttempts:    s.effectiveMaxOnboardProbeAttempts(),
		Concurrency:         conc,
	})
	if err != nil {
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "onboard.rescan_batch", TargetCluster: req.ClusterName,
			Result: "failed", ErrorMessage: err.Error(),
		})
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "onboard.rescan_batch", TargetCluster: req.ClusterName,
		DetailJSON: fmt.Sprintf(`{"mode":%q,"total":%d,"succeeded":%d,"skipped":%d,"failed":%d,"new_accounts":%d,"newly_managed":%d}`,
			resp.Mode, resp.TotalTenants, resp.SucceededTenants, resp.SkippedTenants, resp.FailedTenants, resp.NewAccounts, resp.NewlyManaged),
		Result: "success",
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateAccountMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.UpdateAccountMetaReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionOnboard, req.ClusterName, req.TenantName, req.Username)
	if !ok {
		return
	}
	if req.ClusterName == "" || req.TenantName == "" || req.Username == "" {
		writeError(w, http.StatusBadRequest, "cluster_name, tenant_name, username are required")
		return
	}
	if err := s.st.UpdateTenantAccountMeta(req.ClusterName, req.TenantName, req.Username, req.RoleType, req.IsDefault); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "account.update_meta", TargetCluster: req.ClusterName, TargetTenant: req.TenantName, TargetUser: req.Username,
		DetailJSON: fmt.Sprintf(`{"role_type":%q}`, req.RoleType), Result: "success",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) upsertMergedProbePool(poolType string, passwords []string, appendExisting bool) (added, total int, err error) {
	var merged []string
	defer wipeStrings(merged)
	baseLen := 0
	if appendExisting {
		existing, err := s.loadSavedPool(poolType)
		if err != nil {
			return 0, 0, err
		}
		baseLen = len(existing)
		merged = mergeDistinctPools(existing, passwords)
		wipeStrings(existing)
	} else {
		merged = mergeDistinctPools(passwords, nil)
	}
	if len(merged) == 0 {
		return 0, 0, errors.New("at least one password is required (use DELETE to clear)")
	}
	payload, err := json.Marshal(merged)
	if err != nil {
		return 0, 0, err
	}
	ct, nonce, err := s.currentVault().Encrypt(payload, vault.ProbePoolAAD(poolType))
	vault.ZeroBytes(payload)
	if err != nil {
		return 0, 0, err
	}
	if err := s.st.UpsertProbePool(poolType, len(merged), ct, nonce); err != nil {
		return 0, 0, err
	}
	added = len(merged) - baseLen
	if added < 0 {
		added = 0
	}
	return added, len(merged), nil
}

func (s *Server) buildOpsRolePools(
	useSavedRO bool,
	useSavedOps bool,
	extraRO []string,
	extraByRole map[string][]string,
	targetRoles []string,
) (map[string][]string, error) {
	out := make(map[string][]string)
	for role, list := range extraByRole {
		nr := strings.ToLower(strings.TrimSpace(role))
		if nr == "readonly" || nr == "sync" || nr == "monitor" || nr == "archive" {
			out[nr] = mergeDistinctPools(out[nr], list)
		}
	}
	if len(extraRO) > 0 {
		out["readonly"] = mergeDistinctPools(extraRO, out["readonly"])
	}

	var rolesToLoad []string
	if useSavedOps {
		if len(targetRoles) == 0 {
			rolesToLoad = store.OpsProbePoolTypes
		} else {
			for _, r := range targetRoles {
				nr := strings.ToLower(strings.TrimSpace(r))
				if nr == "readonly" || nr == "sync" || nr == "monitor" || nr == "archive" {
					rolesToLoad = append(rolesToLoad, nr)
				}
			}
		}
	} else if useSavedRO {
		if len(targetRoles) == 0 {
			rolesToLoad = []string{"readonly"}
		} else {
			for _, r := range targetRoles {
				if strings.EqualFold(strings.TrimSpace(r), "readonly") {
					rolesToLoad = []string{"readonly"}
					break
				}
			}
		}
	}

	for _, role := range rolesToLoad {
		saved, err := s.loadSavedPool(role)
		if err != nil {
			wipeRoleStrings(out)
			return nil, err
		}
		if len(saved) > 0 {
			out[role] = mergeDistinctPools(out[role], saved)
			wipeStrings(saved)
		}
	}
	return out, nil
}

func wipeRoleStrings(m map[string][]string) {
	for k, list := range m {
		wipeStrings(list)
		delete(m, k)
	}
}

func (s *Server) loadSavedPool(poolType string) ([]string, error) {
	ct, nonce, _, found, err := s.st.GetProbePool(poolType)
	if err != nil || !found {
		return nil, err
	}
	pt, err := s.currentVault().Decrypt(ct, nonce, vault.ProbePoolAAD(poolType))
	if err != nil {
		return nil, err
	}
	defer vault.ZeroBytes(pt)
	var list []string
	if err := json.Unmarshal(pt, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func mergeDistinctPools(primary, secondary []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range [][]string{primary, secondary} {
		for _, item := range list {
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func wipeStrings(s []string) {
	for i := range s {
		s[i] = ""
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: msg})
}

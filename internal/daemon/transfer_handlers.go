package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/transfer"
	"obtool/internal/vault"
)

func (s *Server) resolveClusterSysCred(c *store.ClusterRecord) (user, pwd string, ok bool) {
	if c == nil {
		return "", "", false
	}
	// Prefer dedicated sys read-only account for OB < 4.0 dump/load metadata reads.
	if c.SysROUser != "" && len(c.SysROPwdCiphertext) > 0 {
		pt, err := s.currentVault().Decrypt(c.SysROPwdCiphertext, c.SysROPwdNonce, vault.ClusterSysAAD(c.ClusterName, c.SysROUser))
		if err == nil {
			p := string(pt)
			vault.ZeroBytes(pt)
			return c.SysROUser, p, true
		}
	}
	if len(c.SysPwdCiphertext) > 0 {
		u := c.SysUser
		if u == "" {
			u = "root"
		}
		pt, err := s.currentVault().Decrypt(c.SysPwdCiphertext, c.SysPwdNonce, vault.ClusterSysAAD(c.ClusterName, u))
		if err == nil {
			p := string(pt)
			vault.ZeroBytes(pt)
			return u, p, true
		}
	}
	return "", "", false
}

func (s *Server) handleTransferInspectDatabases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.InspectDatabasesReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionDump, req.ClusterName, req.TenantName, req.AccountTarget)
	if !ok {
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.ClusterName, req.TenantName, req.AccountTarget, "")
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	defer func() { pwd = "" }()

	dbs, filteredCount, err := transfer.InspectDatabasesWithOptions(r.Context(), transfer.DBConnParams{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
		CompatMode:  t.CompatMode,
		Username:    acc.Username,
		Password:    pwd,
	}, req.IncludeFiltered)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("查询数据库列表失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, protocol.InspectDatabasesResp{
		ClusterName:   c.ClusterName,
		TenantName:    t.TenantName,
		CompatMode:    t.CompatMode,
		Databases:     dbs,
		FilteredCount: filteredCount,
	})
}

func (s *Server) handleTransferInspectObjects(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.InspectObjectsReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionDump, req.ClusterName, req.TenantName, req.AccountTarget)
	if !ok {
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.ClusterName, req.TenantName, req.AccountTarget, "")
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	defer func() { pwd = "" }()

	objs, err := transfer.InspectObjects(r.Context(), transfer.DBConnParams{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
		CompatMode:  t.CompatMode,
		Username:    acc.Username,
		Password:    pwd,
		Database:    req.Database,
	}, req.Database, req.ObjectTypes)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("查询对象列表失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, protocol.InspectObjectsResp{
		Database: req.Database,
		Objects:  objs,
	})
}

func (s *Server) handleTransferValidateObjects(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.ValidateObjectsReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionDump, req.ClusterName, req.TenantName, req.AccountTarget)
	if !ok {
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.ClusterName, req.TenantName, req.AccountTarget, "")
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	defer func() { pwd = "" }()

	resp, err := transfer.ValidateObjects(r.Context(), transfer.DBConnParams{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
		CompatMode:  t.CompatMode,
		Username:    acc.Username,
		Password:    pwd,
		Database:    req.Database,
	}, req.Database, req.ObjectType, req.ObjectNames)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("校验对象失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTransferPreflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.TransferPreflightReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.TaskType == "load" {
		if req.Load == nil {
			writeError(w, http.StatusBadRequest, "missing load payload")
			return
		}
		pc, ok := s.requireRole(w, r, auth.ActionLoad, req.Load.ClusterName, req.Load.TenantName, req.Load.AccountTarget)
		if !ok {
			return
		}
		if !auth.CanLoadInEnv(pc.Role, s.cfg.Env, s.cfg.Security.AllowOperatorLoadInProd) {
			writeError(w, http.StatusForbidden, fmt.Sprintf("当前环境 (%s) 禁止角色 %s 执行数据导入", s.cfg.Env, pc.Role))
			return
		}
		t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.Load.ClusterName, req.Load.TenantName, req.Load.AccountTarget, "")
		if err != nil {
			status := http.StatusBadRequest
			if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
				status = http.StatusForbidden
			}
			writeError(w, status, err.Error())
			return
		}
		defer func() { pwd = "" }()
		sysUser, sysPwd, hasSys := s.resolveClusterSysCred(c)
		_ = sysPwd

		resp, err := transfer.RunLoadPreflight(r.Context(), transfer.PreflightContext{
			Cfg:        s.cfg,
			Store:      s.st,
			Role:       pc.Role,
			OSUser:     pc.Identity.Username,
			Cluster:    c,
			Tenant:     t,
			Account:    acc,
			Password:   pwd,
			SysUser:    sysUser,
			HasSysCred: hasSys,
		}, *req.Load)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	if req.Dump == nil {
		writeError(w, http.StatusBadRequest, "missing dump payload")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionDump, req.Dump.ClusterName, req.Dump.TenantName, req.Dump.AccountTarget)
	if !ok {
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.Dump.ClusterName, req.Dump.TenantName, req.Dump.AccountTarget, "")
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	defer func() { pwd = "" }()
	sysUser, sysPwd, hasSys := s.resolveClusterSysCred(c)
	_ = sysPwd

	resp, err := transfer.RunDumpPreflight(r.Context(), transfer.PreflightContext{
		Cfg:        s.cfg,
		Store:      s.st,
		Role:       pc.Role,
		OSUser:     pc.Identity.Username,
		Cluster:    c,
		Tenant:     t,
		Account:    acc,
		Password:   pwd,
		SysUser:    sysUser,
		HasSysCred: hasSys,
	}, *req.Dump)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTransferDump(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.TransferDumpReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionDump, req.ClusterName, req.TenantName, req.AccountTarget)
	if !ok {
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.ClusterName, req.TenantName, req.AccountTarget, "")
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	sysUser, sysPwd, hasSys := s.resolveClusterSysCred(c)

	task, err := s.transferMgr.StartDump(transfer.StartContext{
		OSUID:       pc.Identity.UID,
		OSGID:       pc.Identity.GID,
		OSUser:      pc.Identity.Username,
		Role:        pc.Role,
		Cluster:     c,
		Tenant:      t,
		Account:     acc,
		Password:    pwd,
		SysUser:     sysUser,
		SysPassword: sysPwd,
		HasSysCred:  hasSys,
	}, req)
	pwd = ""
	sysPwd = ""

	res := "success"
	errMsg := ""
	taskID := ""
	if err != nil {
		res = "failed"
		errMsg = err.Error()
	} else {
		taskID = task.ID
		if t.ID > 0 {
			_ = s.st.RecordUsage(pc.Identity.UID, t.ID)
		}
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "transfer.dump", TargetCluster: c.ClusterName, TargetTenant: t.TenantName, TargetUser: acc.Username,
		DetailJSON: fmt.Sprintf(`{"task_id":%q,"engine":%q,"mode":%q,"format":%q,"database":%q,"output":%q}`,
			taskID, req.Engine, req.ContentMode, req.Format, req.Database, req.OutputPath),
		Result: res, ErrorMessage: errMsg,
	})
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleTransferLoad(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req protocol.TransferLoadReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionLoad, req.ClusterName, req.TenantName, req.AccountTarget)
	if !ok {
		return
	}
	if !auth.CanLoadInEnv(pc.Role, s.cfg.Env, s.cfg.Security.AllowOperatorLoadInProd) {
		msg := fmt.Sprintf("当前环境 (%s) 禁止角色 %s 执行数据导入（生产环境默认仅限 root 执行）", s.cfg.Env, pc.Role)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "transfer.load", TargetCluster: req.ClusterName, TargetTenant: req.TenantName, TargetUser: req.AccountTarget,
			DetailJSON: fmt.Sprintf(`{"input":%q}`, req.InputPath),
			Result:     "denied", ErrorMessage: msg,
		})
		writeError(w, http.StatusForbidden, msg)
		return
	}
	t, c, acc, pwd, err := s.resolveSessionCredential(pc, req.ClusterName, req.TenantName, req.AccountTarget, "")
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	sysUser, sysPwd, hasSys := s.resolveClusterSysCred(c)

	task, err := s.transferMgr.StartLoad(transfer.StartContext{
		OSUID:       pc.Identity.UID,
		OSGID:       pc.Identity.GID,
		OSUser:      pc.Identity.Username,
		Role:        pc.Role,
		Cluster:     c,
		Tenant:      t,
		Account:     acc,
		Password:    pwd,
		SysUser:     sysUser,
		SysPassword: sysPwd,
		HasSysCred:  hasSys,
	}, req)
	pwd = ""
	sysPwd = ""

	res := "success"
	errMsg := ""
	taskID := ""
	if err != nil {
		res = "failed"
		errMsg = err.Error()
	} else {
		taskID = task.ID
		if t.ID > 0 {
			_ = s.st.RecordUsage(pc.Identity.UID, t.ID)
		}
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "transfer.load", TargetCluster: c.ClusterName, TargetTenant: t.TenantName, TargetUser: acc.Username,
		DetailJSON: fmt.Sprintf(`{"task_id":%q,"source_type":%q,"mode":%q,"format":%q,"database":%q,"input":%q}`,
			taskID, req.SourceType, req.ContentMode, req.Format, req.Database, req.InputPath),
		Result: res, ErrorMessage: errMsg,
	})
	if err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleTransferTasks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionTaskList, "", "", "")
	if !ok {
		return
	}
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 50
	if ls := r.URL.Query().Get("limit"); ls != "" {
		if n, err := strconv.Atoi(ls); err == nil && n > 0 {
			limit = n
		}
	}
	recs, err := s.st.ListTransferTasks(pc.Identity.UID, pc.Role == auth.RoleAdmin, statusFilter, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]protocol.TransferTaskInfo, 0, len(recs))
	for _, rec := range recs {
		out = append(out, *s.transferMgr.GetTaskInfo(rec))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleTransferTaskAction(w http.ResponseWriter, r *http.Request) {
	pc, ok := s.requireRole(w, r, auth.ActionTaskList, "", "", "")
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/transfer/tasks/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusBadRequest, "missing task id")
		return
	}
	taskID, err := url.PathUnescape(parts[0])
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid task id")
		return
	}
	rec, err := s.st.GetTransferTask(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("任务 %s 不存在", taskID))
		return
	}
	// Cross-user isolation: non-admin can ONLY access their own tasks
	if pc.Role != auth.RoleAdmin && rec.OSUID != pc.Identity.UID {
		writeError(w, http.StatusForbidden, "permission denied: 仅可查看或操作本人的导数任务")
		return
	}

	action := ""
	if len(parts) >= 2 {
		action = parts[1]
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.transferMgr.GetTaskInfo(*rec))

	case action == "logs" && r.Method == http.MethodGet:
		tail := 120
		if ts := r.URL.Query().Get("tail"); ts != "" {
			if n, err := strconv.Atoi(ts); err == nil && n > 0 {
				tail = n
			}
		}
		resp, err := s.transferMgr.ReadTaskLogs(*rec, tail)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case action == "cancel" && r.Method == http.MethodPost:
		err := s.transferMgr.CancelTask(taskID)
		res := "success"
		errMsg := ""
		if err != nil {
			res = "failed"
			errMsg = err.Error()
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "transfer.cancel", TargetCluster: rec.ClusterName, TargetTenant: rec.TenantName, TargetUser: rec.AccountUser,
			DetailJSON: fmt.Sprintf(`{"task_id":%q}`, taskID),
			Result:     res, ErrorMessage: errMsg,
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "canceling"})

	case action == "retry" && r.Method == http.MethodPost:
		saved, err := s.transferMgr.LoadSavedRequest(taskID)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var newTask *protocol.TransferTaskInfo
		if saved.TaskType == "load" && saved.Load != nil {
			if !auth.CanLoadInEnv(pc.Role, s.cfg.Env, s.cfg.Security.AllowOperatorLoadInProd) {
				writeError(w, http.StatusForbidden, fmt.Sprintf("当前环境 (%s) 禁止角色 %s 执行导入续导", s.cfg.Env, pc.Role))
				return
			}
			t, c, acc, pwd, err := s.resolveSessionCredential(pc, saved.Load.ClusterName, saved.Load.TenantName, saved.Load.AccountTarget, "")
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			sysUser, sysPwd, hasSys := s.resolveClusterSysCred(c)
			newTask, err = s.transferMgr.StartLoad(transfer.StartContext{
				OSUID: pc.Identity.UID, OSGID: pc.Identity.GID, OSUser: pc.Identity.Username, Role: pc.Role,
				Cluster: c, Tenant: t, Account: acc, Password: pwd,
				SysUser: sysUser, SysPassword: sysPwd, HasSysCred: hasSys, Retry: true,
			}, *saved.Load)
			pwd, sysPwd = "", ""
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		} else if saved.Dump != nil {
			t, c, acc, pwd, err := s.resolveSessionCredential(pc, saved.Dump.ClusterName, saved.Dump.TenantName, saved.Dump.AccountTarget, "")
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			sysUser, sysPwd, hasSys := s.resolveClusterSysCred(c)
			newTask, err = s.transferMgr.StartDump(transfer.StartContext{
				OSUID: pc.Identity.UID, OSGID: pc.Identity.GID, OSUser: pc.Identity.Username, Role: pc.Role,
				Cluster: c, Tenant: t, Account: acc, Password: pwd,
				SysUser: sysUser, SysPassword: sysPwd, HasSysCred: hasSys, Retry: true,
			}, *saved.Dump)
			pwd, sysPwd = "", ""
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		} else {
			writeError(w, http.StatusBadRequest, "原任务参数损坏，无法续导")
			return
		}
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "transfer.retry", TargetCluster: rec.ClusterName, TargetTenant: rec.TenantName, TargetUser: rec.AccountUser,
			DetailJSON: fmt.Sprintf(`{"orig_task_id":%q,"new_task_id":%q}`, taskID, newTask.ID),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, newTask)

	default:
		writeError(w, http.StatusMethodNotAllowed, "unsupported task action")
	}
}

func (s *Server) handleTransferPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		pc, ok := s.requireRole(w, r, auth.ActionDump, "", "", "")
		if !ok {
			return
		}
		policy, err := transfer.ResolveTransferPolicy(s.cfg, s.st)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, policy.ToProtocolInfo(pc.Identity.Username))

	case http.MethodPut, http.MethodPatch, http.MethodPost:
		pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
		if !ok {
			return
		}
		if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "transfer.policy.update", "", "", ""); !ok {
			return
		}
		var req protocol.TransferPolicyUpdateReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "请求 JSON 无效")
			return
		}
		if err := transfer.ValidatePolicyUpdate(req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.st.SaveTransferPolicyOverride(req); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		policy, err := transfer.ResolveTransferPolicy(s.cfg, s.st)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		detail, _ := json.Marshal(req)
		_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
			OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
			Action: "transfer.policy.update", DetailJSON: string(detail), Result: "success",
		})
		writeJSON(w, http.StatusOK, policy.ToProtocolInfo(pc.Identity.Username))

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTransferPolicyReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc, ok := s.requireRole(w, r, auth.ActionConfigManage, "", "", "")
	if !ok {
		return
	}
	if _, ok := s.requireVaultPassphrase(w, r, pc, vaultGuardLocalAdmin, "", "transfer.policy.reset", "", "", ""); !ok {
		return
	}
	if err := s.st.ResetTransferPolicyOverride(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	policy, err := transfer.ResolveTransferPolicy(s.cfg, s.st)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID: pc.Identity.UID, OSUser: pc.Identity.Username, Role: string(pc.Role),
		Action: "transfer.policy.reset", DetailJSON: `{"reset_to":"config.yaml"}`, Result: "success",
	})
	writeJSON(w, http.StatusOK, policy.ToProtocolInfo(pc.Identity.Username))
}

package provision

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"obtool/internal/ob"
	"obtool/internal/ocp"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

// OCPProvisionAPI abstracts OCP 4.x calls required for standardized tenant creation.
type OCPProvisionAPI interface {
	CreateTenant(ctx context.Context, ocpClusterID int64, req ocp.CreateTenantReq) (*ocp.TaskInstance, error)
	WaitTask(ctx context.Context, taskID int64, pollInterval time.Duration) (*ocp.TaskInstance, error)
}

// ResumeTTL 限定建租户任务允许断点续跑的最大时间窗口。
const ResumeTTL = 8 * time.Hour

var nowFunc = time.Now

// SQLConn abstracts a database session into the newly provisioned tenant.
type SQLConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string) (*ob.QueryResult, error)
	Close() error
}

// SQLOpener opens a connection to a target tenant as admin.
type SQLOpener interface {
	OpenAdmin(ctx context.Context, cluster store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) (SQLConn, error)
}

type LiveSQLOpener struct{}

func (LiveSQLOpener) OpenAdmin(ctx context.Context, cluster store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) (SQLConn, error) {
	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        cluster.OBProxyHost,
		Port:        cluster.OBProxyPort,
		ClusterName: cluster.ClusterName,
		TenantName:  tenantName,
		CompatMode:  compatMode,
		Username:    adminUser,
		Password:    adminPwd,
	})
	if err != nil {
		return nil, err
	}
	return &sessionSQLConn{sess: sess}, nil
}

type sessionSQLConn struct {
	sess ob.Session
}

func (s *sessionSQLConn) ExecContext(ctx context.Context, query string, _ ...any) (sql.Result, error) {
	n, err := s.sess.Exec(ctx, query)
	return sessionSQLResult(n), err
}

func (s *sessionSQLConn) QueryContext(ctx context.Context, query string) (*ob.QueryResult, error) {
	return s.sess.Query(ctx, query)
}

func (s *sessionSQLConn) Close() error {
	return s.sess.Close()
}

type sessionSQLResult int64

func (r sessionSQLResult) LastInsertId() (int64, error) { return 0, nil }
func (r sessionSQLResult) RowsAffected() (int64, error) { return int64(r), nil }

type ExecuteInput struct {
	Store          *store.Store
	Vault          *vault.Vault
	OCPClient      OCPProvisionAPI
	OCPQueryClient *ocp.Client
	SQLOpener      SQLOpener
	Cluster        store.ClusterRecord
	Zones          []string
	Request        protocol.ProvisionReq
	OSUID          uint32
	OSUser         string
	Env            string
	PollInterval   time.Duration
	RouteWaitStep  time.Duration
	RouteRetries   int
}

func newJobID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("prov-%s-%s", time.Now().Format("20060102150405"), hex.EncodeToString(b[:4]))
}

// Execute runs the full 2-phase tenant provisioning workflow with immediate admin credential persistence.
func Execute(ctx context.Context, in ExecuteInput) (*protocol.ProvisionExecResp, error) {
	if in.SQLOpener == nil {
		in.SQLOpener = LiveSQLOpener{}
	}
	if in.PollInterval <= 0 {
		in.PollInterval = 2 * time.Second
	}
	if in.RouteWaitStep <= 0 {
		in.RouteWaitStep = 1 * time.Second
	}
	if in.RouteRetries <= 0 {
		in.RouteRetries = 8
	}

	plan, err := BuildPlan(in.Store, in.Cluster, in.Zones, in.Request)
	if err != nil {
		return nil, err
	}

	existing, _, err := in.Store.GetTenantByKey(in.Cluster.ClusterName, plan.TenantName)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, fmt.Errorf("租户 %s 已登记，请先通过 obx tenant reconcile 核对台账", tenantref.Format(in.Cluster.ClusterName, plan.TenantName))
	}

	// Pre-resolve all passwords BEFORE calling OCP so missing vault_preset fails fast without creating a tenant!
	pwds, err := resolvePlannedPasswords(in.Store, in.Vault, plan, in.Request, in.Env)
	if err != nil {
		return nil, err
	}
	defer wipePasswordMap(pwds)

	planBytes, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}

	jobID := newJobID()
	steps := buildInitialSteps(plan)
	stepsBytes, _ := json.Marshal(steps)

	if err := in.Store.CreateProvisionJob(store.ProvisionJobRecord{
		ID:           jobID,
		OSUID:        in.OSUID,
		OSUser:       in.OSUser,
		ClusterName:  in.Cluster.ClusterName,
		TenantName:   plan.TenantName,
		SystemAlias:  plan.SystemAlias,
		CompatMode:   plan.CompatMode,
		WorkloadType: plan.WorkloadType,
		Stage:        "ocp_creating",
		PlanJSON:     string(planBytes),
		StepsJSON:    string(stepsBytes),
	}); err != nil {
		return nil, fmt.Errorf("create provision job: %w", err)
	}

	// --- Phase 1: Create tenant via OCP 4.x API ---
	ocpStart := time.Now()
	adminAcc := findPlannedAdmin(plan)
	adminPwd := pwds[adminAcc.Username]

	ocpZones := make([]ocp.CreateTenantZoneParam, 0, len(plan.Zones))
	for _, z := range plan.Zones {
		ocpZones = append(ocpZones, ocp.CreateTenantZoneParam{
			Name:        z,
			ReplicaType: "FULL",
			ResourcePool: ocp.CreateTenantResourcePool{
				UnitSpecName: plan.UnitSpecName,
				UnitCount:    1,
			},
		})
	}
	ocpReq := ocp.CreateTenantReq{
		Name:         plan.TenantName,
		Mode:         strings.ToUpper(plan.CompatMode),
		Charset:      plan.Charset,
		Collation:    plan.Collation,
		PrimaryZone:  plan.PrimaryZone,
		Whitelist:    plan.Whitelist,
		RootPassword: adminPwd,
		LoadType:     plan.OCPLoadType, // omitted when empty (OB < 4.3)
		Description:  plan.SystemAlias,
		Zones:        ocpZones,
	}

	task, err := in.OCPClient.CreateTenant(ctx, in.Cluster.OCPClusterID, ocpReq)
	if err != nil {
		markStep(steps, "ocp:create", "failed", err.Error())
		_ = saveJobState(in.Store, jobID, 0, "failed", steps, err.Error())
		return nil, fmt.Errorf("OCP 创建租户请求失败: %w", err)
	}
	_ = saveJobState(in.Store, jobID, task.ID, "ocp_creating", steps, "")

	if _, err := in.OCPClient.WaitTask(ctx, task.ID, in.PollInterval); err != nil {
		markStep(steps, "ocp:create", "failed", err.Error())
		_ = saveJobState(in.Store, jobID, task.ID, "failed", steps, err.Error())
		return nil, err
	}
	ocpDur := time.Since(ocpStart).Round(time.Millisecond).String()
	markStep(steps, "ocp:create", "success", fmt.Sprintf("OCP task #%d completed (%s)", task.ID, ocpDur))

	identity := ocp.TenantItem{}
	if in.OCPQueryClient != nil {
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		tenants, err := in.OCPQueryClient.ListClusterTenantsAllStates(lookupCtx, in.Cluster.OCPClusterID)
		cancel()
		if err == nil {
			for _, item := range tenants {
				if item.Name == plan.TenantName && !item.IsInRecycleBin() && (ob.DiscoveredTenant{Status: item.Status}).MissingReason() == "" {
					identity = item
					break
				}
			}
		}
	}

	// Immediately persist tenant & admin credentials into SQLite Vault so admin password is NEVER lost
	tid, err := persistTenantAndAdmin(in.Store, in.Vault, in.Cluster, plan, adminAcc.Username, adminPwd, identity)
	if err != nil {
		_ = saveJobState(in.Store, jobID, task.ID, "failed", steps, err.Error())
		return nil, fmt.Errorf("持久化租户与管理员凭证失败: %w", err)
	}
	_ = saveJobState(in.Store, jobID, task.ID, "ocp_ready", steps, "")

	// --- Phase 2: Idempotent In-Tenant Initialization ---
	initStart := time.Now()
	initErr := runInitSteps(ctx, in.Store, in.Vault, in.SQLOpener, in.Cluster, tid, jobID, task.ID, plan, steps, pwds, in.RouteRetries, in.RouteWaitStep, false)
	initDur := time.Since(initStart).Round(time.Millisecond).String()

	jobRec, _ := in.Store.GetProvisionJob(jobID)
	jobInfo := toJobInfo(jobRec, plan, steps)

	if initErr != nil {
		return &protocol.ProvisionExecResp{
			Job:          jobInfo,
			OCPDuration:  ocpDur,
			InitDuration: initDur,
		}, initErr
	}

	handoff, _ := RenderHandoff(in.Store, in.Vault, jobRec, true, in.Env)
	return &protocol.ProvisionExecResp{
		Job:          jobInfo,
		OCPDuration:  ocpDur,
		InitDuration: initDur,
		Handoff:      handoff,
	}, nil
}

// Resume idempotently continues Phase 2 initialization for an existing unfinished provision_job.
// It NEVER touches externally created production tenants.
func Resume(ctx context.Context, st *store.Store, v *vault.Vault, opener SQLOpener, jobID, env string, routeRetries int, routeWait time.Duration) (*protocol.ProvisionExecResp, error) {
	if opener == nil {
		opener = LiveSQLOpener{}
	}
	if routeRetries <= 0 {
		routeRetries = 6
	}
	if routeWait <= 0 {
		routeWait = 1 * time.Second
	}

	rec, err := st.GetProvisionJob(jobID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("未找到建租户任务 %q（仅允许续跑由 obx 创建的未完成任务）", jobID)
	}

	var plan protocol.ProvisionPlanResp
	if err := json.Unmarshal([]byte(rec.PlanJSON), &plan); err != nil {
		return nil, fmt.Errorf("解析任务计划失败: %w", err)
	}
	var steps []protocol.ProvisionStepStatus
	_ = json.Unmarshal([]byte(rec.StepsJSON), &steps)
	if len(steps) == 0 {
		steps = buildInitialSteps(&plan)
	}

	if ok, reason := EvaluateResumeEligibility(rec, steps, nowFunc()); !ok {
		return nil, fmt.Errorf("任务 %s 不可续跑: %s", jobID, reason)
	}

	cluster, err := st.GetClusterByName(rec.ClusterName)
	if err != nil || cluster == nil {
		return nil, fmt.Errorf("集群 %q 不存在", rec.ClusterName)
	}
	tenant, _, err := st.GetTenantByKey(rec.ClusterName, rec.TenantName)
	if err != nil || tenant == nil {
		return nil, fmt.Errorf("本地租户 %s 记录缺失，无法安全续跑", tenantref.Format(rec.ClusterName, rec.TenantName))
	}

	adminAcc := findPlannedAdmin(&plan)
	accRec, err := st.GetAccount(tenant.ID, adminAcc.Username)
	if err != nil || accRec == nil || len(accRec.PwdCiphertext) == 0 {
		return nil, fmt.Errorf("租户 %s 管理员凭证未入库，无法续跑", tenantref.Format(rec.ClusterName, rec.TenantName))
	}
	adminPT, err := v.Decrypt(accRec.PwdCiphertext, accRec.PwdNonce, vault.AccountAAD(rec.ClusterName, rec.TenantName, adminAcc.Username))
	if err != nil {
		return nil, fmt.Errorf("解密管理员凭证失败: %w", err)
	}
	adminPwd := string(adminPT)
	vault.ZeroBytes(adminPT)

	// Re-resolve passwords for accounts not yet saved in Vault
	pwds := map[string]string{adminAcc.Username: adminPwd}
	defer wipePasswordMap(pwds)
	for _, pa := range plan.Accounts {
		if pa.RoleType == "admin" {
			continue
		}
		existing, _ := st.GetAccount(tenant.ID, pa.Username)
		if existing != nil && existing.CredentialStatus == "managed" && len(existing.PwdCiphertext) > 0 {
			pt, derr := v.Decrypt(existing.PwdCiphertext, existing.PwdNonce, vault.AccountAAD(rec.ClusterName, rec.TenantName, pa.Username))
			if derr == nil {
				pwds[pa.Username] = string(pt)
				vault.ZeroBytes(pt)
				continue
			}
		}
		pwd, perr := resolveSingleAccountPassword(st, v, pa, "", env)
		if perr != nil {
			return nil, perr
		}
		pwds[pa.Username] = pwd
	}

	initStart := time.Now()
	initErr := runInitSteps(ctx, st, v, opener, *cluster, tenant.ID, jobID, rec.OCPTaskID, &plan, steps, pwds, routeRetries, routeWait, true)
	initDur := time.Since(initStart).Round(time.Millisecond).String()

	updatedRec, _ := st.GetProvisionJob(jobID)
	jobInfo := toJobInfo(updatedRec, &plan, steps)
	if initErr != nil {
		return &protocol.ProvisionExecResp{
			Job:          jobInfo,
			InitDuration: initDur,
		}, initErr
	}

	handoff, _ := RenderHandoff(st, v, updatedRec, true, env)
	return &protocol.ProvisionExecResp{
		Job:          jobInfo,
		InitDuration: initDur,
		Handoff:      handoff,
	}, nil
}

func runInitSteps(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	opener SQLOpener,
	cluster store.ClusterRecord,
	tenantID int64,
	jobID string,
	ocpTaskID int64,
	plan *protocol.ProvisionPlanResp,
	steps []protocol.ProvisionStepStatus,
	pwds map[string]string,
	routeRetries int,
	routeWait time.Duration,
	precheckBeforeWrite bool,
) error {
	_ = saveJobState(st, jobID, ocpTaskID, "initializing", steps, "")
	adminAcc := findPlannedAdmin(plan)
	adminPwd := pwds[adminAcc.Username]

	// 1. Wait for OBProxy route to become reachable
	var conn SQLConn
	var lastErr error
	for attempt := 0; attempt < routeRetries; attempt++ {
		conn, lastErr = opener.OpenAdmin(ctx, cluster, plan.TenantName, plan.CompatMode, adminAcc.Username, adminPwd)
		if lastErr == nil {
			break
		}
		kind := ob.ClassifyConnError(lastErr)
		if ob.IsCooldownError(lastErr) || kind == ob.ErrKindAuth || kind == ob.ErrKindLocked {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(routeWait):
		}
	}
	if lastErr != nil {
		markStep(steps, "route:ping", "failed", lastErr.Error())
		_ = saveJobState(st, jobID, ocpTaskID, "failed", steps, "OBProxy 路由探活失败: "+lastErr.Error())
		return fmt.Errorf("租户已创建但 OBProxy 路由探活失败（可通过 obx tenant resume %s 续跑）: %w", jobID, lastErr)
	}
	defer conn.Close()
	markStep(steps, "route:ping", "success", fmt.Sprintf("%s:%d", cluster.OBProxyHost, cluster.OBProxyPort))

	if precheckBeforeWrite {
		if perr := preflightCheckBeforeResume(ctx, conn, plan, steps); perr != nil {
			_ = saveJobState(st, jobID, ocpTaskID, "failed", steps, perr.Error())
			return perr
		}
	}

	roleTpls, _ := st.ListRoleTemplates()
	roleMap := make(map[string]protocol.RoleTemplateInfo, len(roleTpls))
	for _, rt := range roleTpls {
		roleMap[rt.RoleKey] = rt
	}

	var firstErr error
	recordFail := func(stepKey string, err error) {
		markStep(steps, stepKey, "failed", err.Error())
		if firstErr == nil {
			firstErr = fmt.Errorf("步骤 %s 失败: %w", stepKey, err)
		}
	}

	// 2. Create Business Databases (MySQL)
	if plan.CompatMode == "mysql" {
		for _, dbName := range plan.BizDatabases {
			key := "db:" + dbName
			if isStepDone(steps, key) {
				continue
			}
			q := buildCreateDatabaseSQL(dbName, plan.Charset, plan.Collation)
			if _, err := conn.ExecContext(ctx, q); err != nil {
				recordFail(key, err)
				continue
			}
			markStep(steps, key, "success", "created")
		}
	}

	// 3. Create Business & Ops Accounts idempotently and persist each to Vault immediately
	bizIdx := 0
	for _, pa := range plan.Accounts {
		if pa.RoleType == "admin" {
			continue
		}
		key := fmt.Sprintf("acc:%s:%s", pa.RoleType, pa.Username)
		if isStepDone(steps, key) {
			if pa.RoleType == "biz" {
				bizIdx++
			}
			continue
		}
		pwd := pwds[pa.Username]
		var stmts []string
		if pa.RoleType == "biz" {
			stmts = buildLiveBizAccountSQL(plan.CompatMode, pa.Username, pwd, pa.BoundDatabases)
		} else {
			rt := roleMap[pa.RoleType]
			stmts = buildLiveRoleAccountSQL(plan.CompatMode, pa.Username, pwd, plan.BizDatabases, rt)
		}

		accFailed := false
		for _, q := range stmts {
			if _, err := conn.ExecContext(ctx, q); err != nil {
				// Idempotent tolerance when user already exists on Oracle resume
				if isAlreadyExistsErr(err) {
					continue
				}
				recordFail(key, err)
				accFailed = true
				break
			}
		}
		if accFailed {
			continue
		}

		// Encrypt and persist account into Vault immediately
		aad := vault.AccountAAD(cluster.ClusterName, plan.TenantName, pa.Username)
		ct, nonce, err := v.Encrypt([]byte(pwd), aad)
		if err != nil {
			recordFail(key, err)
			continue
		}
		isDef := pa.RoleType == "readonly" || (pa.RoleType == "biz" && bizIdx == 0)
		now := time.Now()
		if _, err := st.UpsertTenantAccount(store.AccountRecord{
			ExpectedTenantName: plan.TenantName,
			TenantID:           tenantID,
			RoleType:           pa.RoleType,
			Username:           pa.Username,
			IsDefault:          isDef,
			CredentialStatus:   "managed",
			PwdCiphertext:      ct,
			PwdNonce:           nonce,
			LastVerifiedAt:     &now,
		}); err != nil {
			recordFail(key, err)
			continue
		}
		if pa.RoleType == "biz" {
			bizIdx++
		}
		markStep(steps, key, "success", "created & vaulted")
		_ = saveJobState(st, jobID, ocpTaskID, "initializing", steps, "")
	}

	// 4. Apply Tenant Parameters (non-blocking: failures are recorded as warnings)
	for _, p := range plan.TenantParams {
		key := "param:" + p.ParamName
		if isStepDone(steps, key) {
			continue
		}
		q := strings.TrimSuffix(buildParamFixSQL(plan.CompatMode, "tenant_param", p.ParamName, p.ParamValue), ";")
		if _, err := conn.ExecContext(ctx, q); err != nil {
			markStep(steps, key, "warning", err.Error())
			continue
		}
		markStep(steps, key, "success", p.ParamValue)
	}

	// 5. Apply Global Variables (non-blocking: failures are recorded as warnings)
	for _, gv := range plan.GlobalVars {
		key := "var:" + gv.ParamName
		if isStepDone(steps, key) {
			continue
		}
		q := strings.TrimSuffix(buildParamFixSQL(plan.CompatMode, "global_var", gv.ParamName, gv.ParamValue), ";")
		if _, err := conn.ExecContext(ctx, q); err != nil {
			markStep(steps, key, "warning", err.Error())
			continue
		}
		markStep(steps, key, "success", gv.ParamValue)
	}

	if firstErr != nil {
		_ = saveJobState(st, jobID, ocpTaskID, "failed", steps, firstErr.Error())
		return fmt.Errorf("租户内初始化存在失败项（已创建对象与管理员密码均已安全落库，可执行 obx tenant resume %s 断点续跑）: %w", jobID, firstErr)
	}

	warnSummary := formatStepWarningSummary(steps)
	_ = saveJobState(st, jobID, ocpTaskID, "completed", steps, warnSummary)
	return nil
}

func formatStepWarningSummary(steps []protocol.ProvisionStepStatus) string {
	warnCount := 0
	for _, s := range steps {
		if s.Status == "warning" {
			warnCount++
		}
	}
	if warnCount == 0 {
		return ""
	}
	return fmt.Sprintf("基线参数/全局变量存在 %d 项未生效（不影响租户交付，请通过 obx baseline diff/fix 巡检修复）", warnCount)
}

func persistTenantAndAdmin(st *store.Store, v *vault.Vault, cluster store.ClusterRecord, plan *protocol.ProvisionPlanResp, adminUser, adminPwd string, identity ocp.TenantItem) (int64, error) {
	tid, err := st.CreateTenant(store.TenantRecord{
		ClusterID:     cluster.ID,
		TenantName:    plan.TenantName,
		OBTenantID:    identity.OBTenantID,
		OCPTenantID:   identity.ID,
		CompatMode:    plan.CompatMode,
		WorkloadType:  plan.WorkloadType,
		Alias:         plan.SystemAlias,
		Tags:          plan.WorkloadType,
		Status:        "active",
		OnboardSource: "provisioned",
	})
	if err != nil {
		return 0, err
	}
	aad := vault.AccountAAD(cluster.ClusterName, plan.TenantName, adminUser)
	ct, nonce, err := v.Encrypt([]byte(adminPwd), aad)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	if _, err := st.UpsertTenantAccount(store.AccountRecord{
		ExpectedTenantName: plan.TenantName,
		TenantID:           tid,
		RoleType:           "admin",
		Username:           adminUser,
		IsDefault:          true,
		CredentialStatus:   "managed",
		PwdCiphertext:      ct,
		PwdNonce:           nonce,
		LastVerifiedAt:     &now,
	}); err != nil {
		return 0, err
	}
	return tid, nil
}

func resolvePlannedPasswords(st *store.Store, v *vault.Vault, plan *protocol.ProvisionPlanResp, req protocol.ProvisionReq, env string) (map[string]string, error) {
	manualByRole := make(map[string]string)
	if req.AdminManualPwd != "" {
		manualByRole["admin"] = req.AdminManualPwd
	}
	for _, ov := range req.RoleOverrides {
		if ov.ManualPassword != "" {
			manualByRole[ov.RoleKey] = ov.ManualPassword
		}
	}
	manualByBizUser := make(map[string]string)
	for _, bu := range req.BizUsers {
		u := strings.TrimSpace(bu.Username)
		if plan.CompatMode == "oracle" {
			u = strings.ToUpper(u)
		}
		if bu.ManualPassword != "" {
			manualByBizUser[u] = bu.ManualPassword
		}
	}

	out := make(map[string]string, len(plan.Accounts))
	for _, pa := range plan.Accounts {
		manual := ""
		if pa.RoleType == "biz" {
			manual = manualByBizUser[pa.Username]
		} else {
			manual = manualByRole[pa.RoleType]
		}
		pwd, err := resolveSingleAccountPassword(st, v, pa, manual, env)
		if err != nil {
			wipePasswordMap(out)
			return nil, err
		}
		out[pa.Username] = pwd
	}
	return out, nil
}

func resolveSingleAccountPassword(st *store.Store, v *vault.Vault, pa protocol.ProvisionPlannedAccount, manual, env string) (string, error) {
	switch pa.PasswordStrategy {
	case "vault_preset":
		if strings.TrimSpace(pa.PasswordPreset) == "" {
			return "", fmt.Errorf("账号 %s (%s) 使用 vault_preset 策略但未指定预设名", pa.Username, pa.RoleType)
		}
		ct, nonce, found, err := st.GetSecretPreset(pa.PasswordPreset)
		if err != nil {
			return "", fmt.Errorf("读取预存密码 %q 失败: %w", pa.PasswordPreset, err)
		}
		if !found || len(ct) == 0 {
			return "", fmt.Errorf("未找到预存密码 %q（请先通过 obx secret preset set %s 录入）", pa.PasswordPreset, pa.PasswordPreset)
		}
		pt, err := v.Decrypt(ct, nonce, vault.PresetAAD(pa.PasswordPreset))
		if err != nil {
			return "", fmt.Errorf("解密预存密码 %q 失败: %w", pa.PasswordPreset, err)
		}
		pwd := string(pt)
		vault.ZeroBytes(pt)
		return pwd, nil
	case "same_as_username":
		if env == "prod" {
			return "", fmt.Errorf("生产环境禁止业务账号 %s 使用同名密码策略", pa.Username)
		}
		return strings.ToLower(pa.Username), nil
	case "prompt":
		if manual == "" {
			return "", fmt.Errorf("账号 %s (%s) 为手动输入密码策略，但未提供密码", pa.Username, pa.RoleType)
		}
		return manual, nil
	default: // "random"
		return GenerateStrongPassword(18)
	}
}

func buildLiveBizAccountSQL(compatMode, username, password string, boundDBs []string) []string {
	var stmts []string
	if compatMode == "mysql" {
		stmts = append(stmts, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s'", username, escapeSQLQuote(password)))
		for _, dbName := range boundDBs {
			stmts = append(stmts, fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%'", dbName, username))
		}
		stmts = append(stmts, fmt.Sprintf("GRANT SELECT ON *.* TO '%s'@'%%'", username))
	} else {
		stmts = append(stmts, fmt.Sprintf(`CREATE USER "%s" IDENTIFIED BY "%s"`, username, strings.ReplaceAll(password, `"`, `""`)))
		stmts = append(stmts, buildOracleBizGrantStatements(username, false)...)
	}
	return stmts
}

func buildLiveRoleAccountSQL(compatMode, username, password string, bizDBs []string, rt protocol.RoleTemplateInfo) []string {
	var stmts []string
	if compatMode == "mysql" {
		stmts = append(stmts, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s'", username, escapeSQLQuote(password)))
		if len(rt.MySQLSpec.GlobalPrivileges) > 0 {
			stmts = append(stmts, fmt.Sprintf("GRANT %s ON *.* TO '%s'@'%%'", strings.Join(rt.MySQLSpec.GlobalPrivileges, ", "), username))
		}
		if len(rt.MySQLSpec.DBPrivileges) > 0 {
			privs := strings.Join(rt.MySQLSpec.DBPrivileges, ", ")
			for _, db := range bizDBs {
				stmts = append(stmts, fmt.Sprintf("GRANT %s ON `%s`.* TO '%s'@'%%'", privs, db, username))
			}
		}
		for _, eg := range rt.MySQLSpec.ExtraGrants {
			stmts = append(stmts, strings.TrimSuffix(strings.TrimSpace(strings.ReplaceAll(eg, "{user}", username)), ";"))
		}
	} else {
		stmts = append(stmts, fmt.Sprintf(`CREATE USER "%s" IDENTIFIED BY "%s"`, username, strings.ReplaceAll(password, `"`, `""`)))
		stmts = append(stmts, buildOracleRoleGrantStatements(username, rt.OracleSpec, false)...)
	}
	return stmts
}

func buildInitialSteps(plan *protocol.ProvisionPlanResp) []protocol.ProvisionStepStatus {
	steps := []protocol.ProvisionStepStatus{
		{StepKey: "ocp:create", Category: "ocp", Target: plan.ClusterName + "/" + plan.TenantName, Status: "pending"},
		{StepKey: "route:ping", Category: "route", Target: plan.TenantName, Status: "pending"},
	}
	if plan.CompatMode == "mysql" {
		for _, dbName := range plan.BizDatabases {
			steps = append(steps, protocol.ProvisionStepStatus{
				StepKey: "db:" + dbName, Category: "database", Target: dbName, Status: "pending",
			})
		}
	}
	for _, pa := range plan.Accounts {
		if pa.RoleType == "admin" {
			continue
		}
		cat := "ops_user"
		if pa.RoleType == "biz" {
			cat = "biz_user"
		}
		steps = append(steps, protocol.ProvisionStepStatus{
			StepKey: fmt.Sprintf("acc:%s:%s", pa.RoleType, pa.Username), Category: cat, Target: pa.Username, Status: "pending",
		})
	}
	for _, p := range plan.TenantParams {
		steps = append(steps, protocol.ProvisionStepStatus{
			StepKey: "param:" + p.ParamName, Category: "tenant_param", Target: p.ParamName, Status: "pending",
		})
	}
	for _, gv := range plan.GlobalVars {
		steps = append(steps, protocol.ProvisionStepStatus{
			StepKey: "var:" + gv.ParamName, Category: "global_var", Target: gv.ParamName, Status: "pending",
		})
	}
	return steps
}

func markStep(steps []protocol.ProvisionStepStatus, key, status, detail string) {
	for i := range steps {
		if steps[i].StepKey == key {
			steps[i].Status = status
			steps[i].Detail = detail
			return
		}
	}
}

func isStepDone(steps []protocol.ProvisionStepStatus, key string) bool {
	for _, s := range steps {
		if s.StepKey == key && (s.Status == "success" || s.Status == "skipped") {
			return true
		}
	}
	return false
}

func saveJobState(st *store.Store, jobID string, ocpTaskID int64, stage string, steps []protocol.ProvisionStepStatus, errMsg string) error {
	b, _ := json.Marshal(steps)
	return st.UpdateProvisionJob(jobID, ocpTaskID, stage, string(b), errMsg)
}

func findPlannedAdmin(plan *protocol.ProvisionPlanResp) protocol.ProvisionPlannedAccount {
	for _, a := range plan.Accounts {
		if a.RoleType == "admin" {
			return a
		}
	}
	if plan.CompatMode == "oracle" {
		return protocol.ProvisionPlannedAccount{RoleType: "admin", Username: "SYS"}
	}
	return protocol.ProvisionPlannedAccount{RoleType: "admin", Username: "root"}
}

func toJobInfo(rec *store.ProvisionJobRecord, plan *protocol.ProvisionPlanResp, steps []protocol.ProvisionStepStatus) protocol.ProvisionJobInfo {
	if rec == nil {
		return protocol.ProvisionJobInfo{}
	}
	if plan == nil && rec.PlanJSON != "" {
		var p protocol.ProvisionPlanResp
		if json.Unmarshal([]byte(rec.PlanJSON), &p) == nil {
			plan = &p
		}
	}
	if len(steps) == 0 && rec.StepsJSON != "" {
		_ = json.Unmarshal([]byte(rec.StepsJSON), &steps)
	}
	canResume, blockReason := EvaluateResumeEligibility(rec, steps, nowFunc())
	return protocol.ProvisionJobInfo{
		ID:                rec.ID,
		OSUser:            rec.OSUser,
		ClusterName:       rec.ClusterName,
		TenantName:        rec.TenantName,
		SystemAlias:       rec.SystemAlias,
		CompatMode:        rec.CompatMode,
		WorkloadType:      rec.WorkloadType,
		OCPTaskID:         rec.OCPTaskID,
		Stage:             rec.Stage,
		CanResume:         canResume,
		ResumeBlockReason: blockReason,
		Plan:              plan,
		Steps:             steps,
		ErrorMessage:      rec.ErrorMessage,
		CreatedAt:         rec.CreatedAt,
		UpdatedAt:         rec.UpdatedAt,
	}
}

// EvaluateResumeEligibility 判断部署任务是否允许续跑并返回阻断原因。
func EvaluateResumeEligibility(rec *store.ProvisionJobRecord, steps []protocol.ProvisionStepStatus, now time.Time) (bool, string) {
	if rec == nil {
		return false, "任务不存在"
	}
	if len(steps) == 0 && rec.StepsJSON != "" {
		_ = json.Unmarshal([]byte(rec.StepsJSON), &steps)
	}
	switch rec.Stage {
	case "completed":
		return false, "任务已完成"
	case "abandoned":
		return false, "任务已标记人工接管/作废，禁止续跑"
	}
	if !isStepDone(steps, "ocp:create") {
		return false, fmt.Sprintf("阶段 1 租户未创建成功（OCP 任务 #%d），请核查 OCP 后重新发起新建", rec.OCPTaskID)
	}
	if !rec.CreatedAt.IsZero() && now.Sub(rec.CreatedAt) > ResumeTTL {
		return false, "已超过 8 小时可续跑窗口，请核实后标记关单或转老租户纳管"
	}
	return true, ""
}

// preflightCheckBeforeResume 在阶段 2 续跑前探测远端 OB 现状，发现外部已建表或已建目标账号时硬阻断。
func preflightCheckBeforeResume(ctx context.Context, conn SQLConn, plan *protocol.ProvisionPlanResp, steps []protocol.ProvisionStepStatus) error {
	var conflicts []string
	isOracle := strings.EqualFold(plan.CompatMode, "oracle")

	if isOracle {
		var bizOwners []string
		for _, pa := range plan.Accounts {
			if pa.RoleType == "biz" && pa.Username != "" {
				bizOwners = append(bizOwners, "'"+escapeSQLQuote(strings.ToUpper(pa.Username))+"'")
			}
		}
		if len(bizOwners) > 0 {
			q := fmt.Sprintf("SELECT OWNER, TABLE_NAME FROM DBA_TABLES WHERE OWNER IN (%s) AND ROWNUM <= 10", strings.Join(bizOwners, ","))
			res, err := conn.QueryContext(ctx, q)
			if err != nil {
				return fmt.Errorf("续跑前远端现状预检失败（为防误伤已投产租户已中止）: %w", err)
			}
			for _, row := range res.Rows {
				if len(row) >= 2 {
					conflicts = append(conflicts, fmt.Sprintf("已存在业务表: %s.%s", row[0].String(), row[1].String()))
				}
			}
		}
	} else if len(plan.BizDatabases) > 0 {
		var dbLiterals []string
		for _, db := range plan.BizDatabases {
			if db != "" {
				dbLiterals = append(dbLiterals, "'"+escapeSQLQuote(db)+"'")
			}
		}
		if len(dbLiterals) > 0 {
			q := fmt.Sprintf("SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema IN (%s) AND table_type IN ('BASE TABLE', 'VIEW') LIMIT 10", strings.Join(dbLiterals, ","))
			res, err := conn.QueryContext(ctx, q)
			if err != nil {
				return fmt.Errorf("续跑前远端现状预检失败（为防误伤已投产租户已中止）: %w", err)
			}
			for _, row := range res.Rows {
				if len(row) >= 2 {
					conflicts = append(conflicts, fmt.Sprintf("已存在业务表: %s.%s", row[0].String(), row[1].String()))
				}
			}
		}
	}

	pendingUsers := make(map[string]string) // normalized -> display
	for _, pa := range plan.Accounts {
		if pa.RoleType == "admin" {
			continue
		}
		key := fmt.Sprintf("acc:%s:%s", pa.RoleType, pa.Username)
		if isStepDone(steps, key) {
			continue
		}
		if isOracle {
			pendingUsers[strings.ToUpper(pa.Username)] = pa.Username
		} else {
			pendingUsers[pa.Username] = pa.Username
		}
	}
	if len(pendingUsers) > 0 {
		var q string
		if isOracle {
			q = "SELECT USERNAME FROM DBA_USERS"
		} else {
			q = "SELECT user FROM mysql.user"
		}
		res, err := conn.QueryContext(ctx, q)
		if err != nil {
			return fmt.Errorf("续跑前远端账号预检失败（为防覆盖外部已建账号已中止）: %w", err)
		}
		seen := make(map[string]bool)
		for _, row := range res.Rows {
			if len(row) == 0 {
				continue
			}
			u := row[0].String()
			norm := u
			if isOracle {
				norm = strings.ToUpper(u)
			}
			if orig, hit := pendingUsers[norm]; hit && !seen[norm] {
				seen[norm] = true
				conflicts = append(conflicts, fmt.Sprintf("待建账号已存在于远端 OB: %s", orig))
			}
		}
	}

	if len(conflicts) > 0 {
		return fmt.Errorf("续跑预检命中冲突，禁止继续执行（可能已被外部手工完成或已投产）：%s；请确认后标记关单 (obx tenant close-job) 并转「老租户纳管 + 基线巡检」收口", strings.Join(conflicts, "；"))
	}
	return nil
}

func isAlreadyExistsErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists") || strings.Contains(msg, "ora-01920")
}

func wipePasswordMap(m map[string]string) {
	for k := range m {
		m[k] = ""
		delete(m, k)
	}
}

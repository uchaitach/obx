package onboard

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"obtool/internal/ob"
	"obtool/internal/ocp"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

type Plan struct {
	Version     string       `yaml:"version"`
	GeneratedAt string       `yaml:"generated_at"`
	ClusterName string       `yaml:"cluster_name"`
	Tenants     []PlanTenant `yaml:"tenants"`
}

type PlanTenant struct {
	OBTenantID  int64         `yaml:"ob_tenant_id,omitempty"`
	OCPTenantID int64         `yaml:"ocp_tenant_id,omitempty"`
	TenantName  string        `yaml:"tenant_name"`
	CompatMode  string        `yaml:"compat_mode"`
	Alias       string        `yaml:"alias,omitempty"`
	Tags        string        `yaml:"tags,omitempty"`
	Action      string        `yaml:"action"` // onboard | skip
	Accounts    []PlanAccount `yaml:"accounts"`
}

type PlanAccount struct {
	RoleType  string `yaml:"role_type"`
	Username  string `yaml:"username"`
	IsDefault bool   `yaml:"is_default,omitempty"`
	Action    string `yaml:"action"` // probe | unmanaged | skip
	Hint      string `yaml:"hint,omitempty"`
}

// Prober abstracts live OB connectivity so onboarding logic is thoroughly unit-testable.
type Prober interface {
	Ping(ctx context.Context, cluster store.ClusterRecord, tenantName, compatMode, username, password string) error
	LockoutThreshold(ctx context.Context, cluster store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) int
	ListUsers(ctx context.Context, cluster store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) ([]ob.DiscoveredUser, error)
}

type LiveProber struct{}

func (LiveProber) Ping(ctx context.Context, c store.ClusterRecord, tenantName, compatMode, username, password string) error {
	return ob.PingCredential(ctx, c.OBProxyHost, c.OBProxyPort, username, tenantName, c.ClusterName, compatMode, password)
}

func (LiveProber) LockoutThreshold(ctx context.Context, c store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) int {
	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  tenantName,
		CompatMode:  compatMode,
		Username:    adminUser,
		Password:    adminPwd,
	})
	if err != nil {
		return 5
	}
	defer sess.Close()
	return ob.CheckLockoutThreshold(ctx, sess, compatMode)
}

func (LiveProber) ListUsers(ctx context.Context, c store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) ([]ob.DiscoveredUser, error) {
	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  tenantName,
		CompatMode:  compatMode,
		Username:    adminUser,
		Password:    adminPwd,
	})
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	return ob.ListUsersInTenant(ctx, sess, compatMode)
}

type sessionProber interface {
	InspectTenantWithAdmin(ctx context.Context, cluster store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) ([]ob.DiscoveredUser, int, error)
}

func (LiveProber) InspectTenantWithAdmin(ctx context.Context, c store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) ([]ob.DiscoveredUser, int, error) {
	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  tenantName,
		CompatMode:  compatMode,
		Username:    adminUser,
		Password:    adminPwd,
	})
	if err != nil {
		return nil, 5, err
	}
	defer sess.Close()
	users, uerr := ob.ListUsersInTenant(ctx, sess, compatMode)
	if uerr != nil {
		return nil, 5, uerr
	}
	th := ob.CheckLockoutThreshold(ctx, sess, compatMode)
	return users, th, nil
}

func inspectTenantWithAdmin(ctx context.Context, prober Prober, c store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) ([]ob.DiscoveredUser, int, error) {
	if sp, ok := prober.(sessionProber); ok {
		return sp.InspectTenantWithAdmin(ctx, c, tenantName, compatMode, adminUser, adminPwd)
	}
	users, err := prober.ListUsers(ctx, c, tenantName, compatMode, adminUser, adminPwd)
	if err != nil {
		return nil, 5, err
	}
	th := prober.LockoutThreshold(ctx, c, tenantName, compatMode, adminUser, adminPwd)
	return users, th, nil
}

// DiscoverClusterTenants discovers live user tenants for a cluster (OCP API first, sys SQL fallback).
func DiscoverClusterTenants(ctx context.Context, st *store.Store, v *vault.Vault, clusterName string) ([]ob.DiscoveredTenant, string, *store.ClusterRecord, error) {
	all, source, cluster, err := DiscoverClusterTenantsAllStates(ctx, st, v, clusterName)
	if err != nil {
		return nil, "", nil, err
	}
	return eligibleForOnboard(all, source, cluster), source, cluster, nil
}

func eligibleForOnboard(all []ob.DiscoveredTenant, source string, cluster *store.ClusterRecord) []ob.DiscoveredTenant {
	var out []ob.DiscoveredTenant
	for _, t := range all {
		if t.MissingReason() == "" && (t.Status == "" || t.Status == "NORMAL" ||
			(source == "sys" && ob.ParseMajorVersion(cluster.OBVersion) < 4)) {
			out = append(out, t)
		}
	}
	return out
}

func DiscoverClusterTenantsAllStates(ctx context.Context, st *store.Store, v *vault.Vault, clusterName string) ([]ob.DiscoveredTenant, string, *store.ClusterRecord, error) {
	cluster, err := st.GetClusterByName(clusterName)
	if err != nil {
		return nil, "", nil, err
	}
	if cluster == nil {
		return nil, "", nil, fmt.Errorf("cluster %q not found", clusterName)
	}

	if cluster.SourceType == "ocp" && cluster.OCPSourceID > 0 && cluster.OCPClusterID > 0 {
		src, err := st.GetOCPSourceByID(cluster.OCPSourceID)
		if err != nil {
			return nil, "", nil, err
		}
		if src == nil {
			return nil, "", nil, fmt.Errorf("OCP source id=%d for cluster %q not found", cluster.OCPSourceID, clusterName)
		}
		skBytes, err := v.Decrypt(src.SKCiphertext, src.SKNonce, vault.OCPSourceAAD(src.Name))
		if err != nil {
			return nil, "", nil, fmt.Errorf("decrypt OCP credentials: %w", err)
		}
		sk := string(skBytes)
		vault.ZeroBytes(skBytes)

		ocpCli := ocp.NewClient(src.Endpoint, ocp.AuthType(src.AuthType), src.AKOrUser, sk, src.InsecureTLS)
		sk = ""
		ocpTenants, err := ocpCli.ListClusterTenantsAllStates(ctx, cluster.OCPClusterID)
		if err != nil {
			return nil, "", nil, fmt.Errorf("list tenants from OCP for cluster %s: %w", cluster.ClusterName, err)
		}
		var out []ob.DiscoveredTenant
		for _, ot := range ocpTenants {
			out = append(out, ob.DiscoveredTenant{
				TenantName:   ot.Name,
				CompatMode:   ot.Mode,
				OBTenantID:   ot.OBTenantID,
				OCPTenantID:  ot.ID,
				Status:       ob.NormalizeTenantStatus(ot.Status),
				Locked:       ot.Locked,
				InRecycleBin: ot.IsInRecycleBin(),
			})
		}
		return out, "ocp", cluster, nil
	}

	if len(cluster.SysPwdCiphertext) == 0 {
		return nil, "", nil, fmt.Errorf("cluster %q has no sys tenant credentials stored", clusterName)
	}
	sysPwdBytes, err := v.Decrypt(cluster.SysPwdCiphertext, cluster.SysPwdNonce, vault.ClusterSysAAD(cluster.ClusterName, cluster.SysUser))
	if err != nil {
		return nil, "", nil, fmt.Errorf("decrypt sys pwd: %w", err)
	}
	sysPwd := string(sysPwdBytes)
	vault.ZeroBytes(sysPwdBytes)

	sysSess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        cluster.OBProxyHost,
		Port:        cluster.OBProxyPort,
		ClusterName: cluster.ClusterName,
		TenantName:  "sys",
		CompatMode:  "mysql",
		Username:    cluster.SysUser,
		Password:    sysPwd,
	})
	sysPwd = ""
	if err != nil {
		return nil, "", nil, fmt.Errorf("connect sys tenant of %s: %w", cluster.ClusterName, err)
	}
	defer sysSess.Close()

	obMajor := ob.ParseMajorVersion(cluster.OBVersion)
	out, err := ob.ListTenantsFromSysAllStates(ctx, sysSess, obMajor)
	if err != nil {
		return nil, "", nil, fmt.Errorf("list tenants from sys: %w", err)
	}
	return out, "sys", cluster, nil
}

// InspectClusterTenantCoverage compares live cluster tenants with local managed tenants and ignored list.
func InspectClusterTenantCoverage(ctx context.Context, st *store.Store, v *vault.Vault, clusterName string) (*protocol.ClusterTenantCoverageResp, error) {
	all, srcType, cluster, err := DiscoverClusterTenantsAllStates(ctx, st, v, clusterName)
	if err != nil {
		return nil, err
	}
	discovered := eligibleForOnboard(all, srcType, cluster)
	local, err := st.ListTenantIdentities(cluster.ID)
	if err != nil {
		return nil, err
	}
	items, _, warnings, err := PlanTenantReconcile(local, all, false)
	if err != nil {
		warnings = append(warnings, err.Error())
	}
	drift := make(map[string]bool)
	driftCount := 0
	for _, item := range items {
		if item.Action == "rename" || item.Action == "missing" || item.Action == "restore" {
			drift[item.TenantName] = true
			if item.NewName != "" {
				drift[item.NewName] = true
			}
			driftCount++
		}
	}
	existingTenants, err := st.ListTenantsWithAccounts(0)
	if err != nil {
		return nil, err
	}
	localMap := make(map[string]protocol.TenantSummary)
	for _, t := range existingTenants {
		if t.ClusterName == clusterName {
			localMap[t.TenantName] = t
		}
	}

	ignoredList, err := st.ListIgnoredAssets("tenant")
	if err != nil {
		return nil, err
	}
	ignoredMap := make(map[string]string)
	for _, ig := range ignoredList {
		if ig.ClusterName == clusterName {
			ignoredMap[ig.TenantName] = ig.Reason
		}
	}

	resp := &protocol.ClusterTenantCoverageResp{
		ClusterName:  clusterName,
		Source:       srcType,
		TotalRemote:  len(discovered),
		DriftCount:   driftCount,
		DriftWarning: strings.Join(warnings, " "),
	}
	for _, dt := range discovered {
		item := protocol.ClusterTenantGapItem{
			TenantName: dt.TenantName,
			CompatMode: dt.CompatMode,
			Status:     "unmanaged",
		}
		if reason, isIgnored := ignoredMap[dt.TenantName]; isIgnored {
			item.Status = "ignored"
			item.IgnoreReason = reason
			resp.IgnoredCount++
		} else if drift[dt.TenantName] {
			item.Status = "drift"
		} else if lt, ok := localMap[dt.TenantName]; ok {
			item.Status = "managed"
			item.AccountCount = len(lt.Accounts)
			for _, a := range lt.Accounts {
				if a.RoleType == "admin" && a.CredentialStatus == "managed" {
					item.HasAdmin = true
				}
				if a.RoleType == "readonly" && a.CredentialStatus == "managed" {
					item.HasReadonly = true
				}
				if a.CredentialStatus != "managed" {
					item.UnmanagedCount++
				}
			}
			resp.ManagedCount++
		} else {
			resp.UnmanagedCount++
		}
		resp.Items = append(resp.Items, item)
	}
	return resp, nil
}

type OnboardClusterInput struct {
	ClusterName         string
	TenantNames         []string // empty = all unmanaged non-ignored tenants
	AdminPasswords      []string
	ReadonlyPasswords   []string
	RolePools           map[string][]string
	TryUsernameAsBizPwd bool // only true in test env when requested
	MaxProbeAttempts    int
	Concurrency         int
}

// OnboardClusterTenants performs zero-file concurrent discovery + onboarding on a cluster.
// Tenants whose admin password cannot be verified are NOT written into the managed tenants table;
// they remain in Layer-2 unmanaged gap list so they never pollute `obx conn`.
func OnboardClusterTenants(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	in OnboardClusterInput,
) (*protocol.OnboardClusterResp, error) {
	defer wipePool(in.AdminPasswords)
	defer wipePool(in.ReadonlyPasswords)
	in.RolePools = normalizeRolePools(in.ReadonlyPasswords, in.RolePools)
	defer wipeRolePools(in.RolePools)

	discovered, _, cluster, err := DiscoverClusterTenants(ctx, st, v, in.ClusterName)
	if err != nil {
		return nil, err
	}
	if in.MaxProbeAttempts <= 0 {
		in.MaxProbeAttempts = 3
	}
	if in.Concurrency <= 0 {
		in.Concurrency = 8
	}
	if in.Concurrency > 16 {
		in.Concurrency = 16
	}

	existingTenants, err := st.ListTenantsWithAccounts(0)
	if err != nil {
		return nil, err
	}
	existingSet := make(map[string]bool)
	for _, t := range existingTenants {
		if t.ClusterName == in.ClusterName {
			existingSet[t.TenantName] = true
		}
	}
	ignoredList, err := st.ListIgnoredAssets("tenant")
	if err != nil {
		return nil, err
	}
	ignoredSet := make(map[string]bool)
	for _, ig := range ignoredList {
		if ig.ClusterName == in.ClusterName {
			ignoredSet[ig.TenantName] = true
		}
	}
	explicitSet := make(map[string]bool, len(in.TenantNames))
	for _, n := range in.TenantNames {
		if t := strings.TrimSpace(n); t != "" {
			explicitSet[t] = true
		}
	}

	var targets []ob.DiscoveredTenant
	for _, dt := range discovered {
		if len(explicitSet) > 0 {
			if explicitSet[dt.TenantName] {
				targets = append(targets, dt)
			}
			continue
		}
		if existingSet[dt.TenantName] || ignoredSet[dt.TenantName] {
			continue
		}
		targets = append(targets, dt)
	}

	resp := &protocol.OnboardClusterResp{
		ClusterName: in.ClusterName,
		Results:     make([]protocol.OnboardClusterTenantResult, len(targets)),
	}
	if len(targets) == 0 {
		return resp, nil
	}

	sem := make(chan struct{}, in.Concurrency)
	var wg sync.WaitGroup

	for i, dt := range targets {
		wg.Add(1)
		go func(idx int, target ob.DiscoveredTenant) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := onboardSingleTenant(ctx, st, v, prober, *cluster, target, OnboardClusterInput{
				ClusterName:         in.ClusterName,
				AdminPasswords:      in.AdminPasswords,
				RolePools:           cloneRolePools(in.RolePools),
				TryUsernameAsBizPwd: in.TryUsernameAsBizPwd,
				MaxProbeAttempts:    in.MaxProbeAttempts,
			})
			resp.Results[idx] = res
		}(i, dt)
	}
	wg.Wait()

	for _, r := range resp.Results {
		if r.Status == "onboarded" {
			resp.OnboardedTenants++
		} else {
			resp.UnmatchedTenants++
		}
		resp.ManagedAccounts += r.ManagedAccounts
		resp.UnmanagedAccounts += r.UnmanagedAccounts
	}
	return resp, nil
}

func onboardSingleTenant(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	cluster store.ClusterRecord,
	dt ob.DiscoveredTenant,
	in OnboardClusterInput,
) protocol.OnboardClusterTenantResult {
	adminUser := "root"
	if dt.CompatMode == "oracle" {
		adminUser = "SYS"
	}
	res := protocol.OnboardClusterTenantResult{
		TenantName: dt.TenantName,
		CompatMode: dt.CompatMode,
		AdminUser:  adminUser,
	}

	if len(in.AdminPasswords) == 0 {
		res.Status = "unmatched_admin"
		res.Message = "未提供管理员候选密码"
		return res
	}

	matchedAdminPwd, matched, probeErr := probeWithCap(ctx, prober, cluster, dt.TenantName, dt.CompatMode, adminUser, in.AdminPasswords, in.MaxProbeAttempts)
	if !matched {
		res.Status = "unmatched_admin"
		if probeErr != nil {
			res.Message = probeErr.Error()
		} else {
			res.Message = "管理员密码未匹配"
		}
		return res
	}

	tid, err := st.UpsertTenant(store.TenantRecord{
		ClusterID:     cluster.ID,
		TenantName:    dt.TenantName,
		OBTenantID:    dt.OBTenantID,
		OCPTenantID:   dt.OCPTenantID,
		CompatMode:    dt.CompatMode,
		Status:        "active",
		OnboardSource: "onboarded",
	})
	if err != nil {
		res.Status = "failed"
		res.Message = err.Error()
		return res
	}

	ct, nonce, err := v.Encrypt([]byte(matchedAdminPwd), vault.AccountAAD(cluster.ClusterName, dt.TenantName, adminUser))
	if err != nil {
		res.Status = "failed"
		res.Message = err.Error()
		return res
	}
	now := time.Now()
	if _, err := st.UpsertTenantAccount(store.AccountRecord{
		ExpectedTenantName: dt.TenantName,
		TenantID:           tid, RoleType: "admin", Username: adminUser,
		IsDefault: true, CredentialStatus: "managed", PwdCiphertext: ct, PwdNonce: nonce, LastVerifiedAt: &now,
	}); err != nil {
		res.Status = "failed"
		res.Message = err.Error()
		return res
	}
	res.ManagedAccounts++

	users, th, uerr := inspectTenantWithAdmin(ctx, prober, cluster, dt.TenantName, dt.CompatMode, adminUser, matchedAdminPwd)
	matchedAdminPwd = ""
	safeCap := computeSafeProbeCap(th, in.MaxProbeAttempts)
	rolePools := normalizeRolePools(in.ReadonlyPasswords, in.RolePools)
	defer wipeRolePools(rolePools)
	allowedAllOps := buildRoleFilterSet(nil)
	var stopMsg string
	skippedCooldown := 0
	if uerr == nil {
		for _, du := range users {
			accManaged, stopTenant, cdSkipped, accErr := saveOrProbeDiscoveredUser(ctx, st, v, prober, cluster, dt.TenantName, dt.CompatMode, tid, du, rolePools, allowedAllOps, in.TryUsernameAsBizPwd, safeCap)
			if cdSkipped {
				skippedCooldown++
			}
			if accErr == nil {
				if accManaged {
					res.ManagedAccounts++
				} else {
					res.UnmanagedAccounts++
				}
			}
			if stopTenant {
				stopMsg = fmt.Sprintf("探测连接异常已短路中止剩余账号：%v", accErr)
				break
			}
		}
	}

	res.Status = "onboarded"
	if uerr != nil {
		res.Message = fmt.Sprintf("管理员已纳管（扫描内部用户提示: %v）", uerr)
	} else if stopMsg != "" {
		res.Message = fmt.Sprintf("管理员已纳管（%s）", stopMsg)
	} else if skippedCooldown > 0 {
		res.Message = fmt.Sprintf("冷却跳过 %d 个账号", skippedCooldown)
	}
	return res
}

func saveOrProbeDiscoveredUser(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	cluster store.ClusterRecord,
	tenantName string,
	compatMode string,
	tenantID int64,
	du ob.DiscoveredUser,
	rolePools map[string][]string,
	allowedRoles map[string]bool,
	tryUsernameAsBiz bool,
	safeCap int,
) (managed bool, stopTenant bool, cooldownSkipped bool, err error) {
	role := du.SuggestedRole
	if role == "" {
		role = "biz"
	}

	candidates := selectCandidatesForAccount(role, du.Username, compatMode, allowedRoles, rolePools, tryUsernameAsBiz)
	if len(candidates) > 0 && safeCap > 0 {
		ok, stop, cdSkipped, perr := probeAndManageAccount(ctx, st, v, prober, cluster, tenantID, tenantName, compatMode, du.Username, role, false, candidates, safeCap)
		if stop {
			// Still record the discovered user as unmanaged before short-circuiting the tenant
			_, _ = st.UpsertTenantAccount(store.AccountRecord{
				ExpectedTenantName: tenantName,
				TenantID:           tenantID, RoleType: role, Username: du.Username,
				CredentialStatus: "unmanaged",
			})
			return false, true, cdSkipped, perr
		}
		if perr != nil && !cdSkipped {
			return false, false, false, perr
		}
		if ok {
			return true, false, false, nil
		}
		cooldownSkipped = cdSkipped
	}

	_, err = st.UpsertTenantAccount(store.AccountRecord{
		ExpectedTenantName: tenantName,
		TenantID:           tenantID, RoleType: role, Username: du.Username,
		CredentialStatus: "unmanaged",
	})
	return false, false, cooldownSkipped, err
}

func probeAndManageAccount(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	c store.ClusterRecord,
	tenantID int64,
	tenantName, compatMode string,
	username, roleType string,
	isDefault bool,
	candidates []string,
	capLimit int,
) (managed bool, stopTenant bool, cooldownSkipped bool, err error) {
	if len(candidates) == 0 || capLimit <= 0 {
		return false, false, false, nil
	}
	pwd, ok, probeErr := probeWithCap(ctx, prober, c, tenantName, compatMode, username, candidates, capLimit)
	if !ok {
		if probeErr != nil {
			if ob.IsCooldownError(probeErr) {
				return false, false, true, probeErr
			}
			if ob.ClassifyConnError(probeErr) == ob.ErrKindConnectivity {
				return false, true, false, probeErr
			}
		}
		return false, false, false, nil
	}
	ct, nonce, err := v.Encrypt([]byte(pwd), vault.AccountAAD(c.ClusterName, tenantName, username))
	pwd = ""
	if err != nil {
		return false, false, false, err
	}
	now := time.Now()
	if _, err := st.UpsertTenantAccount(store.AccountRecord{
		ExpectedTenantName: tenantName,
		TenantID:           tenantID, RoleType: roleType, Username: username, IsDefault: isDefault,
		CredentialStatus: "managed", PwdCiphertext: ct, PwdNonce: nonce, LastVerifiedAt: &now,
	}); err != nil {
		return false, false, false, err
	}
	return true, false, false, nil
}

type RescanTenantInput struct {
	ClusterName         string
	TenantName          string
	ReadonlyPasswords   []string
	RolePools           map[string][]string
	TargetRoles         []string // empty = all ops roles (readonly, sync, monitor, archive)
	Mode                string   // rescan_and_probe (default) | probe_only
	TryUsernameAsBizPwd bool
	MaxProbeAttempts    int
}

// RescanManagedTenant uses the stored admin credential of a managed tenant to discover newly added OB users
// and/or probe credentials for unmanaged ops (or test-env same-name biz) accounts using per-role Vault pools.
func RescanManagedTenant(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	in RescanTenantInput,
) (*protocol.RescanTenantResp, error) {
	defer wipePool(in.ReadonlyPasswords)
	rolePools := normalizeRolePools(in.ReadonlyPasswords, in.RolePools)
	defer wipeRolePools(rolePools)

	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" || mode == "rescan" {
		mode = "rescan_and_probe"
	}
	if mode != "rescan_and_probe" && mode != "probe_only" {
		return nil, fmt.Errorf("不支持的治理模式 %q（仅支持 rescan_and_probe 或 probe_only）", in.Mode)
	}

	t, c, err := st.GetTenantByKey(in.ClusterName, in.TenantName)
	if err != nil {
		return nil, err
	}
	if t == nil || c == nil {
		return nil, fmt.Errorf("tenant %s not found", tenantref.Format(in.ClusterName, in.TenantName))
	}
	if in.MaxProbeAttempts <= 0 {
		in.MaxProbeAttempts = 3
	}
	allowedRoles := buildRoleFilterSet(in.TargetRoles)

	resp := &protocol.RescanTenantResp{
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
	}

	existingAccs, err := st.ListAccountsByTenant(t.ID)
	if err != nil {
		return nil, err
	}

	if mode == "probe_only" {
		type pendingAcc struct {
			acc        store.AccountRecord
			candidates []string
		}
		var pending []pendingAcc
		for _, ea := range existingAccs {
			if ea.CredentialStatus == "managed" {
				continue
			}
			cands := selectCandidatesForAccount(ea.RoleType, ea.Username, t.CompatMode, allowedRoles, rolePools, in.TryUsernameAsBizPwd)
			if len(cands) > 0 {
				pending = append(pending, pendingAcc{acc: ea, candidates: cands})
			}
		}
		if len(pending) == 0 {
			for _, a := range existingAccs {
				if a.CredentialStatus != "managed" {
					resp.RemainingUnmanaged++
				}
			}
			resp.TotalAccounts = len(existingAccs)
			resp.Message = "无需补探（无匹配的未纳管账号或未配置对应候选池）"
			return resp, nil
		}

		safeCap := 2
		if in.MaxProbeAttempts < safeCap {
			safeCap = in.MaxProbeAttempts
		}
		if adminAcc, err := st.GetAccount(t.ID, "admin"); err == nil && adminAcc != nil && adminAcc.CredentialStatus == "managed" && len(adminAcc.PwdCiphertext) > 0 {
			if pt, decErr := v.Decrypt(adminAcc.PwdCiphertext, adminAcc.PwdNonce, vault.AccountAAD(c.ClusterName, t.TenantName, adminAcc.Username)); decErr == nil {
				adminPwd := string(pt)
				vault.ZeroBytes(pt)
				th := prober.LockoutThreshold(ctx, *c, t.TenantName, t.CompatMode, adminAcc.Username, adminPwd)
				adminPwd = ""
				safeCap = computeSafeProbeCap(th, in.MaxProbeAttempts)
			}
		}
		if safeCap <= 0 {
			return nil, fmt.Errorf("租户 %s 锁定阈值过低，为防锁号已中止自动补探", tenantref.Format(c.ClusterName, t.TenantName))
		}

		skippedCooldown := 0
		var shortCircuitErr error
		for _, p := range pending {
			ok, stopTenant, cdSkipped, perr := probeAndManageAccount(ctx, st, v, prober, *c, t.ID, t.TenantName, t.CompatMode, p.acc.Username, p.acc.RoleType, p.acc.IsDefault, p.candidates, safeCap)
			if cdSkipped {
				skippedCooldown++
			}
			if perr == nil && ok {
				resp.NewlyManaged++
			}
			if stopTenant {
				shortCircuitErr = perr
				break
			}
		}

		afterAccs, _ := st.ListAccountsByTenant(t.ID)
		resp.TotalAccounts = len(afterAccs)
		for _, a := range afterAccs {
			if a.CredentialStatus != "managed" {
				resp.RemainingUnmanaged++
			}
		}
		if shortCircuitErr != nil {
			return nil, fmt.Errorf("租户 %s 补探连接异常已短路中止（本次已纳管 %d 个）: %w", tenantref.Format(c.ClusterName, t.TenantName), resp.NewlyManaged, shortCircuitErr)
		}
		resp.Message = fmt.Sprintf("补探完成：扫描 %d 个未纳管账号，新纳管凭证 %d 个，剩余未纳管 %d 个", len(pending), resp.NewlyManaged, resp.RemainingUnmanaged)
		if skippedCooldown > 0 {
			resp.Message += fmt.Sprintf("（冷却跳过 %d 个账号）", skippedCooldown)
		}
		return resp, nil
	}

	adminAcc, err := st.GetAccount(t.ID, "admin")
	if err != nil {
		return nil, err
	}
	if adminAcc == nil || adminAcc.CredentialStatus != "managed" || len(adminAcc.PwdCiphertext) == 0 {
		return nil, fmt.Errorf("租户 %s 尚未纳管可用管理员凭证，无法重扫内部用户", tenantref.Format(in.ClusterName, in.TenantName))
	}
	pt, err := v.Decrypt(adminAcc.PwdCiphertext, adminAcc.PwdNonce, vault.AccountAAD(c.ClusterName, t.TenantName, adminAcc.Username))
	if err != nil {
		return nil, fmt.Errorf("解密管理员凭证失败: %w", err)
	}
	adminPwd := string(pt)
	vault.ZeroBytes(pt)

	users, th, err := inspectTenantWithAdmin(ctx, prober, *c, t.TenantName, t.CompatMode, adminAcc.Username, adminPwd)
	adminPwd = ""
	if err != nil {
		return nil, fmt.Errorf("扫描租户用户失败: %w", err)
	}
	safeCap := computeSafeProbeCap(th, in.MaxProbeAttempts)

	existingByUser := make(map[string]store.AccountRecord, len(existingAccs))
	for _, a := range existingAccs {
		existingByUser[a.Username] = a
	}

	skippedCooldown := 0
	var shortCircuitErr error
	for _, du := range users {
		if ea, exists := existingByUser[du.Username]; exists {
			if ea.CredentialStatus == "managed" {
				continue
			}
			cands := selectCandidatesForAccount(ea.RoleType, ea.Username, t.CompatMode, allowedRoles, rolePools, in.TryUsernameAsBizPwd)
			if len(cands) > 0 && safeCap > 0 {
				ok, stopTenant, cdSkipped, perr := probeAndManageAccount(ctx, st, v, prober, *c, t.ID, t.TenantName, t.CompatMode, ea.Username, ea.RoleType, ea.IsDefault, cands, safeCap)
				if cdSkipped {
					skippedCooldown++
				}
				if perr == nil && ok {
					resp.NewlyManaged++
				}
				if stopTenant {
					shortCircuitErr = perr
					break
				}
			}
			continue
		}

		managed, stopTenant, cdSkipped, err := saveOrProbeDiscoveredUser(ctx, st, v, prober, *c, t.TenantName, t.CompatMode, t.ID, du, rolePools, allowedRoles, in.TryUsernameAsBizPwd, safeCap)
		if cdSkipped {
			skippedCooldown++
		}
		if err == nil {
			resp.NewAccounts++
			if managed {
				resp.NewlyManaged++
			}
		}
		if stopTenant {
			shortCircuitErr = err
			break
		}
	}

	afterAccs, _ := st.ListAccountsByTenant(t.ID)
	resp.TotalAccounts = len(afterAccs)
	for _, a := range afterAccs {
		if a.CredentialStatus != "managed" {
			resp.RemainingUnmanaged++
		}
	}
	if shortCircuitErr != nil {
		return nil, fmt.Errorf("租户 %s 重扫探测连接异常已短路中止（新发现 %d，已纳管 %d）: %w", tenantref.Format(c.ClusterName, t.TenantName), resp.NewAccounts, resp.NewlyManaged, shortCircuitErr)
	}
	resp.Message = fmt.Sprintf("重扫完成：新发现 %d 个账号，本次新纳管凭证 %d 个，总账号 %d 个", resp.NewAccounts, resp.NewlyManaged, resp.TotalAccounts)
	if skippedCooldown > 0 {
		resp.Message += fmt.Sprintf("（冷却跳过 %d 个账号）", skippedCooldown)
	}
	return resp, nil
}

type BatchGovInput struct {
	Targets             []protocol.TenantKeyTarget
	Mode                string
	TargetRoles         []string
	RolePools           map[string][]string
	TryUsernameAsBizPwd bool
	MaxProbeAttempts    int
	Concurrency         int
}

// BatchGovManagedTenants concurrently runs rescan_and_probe or probe_only governance across target managed tenants.
func BatchGovManagedTenants(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	in BatchGovInput,
) (*protocol.BatchRescanResp, error) {
	defer wipeRolePools(in.RolePools)

	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" || mode == "rescan" {
		mode = "rescan_and_probe"
	}
	if mode != "rescan_and_probe" && mode != "probe_only" {
		return nil, fmt.Errorf("不支持的治理模式 %q（仅支持 rescan_and_probe 或 probe_only）", in.Mode)
	}

	conc := in.Concurrency
	if conc <= 0 {
		conc = 4
	}
	if conc > 16 {
		conc = 16
	}

	resp := &protocol.BatchRescanResp{
		Mode:         mode,
		TotalTenants: len(in.Targets),
		Results:      make([]protocol.BatchRescanItem, len(in.Targets)),
	}
	if len(in.Targets) == 0 {
		return resp, nil
	}

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, tgt := range in.Targets {
		wg.Add(1)
		go func(idx int, target protocol.TenantKeyTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			r, err := RescanManagedTenant(ctx, st, v, prober, RescanTenantInput{
				ClusterName:         target.ClusterName,
				TenantName:          target.TenantName,
				RolePools:           cloneRolePools(in.RolePools),
				TargetRoles:         in.TargetRoles,
				Mode:                mode,
				TryUsernameAsBizPwd: in.TryUsernameAsBizPwd,
				MaxProbeAttempts:    in.MaxProbeAttempts,
			})
			if err != nil {
				rem := 0
				if tRec, _, gerr := st.GetTenantByKey(target.ClusterName, target.TenantName); gerr == nil && tRec != nil {
					if accs, lerr := st.ListAccountsByTenant(tRec.ID); lerr == nil {
						for _, a := range accs {
							if a.CredentialStatus != "managed" {
								rem++
							}
						}
					}
				}
				resp.Results[idx] = protocol.BatchRescanItem{
					ClusterName:        target.ClusterName,
					TenantName:         target.TenantName,
					Status:             "failed",
					RemainingUnmanaged: rem,
					Message:            err.Error(),
				}
				return
			}
			status := "success"
			if mode == "probe_only" && strings.HasPrefix(r.Message, "无需补探") {
				status = "skipped"
			}
			resp.Results[idx] = protocol.BatchRescanItem{
				ClusterName:        r.ClusterName,
				TenantName:         r.TenantName,
				Status:             status,
				NewAccounts:        r.NewAccounts,
				NewlyManaged:       r.NewlyManaged,
				RemainingUnmanaged: r.RemainingUnmanaged,
				Message:            r.Message,
			}
		}(i, tgt)
	}
	wg.Wait()

	for _, it := range resp.Results {
		switch it.Status {
		case "success":
			resp.SucceededTenants++
		case "skipped":
			resp.SkippedTenants++
		case "failed":
			resp.FailedTenants++
		}
		resp.NewAccounts += it.NewAccounts
		resp.NewlyManaged += it.NewlyManaged
		resp.RemainingUnmanaged += it.RemainingUnmanaged
	}
	return resp, nil
}

// Legacy ScanCluster / ApplyPlan retained for CLI compatibility.
func ScanCluster(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	clusterName string,
	adminPool []string,
	scanUsers bool,
) (*Plan, error) {
	defer wipePool(adminPool)

	discovered, _, cluster, err := DiscoverClusterTenants(ctx, st, v, clusterName)
	if err != nil {
		return nil, err
	}

	existingTenants, err := st.ListTenantsWithAccounts(0)
	if err != nil {
		return nil, err
	}
	existingSet := make(map[string]bool)
	for _, t := range existingTenants {
		if t.ClusterName == clusterName {
			existingSet[t.TenantName] = true
		}
	}

	plan := &Plan{
		Version:     "1",
		GeneratedAt: time.Now().Format(time.RFC3339),
		ClusterName: cluster.ClusterName,
	}

	for _, dt := range discovered {
		if existingSet[dt.TenantName] {
			continue
		}
		adminUser := "root"
		if dt.CompatMode == "oracle" {
			adminUser = "SYS"
		}
		pt := PlanTenant{
			TenantName:  dt.TenantName,
			OBTenantID:  dt.OBTenantID,
			OCPTenantID: dt.OCPTenantID,
			CompatMode:  dt.CompatMode,
			Action:      "onboard",
			Accounts: []PlanAccount{
				{RoleType: "admin", Username: adminUser, IsDefault: true, Action: "probe"},
			},
		}

		if scanUsers && len(adminPool) > 0 {
			const legacyMaxProbe = 3
			tries := len(adminPool)
			if tries > legacyMaxProbe {
				tries = legacyMaxProbe
			}
			for i := 0; i < tries; i++ {
				cand := adminPool[i]
				tsess, err := ob.OpenSession(ctx, ob.ConnConfig{
					Host:        cluster.OBProxyHost,
					Port:        cluster.OBProxyPort,
					ClusterName: cluster.ClusterName,
					TenantName:  dt.TenantName,
					CompatMode:  dt.CompatMode,
					Username:    adminUser,
					Password:    cand,
				})
				if err != nil {
					kind := ob.ClassifyConnError(err)
					if ob.IsCooldownError(err) || kind == ob.ErrKindLocked || kind == ob.ErrKindConnectivity {
						break
					}
					continue
				}
				users, uerr := ob.ListUsersInTenant(ctx, tsess, dt.CompatMode)
				_ = tsess.Close()
				if uerr == nil {
					for _, du := range users {
						act := "unmanaged"
						if du.SuggestedRole == "readonly" {
							act = "probe"
						}
						pt.Accounts = append(pt.Accounts, PlanAccount{
							RoleType: du.SuggestedRole,
							Username: du.Username,
							Action:   act,
							Hint:     du.PrivilegeSummary,
						})
					}
				}
				break
			}
		}
		plan.Tenants = append(plan.Tenants, pt)
	}
	return plan, nil
}

type ApplyInput struct {
	PlanYAML          string
	AdminPasswords    []string
	ReadonlyPasswords []string
	BizPasswords      []string
	SkipVerify        bool
	MaxProbeAttempts  int
}

func ApplyPlan(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	in ApplyInput,
) (*protocol.OnboardApplyResp, error) {
	defer wipePool(in.AdminPasswords)
	defer wipePool(in.ReadonlyPasswords)
	defer wipePool(in.BizPasswords)

	var plan Plan
	if err := yaml.Unmarshal([]byte(in.PlanYAML), &plan); err != nil {
		return nil, fmt.Errorf("parse onboard plan YAML: %w", err)
	}
	if plan.ClusterName == "" {
		return nil, fmt.Errorf("plan missing cluster_name")
	}
	cluster, err := st.GetClusterByName(plan.ClusterName)
	if err != nil {
		return nil, err
	}
	if cluster == nil {
		return nil, fmt.Errorf("cluster %q not registered", plan.ClusterName)
	}
	if in.MaxProbeAttempts <= 0 {
		in.MaxProbeAttempts = 3
	}

	remoteIDs := make(map[string]ob.DiscoveredTenant)
	var fetched bool
	if !in.SkipVerify {
		if all, _, _, err := DiscoverClusterTenantsAllStates(ctx, st, v, plan.ClusterName); err == nil {
			fetched = true
			for _, item := range all {
				if item.MissingReason() == "" {
					remoteIDs[item.TenantName] = item
				}
			}
		}
	}
	resp := &protocol.OnboardApplyResp{}
	failedPlan := Plan{
		Version:     "1",
		GeneratedAt: time.Now().Format(time.RFC3339),
		ClusterName: plan.ClusterName,
	}

	for _, pt := range plan.Tenants {
		if pt.Action == "skip" {
			resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
				ClusterName: plan.ClusterName,
				TenantName:  pt.TenantName,
				Status:      "skipped",
			})
			continue
		}

		remote, found := remoteIDs[pt.TenantName]
		identityChanged := found && ((pt.OBTenantID > 0 && remote.OBTenantID > 0 && pt.OBTenantID != remote.OBTenantID) ||
			((pt.OBTenantID == 0 || remote.OBTenantID == 0) && pt.OCPTenantID > 0 && remote.OCPTenantID > 0 && pt.OCPTenantID != remote.OCPTenantID))
		if identityChanged || (fetched && !found && (pt.OBTenantID > 0 || pt.OCPTenantID > 0)) {
			resp.FailedCount++
			resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
				ClusterName: plan.ClusterName, TenantName: pt.TenantName, Status: "failed",
				Message: "租户编号或状态已变化，请重新扫描后应用纳管计划",
			})
			failedPlan.Tenants = append(failedPlan.Tenants, pt)
			continue
		}
		if remote.OBTenantID > 0 {
			pt.OBTenantID = remote.OBTenantID
		}
		if remote.OCPTenantID > 0 {
			pt.OCPTenantID = remote.OCPTenantID
		}

		tid, err := st.UpsertTenant(store.TenantRecord{
			ClusterID:     cluster.ID,
			TenantName:    pt.TenantName,
			OBTenantID:    pt.OBTenantID,
			OCPTenantID:   pt.OCPTenantID,
			CompatMode:    pt.CompatMode,
			Alias:         pt.Alias,
			Tags:          pt.Tags,
			Status:        "active",
			OnboardSource: "onboarded",
		})
		if err != nil {
			resp.FailedCount++
			resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
				ClusterName: plan.ClusterName, TenantName: pt.TenantName, Status: "failed", Message: err.Error(),
			})
			failedPlan.Tenants = append(failedPlan.Tenants, pt)
			continue
		}

		var adminMatchedUser, adminMatchedPwd string
		var failedAccounts []PlanAccount

		lockoutLimit := in.MaxProbeAttempts
		for _, pa := range pt.Accounts {
			if pa.Action == "skip" {
				continue
			}
			if pa.Action == "unmanaged" {
				_, err := st.UpsertTenantAccount(store.AccountRecord{
					ExpectedTenantName: pt.TenantName,
					TenantID:           tid,
					RoleType:           pa.RoleType,
					Username:           pa.Username,
					IsDefault:          pa.IsDefault,
					CredentialStatus:   "unmanaged",
				})
				if err != nil {
					resp.FailedCount++
					failedAccounts = append(failedAccounts, pa)
					continue
				}
				resp.UnmanagedCount++
				resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
					ClusterName: plan.ClusterName, TenantName: pt.TenantName, Username: pa.Username, RoleType: pa.RoleType, Status: "unmanaged",
				})
				continue
			}

			pool := selectPool(pa.RoleType, in)
			if len(pool) == 0 {
				if in.SkipVerify {
					_, _ = st.UpsertTenantAccount(store.AccountRecord{
						ExpectedTenantName: pt.TenantName,
						TenantID:           tid, RoleType: pa.RoleType, Username: pa.Username, IsDefault: pa.IsDefault, CredentialStatus: "unmanaged",
					})
					resp.UnmanagedCount++
					continue
				}
				resp.FailedCount++
				resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
					ClusterName: plan.ClusterName, TenantName: pt.TenantName, Username: pa.Username, RoleType: pa.RoleType,
					Status: "failed", Message: "no candidate password provided",
				})
				failedAccounts = append(failedAccounts, pa)
				continue
			}

			if adminMatchedUser != "" && pa.RoleType != "admin" {
				th := prober.LockoutThreshold(ctx, *cluster, pt.TenantName, pt.CompatMode, adminMatchedUser, adminMatchedPwd)
				lockoutLimit = computeSafeProbeCap(th, in.MaxProbeAttempts)
			} else {
				lockoutLimit = in.MaxProbeAttempts
			}

			if lockoutLimit <= 0 {
				resp.FailedCount++
				resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
					ClusterName: plan.ClusterName, TenantName: pt.TenantName, Username: pa.Username, RoleType: pa.RoleType,
					Status: "failed", Message: "skipped probing: tenant password lockout threshold too low",
				})
				failedAccounts = append(failedAccounts, pa)
				continue
			}

			matchedPwd, matched, probeErr := probeWithCap(ctx, prober, *cluster, pt.TenantName, pt.CompatMode, pa.Username, pool, lockoutLimit)
			if !matched {
				msg := "no candidate password matched"
				if probeErr != nil {
					msg = fmt.Sprintf("probe stopped: %v", probeErr)
				}
				resp.FailedCount++
				resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
					ClusterName: plan.ClusterName, TenantName: pt.TenantName, Username: pa.Username, RoleType: pa.RoleType,
					Status: "failed", Message: msg,
				})
				failedAccounts = append(failedAccounts, pa)
				continue
			}

			if pa.RoleType == "admin" {
				adminMatchedUser = pa.Username
				adminMatchedPwd = matchedPwd
			}
			ct, nonce, err := v.Encrypt([]byte(matchedPwd), vault.AccountAAD(plan.ClusterName, pt.TenantName, pa.Username))
			if err != nil {
				resp.FailedCount++
				failedAccounts = append(failedAccounts, pa)
				continue
			}
			now := time.Now()
			if _, err := st.UpsertTenantAccount(store.AccountRecord{
				ExpectedTenantName: pt.TenantName,
				TenantID:           tid,
				RoleType:           pa.RoleType,
				Username:           pa.Username,
				IsDefault:          pa.IsDefault,
				CredentialStatus:   "managed",
				PwdCiphertext:      ct,
				PwdNonce:           nonce,
				LastVerifiedAt:     &now,
			}); err != nil {
				resp.FailedCount++
				failedAccounts = append(failedAccounts, pa)
				continue
			}
			resp.ManagedCount++
			resp.Results = append(resp.Results, protocol.OnboardApplyItemResult{
				ClusterName: plan.ClusterName, TenantName: pt.TenantName, Username: pa.Username, RoleType: pa.RoleType, Status: "managed",
			})
		}

		if len(failedAccounts) > 0 {
			ft := pt
			ft.Accounts = failedAccounts
			failedPlan.Tenants = append(failedPlan.Tenants, ft)
		}
	}

	if len(failedPlan.Tenants) > 0 {
		outYAML, err := yaml.Marshal(&failedPlan)
		if err == nil {
			resp.FailedPlanYAML = string(outYAML)
		}
	}
	return resp, nil
}

func computeSafeProbeCap(threshold, maxConfigured int) int {
	if threshold <= 2 {
		return 0
	}
	safeByThreshold := threshold - 2
	if safeByThreshold < maxConfigured {
		return safeByThreshold
	}
	return maxConfigured
}

func probeWithCap(ctx context.Context, prober Prober, c store.ClusterRecord, tenantName, compatMode, username string, pool []string, capLimit int) (string, bool, error) {
	tries := len(pool)
	if tries > capLimit {
		tries = capLimit
	}
	var lastErr error
	for i := 0; i < tries; i++ {
		err := prober.Ping(ctx, c, tenantName, compatMode, username, pool[i])
		if err == nil {
			return pool[i], true, nil
		}
		lastErr = err
		if ob.IsCooldownError(err) || ob.IsConcurrencyLimitError(err) {
			return "", false, err
		}
		kind := ob.ClassifyConnError(err)
		if kind == ob.ErrKindLocked || kind == ob.ErrKindConnectivity {
			return "", false, err
		}
	}
	return "", false, lastErr
}

func selectPool(roleType string, in ApplyInput) []string {
	switch roleType {
	case "admin":
		return in.AdminPasswords
	case "readonly":
		return in.ReadonlyPasswords
	case "biz":
		return in.BizPasswords
	default:
		return nil
	}
}

func wipePool(pool []string) {
	for i := range pool {
		pool[i] = ""
	}
}

func wipeRolePools(m map[string][]string) {
	for k, list := range m {
		wipePool(list)
		delete(m, k)
	}
}

func cloneRolePools(m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, list := range m {
		if len(list) == 0 {
			continue
		}
		cp := make([]string, len(list))
		copy(cp, list)
		out[k] = cp
	}
	return out
}

func normalizeRolePools(roPasswords []string, rolePools map[string][]string) map[string][]string {
	out := make(map[string][]string)
	appendUnique := func(role string, items []string) {
		if len(items) == 0 {
			return
		}
		seen := make(map[string]bool, len(out[role]))
		for _, v := range out[role] {
			seen[v] = true
		}
		for _, p := range items {
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			out[role] = append(out[role], p)
		}
	}
	appendUnique("readonly", roPasswords)
	for k, list := range rolePools {
		role := strings.ToLower(strings.TrimSpace(k))
		if role != "" {
			appendUnique(role, list)
		}
	}
	return out
}

func buildRoleFilterSet(roles []string) map[string]bool {
	out := make(map[string]bool)
	if len(roles) == 0 {
		for _, r := range store.OpsProbePoolTypes {
			out[r] = true
		}
		return out
	}
	for _, r := range roles {
		nr := strings.ToLower(strings.TrimSpace(r))
		if nr != "" {
			out[nr] = true
		}
	}
	return out
}

func sameNameBizPasswordCandidates(username, compatMode string) []string {
	if username == "" {
		return nil
	}
	lower := strings.ToLower(username)
	upper := strings.ToUpper(username)
	var ordered []string
	if ob.IsOracleCompat(compatMode) {
		ordered = []string{lower, username, upper}
	} else {
		ordered = []string{username, lower, upper}
	}
	out := make([]string, 0, len(ordered))
	seen := make(map[string]bool, len(ordered))
	for _, cand := range ordered {
		if cand == "" || seen[cand] {
			continue
		}
		seen[cand] = true
		out = append(out, cand)
	}
	return out
}

func selectCandidatesForAccount(
	roleType, username, compatMode string,
	allowedRoles map[string]bool,
	rolePools map[string][]string,
	trySameNameBiz bool,
) []string {
	switch roleType {
	case "readonly", "sync", "monitor", "archive":
		if allowedRoles != nil && !allowedRoles[roleType] {
			return nil
		}
		cands := rolePools[roleType]
		if len(cands) == 0 {
			return nil
		}
		return cands
	case "biz":
		if trySameNameBiz && username != "" {
			return sameNameBizPasswordCandidates(username, compatMode)
		}
	}
	return nil
}

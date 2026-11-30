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
	"obtool/internal/vault"
)

type Plan struct {
	Version     string       `yaml:"version"`
	GeneratedAt string       `yaml:"generated_at"`
	ClusterName string       `yaml:"cluster_name"`
	Tenants     []PlanTenant `yaml:"tenants"`
}

type PlanTenant struct {
	TenantName string        `yaml:"tenant_name"`
	CompatMode string        `yaml:"compat_mode"`
	Alias      string        `yaml:"alias,omitempty"`
	Tags       string        `yaml:"tags,omitempty"`
	Action     string        `yaml:"action"` // onboard | skip
	Accounts   []PlanAccount `yaml:"accounts"`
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

// DiscoverClusterTenants discovers live user tenants for a cluster (OCP API first, sys SQL fallback).
func DiscoverClusterTenants(ctx context.Context, st *store.Store, v *vault.Vault, clusterName string) ([]ob.DiscoveredTenant, string, *store.ClusterRecord, error) {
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
		ocpTenants, err := ocpCli.ListClusterTenants(ctx, cluster.OCPClusterID)
		if err != nil {
			return nil, "", nil, fmt.Errorf("list tenants from OCP for cluster %s: %w", cluster.ClusterName, err)
		}
		var out []ob.DiscoveredTenant
		for _, ot := range ocpTenants {
			out = append(out, ob.DiscoveredTenant{
				TenantName: ot.Name,
				CompatMode: ot.Mode,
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

	sysDB, err := ob.OpenDB(ctx, cluster.OBProxyHost, cluster.OBProxyPort, cluster.SysUser, "sys", cluster.ClusterName, sysPwd, "")
	if err != nil {
		return nil, "", nil, fmt.Errorf("connect sys tenant of %s: %w", cluster.ClusterName, err)
	}
	defer sysDB.Close()

	obMajor := ob.ParseMajorVersion(cluster.OBVersion)
	out, err := ob.ListTenantsFromSys(ctx, sysDB, obMajor)
	if err != nil {
		return nil, "", nil, fmt.Errorf("list tenants from sys: %w", err)
	}
	return out, "sys", cluster, nil
}

// InspectClusterTenantCoverage compares live cluster tenants with local managed tenants and ignored list.
func InspectClusterTenantCoverage(ctx context.Context, st *store.Store, v *vault.Vault, clusterName string) (*protocol.ClusterTenantCoverageResp, error) {
	discovered, srcType, _, err := DiscoverClusterTenants(ctx, st, v, clusterName)
	if err != nil {
		return nil, err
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
		ClusterName: clusterName,
		Source:      srcType,
		TotalRemote: len(discovered),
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

			res := onboardSingleTenant(ctx, st, v, prober, *cluster, target, in)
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
		TenantID: tid, RoleType: "admin", Username: adminUser,
		IsDefault: true, CredentialStatus: "managed", PwdCiphertext: ct, PwdNonce: nonce, LastVerifiedAt: &now,
	}); err != nil {
		res.Status = "failed"
		res.Message = err.Error()
		return res
	}
	res.ManagedAccounts++

	th := prober.LockoutThreshold(ctx, cluster, dt.TenantName, dt.CompatMode, adminUser, matchedAdminPwd)
	safeCap := computeSafeProbeCap(th, in.MaxProbeAttempts)

	users, uerr := prober.ListUsers(ctx, cluster, dt.TenantName, dt.CompatMode, adminUser, matchedAdminPwd)
	matchedAdminPwd = ""
	if uerr == nil {
		for _, du := range users {
			accManaged, accErr := saveOrProbeDiscoveredUser(ctx, st, v, prober, cluster, dt.TenantName, dt.CompatMode, tid, du, in.ReadonlyPasswords, in.TryUsernameAsBizPwd, safeCap)
			if accErr != nil {
				continue
			}
			if accManaged {
				res.ManagedAccounts++
			} else {
				res.UnmanagedAccounts++
			}
		}
	}

	res.Status = "onboarded"
	if uerr != nil {
		res.Message = fmt.Sprintf("管理员已纳管（扫描内部用户提示: %v）", uerr)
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
	roPool []string,
	tryUsernameAsBiz bool,
	safeCap int,
) (managed bool, err error) {
	role := du.SuggestedRole
	if role == "" {
		role = "biz"
	}

	var matchedPwd string
	switch role {
	case "readonly":
		if len(roPool) > 0 && safeCap > 0 {
			if pwd, ok, _ := probeWithCap(ctx, prober, cluster, tenantName, compatMode, du.Username, roPool, safeCap); ok {
				matchedPwd = pwd
			}
		}
	case "biz":
		// Test environment option: probe password == username once if lockout threshold allows.
		if tryUsernameAsBiz && safeCap > 0 {
			if pwd, ok, _ := probeWithCap(ctx, prober, cluster, tenantName, compatMode, du.Username, []string{du.Username}, 1); ok {
				matchedPwd = pwd
			}
		}
	}

	if matchedPwd != "" {
		ct, nonce, err := v.Encrypt([]byte(matchedPwd), vault.AccountAAD(cluster.ClusterName, tenantName, du.Username))
		matchedPwd = ""
		if err != nil {
			return false, err
		}
		now := time.Now()
		_, err = st.UpsertTenantAccount(store.AccountRecord{
			TenantID: tenantID, RoleType: role, Username: du.Username,
			CredentialStatus: "managed", PwdCiphertext: ct, PwdNonce: nonce, LastVerifiedAt: &now,
		})
		return err == nil, err
	}

	_, err = st.UpsertTenantAccount(store.AccountRecord{
		TenantID: tenantID, RoleType: role, Username: du.Username,
		CredentialStatus: "unmanaged",
	})
	return false, err
}

type RescanTenantInput struct {
	ClusterName         string
	TenantName          string
	ReadonlyPasswords   []string
	TryUsernameAsBizPwd bool
	MaxProbeAttempts    int
}

// RescanManagedTenant uses the stored admin credential of a managed tenant to discover newly added OB users
// and optionally probe credentials for unmanaged readonly (or test-env same-name biz) accounts.
func RescanManagedTenant(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	prober Prober,
	in RescanTenantInput,
) (*protocol.RescanTenantResp, error) {
	defer wipePool(in.ReadonlyPasswords)

	t, c, err := st.GetTenantByKey(in.ClusterName, in.TenantName)
	if err != nil {
		return nil, err
	}
	if t == nil || c == nil {
		return nil, fmt.Errorf("tenant %s/%s not found", in.ClusterName, in.TenantName)
	}
	if in.MaxProbeAttempts <= 0 {
		in.MaxProbeAttempts = 3
	}

	adminAcc, err := st.GetAccount(t.ID, "admin")
	if err != nil {
		return nil, err
	}
	if adminAcc == nil || adminAcc.CredentialStatus != "managed" || len(adminAcc.PwdCiphertext) == 0 {
		return nil, fmt.Errorf("租户 %s/%s 尚未纳管可用管理员凭证，无法重扫内部用户", in.ClusterName, in.TenantName)
	}
	pt, err := v.Decrypt(adminAcc.PwdCiphertext, adminAcc.PwdNonce, vault.AccountAAD(c.ClusterName, t.TenantName, adminAcc.Username))
	if err != nil {
		return nil, fmt.Errorf("解密管理员凭证失败: %w", err)
	}
	adminPwd := string(pt)
	vault.ZeroBytes(pt)

	users, err := prober.ListUsers(ctx, *c, t.TenantName, t.CompatMode, adminAcc.Username, adminPwd)
	if err != nil {
		adminPwd = ""
		return nil, fmt.Errorf("扫描租户用户失败: %w", err)
	}
	th := prober.LockoutThreshold(ctx, *c, t.TenantName, t.CompatMode, adminAcc.Username, adminPwd)
	adminPwd = ""
	safeCap := computeSafeProbeCap(th, in.MaxProbeAttempts)

	existingAccs, err := st.ListAccountsByTenant(t.ID)
	if err != nil {
		return nil, err
	}
	existingByUser := make(map[string]store.AccountRecord, len(existingAccs))
	for _, a := range existingAccs {
		existingByUser[a.Username] = a
	}

	resp := &protocol.RescanTenantResp{
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
	}

	for _, du := range users {
		if ea, exists := existingByUser[du.Username]; exists {
			if ea.CredentialStatus == "managed" {
				continue
			}
			// Try filling missing password while keeping existing RoleType intact
			if ea.RoleType == "readonly" && len(in.ReadonlyPasswords) > 0 && safeCap > 0 {
				if pwd, ok, _ := probeWithCap(ctx, prober, *c, t.TenantName, t.CompatMode, ea.Username, in.ReadonlyPasswords, safeCap); ok {
					ct, nonce, err := v.Encrypt([]byte(pwd), vault.AccountAAD(c.ClusterName, t.TenantName, ea.Username))
					pwd = ""
					if err == nil {
						now := time.Now()
						if _, err := st.UpsertTenantAccount(store.AccountRecord{
							TenantID: t.ID, RoleType: ea.RoleType, Username: ea.Username, IsDefault: ea.IsDefault,
							CredentialStatus: "managed", PwdCiphertext: ct, PwdNonce: nonce, LastVerifiedAt: &now,
						}); err == nil {
							resp.NewlyManaged++
						}
					}
				}
			} else if ea.RoleType == "biz" && in.TryUsernameAsBizPwd && safeCap > 0 {
				if pwd, ok, _ := probeWithCap(ctx, prober, *c, t.TenantName, t.CompatMode, ea.Username, []string{ea.Username}, 1); ok {
					ct, nonce, err := v.Encrypt([]byte(pwd), vault.AccountAAD(c.ClusterName, t.TenantName, ea.Username))
					pwd = ""
					if err == nil {
						now := time.Now()
						if _, err := st.UpsertTenantAccount(store.AccountRecord{
							TenantID: t.ID, RoleType: ea.RoleType, Username: ea.Username, IsDefault: ea.IsDefault,
							CredentialStatus: "managed", PwdCiphertext: ct, PwdNonce: nonce, LastVerifiedAt: &now,
						}); err == nil {
							resp.NewlyManaged++
						}
					}
				}
			}
			continue
		}

		managed, err := saveOrProbeDiscoveredUser(ctx, st, v, prober, *c, t.TenantName, t.CompatMode, t.ID, du, in.ReadonlyPasswords, in.TryUsernameAsBizPwd, safeCap)
		if err == nil {
			resp.NewAccounts++
			if managed {
				resp.NewlyManaged++
			}
		}
	}

	afterAccs, _ := st.ListAccountsByTenant(t.ID)
	resp.TotalAccounts = len(afterAccs)
	resp.Message = fmt.Sprintf("重扫完成：新发现 %d 个账号，本次新纳管凭证 %d 个，总账号 %d 个", resp.NewAccounts, resp.NewlyManaged, resp.TotalAccounts)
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
			TenantName: dt.TenantName,
			CompatMode: dt.CompatMode,
			Action:     "onboard",
			Accounts: []PlanAccount{
				{RoleType: "admin", Username: adminUser, IsDefault: true, Action: "probe"},
			},
		}

		if scanUsers && len(adminPool) > 0 {
			for _, cand := range adminPool {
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

		tid, err := st.UpsertTenant(store.TenantRecord{
			ClusterID:     cluster.ID,
			TenantName:    pt.TenantName,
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
					TenantID:         tid,
					RoleType:         pa.RoleType,
					Username:         pa.Username,
					IsDefault:        pa.IsDefault,
					CredentialStatus: "unmanaged",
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
						TenantID: tid, RoleType: pa.RoleType, Username: pa.Username, IsDefault: pa.IsDefault, CredentialStatus: "unmanaged",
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
				TenantID:         tid,
				RoleType:         pa.RoleType,
				Username:         pa.Username,
				IsDefault:        pa.IsDefault,
				CredentialStatus: "managed",
				PwdCiphertext:    ct,
				PwdNonce:         nonce,
				LastVerifiedAt:   &now,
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
		if strings.Contains(strings.ToLower(err.Error()), "locked") {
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

package onboard

import (
	"context"
	"fmt"
	"strings"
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
	Ping(ctx context.Context, cluster store.ClusterRecord, tenantName, username, password string) error
	LockoutThreshold(ctx context.Context, cluster store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) int
}

type LiveProber struct{}

func (LiveProber) Ping(ctx context.Context, c store.ClusterRecord, tenantName, username, password string) error {
	return ob.PingCredential(ctx, c.OBProxyHost, c.OBProxyPort, username, tenantName, c.ClusterName, password)
}

func (LiveProber) LockoutThreshold(ctx context.Context, c store.ClusterRecord, tenantName, compatMode, adminUser, adminPwd string) int {
	db, err := ob.OpenDB(ctx, c.OBProxyHost, c.OBProxyPort, adminUser, tenantName, c.ClusterName, adminPwd, "")
	if err != nil {
		return 5
	}
	defer db.Close()
	return ob.CheckLockoutThreshold(ctx, db, compatMode)
}

func ScanCluster(
	ctx context.Context,
	st *store.Store,
	v *vault.Vault,
	clusterName string,
	adminPool []string,
	scanUsers bool,
) (*Plan, error) {
	defer wipePool(adminPool)

	cluster, err := st.GetClusterByName(clusterName)
	if err != nil {
		return nil, err
	}
	if cluster == nil {
		return nil, fmt.Errorf("cluster %q not found", clusterName)
	}

	var discovered []ob.DiscoveredTenant
	if cluster.SourceType == "ocp" && cluster.OCPSourceID > 0 && cluster.OCPClusterID > 0 {
		src, err := st.GetOCPSourceByID(cluster.OCPSourceID)
		if err != nil {
			return nil, err
		}
		if src == nil {
			return nil, fmt.Errorf("OCP source id=%d for cluster %q not found", cluster.OCPSourceID, clusterName)
		}
		skBytes, err := v.Decrypt(src.SKCiphertext, src.SKNonce, vault.OCPSourceAAD(src.Name))
		if err != nil {
			return nil, fmt.Errorf("decrypt OCP credentials: %w", err)
		}
		sk := string(skBytes)
		vault.ZeroBytes(skBytes)

		ocpCli := ocp.NewClient(src.Endpoint, ocp.AuthType(src.AuthType), src.AKOrUser, sk, src.InsecureTLS)
		sk = ""
		ocpTenants, err := ocpCli.ListClusterTenants(ctx, cluster.OCPClusterID)
		if err != nil {
			return nil, fmt.Errorf("list tenants from OCP for cluster %s: %w", cluster.ClusterName, err)
		}
		for _, ot := range ocpTenants {
			discovered = append(discovered, ob.DiscoveredTenant{
				TenantName: ot.Name,
				CompatMode: ot.Mode,
			})
		}
	} else {
		if len(cluster.SysPwdCiphertext) == 0 {
			return nil, fmt.Errorf("cluster %q has no sys tenant credentials stored", clusterName)
		}

		sysPwdBytes, err := v.Decrypt(cluster.SysPwdCiphertext, cluster.SysPwdNonce, vault.ClusterSysAAD(cluster.ClusterName, cluster.SysUser))
		if err != nil {
			return nil, fmt.Errorf("decrypt sys pwd: %w", err)
		}
		sysPwd := string(sysPwdBytes)
		vault.ZeroBytes(sysPwdBytes)

		sysDB, err := ob.OpenDB(ctx, cluster.OBProxyHost, cluster.OBProxyPort, cluster.SysUser, "sys", cluster.ClusterName, sysPwd, "")
		if err != nil {
			return nil, fmt.Errorf("connect sys tenant of %s: %w", cluster.ClusterName, err)
		}
		defer sysDB.Close()

		obMajor := ob.ParseMajorVersion(cluster.OBVersion)
		discovered, err = ob.ListTenantsFromSys(ctx, sysDB, obMajor)
		if err != nil {
			return nil, fmt.Errorf("list tenants from sys: %w", err)
		}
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
				tdb, err := ob.OpenDB(ctx, cluster.OBProxyHost, cluster.OBProxyPort, adminUser, dt.TenantName, cluster.ClusterName, cand, "")
				if err != nil {
					continue
				}
				users, uerr := ob.ListUsersInTenant(ctx, tdb, dt.CompatMode)
				_ = tdb.Close()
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

		// Check lockout threshold using admin candidate if available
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

			matchedPwd, matched, probeErr := probeWithCap(ctx, prober, *cluster, pt.TenantName, pa.Username, pool, lockoutLimit)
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

func probeWithCap(ctx context.Context, prober Prober, c store.ClusterRecord, tenantName, username string, pool []string, capLimit int) (string, bool, error) {
	tries := len(pool)
	if tries > capLimit {
		tries = capLimit
	}
	var lastErr error
	for i := 0; i < tries; i++ {
		err := prober.Ping(ctx, c, tenantName, username, pool[i])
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

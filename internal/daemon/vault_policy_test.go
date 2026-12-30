package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/vault"
)

type countingProber struct {
	fakeSysProber
	pingCalls atomic.Int32
}

func (p *countingProber) Ping(ctx context.Context, c store.ClusterRecord, tenantName, mode, username, password string) error {
	p.pingCalls.Add(1)
	return p.fakeSysProber.Ping(ctx, c, tenantName, mode, username, password)
}

func startVaultPolicyTestServer(t *testing.T, env, initialPassphrase string) (*Server, *client.Client, *store.Store, *countingProber) {
	t.Helper()
	dir := t.TempDir()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.DefaultConfig(env)
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("/tmp", "obx-vp-*")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Daemon.SocketPath = filepath.Join(sockDir, "obxd.sock")
	cfg.Daemon.DBPath = filepath.Join(dir, "obx.db")
	cfg.Daemon.MasterKeyPath = filepath.Join(dir, "master.key")
	cfg.OSRoleMapping = config.OSRoleMapping{}
	cfg.OSRoleMapping.Admin.Users = []string{u.Username}

	key, err := vault.GenerateMasterKey(cfg.Daemon.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	vault.ZeroBytes(key)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if initialPassphrase != "" {
		hash, err := vault.HashPassphrase(initialPassphrase)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetMeta(store.MetaKeyRevealPassphraseHash, hash); err != nil {
			t.Fatal(err)
		}
	}

	srv := NewServer(cfg, st, v)
	cp := &countingProber{
		fakeSysProber: fakeSysProber{valid: map[string]string{}},
	}
	srv.prober = cp

	startErrCh := make(chan error, 1)
	go func() {
		if serr := srv.Start(); serr != nil {
			startErrCh <- serr
		}
	}()

	cli := client.New(cfg.Daemon.SocketPath)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case serr := <-startErrCh:
			t.Fatalf("server failed to start: %v", serr)
		default:
		}
		if _, err := cli.SessionProfile(context.Background()); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = st.Close()
		srv.currentVault().Close()
		_ = os.RemoveAll(sockDir)
	})
	return srv, cli, st, cp
}

func TestVaultPolicyEnvDefaults(t *testing.T) {
	ctx := context.Background()

	_, prodCli, _, _ := startVaultPolicyTestServer(t, config.EnvProd, "ProdPass#1")
	prodProf, err := prodCli.SessionProfile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !prodProf.VaultPolicy.Enabled ||
		!prodProf.VaultPolicy.Guards.Reveal ||
		!prodProf.VaultPolicy.Guards.SecretMutate ||
		!prodProf.VaultPolicy.Guards.RemoteChange ||
		!prodProf.VaultPolicy.Guards.LocalAdmin {
		t.Fatalf("prod should enable all 4 guards by default, got %+v", prodProf.VaultPolicy)
	}

	_, testCli, _, _ := startVaultPolicyTestServer(t, config.EnvTest, "TestPass#1")
	testProf, err := testCli.SessionProfile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !testProf.VaultPolicy.Enabled || testProf.VaultPolicy.Guards.Reveal ||
		testProf.VaultPolicy.Guards.SecretMutate || testProf.VaultPolicy.Guards.RemoteChange || testProf.VaultPolicy.Guards.LocalAdmin {
		t.Fatalf("test should disable all 4 guards by default (including reveal), got %+v", testProf.VaultPolicy)
	}
	// test 环境下 key rotate 无需 Vault 密码
	if _, err := testCli.RotateKey(ctx); err != nil {
		t.Fatalf("test env key rotate should not require vault passphrase: %v", err)
	}
	// test 环境下交付单（含直出业务密码的研发单）与查密默认不脱敏、免输 Vault 口令
	testSrv, testCli2, _, _ := startVaultPolicyTestServer(t, config.EnvTest, "TestPass#1")
	testResp := &protocol.ProvisionExecResp{
		Handoff: &protocol.ProvisionHandoffResp{SecurityText: "", DevText: "DEV_LINE_WITH_BIZ_PASS"},
	}
	testSrv.applyProvisionHandoffGuard(testResp, false)
	if testResp.Handoff.SecurityTextRedacted || testResp.Handoff.DevText != "DEV_LINE_WITH_BIZ_PASS" {
		t.Fatalf("test env should NOT redact DevText by default, got %+v", testResp.Handoff)
	}
	// test 环境仍支持按需热开启 reveal 门禁（开启后隐藏含明文业务密码的交付单）
	revealOn := protocol.VaultGuards{Reveal: true}
	if _, err := testCli2.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, "TestPass#1"), protocol.VaultPolicyUpdateReq{
		Action: "update_guards", Guards: &revealOn,
	}); err != nil {
		t.Fatalf("enable reveal guard in test failed: %v", err)
	}
	testSrv.applyProvisionHandoffGuard(testResp, false)
	if !testResp.Handoff.SecurityTextRedacted || testResp.Handoff.SecurityText != "" || testResp.Handoff.DevText != "" {
		t.Fatalf("expected test handoff redacted after enabling reveal guard in test, got %+v", testResp.Handoff)
	}
}

func TestVaultPolicyProdAllFourGuardsAndPrecheck(t *testing.T) {
	ctx := context.Background()
	const pass = "ProdVault#2026"
	_, cli, _, cp := startVaultPolicyTestServer(t, config.EnvProd, pass)
	authCtx := client.WithVaultPassphrase(ctx, pass)

	// 1. 首次创建集群、首次设置 sys、首次新增账号（SkipVerify=true）均应免密放行
	if err := cli.UpsertCluster(ctx, protocol.ClusterUpsertReq{
		ClusterName: "cl1", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatalf("initial UpsertCluster should pass without vault passphrase: %v", err)
	}
	if err := cli.SetClusterSys(ctx, protocol.ClusterSetSysReq{
		ClusterName: "cl1", Username: "root", Password: "SysPwd#1", SkipVerify: true,
	}); err != nil {
		t.Fatalf("initial SetClusterSys should pass without vault passphrase: %v", err)
	}
	if err := cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "cl1", TenantName: "t1", CompatMode: "mysql", RoleType: "biz",
		Username: "app_rw", Password: "BizPwd#1", SkipVerify: true,
	}); err != nil {
		t.Fatalf("initial AddAccount should pass without vault passphrase: %v", err)
	}
	// 新增一个 unmanaged 账号并首次补密也应放行
	if err := cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "cl1", TenantName: "t1", CompatMode: "mysql", RoleType: "readonly",
		Username: "ro_unmanaged", Password: "", SkipVerify: true,
	}); err != nil {
		t.Fatalf("unmanaged AddAccount should pass: %v", err)
	}
	if err := cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "cl1", TenantName: "t1", CompatMode: "mysql", RoleType: "readonly",
		Username: "ro_unmanaged", Password: "FirstFill#1", SkipVerify: true,
	}); err != nil {
		t.Fatalf("first fill password for unmanaged account should pass: %v", err)
	}

	// 2. 分组 2（secret_mutate）：覆盖已有密码前必须先校验 Vault 密码，且校验在 Ping 之前
	pingBefore := cp.pingCalls.Load()
	err := cli.SetClusterSys(ctx, protocol.ClusterSetSysReq{
		ClusterName: "cl1", Username: "root", Password: "SysPwd#2", SkipVerify: false,
	})
	if !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required when overwriting sys pwd, got %v", err)
	}
	if cp.pingCalls.Load() != pingBefore {
		t.Fatalf("expected Ping NOT called before vault passphrase verification")
	}

	err = cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: "cl1", TenantName: "t1", CompatMode: "mysql", RoleType: "biz",
		Username: "app_rw", Password: "BizPwd#2", SkipVerify: false,
	})
	if !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required when overwriting account pwd, got %v", err)
	}
	if cp.pingCalls.Load() != pingBefore {
		t.Fatalf("expected Ping NOT called before account overwrite verification")
	}

	// 携带正确 Vault 密码后允许覆盖
	if err := cli.SetClusterSys(authCtx, protocol.ClusterSetSysReq{
		ClusterName: "cl1", Username: "root", Password: "SysPwd#2", SkipVerify: true,
	}); err != nil {
		t.Fatalf("overwrite sys pwd with passphrase failed: %v", err)
	}

	// OCP 首次创建放行、覆盖前在调用 OCP API 之前拦截
	var ocpCalls atomic.Int32
	mockOCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ocpCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"successful": true, "data": map[string]any{"contents": []any{}}})
	}))
	defer mockOCP.Close()

	if err := cli.UpsertOCPSource(ctx, protocol.OCPSourceUpsertReq{
		Name: "ocp1", Endpoint: mockOCP.URL, AuthType: "ak_sk", AKOrUser: "ak", SKOrPass: "sk1", InsecureTLS: true,
	}); err != nil {
		t.Fatalf("first UpsertOCPSource should pass: %v", err)
	}
	callsAfterAdd := ocpCalls.Load()
	err = cli.UpsertOCPSource(ctx, protocol.OCPSourceUpsertReq{
		Name: "ocp1", Endpoint: mockOCP.URL, AuthType: "ak_sk", AKOrUser: "ak", SKOrPass: "sk2", InsecureTLS: true,
	})
	if !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required on OCP overwrite, got %v", err)
	}
	if ocpCalls.Load() != callsAfterAdd {
		t.Fatalf("expected OCP API NOT called when vault passphrase missing")
	}

	// 首次补录管理凭证放行；修改已有管理凭证、清空管理凭证、修改 endpoint 均在调用 OCP API 之前拦截
	admType := "basic"
	admUser := "adm1"
	admPass := "adm_pass_1"
	if err := cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{
		AdminAuthType: &admType, AdminAKOrUser: &admUser, AdminSKOrPass: &admPass,
	}); err != nil {
		t.Fatalf("first-time admin credential config should pass without passphrase: %v", err)
	}
	callsAfterFirstAdmin := ocpCalls.Load()
	admPass2 := "adm_pass_2"
	err = cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{
		AdminAuthType: &admType, AdminAKOrUser: &admUser, AdminSKOrPass: &admPass2,
	})
	if !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required on overwriting existing OCP admin cred, got %v", err)
	}
	if ocpCalls.Load() != callsAfterFirstAdmin {
		t.Fatalf("expected OCP API NOT called when vault passphrase missing on admin overwrite")
	}
	err = cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{ClearAdmin: true})
	if !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required on ClearAdmin, got %v", err)
	}
	diffEP := mockOCP.URL + "/v1"
	err = cli.UpdateOCPSource(ctx, "ocp1", protocol.OCPSourceUpdateReq{Endpoint: &diffEP})
	if !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required on endpoint change, got %v", err)
	}
	if ocpCalls.Load() != callsAfterFirstAdmin {
		t.Fatalf("expected OCP API NOT called when vault passphrase missing on endpoint change")
	}
	if err := cli.UpdateOCPSource(authCtx, "ocp1", protocol.OCPSourceUpdateReq{ClearAdmin: true}); err != nil {
		t.Fatalf("ClearAdmin with vault passphrase should succeed: %v", err)
	}

	// key rotate / preset / probe pool 拦截
	if _, err := cli.RotateKey(ctx); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for key rotate, got %v", err)
	}
	if _, err := cli.RotateKey(authCtx); err != nil {
		t.Fatalf("RotateKey with passphrase failed: %v", err)
	}

	if err := cli.SetPreset(ctx, protocol.SecretPresetReq{Name: "mon", Password: "Mon#1"}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for SetPreset, got %v", err)
	}
	if err := cli.SetPreset(authCtx, protocol.SecretPresetReq{Name: "mon", Password: "Mon#1"}); err != nil {
		t.Fatalf("SetPreset with passphrase failed: %v", err)
	}
	if err := cli.DeletePreset(ctx, "mon"); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for DeletePreset, got %v", err)
	}
	if err := cli.DeletePreset(authCtx, "mon"); err != nil {
		t.Fatalf("DeletePreset with passphrase failed: %v", err)
	}

	if err := cli.SaveProbePool(ctx, protocol.ProbePoolSetReq{PoolType: "admin", Passwords: []string{"P1"}}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for SaveProbePool, got %v", err)
	}
	if err := cli.SaveProbePool(authCtx, protocol.ProbePoolSetReq{PoolType: "admin", Passwords: []string{"P1"}}); err != nil {
		t.Fatalf("SaveProbePool with passphrase failed: %v", err)
	}
	if err := cli.DeleteProbePool(ctx, "admin"); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for DeleteProbePool, got %v", err)
	}
	if err := cli.DeleteProbePool(authCtx, "admin"); err != nil {
		t.Fatalf("DeleteProbePool with passphrase failed: %v", err)
	}
	if err := cli.SaveProbePool(ctx, protocol.ProbePoolSetReq{PoolType: "sync", Passwords: []string{"S1"}}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for SaveProbePool(sync), got %v", err)
	}
	if err := cli.SaveProbePool(authCtx, protocol.ProbePoolSetReq{PoolType: "sync", Passwords: []string{"S1"}}); err != nil {
		t.Fatalf("SaveProbePool(sync) with passphrase failed: %v", err)
	}
	if _, err := cli.ImportPresetsToProbePools(ctx, protocol.ProbePoolImportPresetsReq{Roles: []string{"sync"}}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for ImportPresetsToProbePools, got %v", err)
	}
	if _, err := cli.ImportPresetsToProbePools(authCtx, protocol.ProbePoolImportPresetsReq{Roles: []string{"sync"}}); err != nil {
		t.Fatalf("ImportPresetsToProbePools with passphrase failed: %v", err)
	}
	if err := cli.DeleteProbePool(ctx, "sync"); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for DeleteProbePool(sync), got %v", err)
	}
	if err := cli.DeleteProbePool(authCtx, "sync"); err != nil {
		t.Fatalf("DeleteProbePool(sync) with passphrase failed: %v", err)
	}

	// 3. 分组 1（reveal）：header 传入也应支持 RevealSecret
	rev, err := cli.RevealSecret(authCtx, protocol.SecretRevealReq{
		ClusterName: "cl1", TenantName: "t1", Username: "app_rw", Mode: "plain",
	})
	if err != nil || rev.Password != "BizPwd#1" {
		t.Fatalf("RevealSecret with header passphrase failed: %+v err=%v", rev, err)
	}

	// 4. 分组 3（remote_change）：baseline fix / provision resume 拦截
	_, err = cli.FixBaseline(ctx, protocol.BaselineFixReq{
		Scope: "cluster", ClusterName: "cl1", BaselineName: "base", ConfirmTarget: "cl1",
		Items: []protocol.BaselineFixSelection{{ItemKind: "cluster_param", ParamName: "foo", ExpectedValue: "1"}},
	})
	if !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for FixBaseline, got %v", err)
	}
	if _, err := cli.ResumeProvisionJob(ctx, "nonexistent-job"); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for ResumeProvisionJob, got %v", err)
	}

	// 5. 分组 4（local_admin）：transfer policy 与本地删除拦截
	minFree := uint64(4096)
	if _, err := cli.UpdateTransferPolicy(ctx, protocol.TransferPolicyUpdateReq{MinFreeDiskMB: &minFree}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for UpdateTransferPolicy, got %v", err)
	}
	if _, err := cli.UpdateTransferPolicy(authCtx, protocol.TransferPolicyUpdateReq{MinFreeDiskMB: &minFree}); err != nil {
		t.Fatalf("UpdateTransferPolicy with passphrase failed: %v", err)
	}
	if _, err := cli.ResetTransferPolicy(ctx); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for ResetTransferPolicy, got %v", err)
	}
	maxConc := 2
	if _, err := cli.UpdateGuardPolicy(ctx, protocol.GuardPolicyUpdateReq{ClusterMaxConcurrency: &maxConc}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for UpdateGuardPolicy, got %v", err)
	}
	if _, err := cli.ResetGuardPolicy(ctx); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for ResetGuardPolicy, got %v", err)
	}
	if _, err := cli.UnlockGuardBreakers(ctx, protocol.GuardUnlockReq{All: true}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for UnlockGuardBreakers, got %v", err)
	}
	if _, err := cli.DeleteTenant(ctx, "cl1", "t1"); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for DeleteTenant, got %v", err)
	}
	if _, err := cli.DeleteTenant(authCtx, "cl1", "t1"); err != nil {
		t.Fatalf("DeleteTenant with passphrase failed: %v", err)
	}
	if _, err := cli.DeleteCluster(ctx, "cl1", true); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for DeleteCluster, got %v", err)
	}
	if _, err := cli.DeleteCluster(authCtx, "cl1", true); err != nil {
		t.Fatalf("DeleteCluster with passphrase failed: %v", err)
	}
	if err := cli.DeleteOCPSource(ctx, "ocp1"); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for DeleteOCPSource, got %v", err)
	}
	if err := cli.DeleteOCPSource(authCtx, "ocp1"); err != nil {
		t.Fatalf("DeleteOCPSource with passphrase failed: %v", err)
	}
}

func TestVaultPolicyLiveManagementAndHandoffRedaction(t *testing.T) {
	ctx := context.Background()
	const pass1 = "InitPass#1"
	const pass2 = "NewPass#2"
	srv, cli, _, _ := startVaultPolicyTestServer(t, config.EnvProd, pass1)

	// 测试 applyProvisionHandoffGuard 联动：未验口令时隐藏 SecurityText，已验口令时保留
	respRedacted := &protocol.ProvisionExecResp{
		Handoff: &protocol.ProvisionHandoffResp{SecurityText: "SECRET_LINE", DevText: "DEV_LINE"},
	}
	srv.applyProvisionHandoffGuard(respRedacted, false)
	if !respRedacted.Handoff.SecurityTextRedacted || respRedacted.Handoff.SecurityText != "" {
		t.Fatalf("expected SecurityText redacted when unverified, got %+v", respRedacted.Handoff)
	}

	respAllowed := &protocol.ProvisionExecResp{
		Handoff: &protocol.ProvisionHandoffResp{SecurityText: "SECRET_LINE", DevText: "DEV_LINE"},
	}
	srv.applyProvisionHandoffGuard(respAllowed, true)
	if respAllowed.Handoff.SecurityTextRedacted || respAllowed.Handoff.SecurityText != "SECRET_LINE" {
		t.Fatalf("expected SecurityText preserved when verified in same flow, got %+v", respAllowed.Handoff)
	}

	// 修改分组开关未带旧口令必须被拒
	g := protocol.VaultGuards{Reveal: true, SecretMutate: false, RemoteChange: false, LocalAdmin: false}
	if _, err := cli.UpdateVaultPolicy(ctx, protocol.VaultPolicyUpdateReq{Action: "update_guards", Guards: &g}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required when updating policy without old passphrase, got %v", err)
	}

	// 带错口令必须返回 invalid_vault_passphrase
	if _, err := cli.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, "wrong"), protocol.VaultPolicyUpdateReq{Action: "update_guards", Guards: &g}); !client.IsInvalidVaultPassphrase(err) {
		t.Fatalf("expected invalid_vault_passphrase on wrong passphrase, got %v", err)
	}

	// 带正确口令关闭 secret_mutate 分组并调整阅后即焚倒计时，立即生效
	burnSec := 45
	pol, err := cli.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, pass1), protocol.VaultPolicyUpdateReq{
		Action: "update_guards", Guards: &g, RevealBurnSeconds: &burnSec,
	})
	if err != nil {
		t.Fatalf("update_guards failed: %v", err)
	}
	if !pol.HasOverrides || pol.Guards.SecretMutate || pol.RevealBurnSeconds != 45 {
		t.Fatalf("expected secret_mutate disabled and RevealBurnSeconds=45 after update, got %+v", pol)
	}
	profBurn, _ := cli.SessionProfile(ctx)
	if profBurn.RevealBurnSeconds != 45 {
		t.Fatalf("SessionProfile RevealBurnSeconds should sync to 45, got %d", profBurn.RevealBurnSeconds)
	}
	if _, err := cli.RotateKey(ctx); err != nil {
		t.Fatalf("RotateKey should succeed without passphrase after disabling secret_mutate: %v", err)
	}

	// 在线修改 Vault 密码
	if _, err := cli.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, pass1), protocol.VaultPolicyUpdateReq{
		Action: "change_passphrase", NewPassphrase: pass2,
	}); err != nil {
		t.Fatalf("change_passphrase failed: %v", err)
	}
	// 旧口令失效
	if _, err := cli.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, pass1), protocol.VaultPolicyUpdateReq{Action: "disable"}); !client.IsInvalidVaultPassphrase(err) {
		t.Fatalf("expected old passphrase invalid after change, got %v", err)
	}
	// 新口令关闭门禁
	pol, err = cli.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, pass2), protocol.VaultPolicyUpdateReq{Action: "disable"})
	if err != nil || pol.Enabled || pol.HasPassphrase {
		t.Fatalf("disable failed: %+v err=%v", pol, err)
	}
	// 关闭门禁后重新启用无需旧口令
	pol, err = cli.UpdateVaultPolicy(ctx, protocol.VaultPolicyUpdateReq{Action: "enable", NewPassphrase: "ReEnabled#3"})
	if err != nil || !pol.Enabled || !pol.HasPassphrase {
		t.Fatalf("re-enable failed: %+v err=%v", pol, err)
	}

	// 未启用口令时在线 enable 兼设分组，reset 仅重置分组与倒计时，不得误关 Enabled
	_, cli2, _, _ := startVaultPolicyTestServer(t, config.EnvProd, "")
	burnCustom := 60
	pol2, err := cli2.UpdateVaultPolicy(ctx, protocol.VaultPolicyUpdateReq{
		Action:        "enable",
		NewPassphrase: "OnlineEnable#1",
		Guards:        &protocol.VaultGuards{Reveal: true, SecretMutate: false, RemoteChange: false, LocalAdmin: false},
	})
	if err != nil || !pol2.Enabled || pol2.Guards.SecretMutate {
		t.Fatalf("online enable from disabled config failed: %+v err=%v", pol2, err)
	}
	_, err = cli2.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, "OnlineEnable#1"), protocol.VaultPolicyUpdateReq{
		Action: "update_guards", RevealBurnSeconds: &burnCustom,
	})
	if err != nil {
		t.Fatalf("update RevealBurnSeconds failed: %v", err)
	}
	pol2, err = cli2.UpdateVaultPolicy(client.WithVaultPassphrase(ctx, "OnlineEnable#1"), protocol.VaultPolicyUpdateReq{
		Action: "reset", ResetOverrides: true,
	})
	if err != nil || !pol2.Enabled || !pol2.Guards.SecretMutate || !pol2.Guards.RemoteChange || !pol2.Guards.LocalAdmin || pol2.RevealBurnSeconds != DefaultRevealBurnSeconds {
		t.Fatalf("reset guards should keep Enabled=true and restore prod defaults, got %+v err=%v", pol2, err)
	}
}

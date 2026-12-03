package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

func TestGuardManagerConcurrencyAndCooldown(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg, _ := config.DefaultConfig(config.EnvProd)
	g := NewGuardManager(cfg, st)

	// 缩短排队等待为 1 秒以加快并发超限单测
	qw := 1
	if err := st.SaveGuardPolicyOverride(protocol.GuardPolicyUpdateReq{QueueWaitSeconds: &qw}); err != nil {
		t.Fatal(err)
	}

	// 1. sys 租户 prod 默认严格串行 (1)
	rel1, err := g.BeforeOpen(context.Background(), ob.SessionMeta{
		ClusterName: "c1", TenantName: "sys", Username: "root", Op: "baseline", OSUser: "root",
	})
	if err != nil {
		t.Fatalf("first sys lease should succeed: %v", err)
	}
	_, err = g.BeforeOpen(context.Background(), ob.SessionMeta{
		ClusterName: "c1", TenantName: "sys", Username: "root", Op: "coverage", OSUser: "root",
	})
	if !ob.IsConcurrencyLimitError(err) {
		t.Fatalf("second concurrent sys lease should hit ConcurrencyLimitError, got %v", err)
	}
	rel1()

	// 释放后再次申请应立即可用
	rel2, err := g.BeforeOpen(context.Background(), ob.SessionMeta{
		ClusterName: "c1", TenantName: "sys", Username: "root",
	})
	if err != nil {
		t.Fatalf("sys lease after release should succeed: %v", err)
	}
	rel2()

	// 2. 导数任务闸门：prod 默认单租户=1、全局=2，超限立即拒绝
	tr1, err := g.AcquireTransferSlot("dump-1", "c1", "t1", "ro", "obuser", "dump")
	if err != nil {
		t.Fatalf("first transfer slot failed: %v", err)
	}
	if _, err := g.AcquireTransferSlot("dump-2", "c1", "t1", "ro", "obuser", "dump"); err == nil {
		t.Fatalf("expected same-tenant 2nd transfer slot to be rejected")
	}
	tr2, err := g.AcquireTransferSlot("dump-3", "c1", "t2", "ro", "obuser", "dump")
	if err != nil {
		t.Fatalf("2nd tenant transfer slot should succeed: %v", err)
	}
	if _, err := g.AcquireTransferSlot("dump-4", "c2", "t3", "ro", "obuser", "dump"); err == nil {
		t.Fatalf("expected 3rd global transfer slot to be rejected")
	}
	tr1()
	tr2()

	// 3. 认证失败累计触发冷却 + 网络错误不计入认证失败 + BypassCooldown/成功清零
	meta := ob.SessionMeta{ClusterName: "c1", TenantName: "sys", Username: "root"}
	g.ReportOpenResult(meta, context.DeadlineExceeded) // connectivity error must NOT count
	if br, _ := st.GetAuthBreaker("c1", "sys", "root"); br != nil {
		t.Fatalf("connectivity error should not record auth failure, got %+v", br)
	}

	g.ReportOpenResult(meta, errors.New("Error 1045 (28000): Access denied"))
	g.ReportOpenResult(meta, errors.New("Error 1045 (28000): Access denied"))

	_, err = g.BeforeOpen(context.Background(), meta)
	if !ob.IsCooldownError(err) {
		t.Fatalf("expected CooldownError after 2 sys auth failures, got %v", err)
	}

	// BypassCooldown 用于新密码验证并成功后清零
	bypassMeta := meta
	bypassMeta.BypassCooldown = true
	relBypass, err := g.BeforeOpen(context.Background(), bypassMeta)
	if err != nil {
		t.Fatalf("BypassCooldown should pass BeforeOpen: %v", err)
	}
	relBypass()
	g.ReportOpenResult(bypassMeta, nil)

	if br, _ := st.GetAuthBreaker("c1", "sys", "root"); br != nil {
		t.Fatalf("expected breaker cleared after successful open, got %+v", br)
	}
}

func TestGuardHTTPRoutesAndAutoClearOnCredentialUpdate(t *testing.T) {
	ctx := context.Background()
	const pass = "GuardVault#1"
	srv, cli, st, cp := startVaultPolicyTestServer(t, config.EnvProd, pass)
	authCtx := client.WithVaultPassphrase(ctx, pass)

	if err := cli.UpsertCluster(ctx, protocol.ClusterUpsertReq{
		ClusterName: "clg", SourceType: "direct", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883,
	}); err != nil {
		t.Fatal(err)
	}
	// 制造一条冷却熔断记录
	if _, err := st.RecordAuthFailure("clg", "sys", "root", 2, 10*time.Minute, true, "Error 1045"); err != nil {
		t.Fatal(err)
	}

	stResp, err := cli.GetGuardStatus(ctx)
	if err != nil || len(stResp.Breakers) != 1 || stResp.Policy.SysMaxConcurrency != 1 {
		t.Fatalf("unexpected GetGuardStatus: resp=%+v err=%v", stResp, err)
	}

	// 更新正确的 sys 密码应绕过旧冷却验证并自动清除熔断记录
	cp.fakeSysProber.valid["clg:sys:root"] = "NewSysPwd#1"
	if err := cli.SetClusterSys(ctx, protocol.ClusterSetSysReq{
		ClusterName: "clg", Username: "root", Password: "NewSysPwd#1", SkipVerify: false,
	}); err != nil {
		t.Fatalf("SetClusterSys with new password should bypass cooldown and succeed: %v", err)
	}
	if br, _ := st.GetAuthBreaker("clg", "sys", "root"); br != nil {
		t.Fatalf("expected breaker auto-cleared after SetClusterSys, got %+v", br)
	}

	// 热调整策略与解锁受 Vault local_admin 门禁保护
	newMax := 3
	newProbe := 7
	if _, err := cli.UpdateGuardPolicy(ctx, protocol.GuardPolicyUpdateReq{SysMaxConcurrency: &newMax}); !client.IsVaultPassphraseRequired(err) {
		t.Fatalf("expected vault_passphrase_required for UpdateGuardPolicy, got %v", err)
	}
	pol, err := cli.UpdateGuardPolicy(authCtx, protocol.GuardPolicyUpdateReq{
		SysMaxConcurrency:       &newMax,
		MaxOnboardProbeAttempts: &newProbe,
	})
	if err != nil || pol.SysMaxConcurrency != 3 || pol.MaxOnboardProbeAttempts != 7 || !pol.HasOverrides {
		t.Fatalf("UpdateGuardPolicy failed: pol=%+v err=%v", pol, err)
	}
	if _, err := cli.ResetGuardPolicy(authCtx); err != nil {
		t.Fatalf("ResetGuardPolicy failed: %v", err)
	}
	rstPol := srv.guard.ResolvePolicy()
	if rstPol.SysMaxConcurrency != 1 || rstPol.MaxOnboardProbeAttempts != 3 {
		t.Fatalf("expected reset back to prod defaults (sys=1, probe=3), got %+v", rstPol)
	}
}

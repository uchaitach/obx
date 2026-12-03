package store

import (
	"path/filepath"
	"testing"
	"time"

	"obtool/internal/protocol"
)

func TestGuardPolicyOverrideAndAuthBreakers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "obx.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 1. 护栏策略热覆写保存、部分更新与重置
	sysMax := 2
	cooldown := 15
	if err := st.SaveGuardPolicyOverride(protocol.GuardPolicyUpdateReq{
		SysMaxConcurrency:   &sysMax,
		AuthCooldownMinutes: &cooldown,
	}); err != nil {
		t.Fatalf("SaveGuardPolicyOverride: %v", err)
	}
	ov, updatedAt, err := st.GetGuardPolicyOverride()
	if err != nil || ov == nil || updatedAt == "" {
		t.Fatalf("GetGuardPolicyOverride failed: ov=%+v updatedAt=%q err=%v", ov, updatedAt, err)
	}
	if *ov.SysMaxConcurrency != 2 || *ov.AuthCooldownMinutes != 15 {
		t.Fatalf("unexpected override values: %+v", ov)
	}

	execRows := 5000
	if err := st.SaveGuardPolicyOverride(protocol.GuardPolicyUpdateReq{ExecMaxRows: &execRows}); err != nil {
		t.Fatalf("merge SaveGuardPolicyOverride: %v", err)
	}
	ov2, _, _ := st.GetGuardPolicyOverride()
	if *ov2.SysMaxConcurrency != 2 || *ov2.ExecMaxRows != 5000 {
		t.Fatalf("partial merge failed: %+v", ov2)
	}
	if err := st.ResetGuardPolicyOverride(); err != nil {
		t.Fatalf("ResetGuardPolicyOverride: %v", err)
	}
	ov3, _, _ := st.GetGuardPolicyOverride()
	if ov3 != nil {
		t.Fatalf("expected nil override after reset, got %+v", ov3)
	}

	// 2. 认证失败计数、阈值触发冷却、跨重启持久化、手动解锁与清零
	b1, err := st.RecordAuthFailure("c1", "sys", "root", 2, 10*time.Minute, false, "Error 1045")
	if err != nil || b1.FailCount != 1 || b1.IsActive {
		t.Fatalf("1st failure should not trigger cooldown: %+v err=%v", b1, err)
	}
	b2, err := st.RecordAuthFailure("c1", "sys", "root", 2, 10*time.Minute, false, "Error 1045")
	if err != nil || b2.FailCount != 2 || !b2.IsActive || b2.CooldownUntil == "" {
		t.Fatalf("2nd failure should trigger cooldown: %+v err=%v", b2, err)
	}

	// 模拟重启 store 后熔断仍然生效
	_ = st.Close()
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	got, err := st2.GetAuthBreaker("c1", "sys", "root")
	if err != nil || got == nil || !got.IsActive || got.FailCount != 2 {
		t.Fatalf("cooldown should persist across reopen: got=%+v err=%v", got, err)
	}

	// 强制锁号 1 次即触发冷却
	if _, err := st2.RecordAuthFailure("c1", "t1", "ro_user", 5, 10*time.Minute, true, "ORA-28000: locked"); err != nil {
		t.Fatalf("force lock record failed: %v", err)
	}
	list, err := st2.ListAuthBreakers(true)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 active breakers, got %+v err=%v", list, err)
	}

	// 单项解锁 + 清零
	n, err := st2.UnlockAuthBreakers("c1", "sys", "root", false)
	if err != nil || n != 1 {
		t.Fatalf("UnlockAuthBreakers failed: n=%d err=%v", n, err)
	}
	if err := st2.ClearAuthBreaker("c1", "t1", "ro_user"); err != nil {
		t.Fatalf("ClearAuthBreaker failed: %v", err)
	}
	listAfter, _ := st2.ListAuthBreakers(false)
	if len(listAfter) != 0 {
		t.Fatalf("expected 0 breakers after unlock+clear, got %+v", listAfter)
	}
}

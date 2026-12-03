package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"obtool/internal/protocol"
)

func TestProvisionWizardStateBackNavigationAndApplicability(t *testing.T) {
	prof := &protocol.SessionProfile{Env: "prod", Role: "admin"}
	st := newProvisionWizardState(prof, "")
	meta44 := &protocol.ProvisionMetaResp{
		ClusterName:      "ob44_c",
		OBVersion:        "4.4.0.0",
		SupportsLoadType: true,
		ExistingTenants:  []string{"sys", "t_existing"},
		UnitSpecs:        []protocol.OCPUnitSpecInfo{{Name: "4C16G"}},
		PrimaryZoneOptions: []protocol.PrimaryZoneOption{
			{PrimaryZone: "zone1;zone2", Recommended: true},
		},
	}
	st.applyClusterMeta(meta44)
	st.req.TenantName = "t_pay"
	st.bizDBNames = []string{"db1", "db2"}
	st.bizUsernames = []string{"u1", "u2"}
	st.bizPwdStrategy = "prompt"
	st.adminChoiceID = "prompt"
	st.req.RoleOverrides = []protocol.ProvisionRoleOverride{
		{RoleKey: "readonly", Enabled: true, PasswordStrategy: "prompt"},
	}
	st.syncBizUsers()

	// 验证每一步前进再后退都能精确回到上一真实屏幕，绝不跳过中间子步或直接退出
	var forward []provWizardStep
	cur := st.firstStep()
	for cur != pwStepDryRun {
		forward = append(forward, cur)
		cur = st.nextStep(cur)
	}
	if len(forward) < 15 {
		t.Fatalf("expected full applicable step chain on OB 4.4 MySQL multi-db/user prompt, got %d steps", len(forward))
	}

	// 从 pwStepDryRun 逐级回退，应精确与 forward 逆序一致
	backCur := pwStepDryRun
	for i := len(forward) - 1; i >= 0; i-- {
		prev, ok := st.prevStep(backCur)
		if !ok || prev != forward[i] {
			t.Fatalf("step back mismatch at idx %d: got (%v, %v), want %v", i, prev, ok, forward[i])
		}
		backCur = prev
	}
	if _, ok := st.prevStep(forward[0]); ok {
		t.Fatalf("expected prevStep from firstStep to return ok=false")
	}

	// 切换到 Oracle + OB 4.2 时，Workload / Collation / LoadType / BizDBs / BizDBMapping 自动跳过
	st.applyClusterMeta(&protocol.ProvisionMetaResp{
		ClusterName:      "ob42_c",
		OBVersion:        "4.2.5.3",
		SupportsLoadType: false,
	})
	st.switchCompatMode("oracle")
	if st.req.Collation != "" || len(st.req.BizDatabases) != 0 {
		t.Fatalf("expected oracle switch to clear collation & bizDBs, got col=%q dbs=%v", st.req.Collation, st.req.BizDatabases)
	}
	for _, hidden := range []provWizardStep{pwStepWorkload, pwStepCollation, pwStepLoadType, pwStepBizDBs, pwStepBizDBMapping} {
		if st.isStepApplicable(hidden) {
			t.Fatalf("expected step %v to be skipped on OB 4.2 Oracle", hidden)
		}
	}
}

func TestProvisionWizardValidationAndClusterSwitch(t *testing.T) {
	prof := &protocol.SessionProfile{Env: "prod", Role: "admin"}
	st := newProvisionWizardState(prof, "")
	st.applyClusterMeta(&protocol.ProvisionMetaResp{
		ClusterName:      "c1",
		OBVersion:        "4.3.5.3",
		SupportsLoadType: true,
		ExistingTenants:  []string{"sys", "t_Pay_Old"},
		UnitSpecs:        []protocol.OCPUnitSpecInfo{{Name: "4C16G"}},
		PrimaryZoneOptions: []protocol.PrimaryZoneOption{
			{PrimaryZone: "zone1;zone2", Recommended: true},
		},
	})
	st.req.UnitSpecName = "4C16G"
	st.req.PrimaryZone = "zone1;zone2"
	st.req.BaselineName = "ob4.3-mysql"

	if err := st.validateTenantNameInput("sys"); err == nil {
		t.Fatalf("expected reserved sys tenant rejection")
	}
	if err := st.validateTenantNameInput("123bad"); err == nil {
		t.Fatalf("expected invalid identifier rejection")
	}
	if err := st.validateTenantNameInput("t_pay_old"); err == nil || !strings.Contains(err.Error(), "已存在同名租户") {
		t.Fatalf("expected case-insensitive existing tenant conflict, got %v", err)
	}
	if err := st.validateTenantNameInput("t_new"); err != nil {
		t.Fatalf("unexpected error for valid new tenant: %v", err)
	}
	if err := st.validateBizDBsInput("db1,DB1"); err == nil {
		t.Fatalf("expected duplicate db rejection")
	}
	if err := st.validateBizUsersInput("app_rw,app_rw"); err == nil {
		t.Fatalf("expected duplicate user rejection")
	}

	// 切换字符集时自动同步默认字符序
	st.switchCharset("gbk")
	if st.req.Collation != "gbk_chinese_ci" {
		t.Fatalf("expected gbk default collation gbk_chinese_ci, got %q", st.req.Collation)
	}

	// 切换集群时自动重置失效的规格/PrimaryZone/基线
	st.applyClusterMeta(&protocol.ProvisionMetaResp{
		ClusterName:      "c2",
		OBVersion:        "4.2.5.3",
		SupportsLoadType: false,
		UnitSpecs:        []protocol.OCPUnitSpecInfo{{Name: "8C32G"}},
		PrimaryZoneOptions: []protocol.PrimaryZoneOption{
			{PrimaryZone: "z1;z2", Recommended: true},
		},
	})
	if st.req.UnitSpecName != "" || st.req.PrimaryZone != "" || st.req.BaselineName != "" {
		t.Fatalf("expected cluster switch to reset incompatible spec/pz/baseline, got %+v", st.req)
	}
}

func TestPrintProvisionDryRunCardShowsCollationAndSkipLabels(t *testing.T) {
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = oldStdout }()

	printProvisionDryRunCard(&protocol.ProvisionPlanResp{
		ClusterName:  "apv4",
		OBVersion:    "4.3.5.3",
		TenantName:   "t_col",
		SystemAlias:  "测试系统",
		CompatMode:   "mysql",
		UnitSpecName: "4C16G",
		UnitCount:    1,
		Zones:        []string{"zone1", "zone2"},
		PrimaryZone:  "zone1;zone2",
		Whitelist:    "%",
		Charset:      "utf8mb4",
		Collation:    "utf8mb4_bin",
		OCPLoadType:  "",
		BaselineName: "",
	})
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	out := buf.String()

	if !strings.Contains(out, "utf8mb4 / utf8mb4_bin") {
		t.Fatalf("expected charset/collation in Dry-Run card, got:\n%s", out)
	}
	if !strings.Contains(out, "OCP loadType : (不传)") {
		t.Fatalf("expected (不传) loadType label on OB 4.3, got:\n%s", out)
	}
	if !strings.Contains(out, "基线=(暂不套用)") {
		t.Fatalf("expected (暂不套用) baseline label, got:\n%s", out)
	}
}

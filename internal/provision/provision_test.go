package provision

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obtool/internal/ocp"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/vault"
)

type fakeOCP struct {
	lastReq ocp.CreateTenantReq
	calls   int
}

func (f *fakeOCP) CreateTenant(_ context.Context, _ int64, req ocp.CreateTenantReq) (*ocp.TaskInstance, error) {
	f.calls++
	f.lastReq = req
	return &ocp.TaskInstance{ID: 8801, Name: "Create tenant", Status: "RUNNING"}, nil
}

func (f *fakeOCP) WaitTask(_ context.Context, taskID int64, _ time.Duration) (*ocp.TaskInstance, error) {
	return &ocp.TaskInstance{ID: taskID, Status: "SUCCESSFUL"}, nil
}

type fakeSQLConn struct {
	execed      []string
	failOnSub   string
	failOnceHit bool
}

func (c *fakeSQLConn) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	c.execed = append(c.execed, query)
	if c.failOnSub != "" && !c.failOnceHit && strings.Contains(query, c.failOnSub) {
		c.failOnceHit = true
		return nil, errors.New("injected transient parameter error")
	}
	return nil, nil
}
func (c *fakeSQLConn) Close() error { return nil }

type fakeSQLOpener struct {
	conn *fakeSQLConn
}

func (o *fakeSQLOpener) OpenAdmin(_ context.Context, _ store.ClusterRecord, _, _, _, _ string) (SQLConn, error) {
	return o.conn, nil
}

func TestRecommendPrimaryZonesAndPasswordSafety(t *testing.T) {
	// Strong password excludes shell/OB dangerous chars
	for i := 0; i < 20; i++ {
		p, err := GenerateStrongPassword(18)
		if err != nil || len(p) != 18 {
			t.Fatalf("GenerateStrongPassword failed: %q err=%v", p, err)
		}
		if strings.ContainsAny(p, "@#'\"$`\\ ") {
			t.Fatalf("generated password contains forbidden char: %q", p)
		}
	}

	if SupportsLoadType("4.2.5.3") || SupportsLoadType("3.2.4.8") {
		t.Fatalf("4.2 and 3.2 must NOT support loadType")
	}
	if !SupportsLoadType("4.3.5.3") || !SupportsLoadType("4.4.0.0") {
		t.Fatalf("4.3 and 4.4 MUST support loadType")
	}

	// 6 tenants on zone1, 4 tenants on zone2 -> MUST recommend zone2;zone1 (ignoring zone3)
	existing := []ocp.TenantItem{
		{Name: "t1", PrimaryZone: "zone1;zone2"},
		{Name: "t2", PrimaryZone: "zone1;zone2"},
		{Name: "t3", PrimaryZone: "zone1;zone2;zone3"},
		{Name: "t4", PrimaryZone: "zone1;zone2"},
		{Name: "t5", PrimaryZone: "zone1;zone2"},
		{Name: "t6", PrimaryZone: "zone1;zone2"},
		{Name: "t7", PrimaryZone: "zone2;zone1"},
		{Name: "t8", PrimaryZone: "zone2;zone1"},
		{Name: "t9", PrimaryZone: "zone2;zone1"},
		{Name: "t10", PrimaryZone: "zone2;zone1"},
		{Name: "sys", PrimaryZone: "zone1;zone2;zone3"},
	}
	opts, counts := RecommendPrimaryZones([]string{"zone1", "zone2", "zone3"}, existing)
	if counts["zone1"] != 6 || counts["zone2"] != 4 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
	if len(opts) < 2 || opts[0].PrimaryZone != "zone2;zone1" || !opts[0].Recommended {
		t.Fatalf("expected zone2;zone1 recommended first, got %+v", opts)
	}
}

func TestExecuteFailResumeAndDualHandoff(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key, err := vault.GenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	defer v.Close()

	// Seed a cluster
	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "apv4", SourceType: "ocp", OCPClusterID: 102, OBVersion: "4.3.5.3",
		OBProxyHost: "170.130.99.171", OBProxyPort: 2883, SysUser: "root",
	}); err != nil {
		t.Fatalf("upsert cluster: %v", err)
	}
	cl, _ := st.GetClusterByName("apv4")

	// Save fixed vault presets for admin and readonly
	for name, pwd := range map[string]string{
		"admin_default":    "FixedAdmin#2026",
		"readonly_default": "FixedRO#2026",
	} {
		ct, nonce, _ := v.Encrypt([]byte(pwd), vault.PresetAAD(name))
		if err := st.UpsertSecretPreset(name, "preset", ct, nonce); err != nil {
			t.Fatalf("save preset %s: %v", name, err)
		}
	}

	// Reject RANDOM or comma in PrimaryZone
	if _, err := BuildPlan(st, *cl, []string{"zone1", "zone2", "zone3"}, protocol.ProvisionReq{
		ClusterName: "apv4", TenantName: "t_bad", CompatMode: "mysql", WorkloadType: "tp",
		UnitSpecName: "4C16G", PrimaryZone: "zone1,zone2",
	}); err == nil {
		t.Fatalf("expected error on comma in PrimaryZone")
	}

	// Fail fast before calling OCP if requested vault_preset does not exist
	fOCP := &fakeOCP{}
	fConn := &fakeSQLConn{failOnSub: "undo_retention"}
	_, err = Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: fOCP, SQLOpener: &fakeSQLOpener{conn: fConn},
		Cluster: *cl, Zones: []string{"zone1", "zone2", "zone3"},
		Request: protocol.ProvisionReq{
			ClusterName: "apv4", TenantName: "t_missing_preset", CompatMode: "mysql", WorkloadType: "tp",
			UnitSpecName: "4C16G", PrimaryZone: "zone2;zone1",
			AdminPwdStrategy: "vault_preset", AdminPwdPreset: "not_exists_preset",
		},
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err == nil || fOCP.calls != 0 {
		t.Fatalf("expected fail-fast before OCP call on missing preset, err=%v ocpCalls=%d", err, fOCP.calls)
	}

	// Full Execute with injected transient error on tenant_param undo_retention
	req := protocol.ProvisionReq{
		ClusterName:      "apv4",
		TenantName:       "t_pay",
		SystemAlias:      "核心支付系统",
		CompatMode:       "mysql",
		WorkloadType:     "tp",
		UnitSpecName:     "4C16G",
		PrimaryZone:      "zone2;zone1",
		BizDatabases:     []string{"db_order", "db_pay"},
		AdminPwdStrategy: "vault_preset",
		AdminPwdPreset:   "admin_default",
		BizUsers: []protocol.ProvisionBizUserSpec{
			{Username: "order_rw", Databases: []string{"db_order"}, PasswordStrategy: "random"},
			{Username: "pay_rw", Databases: []string{"db_pay"}, PasswordStrategy: "random"},
		},
		RoleOverrides: []protocol.ProvisionRoleOverride{
			{RoleKey: "readonly", Enabled: true, PasswordStrategy: "vault_preset", PasswordPreset: "readonly_default"},
			{RoleKey: "sync", Enabled: true, PasswordStrategy: "random"},
			{RoleKey: "monitor", Enabled: false},
			{RoleKey: "archive", Enabled: false},
		},
	}

	execResp, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: fOCP, SQLOpener: &fakeSQLOpener{conn: fConn},
		Cluster: *cl, Zones: []string{"zone1", "zone2", "zone3"},
		Request: req, OSUser: "root", Env: "prod",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err == nil {
		t.Fatalf("expected injected failure during Phase 2")
	}
	if execResp == nil || execResp.Job.Stage != "failed" {
		t.Fatalf("expected failed job info, got %+v", execResp)
	}
	if fOCP.lastReq.LoadType != "EXPRESS_OLTP" || fOCP.lastReq.PrimaryZone != "zone2;zone1" || fOCP.lastReq.Whitelist != "%" {
		t.Fatalf("unexpected OCP request payload: %+v", fOCP.lastReq)
	}

	// Verify tenant & admin password already persisted in DB before Phase 2 failed
	jobRec, _ := st.GetProvisionJob(execResp.Job.ID)
	if strings.Contains(jobRec.PlanJSON, "FixedAdmin#2026") || strings.Contains(jobRec.PlanJSON, "FixedRO#2026") {
		t.Fatalf("plan_json leaked plaintext password!")
	}

	// Verify MySQL biz users received GRANT SELECT ON *.*
	allSQL := strings.Join(fConn.execed, "\n")
	if !strings.Contains(allSQL, "GRANT SELECT ON *.* TO 'order_rw'@'%'") || !strings.Contains(allSQL, "GRANT SELECT ON *.* TO 'pay_rw'@'%'") {
		t.Fatalf("expected biz users to receive global SELECT ON *.*, got SQL:\n%s", allSQL)
	}

	// Resume idempotently -> should complete cleanly!
	resumeResp, err := Resume(context.Background(), st, v, &fakeSQLOpener{conn: fConn}, execResp.Job.ID, "prod", 3, time.Millisecond)
	if err != nil {
		t.Fatalf("Resume failed: %v", err)
	}
	if resumeResp.Job.Stage != "completed" || resumeResp.Handoff == nil {
		t.Fatalf("expected completed job with handoff, got %+v", resumeResp)
	}

	// Verify Dual Handoff strict security boundaries:
	// 1) Security handoff contains ONLY biz users (order_rw, pay_rw) + system alias, NEVER admin or ops users!
	sec := resumeResp.Handoff.SecurityText
	if !strings.Contains(sec, "核心支付系统") || !strings.Contains(sec, "order_rw@t_pay#apv4") || !strings.Contains(sec, "pay_rw@t_pay#apv4") {
		t.Fatalf("security handoff missing expected biz users:\n%s", sec)
	}
	for _, forbidden := range []string{"root@t_pay", "ro_t_pay", "sync_t_pay", "FixedAdmin#2026", "FixedRO#2026"} {
		if strings.Contains(sec, forbidden) {
			t.Fatalf("security handoff MUST NOT include admin/ops account %q:\n%s", forbidden, sec)
		}
	}

	// 2) Dev handoff contains biz users (NO password, with reminder) + readonly user (with FixedRO#2026) + obx conn
	dev := resumeResp.Handoff.DevText
	if !strings.Contains(dev, "密码请提交安全服务流程申请") || !strings.Contains(dev, "obx conn apv4/t_pay -u order_rw") || !strings.Contains(dev, "FixedRO#2026") {
		t.Fatalf("dev handoff missing expected fields:\n%s", dev)
	}
	// Extract biz password from security handoff and assert it does NOT appear in dev handoff!
	for _, line := range strings.Split(sec, "\n") {
		if strings.HasPrefix(line, "order_rw@t_pay#apv4") {
			fields := strings.Fields(line)
			if len(fields) == 2 && strings.Contains(dev, fields[1]) {
				t.Fatalf("dev handoff leaked business password %q!\n%s", fields[1], dev)
			}
		}
	}
}

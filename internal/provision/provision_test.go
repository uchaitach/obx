package provision

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obtool/internal/ob"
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
	execed         []string
	failOnSub      string
	failOnceHit    bool
	alwaysFailSubs []string
	existingTables [][2]string // [schema, table]
	existingUsers  []string
	queryErr       error
}

func (c *fakeSQLConn) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	c.execed = append(c.execed, query)
	for _, sub := range c.alwaysFailSubs {
		if sub != "" && strings.Contains(query, sub) {
			return nil, errors.New("injected persistent error: " + sub)
		}
	}
	if c.failOnSub != "" && !c.failOnceHit && strings.Contains(query, c.failOnSub) {
		c.failOnceHit = true
		return nil, errors.New("injected transient core error")
	}
	return nil, nil
}
func (c *fakeSQLConn) QueryContext(_ context.Context, query string) (*ob.QueryResult, error) {
	if c.queryErr != nil {
		return nil, c.queryErr
	}
	res := &ob.QueryResult{}
	low := strings.ToLower(query)
	if strings.Contains(low, "information_schema.tables") || strings.Contains(low, "dba_tables") {
		res.Columns = []string{"schema", "table"}
		for _, tb := range c.existingTables {
			res.Rows = append(res.Rows, []ob.Cell{
				{Valid: true, Text: tb[0]},
				{Valid: true, Text: tb[1]},
			})
		}
		return res, nil
	}
	if strings.Contains(low, "mysql.user") || strings.Contains(low, "dba_users") {
		res.Columns = []string{"user"}
		for _, u := range c.existingUsers {
			res.Rows = append(res.Rows, []ob.Cell{{Valid: true, Text: u}})
		}
		return res, nil
	}
	return res, nil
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

	if SupportsLoadType("3.2.4.8") || SupportsLoadType("4.2.1.8") || SupportsLoadType("4.2.4.9") {
		t.Fatalf("OB < 4.2.5.0 must NOT support loadType")
	}
	if !SupportsLoadType("4.2.5.0") || !SupportsLoadType("4.2.5.3") || !SupportsLoadType("4.3.5.3") || !SupportsLoadType("4.4.2.3") {
		t.Fatalf("4.2.5+, 4.3 and 4.4 MUST support loadType")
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
		ClusterName: "apv4", TenantName: "t_bad", CompatMode: "mysql",
		UnitSpecName: "4C16G", PrimaryZone: "zone1,zone2",
	}); err == nil {
		t.Fatalf("expected error on comma in PrimaryZone")
	}

	// OB >= 4.4 MUST require workload_type in (oltp, htap, olap)
	if _, err := BuildPlan(st, store.ClusterRecord{ClusterName: "ob44", OBVersion: "4.4.0.0"}, []string{"zone1"}, protocol.ProvisionReq{
		ClusterName: "ob44", TenantName: "t_44", CompatMode: "mysql", UnitSpecName: "4C16G", PrimaryZone: "zone1",
	}); err == nil {
		t.Fatalf("expected error on OB 4.4 BuildPlan without workload_type")
	}
	if plan44, err := BuildPlan(st, store.ClusterRecord{ClusterName: "ob44", OBVersion: "4.4.0.0"}, []string{"zone1"}, protocol.ProvisionReq{
		ClusterName: "ob44", TenantName: "t_44", CompatMode: "oracle", WorkloadType: "htap", UnitSpecName: "4C16G", PrimaryZone: "zone1",
	}); err != nil || plan44.BaselineName != "ob4.4-oracle-htap" || plan44.OCPLoadType != "HTAP" {
		t.Fatalf("expected OB 4.4 oracle htap plan match, got %+v err=%v", plan44, err)
	}

	// Fail fast before calling OCP if requested vault_preset does not exist
	fOCP := &fakeOCP{}
	fConn := &fakeSQLConn{failOnSub: "CREATE USER IF NOT EXISTS 'sync_"}
	_, err = Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: fOCP, SQLOpener: &fakeSQLOpener{conn: fConn},
		Cluster: *cl, Zones: []string{"zone1", "zone2", "zone3"},
		Request: protocol.ProvisionReq{
			ClusterName: "apv4", TenantName: "t_missing_preset", CompatMode: "mysql",
			UnitSpecName: "4C16G", PrimaryZone: "zone2;zone1",
			AdminPwdStrategy: "vault_preset", AdminPwdPreset: "not_exists_preset",
		},
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err == nil || fOCP.calls != 0 {
		t.Fatalf("expected fail-fast before OCP call on missing preset, err=%v ocpCalls=%d", err, fOCP.calls)
	}

	// Full Execute with injected transient error on ops account creation (blocking core step)
	req := protocol.ProvisionReq{
		ClusterName:      "apv4",
		TenantName:       "t_pay",
		SystemAlias:      "核心支付系统",
		CompatMode:       "mysql",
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

	// 2) Dev handoff contains biz users (NO password, with reminder) + readonly user (with FixedRO#2026) + interactive obx guide (NO per-account obx conn CLI)
	dev := resumeResp.Handoff.DevText
	if !strings.Contains(dev, "密码请提交安全服务流程申请") || !strings.Contains(dev, "order_rw@t_pay#apv4") || !strings.Contains(dev, "FixedRO#2026") {
		t.Fatalf("dev handoff missing expected fields:\n%s", dev)
	}
	if !strings.Contains(dev, "跳板机免密使用:") || !strings.Contains(dev, "登录跳板机后直接输入 obx 进入交互工作台，支持搜索「t_pay」快速免密连库、运维快查与数据导出。") {
		t.Fatalf("prod dev handoff missing interactive usage guide:\n%s", dev)
	}
	if strings.Contains(dev, "obx conn") {
		t.Fatalf("dev handoff MUST NOT include per-account obx conn command:\n%s", dev)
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

func TestResumeFourGuardrails(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key, err := vault.GenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "apv4", SourceType: "ocp", OCPClusterID: 102, OBVersion: "4.3.5.3",
		OBProxyHost: "170.130.99.171", OBProxyPort: 2883, SysUser: "root",
	}); err != nil {
		t.Fatal(err)
	}

	// 护栏 1：阶段 1 ocp:create 失败的任务禁止续跑
	if err := st.CreateProvisionJob(store.ProvisionJobRecord{
		ID: "prov-phase1-fail", OSUID: 0, OSUser: "root", ClusterName: "apv4", TenantName: "t_fail1",
		CompatMode: "mysql", WorkloadType: "", OCPTaskID: 99, Stage: "failed",
		PlanJSON:  `{"cluster_name":"apv4","tenant_name":"t_fail1","compat_mode":"mysql"}`,
		StepsJSON: `[{"step_key":"ocp:create","category":"ocp","status":"failed"}]`,
	}); err != nil {
		t.Fatal(err)
	}
	p1Rec, _ := st.GetProvisionJob("prov-phase1-fail")
	if info := JobRecordToInfo(p1Rec); info.CanResume || !strings.Contains(info.ResumeBlockReason, "阶段 1 租户未创建成功") {
		t.Fatalf("phase 1 failed job must NOT be resumable, got %+v", info)
	}
	if _, err := Resume(context.Background(), st, v, &fakeSQLOpener{conn: &fakeSQLConn{}}, "prov-phase1-fail", "prod", 1, time.Millisecond); err == nil || !strings.Contains(err.Error(), "阶段 1") {
		t.Fatalf("expected phase 1 rejection on Resume, got %v", err)
	}

	// 准备一个阶段 2 在建账号 pay_rw 时中断的任务
	req := protocol.ProvisionReq{
		ClusterName:      "apv4",
		TenantName:       "t_guard",
		SystemAlias:      "护栏测试系统",
		CompatMode:       "mysql",
		UnitSpecName:     "4C16G",
		PrimaryZone:      "zone1;zone2",
		BizDatabases:     []string{"orderdb"},
		AdminPwdStrategy: "random",
		BizUsers: []protocol.ProvisionBizUserSpec{
			{Username: "pay_rw", Databases: []string{"orderdb"}, PasswordStrategy: "random"},
		},
	}
	failConn := &fakeSQLConn{failOnSub: "CREATE USER IF NOT EXISTS 'pay_rw'"}
	_, execErr := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: &fakeOCP{}, SQLOpener: &fakeSQLOpener{conn: failConn},
		Cluster: store.ClusterRecord{ID: 1, ClusterName: "apv4", OCPClusterID: 102, OBVersion: "4.3.5.3", OBProxyHost: "127.0.0.1", OBProxyPort: 2883},
		Zones:   []string{"zone1", "zone2"}, Request: req, OSUser: "root", Env: "prod",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond, RouteRetries: 2,
	})
	if execErr == nil {
		t.Fatal("expected Execute to fail on pay_rw creation")
	}
	jobs, err := st.ListProvisionJobs(10)
	if err != nil {
		t.Fatal(err)
	}
	var jobID string
	for _, j := range jobs {
		if j.TenantName == "t_guard" {
			jobID = j.ID
			break
		}
	}
	if jobID == "" {
		t.Fatal("missing t_guard job")
	}

	// 护栏 3a：远端预检发现业务库已存在业务表 -> 硬阻断且未执行任何建账号 SQL
	tableConn := &fakeSQLConn{existingTables: [][2]string{{"orderdb", "orders"}}}
	if _, err := Resume(context.Background(), st, v, &fakeSQLOpener{conn: tableConn}, jobID, "prod", 1, time.Millisecond); err == nil || !strings.Contains(err.Error(), "已存在业务表: orderdb.orders") {
		t.Fatalf("expected existing table conflict block, got %v", err)
	}
	if len(tableConn.execed) != 0 {
		t.Fatalf("expected zero SQL writes after preflight table block, got %v", tableConn.execed)
	}

	// 护栏 3b：远端预检发现未完成账号 pay_rw 已存在 -> 硬阻断且 Vault 不写入假密码
	userConn := &fakeSQLConn{existingUsers: []string{"pay_rw"}}
	if _, err := Resume(context.Background(), st, v, &fakeSQLOpener{conn: userConn}, jobID, "prod", 1, time.Millisecond); err == nil || !strings.Contains(err.Error(), "待建账号已存在于远端 OB: pay_rw") {
		t.Fatalf("expected existing user conflict block, got %v", err)
	}
	if acc, _ := st.GetTenantAccount("apv4", "t_guard", "pay_rw"); acc != nil {
		t.Fatalf("expected pay_rw NOT persisted into Vault when blocked by preflight, got %+v", acc)
	}

	// 护栏 2：超过 8 小时窗口禁止续跑
	oldNow := nowFunc
	nowFunc = func() time.Time { return time.Now().Add(9 * time.Hour) }
	recNow, _ := st.GetProvisionJob(jobID)
	if info := JobRecordToInfo(recNow); info.CanResume || !strings.Contains(info.ResumeBlockReason, "8 小时") {
		nowFunc = oldNow
		t.Fatalf("expected job expired after 8h, got %+v", info)
	}
	if _, err := Resume(context.Background(), st, v, &fakeSQLOpener{conn: &fakeSQLConn{}}, jobID, "prod", 1, time.Millisecond); err == nil || !strings.Contains(err.Error(), "8 小时") {
		nowFunc = oldNow
		t.Fatalf("expected 8h expiry error on Resume, got %v", err)
	}
	nowFunc = oldNow

	// 护栏 4：标记人工接管/作废后状态为 abandoned 且永久禁止续跑
	if err := st.CloseProvisionJob(jobID, "已由 DBA 手工补齐账号与基线"); err != nil {
		t.Fatalf("CloseProvisionJob failed: %v", err)
	}
	closedRec, _ := st.GetProvisionJob(jobID)
	if info := JobRecordToInfo(closedRec); info.Stage != "abandoned" || info.CanResume {
		t.Fatalf("expected abandoned non-resumable job, got %+v", info)
	}
	if _, err := Resume(context.Background(), st, v, &fakeSQLOpener{conn: &fakeSQLConn{}}, jobID, "prod", 1, time.Millisecond); err == nil || !strings.Contains(err.Error(), "人工接管/作废") {
		t.Fatalf("expected abandoned error on Resume, got %v", err)
	}
}

func TestCharsetCollationValidationAndSkipFlags(t *testing.T) {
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

	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "apv43", SourceType: "ocp", OCPClusterID: 201, OBVersion: "4.3.5.3",
		OBProxyHost: "127.0.0.1", OBProxyPort: 2883, SysUser: "root",
	}); err != nil {
		t.Fatalf("upsert cluster: %v", err)
	}
	cl, _ := st.GetClusterByName("apv43")

	// 1) 不再允许 utf8
	if _, err := BuildPlan(st, *cl, []string{"zone1"}, protocol.ProvisionReq{
		ClusterName: "apv43", TenantName: "t_utf8", CompatMode: "mysql",
		UnitSpecName: "4C16G", PrimaryZone: "zone1", Charset: "utf8",
	}); err == nil {
		t.Fatalf("expected error on unsupported charset utf8")
	}

	// 2) MySQL 字符序与字符集前缀不匹配应报错
	if _, err := BuildPlan(st, *cl, []string{"zone1"}, protocol.ProvisionReq{
		ClusterName: "apv43", TenantName: "t_badcol", CompatMode: "mysql",
		UnitSpecName: "4C16G", PrimaryZone: "zone1", Charset: "gbk", Collation: "utf8mb4_bin",
	}); err == nil {
		t.Fatalf("expected error on mismatched charset/collation")
	}

	// 3) Oracle 模式禁止传 collation
	if _, err := BuildPlan(st, *cl, []string{"zone1"}, protocol.ProvisionReq{
		ClusterName: "apv43", TenantName: "t_oracol", CompatMode: "oracle",
		UnitSpecName: "4C16G", PrimaryZone: "zone1", Charset: "gbk", Collation: "gbk_bin",
	}); err == nil {
		t.Fatalf("expected error when Oracle mode specifies collation")
	}

	// 4) MySQL 默认补齐 collation，显式指定 collation 时 CREATE DATABASE SQL 同步带 COLLATE
	planCustomCol, err := BuildPlan(st, *cl, []string{"zone1"}, protocol.ProvisionReq{
		ClusterName: "apv43", TenantName: "t_col", CompatMode: "mysql",
		UnitSpecName: "4C16G", PrimaryZone: "zone1", Charset: "gb18030", Collation: "gb18030_bin",
		BizDatabases: []string{"app_db"},
	})
	if err != nil {
		t.Fatalf("BuildPlan custom collation failed: %v", err)
	}
	if planCustomCol.Charset != "gb18030" || planCustomCol.Collation != "gb18030_bin" {
		t.Fatalf("unexpected charset/collation: %s/%s", planCustomCol.Charset, planCustomCol.Collation)
	}
	previewJoined := strings.Join(planCustomCol.DryRunSQLPreview, "\n")
	if !strings.Contains(previewJoined, "CREATE DATABASE IF NOT EXISTS `app_db` DEFAULT CHARACTER SET gb18030 COLLATE gb18030_bin;") {
		t.Fatalf("expected COLLATE in CREATE DATABASE SQL preview, got:\n%s", previewJoined)
	}

	// 5) SkipBaseline & SkipLoadType 必须阻止自动回填
	planSkipped, err := BuildPlan(st, *cl, []string{"zone1"}, protocol.ProvisionReq{
		ClusterName: "apv43", TenantName: "t_skip", CompatMode: "mysql",
		UnitSpecName: "4C16G", PrimaryZone: "zone1",
		SkipBaseline: true, SkipLoadType: true,
	})
	if err != nil {
		t.Fatalf("BuildPlan skip flags failed: %v", err)
	}
	if planSkipped.BaselineName != "" || len(planSkipped.TenantParams) != 0 || len(planSkipped.GlobalVars) != 0 {
		t.Fatalf("expected empty baseline when SkipBaseline=true, got %+v", planSkipped)
	}
	if planSkipped.OCPLoadType != "" {
		t.Fatalf("expected empty OCPLoadType when SkipLoadType=true, got %q", planSkipped.OCPLoadType)
	}

	// 6) Execute 阶段透传 Collation 给 OCP 并在建业务库 SQL 带 COLLATE
	fOCP := &fakeOCP{}
	fConn := &fakeSQLConn{}
	if _, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: fOCP, SQLOpener: &fakeSQLOpener{conn: fConn},
		Cluster: *cl, Zones: []string{"zone1"},
		Request: protocol.ProvisionReq{
			ClusterName: "apv43", TenantName: "t_exec_col", CompatMode: "mysql",
			UnitSpecName: "4C16G", PrimaryZone: "zone1",
			Charset: "utf8mb4", Collation: "utf8mb4_bin",
			BizDatabases: []string{"db_col"},
			SkipBaseline: true, SkipLoadType: true,
		},
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	}); err != nil {
		t.Fatalf("Execute custom collation failed: %v", err)
	}
	if fOCP.lastReq.Charset != "utf8mb4" || fOCP.lastReq.Collation != "utf8mb4_bin" || fOCP.lastReq.LoadType != "" {
		t.Fatalf("unexpected OCP payload: %+v", fOCP.lastReq)
	}
	if !strings.Contains(strings.Join(fConn.execed, "\n"), "CREATE DATABASE IF NOT EXISTS `db_col` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin") {
		t.Fatalf("expected live CREATE DATABASE with COLLATE, got:\n%v", fConn.execed)
	}

	// 7) 路由探活若遇到 1045 认证失败，应立即中止重试而非撞满 RouteRetries 次
	authFailOpener := &countingFailOpener{err: errors.New("Error 1045 (28000): Access denied for user 'root'@'%'")}
	_, err = Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: fOCP, SQLOpener: authFailOpener,
		Cluster: *cl, Zones: []string{"zone1"},
		Request: protocol.ProvisionReq{
			ClusterName: "apv43", TenantName: "t_auth_abort", CompatMode: "mysql",
			UnitSpecName: "4C16G", PrimaryZone: "zone1",
			SkipBaseline: true, SkipLoadType: true,
		},
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond, RouteRetries: 8,
	})
	if err == nil || authFailOpener.calls != 1 {
		t.Fatalf("expected immediate abort on 1045 auth error (1 call), got calls=%d err=%v", authFailOpener.calls, err)
	}
}

type countingFailOpener struct {
	calls int
	err   error
}

func (o *countingFailOpener) OpenAdmin(context.Context, store.ClusterRecord, string, string, string, string) (SQLConn, error) {
	o.calls++
	return nil, o.err
}

func TestOracleProvisionSQLSyntaxAndGlobalVarFormatting(t *testing.T) {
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

	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "ob44c", SourceType: "ocp", OCPClusterID: 301, OBVersion: "4.4.2.3",
		OBProxyHost: "127.0.0.1", OBProxyPort: 2883, SysUser: "root",
	}); err != nil {
		t.Fatalf("upsert cluster: %v", err)
	}
	cl, _ := st.GetClusterByName("ob44c")

	req := protocol.ProvisionReq{
		ClusterName:  "ob44c",
		TenantName:   "t_ifrs",
		CompatMode:   "oracle",
		WorkloadType: "htap",
		UnitSpecName: "4C16G",
		PrimaryZone:  "zone1",
		BizUsers:     []protocol.ProvisionBizUserSpec{{Username: "IFRS_DEV", PasswordStrategy: "random"}},
	}
	plan, err := BuildPlan(st, *cl, []string{"zone1"}, req)
	if err != nil {
		t.Fatalf("BuildPlan oracle 4.4 failed: %v", err)
	}
	preview := strings.Join(plan.DryRunSQLPreview, "\n")
	for _, forbidden := range []string{
		"UNLIMITED TABLESPACE",
		`ON "SYS".*`,
		"ALTER SYSTEM SET enable_sql_audit",
		"SET GLOBAL ob_query_timeout = '",
		"SET GLOBAL parallel_servers_target = '",
		"SET GLOBAL ob_enable_sql_audit = '",
	} {
		if strings.Contains(preview, forbidden) {
			t.Fatalf("DryRunSQLPreview contains forbidden SQL fragment %q:\n%s", forbidden, preview)
		}
	}
	for _, want := range []string{
		`GRANT CONNECT, RESOURCE TO "IFRS_DEV";`,
		`GRANT CREATE VIEW TO "IFRS_DEV";`,
		`GRANT SELECT ANY TABLE, SELECT ANY DICTIONARY TO "IFRS_DEV";`,
		`GRANT CONNECT TO "RO_T_IFRS";`,
		`GRANT SELECT ANY TABLE, SELECT ANY DICTIONARY TO "RO_T_IFRS";`,
		`SET GLOBAL ob_enable_sql_audit = true;`,
		`SET GLOBAL ob_query_timeout = 300000000;`,
		`SET GLOBAL parallel_servers_target = 32;`,
		`SET GLOBAL time_zone = '+08:00';`,
		`SET GLOBAL nls_date_format = 'YYYY-MM-DD HH24:MI:SS';`,
	} {
		if !strings.Contains(preview, want) {
			t.Fatalf("DryRunSQLPreview missing expected SQL %q:\n%s", want, preview)
		}
	}

	fOCP := &fakeOCP{}
	fConn := &fakeSQLConn{}
	resp, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: fOCP, SQLOpener: &fakeSQLOpener{conn: fConn},
		Cluster: *cl, Zones: []string{"zone1"}, Request: req, OSUser: "root", Env: "prod",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err != nil || resp == nil || resp.Job.Stage != "completed" {
		t.Fatalf("Execute oracle 4.4 failed: resp=%+v err=%v", resp, err)
	}
	live := strings.Join(fConn.execed, "\n")
	for _, forbidden := range []string{
		"UNLIMITED TABLESPACE",
		`ON "SYS".*`,
		"ALTER SYSTEM SET enable_sql_audit",
		"SET GLOBAL ob_query_timeout = '",
		"SET GLOBAL parallel_servers_target = '",
		"SET GLOBAL ob_enable_sql_audit = '",
	} {
		if strings.Contains(live, forbidden) {
			t.Fatalf("live executed SQL contains forbidden fragment %q:\n%s", forbidden, live)
		}
	}
	for _, want := range []string{
		`GRANT CONNECT, RESOURCE TO "IFRS_DEV"`,
		`GRANT CREATE VIEW TO "IFRS_DEV"`,
		`GRANT SELECT ANY TABLE, SELECT ANY DICTIONARY TO "IFRS_DEV"`,
		`GRANT CONNECT TO "RO_T_IFRS"`,
		`GRANT SELECT ANY TABLE, SELECT ANY DICTIONARY TO "RO_T_IFRS"`,
		`SET GLOBAL ob_enable_sql_audit = true`,
		`SET GLOBAL ob_query_timeout = 300000000`,
		`SET GLOBAL parallel_servers_target = 32`,
		`SET GLOBAL time_zone = '+08:00'`,
	} {
		if !strings.Contains(live, want) {
			t.Fatalf("live executed SQL missing expected %q:\n%s", want, live)
		}
	}
}

func TestSameAsUsernameLowercaseAndBatchHelpers(t *testing.T) {
	// 1. ExpandBatchTenantNames (prefix+suffixes, raw list, error checks)
	got, err := ExpandBatchTenantNames(nil, "ifrs_", []string{"dev", "sit", "uat"})
	if err != nil || len(got) != 3 || got[0] != "ifrs_dev" || got[1] != "ifrs_sit" || got[2] != "ifrs_uat" {
		t.Fatalf("ExpandBatchTenantNames failed: got=%v err=%v", got, err)
	}
	if _, err := ExpandBatchTenantNames([]string{"app_a", "APP_A"}, "", nil); err == nil {
		t.Fatalf("expected case-insensitive duplicate error")
	}
	if _, err := ExpandBatchTenantNames(nil, "", []string{"dev"}); err == nil {
		t.Fatalf("expected missing prefix error")
	}

	// 2. AllocateBatchPrimaryZones (single zone bypasses balancing; multi zone balances dynamically)
	single := AllocateBatchPrimaryZones([]string{"zone1"}, map[string]int{"zone1": 5}, "zone1", 3)
	if len(single) != 3 || single[0] != "zone1" || single[1] != "zone1" || single[2] != "zone1" {
		t.Fatalf("single-zone allocation mismatch: %v", single)
	}
	multi := AllocateBatchPrimaryZones([]string{"zone1", "zone2", "zone3"}, map[string]int{"zone1": 6, "zone2": 4}, "", 3)
	if len(multi) != 3 || multi[0] != "zone2;zone1" || multi[1] != "zone2;zone1" || multi[2] != "zone1;zone2" {
		t.Fatalf("multi-zone balanced allocation mismatch: got=%v", multi)
	}

	// 3. ExpandTenantTemplateNames
	tplMySQL := ExpandTenantTemplateNames([]string{"shared_db", "app_{tenant}", "APP_{tenant}"}, "t_dev", false)
	if len(tplMySQL) != 2 || tplMySQL[0] != "shared_db" || tplMySQL[1] != "app_t_dev" {
		t.Fatalf("ExpandTenantTemplateNames mysql mismatch: %v", tplMySQL)
	}
	tplOra := ExpandTenantTemplateNames([]string{"ifrs_{tenant}", "common_u"}, "dev", true)
	if len(tplOra) != 2 || tplOra[0] != "IFRS_DEV" || tplOra[1] != "COMMON_U" {
		t.Fatalf("ExpandTenantTemplateNames oracle mismatch: %v", tplOra)
	}

	// 4. same_as_username uses lowercase password in test env (even when Oracle username is uppercase), rejected in prod
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, _ := vault.GenerateMasterKey(filepath.Join(dir, "master.key"))
	v, _ := vault.New(key)
	defer v.Close()
	_, _ = st.UpsertCluster(store.ClusterRecord{
		ClusterName: "testcl", SourceType: "ocp", OCPClusterID: 401, OBVersion: "4.4.2.3",
		OBProxyHost: "127.0.0.1", OBProxyPort: 2883, SysUser: "root",
	})
	cl, _ := st.GetClusterByName("testcl")

	oraReq := protocol.ProvisionReq{
		ClusterName: "testcl", TenantName: "t_ifrs_dev", CompatMode: "oracle", WorkloadType: "oltp",
		UnitSpecName: "4C16G", PrimaryZone: "zone1",
		BizUsers: []protocol.ProvisionBizUserSpec{{Username: "IFRS_DEV", PasswordStrategy: "same_as_username"}},
	}
	if _, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: &fakeOCP{}, SQLOpener: &fakeSQLOpener{conn: &fakeSQLConn{}},
		Cluster: *cl, Zones: []string{"zone1"}, Request: oraReq, OSUser: "root", Env: "prod",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	}); err == nil {
		t.Fatalf("prod env MUST reject same_as_username")
	}

	fConn := &fakeSQLConn{}
	resp, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: &fakeOCP{}, SQLOpener: &fakeSQLOpener{conn: fConn},
		Cluster: *cl, Zones: []string{"zone1"}, Request: oraReq, OSUser: "root", Env: "test",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err != nil || resp == nil || resp.Job.Stage != "completed" {
		t.Fatalf("Execute oracle same_as_username in test failed: resp=%+v err=%v", resp, err)
	}
	live := strings.Join(fConn.execed, "\n")
	if !strings.Contains(live, `CREATE USER "IFRS_DEV" IDENTIFIED BY "ifrs_dev"`) {
		t.Fatalf("expected lowercase password ifrs_dev for Oracle user IFRS_DEV, got SQL:\n%s", live)
	}
	if resp.Handoff == nil {
		t.Fatalf("expected non-nil handoff, got nil")
	}
	if resp.Handoff.SecurityText != "" {
		t.Fatalf("test env MUST NOT produce security handoff, got:\n%s", resp.Handoff.SecurityText)
	}
	if !strings.Contains(resp.Handoff.DevText, "IFRS_DEV@t_ifrs_dev#testcl") || !strings.Contains(resp.Handoff.DevText, "密码: ifrs_dev") {
		t.Fatalf("expected test dev handoff to include lowercase password ifrs_dev, got:\n%s", resp.Handoff.DevText)
	}
	if strings.Contains(resp.Handoff.DevText, "密码请提交安全服务流程申请") {
		t.Fatalf("test dev handoff MUST NOT contain security workflow reminder, got:\n%s", resp.Handoff.DevText)
	}
	for _, forbidden := range []string{"SYS@t_ifrs_dev", "sync_t_ifrs_dev"} {
		if strings.Contains(resp.Handoff.DevText, forbidden) {
			t.Fatalf("test dev handoff MUST NOT include admin/ops account %q:\n%s", forbidden, resp.Handoff.DevText)
		}
	}
}

func TestTestEnvMySQLHandoffDirectBizAndROPasswords(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "obx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, _ := vault.GenerateMasterKey(filepath.Join(dir, "master.key"))
	v, _ := vault.New(key)
	defer v.Close()

	for name, pwd := range map[string]string{
		"admin_default":    "FixedAdmin#2026",
		"readonly_default": "FixedRO#2026",
	} {
		ct, nonce, _ := v.Encrypt([]byte(pwd), vault.PresetAAD(name))
		if err := st.UpsertSecretPreset(name, "preset", ct, nonce); err != nil {
			t.Fatalf("save preset %s: %v", name, err)
		}
	}
	_, _ = st.UpsertCluster(store.ClusterRecord{
		ClusterName: "testcl", SourceType: "ocp", OCPClusterID: 402, OBVersion: "4.3.5.3",
		OBProxyHost: "10.0.0.20", OBProxyPort: 2883, SysUser: "root",
	})
	cl, _ := st.GetClusterByName("testcl")

	resp, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: &fakeOCP{}, SQLOpener: &fakeSQLOpener{conn: &fakeSQLConn{}},
		Cluster: *cl, Zones: []string{"zone1"},
		Request: protocol.ProvisionReq{
			ClusterName:      "testcl",
			TenantName:       "t_app_dev",
			SystemAlias:      "测试应用系统",
			CompatMode:       "mysql",
			UnitSpecName:     "4C16G",
			PrimaryZone:      "zone1",
			BizDatabases:     []string{"db_app"},
			AdminPwdStrategy: "vault_preset",
			AdminPwdPreset:   "admin_default",
			BizUsers:         []protocol.ProvisionBizUserSpec{{Username: "app_rw", Databases: []string{"db_app"}, PasswordStrategy: "same_as_username"}},
			RoleOverrides: []protocol.ProvisionRoleOverride{
				{RoleKey: "readonly", Enabled: true, PasswordStrategy: "vault_preset", PasswordPreset: "readonly_default"},
				{RoleKey: "sync", Enabled: true, PasswordStrategy: "random"},
				{RoleKey: "monitor", Enabled: false},
				{RoleKey: "archive", Enabled: false},
			},
			SkipBaseline:     true,
		},
		OSUser: "root", Env: "test",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err != nil || resp == nil || resp.Handoff == nil {
		t.Fatalf("Execute test mysql failed: resp=%+v err=%v", resp, err)
	}
	if resp.Handoff.SecurityText != "" {
		t.Fatalf("test env MUST NOT generate security handoff:\n%s", resp.Handoff.SecurityText)
	}
	dev := resp.Handoff.DevText
	for _, want := range []string{
		"【交付信息 · 给研发人员】",
		"租户#集群: t_app_dev#testcl (mysql)",
		"业务库   : db_app",
		"业务用户:",
		"app_rw@t_app_dev#testcl",
		"密码: app_rw",
		"只读用户:",
		"ro_t_app_dev@t_app_dev#testcl",
		"密码: FixedRO#2026",
		"跳板机免密使用:",
		"登录跳板机后直接输入 obx 进入交互工作台，支持搜索「t_app_dev」快速免密连库、运维快查与数据导入导出。",
	} {
		if !strings.Contains(dev, want) {
			t.Fatalf("test dev handoff missing %q:\n%s", want, dev)
		}
	}
	for _, forbidden := range []string{
		"【交付信息 · 给安全部门】",
		"密码请提交安全服务流程申请",
		"obx conn",
		"root@t_app_dev",
		"FixedAdmin#2026",
		"sync_t_app_dev",
	} {
		if strings.Contains(dev, forbidden) {
			t.Fatalf("test dev handoff MUST NOT contain %q:\n%s", forbidden, dev)
		}
	}
	stripped := StripDevHandoffInteractiveTip(dev)
	if strings.Contains(stripped, "跳板机免密使用:") || !strings.HasSuffix(stripped, "===========================================================") {
		t.Fatalf("StripDevHandoffInteractiveTip unexpected result:\n%s", stripped)
	}
	batchTip := FormatBatchInteractiveUsageTip("test")
	if !strings.Contains(batchTip, "支持按租户名搜索，快速免密连库、运维快查与数据导入导出。") {
		t.Fatalf("unexpected batch tip:\n%s", batchTip)
	}
}

func TestExecuteBaselineFailuresNonBlockingAndMixedResume(t *testing.T) {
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

	if _, err := st.UpsertCluster(store.ClusterRecord{
		ClusterName: "apv4", SourceType: "ocp", OCPClusterID: 102, OBVersion: "4.3.5.3",
		OBProxyHost: "170.130.99.171", OBProxyPort: 2883, SysUser: "root",
	}); err != nil {
		t.Fatalf("upsert cluster: %v", err)
	}
	cl, _ := st.GetClusterByName("apv4")

	// 场景 A：仅租户参数与全局变量设置失败 -> 不阻塞部署，completed + 告警明细 + 正常输出双交付单
	warnConn := &fakeSQLConn{alwaysFailSubs: []string{"undo_retention", "ob_query_timeout"}}
	reqA := protocol.ProvisionReq{
		ClusterName:      "apv4",
		TenantName:       "t_warn_only",
		SystemAlias:      "告警测试系统",
		CompatMode:       "mysql",
		UnitSpecName:     "4C16G",
		PrimaryZone:      "zone1;zone2",
		BizDatabases:     []string{"db_warn"},
		AdminPwdStrategy: "random",
		BizUsers: []protocol.ProvisionBizUserSpec{
			{Username: "warn_rw", Databases: []string{"db_warn"}, PasswordStrategy: "random"},
		},
	}
	respA, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: &fakeOCP{}, SQLOpener: &fakeSQLOpener{conn: warnConn},
		Cluster: *cl, Zones: []string{"zone1", "zone2"},
		Request: reqA, OSUser: "root", Env: "prod",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("expected non-blocking completion when only baseline params/vars fail, got err=%v", err)
	}
	if respA == nil || respA.Job.Stage != "completed" || respA.Job.CanResume {
		t.Fatalf("expected completed non-resumable job, got %+v", respA)
	}
	if respA.Job.DisplayStage() != "completed (⚠2)" {
		t.Fatalf("expected display stage 'completed (⚠2)', got %q", respA.Job.DisplayStage())
	}
	warnSteps := respA.Job.WarningSteps()
	if len(warnSteps) != 2 || len(respA.Job.FailedSteps()) != 0 {
		t.Fatalf("expected 2 warning steps and 0 failed steps, got warn=%+v fail=%+v", warnSteps, respA.Job.FailedSteps())
	}
	if !strings.Contains(respA.Job.ErrorMessage, "2 项未生效") {
		t.Fatalf("expected warning summary in ErrorMessage, got %q", respA.Job.ErrorMessage)
	}
	if respA.Handoff == nil || !strings.Contains(respA.Handoff.SecurityText, "warn_rw@t_warn_only#apv4") || !strings.Contains(respA.Handoff.DevText, "db_warn") {
		t.Fatalf("expected full dual handoff on baseline warning completion, got %+v", respA.Handoff)
	}
	// 其余正常基线项应继续执行成功（不因单条失败短路）
	okBaseline := 0
	for _, s := range respA.Job.Steps {
		if (s.Category == "tenant_param" || s.Category == "global_var") && s.Status == "success" {
			okBaseline++
		}
	}
	if okBaseline == 0 {
		t.Fatalf("expected remaining baseline items to still succeed, steps=%+v", respA.Job.Steps)
	}

	// 场景 B：核心账号创建失败 + 基线参数持续失败 -> 首次失败可续跑；续跑补齐账号后按带告警完成并出双交付单
	mixConn := &fakeSQLConn{
		failOnSub:      "CREATE USER IF NOT EXISTS 'mix_rw'",
		alwaysFailSubs: []string{"undo_retention"},
	}
	reqB := protocol.ProvisionReq{
		ClusterName:      "apv4",
		TenantName:       "t_mix_resume",
		SystemAlias:      "混合续跑系统",
		CompatMode:       "mysql",
		UnitSpecName:     "4C16G",
		PrimaryZone:      "zone1;zone2",
		BizDatabases:     []string{"db_mix"},
		AdminPwdStrategy: "random",
		BizUsers: []protocol.ProvisionBizUserSpec{
			{Username: "mix_rw", Databases: []string{"db_mix"}, PasswordStrategy: "random"},
		},
	}
	respB, err := Execute(context.Background(), ExecuteInput{
		Store: st, Vault: v, OCPClient: &fakeOCP{}, SQLOpener: &fakeSQLOpener{conn: mixConn},
		Cluster: *cl, Zones: []string{"zone1", "zone2"},
		Request: reqB, OSUser: "root", Env: "prod",
		PollInterval: time.Millisecond, RouteWaitStep: time.Millisecond,
	})
	if err == nil || respB == nil || respB.Job.Stage != "failed" || !respB.Job.CanResume {
		t.Fatalf("expected blocking failed resumable job on core account error, resp=%+v err=%v", respB, err)
	}
	if len(respB.Job.FailedSteps()) != 1 || len(respB.Job.WarningSteps()) != 1 {
		t.Fatalf("expected 1 failed core step and 1 baseline warning step, fail=%+v warn=%+v", respB.Job.FailedSteps(), respB.Job.WarningSteps())
	}

	resumedB, err := Resume(context.Background(), st, v, &fakeSQLOpener{conn: mixConn}, respB.Job.ID, "prod", 3, time.Millisecond)
	if err != nil {
		t.Fatalf("expected Resume to complete with baseline warning once core account succeeds, got err=%v", err)
	}
	if resumedB.Job.Stage != "completed" || resumedB.Job.CanResume || resumedB.Job.DisplayStage() != "completed (⚠1)" {
		t.Fatalf("unexpected resumed job state: %+v", resumedB.Job)
	}
	if resumedB.Handoff == nil || !strings.Contains(resumedB.Handoff.SecurityText, "mix_rw@t_mix_resume#apv4") {
		t.Fatalf("expected dual handoff after mixed resume completion, got %+v", resumedB.Handoff)
	}
}


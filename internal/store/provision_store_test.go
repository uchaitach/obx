package store

import (
	"path/filepath"
	"testing"

	"obtool/internal/protocol"
)

func TestProvisionStoreTemplatesBaselinesAndJobs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "obx.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 1. Seeded role templates (5 roles)
	roles, err := st.ListRoleTemplates()
	if err != nil {
		t.Fatalf("list role templates: %v", err)
	}
	if len(roles) != 5 {
		t.Fatalf("expected 5 seeded role templates, got %d", len(roles))
	}
	if roles[0].RoleKey != "admin" || roles[1].RoleKey != "readonly" {
		t.Fatalf("unexpected role order: %+v", roles)
	}

	// Update readonly to use vault_preset + fixed username
	ro := roles[1]
	ro.UsernamePattern = "ro_user"
	ro.PasswordStrategy = "vault_preset"
	ro.PasswordPreset = "readonly_default"
	if err := st.UpsertRoleTemplate(ro); err != nil {
		t.Fatalf("upsert role template: %v", err)
	}
	gotRO, err := st.GetRoleTemplate("readonly")
	if err != nil || gotRO == nil || gotRO.UsernamePattern != "ro_user" || gotRO.PasswordStrategy != "vault_preset" {
		t.Fatalf("role template update mismatch: %+v err=%v", gotRO, err)
	}

	// 2. Seeded baselines (3 versions x 5 profiles = 15)
	allBase, err := st.ListBaselineProfiles("", "", "", "")
	if err != nil {
		t.Fatalf("list baselines: %v", err)
	}
	if len(allBase) != 15 {
		t.Fatalf("expected 15 seeded baselines (4.2/4.3/4.4 x cluster+4 tenant), got %d", len(allBase))
	}

	matched43TP, err := st.MatchTenantBaseline("4.3.5.3", "mysql", "tp")
	if err != nil || matched43TP == nil || matched43TP.Name != "ob4.3-mysql-tp" || matched43TP.OCPLoadType != "EXPRESS_OLTP" {
		t.Fatalf("match 4.3 mysql tp mismatch: %+v err=%v", matched43TP, err)
	}
	matched42AP, err := st.MatchTenantBaseline("4.2.5.3", "oracle", "ap")
	if err != nil || matched42AP == nil || matched42AP.Name != "ob4.2-oracle-ap" || matched42AP.OCPLoadType != "" {
		t.Fatalf("match 4.2 oracle ap mismatch: %+v err=%v", matched42AP, err)
	}

	// Custom cluster baseline upsert & delete
	custom, err := st.UpsertBaselineProfile(protocol.BaselineProfileInfo{
		Name:      "ob4.4-cluster-custom",
		Scope:     "cluster",
		OBVersion: "4.4",
		Items: []protocol.BaselineItemInfo{
			{ItemKind: "cluster_param", ParamName: "memory_limit_percentage", ParamValue: "80"},
		},
	})
	if err != nil || custom == nil || len(custom.Items) != 1 {
		t.Fatalf("upsert custom cluster baseline failed: %+v err=%v", custom, err)
	}
	if err := st.DeleteBaselineProfile("ob4.4-cluster-custom"); err != nil {
		t.Fatalf("delete custom baseline failed: %v", err)
	}

	// 3. Provision job lifecycle
	err = st.CreateProvisionJob(ProvisionJobRecord{
		ID:           "job-001",
		OSUID:        0,
		OSUser:       "root",
		ClusterName:  "aptv4",
		TenantName:   "t_new",
		SystemAlias:  "核心支付",
		CompatMode:   "mysql",
		WorkloadType: "tp",
		Stage:        "ocp_creating",
		PlanJSON:     `{"tenant_name":"t_new"}`,
	})
	if err != nil {
		t.Fatalf("create provision job: %v", err)
	}
	if err := st.UpdateProvisionJob("job-001", 9001, "ocp_ready", `[{"step_key":"ocp","status":"success"}]`, ""); err != nil {
		t.Fatalf("update provision job: %v", err)
	}
	gotJob, err := st.GetProvisionJob("job-001")
	if err != nil || gotJob == nil || gotJob.Stage != "ocp_ready" || gotJob.OCPTaskID != 9001 {
		t.Fatalf("get provision job mismatch: %+v err=%v", gotJob, err)
	}
	jobs, err := st.ListProvisionJobs(10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("list provision jobs mismatch: %d err=%v", len(jobs), err)
	}
}

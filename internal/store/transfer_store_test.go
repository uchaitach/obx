package store

import (
	"path/filepath"
	"testing"

	"obtool/internal/protocol"
)

func TestTransferStoreAndThreeTierToolRouting(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "obx.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// Register 2 versions of ob-loader-dumper
	if err := st.UpsertToolVersion(protocol.ToolVersionInfo{
		ToolKind: "ob-loader-dumper", VersionTag: "v4.2.8", InstallDir: "/opt/ld-4.2.8",
		OBVersionRange: "2.x,3.x", Enabled: true,
	}); err != nil {
		t.Fatalf("register 4.2.8: %v", err)
	}
	if err := st.UpsertToolVersion(protocol.ToolVersionInfo{
		ToolKind: "ob-loader-dumper", VersionTag: "v5.0.0", InstallDir: "/opt/ld-5.0.0",
		OBVersionRange: "4.x", IsDefault: true, Enabled: true,
	}); err != nil {
		t.Fatalf("register 5.0.0: %v", err)
	}

	// Tier 3 auto match OB 2.x -> v4.2.8, OB 4.x -> v5.0.0
	tv2, err := st.ResolveToolVersion("ob-loader-dumper", "", "", "2.2.77")
	if err != nil || tv2.VersionTag != "v4.2.8" {
		t.Fatalf("expected v4.2.8 for OB 2.2.77, got %+v err=%v", tv2, err)
	}
	tv4, err := st.ResolveToolVersion("ob-loader-dumper", "", "", "4.3.5.3")
	if err != nil || tv4.VersionTag != "v5.0.0" {
		t.Fatalf("expected v5.0.0 for OB 4.3.5.3, got %+v err=%v", tv4, err)
	}
	// Tier 2 cluster bound overrides OB version
	tvBound, err := st.ResolveToolVersion("ob-loader-dumper", "", "v4.2.8", "4.3.5.3")
	if err != nil || tvBound.VersionTag != "v4.2.8" {
		t.Fatalf("expected bound v4.2.8, got %+v err=%v", tvBound, err)
	}
	// Tier 1 explicit overrides cluster bound
	tvExp, err := st.ResolveToolVersion("ob-loader-dumper", "v5.0.0", "v4.2.8", "2.2.77")
	if err != nil || tvExp.VersionTag != "v5.0.0" {
		t.Fatalf("expected explicit v5.0.0, got %+v err=%v", tvExp, err)
	}

	// Transfer tasks CRUD & user isolation
	cid, _ := st.UpsertCluster(ClusterRecord{ClusterName: "aptv4", OBVersion: "4.2.5.3", OBProxyHost: "127.0.0.1", OBProxyPort: 2883})
	tid, _ := st.UpsertTenant(TenantRecord{ClusterID: cid, TenantName: "t_pay", CompatMode: "mysql", Status: "active", OnboardSource: "onboarded"})
	aid, _ := st.UpsertTenantAccount(AccountRecord{TenantID: tid, RoleType: "readonly", Username: "ro_app", CredentialStatus: "managed"})

	if err := st.CreateTransferTask(TransferTaskRecord{
		ID: "task-1", TaskType: "dump", OSUID: 1001, OSUser: "obuser", TenantID: tid, AccountID: aid,
		ToolVersion: "v5.0.0", ParamsSummary: `{"engine":"obdumper"}`, OutputOrInput: "/tmp/out", Status: "running", LogPath: "/tmp/t1.log",
	}); err != nil {
		t.Fatalf("create task 1: %v", err)
	}
	if err := st.CreateTransferTask(TransferTaskRecord{
		ID: "task-2", TaskType: "dump", OSUID: 1002, OSUser: "view", TenantID: tid, AccountID: aid,
		ToolVersion: "quick", ParamsSummary: `{"engine":"quick"}`, OutputOrInput: "/tmp/out.xlsx", Status: "success", LogPath: "/tmp/t2.log",
	}); err != nil {
		t.Fatalf("create task 2: %v", err)
	}

	// Non-admin sees only own tasks; admin sees all
	viewTasks, err := st.ListTransferTasks(1002, false, "", 20)
	if err != nil || len(viewTasks) != 1 || viewTasks[0].ID != "task-2" {
		t.Fatalf("viewer task isolation mismatch: %+v err=%v", viewTasks, err)
	}
	adminTasks, err := st.ListTransferTasks(0, true, "", 20)
	if err != nil || len(adminTasks) != 2 {
		t.Fatalf("admin should see all 2 tasks, got %d err=%v", len(adminTasks), err)
	}

	if err := st.UpdateTransferTaskStatus("task-1", "success", ""); err != nil {
		t.Fatalf("update status: %v", err)
	}
	got, _ := st.GetTransferTask("task-1")
	if got == nil || got.Status != "success" || got.FinishedAt == nil {
		t.Fatalf("updated task mismatch: %+v", got)
	}
}

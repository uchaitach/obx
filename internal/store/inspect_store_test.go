package store

import (
	"errors"
	"path/filepath"
	"testing"

	"obtool/internal/protocol"
)

func TestInspectStorePersistenceAndNoResurrection(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "obx.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// 1. Disable a builtin scenario and adjust allowed roles
	if err := st.UpsertInspectBuiltinOverride("tenant_top_tables", false, []string{"admin", "operator"}); err != nil {
		t.Fatalf("UpsertInspectBuiltinOverride: %v", err)
	}

	// 2. Create custom scenario, update policy, and verify CRUD
	saved, err := st.UpsertInspectCustomScenario(InspectCustomScenarioRecord{
		Key:            "custom_mem",
		Name:           "自定义内存查看",
		Scope:          "tenant",
		Category:       "自定义",
		Description:    "查看租户内存",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: 30,
		MaxRows:        200,
		AllowedRoles:   []string{"admin", "viewer"},
		Enabled:        true,
		Params:         []protocol.InspectParamSpec{{Name: "top_n", Label: "条数", Type: "int", Default: "20", Min: 1, Max: 100}},
		Variants:       []protocol.InspectSQLVariant{{Title: "v4", OBVersionRange: "4.x", CompatMode: "all", SQL: "SELECT 1 LIMIT {{top_n}}"}},
	})
	if err != nil {
		t.Fatalf("UpsertInspectCustomScenario: %v", err)
	}
	if saved.Key != "custom_mem" || len(saved.Variants) != 1 || len(saved.Params) != 1 {
		t.Fatalf("unexpected saved record: %+v", saved)
	}

	// Add a second custom scenario and delete it
	if _, err := st.UpsertInspectCustomScenario(InspectCustomScenarioRecord{
		Key: "custom_del", Name: "临时", Scope: "cluster", Category: "自定义",
		Channel: "sys", Consistency: "strong", TimeoutSeconds: 30, MaxRows: 100,
		AllowedRoles: []string{"admin"}, Enabled: true,
		Variants: []protocol.InspectSQLVariant{{OBVersionRange: "*", CompatMode: "all", SQL: "SELECT 1"}},
	}); err != nil {
		t.Fatalf("UpsertInspectCustomScenario 2: %v", err)
	}
	if err := st.DeleteInspectCustomScenario("custom_del"); err != nil {
		t.Fatalf("DeleteInspectCustomScenario: %v", err)
	}
	if err := st.DeleteInspectCustomScenario("nonexistent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// 3. Reopen database (simulating daemon restart) and verify disabled override & deleted custom scenario never resurrect
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Re-Open: %v", err)
	}
	defer st2.Close()

	ovs, err := st2.ListInspectBuiltinOverrides()
	if err != nil {
		t.Fatalf("ListInspectBuiltinOverrides: %v", err)
	}
	ov, ok := ovs["tenant_top_tables"]
	if !ok || ov.Enabled || len(ov.AllowedRoles) != 2 {
		t.Fatalf("builtin override did not persist across restart: %+v", ov)
	}

	list, err := st2.ListInspectCustomScenarios()
	if err != nil {
		t.Fatalf("ListInspectCustomScenarios: %v", err)
	}
	if len(list) != 1 || list[0].Key != "custom_mem" {
		t.Fatalf("expected only custom_mem after restart, got %+v", list)
	}
}

package onboard

import (
	"testing"

	"obtool/internal/ob"
	"obtool/internal/store"
)

func TestPlanTenantReconcileLifecycle(t *testing.T) {
	local := []store.TenantIdentity{
		{ID: 1, TenantName: "legacy", Status: "active"},
		{ID: 2, TenantName: "locked", Status: "active", OBTenantID: 2},
		{ID: 3, TenantName: "recreated", Status: "active", OBTenantID: 3, OCPTenantID: 103},
		{ID: 4, TenantName: "gone", Status: "active", OBTenantID: 4},
		{ID: 5, TenantName: "drop", Status: "active", OBTenantID: 5},
		{ID: 6, TenantName: "recycle", Status: "active", OBTenantID: 6},
		{ID: 7, TenantName: "old", Status: "missing", OBTenantID: 7},
		{ID: 8, TenantName: "ocp-fallback", Status: "active", OCPTenantID: 108},
		{ID: 9, TenantName: "blocked", Status: "missing", OBTenantID: 9},
		{ID: 10, TenantName: "will-change", Status: "active", OBTenantID: 10},
	}
	remote := []ob.DiscoveredTenant{
		{TenantName: "legacy", OBTenantID: 1, OCPTenantID: 101, Status: "MODIFYING"},
		{TenantName: "locked", OBTenantID: 2, Status: "LOCKED"},
		{TenantName: "recreated", OBTenantID: 11, OCPTenantID: 103},
		{TenantName: "drop", OBTenantID: 5, Status: "DELETING"},
		{TenantName: "__recycle", OBTenantID: 6, InRecycleBin: true},
		{TenantName: "restored", OBTenantID: 7, Status: "RESTORING"},
		{TenantName: "ocp-fallback", OCPTenantID: 108, OBTenantID: 8},
		{TenantName: "will-change", OBTenantID: 9},
		{TenantName: "next", OBTenantID: 10, Status: "UNAVAILABLE"},
	}
	items, changes, warnings, err := PlanTenantReconcile(local, remote, false)
	if err != nil || len(warnings) != 1 || len(changes) != 8 {
		t.Fatalf("plan = %+v, warnings = %v, err = %v", changes, warnings, err)
	}
	reports := make(map[string]string)
	for _, item := range items {
		reports[item.TenantName] = item.Action
	}
	if reports["locked"] != "remote_status" || reports["blocked"] != "" {
		t.Fatalf("status reports: %+v", reports)
	}
	expectedReasons := map[int64]string{3: "recreated", 4: "not_found", 5: "dropping", 6: "recyclebin"}
	for _, ch := range changes {
		if reason, ok := expectedReasons[ch.Before.ID]; ok && (ch.Status != "missing" || ch.MissingReason != reason || ch.Name != ch.Before.TenantName) {
			t.Fatalf("unsafe missing transition: %+v", ch)
		}
		if ch.Before.ID == 7 && (ch.Status != "active" || ch.Name != "restored") {
			t.Fatalf("incorrect flashback: %+v", ch)
		}
		if ch.Before.ID == 1 && (ch.OBTenantID != 1 || ch.OCPTenantID != 101 || ch.Status != "active") {
			t.Fatalf("incorrect ID backfill: %+v", ch)
		}
		if ch.Before.ID == 8 && ch.OBTenantID != 8 {
			t.Fatalf("OCP fallback did not anchor OB ID: %+v", ch)
		}
	}
	_, changes, warnings, err = PlanTenantReconcile(local, nil, false)
	if err != nil || len(changes) != 0 || len(warnings) != 1 {
		t.Fatalf("empty inventory safety: changes = %v, warnings = %v, err = %v", changes, warnings, err)
	}
	_, changes, warnings, err = PlanTenantReconcile(local, nil, true)
	if err != nil || len(changes) != 8 || len(warnings) != 0 {
		t.Fatalf("empty inventory override: changes = %v, warnings = %v, err = %v", changes, warnings, err)
	}
}

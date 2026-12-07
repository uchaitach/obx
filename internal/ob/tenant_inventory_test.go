package ob

import (
	"context"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

type tenantInventorySession struct {
	Session
	query func(string) (*QueryResult, error)
}

func (s tenantInventorySession) Query(_ context.Context, query string) (*QueryResult, error) {
	return s.query(query)
}

func tenantResult(values ...string) *QueryResult {
	var row []Cell
	for _, value := range values {
		row = append(row, Cell{Valid: true, Text: value})
	}
	return &QueryResult{Rows: [][]Cell{row}}
}

func TestTenantInventorySQLAcrossVersions(t *testing.T) {
	for _, major := range []int{3, 4, 5} {
		t.Run(string(rune('0'+major)), func(t *testing.T) {
			session := tenantInventorySession{query: func(query string) (*QueryResult, error) {
				switch {
				case query == "SHOW RECYCLEBIN" && major != 5:
					return tenantResult("bin_name", "old_name", "TENANT"), nil
				case strings.Contains(query, "__all_tenant") && major == 3:
					return tenantResult("1001", "bin_name", "oracle", "TENANT_STATUS_NORMAL", "NO"), nil
				case strings.Contains(query, "IN_RECYCLEBIN") && major == 4:
					return nil, &mysql.MySQLError{Number: 1054, Message: "Unknown column 'IN_RECYCLEBIN'"}
				case strings.Contains(query, "DBA_OB_TENANTS") && major == 4:
					return tenantResult("1001", "bin_name", "oracle", "NORMAL", "NO"), nil
				case strings.Contains(query, "DBA_OB_TENANTS") && major == 5:
					return tenantResult("1001", "bin_name", "oracle", "NORMAL", "YES"), nil
				default:
					t.Fatalf("unexpected query for version %d: %s", major, query)
					return nil, nil
				}
			}}
			tenants, err := ListTenantsFromSysAllStates(context.Background(), session, major)
			if err != nil || len(tenants) != 1 || tenants[0].OBTenantID != 1001 || tenants[0].CompatMode != "oracle" || tenants[0].MissingReason() != "recyclebin" {
				t.Fatalf("inventory: %+v, %v", tenants, err)
			}
		})
	}
}

func TestTenantNotFoundHintRecognizesRemoteErrors(t *testing.T) {
	for _, msg := range []string{"ERROR 5159 (HY000): tenant 'name' not exist", "Access denied: unknown tenant \"demo\"", "Tenant does not exist", "OB_TENANT_NOT_EXIST"} {
		if !strings.Contains(WithTenantReconcileHint(msg), TenantReconcileHint) {
			t.Errorf("missing hint for %q", msg)
		}
	}
	if IsTenantNotFound("Error 1049: Unknown database 'tenant'") {
		t.Error("classified an unknown database as a missing tenant")
	}
}

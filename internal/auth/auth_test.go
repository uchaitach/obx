package auth

import (
	"testing"

	"obtool/internal/config"
)

func TestRoleResolutionAndRBAC(t *testing.T) {
	mapping := config.OSRoleMapping{
		Admin:    config.RoleSubject{Users: []string{"root"}, Groups: []string{"ob-dba"}},
		Operator: config.RoleSubject{Users: []string{"obuser"}},
		Viewer:   config.RoleSubject{Users: []string{"view"}},
	}
	res := NewResolver(mapping)

	cases := []struct {
		id       PeerIdentity
		wantRole Role
	}{
		{PeerIdentity{Username: "root"}, RoleAdmin},
		{PeerIdentity{Username: "alice", Groups: []string{"ob-dba"}}, RoleAdmin},
		{PeerIdentity{Username: "obuser"}, RoleOperator},
		{PeerIdentity{Username: "view"}, RoleViewer},
		{PeerIdentity{Username: "stranger"}, RoleDenied},
	}
	for _, tc := range cases {
		if got := res.ResolveRole(tc.id); got != tc.wantRole {
			t.Fatalf("ResolveRole(%+v) = %s, want %s", tc.id, got, tc.wantRole)
		}
	}

	if CanAccess(RoleViewer, ActionLoad) {
		t.Fatal("viewer must not access transfer.load")
	}
	if CanAccess(RoleViewer, ActionSecretReveal) {
		t.Fatal("viewer must not access secret.reveal")
	}
	if !CanAccess(RoleOperator, ActionLoad) {
		t.Fatal("operator should access transfer.load")
	}
	if CanAccess(RoleOperator, ActionOnboard) {
		t.Fatal("operator must not access onboard.manage")
	}
	if !CanAccess(RoleAdmin, ActionKeyRotate) {
		t.Fatal("admin should access key.rotate")
	}

	if len(VisibleMenus(RoleViewer)) != 3 {
		t.Fatalf("expected 3 menus for viewer, got %d", len(VisibleMenus(RoleViewer)))
	}
	if len(VisibleMenus(RoleOperator)) != 4 {
		t.Fatalf("expected 4 menus for operator, got %d", len(VisibleMenus(RoleOperator)))
	}
	if len(VisibleMenus(RoleAdmin)) != 9 {
		t.Fatalf("expected 9 menus for admin, got %d", len(VisibleMenus(RoleAdmin)))
	}
}

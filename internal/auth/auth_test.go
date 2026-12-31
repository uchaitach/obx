package auth

import (
	"slices"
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
}

func TestVisibleMenusForEnv(t *testing.T) {
	basic := []string{"connect", "inspect", "dump", "tasks"}
	withLoad := []string{"connect", "inspect", "dump", "load", "tasks"}
	admin := []string{"connect", "inspect", "dump", "load", "tasks", "provision", "assets", "baseline", "secret_reveal", "admin_center"}

	tests := []struct {
		name              string
		role              Role
		env               string
		allowOperatorLoad bool
		wantIDs           []string
		wantTaskLabel     string
		wantConnectDesc   string
	}{
		{"viewer test", RoleViewer, config.EnvTest, true, basic, "我的导数任务", "连接只读账号"},
		{"viewer prod", RoleViewer, config.EnvProd, true, basic, "我的导数任务", "连接只读账号（强制弱读）"},
		{"operator test", RoleOperator, config.EnvTest, false, withLoad, "我的导数任务", "连接业务或只读账号"},
		{"operator prod", RoleOperator, config.EnvProd, false, basic, "我的导数任务", "连接业务或只读账号"},
		{"operator prod with load", RoleOperator, config.EnvProd, true, withLoad, "我的导数任务", "连接业务或只读账号"},
		{"admin", RoleAdmin, config.EnvProd, false, admin, "导数任务中心", "全账号免密连接（含管理员与运维账号）"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ids []string
			for _, menu := range VisibleMenusForEnv(tt.role, tt.env, tt.allowOperatorLoad) {
				ids = append(ids, menu.ID)
				if menu.ID == "connect" && menu.Description != tt.wantConnectDesc {
					t.Errorf("connect description = %q, want %q", menu.Description, tt.wantConnectDesc)
				}
				if menu.ID == "tasks" && menu.Label != tt.wantTaskLabel {
					t.Errorf("tasks label = %q, want %q", menu.Label, tt.wantTaskLabel)
				}
			}
			if !slices.Equal(ids, tt.wantIDs) {
				t.Errorf("menu IDs = %v, want %v", ids, tt.wantIDs)
			}
		})
	}
}

package auth

import (
	"fmt"
	"net"
	"os/user"
	"strconv"

	"obtool/internal/config"
)

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
	RoleDenied   Role = "denied"
)

type Action string

const (
	ActionSessionProfile  Action = "session.profile"
	ActionTenantList      Action = "tenant.list"
	ActionConnect         Action = "connect.pty"
	ActionExecRead        Action = "exec.read"
	ActionExecWrite       Action = "exec.write"
	ActionDump            Action = "transfer.dump"
	ActionLoad            Action = "transfer.load"
	ActionTaskList        Action = "task.list"
	ActionTenantCreate    Action = "tenant.create"
	ActionTenantReconcile Action = "tenant.reconcile"
	ActionOnboard         Action = "onboard.manage"
	ActionBaseline        Action = "baseline.diff"
	ActionSecretReveal    Action = "secret.reveal"
	ActionSecretPreset    Action = "secret.preset"
	ActionKeyRotate       Action = "key.rotate"
	ActionAuditRead       Action = "audit.read"
	ActionConfigManage    Action = "config.manage"
	ActionInspectRun      Action = "inspect.run"
	ActionInspectManage   Action = "inspect.manage"
)

type PeerIdentity struct {
	UID      uint32   `json:"uid"`
	GID      uint32   `json:"gid"`
	PID      int32    `json:"pid"`
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
}

type MenuItem struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

func LookupPeerIdentity(conn *net.UnixConn) (PeerIdentity, error) {
	uid, gid, pid, err := extractPeerCred(conn)
	if err != nil {
		return PeerIdentity{}, err
	}
	id := PeerIdentity{
		UID: uid,
		GID: gid,
		PID: pid,
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		id.Username = fmt.Sprintf("uid:%d", uid)
		return id, nil
	}
	id.Username = u.Username
	gids, err := u.GroupIds()
	if err == nil {
		for _, g := range gids {
			grp, err := user.LookupGroupId(g)
			if err == nil {
				id.Groups = append(id.Groups, grp.Name)
			}
		}
	}
	return id, nil
}

type Resolver struct {
	mapping config.OSRoleMapping
}

func NewResolver(mapping config.OSRoleMapping) *Resolver {
	return &Resolver{mapping: mapping}
}

func (r *Resolver) ResolveRole(id PeerIdentity) Role {
	if matchesSubject(id, r.mapping.Admin) {
		return RoleAdmin
	}
	if matchesSubject(id, r.mapping.Operator) {
		return RoleOperator
	}
	if matchesSubject(id, r.mapping.Viewer) {
		return RoleViewer
	}
	return RoleDenied
}

func matchesSubject(id PeerIdentity, sub config.RoleSubject) bool {
	for _, u := range sub.Users {
		if u == id.Username {
			return true
		}
	}
	for _, g := range sub.Groups {
		for _, ug := range id.Groups {
			if g == ug {
				return true
			}
		}
	}
	return false
}

func CanAccess(role Role, action Action) bool {
	switch role {
	case RoleAdmin:
		return true
	case RoleOperator:
		switch action {
		case ActionSessionProfile, ActionTenantList, ActionConnect, ActionExecRead, ActionExecWrite, ActionDump, ActionLoad, ActionTaskList, ActionInspectRun:
			return true
		default:
			return false
		}
	case RoleViewer:
		switch action {
		case ActionSessionProfile, ActionTenantList, ActionConnect, ActionExecRead, ActionDump, ActionTaskList, ActionInspectRun:
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func AllowedAccountRoles(role Role) []string {
	switch role {
	case RoleAdmin:
		return []string{"admin", "biz", "readonly", "sync", "monitor", "archive"}
	case RoleOperator:
		return []string{"biz", "readonly"}
	case RoleViewer:
		return []string{"readonly"}
	default:
		return nil
	}
}

func IsAccountRoleAllowed(role Role, accountRole string) bool {
	for _, r := range AllowedAccountRoles(role) {
		if r == accountRole {
			return true
		}
	}
	return false
}

func CanLoadInEnv(role Role, env string, allowOperatorLoadInProd bool) bool {
	if role == RoleAdmin {
		return true
	}
	if role == RoleOperator {
		if env == config.EnvProd && !allowOperatorLoadInProd {
			return false
		}
		return true
	}
	return false
}

func VisibleMenus(role Role) []MenuItem {
	return VisibleMenusForEnv(role, config.EnvTest, true)
}

func VisibleMenusForEnv(role Role, env string, allowOperatorLoadInProd bool) []MenuItem {
	switch role {
	case RoleViewer:
		connDesc := "连接只读账号"
		if env == config.EnvProd {
			connDesc = "连接只读账号（强制弱读）"
		}
		return []MenuItem{
			{ID: "connect", Label: "免密连库", Description: connDesc},
			{ID: "inspect", Label: "运维快查", Description: "常用只读运维快查与结果导出"},
			{ID: "dump", Label: "数据导出", Description: "轻量导出（单文件）或专业导出（受配额与弱读约束）"},
			{ID: "tasks", Label: "我的导数任务", Description: "查看本人任务进度、日志与中止"},
		}
	case RoleOperator:
		menus := []MenuItem{
			{ID: "connect", Label: "免密连库", Description: "连接业务或只读账号"},
			{ID: "inspect", Label: "运维快查", Description: "常用只读运维快查与结果导出"},
			{ID: "dump", Label: "数据导出", Description: "轻量导出（单文件）或专业导出（obdumper 目录）"},
		}
		if CanLoadInEnv(role, env, allowOperatorLoadInProd) {
			menus = append(menus, MenuItem{ID: "load", Label: "数据导入", Description: "安全追加导入（支持导出目录 / CSV / SQL）"})
		}
		menus = append(menus, MenuItem{ID: "tasks", Label: "我的导数任务", Description: "查看本人任务进度、日志与中止"})
		return menus
	case RoleAdmin:
		return []MenuItem{
			{ID: "connect", Label: "免密连库", Description: "全账号免密连接（含管理员与运维账号）"},
			{ID: "inspect", Label: "运维快查", Description: "集群与租户只读快查、自定义场景与授权"},
			{ID: "dump", Label: "数据导出", Description: "轻量导出（单文件）或专业导出（obdumper 目录）"},
			{ID: "load", Label: "数据导入", Description: "安全追加导入（含来源比对与目标二次确认）"},
			{ID: "tasks", Label: "导数任务中心", Description: "查看与管理全部用户的导数任务、日志与中止"},
			{ID: "provision", Label: "租户标准化部署", Description: "通过 OCP 创建租户、部署记录、角色模板与交付单"},
			{ID: "assets", Label: "资产与纳管中心", Description: "台账、集群、OCP 数据源、老租户纳管、对账与清理"},
			{ID: "baseline", Label: "基线与漂移巡检", Description: "集群与租户基线漂移巡检、受控修复与基线模板维护"},
			{ID: "secret_reveal", Label: "用户密码解密", Description: "单账号明文密码阅后即焚查看"},
			{ID: "admin_center", Label: "系统配置与审计", Description: "Vault 安全、工具、策略、护栏、过滤规则与审计"},
		}
	default:
		return nil
	}
}

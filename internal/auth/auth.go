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
	ActionSessionProfile Action = "session.profile"
	ActionTenantList     Action = "tenant.list"
	ActionConnect        Action = "connect.pty"
	ActionExecRead       Action = "exec.read"
	ActionExecWrite      Action = "exec.write"
	ActionDump           Action = "transfer.dump"
	ActionLoad           Action = "transfer.load"
	ActionTaskList       Action = "task.list"
	ActionTenantCreate   Action = "tenant.create"
	ActionOnboard        Action = "onboard.manage"
	ActionBaseline       Action = "baseline.diff"
	ActionSecretReveal   Action = "secret.reveal"
	ActionSecretPreset   Action = "secret.preset"
	ActionKeyRotate      Action = "key.rotate"
	ActionAuditRead      Action = "audit.read"
	ActionConfigManage   Action = "config.manage"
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
		case ActionSessionProfile, ActionTenantList, ActionConnect, ActionExecRead, ActionExecWrite, ActionDump, ActionLoad, ActionTaskList:
			return true
		default:
			return false
		}
	case RoleViewer:
		switch action {
		case ActionSessionProfile, ActionTenantList, ActionConnect, ActionExecRead, ActionDump, ActionTaskList:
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

func VisibleMenus(role Role) []MenuItem {
	switch role {
	case RoleViewer:
		return []MenuItem{
			{ID: "connect", Label: "免密连库", Description: "连接只读账号（默认弱读）"},
			{ID: "dump", Label: "数据导出", Description: "安全导出表/库数据（受配额约束）"},
			{ID: "tasks", Label: "我的任务", Description: "查看本人导数任务与日志"},
		}
	case RoleOperator:
		return []MenuItem{
			{ID: "connect", Label: "免密连库", Description: "连接业务或只读账号"},
			{ID: "dump", Label: "数据导出", Description: "安全导出表/库数据"},
			{ID: "load", Label: "数据导入", Description: "安全追加导入 CSV/SQL/CUT/DDL"},
			{ID: "tasks", Label: "我的任务", Description: "查看本人导数任务与日志"},
		}
	case RoleAdmin:
		return []MenuItem{
			{ID: "connect", Label: "免密连库", Description: "全账号免密连接（含管理员与运维账号）"},
			{ID: "dump", Label: "数据导出", Description: "全范围安全导出"},
			{ID: "load", Label: "数据导入", Description: "安全导入"},
			{ID: "tasks", Label: "任务中心", Description: "查看全部用户导数任务与日志"},
			{ID: "provision", Label: "租户标准化部署", Description: "选集群/规格/基线，自动化建租户与运维账号"},
			{ID: "onboard", Label: "老租户纳管与补齐", Description: "批量发现、渐进纳管与零侵入账号补齐"},
			{ID: "baseline", Label: "基线漂移巡检", Description: "对比现网参数与版本基线 Diff"},
			{ID: "secret_reveal", Label: "用户密码解密", Description: "单账号明文密码阅后即焚查看"},
			{ID: "admin_center", Label: "系统配置与审计中心", Description: "集群/OCP/工具版本/密钥轮换/审计日志"},
		}
	default:
		return nil
	}
}

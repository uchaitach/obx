package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

func isInteractiveTTY() bool {
	return !flagNonInteractive && term.IsTerminal(int(os.Stdin.Fd()))
}

func pauseBeforeMenu() {
	fmt.Fprint(os.Stderr, "\n按 Enter 返回菜单...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

// confirmTypedName enforces explicit typing of the target resource name for destructive local offboarding.
func confirmTypedName(warning, expected string) bool {
	fullWarning := warning + "\n此操作仅清理跳板机本地 SQLite 纳管记录与 Vault 密文，绝不会操作远端 OceanBase 集群或 OCP。"
	ok, err := tui.PromptTypedConfirm("危险操作确认", fullWarning, expected)
	if err != nil || !ok {
		fmt.Fprintln(os.Stderr, "已取消操作。")
		return false
	}
	return true
}

// runAdminCenterMenu provides the full interactive hub for DBA configuration, resources, and audit.
func runAdminCenterMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	ensureSessionContext(prof)
	pop := tui.PushBreadcrumb("系统配置与审计")
	defer pop()

	lastID := ""
	for {
		opts := []tui.Option{
			{ID: "secret", Label: "凭据与 Vault 安全", Detail: "管理预存密码、候选密码池与 Vault 门禁策略，在线轮换主密钥"},
			{ID: "tool", Label: "多版本工具管理", Detail: "注册与健康检查 ob-loader-dumper / obclient"},
			{ID: "transfer_policy", Label: "导数与磁盘保护策略", Detail: "配置导出目录隔离、磁盘空间红线与角色配额"},
			{ID: "guard", Label: "连接护栏与熔断管理", Detail: "查看实时连接与导数占用、调整并发与超时阈值、解除认证熔断"},
			{ID: "filters", Label: "全局过滤与角色分类规则", Detail: "管理系统用户与数据库过滤、账号角色分类和存量台账重算"},
			{ID: "audit", Label: "操作审计日志", Detail: "按动作类型筛选查看安全审计记录"},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "系统配置与审计",
			Subtitle: "选择模块进入",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		lastID = sel.ID
		switch sel.ID {
		case "secret":
			if err := runSecretInteractiveMenu(ctx, cli, prof); err != nil {
				notifyErr(err)
			}
		case "tool":
			if err := runToolInteractiveMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "transfer_policy":
			if err := runTransferPolicyMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "guard":
			if err := runGuardInteractiveMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "filters":
			if err := runGovernanceRulesMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "audit":
			if err := runAuditInteractiveMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		}
	}
}

func formatClusterSourceLabel(sourceType string) string {
	switch strings.ToLower(strings.TrimSpace(sourceType)) {
	case "direct":
		return "直连"
	case "ocp":
		return "OCP"
	default:
		return sourceType
	}
}

func formatAccountRoleWithCode(roleType string) string {
	label := tui.FormatAccountRoleLabel(roleType)
	if label == "" || label == roleType {
		return roleType
	}
	return fmt.Sprintf("%s（%s）", label, roleType)
}

func accountRoleChoiceOptions() []tui.Option {
	return []tui.Option{
		{ID: "biz", Label: "业务（biz）", Detail: "业务读写账号"},
		{ID: "readonly", Label: "只读（readonly）", Detail: "只读查询账号"},
		{ID: "admin", Label: "管理（admin）", Detail: "租户管理员账号"},
		{ID: "sync", Label: "同步（sync）", Detail: "数据同步账号"},
		{ID: "monitor", Label: "监控（monitor）", Detail: "监控采集账号"},
		{ID: "archive", Label: "归档（archive）", Detail: "归档运维账号"},
	}
}

func formatBoolYesNo(v bool) string {
	if v {
		return "是"
	}
	return "否"
}

func formatClusterSysBadge(c protocol.ClusterInfo) (string, tui.CellTone) {
	sysState := "未纳管"
	tone := tui.ToneWarn
	if c.HasSysPwd {
		sysState = "已纳管"
		tone = tui.ToneSuccess
	}
	badge := fmt.Sprintf("%s:%s", c.SysUser, sysState)
	if c.SysROUser != "" {
		roState := "未纳管"
		if c.HasSysROPwd {
			roState = "已纳管"
		} else if tone == tui.ToneSuccess {
			tone = tui.ToneWarn
		}
		badge += fmt.Sprintf(" · %s:%s", c.SysROUser, roState)
	}
	return badge, tone
}

// runClusterInteractiveMenu implements the resource-list-first interactive menu for `obx cluster`.
func runClusterInteractiveMenu(ctx context.Context, cli *client.Client) error {
	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		return err
	}
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: 集群管理仅限 admin 角色（当前: %s）", prof.Role)
	}
	ensureSessionContext(prof)
	pop := tui.PushBreadcrumb("集群管理")
	defer pop()

	var clusters []protocol.ClusterInfo
	needFetch := true
	lastID := ""
	for {
		if needFetch {
			fetched, ferr := cli.ListClusters(ctx)
			if ferr != nil {
				if len(clusters) == 0 {
					return ferr
				}
				retryMode := tui.SearchOnDemand
				if len(clusters) > 8 {
					retryMode = tui.SearchImmediate
				}
				notifyWarn("刷新集群列表失败: "+ferr.Error(), tui.RefreshRetryHint(retryMode))
			} else {
				clusters = fetched
			}
			needFetch = false
		}

		opts := []tui.Option{
			{ID: "action:add", Label: "+ 手动注册集群", Detail: "直连方式登记 OBProxy 地址与可选 sys 密码", IsAction: true},
			{ID: "action:ocp_sync", Label: "+ 从 OCP 导入/同步集群", Detail: "通过 OCP 4.x 接口发现并勾选同步集群", IsAction: true},
			{ID: "action:probe_sys", Label: "▶ 批量探测未纳管 sys 密码", Detail: "内存候选密码池批量探活并纳管 sys 凭证", IsAction: true},
		}
		unmanagedSys := 0
		validIDs := map[string]bool{
			"action:add":       true,
			"action:ocp_sync":  true,
			"action:probe_sys": true,
		}
		for _, c := range clusters {
			sysBadge, sysTone := formatClusterSysBadge(c)
			if !c.HasSysPwd {
				unmanagedSys++
			}
			ep := fmt.Sprintf("%s:%d", c.OBProxyHost, c.OBProxyPort)
			epTone := tui.ToneDefault
			if c.OBProxyHost == "" {
				ep = "(未配置接入点)"
				epTone = tui.ToneWarn
			}
			id := "cluster:" + c.ClusterName
			validIDs[id] = true
			sourceLabel := formatClusterSourceLabel(c.SourceType)
			opts = append(opts, tui.Option{
				ID:    id,
				Label: c.ClusterName,
				Columns: []string{
					c.ClusterName,
					"v" + c.OBVersion,
					ep,
					strconv.Itoa(c.TenantCount),
					sysBadge,
					sourceLabel,
				},
				ColumnTones: []tui.CellTone{
					tui.ToneDefault,
					tui.ToneMuted,
					epTone,
					tui.ToneInfo,
					sysTone,
					tui.ToneMuted,
				},
				SearchText: c.ClusterName + " " + c.OBVersion + " " + c.OBProxyHost + " " + c.SourceType + " " + sourceLabel,
			})
		}
		if lastID != "" && !validIDs[lastID] {
			lastID = ""
		}

		subtitle := fmt.Sprintf("已注册 %d 个集群 · 待纳管 sys %d 个", len(clusters), unmanagedSys)
		headers := []string{"集群名", "版本", "OBProxy 接入", "租户", "sys 凭证", "来源"}
		searchMode := tui.SearchOnDemand
		if len(clusters) > 8 {
			searchMode = tui.SearchImmediate
		}
		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "集群管理",
			Subtitle:     subtitle,
			Headers:      headers,
			Options:      opts,
			SearchMode:   searchMode,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == tui.RefreshActionID {
			needFetch = true
			notifyInfo("已刷新集群列表")
			continue
		}
		lastID = sel.ID

		switch {
		case sel.ID == "action:add":
			saved, err := interactiveAddCluster(ctx, cli)
			if err != nil {
				notifyErrPrefix("注册集群失败", err)
			} else if saved {
				needFetch = true
			}
		case sel.ID == "action:ocp_sync":
			if err := interactivePickOCPAndSync(ctx, cli, false); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("同步集群失败", err)
			} else if err == nil {
				needFetch = true
			}
		case sel.ID == "action:probe_sys":
			if err := interactiveProbeClusterSys(ctx, cli, nil, "root", ""); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("探测 sys 密码失败", err)
			} else if err == nil {
				needFetch = true
			}
		case strings.HasPrefix(sel.ID, "cluster:"):
			cname := strings.TrimPrefix(sel.ID, "cluster:")
			mutated, err := runClusterDetailMenu(ctx, cli, prof, cname)
			if err != nil {
				notifyErr(err)
			}
			if mutated {
				needFetch = true
			}
		}
	}
}

func runClusterDetailMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterName string) (bool, error) {
	return runClusterDetailMenuWithOps(
		ctx,
		cli,
		prof,
		clusterName,
		cli.ListClusters,
		func(sctx context.Context, p *protocol.SessionProfile, cname string) (bool, error) {
			return runLayer2ClusterTenantGapMenu(sctx, cli, p, cname)
		},
		func(lctx context.Context, p *protocol.SessionProfile, cname string) (bool, error) {
			return runTenantLedgerMenu(lctx, cli, p, cname)
		},
	)
}

func runClusterDetailMenuWithOps(
	ctx context.Context,
	cli *client.Client,
	prof *protocol.SessionProfile,
	clusterName string,
	listClustersFn func(context.Context) ([]protocol.ClusterInfo, error),
	scanTenantsFn func(context.Context, *protocol.SessionProfile, string) (bool, error),
	listTenantsFn func(context.Context, *protocol.SessionProfile, string) (bool, error),
) (bool, error) {
	pop := tui.PushBreadcrumb(clusterName)
	defer pop()

	var current *protocol.ClusterInfo
	loadCluster := func() (*protocol.ClusterInfo, error) {
		clusters, err := listClustersFn(ctx)
		if err != nil {
			return nil, err
		}
		for i := range clusters {
			if clusters[i].ClusterName == clusterName {
				cp := clusters[i]
				return &cp, nil
			}
		}
		return nil, nil
	}

	var err error
	current, err = loadCluster()
	if err != nil {
		return false, err
	}
	if current == nil {
		return false, nil
	}

	mutated := false
	lastID := ""
	refreshCurrent := func(opLabel string) {
		updated, rerr := loadCluster()
		if rerr != nil {
			notifyWarn(opLabel+"已生效，但刷新集群详情失败: "+rerr.Error(), tui.RefreshOrBackHint(tui.SearchOnDemand))
			return
		}
		if updated != nil {
			current = updated
		}
	}

	for {
		sysState, _ := formatClusterSysBadge(*current)
		subtitle := fmt.Sprintf("版本 v%s · 接入 %s:%d · 来源 %s\n本地租户 %d（%d 账号）· sys %s",
			current.OBVersion, current.OBProxyHost, current.OBProxyPort, current.SourceType, current.TenantCount, current.AccountCount, sysState)

		opts := []tui.Option{
			{ID: "conn_sys", Label: "免密连接 sys 租户", Detail: "管理员专属直连 sys 租户"},
			{ID: "inspect", Label: "集群运维快查", Detail: "运行集群级只读快查（拓扑容量、副本分布、健康与事件）"},
			{ID: "set_sys", Label: "配置/更新 sys 租户凭证", Detail: "登记 root@sys 或自定义只读账号（如 view@sys）"},
			{ID: "probe_sys", Label: "探测 sys 密码", Detail: "用内存候选密码池校验并纳管"},
			{ID: "set_ep", Label: "修改 OBProxy 接入地址", Detail: "覆盖 VIP / 域名与端口"},
			{ID: "scan_tenants", Label: "查看实时租户缺口与并发纳管", Detail: "比对远端租户与本地台账，选择缺口租户批量纳管"},
			{ID: "list_tenants", Label: "查看该集群下已纳管租户", Detail: fmt.Sprintf("当前本地已纳管 %d 个业务租户，可进入租户详情", current.TenantCount)},
			{ID: "baseline", Label: "集群参数基线巡检与修复", Detail: "对比集群参数与适用基线，检查漂移并按需修复"},
			{ID: "delete", Label: "下线/删除本地集群记录", Detail: "仅删跳板机本地台账与 Vault 密文，不动远端 OB"},
		}

		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "集群详情 · " + clusterName,
			Subtitle:     subtitle,
			Options:      opts,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return mutated, err
		}
		if sel == nil {
			return mutated, nil
		}
		if sel.ID == tui.RefreshActionID {
			if updated, rerr := loadCluster(); rerr != nil {
				notifyWarn("刷新集群详情失败: "+rerr.Error(), tui.RefreshRetryHint(tui.SearchOnDemand))
			} else if updated == nil {
				return true, nil
			} else {
				current = updated
				notifyInfo("已刷新集群详情")
			}
			continue
		}
		lastID = sel.ID

		switch sel.ID {
		case "conn_sys":
			if !current.HasSysPwd && !current.HasSysROPwd {
				notifyWarn(fmt.Sprintf("集群 %s 尚未纳管任何 sys 凭证", clusterName), "请先选择「配置/更新 sys 租户凭证」或「探测 sys 密码」")
				continue
			}
			if err := doConnectInteractive(ctx, cli, prof, clusterName+"/sys", ""); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("连接失败", err)
			}
		case "inspect":
			if err := runInspectForClusterMenu(ctx, cli, prof, clusterName); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErr(err)
			}
		case "set_sys":
			saved, err := interactiveSetClusterSys(ctx, cli, clusterName, current.SysUser)
			if err != nil {
				notifyErrPrefix("保存 sys 凭证失败", err)
			} else if saved {
				mutated = true
				refreshCurrent("更新 sys 凭证")
			}
		case "probe_sys":
			if err := interactiveProbeClusterSys(ctx, cli, []string{clusterName}, current.SysUser, current.SysROUser); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("探测失败", err)
			} else if err == nil {
				mutated = true
				refreshCurrent("探测 sys 密码")
			}
		case "set_ep":
			saved, err := interactiveSetClusterEndpoint(ctx, cli, clusterName, current.OBProxyHost, current.OBProxyPort)
			if err != nil {
				notifyErrPrefix("更新接入地址失败", err)
			} else if saved {
				mutated = true
				refreshCurrent("修改接入地址")
			}
		case "scan_tenants":
			subMutated, serr := scanTenantsFn(ctx, prof, clusterName)
			if serr != nil {
				notifyErr(serr)
			}
			if subMutated {
				mutated = true
				refreshCurrent("租户缺口纳管")
			}
		case "list_tenants":
			subMutated, lerr := listTenantsFn(ctx, prof, clusterName)
			if lerr != nil {
				notifyErrPrefix("查询租户失败", lerr)
			}
			if subMutated {
				mutated = true
				refreshCurrent("租户台账变更")
			}
		case "baseline":
			if err := runSingleBaselineDiffFlow(ctx, cli, prof, "cluster", clusterName, "", ""); err != nil {
				notifyErrPrefix("集群巡检失败", err)
			}
		case "delete":
			warn := fmt.Sprintf("即将从本地台账下线集群 %q（将连带清理 %d 个本地纳管租户、%d 个账号密文）。",
				clusterName, current.TenantCount, current.AccountCount)
			if confirmTypedName(warn, clusterName) {
				resp, err := callWithVaultGuard(ctx, "从本地下线集群 "+clusterName, func(gctx context.Context) (*protocol.ClusterDeleteResp, error) {
					return cli.DeleteCluster(gctx, clusterName, true)
				})
				if err != nil {
					notifyErrPrefix("下线集群失败", err)
				} else {
					notifyOK("已从本地下线集群 %s（清理租户 %d 个、账号 %d 个）",
						resp.ClusterName, resp.DeletedTenants, resp.DeletedAccounts)
					return true, nil
				}
			}
		}
	}
}

func interactiveSetClusterEndpoint(ctx context.Context, cli *client.Client, clusterName, curHost string, curPort int) (bool, error) {
	host := strings.TrimSpace(curHost)
	port := curPort
	if port <= 0 {
		port = 2883
	}
	lastID := ""
	for {
		opts := []tui.Option{
			{ID: "host", Label: "OBProxy VIP / 域名: " + firstNonEmptyStr(host, "<必填>"), Detail: "新的 OBProxy 接入地址"},
			{ID: "port", Label: fmt.Sprintf("OBProxy SQL 端口: %d", port), Detail: "默认 2883"},
			{ID: "save", Label: "✓ 确认保存接入地址", Detail: fmt.Sprintf("将更新为 %s:%d", firstNonEmptyStr(host, "?"), port), IsAction: true},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "修改 OBProxy 接入地址 · " + clusterName,
			Subtitle: "点选字段逐项修改",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return false, err
		}
		lastID = sel.ID
		switch sel.ID {
		case "host":
			v, cancelled, err := askInput("输入 OBProxy VIP / 域名", "", "例如: 10.0.0.10 或 obproxy.example.com", host, validateNonEmpty("OBProxy 地址"))
			if err != nil {
				return false, err
			}
			if !cancelled {
				host = v
				lastID = "port"
			}
		case "port":
			v, cancelled, err := askInput("输入 OBProxy SQL 端口", "1 - 65535", "例如: 2883", strconv.Itoa(port), validatePort)
			if err != nil {
				return false, err
			}
			if !cancelled {
				if p, perr := strconv.Atoi(v); perr == nil && p > 0 {
					port = p
				}
				lastID = "save"
			}
		case "save":
			if strings.TrimSpace(host) == "" {
				notifyWarn("OBProxy 地址不能为空", "请先填写 OBProxy VIP 或域名")
				lastID = "host"
				continue
			}
			if err := cli.SetClusterEndpoint(ctx, protocol.ClusterEndpointReq{
				ClusterName: clusterName, OBProxyHost: host, OBProxyPort: port,
			}); err != nil {
				return false, err
			}
			notifyOK("集群 %s 接入地址已更新为 %s:%d", clusterName, host, port)
			return true, nil
		}
	}
}

func interactiveAddCluster(ctx context.Context, cli *client.Client) (bool, error) {
	req := protocol.ClusterUpsertReq{
		SourceType:  "direct",
		OBProxyPort: 2883,
		OBVersion:   "4.3.5.0",
		SysUser:     "root",
	}
	lastID := ""
	for {
		pwdState := "留空稍后补录"
		if req.SysPassword != "" {
			pwdState = fmt.Sprintf("已输入 (%d 位掩码)", len(req.SysPassword))
		}
		opts := []tui.Option{
			{ID: "name", Label: "集群名称: " + firstNonEmptyStr(req.ClusterName, "<必填>"), Detail: "跳板机本地全局唯一集群标识"},
			{ID: "host", Label: "OBProxy VIP / 地址: " + firstNonEmptyStr(req.OBProxyHost, "<必填>"), Detail: "连接该集群的 OBProxy IP 或域名"},
			{ID: "port", Label: fmt.Sprintf("OBProxy 端口: %d", req.OBProxyPort), Detail: "默认 2883"},
			{ID: "version", Label: "OB 版本: " + req.OBVersion, Detail: "用于导数工具路由匹配（如 4.3.5.0 / 3.2.4.4）"},
			{ID: "sys_user", Label: "sys 租户管理员用户名: " + req.SysUser, Detail: "默认 root"},
			{ID: "sys_pwd", Label: "sys 管理员密码: " + pwdState, Detail: "加密存入 Vault，可留空稍后补录"},
			{ID: "save", Label: "✓ 确认注册集群", Detail: "保存至本地台账", IsAction: true},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "手动注册集群",
			Subtitle: "点选字段逐项填写或修改",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			req.SysPassword = ""
			return false, err
		}
		lastID = sel.ID
		switch sel.ID {
		case "name":
			v, cancelled, err := askInput("输入集群名称", "跳板机本地唯一标识", "例如: ob_prod_pay", req.ClusterName, validateNonEmpty("集群名称"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.ClusterName = v
				lastID = "host"
			}
		case "host":
			v, cancelled, err := askInput("输入 OBProxy VIP / 地址", "", "例如: 10.0.0.10", req.OBProxyHost, validateNonEmpty("OBProxy 地址"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.OBProxyHost = v
				lastID = "port"
			}
		case "port":
			v, cancelled, err := askInput("输入 OBProxy 端口", "1 - 65535", "例如: 2883", strconv.Itoa(req.OBProxyPort), validatePort)
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				if p, perr := strconv.Atoi(v); perr == nil && p > 0 {
					req.OBProxyPort = p
				}
				lastID = "version"
			}
		case "version":
			v, cancelled, err := askInput("输入 OB 版本", "用于导数工具路由与特性判断", "例如: 4.3.5.0", req.OBVersion, validateNonEmpty("OB 版本"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.OBVersion = v
				lastID = "sys_user"
			}
		case "sys_user":
			v, cancelled, err := askInput("输入 sys 租户管理员用户名", "默认 root", "例如: root", req.SysUser, validateNonEmpty("sys 用户名"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.SysUser = v
				lastID = "sys_pwd"
			}
		case "sys_pwd":
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s@sys 密码", req.SysUser), "可留空回车稍后补录")
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.SysPassword = p
				lastID = "save"
			}
		case "save":
			if strings.TrimSpace(req.ClusterName) == "" {
				notifyWarn("请先填写集群名称", "")
				lastID = "name"
				continue
			}
			if strings.TrimSpace(req.OBProxyHost) == "" {
				notifyWarn("请先填写 OBProxy 地址", "")
				lastID = "host"
				continue
			}
			err = execWithVaultGuard(ctx, "保存集群 "+req.ClusterName+" 接入信息", func(gctx context.Context) error {
				return cli.UpsertCluster(gctx, req)
			})
			req.SysPassword = ""
			if err != nil {
				return false, err
			}
			notifyOK("集群 %s (%s:%d) 注册成功", req.ClusterName, req.OBProxyHost, req.OBProxyPort)
			return true, nil
		}
	}
}

func interactiveSetClusterSys(ctx context.Context, cli *client.Client, clusterName, defaultSysUser string) (bool, error) {
	if defaultSysUser == "" {
		defaultSysUser = "root"
	}
	sysUser := defaultSysUser
	var sysPwd, roUser, roPwd string
	verifyConn := true
	lastID := ""

	for {
		sysPwdState := "未修改（留空跳过）"
		if sysPwd != "" {
			sysPwdState = fmt.Sprintf("已输入 (%d 位掩码)", len(sysPwd))
		}
		roUserLabel := firstNonEmptyStr(roUser, "未设置（可选，如 view）")
		roPwdState := "留空跳过"
		if roPwd != "" {
			roPwdState = fmt.Sprintf("已输入 (%d 位掩码)", len(roPwd))
		}
		verifyLabel := "是（保存前立即连库校验）"
		if !verifyConn {
			verifyLabel = "否（跳过校验离线保存）"
		}
		opts := []tui.Option{
			{ID: "sys_user", Label: "sys 管理员用户名: " + sysUser, Detail: "默认 root"},
			{ID: "sys_pwd", Label: "sys 管理员密码: " + sysPwdState, Detail: "留空则不更新管理员密码"},
			{ID: "ro_user", Label: "sys 自定义只读账号名: " + roUserLabel, Detail: "可选，如 view"},
			{ID: "ro_pwd", Label: "sys 只读账号密码: " + roPwdState, Detail: "填写只读账号名后生效"},
			{ID: "verify", Label: "保存前连库校验: " + verifyLabel, Detail: "开启后保存前先校验连通性"},
			{ID: "save", Label: "✓ 确认保存 sys 凭证", Detail: "写入本地 Vault 密文", IsAction: true},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "配置 sys 租户凭证 · " + clusterName,
			Subtitle: "可仅更新管理员或只读账号",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			sysPwd, roPwd = "", ""
			return false, err
		}
		lastID = sel.ID
		switch sel.ID {
		case "sys_user":
			v, cancelled, err := askInput("输入 sys 管理员用户名", "", "例如: root", sysUser, validateNonEmpty("sys 管理员用户名"))
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				sysUser = v
				lastID = "sys_pwd"
			}
		case "sys_pwd":
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s@%s 密码", sysUser, tenantref.Format(clusterName, "sys")), "直接回车清空（跳过更新）")
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				sysPwd = p
				lastID = "save"
			}
		case "ro_user":
			v, cancelled, err := askInput("输入 sys 自定义只读账号名", "可选（如 view），清空回车跳过", "例如: view", roUser, nil)
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				roUser = v
				if v != "" {
					lastID = "ro_pwd"
				}
			}
		case "ro_pwd":
			if strings.TrimSpace(roUser) == "" {
				notifyWarn("请先填写 sys 只读账号名", "")
				lastID = "ro_user"
				continue
			}
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s@%s 密码", roUser, tenantref.Format(clusterName, "sys")), "直接回车清空（跳过更新）")
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				roPwd = p
				lastID = "save"
			}
		case "verify":
			verifyConn = !verifyConn
		case "save":
			if sysPwd == "" && (strings.TrimSpace(roUser) == "" || roPwd == "") {
				notifyWarn("请至少输入管理员密码或完整的只读账号凭证", "")
				continue
			}
			skipVerify := !verifyConn
			var savedParts []string
			if sysPwd != "" {
				if err := execWithVaultGuard(ctx, "更新集群 "+clusterName+" sys 管理员密码", func(gctx context.Context) error {
					return cli.SetClusterSys(gctx, protocol.ClusterSetSysReq{
						ClusterName: clusterName, Username: sysUser, Password: sysPwd, IsReadOnly: false, SkipVerify: skipVerify,
					})
				}); err != nil {
					sysPwd, roPwd = "", ""
					return false, err
				}
				sysPwd = ""
				savedParts = append(savedParts, "管理员 "+sysUser)
			}
			if roUser != "" && roPwd != "" {
				if err := execWithVaultGuard(ctx, "更新集群 "+clusterName+" sys 只读密码", func(gctx context.Context) error {
					return cli.SetClusterSys(gctx, protocol.ClusterSetSysReq{
						ClusterName: clusterName, Username: roUser, Password: roPwd, IsReadOnly: true, SkipVerify: skipVerify,
					})
				}); err != nil {
					roPwd = ""
					return false, err
				}
				roPwd = ""
				savedParts = append(savedParts, "只读 "+roUser)
			}
			notifyOK("已纳管 %s/sys 凭证: %s", clusterName, strings.Join(savedParts, "、"))
			return true, nil
		}
	}
}

// runTenantInteractiveMenu implements the resource-list-first interactive menu for `obx tenant`.
func runTenantInteractiveMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	_, err := runTenantLedgerMenu(ctx, cli, prof, "")
	return err
}

func tenantStableOptionID(t protocol.TenantSummary) string {
	if t.ID > 0 {
		return fmt.Sprintf("tenant:%d", t.ID)
	}
	return "tenant:" + tenantref.Format(t.ClusterName, t.TenantName)
}

func runTenantLedgerMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterName string) (bool, error) {
	ensureSessionContext(prof)
	return runTenantLedgerMenuWithOps(
		ctx,
		prof,
		clusterName,
		cli.ListTenants,
		func(dctx context.Context, p *protocol.SessionProfile, t protocol.TenantSummary) (bool, error) {
			return runTenantDetailMenu(dctx, cli, p, t)
		},
		func(sctx context.Context, p *protocol.SessionProfile) (bool, error) {
			return runLayer2PickClusterMenu(sctx, cli, p)
		},
		func(actx context.Context) (bool, error) {
			return interactiveAddAccount(actx, cli, "", "")
		},
	)
}

func runTenantLedgerMenuWithOps(
	ctx context.Context,
	prof *protocol.SessionProfile,
	clusterName string,
	listFn func(context.Context) ([]protocol.TenantSummary, error),
	detailFn func(context.Context, *protocol.SessionProfile, protocol.TenantSummary) (bool, error),
	scanFn func(context.Context, *protocol.SessionProfile) (bool, error),
	addAccFn func(context.Context) (bool, error),
) (bool, error) {
	title := "租户台账管理"
	if clusterName != "" {
		title = "已纳管租户 · " + clusterName
	}
	hasParent := tui.BreadcrumbDepth() > 0
	pop := tui.PushBreadcrumb(title)
	defer pop()

	var tenants []protocol.TenantSummary
	hasSnapshot := false
	needFetch := true
	anyMutated := false
	lastID := ""

	for {
		if needFetch {
			fetched, err := listFn(ctx)
			if err != nil {
				if !hasSnapshot {
					return anyMutated, err
				}
				notifyWarn("刷新租户列表失败: "+err.Error(), tui.RefreshRetryHint(tui.SearchImmediate))
			} else {
				if clusterName != "" {
					fetched = slices.DeleteFunc(fetched, func(t protocol.TenantSummary) bool {
						return t.ClusterName != clusterName
					})
				}
				tenants = fetched
				hasSnapshot = true
			}
			needFetch = false
		}

		var opts []tui.Option
		byID := make(map[string]protocol.TenantSummary, len(tenants))
		validIDs := make(map[string]bool, len(tenants)+2)
		if clusterName == "" && prof.Role == auth.RoleAdmin {
			opts = append(opts,
				tui.Option{ID: "action:scan", Label: "+ 查看实时租户缺口与并发纳管", Detail: "选择集群比对远端租户，批量纳管或单租户补录", IsAction: true},
				tui.Option{ID: "action:add_acc", Label: "+ 手动登记租户/账号凭证", Detail: "按需补录租户及账号密码", IsAction: true},
			)
			validIDs["action:scan"] = true
			validIDs["action:add_acc"] = true
		}
		for _, t := range tenants {
			nameCol := tenantref.Format(t.ClusterName, t.TenantName)
			nameTone := tui.ToneDefault
			if t.IsSystem {
				nameCol = "系统租户 " + nameCol
				nameTone = tui.ToneInfo
			}
			accSummary, accTone := tui.FormatTenantAccountsSummary(t.Accounts)
			alias := t.Alias
			if alias == "" {
				alias = "-"
			}
			stLabel := tenantStatusLabel(t.Status)
			stTone := tui.ToneSuccess
			if t.Status != "" && t.Status != "active" && t.Status != "NORMAL" {
				stTone = tui.ToneWarn
			}
			id := tenantStableOptionID(t)
			byID[id] = t
			validIDs[id] = true
			accounts := t.Accounts
			opts = append(opts, tui.Option{
				ID:    id,
				Label: nameCol,
				Columns: []string{
					nameCol,
					t.CompatMode,
					stLabel,
					"v" + t.OBVersion,
					alias,
					accSummary,
				},
				ColumnTones: []tui.CellTone{
					nameTone,
					tui.ToneMuted,
					stTone,
					tui.ToneMuted,
					tui.ToneMuted,
					accTone,
				},
				SearchText: tenantref.Legacy(t.ClusterName, t.TenantName) + " " + t.Alias + " " + t.CompatMode + " " + t.Tags,
				PreviewFn: func(maxWidth int) string {
					return tui.FormatTenantAccountsPreview(accounts, maxWidth)
				},
			})
		}
		if len(opts) == 0 {
			emptyMsg := "当前没有可访问的已纳管租户"
			if clusterName != "" {
				emptyMsg = fmt.Sprintf("集群 %s 当前没有可访问的已纳管租户", clusterName)
			}
			if hasParent {
				notifyInfo("%s", emptyMsg)
			} else {
				tui.PrintNotice(os.Stderr, tui.Notice{Level: tui.NoticeInfo, Text: emptyMsg})
			}
			return anyMutated, nil
		}
		if lastID != "" && !validIDs[lastID] {
			lastID = ""
		}

		subtitle := fmt.Sprintf("已纳管 %d 个租户", len(tenants))
		if clusterName != "" {
			subtitle = fmt.Sprintf("集群 %s 已纳管 %d 个租户", clusterName, len(tenants))
		}
		headers := []string{"租户#集群", "模式", "状态", "版本", "别名", "可用账号"}
		sel, err := selectMenuFn(tui.SelectConfig{
			Title:              title,
			Subtitle:           subtitle,
			Headers:            headers,
			Options:            opts,
			SearchMode:         tui.SearchImmediate,
			CursorID:           lastID,
			AllowRefresh:       true,
			Paged:              true,
			PreviewPlaceholder: "移动光标至租户行查看账号明细",
		})
		if err != nil {
			return anyMutated, err
		}
		if sel == nil {
			return anyMutated, nil
		}
		if sel.ID == tui.RefreshActionID {
			needFetch = true
			notifyInfo("已刷新租户台账")
			continue
		}
		lastID = sel.ID

		switch {
		case sel.ID == "action:scan":
			subMutated, err := scanFn(ctx, prof)
			if err != nil {
				notifyErr(err)
			}
			if subMutated {
				needFetch = true
				anyMutated = true
			}
		case sel.ID == "action:add_acc":
			saved, err := addAccFn(ctx)
			if err != nil {
				notifyErrPrefix("登记账号失败", err)
			}
			if saved {
				needFetch = true
				anyMutated = true
			}
		default:
			if target, ok := byID[sel.ID]; ok {
				mutated, derr := detailFn(ctx, prof, target)
				if derr != nil {
					notifyErr(derr)
				}
				if mutated {
					needFetch = true
					anyMutated = true
				}
			}
		}
	}
}

func findTenantInList(list []protocol.TenantSummary, cur protocol.TenantSummary) (protocol.TenantSummary, bool) {
	for _, nt := range list {
		if cur.ID > 0 && nt.ID == cur.ID {
			return nt, true
		}
		if nt.ClusterName == cur.ClusterName && nt.TenantName == cur.TenantName {
			return nt, true
		}
	}
	return protocol.TenantSummary{}, false
}

func runTenantDetailMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, t protocol.TenantSummary) (bool, error) {
	return runTenantDetailMenuWithOps(ctx, cli, prof, t, cli.ListTenants)
}

func runTenantDetailMenuWithOps(
	ctx context.Context,
	cli *client.Client,
	prof *protocol.SessionProfile,
	t protocol.TenantSummary,
	listFn func(context.Context) ([]protocol.TenantSummary, error),
) (bool, error) {
	targetKey := tenantref.Format(t.ClusterName, t.TenantName)
	pop := tui.PushBreadcrumb(targetKey)
	defer pop()

	mutated := false
	lastID := ""
	refreshCurrent := func(opLabel string) {
		all, lerr := listFn(ctx)
		if lerr != nil {
			notifyWarn(opLabel+"已生效，但刷新租户详情失败: "+lerr.Error(), tui.RefreshOrBackHint(tui.SearchOnDemand))
			return
		}
		if nt, ok := findTenantInList(all, t); ok {
			t = nt
		}
	}

	for {
		alias := firstNonEmptyStr(t.Alias, "-")
		subtitle := fmt.Sprintf("模式 %s · 版本 v%s · 别名 %s · 可用账号 %d", t.CompatMode, t.OBVersion, alias, len(t.Accounts))
		opts := []tui.Option{
			{ID: "connect", Label: "免密连接租户", Detail: "拉起交互式 SQL 终端"},
			{ID: "exec", Label: "执行单条 SQL", Detail: "快速查询并将完整结果输出到终端"},
			{ID: "accounts", Label: "查看账号明细", Detail: "查看已纳管账号角色与凭证状态"},
		}
		if !t.IsSystem {
			opts = append([]tui.Option{
				opts[0],
				{ID: "inspect", Label: "租户运维快查", Detail: "TOP 大表、慢 SQL、资源负载、活跃会话、锁等待与 DDL 进度"},
			}, opts[1:]...)
		}
		if prof.Role == auth.RoleAdmin {
			opts = append(opts, tui.Option{ID: "reveal", Label: "解密单账号密码（阅后即焚）", Detail: "管理员专属单账号解密并写审计"})
			if !t.IsSystem {
				opts = append(opts,
					tui.Option{ID: "rescan", Label: "重扫租户内新增用户并补探只读池", Detail: "自动发现后来新建的数据库账号"},
					tui.Option{ID: "add_acc", Label: "补充/更新该租户账号凭证", Detail: "新增或更新该租户下某个数据库账号密码"},
					tui.Option{ID: "fix_role", Label: "修正账号角色归属 / 设默认账号", Detail: "调整 biz/readonly/admin 等归类"},
					tui.Option{ID: "baseline", Label: "租户基线漂移巡检与修复", Detail: "对比租户参数与全局变量，检查漂移并按需修复"},
					tui.Option{ID: "delete", Label: "下线/删除本地租户记录", Detail: "仅删跳板机本地台账与密文，不动远端 OB"},
				)
			}
		}

		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "租户操作 · " + targetKey,
			Subtitle:     subtitle,
			Options:      opts,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return mutated, err
		}
		if sel == nil {
			return mutated, nil
		}
		if sel.ID == tui.RefreshActionID {
			if all, lerr := listFn(ctx); lerr != nil {
				notifyWarn("刷新租户详情失败: "+lerr.Error(), tui.RefreshRetryHint(tui.SearchOnDemand))
			} else if nt, ok := findTenantInList(all, t); ok {
				t = nt
				notifyInfo("已刷新租户详情")
			} else {
				return true, nil
			}
			continue
		}
		lastID = sel.ID

		switch sel.ID {
		case "connect":
			if err := doConnectInteractive(ctx, cli, prof, targetKey, ""); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("连接失败", err)
			}
		case "inspect":
			if err := runInspectForTenantMenu(ctx, cli, prof, t); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErr(err)
			}
		case "exec":
			dbName, cancelled, derr := askInput("默认数据库", "可选，直接回车跳过", "可回车留空", "", nil)
			if derr != nil {
				notifyErrPrefix("输入失败", derr)
				continue
			}
			if cancelled {
				continue
			}
			sqlText, cancelled, serr := askInput("输入要执行的 SQL 语句", tui.PromptHint("按 Esc 返回", "输入 < 返回"), "例如: SELECT 1", "SELECT 1", validateNonEmpty("SQL 语句"))
			if serr != nil {
				notifyErrPrefix("输入失败", serr)
				continue
			}
			if cancelled {
				continue
			}
			accUser := ""
			if acc, aerr := tui.PickAccountInteractive(t, prof.AllowedAccountRoles); aerr == nil && acc != nil {
				accUser = acc.Username
			}
			var resp *protocol.ExecResp
			err := tui.RunWithSpinner(ctx, "正在执行 SQL 查询", func(sctx context.Context) error {
				var eerr error
				resp, eerr = cli.ExecSQL(sctx, protocol.ExecReq{
					ClusterName: t.ClusterName, TenantName: t.TenantName,
					AccountTarget: accUser, Database: dbName, SQL: sqlText,
				})
				return eerr
			})
			if err != nil {
				notifyErrPrefix("执行失败", err)
			} else {
				// SQL query output stays complete and untruncated in terminal scrollback for copy-paste.
				printExecResp(resp)
				pauseBeforeMenu()
			}
		case "accounts":
			rows := make([][]string, 0, len(t.Accounts))
			for _, a := range t.Accounts {
				lv := "-"
				if a.LastVerifiedAt != nil {
					lv = formatLocalTime(*a.LastVerifiedAt, "2006-01-02 15:04:05")
				}
				stLabel, _ := credentialStatusLabelAndTone(a.CredentialStatus == "managed")
				defStr := "-"
				if a.IsDefault {
					defStr = "默认"
				}
				rows = append(rows, []string{a.Username, tui.FormatAccountRoleLabel(a.RoleType), stLabel, defStr, lv})
			}
			body := tui.RenderTable([]string{"用户名", "角色", "凭证状态", "默认", "最近校验"}, rows, 0)
			_ = tui.ShowDetail("账号明细 · "+targetKey, fmt.Sprintf("共 %d 个账号", len(t.Accounts)), body)
		case "reveal":
			if err := doRevealForTenant(ctx, cli, prof, t); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("解密失败", err)
			}
		case "baseline":
			if err := runSingleBaselineDiffFlow(ctx, cli, prof, "tenant", t.ClusterName, t.TenantName, ""); err != nil {
				notifyErrPrefix("租户巡检失败", err)
			}
		case "rescan":
			pools, _ := cli.ListProbePools(ctx)
			useSavedRO := false
			cancelledFlow := false
			for _, p := range pools {
				if p.PoolType == "readonly" && p.ItemCount > 0 {
					yes, cancelled, cerr := askConfirm("是否使用 Vault 只读候选池补探?", fmt.Sprintf("检测到只读候选池共有 %d 条密码", p.ItemCount), true)
					if cerr != nil || cancelled {
						cancelledFlow = true
						break
					}
					useSavedRO = yes
					break
				}
			}
			if cancelledFlow {
				continue
			}
			tryBiz := false
			if prof.Env == config.EnvTest {
				yes, cancelled, cerr := askConfirm("TEST 环境: 新增业务账号是否尝试同名密码（自动尝试大小写）?", "仅在测试环境开放", true)
				if cerr != nil || cancelled {
					continue
				}
				tryBiz = yes
			}
			var resp *protocol.RescanTenantResp
			rerr := tui.RunWithSpinner(ctx, "正在重扫租户账号并补探凭证", func(sctx context.Context) error {
				var err error
				resp, err = cli.RescanTenant(sctx, protocol.RescanTenantReq{
					ClusterName: t.ClusterName, TenantName: t.TenantName, UseSavedReadonlyPool: useSavedRO, TryUsernameAsBizPwd: tryBiz,
				})
				return err
			})
			if rerr != nil {
				notifyErrPrefix("重扫失败", rerr)
			} else {
				mutated = true
				notifyOK("%s", resp.Message)
				refreshCurrent("重扫租户账号")
			}
		case "fix_role":
			if len(t.Accounts) == 0 {
				notifyInfo("当前租户下暂无账号")
				continue
			}
			var aOpts []tui.Option
			for _, a := range t.Accounts {
				stLabel, _ := credentialStatusLabelAndTone(a.CredentialStatus == "managed")
				aOpts = append(aOpts, tui.Option{ID: a.Username, Label: a.Username, Detail: fmt.Sprintf("%s · %s", formatAccountRoleWithCode(a.RoleType), stLabel)})
			}
			pickedAcc, perr := tui.SelectOne("选择要修改角色归属的账号", "", aOpts, false)
			if perr != nil || pickedAcc == nil {
				continue
			}
			roleOpt, rerr := tui.SelectOne("选择准确的角色归属", "", accountRoleChoiceOptions(), false)
			if rerr != nil || roleOpt == nil {
				continue
			}
			isDef, cancelled, cerr := askConfirm("是否同时设为该角色默认连接账号?", fmt.Sprintf("账号 %s 将作为 %s 默认账号", pickedAcc.ID, formatAccountRoleWithCode(roleOpt.ID)), false)
			if cerr != nil || cancelled {
				continue
			}
			if err := cli.UpdateAccountMeta(ctx, protocol.UpdateAccountMetaReq{
				ClusterName: t.ClusterName, TenantName: t.TenantName, Username: pickedAcc.ID, RoleType: roleOpt.ID, IsDefault: &isDef,
			}); err != nil {
				notifyErrPrefix("修改角色失败", err)
			} else {
				mutated = true
				notifyOK("已更新 %s 为 %s", pickedAcc.ID, formatAccountRoleWithCode(roleOpt.ID))
				refreshCurrent("修正账号角色")
			}
		case "add_acc":
			saved, err := interactiveAddAccount(ctx, cli, t.ClusterName, t.TenantName)
			if err != nil {
				notifyErrPrefix("登记账号失败", err)
			} else if saved {
				mutated = true
				refreshCurrent("登记账号凭证")
			}
		case "delete":
			warn := fmt.Sprintf("即将从本地台账下线租户 %q（连带清理 %d 个本地账号密文）。", targetKey, len(t.Accounts))
			if confirmTypedName(warn, t.TenantName) {
				resp, err := callWithVaultGuard(ctx, "从本地下线租户 "+targetKey, func(gctx context.Context) (*protocol.TenantDeleteResp, error) {
					return cli.DeleteTenant(gctx, t.ClusterName, t.TenantName)
				})
				if err != nil {
					notifyErrPrefix("下线租户失败", err)
				} else {
					notifyOK("已从本地下线租户 %s（清理账号 %d 个）", tenantref.Format(resp.ClusterName, resp.TenantName), resp.DeletedAccounts)
					return true, nil
				}
			}
		}
	}
}

// runOCPInteractiveMenu implements the resource-list-first interactive menu for `obx ocp`.
func runOCPInteractiveMenu(ctx context.Context, cli *client.Client) error {
	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		return err
	}
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: OCP 数据源管理仅限 admin 角色")
	}
	ensureSessionContext(prof)
	pop := tui.PushBreadcrumb("OCP 4.x 数据源")
	defer pop()

	lastID := ""
	for {
		sources, err := cli.ListOCPSources(ctx)
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{
				ID:       "action:add",
				Label:    "+ 添加 OCP 4.x 数据源",
				Detail:   "配置 AK/SK 或 Basic 凭证，校验连通并同步集群",
				IsAction: true,
			},
		}
		for _, s := range sources {
			ls := "尚未同步"
			if s.LastSyncAt != nil {
				ls = formatLocalTime(*s.LastSyncAt, "2006-01-02 15:04")
			}
			adminSummary := formatOCPAdminSummary(s)
			adminTone := tui.ToneSuccess
			if !s.AdminConfigured {
				adminTone = tui.ToneWarn
			}
			opts = append(opts, tui.Option{
				ID:          "ocp:" + s.Name,
				Label:       s.Name,
				Columns:     []string{s.Name, s.Endpoint, s.AuthType + ":" + s.AKOrUser, adminSummary, ls},
				ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, tui.ToneDefault, adminTone, tui.ToneMuted},
			})
		}

		subtitle := fmt.Sprintf("已配置 %d 个 OCP 数据源", len(sources))
		headers := []string{"数据源名", "OCP 地址", "查询凭证", "管理凭证", "最近同步"}
		sel, err := tui.Select(tui.SelectConfig{
			Title:        "OCP 4.x 数据源",
			Subtitle:     subtitle,
			Headers:      headers,
			Options:      opts,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == tui.RefreshActionID {
			notifyInfo("已刷新 OCP 数据源列表")
			continue
		}
		lastID = sel.ID

		if sel.ID == "action:add" {
			if err := interactiveOCPSetupAndSync(ctx, cli); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("添加 OCP 数据源失败", err)
			}
			continue
		}
		ocpName := strings.TrimPrefix(sel.ID, "ocp:")
		if err := runOCPDetailMenu(ctx, cli, ocpName); err != nil {
			notifyErr(err)
		}
	}
}

func formatOCPAdminSummary(s protocol.OCPSourceInfo) string {
	if !s.AdminConfigured {
		return "未配置"
	}
	return s.AdminAuthType + ":" + s.AdminAKOrUser
}

func findOCPSourceByName(ctx context.Context, cli *client.Client, name string) (*protocol.OCPSourceInfo, error) {
	sources, err := cli.ListOCPSources(ctx)
	if err != nil {
		return nil, err
	}
	for i := range sources {
		if sources[i].Name == name {
			return &sources[i], nil
		}
	}
	return nil, fmt.Errorf("OCP 数据源 %q 不存在", name)
}

func runOCPDetailMenu(ctx context.Context, cli *client.Client, name string) error {
	pop := tui.PushBreadcrumb(name)
	defer pop()

	lastID := ""
	for {
		src, err := findOCPSourceByName(ctx, cli, name)
		if err != nil {
			return err
		}
		adminLabel := "未配置 (禁止建租户)"
		if src.AdminConfigured {
			adminLabel = fmt.Sprintf("%s(%s)", src.AdminAuthType, src.AdminAKOrUser)
		}
		subtitle := fmt.Sprintf("地址 %s\n查询 %s(%s) · 管理 %s", src.Endpoint, src.AuthType, src.AKOrUser, adminLabel)
		opts := []tui.Option{
			{ID: "sync", Label: "发现并勾选同步集群", Detail: "保留本地手工修改过的 OBProxy 地址"},
			{ID: "sync_overwrite", Label: "同步集群并刷新接入地址", Detail: "用 OCP 最新 OBProxy 地址覆盖本地接入点"},
			{ID: "edit", Label: "编辑数据源配置", Detail: "修改连接地址/TLS、查询凭证或配置/清空管理凭证"},
			{ID: "test", Label: "测试连通性并预览集群", Detail: "分别校验查询凭证与管理凭证连通性（仅测试不写库）"},
			{ID: "delete", Label: "删除本地 OCP 数据源配置", Detail: "仅删 OCP 连接配置，已同步的本地集群会保留"},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "OCP 数据源 · " + src.Name,
			Subtitle: subtitle,
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		lastID = sel.ID

		switch sel.ID {
		case "sync":
			if err := interactiveSyncOCPClusters(ctx, cli, src.Name, false); err != nil {
				notifyErrPrefix("同步失败", err)
			}
		case "sync_overwrite":
			if err := interactiveSyncOCPClusters(ctx, cli, src.Name, true); err != nil {
				notifyErrPrefix("同步失败", err)
			}
		case "edit":
			if err := runOCPEditMenuByName(ctx, cli, src.Name); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("编辑失败", err)
			}
		case "test":
			var resp *protocol.OCPSourceTestResp
			terr := tui.RunWithSpinner(ctx, "正在测试 OCP 连通性与凭证权限", func(sctx context.Context) error {
				var err error
				resp, err = cli.TestOCPSource(sctx, src.Name)
				return err
			})
			if terr != nil {
				notifyErrPrefix("OCP 连通性测试失败", terr)
			} else {
				printOCPTestReport(resp)
				pauseBeforeMenu()
			}
		case "delete":
			if confirmTypedName(fmt.Sprintf("即将删除本地 OCP 数据源 %q（已同步的本地集群与租户不受影响）。", src.Name), src.Name) {
				if err := execWithVaultGuard(ctx, "删除本地 OCP 数据源 "+src.Name, func(gctx context.Context) error {
					return cli.DeleteOCPSource(gctx, src.Name)
				}); err != nil {
					notifyErrPrefix("删除失败", err)
				} else {
					notifyOK("OCP 数据源 %s 已删除", src.Name)
					return nil
				}
			}
		}
	}
}

func runOCPEditMenuByName(ctx context.Context, cli *client.Client, name string) error {
	for {
		src, err := findOCPSourceByName(ctx, cli, name)
		if err != nil {
			return err
		}
		adminLabel := "未配置"
		if src.AdminConfigured {
			adminLabel = src.AdminAuthType + ":" + src.AdminAKOrUser
		}
		tlsLabel := formatBoolYesNo(src.InsecureTLS)
		subtitle := fmt.Sprintf("地址: %s · 跳过证书校验: %s | 查询: %s:%s | 管理: %s",
			src.Endpoint, tlsLabel, src.AuthType, src.AKOrUser, adminLabel)
		opts := []tui.Option{
			{ID: "conn", Label: "修改连接地址与 TLS 设置", Detail: fmt.Sprintf("当前: %s（跳过证书校验: %s）", src.Endpoint, tlsLabel)},
			{ID: "query", Label: "修改查询（只读）凭证", Detail: fmt.Sprintf("当前: %s (%s)", src.AuthType, src.AKOrUser)},
			{ID: "admin", Label: "配置 / 修改管理（建租户）凭证", Detail: "当前: " + adminLabel},
		}
		if src.AdminConfigured {
			opts = append(opts, tui.Option{
				ID:     "clear_admin",
				Label:  "清空管理（建租户）凭证",
				Detail: "移除独立管理凭证后，该数据源将禁止发起建租户操作",
			})
		}
		sel, err := tui.SelectOne("编辑 OCP 数据源 — "+src.Name, subtitle, opts, false)
		if err != nil || sel == nil {
			return err
		}

		switch sel.ID {
		case "conn":
			ep, cancelled, ierr := askInput("输入 OCP 访问地址", "例如 http://10.0.0.10:8080", "必填", src.Endpoint, validateNonEmpty("OCP 访问地址"))
			if ierr != nil {
				return ierr
			}
			if cancelled {
				continue
			}
			insec := src.InsecureTLS
			if strings.HasPrefix(strings.ToLower(ep), "https://") || src.InsecureTLS {
				yes, c2, cerr := askConfirm("是否跳过 HTTPS 证书校验?", "使用自签证书时建议开启", src.InsecureTLS)
				if cerr != nil {
					return cerr
				}
				if c2 {
					continue
				}
				insec = yes
			}
			req := protocol.OCPSourceUpdateReq{Endpoint: &ep, InsecureTLS: &insec}
			if err := updateOCPSourceWithSkipPrompt(ctx, cli, src.Name, "更新 OCP 连接设置 "+src.Name, req); err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
					pauseBeforeMenu()
				}
				continue
			}
			fmt.Printf("✓ OCP [%s] 连接设置已更新\n", src.Name)
			pauseBeforeMenu()

		case "query":
			authType, ak, sk, cancelled, cerr := promptOCPCredentialFields("查询（只读）", src.AuthType, src.AKOrUser, true)
			if cerr != nil {
				return cerr
			}
			if cancelled {
				continue
			}
			req := protocol.OCPSourceUpdateReq{AuthType: &authType, AKOrUser: &ak}
			if sk != "" {
				req.SKOrPass = &sk
			}
			if err := execWithVaultGuard(ctx, "更新 OCP 查询凭证 "+src.Name, func(gctx context.Context) error {
				return cli.UpdateOCPSource(gctx, src.Name, req)
			}); err != nil {
				fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
				pauseBeforeMenu()
				continue
			}
			sk = ""
			fmt.Printf("✓ OCP [%s] 查询凭证已更新\n", src.Name)
			pauseBeforeMenu()

		case "admin":
			curAuth := src.AdminAuthType
			if curAuth == "" {
				curAuth = "ak_sk"
			}
			authType, ak, sk, cancelled, cerr := promptOCPCredentialFields("管理（建租户）", curAuth, src.AdminAKOrUser, src.AdminConfigured)
			if cerr != nil {
				return cerr
			}
			if cancelled {
				continue
			}
			req := protocol.OCPSourceUpdateReq{AdminAuthType: &authType, AdminAKOrUser: &ak}
			if sk != "" {
				req.AdminSKOrPass = &sk
			}
			if err := updateOCPSourceWithSkipPrompt(ctx, cli, src.Name, "更新 OCP 管理凭证 "+src.Name, req); err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
					pauseBeforeMenu()
				}
				continue
			}
			sk = ""
			fmt.Printf("✓ OCP [%s] 管理凭证已更新\n", src.Name)
			pauseBeforeMenu()

		case "clear_admin":
			yes, cancelled, cerr := askConfirm("确认清空管理（建租户）凭证?", "清空后，关联此 OCP 的集群将禁止发起建租户操作", false)
			if cerr != nil {
				return cerr
			}
			if cancelled || !yes {
				continue
			}
			if err := execWithVaultGuard(ctx, "清空 OCP 管理凭证 "+src.Name, func(gctx context.Context) error {
				return cli.UpdateOCPSource(gctx, src.Name, protocol.OCPSourceUpdateReq{ClearAdmin: true})
			}); err != nil {
				fmt.Fprintf(os.Stderr, "清空失败: %v\n", err)
				pauseBeforeMenu()
				continue
			}
			fmt.Printf("✓ OCP [%s] 管理凭证已清空\n", src.Name)
			pauseBeforeMenu()
		}
	}
}

func promptOCPCredentialFields(roleLabel, defaultAuth, defaultAK string, allowKeepSecret bool) (authType, ak, sk string, cancelled bool, err error) {
	opts := []tui.Option{
		{ID: "ak_sk", Label: "AK/SK 签名鉴权 (推荐)", Detail: "使用 AccessKey 与 SecretKey"},
		{ID: "basic", Label: "HTTP Basic 账号密码", Detail: "使用 OCP 平台用户名与密码"},
	}
	if defaultAuth == "basic" {
		opts = []tui.Option{opts[1], opts[0]}
	}
	sub := ""
	if strings.Contains(roleLabel, "管理") {
		sub = "建租户需目标集群 CLUSTER_MANAGER（或新建租户）权限；仅 TENANT_MANAGER + VIEWER 通常会报 403"
	}
	authSel, err := tui.SelectOne("选择"+roleLabel+"鉴权方式", sub, opts, false)
	if err != nil {
		return "", "", "", false, err
	}
	if authSel == nil {
		return "", "", "", true, nil
	}
	authType = authSel.ID
	akTitle := "输入" + roleLabel + " AccessKey (AK)"
	skTitle := "输入" + roleLabel + " SecretKey (SK)"
	if authType == "basic" {
		akTitle = "输入" + roleLabel + " OCP 用户名"
		skTitle = "输入" + roleLabel + " OCP 密码"
	}
	ak, cancelled, err = askInput(akTitle, "", "必填", defaultAK, validateNonEmpty("账号/AK"))
	if err != nil || cancelled {
		return "", "", "", cancelled, err
	}

	identityUnchanged := allowKeepSecret && defaultAK != "" && authType == defaultAuth && ak == defaultAK
	skHint := "必填"
	if identityUnchanged {
		skHint = "直接回车沿用原密文"
	}
	for {
		sk, cancelled, err = askPassword(skTitle, skHint)
		if err != nil || cancelled {
			return "", "", "", cancelled, err
		}
		if sk != "" || identityUnchanged {
			break
		}
		fmt.Fprintln(os.Stderr, "  鉴权方式或账号已变更（或首次配置），必须输入新的 SecretKey / 密码")
	}
	return authType, ak, sk, false, nil
}

func updateOCPSourceWithSkipPrompt(ctx context.Context, cli *client.Client, name, opDesc string, req protocol.OCPSourceUpdateReq) error {
	err := execWithVaultGuard(ctx, opDesc, func(gctx context.Context) error {
		return cli.UpdateOCPSource(gctx, name, req)
	})
	if err != nil && strings.Contains(err.Error(), "OCP 管理凭证连通性校验失败") {
		fmt.Fprintf(os.Stderr, "  ⚠ %v\n", err)
		yes, cancelled, cerr := askConfirm("管理凭证连通性校验未通过，是否跳过校验强制保存?", "仅当该管理账号确无集群列表只读权限时选择跳过", false)
		if cerr != nil {
			return cerr
		}
		if cancelled || !yes {
			return tui.ErrCancelled
		}
		req.SkipAdminVerify = true
		return execWithVaultGuard(ctx, opDesc, func(gctx context.Context) error {
			return cli.UpdateOCPSource(gctx, name, req)
		})
	}
	return err
}

func printOCPTestReport(resp *protocol.OCPSourceTestResp) {
	fmt.Printf("OCP 数据源 [%s] (%s) 连通性测试结果:\n", resp.Name, resp.Endpoint)
	if resp.QueryOK {
		fmt.Printf("  ✓ 查询凭证 [%s:%s]: 连通正常（发现 %d 个集群）\n", resp.QueryAuthType, resp.QueryAKOrUser, resp.ClusterCount)
	} else {
		fmt.Printf("  ✗ 查询凭证 [%s:%s]: 校验失败 — %s\n", resp.QueryAuthType, resp.QueryAKOrUser, resp.QueryError)
	}
	if !resp.AdminConfigured {
		fmt.Printf("  - 管理凭证: 未配置（禁止发起建租户，可通过 obx ocp edit %s 补配）\n", resp.Name)
	} else if resp.AdminOK {
		fmt.Printf("  ✓ 管理凭证 [%s:%s]: 连通正常\n", resp.AdminAuthType, resp.AdminAKOrUser)
		if len(resp.AdminRoles) > 0 {
			fmt.Printf("    当前 OCP 角色: %s\n", strings.Join(resp.AdminRoles, ", "))
		} else {
			fmt.Println("    权限提示: 建租户需确保该账号具备目标集群 CLUSTER_MANAGER（或新建租户）权限")
		}
		if resp.AdminRoleWarning != "" {
			fmt.Printf("    ⚠ 权限预警: %s\n", resp.AdminRoleWarning)
		}
	} else {
		fmt.Printf("  ✗ 管理凭证 [%s:%s]: 校验失败 — %s\n", resp.AdminAuthType, resp.AdminAKOrUser, resp.AdminError)
	}
	if len(resp.Clusters) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "OCP_ID\tCLUSTER\tOB_VERSION\tSTATUS\tTENANTS\tOBPROXY\tSOURCE")
		for _, d := range resp.Clusters {
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s:%d\t%s\n",
				d.OCPClusterID, d.ClusterName, d.OBVersion, d.Status, d.TenantCount, d.OBProxyHost, d.OBProxyPort, d.EndpointSource)
		}
		_ = w.Flush()
	}
}

func interactivePickOCPAndSync(ctx context.Context, cli *client.Client, overwriteEP bool) error {
	sources, err := cli.ListOCPSources(ctx)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		fmt.Println("当前尚未配置任何 OCP 数据源，直接进入接入引导...")
		return interactiveOCPSetupAndSync(ctx, cli)
	}
	if len(sources) == 1 {
		return interactiveSyncOCPClusters(ctx, cli, sources[0].Name, overwriteEP)
	}
	var opts []tui.Option
	for _, s := range sources {
		opts = append(opts, tui.Option{ID: s.Name, Label: s.Name, Detail: s.Endpoint})
	}
	sel, err := tui.SelectOne("选择要同步的 OCP 数据源", "", opts, false)
	if err != nil || sel == nil {
		return err
	}
	return interactiveSyncOCPClusters(ctx, cli, sel.ID, overwriteEP)
}

func interactivePickClusterAndScan(ctx context.Context, cli *client.Client) error {
	clusters, err := cli.ListClusters(ctx)
	if err != nil {
		return err
	}
	if len(clusters) == 0 {
		return fmt.Errorf("尚未注册任何集群，请先执行 obx ocp add 或 obx cluster")
	}
	var opts []tui.Option
	for _, c := range clusters {
		opts = append(opts, tui.Option{ID: c.ClusterName, Label: c.ClusterName, Detail: fmt.Sprintf("v%s %s:%d [%s]", c.OBVersion, c.OBProxyHost, c.OBProxyPort, c.SourceType)})
	}
	sel, err := tui.SelectOne("选择要扫描未纳管租户的集群", "", opts, len(opts) > 5)
	if err != nil || sel == nil {
		return err
	}
	_, err = doOnboardScanInteractive(ctx, cli, sel.ID)
	return err
}

func doOnboardScanInteractive(ctx context.Context, cli *client.Client, clusterName string) (bool, error) {
	outFile, cancelled, err := askInput("输入纳管清单输出路径", "生成无明文密码的 YAML 清单", "例如: onboard_plan.yaml", "onboard_plan.yaml", validateNonEmpty("输出文件路径"))
	if err != nil || cancelled {
		return false, err
	}
	scanUsers, cancelled, err := askConfirm("是否尝试用管理员密码扫描租户内非标准账号?", "如关闭则仅按角色规范探测标准命名账号", true)
	if err != nil || cancelled {
		return false, err
	}
	var adminPool []string
	if scanUsers {
		raw, cancelled, perr := askPassword("输入管理员候选密码", "多个用逗号分隔，可回车跳过")
		if perr != nil || cancelled {
			return false, perr
		}
		adminPool = splitCSVNonEmpty(raw)
	}
	plan, err := cli.OnboardScan(ctx, protocol.OnboardScanReq{
		ClusterName: clusterName, AdminPasswords: adminPool, ScanUsers: scanUsers,
	})
	if err != nil {
		return false, err
	}
	outBytes, err := yaml.Marshal(plan)
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(outFile, outBytes, 0o600); err != nil {
		return false, err
	}
	fmt.Printf("✓ 已扫描 %d 个未纳管租户并写入清单: %s (不含明文密码)\n", len(plan.Tenants), outFile)
	if len(plan.Tenants) > 0 {
		runNow, cancelled, cerr := askConfirm("是否立即使用内存密码池执行该纳管清单 (onboard apply)?", "", false)
		if cerr != nil || cancelled {
			return true, cerr
		}
		if runNow {
			if err := interactiveOnboardApplyFile(ctx, cli, outFile); err != nil {
				return true, err
			}
		}
	}
	return true, nil
}

func interactiveOnboardApply(ctx context.Context, cli *client.Client) error {
	planFile, cancelled, err := askInput("输入纳管清单 YAML 路径", "", "例如: onboard_plan.yaml", "onboard_plan.yaml", validateNonEmpty("清单文件路径"))
	if err != nil || cancelled {
		return err
	}
	return interactiveOnboardApplyFile(ctx, cli, planFile)
}

func interactiveOnboardApplyFile(ctx context.Context, cli *client.Client, planFile string) error {
	data, err := os.ReadFile(planFile)
	if err != nil {
		return err
	}
	aRaw, cancelled, err := askPassword("输入管理员候选密码池", "多个用逗号分隔，仅存内存，回车跳过")
	if err != nil || cancelled {
		return err
	}
	rRaw, cancelled, err := askPassword("输入只读候选密码池", "多个用逗号分隔，回车跳过")
	if err != nil || cancelled {
		return err
	}
	bRaw, cancelled, err := askPassword("输入业务候选密码池", "多个用逗号分隔，回车跳过")
	if err != nil || cancelled {
		return err
	}
	skipVerify, cancelled, err := askConfirm("无匹配密码时是否记为未纳管（跳过失败）?", "", false)
	if err != nil || cancelled {
		return err
	}
	resp, err := cli.OnboardApply(ctx, protocol.OnboardApplyReq{
		PlanYAML:          string(data),
		AdminPasswords:    splitCSVNonEmpty(aRaw),
		ReadonlyPasswords: splitCSVNonEmpty(rRaw),
		BizPasswords:      splitCSVNonEmpty(bRaw),
		SkipVerify:        skipVerify,
	})
	if err != nil {
		return err
	}
	fmt.Printf("✓ 纳管完成: 已纳管 %d | 未纳管 %d | 失败 %d\n", resp.ManagedCount, resp.UnmanagedCount, resp.FailedCount)
	if resp.FailedPlanYAML != "" {
		_ = os.WriteFile("failed_plan.yaml", []byte(resp.FailedPlanYAML), 0o600)
		fmt.Println("失败条目已导出至 failed_plan.yaml（不含明文密码），补齐后可直接重跑 apply。")
	}
	return nil
}

func interactiveAddAccount(ctx context.Context, cli *client.Client, clusterName, tenantName string) (bool, error) {
	if clusterName == "" {
		clusters, err := cli.ListClusters(ctx)
		if err != nil {
			return false, err
		}
		if len(clusters) == 0 {
			return false, fmt.Errorf("尚未注册任何集群")
		}
		var opts []tui.Option
		for _, c := range clusters {
			opts = append(opts, tui.Option{ID: c.ClusterName, Label: c.ClusterName, Detail: fmt.Sprintf("v%s %s:%d", c.OBVersion, c.OBProxyHost, c.OBProxyPort)})
		}
		sel, err := tui.SelectOne("选择目标集群", "", opts, len(opts) > 5)
		if err != nil || sel == nil {
			return false, err
		}
		clusterName = sel.ID
	}

	req := protocol.AddAccountReq{
		ClusterName: clusterName,
		TenantName:  tenantName,
		CompatMode:  "mysql",
		RoleType:    "biz",
		IsDefault:   true,
	}
	lastID := ""
	for {
		pwdState := "留空将标记为未纳管"
		if req.Password != "" {
			pwdState = fmt.Sprintf("已输入 (%d 位掩码)", len(req.Password))
		}
		defLabel := "否"
		if req.IsDefault {
			defLabel = "是（设为该角色默认连接账号）"
		}
		verifyLabel := "是（保存前连库校验密码）"
		if req.SkipVerify {
			verifyLabel = "否（跳过连库校验离线登记）"
		}
		var opts []tui.Option
		if tenantName == "" {
			opts = append(opts, tui.Option{ID: "tenant", Label: "租户名称: " + firstNonEmptyStr(req.TenantName, "<必填>"), Detail: "目标集群下的租户名"})
			opts = append(opts, tui.Option{ID: "mode", Label: "租户兼容模式: " + req.CompatMode, Detail: "仅首次登记租户时生效（mysql / oracle）"})
		}
		opts = append(opts,
			tui.Option{ID: "role", Label: "账号角色类型: " + formatAccountRoleWithCode(req.RoleType), Detail: "选择账号所属业务或运维角色"},
			tui.Option{ID: "user", Label: "数据库用户名: " + firstNonEmptyStr(req.Username, "<必填>"), Detail: "填写库内实际用户名"},
			tui.Option{ID: "pwd", Label: "账号密码: " + pwdState, Detail: "留空仅登记账号，不保存密码"},
			tui.Option{ID: "is_default", Label: "设为该角色默认连接账号: " + defLabel, Detail: "开启后免密连库未指定账号时优先选用"},
		)
		if req.Password != "" {
			opts = append(opts, tui.Option{ID: "verify", Label: "保存前连库校验密码: " + verifyLabel, Detail: "开启后保存前先校验账号密码"})
		}
		opts = append(opts, tui.Option{ID: "save", Label: "✓ 确认登记账号", Detail: fmt.Sprintf("目标 %s", tenantref.Format(clusterName, firstNonEmptyStr(req.TenantName, "?"))), IsAction: true})

		sub := fmt.Sprintf("目标集群 %s · 点选字段逐项填写", clusterName)
		if tenantName != "" {
			sub = fmt.Sprintf("目标租户 %s · 点选字段逐项填写", tenantref.Format(clusterName, tenantName))
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "手工登记 / 更新租户账号",
			Subtitle: sub,
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			req.Password = ""
			return false, err
		}
		lastID = sel.ID
		switch sel.ID {
		case "tenant":
			v, cancelled, err := askInput("输入租户名称", "", "例如: t_pay", req.TenantName, validateNonEmpty("租户名称"))
			if err != nil {
				req.Password = ""
				return false, err
			}
			if !cancelled {
				req.TenantName = v
				lastID = "user"
			}
		case "mode":
			mOpt, err := tui.SelectOneDefault("选择租户兼容模式", "", []tui.Option{
				{ID: "mysql", Label: "MySQL 兼容模式（mysql）"},
				{ID: "oracle", Label: "Oracle 兼容模式（oracle）"},
			}, false, req.CompatMode)
			if err != nil {
				req.Password = ""
				return false, err
			}
			if mOpt != nil {
				req.CompatMode = mOpt.ID
			}
		case "role":
			roleOpt, err := tui.SelectOneDefault("选择账号角色类型", "", accountRoleChoiceOptions(), false, req.RoleType)
			if err != nil {
				req.Password = ""
				return false, err
			}
			if roleOpt != nil {
				req.RoleType = roleOpt.ID
				lastID = "user"
			}
		case "user":
			v, cancelled, err := askInput("输入数据库用户名", "", "例如: app_rw", req.Username, validateNonEmpty("数据库用户名"))
			if err != nil {
				req.Password = ""
				return false, err
			}
			if !cancelled {
				req.Username = v
				lastID = "pwd"
			}
		case "pwd":
			targetT := firstNonEmptyStr(req.TenantName, "<待填租户>")
			targetU := firstNonEmptyStr(req.Username, "<待填用户>")
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s 用户 %s 密码", tenantref.Format(clusterName, targetT), targetU), "直接回车清空（标记为未纳管）")
			if err != nil {
				req.Password = ""
				return false, err
			}
			if !cancelled {
				req.Password = p
				lastID = "save"
			}
		case "is_default":
			req.IsDefault = !req.IsDefault
		case "verify":
			req.SkipVerify = !req.SkipVerify
		case "save":
			if strings.TrimSpace(req.TenantName) == "" {
				notifyWarn("请先填写租户名称", "")
				lastID = "tenant"
				continue
			}
			if strings.TrimSpace(req.Username) == "" {
				notifyWarn("请先填写数据库用户名", "")
				lastID = "user"
				continue
			}
			if req.Password == "" {
				req.SkipVerify = false
			}
			err = execWithVaultGuard(ctx, "更新账号 "+req.Username+"@"+tenantref.Format(clusterName, req.TenantName)+" 凭证", func(gctx context.Context) error {
				return cli.AddAccount(gctx, req)
			})
			savedUser := req.Username
			savedTenant := req.TenantName
			req.Password = ""
			if err != nil {
				return false, err
			}
			notifyOK("账号 %s（%s）已登记至 %s", savedUser, formatAccountRoleWithCode(req.RoleType), tenantref.Format(clusterName, savedTenant))
			return true, nil
		}
	}
}

// runSecretInteractiveMenu implements the interactive menu for `obx secret`.
func runSecretInteractiveMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: 敏感凭据管理仅限 admin 角色")
	}
	ensureSessionContext(prof)
	pop := tui.PushBreadcrumb("凭据与 Vault 安全")
	defer pop()

	lastID := ""
	for {
		poolDetail := "暂时无法读取候选密码池计数"
		pools, err := cli.ListProbePools(ctx)
		if err == nil {
			counts := make(map[string]int, len(pools))
			for _, pool := range pools {
				counts[pool.PoolType] = pool.ItemCount
			}
			poolDetail = fmt.Sprintf("管理员 %d 条 · 只读 %d 条 · 同步 %d 条 · 监控 %d 条 · 归档 %d 条",
				counts["admin"], counts["readonly"], counts["sync"], counts["monitor"], counts["archive"])
		}
		opts := []tui.Option{
			{ID: "presets", Label: "预存密码管理", Detail: "查看、新增、更新或删除按角色隔离的预存固定密码"},
			{ID: "pools", Label: "Vault 候选密码池管理", Detail: poolDetail},
			{ID: "policy", Label: "Vault 密码与门禁策略", Detail: "在线启用、关闭或修改 Vault 密码，配置分级操作门禁"},
			{ID: "key_rotate", Label: "在线轮换主密钥", Detail: "重加密全部 Vault 凭证并替换 master.key"},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "凭据与 Vault 安全",
			Subtitle: "管理员专属 Vault 凭据中心",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		lastID = sel.ID
		switch sel.ID {
		case "pools":
			if err := runProbePoolManagerMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "presets":
			if err := runPresetInteractiveMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "policy":
			if err := runVaultPolicyMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "key_rotate":
			_, err := runKeyRotateInteractive(ctx, cli)
			if err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErrPrefix("密钥轮换失败", err)
			}
		}
	}
}

func formatPresetRoleDisplay(roleKey string) string {
	switch strings.ToLower(strings.TrimSpace(roleKey)) {
	case "admin":
		return "管理（admin）"
	case "readonly":
		return "只读（readonly）"
	case "sync":
		return "同步（sync）"
	case "monitor":
		return "监控（monitor）"
	case "archive":
		return "归档（archive）"
	default:
		return "通用（全部角色）"
	}
}

func promptPresetRoleChoice(defaultRole string) (string, bool, error) {
	opts := []tui.Option{
		{ID: "admin", Label: "管理（admin）", Detail: "仅在新建租户选择管理员密码与 admin 模板时展示"},
		{ID: "readonly", Label: "只读（readonly）", Detail: "仅在 readonly 角色模板绑定时展示"},
		{ID: "sync", Label: "同步（sync）", Detail: "仅在 sync 角色模板绑定时展示"},
		{ID: "monitor", Label: "监控（monitor）", Detail: "仅在 monitor 角色模板绑定时展示"},
		{ID: "archive", Label: "归档（archive）", Detail: "仅在 archive 角色模板绑定时展示"},
		{ID: "", Label: "通用（全部角色）", Detail: "供所有角色模板与管理员共用"},
	}
	sel, err := tui.SelectOneDefault("选择该预存密码的归属角色", "按角色隔离可避免新建租户或绑定模板时误选其他运维账号密码", opts, false, defaultRole)
	if err != nil || sel == nil {
		return "", true, err
	}
	return sel.ID, false, nil
}

func runPresetInteractiveMenu(ctx context.Context, cli *client.Client) error {
	pop := tui.PushBreadcrumb("预存密码管理")
	defer pop()

	lastID := ""
	for {
		list, err := cli.ListPresets(ctx)
		if err != nil {
			return err
		}
		presetMap := make(map[string]protocol.SecretPresetInfo, len(list))
		opts := []tui.Option{
			{
				ID:       "action:set",
				Label:    "+ 新增 / 更新预存密码",
				Detail:   "按归属角色加密写入 Vault，供管理员及各运维角色模板隔离引用",
				IsAction: true,
			},
		}
		for _, p := range list {
			presetMap[p.Name] = p
			roleDisplay := formatPresetRoleDisplay(p.RoleKey)
			opts = append(opts, tui.Option{
				ID:          "preset:" + p.Name,
				Label:       p.Name,
				Columns:     []string{p.Name, roleDisplay, firstNonEmptyStr(p.Description, "-"), formatLocalTime(p.UpdatedAt, "2006-01-02 15:04")},
				ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneInfo, tui.ToneMuted, tui.ToneMuted},
				SearchText:  p.Name + " " + p.RoleKey + " " + roleDisplay + " " + p.Description,
			})
		}
		searchMode := tui.SearchOnDemand
		if len(list) > 8 {
			searchMode = tui.SearchImmediate
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:        "Vault 预存密码列表",
			Subtitle:     fmt.Sprintf("共 %d 项预存密码 · 按角色隔离展示", len(list)),
			Headers:      []string{"预存名", "归属角色", "说明", "更新时间"},
			Options:      opts,
			SearchMode:   searchMode,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == tui.RefreshActionID {
			notifyInfo("已刷新预存密码列表")
			continue
		}
		lastID = sel.ID
		if sel.ID == "action:set" {
			name, cancelled, err := askInput("输入预存密码名称", "供新建租户与角色模板引用", "例如: monitor_default", "", validateNonEmpty("预存密码名称"))
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			roleKey, cancelled, err := promptPresetRoleChoice("")
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			desc, cancelled, err := askInput("输入说明", "可选，直接回车跳过", "例如: 监控账号统一固定密码", "", nil)
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			pwd, cancelled, err := askPasswordValidated(fmt.Sprintf("输入预存密码 %s 的内容", name), "必填", validateNonEmpty("预存密码"))
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			if err := execWithVaultGuard(ctx, "保存预存密码 "+name, func(gctx context.Context) error {
				return cli.SetPreset(gctx, protocol.SecretPresetReq{
					Name: name, RoleKey: roleKey, RoleKeySet: true, Description: desc, Password: pwd,
				})
			}); err != nil {
				notifyErrPrefix("保存预存密码失败", err)
			} else {
				notifyOK("预存密码 %s（%s）已加密存入 Vault", name, formatPresetRoleDisplay(roleKey))
			}
			pwd = ""
			continue
		}
		pName := strings.TrimPrefix(sel.ID, "preset:")
		cur := presetMap[pName]
		act, err := tui.SelectOne(fmt.Sprintf("预存密码操作 · %s [%s]", pName, formatPresetRoleDisplay(cur.RoleKey)), cur.Description, []tui.Option{
			{ID: "meta", Label: "修改归属角色与说明（免重输密码）", Detail: "仅调整角色隔离归属与说明"},
			{ID: "update", Label: "更新密码（保留当前归属角色）", Detail: "重新输入并加密保存密码"},
			{ID: "delete", Label: "删除该预存密码", Detail: "从 Vault 永久移除该预存密码"},
		}, false)
		if err != nil || act == nil {
			continue
		}
		switch act.ID {
		case "meta":
			newRole, cancelled, err := promptPresetRoleChoice(cur.RoleKey)
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			desc, cancelled, err := askInput("输入说明", "可直接回车保留原说明", "说明", cur.Description, nil)
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			if err := execWithVaultGuard(ctx, "修改预存密码归属 "+pName, func(gctx context.Context) error {
				return cli.SetPreset(gctx, protocol.SecretPresetReq{
					Name: pName, RoleKey: newRole, RoleKeySet: true, Description: desc, KeepPassword: true,
				})
			}); err != nil {
				notifyErrPrefix("修改预存密码失败", err)
			} else {
				notifyOK("预存密码 %s 归属已更新为 %s", pName, formatPresetRoleDisplay(newRole))
			}
		case "update":
			desc, cancelled, err := askInput("输入更新说明", "可选，直接回车保留原说明", "更新说明", cur.Description, nil)
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			pwd, cancelled, err := askPasswordValidated(fmt.Sprintf("输入预存密码 %s 的新内容", pName), "必填", validateNonEmpty("预存密码"))
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			if err := execWithVaultGuard(ctx, "更新预存密码 "+pName, func(gctx context.Context) error {
				return cli.SetPreset(gctx, protocol.SecretPresetReq{
					Name: pName, RoleKey: cur.RoleKey, RoleKeySet: true, Description: desc, Password: pwd,
				})
			}); err != nil {
				notifyErrPrefix("更新预存密码失败", err)
			} else {
				notifyOK("预存密码 %s 已更新", pName)
			}
			pwd = ""
		case "delete":
			if confirmTypedName(fmt.Sprintf("即将删除 Vault 预存密码 %q。", pName), pName) {
				if err := execWithVaultGuard(ctx, "删除预存密码 "+pName, func(gctx context.Context) error {
					return cli.DeletePreset(gctx, pName)
				}); err != nil {
					notifyErrPrefix("删除预存密码失败", err)
				} else {
					notifyOK("预存密码 %s 已删除", pName)
				}
			}
		}
	}
}

func doRevealForTenant(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, t protocol.TenantSummary) error {
	if t.Status == "missing" {
		var managed []protocol.AccountSummary
		for _, account := range t.Accounts {
			if account.CredentialStatus == "managed" {
				managed = append(managed, account)
			}
		}
		t.Accounts = managed
	}
	acc, err := tui.PickAccountInteractive(t, prof.AllowedAccountRoles)
	if err != nil || acc == nil {
		return err
	}
	resp, err := callWithVaultGuard(ctx, "解密账号 "+acc.Username+"@"+tenantref.Format(t.ClusterName, t.TenantName)+" 明文密码", func(gctx context.Context) (*protocol.SecretRevealResp, error) {
		pass, _ := client.VaultPassphraseFromContext(gctx)
		return cli.RevealSecret(gctx, protocol.SecretRevealReq{
			TenantID: t.ID, ClusterName: t.ClusterName, TenantName: t.TenantName,
			Username: acc.Username, VaultPassphrase: pass, Mode: "tui_burn",
		})
	})
	if err != nil {
		return err
	}
	return tui.ShowBurnAfterReadModal(*resp)
}

func formatAuditResultLabel(res string) string {
	switch strings.ToLower(strings.TrimSpace(res)) {
	case "success":
		return "成功"
	case "failed":
		return "失败"
	case "denied":
		return "拒绝"
	default:
		return res
	}
}

func formatAuditLogsTable(logs []protocol.AuditLogEntry) string {
	rows := make([][]string, 0, len(logs))
	for _, l := range logs {
		target := l.TargetCluster
		if l.TargetTenant != "" {
			target = l.TargetTenant
			if l.TargetCluster != "" {
				target = tenantref.Format(l.TargetCluster, l.TargetTenant)
			}
		}
		if l.TargetUser != "" {
			if target == "" {
				target = l.TargetUser
			} else {
				target = l.TargetUser + "@" + target
			}
		}
		rt := strings.TrimSpace(l.Reason + " " + l.Ticket)
		rows = append(rows, []string{
			strconv.FormatInt(l.ID, 10),
			formatLocalTime(l.CreatedAt, "01-02 15:04:05"),
			fmt.Sprintf("%s(%s)", l.OSUser, l.Role),
			l.Action,
			firstNonEmptyStr(target, "-"),
			formatAuditResultLabel(l.Result),
			firstNonEmptyStr(rt, "-"),
		})
	}
	return tui.RenderTable([]string{"编号", "时间", "操作人", "动作", "目标", "结果", "原因/单号"}, rows, 0)
}

// runAuditInteractiveMenu implements the interactive menu for `obx audit`.
func runAuditInteractiveMenu(ctx context.Context, cli *client.Client) error {
	pop := tui.PushBreadcrumb("操作审计日志")
	defer pop()

	lastID := ""
	for {
		opts := []tui.Option{
			{ID: "all", Label: "查看最近 30 条全部审计日志", Detail: "全量操作流水"},
			{ID: "secret.reveal", Label: "仅看密码解密记录", Detail: "审计所有明文查密操作与审批单号"},
			{ID: "conn.open", Label: "仅看免密连库记录", Detail: "查看近期谁连了哪些租户"},
			{ID: "auth.denied", Label: "仅看越权拒绝记录", Detail: "安全告警与越权尝试"},
			{ID: "cluster.delete", Label: "仅看集群下线删除记录", Detail: "本地集群下线审计"},
			{ID: "custom", Label: "自定义筛选条件...", Detail: "输入动作名与返回条数"},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "操作审计日志",
			Subtitle: "选择筛选视图",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		lastID = sel.ID
		action := ""
		limit := 30
		switch sel.ID {
		case "all":
		case "custom":
			actVal, cancelled, aerr := askInput("动作名筛选", "如 ocp.sync，留空查全部", "例如: ocp.sync，可留空", "", nil)
			if aerr != nil || cancelled {
				continue
			}
			limStr, cancelled, lerr := askInput("返回条数", "输入正整数", "例如: 50", "50", validatePositiveInt("返回条数"))
			if lerr != nil || cancelled {
				continue
			}
			action = actVal
			if n, perr := strconv.Atoi(limStr); perr == nil && n > 0 {
				limit = n
			}
		default:
			action = sel.ID
		}
		var logs []protocol.AuditLogEntry
		err = tui.RunWithSpinner(ctx, "正在查询审计日志", func(sctx context.Context) error {
			var lerr error
			logs, lerr = cli.ListAudit(sctx, action, limit)
			return lerr
		})
		if err != nil {
			notifyErrPrefix("查询审计日志失败", err)
		} else {
			sub := fmt.Sprintf("筛选 %s · 返回 %d 条", firstNonEmptyStr(action, "全部"), len(logs))
			_ = tui.ShowDetail("操作审计日志", sub, formatAuditLogsTable(logs))
		}
	}
}

func formatToolHealthTable(res []protocol.ToolCheckResult) string {
	rows := make([][]string, 0, len(res))
	for _, r := range res {
		st := "异常"
		if r.Healthy {
			st = "正常"
		}
		rows = append(rows, []string{r.ToolKind, r.VersionTag, st, r.Detail})
	}
	return tui.RenderTable([]string{"工具类型", "版本标签", "健康状态", "检查详情"}, rows, 0)
}

// runToolInteractiveMenu implements the interactive menu for `obx tool`.
func runToolInteractiveMenu(ctx context.Context, cli *client.Client) error {
	pop := tui.PushBreadcrumb("多版本工具管理")
	defer pop()

	lastID := ""
	for {
		tools, err := cli.ListTools(ctx)
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{ID: "action:check", Label: "▶ 检查全部工具与 JDK 健康度", Detail: "校验二进制文件与 JAVA_HOME 是否就绪", IsAction: true},
			{ID: "action:register", Label: "+ 注册新版本工具", Detail: "登记多版本 ob-loader-dumper 或 obclient 路径", IsAction: true},
		}
		for _, tv := range tools {
			defMark := "-"
			defTone := tui.ToneMuted
			if tv.IsDefault {
				defMark = "默认"
				defTone = tui.ToneSuccess
			}
			jh := firstNonEmptyStr(tv.JavaHome, "-")
			opts = append(opts, tui.Option{
				ID:          "tool:" + tv.ToolKind + ":" + tv.VersionTag,
				Label:       tv.ToolKind,
				Columns:     []string{tv.ToolKind, tv.VersionTag, defMark, tv.OBVersionRange, tv.InstallDir, jh},
				ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneInfo, defTone, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted},
			})
		}

		headers := []string{"工具类型", "版本标签", "默认", "OB范围", "安装目录", "JAVA_HOME"}
		sel, err := tui.Select(tui.SelectConfig{
			Title:        "多版本工具注册表",
			Subtitle:     fmt.Sprintf("已注册 %d 项工具", len(tools)),
			Headers:      headers,
			Options:      opts,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == tui.RefreshActionID {
			notifyInfo("已刷新工具列表")
			continue
		}
		lastID = sel.ID
		switch sel.ID {
		case "action:check":
			var res []protocol.ToolCheckResult
			cerr := tui.RunWithSpinner(ctx, "正在检查工具与 JDK 健康状态", func(sctx context.Context) error {
				var err error
				res, err = cli.CheckTools(sctx)
				return err
			})
			if cerr != nil {
				notifyErrPrefix("健康检查失败", cerr)
			} else {
				_ = tui.ShowDetail("工具健康检查结果", fmt.Sprintf("共检查 %d 项", len(res)), formatToolHealthTable(res))
			}
		case "action:register":
			saved, err := runToolFormPanel(ctx, cli, nil)
			if err != nil {
				notifyErrPrefix("注册工具失败", err)
			} else if saved {
				notifyOK("工具配置已保存")
			}
		default:
			var selected *protocol.ToolVersionInfo
			for i := range tools {
				if "tool:"+tools[i].ToolKind+":"+tools[i].VersionTag == sel.ID {
					tvCopy := tools[i]
					selected = &tvCopy
					break
				}
			}
			if selected == nil {
				continue
			}
			act, aerr := tui.SelectOne(fmt.Sprintf("工具操作 · %s (%s)", selected.ToolKind, selected.VersionTag),
				fmt.Sprintf("安装目录 %s · 适用 OB %s", selected.InstallDir, selected.OBVersionRange), []tui.Option{
					{ID: "edit", Label: "编辑工具配置", Detail: "修改安装目录、JAVA_HOME、适用 OB 版本区间或默认状态"},
					{ID: "set_default", Label: "设为默认版本", Detail: fmt.Sprintf("将该版本设为 %s 默认首选", selected.ToolKind)},
					{ID: "check", Label: "执行健康检查", Detail: "校验二进制文件与 JAVA_HOME 是否就绪"},
				}, false)
			if aerr != nil || act == nil {
				continue
			}
			switch act.ID {
			case "edit":
				saved, err := runToolFormPanel(ctx, cli, selected)
				if err != nil {
					notifyErrPrefix("更新工具失败", err)
				} else if saved {
					notifyOK("工具 %s (%s) 配置已更新", selected.ToolKind, selected.VersionTag)
				}
			case "set_default":
				selected.IsDefault = true
				if err := cli.RegisterTool(ctx, *selected); err != nil {
					notifyErrPrefix("设置默认版本失败", err)
				} else {
					notifyOK("已将 %s (%s) 设为默认版本", selected.ToolKind, selected.VersionTag)
				}
			case "check":
				var res []protocol.ToolCheckResult
				cerr := tui.RunWithSpinner(ctx, "正在检查工具与 JDK 健康状态", func(sctx context.Context) error {
					var err error
					res, err = cli.CheckTools(sctx)
					return err
				})
				if cerr != nil {
					notifyErrPrefix("健康检查失败", cerr)
				} else {
					_ = tui.ShowDetail("工具健康检查结果", fmt.Sprintf("共检查 %d 项", len(res)), formatToolHealthTable(res))
				}
			}
		}
	}
}

func runKeyRotateInteractive(ctx context.Context, cli *client.Client) (bool, error) {
	if !confirmTypedName("即将在线生成新 256-bit 主密钥并重加密 Vault 中全部密文凭证。", "rotate") {
		return false, nil
	}
	var resp *protocol.KeyRotateResp
	err := tui.RunWithSpinner(ctx, "正在轮换主密钥并重加密 Vault 密文", func(sctx context.Context) error {
		var rerr error
		resp, rerr = callWithVaultGuard(sctx, "在线轮换 Vault 主密钥", func(gctx context.Context) (*protocol.KeyRotateResp, error) {
			return cli.RotateKey(gctx)
		})
		return rerr
	})
	if err != nil {
		return false, err
	}
	notifyOK("%s", resp.Message)
	return true, nil
}

func printTenantsTable(list []protocol.TenantSummary) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "CLUSTER/TENANT\tMODE\tVERSION\tALIAS\tACCOUNTS\tID\tSTATUS\tMISSING SINCE\tREASON")
	for _, t := range list {
		var accs []string
		for _, a := range t.Accounts {
			accs = append(accs, fmt.Sprintf("%s(%s:%s)", a.Username, a.RoleType, a.CredentialStatus))
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", tenantref.Format(t.ClusterName, t.TenantName), t.CompatMode, t.OBVersion, t.Alias, strings.Join(accs, ", "), t.ID, t.Status, tenantMissingTime(t), t.MissingReason)
	}
	_ = w.Flush()
}

func printExecResp(resp *protocol.ExecResp) {
	if len(resp.Columns) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, strings.Join(resp.Columns, "\t"))
		for _, row := range resp.Rows {
			fmt.Fprintln(w, strings.Join(row, "\t"))
		}
		_ = w.Flush()
		fmt.Printf("(%d rows, %s)\n", len(resp.Rows), resp.Duration)
	} else {
		fmt.Printf("%s (%s)\n", resp.Message, resp.Duration)
	}
}

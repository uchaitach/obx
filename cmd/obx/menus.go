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

func printCLITip(cmd string) {
	fmt.Fprintf(os.Stderr, "\n\033[2m> 等效 CLI: %s\033[0m\n", cmd)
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
	for {
		opts := []tui.Option{
			{ID: "secret", Label: "凭据与 Vault 安全 (obx secret)", Detail: "管理预设密码、候选密码池与 Vault 门禁策略，在线轮换主密钥"},
			{ID: "tool", Label: "多版本工具管理 (obx tool)", Detail: "注册与健康检查 ob-loader-dumper / obclient"},
			{ID: "transfer_policy", Label: "导数与磁盘保护策略 (obx transfer-policy)", Detail: "在线热配默认导出根目录、非管理员隔离锁定、磁盘水位红线与单任务体积配额"},
			{ID: "guard", Label: "连接护栏与熔断管理 (obx guard)", Detail: "查看实时连接/导数占用与认证熔断清单、在线热调并发与超时护栏、手动解锁"},
			{ID: "filters", Label: "全局过滤与角色分类规则 (obx filter)", Detail: "管理系统用户与数据库过滤、账号角色分类和存量台账重算"},
			{ID: "audit", Label: "操作审计日志 (obx audit)", Detail: "按动作类型筛选查看安全审计记录"},
		}
		sel, err := tui.SelectOne("系统配置与审计", "选择模块进入（Esc/q 返回主菜单）", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "secret":
			if err := runSecretInteractiveMenu(ctx, cli, prof); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "tool":
			if err := runToolInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "transfer_policy":
			if err := runTransferPolicyMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "策略配置提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "guard":
			if err := runGuardInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "连接护栏提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "filters":
			if err := runGovernanceRulesMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "规则治理操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "audit":
			if err := runAuditInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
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

	for {
		clusters, err := cli.ListClusters(ctx)
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{ID: "action:add", Label: "[+ 手动注册集群]", Detail: "直连方式登记 OBProxy 地址与可选 sys 密码", IsAction: true},
			{ID: "action:ocp_sync", Label: "[+ 从 OCP 导入/同步集群]", Detail: "通过 OCP 4.x 接口发现并勾选同步集群", IsAction: true},
			{ID: "action:probe_sys", Label: "[+ 批量探测未纳管 sys 密码]", Detail: "内存候选密码池批量探活并纳管 sys 凭证", IsAction: true},
		}
		for _, c := range clusters {
			sysBadge := fmt.Sprintf("%s:未纳管", c.SysUser)
			if c.HasSysPwd {
				sysBadge = fmt.Sprintf("%s:OK", c.SysUser)
			}
			if c.SysROUser != "" {
				if c.HasSysROPwd {
					sysBadge += fmt.Sprintf(" | %s:OK", c.SysROUser)
				} else {
					sysBadge += fmt.Sprintf(" | %s:未纳管", c.SysROUser)
				}
			}
			ep := fmt.Sprintf("%s:%d", c.OBProxyHost, c.OBProxyPort)
			if c.OBProxyHost == "" {
				ep = "(未配置接入点)"
			}
			opts = append(opts, tui.Option{
				ID:    "cluster:" + c.ClusterName,
				Label: c.ClusterName,
				Columns: []string{
					c.ClusterName,
					"v" + c.OBVersion,
					ep,
					strconv.Itoa(c.TenantCount),
					sysBadge,
					c.SourceType,
				},
				SearchText: c.ClusterName + " " + c.OBVersion + " " + c.OBProxyHost + " " + c.SourceType,
			})
		}

		subtitle := fmt.Sprintf("已注册 %d 个集群 - 选择集群进行操作，或选择顶部新增入口（Esc 返回）", len(clusters))
		headers := []string{"集群名", "版本", "OBProxy 接入", "租户", "sys 凭证", "来源"}
		sel, err := tui.SelectTable("集群管理 (obx cluster)", subtitle, headers, opts, len(clusters) > 5)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch {
		case sel.ID == "action:add":
			saved, err := interactiveAddCluster(ctx, cli)
			if err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				pauseBeforeMenu()
			}
		case sel.ID == "action:ocp_sync":
			if err := interactivePickOCPAndSync(ctx, cli, false); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			} else if err == nil {
				pauseBeforeMenu()
			}
		case sel.ID == "action:probe_sys":
			printCLITip("obx cluster probe-sys")
			if err := interactiveProbeClusterSys(ctx, cli, nil, "root", ""); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "探测失败: %v\n", err)
			}
			pauseBeforeMenu()
		case strings.HasPrefix(sel.ID, "cluster:"):
			cname := strings.TrimPrefix(sel.ID, "cluster:")
			if err := runClusterDetailMenu(ctx, cli, prof, cname); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

func runClusterDetailMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterName string) error {
	for {
		clusters, err := cli.ListClusters(ctx)
		if err != nil {
			return err
		}
		var current *protocol.ClusterInfo
		for i := range clusters {
			if clusters[i].ClusterName == clusterName {
				current = &clusters[i]
				break
			}
		}
		if current == nil {
			return nil
		}

		sysState := fmt.Sprintf("%s:未纳管", current.SysUser)
		if current.HasSysPwd {
			sysState = fmt.Sprintf("%s:已纳管✓", current.SysUser)
		}
		if current.SysROUser != "" {
			if current.HasSysROPwd {
				sysState += fmt.Sprintf(" | 只读 %s:已纳管✓", current.SysROUser)
			} else {
				sysState += fmt.Sprintf(" | 只读 %s:未纳管", current.SysROUser)
			}
		}
		subtitle := fmt.Sprintf("版本: %s | 接入点: %s:%d | 来源: %s | 本地租户: %d (%d账号) | sys: %s",
			current.OBVersion, current.OBProxyHost, current.OBProxyPort, current.SourceType, current.TenantCount, current.AccountCount, sysState)

		opts := []tui.Option{
			{ID: "conn_sys", Label: "免密连接 sys 租户 (obclient)", Detail: "管理员专属直连 sys 租户"},
			{ID: "set_sys", Label: "配置/更新 sys 租户凭证", Detail: "登记 root@sys 或自定义只读账号（如 view@sys）"},
			{ID: "probe_sys", Label: "探活/探测该集群 sys 密码", Detail: "用内存候选密码池校验并纳管"},
			{ID: "set_ep", Label: "修改 OBProxy 接入地址", Detail: "覆盖 VIP / 域名与端口"},
			{ID: "scan_tenants", Label: "查看实时租户缺口与并发纳管", Detail: "比对远端租户与本地台账，选择缺口租户批量纳管"},
			{ID: "list_tenants", Label: "查看该集群下已纳管租户", Detail: fmt.Sprintf("当前本地已纳管 %d 个业务租户，可进入租户详情", current.TenantCount)},
			{ID: "baseline", Label: "集群参数基线巡检与修复", Detail: "对比集群参数与适用基线，检查漂移并按需修复"},
			{ID: "delete", Label: "下线/删除本地集群记录", Detail: "仅删跳板机本地台账与 Vault 密文，不动远端 OB"},
		}

		sel, err := tui.SelectOne(fmt.Sprintf("集群详情 — %s", clusterName), subtitle, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch sel.ID {
		case "conn_sys":
			if !current.HasSysPwd && !current.HasSysROPwd {
				fmt.Fprintf(os.Stderr, "集群 %s 尚未纳管任何 sys 凭证，请先选择「配置/更新 sys 租户凭证」。\n", clusterName)
				pauseBeforeMenu()
				continue
			}
			printCLITip(fmt.Sprintf("obx conn %s/sys", clusterName))
			if err := doConnectInteractive(ctx, cli, prof, clusterName+"/sys", ""); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "连接结束: %v\n", err)
				pauseBeforeMenu()
			}
		case "set_sys":
			saved, err := interactiveSetClusterSys(ctx, cli, clusterName, current.SysUser)
			if err != nil {
				fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				pauseBeforeMenu()
			}
		case "probe_sys":
			printCLITip(fmt.Sprintf("obx cluster probe-sys --clusters %s", clusterName))
			if err := interactiveProbeClusterSys(ctx, cli, []string{clusterName}, current.SysUser, current.SysROUser); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "探测失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "set_ep":
			saved, err := interactiveSetClusterEndpoint(ctx, cli, clusterName, current.OBProxyHost, current.OBProxyPort)
			if err != nil {
				fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				pauseBeforeMenu()
			}
		case "scan_tenants":
			if err := runLayer2ClusterTenantGapMenu(ctx, cli, prof, clusterName); err != nil {
				fmt.Fprintf(os.Stderr, "租户纳管提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "list_tenants":
			if err := runTenantLedgerMenu(ctx, cli, prof, clusterName); err != nil {
				fmt.Fprintf(os.Stderr, "查询失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "baseline":
			if err := runSingleBaselineDiffFlow(ctx, cli, prof, "cluster", clusterName, "", ""); err != nil {
				fmt.Fprintf(os.Stderr, "集群巡检失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "delete":
			warn := fmt.Sprintf("即将从本地台账下线集群 %q（将连带清理 %d 个本地纳管租户、%d 个账号密文）。",
				clusterName, current.TenantCount, current.AccountCount)
			if confirmTypedName(warn, clusterName) {
				resp, err := callWithVaultGuard(ctx, "从本地下线集群 "+clusterName, func(gctx context.Context) (*protocol.ClusterDeleteResp, error) {
					return cli.DeleteCluster(gctx, clusterName, true)
				})
				if err != nil {
					fmt.Fprintf(os.Stderr, "删除失败: %v\n", err)
					pauseBeforeMenu()
				} else {
					fmt.Printf("✓ 已从本地下线集群 %s（连带清理本地租户 %d 个、账号 %d 个）\n",
						resp.ClusterName, resp.DeletedTenants, resp.DeletedAccounts)
					if current.TenantCount > 0 {
						printCLITip(fmt.Sprintf("obx cluster delete %s --force --yes", clusterName))
					} else {
						printCLITip(fmt.Sprintf("obx cluster delete %s --yes", clusterName))
					}
					pauseBeforeMenu()
					return nil // return to cluster list after deletion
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
	notice := ""
	for {
		opts := []tui.Option{
			{ID: "host", Label: "OBProxy VIP / 域名: " + firstNonEmptyStr(host, "<必填>"), Detail: "新的 OBProxy 接入地址"},
			{ID: "port", Label: fmt.Sprintf("OBProxy SQL 端口: %d", port), Detail: "默认 2883"},
			{ID: "save", Label: "[✓ 确认保存接入地址]", Detail: fmt.Sprintf("将更新为 %s:%d", firstNonEmptyStr(host, "?"), port), IsAction: true},
		}
		sub := "选择要修改的字段（Esc 取消返回）"
		if notice != "" {
			sub = "[!] " + notice + "\n" + sub
		}
		sel, err := tui.SelectOne("修改 OBProxy 接入地址 — "+clusterName, sub, opts, false)
		if err != nil || sel == nil {
			return false, err
		}
		notice = ""
		switch sel.ID {
		case "host":
			v, cancelled, err := askInput("输入 OBProxy VIP / 域名", "", "例如: 10.0.0.10 或 obproxy.example.com", host, validateNonEmpty("OBProxy 地址"))
			if err != nil {
				return false, err
			}
			if !cancelled {
				host = v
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
			}
		case "save":
			if strings.TrimSpace(host) == "" {
				notice = "OBProxy 地址不能为空"
				continue
			}
			if err := cli.SetClusterEndpoint(ctx, protocol.ClusterEndpointReq{
				ClusterName: clusterName, OBProxyHost: host, OBProxyPort: port,
			}); err != nil {
				return false, err
			}
			fmt.Printf("✓ 集群 %s 接入地址已更新为 %s:%d\n", clusterName, host, port)
			printCLITip(fmt.Sprintf("obx cluster set-endpoint %s --host %s --port %d", clusterName, host, port))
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
	notice := ""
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
			{ID: "sys_pwd", Label: "sys 管理员密码: " + pwdState, Detail: "加密存入 Vault，可留空稍后通过 set-sys 补录"},
			{ID: "save", Label: "[✓ 确认注册集群]", Detail: "提交并写入本地元库", IsAction: true},
		}
		sub := "点选字段逐项填写或修改（Esc 放弃返回）"
		if notice != "" {
			sub = "[!] " + notice + "\n" + sub
		}
		sel, err := tui.SelectOne("手动注册 OceanBase 集群", sub, opts, false)
		if err != nil || sel == nil {
			req.SysPassword = ""
			return false, err
		}
		notice = ""
		switch sel.ID {
		case "name":
			v, cancelled, err := askInput("输入集群名称", "跳板机本地唯一标识", "例如: ob_prod_pay", req.ClusterName, validateNonEmpty("集群名称"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.ClusterName = v
			}
		case "host":
			v, cancelled, err := askInput("输入 OBProxy VIP / 地址", "", "例如: 10.0.0.10", req.OBProxyHost, validateNonEmpty("OBProxy 地址"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.OBProxyHost = v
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
			}
		case "version":
			v, cancelled, err := askInput("输入 OB 版本", "用于导数工具路由与特性判断", "例如: 4.3.5.0", req.OBVersion, validateNonEmpty("OB 版本"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.OBVersion = v
			}
		case "sys_user":
			v, cancelled, err := askInput("输入 sys 租户管理员用户名", "默认 root", "例如: root", req.SysUser, validateNonEmpty("sys 用户名"))
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.SysUser = v
			}
		case "sys_pwd":
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s@sys 密码", req.SysUser), "可留空回车稍后补录；按 Esc 保留当前设置")
			if err != nil {
				req.SysPassword = ""
				return false, err
			}
			if !cancelled {
				req.SysPassword = p
			}
		case "save":
			if strings.TrimSpace(req.ClusterName) == "" {
				notice = "请先填写集群名称"
				continue
			}
			if strings.TrimSpace(req.OBProxyHost) == "" {
				notice = "请先填写 OBProxy 地址"
				continue
			}
			err = execWithVaultGuard(ctx, "保存集群 "+req.ClusterName+" 接入信息", func(gctx context.Context) error {
				return cli.UpsertCluster(gctx, req)
			})
			req.SysPassword = ""
			if err != nil {
				return false, err
			}
			fmt.Printf("✓ 集群 %s (%s:%d) 注册成功\n", req.ClusterName, req.OBProxyHost, req.OBProxyPort)
			printCLITip(fmt.Sprintf("obx cluster add --name %s --host %s --port %d --version %s", req.ClusterName, req.OBProxyHost, req.OBProxyPort, req.OBVersion))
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
	notice := ""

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
			{ID: "verify", Label: "保存前连库校验: " + verifyLabel, Detail: "按 Enter 原地切换 是 / 否"},
			{ID: "save", Label: "[✓ 确认保存 sys 凭证]", Detail: "写入本地 Vault 密文", IsAction: true},
		}
		sub := "可仅更新管理员或只读账号（Esc 放弃返回）"
		if notice != "" {
			sub = "[!] " + notice + "\n" + sub
		}
		sel, err := tui.SelectOne("配置 sys 租户凭证 — "+clusterName, sub, opts, false)
		if err != nil || sel == nil {
			sysPwd, roPwd = "", ""
			return false, err
		}
		notice = ""
		switch sel.ID {
		case "sys_user":
			v, cancelled, err := askInput("输入 sys 管理员用户名", "", "例如: root", sysUser, validateNonEmpty("sys 管理员用户名"))
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				sysUser = v
			}
		case "sys_pwd":
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s@%s 密码", sysUser, tenantref.Format(clusterName, "sys")), "直接回车清空（跳过更新），按 Esc 取消")
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				sysPwd = p
			}
		case "ro_user":
			v, cancelled, err := askInput("输入 sys 自定义只读账号名", "可选（如 view），清空回车表示跳过", "例如: view", roUser, nil)
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				roUser = v
			}
		case "ro_pwd":
			if strings.TrimSpace(roUser) == "" {
				notice = "请先填写 sys 只读账号名"
				continue
			}
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s@%s 密码", roUser, tenantref.Format(clusterName, "sys")), "直接回车清空（跳过更新），按 Esc 取消")
			if err != nil {
				sysPwd, roPwd = "", ""
				return false, err
			}
			if !cancelled {
				roPwd = p
			}
		case "verify":
			verifyConn = !verifyConn
		case "save":
			if sysPwd == "" && (strings.TrimSpace(roUser) == "" || roPwd == "") {
				notice = "请至少输入管理员密码或完整的只读账号凭证"
				continue
			}
			skipVerify := !verifyConn
			updated := 0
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
				fmt.Printf("✓ 已纳管 %s/sys 管理员账号 %s\n", clusterName, sysUser)
				updated++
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
				fmt.Printf("✓ 已纳管 %s/sys 只读账号 %s\n", clusterName, roUser)
				updated++
			}
			if updated > 0 {
				printCLITip(fmt.Sprintf("obx cluster set-sys %s", clusterName))
			}
			return true, nil
		}
	}
}

// runTenantInteractiveMenu implements the resource-list-first interactive menu for `obx tenant`.
func runTenantInteractiveMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	return runTenantLedgerMenu(ctx, cli, prof, "")
}

func runTenantLedgerMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterName string) error {
	title := "租户台账管理 (obx tenant)"
	if clusterName != "" {
		title = "已纳管租户 — " + clusterName
	}
	for {
		tenants, err := cli.ListTenants(ctx)
		if err != nil {
			return err
		}
		if clusterName != "" {
			tenants = slices.DeleteFunc(tenants, func(t protocol.TenantSummary) bool {
				return t.ClusterName != clusterName
			})
		}
		var opts []tui.Option
		if clusterName == "" && prof.Role == auth.RoleAdmin {
			opts = append(opts,
				tui.Option{ID: "action:scan", Label: "[+ 查看实时租户缺口与并发纳管]", Detail: "选择集群比对远端租户，批量纳管或单租户补录", IsAction: true},
				tui.Option{ID: "action:add_acc", Label: "[+ 手动登记租户/账号凭证]", Detail: "按需补录租户及账号密码 (onboard add-account)", IsAction: true},
			)
		}
		for i, t := range tenants {
			nameCol := tenantref.Format(t.ClusterName, t.TenantName)
			if t.IsSystem {
				nameCol = "系统租户 " + nameCol
			}
			var accParts []string
			for _, a := range t.Accounts {
				mark := "已纳管"
				if a.CredentialStatus != "managed" {
					mark = "未纳管"
				}
				accParts = append(accParts, fmt.Sprintf("%s(%s:%s)", a.Username, a.RoleType, mark))
			}
			accSummary := strings.Join(accParts, ", ")
			if accSummary == "" {
				accSummary = "无可用账号"
			}
			alias := t.Alias
			if alias == "" {
				alias = "-"
			}
			opts = append(opts, tui.Option{
				ID:    fmt.Sprintf("idx:%d", i),
				Label: nameCol,
				Columns: []string{
					nameCol,
					t.CompatMode,
					tenantStatusLabel(t.Status),
					"v" + t.OBVersion,
					alias,
					accSummary,
				},
				SearchText: tenantref.Legacy(t.ClusterName, t.TenantName) + " " + t.Alias + " " + t.CompatMode + " " + t.Tags,
			})
		}
		if len(opts) == 0 {
			if clusterName == "" {
				fmt.Println("当前没有可访问的已纳管租户。")
			} else {
				fmt.Printf("集群 %s 当前没有可访问的已纳管租户。\n", clusterName)
				pauseBeforeMenu()
			}
			return nil
		}

		subtitle := fmt.Sprintf("可见 %d 个租户（当前身份: %s / %s）- 输入关键字过滤，Enter 查看操作，Esc 返回", len(tenants), prof.OSUser, prof.Role)
		headers := []string{"租户#集群", "模式", "状态", "版本", "别名", "可用账号"}
		sel, err := tui.SelectTable(title, subtitle, headers, opts, true)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch {
		case sel.ID == "action:scan":
			if err := runLayer2PickClusterMenu(ctx, cli, prof); err != nil {
				fmt.Fprintf(os.Stderr, "租户纳管提示: %v\n", err)
				pauseBeforeMenu()
			}
		case sel.ID == "action:add_acc":
			saved, err := interactiveAddAccount(ctx, cli, "", "")
			if err != nil {
				fmt.Fprintf(os.Stderr, "登记失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				pauseBeforeMenu()
			}
		case strings.HasPrefix(sel.ID, "idx:"):
			idx, _ := strconv.Atoi(strings.TrimPrefix(sel.ID, "idx:"))
			if idx >= 0 && idx < len(tenants) {
				if err := runTenantDetailMenu(ctx, cli, prof, tenants[idx]); err != nil {
					fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
					pauseBeforeMenu()
				}
			}
		}
	}
}

func runTenantDetailMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, t protocol.TenantSummary) error {
	targetKey := tenantref.Format(t.ClusterName, t.TenantName)
	targetArg := tenantref.ShellArg(t.ClusterName, t.TenantName)
	for {
		subtitle := fmt.Sprintf("模式: %s | OB版本: %s | 别名: %s | 可用账号: %d", t.CompatMode, t.OBVersion, t.Alias, len(t.Accounts))
		opts := []tui.Option{
			{ID: "connect", Label: "免密连接租户 (obclient)", Detail: "拉起交互式 SQL 终端"},
			{ID: "exec", Label: "执行单条 SQL (obx exec)", Detail: "快速查询并格式化输出结果"},
			{ID: "accounts", Label: "查看账号明细", Detail: "查看已纳管账号角色与凭证状态"},
		}
		if prof.Role == auth.RoleAdmin {
			opts = append(opts, tui.Option{ID: "reveal", Label: "解密单账号密码 (30s 阅后即焚)", Detail: "管理员专属单账号解密并写审计"})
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

		sel, err := tui.SelectOne(fmt.Sprintf("租户操作 — %s", targetKey), subtitle, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch sel.ID {
		case "connect":
			printCLITip("obx conn " + targetArg)
			if err := doConnectInteractive(ctx, cli, prof, targetKey, ""); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "连接结束: %v\n", err)
				pauseBeforeMenu()
			}
		case "exec":
			dbName, cancelled, derr := askInput("默认数据库", "可选，直接回车跳过", "可回车留空", "", nil)
			if derr != nil {
				fmt.Fprintf(os.Stderr, "输入失败: %v\n", derr)
				pauseBeforeMenu()
				continue
			}
			if cancelled {
				continue
			}
			sqlText, cancelled, serr := askInput("输入要执行的 SQL 语句", "Esc 返回上一级菜单", "例如: SELECT 1", "SELECT 1", validateNonEmpty("SQL 语句"))
			if serr != nil {
				fmt.Fprintf(os.Stderr, "输入失败: %v\n", serr)
				pauseBeforeMenu()
				continue
			}
			if cancelled {
				continue
			}
			accUser := ""
			if acc, aerr := tui.PickAccountInteractive(t, prof.AllowedAccountRoles); aerr == nil && acc != nil {
				accUser = acc.Username
			}
			resp, err := cli.ExecSQL(ctx, protocol.ExecReq{
				ClusterName: t.ClusterName, TenantName: t.TenantName,
				AccountTarget: accUser, Database: dbName, SQL: sqlText,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "执行失败: %v\n", err)
			} else {
				printExecResp(resp)
				printCLITip(fmt.Sprintf("obx exec %s -e %q", targetArg, sqlText))
			}
			pauseBeforeMenu()
		case "accounts":
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "USERNAME\tROLE\tSTATUS\tDEFAULT\tLAST_VERIFIED")
			for _, a := range t.Accounts {
				lv := "-"
				if a.LastVerifiedAt != nil {
					lv = formatLocalTime(*a.LastVerifiedAt, "2006-01-02 15:04:05")
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", a.Username, a.RoleType, a.CredentialStatus, a.IsDefault, lv)
			}
			_ = w.Flush()
			pauseBeforeMenu()
		case "reveal":
			if err := doRevealForTenant(ctx, cli, prof, t); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "解密失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "baseline":
			if err := runSingleBaselineDiffFlow(ctx, cli, prof, "tenant", t.ClusterName, t.TenantName, ""); err != nil {
				fmt.Fprintf(os.Stderr, "租户巡检失败: %v\n", err)
				pauseBeforeMenu()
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
			resp, rerr := cli.RescanTenant(ctx, protocol.RescanTenantReq{
				ClusterName: t.ClusterName, TenantName: t.TenantName, UseSavedReadonlyPool: useSavedRO, TryUsernameAsBizPwd: tryBiz,
			})
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "重扫失败: %v\n", rerr)
			} else {
				fmt.Println("✓ " + resp.Message)
			}
			pauseBeforeMenu()
		case "fix_role":
			if len(t.Accounts) == 0 {
				fmt.Println("当前租户下暂无账号。")
				pauseBeforeMenu()
				continue
			}
			var aOpts []tui.Option
			for _, a := range t.Accounts {
				aOpts = append(aOpts, tui.Option{ID: a.Username, Label: a.Username, Detail: fmt.Sprintf("%s (%s)", a.RoleType, a.CredentialStatus)})
			}
			pickedAcc, perr := tui.SelectOne("选择要修改角色归属的账号", "", aOpts, false)
			if perr != nil || pickedAcc == nil {
				continue
			}
			roleOpt, rerr := tui.SelectOne("选择准确的角色归属", "", []tui.Option{
				{ID: "biz", Label: "biz (业务读写)"},
				{ID: "readonly", Label: "readonly (只读)"},
				{ID: "admin", Label: "admin (管理员)"},
				{ID: "sync", Label: "sync (同步)"},
				{ID: "monitor", Label: "monitor (监控)"},
				{ID: "archive", Label: "archive (归档)"},
			}, false)
			if rerr != nil || roleOpt == nil {
				continue
			}
			isDef, cancelled, cerr := askConfirm("是否同时设为该角色默认连接账号?", fmt.Sprintf("账号 %s 将作为 %s 角色默认账号", pickedAcc.ID, roleOpt.ID), false)
			if cerr != nil || cancelled {
				continue
			}
			if err := cli.UpdateAccountMeta(ctx, protocol.UpdateAccountMetaReq{
				ClusterName: t.ClusterName, TenantName: t.TenantName, Username: pickedAcc.ID, RoleType: roleOpt.ID, IsDefault: &isDef,
			}); err != nil {
				fmt.Fprintf(os.Stderr, "修改失败: %v\n", err)
			} else {
				fmt.Printf("✓ 已更新 %s 为 %s\n", pickedAcc.ID, roleOpt.ID)
			}
			pauseBeforeMenu()
		case "add_acc":
			saved, err := interactiveAddAccount(ctx, cli, t.ClusterName, t.TenantName)
			if err != nil {
				fmt.Fprintf(os.Stderr, "登记失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				if all, lerr := cli.ListTenants(ctx); lerr == nil {
					for _, nt := range all {
						if nt.ClusterName == t.ClusterName && nt.TenantName == t.TenantName {
							t = nt
							break
						}
					}
				}
				pauseBeforeMenu()
			}
		case "delete":
			warn := fmt.Sprintf("即将从本地台账下线租户 %q（连带清理 %d 个本地账号密文）。", targetKey, len(t.Accounts))
			if confirmTypedName(warn, t.TenantName) {
				resp, err := callWithVaultGuard(ctx, "从本地下线租户 "+targetKey, func(gctx context.Context) (*protocol.TenantDeleteResp, error) {
					return cli.DeleteTenant(gctx, t.ClusterName, t.TenantName)
				})
				if err != nil {
					fmt.Fprintf(os.Stderr, "删除失败: %v\n", err)
					pauseBeforeMenu()
				} else {
					fmt.Printf("✓ 已从本地下线租户 %s（清理账号 %d 个）\n", tenantref.Format(resp.ClusterName, resp.TenantName), resp.DeletedAccounts)
					printCLITip(fmt.Sprintf("obx tenant delete %s --yes", targetArg))
					pauseBeforeMenu()
					return nil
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

	for {
		sources, err := cli.ListOCPSources(ctx)
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{
				ID:       "action:add",
				Label:    "[+ 添加 OCP 4.x 数据源]",
				Detail:   "配置 AK/SK 或 Basic 凭证，校验连通并同步集群",
				IsAction: true,
			},
		}
		for _, s := range sources {
			ls := "尚未同步"
			if s.LastSyncAt != nil {
				ls = formatLocalTime(*s.LastSyncAt, "2006-01-02 15:04")
			}
			opts = append(opts, tui.Option{
				ID:      "ocp:" + s.Name,
				Label:   s.Name,
				Columns: []string{s.Name, s.Endpoint, s.AuthType + ":" + s.AKOrUser, formatOCPAdminSummary(s), ls},
			})
		}

		subtitle := fmt.Sprintf("已配置 %d 个 OCP 数据源 - 选择进行操作或新增（Esc 返回）", len(sources))
		headers := []string{"数据源名", "OCP 地址", "查询凭证", "管理凭证", "最近同步"}
		sel, err := tui.SelectTable("OCP 4.x 平台接入管理 (obx ocp)", subtitle, headers, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		if sel.ID == "action:add" {
			if err := interactiveOCPSetupAndSync(ctx, cli); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			} else if err == nil {
				pauseBeforeMenu()
			}
			continue
		}
		ocpName := strings.TrimPrefix(sel.ID, "ocp:")
		if err := runOCPDetailMenu(ctx, cli, ocpName); err != nil {
			fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
			pauseBeforeMenu()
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
	for {
		src, err := findOCPSourceByName(ctx, cli, name)
		if err != nil {
			return err
		}
		adminLabel := "未配置 (禁止建租户)"
		if src.AdminConfigured {
			adminLabel = fmt.Sprintf("%s(%s)", src.AdminAuthType, src.AdminAKOrUser)
		}
		subtitle := fmt.Sprintf("地址: %s | 查询: %s(%s) | 管理: %s", src.Endpoint, src.AuthType, src.AKOrUser, adminLabel)
		opts := []tui.Option{
			{ID: "sync", Label: "发现并勾选同步集群", Detail: "保留本地手工修改过的 OBProxy 地址"},
			{ID: "sync_overwrite", Label: "同步集群并刷新接入地址", Detail: "用 OCP 最新 OBProxy 地址覆盖本地接入点 (--overwrite-endpoint)"},
			{ID: "edit", Label: "编辑数据源配置", Detail: "修改连接地址/TLS、查询凭证或配置/清空管理（建租户）凭证"},
			{ID: "test", Label: "测试连通性并预览 OCP 集群列表", Detail: "分别校验查询凭证与管理凭证连通性（仅测试不写库）"},
			{ID: "delete", Label: "删除本地 OCP 数据源配置", Detail: "仅删 OCP 连接配置，已同步的本地集群会保留"},
		}
		sel, err := tui.SelectOne(fmt.Sprintf("OCP 数据源 — %s", src.Name), subtitle, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch sel.ID {
		case "sync":
			printCLITip("obx ocp sync " + src.Name)
			if err := interactiveSyncOCPClusters(ctx, cli, src.Name, false); err != nil {
				fmt.Fprintf(os.Stderr, "同步失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "sync_overwrite":
			printCLITip("obx ocp sync " + src.Name + " --overwrite-endpoint")
			if err := interactiveSyncOCPClusters(ctx, cli, src.Name, true); err != nil {
				fmt.Fprintf(os.Stderr, "同步失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "edit":
			if err := runOCPEditMenuByName(ctx, cli, src.Name); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "编辑失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "test":
			printCLITip("obx ocp test " + src.Name)
			resp, terr := cli.TestOCPSource(ctx, src.Name)
			if terr != nil {
				fmt.Fprintf(os.Stderr, "OCP 连通性测试请求失败: %v\n", terr)
			} else {
				printOCPTestReport(resp)
			}
			pauseBeforeMenu()
		case "delete":
			if confirmTypedName(fmt.Sprintf("即将删除本地 OCP 数据源 %q（已同步的本地集群与租户不受影响）。", src.Name), src.Name) {
				if err := execWithVaultGuard(ctx, "删除本地 OCP 数据源 "+src.Name, func(gctx context.Context) error {
					return cli.DeleteOCPSource(gctx, src.Name)
				}); err != nil {
					fmt.Fprintf(os.Stderr, "删除失败: %v\n", err)
					pauseBeforeMenu()
				} else {
					fmt.Printf("✓ OCP 数据源 %s 已删除\n", src.Name)
					printCLITip("obx ocp delete " + src.Name)
					pauseBeforeMenu()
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
		subtitle := fmt.Sprintf("地址: %s (TLS跳过:%t) | 查询: %s:%s | 管理: %s",
			src.Endpoint, src.InsecureTLS, src.AuthType, src.AKOrUser, adminLabel)
		opts := []tui.Option{
			{ID: "conn", Label: "修改连接地址与 TLS 设置", Detail: fmt.Sprintf("当前: %s (insecure_tls=%t)", src.Endpoint, src.InsecureTLS)},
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
			ep, cancelled, ierr := askInput("输入 OCP 访问地址", "例如 http://10.0.0.10:8080", "必填，Esc 取消", src.Endpoint, validateNonEmpty("OCP 访问地址"))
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
			printCLITip(fmt.Sprintf("obx ocp edit %s --endpoint %s --insecure-tls=%t", src.Name, ep, insec))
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
			printCLITip(fmt.Sprintf("obx ocp edit %s --auth-type %s --ak-or-user %s", src.Name, authType, ak))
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
			printCLITip(fmt.Sprintf("obx ocp edit %s --admin-auth-type %s --admin-ak-or-user %s", src.Name, authType, ak))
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
			printCLITip("obx ocp edit " + src.Name + " --clear-admin")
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
		sub = "建租户需目标集群 CLUSTER_MANAGER（或新建租户）权限；仅 TENANT_MANAGER + VIEWER 通常会报 403（Esc 取消）"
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
	ak, cancelled, err = askInput(akTitle, "", "必填，Esc 取消", defaultAK, validateNonEmpty("账号/AK"))
	if err != nil || cancelled {
		return "", "", "", cancelled, err
	}

	identityUnchanged := allowKeepSecret && defaultAK != "" && authType == defaultAuth && ak == defaultAK
	skHint := "必填，Esc 取消"
	if identityUnchanged {
		skHint = "直接回车沿用原密文；按 Esc 取消"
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
		raw, cancelled, perr := askPassword("输入管理员候选密码", "多个用逗号分隔，可回车跳过；按 Esc 取消")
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
	printCLITip(fmt.Sprintf("obx onboard scan --cluster %s -o %s", clusterName, outFile))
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
	aRaw, cancelled, err := askPassword("输入管理员候选密码池", "多个用逗号分隔，仅存内存，回车跳过，Esc 取消")
	if err != nil || cancelled {
		return err
	}
	rRaw, cancelled, err := askPassword("输入只读候选密码池", "多个用逗号分隔，回车跳过，Esc 取消")
	if err != nil || cancelled {
		return err
	}
	bRaw, cancelled, err := askPassword("输入业务候选密码池", "多个用逗号分隔，回车跳过，Esc 取消")
	if err != nil || cancelled {
		return err
	}
	skipVerify, cancelled, err := askConfirm("无匹配密码时是否记为 unmanaged（跳过失败）?", "", false)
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
	fmt.Printf("✓ 纳管完成: managed=%d, unmanaged=%d, failed=%d\n", resp.ManagedCount, resp.UnmanagedCount, resp.FailedCount)
	if resp.FailedPlanYAML != "" {
		_ = os.WriteFile("failed_plan.yaml", []byte(resp.FailedPlanYAML), 0o600)
		fmt.Println("失败条目已导出至 failed_plan.yaml（不含明文密码），补齐后可直接重跑 apply。")
	}
	printCLITip("obx onboard apply -f " + planFile)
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
	notice := ""
	for {
		pwdState := "留空将标记为 unmanaged"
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
			tui.Option{ID: "role", Label: "账号角色类型: " + req.RoleType, Detail: "支持 biz / readonly / admin / sync / monitor / archive"},
			tui.Option{ID: "user", Label: "数据库用户名: " + firstNonEmptyStr(req.Username, "<必填>"), Detail: "填写库内实际用户名"},
			tui.Option{ID: "pwd", Label: "账号密码: " + pwdState, Detail: "留空仅纳管账号元数据，不存密码"},
			tui.Option{ID: "is_default", Label: "设为该角色默认连接账号: " + defLabel, Detail: "按 Enter 原地切换 是 / 否"},
		)
		if req.Password != "" {
			opts = append(opts, tui.Option{ID: "verify", Label: "保存前连库校验密码: " + verifyLabel, Detail: "按 Enter 原地切换 是 / 否"})
		}
		opts = append(opts, tui.Option{ID: "save", Label: "[✓ 确认登记账号]", Detail: fmt.Sprintf("目标: %s", tenantref.Format(clusterName, firstNonEmptyStr(req.TenantName, "?"))), IsAction: true})

		sub := fmt.Sprintf("目标集群: %s（点选字段修改，Esc 放弃返回）", clusterName)
		if tenantName != "" {
			sub = fmt.Sprintf("目标租户: %s（点选字段修改，Esc 放弃返回）", tenantref.Format(clusterName, tenantName))
		}
		if notice != "" {
			sub = "[!] " + notice + "\n" + sub
		}
		sel, err := tui.SelectOne("手工登记 / 更新租户账号", sub, opts, false)
		if err != nil || sel == nil {
			req.Password = ""
			return false, err
		}
		notice = ""
		switch sel.ID {
		case "tenant":
			v, cancelled, err := askInput("输入租户名称", "", "例如: t_pay", req.TenantName, validateNonEmpty("租户名称"))
			if err != nil {
				req.Password = ""
				return false, err
			}
			if !cancelled {
				req.TenantName = v
			}
		case "mode":
			mOpt, err := tui.SelectOne("选择租户兼容模式", "", []tui.Option{
				{ID: "mysql", Label: "mysql (MySQL 兼容模式)"},
				{ID: "oracle", Label: "oracle (Oracle 兼容模式)"},
			}, false)
			if err != nil {
				req.Password = ""
				return false, err
			}
			if mOpt != nil {
				req.CompatMode = mOpt.ID
			}
		case "role":
			roleOpt, err := tui.SelectOne("选择账号角色类型", "", []tui.Option{
				{ID: "biz", Label: "biz (业务读写账号)"},
				{ID: "readonly", Label: "readonly (只读查询账号)"},
				{ID: "admin", Label: "admin (租户管理员账号)"},
				{ID: "sync", Label: "sync (数据同步账号)"},
				{ID: "monitor", Label: "monitor (监控只读账号)"},
				{ID: "archive", Label: "archive (归档运维账号)"},
			}, false)
			if err != nil {
				req.Password = ""
				return false, err
			}
			if roleOpt != nil {
				req.RoleType = roleOpt.ID
			}
		case "user":
			v, cancelled, err := askInput("输入数据库用户名", "", "例如: app_rw", req.Username, validateNonEmpty("数据库用户名"))
			if err != nil {
				req.Password = ""
				return false, err
			}
			if !cancelled {
				req.Username = v
			}
		case "pwd":
			targetT := firstNonEmptyStr(req.TenantName, "<待填租户>")
			targetU := firstNonEmptyStr(req.Username, "<待填用户>")
			p, cancelled, err := askPassword(fmt.Sprintf("输入 %s 用户 %s 密码", tenantref.Format(clusterName, targetT), targetU), "直接回车清空（标记为 unmanaged），按 Esc 取消")
			if err != nil {
				req.Password = ""
				return false, err
			}
			if !cancelled {
				req.Password = p
			}
		case "is_default":
			req.IsDefault = !req.IsDefault
		case "verify":
			req.SkipVerify = !req.SkipVerify
		case "save":
			if strings.TrimSpace(req.TenantName) == "" {
				notice = "请先填写租户名称"
				continue
			}
			if strings.TrimSpace(req.Username) == "" {
				notice = "请先填写数据库用户名"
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
			fmt.Printf("✓ 账号 %s (%s) 已登记至 %s\n", savedUser, req.RoleType, tenantref.Format(clusterName, savedTenant))
			printCLITip(fmt.Sprintf("obx onboard add-account %s --role %s -u %s", tenantref.ShellArg(clusterName, savedTenant), req.RoleType, savedUser))
			return true, nil
		}
	}
}

// runSecretInteractiveMenu implements the interactive menu for `obx secret`.
func runSecretInteractiveMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: 敏感凭据管理仅限 admin 角色")
	}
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
			{ID: "presets", Label: "预设密码管理 (vault_preset)", Detail: "查看、新增、更新或删除供 YAML 引用的加密预设密码"},
			{ID: "pools", Label: "Vault 候选密码池管理 (obx onboard pool)", Detail: poolDetail},
			{ID: "policy", Label: "Vault 密码与门禁策略 (obx secret policy)", Detail: "在线启用、关闭或修改 Vault 密码，配置操作门禁"},
			{ID: "key_rotate", Label: "在线轮换主密钥 (obx key rotate)", Detail: "原子重加密全部 Vault 凭证并替换 master.key"},
		}
		sel, err := tui.SelectOne("凭据与 Vault 安全 (obx secret)", "管理员专属 Vault 凭据中心（Esc 返回）", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "pools":
			if err := runProbePoolManagerMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "密码池操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "presets":
			if err := runPresetInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "policy":
			if err := runVaultPolicyMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "策略配置提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "key_rotate":
			rotated, err := runKeyRotateInteractive(ctx, cli)
			if err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "密钥轮换失败: %v\n", err)
				pauseBeforeMenu()
			} else if rotated {
				pauseBeforeMenu()
			}
		}
	}
}

func formatPresetRoleDisplay(roleKey string) string {
	switch strings.ToLower(strings.TrimSpace(roleKey)) {
	case "admin":
		return "admin (租户管理员)"
	case "readonly":
		return "readonly (只读)"
	case "sync":
		return "sync (同步)"
	case "monitor":
		return "monitor (监控)"
	case "archive":
		return "archive (归档)"
	default:
		return "通用(全部角色)"
	}
}

func promptPresetRoleChoice(defaultRole string) (string, bool, error) {
	opts := []tui.Option{
		{ID: "admin", Label: "admin (租户管理员 root / SYS)", Detail: "仅在新建租户选择管理员密码与 admin 模板时展示"},
		{ID: "readonly", Label: "readonly (标准只读账号)", Detail: "仅在 readonly 角色模板绑定时展示"},
		{ID: "sync", Label: "sync (数据同步账号)", Detail: "仅在 sync 角色模板绑定时展示"},
		{ID: "monitor", Label: "monitor (监控采集账号)", Detail: "仅在 monitor 角色模板绑定时展示"},
		{ID: "archive", Label: "archive (归档清理账号)", Detail: "仅在 archive 角色模板绑定时展示"},
		{ID: "", Label: "通用 (不限角色)", Detail: "供所有角色模板与管理员共用"},
	}
	sel, err := tui.SelectOneDefault("选择该预存密码的归属角色", "按角色隔离可避免新建租户或绑定模板时误选其他运维账号密码（Esc 取消）", opts, false, defaultRole)
	if err != nil || sel == nil {
		return "", true, err
	}
	return sel.ID, false, nil
}

func runPresetInteractiveMenu(ctx context.Context, cli *client.Client) error {
	for {
		list, err := cli.ListPresets(ctx)
		if err != nil {
			return err
		}
		presetMap := make(map[string]protocol.SecretPresetInfo, len(list))
		opts := []tui.Option{
			{
				ID:       "action:set",
				Label:    "[+ 新增 / 更新预设密码]",
				Detail:   "按归属角色加密写入 Vault，供管理员及各运维角色模板隔离引用",
				IsAction: true,
			},
		}
		for _, p := range list {
			presetMap[p.Name] = p
			opts = append(opts, tui.Option{
				ID:         "preset:" + p.Name,
				Label:      p.Name,
				Columns:    []string{p.Name, formatPresetRoleDisplay(p.RoleKey), firstNonEmptyStr(p.Description, "-"), formatLocalTime(p.UpdatedAt, "2006-01-02 15:04")},
				SearchText: p.Name + " " + p.RoleKey + " " + p.Description,
			})
		}
		sel, err := tui.SelectTable("Vault 预设密码列表 (obx secret preset)", fmt.Sprintf("当前 %d 个预设 · 按角色隔离展示（Esc 返回）", len(list)),
			[]string{"预设名", "归属角色", "说明", "更新时间"}, opts, len(list) > 5)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == "action:set" {
			name, cancelled, err := askInput("输入预设名称", "供角色模板 vault_preset 策略引用", "例如: monitor_default", "", validateNonEmpty("预设名称"))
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
			desc, cancelled, err := askInput("输入预设说明", "可选，直接回车跳过", "例如: 监控账号统一固定密码", "", nil)
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			pwd, cancelled, err := askPasswordValidated(fmt.Sprintf("输入预设 %s 的密码", name), "必填；按 Esc 取消返回", validateNonEmpty("预设密码"))
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			if err := execWithVaultGuard(ctx, "保存预设密码 "+name, func(gctx context.Context) error {
				return cli.SetPreset(gctx, protocol.SecretPresetReq{
					Name: name, RoleKey: roleKey, RoleKeySet: true, Description: desc, Password: pwd,
				})
			}); err != nil {
				fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
			} else {
				fmt.Printf("✓ 预设 %s (%s) 已加密存入 Vault\n", name, formatPresetRoleDisplay(roleKey))
				tip := "obx secret preset set " + name
				if roleKey != "" {
					tip += " --role " + roleKey
				}
				printCLITip(tip)
			}
			pwd = ""
			pauseBeforeMenu()
			continue
		}
		pName := strings.TrimPrefix(sel.ID, "preset:")
		cur := presetMap[pName]
		act, err := tui.SelectOne(fmt.Sprintf("预设操作 — %s [%s]", pName, formatPresetRoleDisplay(cur.RoleKey)), cur.Description, []tui.Option{
			{ID: "meta", Label: "修改归属角色与说明（免重输密码）", Detail: "仅调整角色隔离归属与说明"},
			{ID: "update", Label: "更新密码（保留当前归属角色）", Detail: "重新输入并加密保存密码"},
			{ID: "delete", Label: "删除该预设", Detail: "从 Vault 永久移除该预存密码"},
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
			desc, cancelled, err := askInput("输入预设说明", "可直接回车保留原说明（Esc 返回）", "预设说明", cur.Description, nil)
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			if err := execWithVaultGuard(ctx, "修改预设归属 "+pName, func(gctx context.Context) error {
				return cli.SetPreset(gctx, protocol.SecretPresetReq{
					Name: pName, RoleKey: newRole, RoleKeySet: true, Description: desc, KeepPassword: true,
				})
			}); err != nil {
				fmt.Fprintf(os.Stderr, "修改失败: %v\n", err)
			} else {
				fmt.Printf("✓ 预设 %s 归属已更新为 %s\n", pName, formatPresetRoleDisplay(newRole))
			}
			pauseBeforeMenu()
		case "update":
			desc, cancelled, err := askInput("输入更新说明", "可选，直接回车保留原说明", "更新说明", cur.Description, nil)
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			pwd, cancelled, err := askPasswordValidated(fmt.Sprintf("输入预设 %s 的新密码", pName), "必填；按 Esc 取消返回", validateNonEmpty("预设密码"))
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			if err := execWithVaultGuard(ctx, "更新预设密码 "+pName, func(gctx context.Context) error {
				return cli.SetPreset(gctx, protocol.SecretPresetReq{
					Name: pName, RoleKey: cur.RoleKey, RoleKeySet: true, Description: desc, Password: pwd,
				})
			}); err != nil {
				fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
			} else {
				fmt.Printf("✓ 预设 %s 已更新\n", pName)
			}
			pwd = ""
			pauseBeforeMenu()
		case "delete":
			if confirmTypedName(fmt.Sprintf("即将删除 Vault 预设密码 %q。", pName), pName) {
				if err := execWithVaultGuard(ctx, "删除预设密码 "+pName, func(gctx context.Context) error {
					return cli.DeletePreset(gctx, pName)
				}); err != nil {
					fmt.Fprintf(os.Stderr, "删除失败: %v\n", err)
				} else {
					fmt.Printf("✓ 预设 %s 已删除\n", pName)
					printCLITip("obx secret preset delete " + pName)
				}
				pauseBeforeMenu()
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

// runAuditInteractiveMenu implements the interactive menu for `obx audit`.
func runAuditInteractiveMenu(ctx context.Context, cli *client.Client) error {
	for {
		opts := []tui.Option{
			{ID: "all", Label: "查看最近 30 条全部审计日志", Detail: "全量操作流水"},
			{ID: "secret.reveal", Label: "仅看密码解密记录 (secret.reveal)", Detail: "审计所有明文查密操作与审批单号"},
			{ID: "conn.open", Label: "仅看免密连库记录 (conn.open)", Detail: "查看近期谁连了哪些租户"},
			{ID: "auth.denied", Label: "仅看越权拒绝记录 (auth.denied)", Detail: "安全告警与越权尝试"},
			{ID: "cluster.delete", Label: "仅看集群下线删除记录 (cluster.delete)", Detail: "本地集群下线审计"},
			{ID: "custom", Label: "自定义筛选条件...", Detail: "输入动作名与返回条数"},
		}
		sel, err := tui.SelectOne("操作审计日志 (obx audit)", "选择筛选视图（Esc 返回）", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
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
		logs, err := cli.ListAudit(ctx, action, limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "查询失败: %v\n", err)
		} else {
			printAuditLogs(logs)
			if action != "" {
				printCLITip(fmt.Sprintf("obx audit list --action %s --limit %d", action, limit))
			} else {
				printCLITip(fmt.Sprintf("obx audit list --limit %d", limit))
			}
		}
		pauseBeforeMenu()
	}
}

// runToolInteractiveMenu implements the interactive menu for `obx tool`.
func runToolInteractiveMenu(ctx context.Context, cli *client.Client) error {
	for {
		tools, err := cli.ListTools(ctx)
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{ID: "action:check", Label: "[检查全部工具与 JDK 健康度]", Detail: "校验二进制文件与 JAVA_HOME 是否就绪", IsAction: true},
			{ID: "action:register", Label: "[+ 注册新版本工具]", Detail: "登记多版本 ob-loader-dumper 或 obclient 路径", IsAction: true},
		}
		for _, tv := range tools {
			defMark := ""
			if tv.IsDefault {
				defMark = "默认"
			}
			jh := tv.JavaHome
			if jh == "" {
				jh = "-"
			}
			opts = append(opts, tui.Option{
				ID:      "tool:" + tv.ToolKind + ":" + tv.VersionTag,
				Label:   tv.ToolKind,
				Columns: []string{tv.ToolKind, tv.VersionTag, defMark, tv.OBVersionRange, tv.InstallDir, jh},
			})
		}

		headers := []string{"工具类型", "版本标签", "默认", "OB范围", "安装目录", "JAVA_HOME"}
		sel, err := tui.SelectTable("多版本工具注册表 (obx tool)", fmt.Sprintf("已注册 %d 项工具（Esc 返回）", len(tools)), headers, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "action:check":
			res, err := cli.CheckTools(ctx)
			if err != nil {
				fmt.Fprintf(os.Stderr, "检查失败: %v\n", err)
			} else {
				w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				fmt.Fprintln(w, "KIND\tTAG\tHEALTHY\tDETAIL")
				for _, r := range res {
					fmt.Fprintf(w, "%s\t%s\t%v\t%s\n", r.ToolKind, r.VersionTag, r.Healthy, r.Detail)
				}
				_ = w.Flush()
				printCLITip("obx tool check")
			}
			pauseBeforeMenu()
		case "action:register":
			saved, err := runToolFormPanel(ctx, cli, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "注册失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				pauseBeforeMenu()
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
			act, aerr := tui.SelectOne(fmt.Sprintf("工具操作 — %s (%s)", selected.ToolKind, selected.VersionTag),
				fmt.Sprintf("安装目录: %s | 适用 OB: %s", selected.InstallDir, selected.OBVersionRange), []tui.Option{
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
					fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
					pauseBeforeMenu()
				} else if saved {
					pauseBeforeMenu()
				}
			case "set_default":
				selected.IsDefault = true
				if err := cli.RegisterTool(ctx, *selected); err != nil {
					fmt.Fprintf(os.Stderr, "设置默认失败: %v\n", err)
				} else {
					fmt.Printf("✓ 已将 %s (%s) 设为默认版本\n", selected.ToolKind, selected.VersionTag)
				}
				pauseBeforeMenu()
			case "check":
				res, err := cli.CheckTools(ctx)
				if err != nil {
					fmt.Fprintf(os.Stderr, "检查失败: %v\n", err)
				} else {
					w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
					fmt.Fprintln(w, "KIND\tTAG\tHEALTHY\tDETAIL")
					for _, r := range res {
						fmt.Fprintf(w, "%s\t%s\t%v\t%s\n", r.ToolKind, r.VersionTag, r.Healthy, r.Detail)
					}
					_ = w.Flush()
					printCLITip("obx tool check")
				}
				pauseBeforeMenu()
			}
		}
	}
}

func runKeyRotateInteractive(ctx context.Context, cli *client.Client) (bool, error) {
	if !confirmTypedName("即将在线生成新 256-bit 主密钥并原子重加密 SQLite 中全部密文凭证。", "rotate") {
		return false, nil
	}
	resp, err := callWithVaultGuard(ctx, "在线轮换 Vault 主密钥", func(gctx context.Context) (*protocol.KeyRotateResp, error) {
		return cli.RotateKey(gctx)
	})
	if err != nil {
		return false, err
	}
	fmt.Println("✓ " + resp.Message)
	printCLITip("obx key rotate")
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

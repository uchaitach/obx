package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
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
	fmt.Fprintf(os.Stderr, "\n[!] %s\n", warning)
	fmt.Fprintf(os.Stderr, "    此操作仅清理跳板机本地 SQLite 纳管记录与 Vault 密文，绝不会操作远端 OceanBase 集群或 OCP。\n")
	fmt.Fprintf(os.Stderr, "    请输入目标名称 %q 确认删除 (直接回车取消): ", expected)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != expected {
		fmt.Fprintln(os.Stderr, "已取消删除。")
		return false
	}
	return true
}

// runAdminCenterMenu provides the full interactive hub for DBA configuration, resources, and audit.
func runAdminCenterMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	for {
		opts := []tui.Option{
			{ID: "cluster", Label: "集群管理 (obx cluster)", Detail: "查看集群、配置/探测 sys 凭证、改接入点、下线删除"},
			{ID: "tenant", Label: "租户台账管理 (obx tenant)", Detail: "模糊检索租户、直连、执行 SQL、管理账号、下线删除"},
			{ID: "ocp", Label: "OCP 4.x 数据源 (obx ocp)", Detail: "接入 OCP、测试连通性、勾选同步集群、删除数据源"},
			{ID: "secret", Label: "凭据与预设密码 (obx secret)", Detail: "单账号阅后即焚查密、管理 vault_preset 预设密码"},
			{ID: "tool", Label: "多版本工具管理 (obx tool)", Detail: "注册与健康检查 ob-loader-dumper / obclient"},
			{ID: "audit", Label: "操作审计日志 (obx audit)", Detail: "按动作类型筛选查看安全审计记录"},
			{ID: "template", Label: "角色模板与基线管理 (obx template / baseline)", Detail: "工具内定制运维角色、预存密码绑定、集群与租户基线及导入导出"},
			{ID: "key_rotate", Label: "在线轮换主密钥 (obx key rotate)", Detail: "原子重加密全部 Vault 凭证并替换 master.key"},
		}
		sel, err := tui.SelectOne("系统配置与审计中心", "选择模块进入（Esc/q 返回主菜单）", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "cluster":
			if err := runClusterInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "tenant":
			if err := runTenantInteractiveMenu(ctx, cli, prof); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "ocp":
			if err := runOCPInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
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
		case "audit":
			if err := runAuditInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "template":
			if err := runRoleTemplateManagerMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "校验失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "key_rotate":
			if err := runKeyRotateInteractive(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "密钥轮换失败: %v\n", err)
			}
			pauseBeforeMenu()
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
		var opts []tui.Option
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
		opts = append(opts,
			tui.Option{ID: "action:add", Label: "[+ 手动注册集群]", Detail: "直连方式登记 OBProxy 地址与可选 sys 密码", IsAction: true},
			tui.Option{ID: "action:ocp_sync", Label: "[+ 从 OCP 导入/同步集群]", Detail: "通过 OCP 4.x 接口发现并勾选同步集群", IsAction: true},
			tui.Option{ID: "action:probe_sys", Label: "[+ 批量探测未纳管 sys 密码]", Detail: "内存候选密码池批量探活并纳管 sys 凭证", IsAction: true},
		)

		subtitle := fmt.Sprintf("已注册 %d 个集群 - 选择集群进行操作，或选择底部新增入口（Esc 返回）", len(clusters))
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
			if err := interactiveAddCluster(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
			}
			pauseBeforeMenu()
		case sel.ID == "action:ocp_sync":
			if err := interactivePickOCPAndSync(ctx, cli, false); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
			}
			pauseBeforeMenu()
		case sel.ID == "action:probe_sys":
			printCLITip("obx cluster probe-sys")
			if err := interactiveProbeClusterSys(ctx, bufio.NewReader(os.Stdin), cli, nil, "root", ""); err != nil {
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
			{ID: "scan_tenants", Label: "扫描并生成业务租户纳管清单", Detail: "自动发现未纳管租户 (onboard scan)"},
			{ID: "list_tenants", Label: "查看该集群下已纳管租户", Detail: fmt.Sprintf("当前本地已纳管 %d 个业务租户", current.TenantCount)},
			{ID: "delete", Label: "下线/删除本地集群记录", Detail: "仅删跳板机本地台账与 Vault 密文，不动远端 OB"},
		}

		sel, err := tui.SelectOne(fmt.Sprintf("集群详情 — %s", clusterName), subtitle, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		reader := bufio.NewReader(os.Stdin)
		switch sel.ID {
		case "conn_sys":
			if !current.HasSysPwd && !current.HasSysROPwd {
				fmt.Fprintf(os.Stderr, "集群 %s 尚未纳管任何 sys 凭证，请先选择「配置/更新 sys 租户凭证」。\n", clusterName)
				pauseBeforeMenu()
				continue
			}
			printCLITip(fmt.Sprintf("obx conn %s/sys", clusterName))
			if err := doConnectInteractive(ctx, cli, prof, clusterName+"/sys", ""); err != nil {
				fmt.Fprintf(os.Stderr, "连接结束: %v\n", err)
				pauseBeforeMenu()
			}
		case "set_sys":
			if err := interactiveSetClusterSys(ctx, reader, cli, clusterName, current.SysUser); err != nil {
				fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "probe_sys":
			printCLITip(fmt.Sprintf("obx cluster probe-sys --clusters %s", clusterName))
			if err := interactiveProbeClusterSys(ctx, reader, cli, []string{clusterName}, current.SysUser, current.SysROUser); err != nil {
				fmt.Fprintf(os.Stderr, "探测失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "set_ep":
			host := promptLine(reader, "新的 OBProxy VIP / 域名", current.OBProxyHost)
			portStr := promptLine(reader, "OBProxy SQL 端口", strconv.Itoa(current.OBProxyPort))
			port, _ := strconv.Atoi(portStr)
			if port <= 0 {
				port = 2883
			}
			if host != "" {
				if err := cli.SetClusterEndpoint(ctx, protocol.ClusterEndpointReq{
					ClusterName: clusterName, OBProxyHost: host, OBProxyPort: port,
				}); err != nil {
					fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
				} else {
					fmt.Printf("✓ 集群 %s 接入地址已更新为 %s:%d\n", clusterName, host, port)
					printCLITip(fmt.Sprintf("obx cluster set-endpoint %s --host %s --port %d", clusterName, host, port))
				}
			}
			pauseBeforeMenu()
		case "scan_tenants":
			if err := doOnboardScanInteractive(ctx, reader, cli, clusterName); err != nil {
				fmt.Fprintf(os.Stderr, "扫描失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "list_tenants":
			tenants, err := cli.ListTenants(ctx)
			if err != nil {
				fmt.Fprintf(os.Stderr, "查询失败: %v\n", err)
			} else {
				var filtered []protocol.TenantSummary
				for _, t := range tenants {
					if t.ClusterName == clusterName {
						filtered = append(filtered, t)
					}
				}
				printTenantsTable(filtered)
				printCLITip("obx tenant list")
			}
			pauseBeforeMenu()
		case "delete":
			warn := fmt.Sprintf("即将从本地台账下线集群 %q（将连带清理 %d 个本地纳管租户、%d 个账号密文）。",
				clusterName, current.TenantCount, current.AccountCount)
			if confirmTypedName(warn, clusterName) {
				resp, err := cli.DeleteCluster(ctx, clusterName, true)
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

func interactiveAddCluster(ctx context.Context, cli *client.Client) error {
	reader := bufio.NewReader(os.Stdin)
	name := promptLine(reader, "集群名称", "")
	if name == "" {
		return fmt.Errorf("集群名称不能为空")
	}
	host := promptLine(reader, "OBProxy VIP / 地址", "")
	if host == "" {
		return fmt.Errorf("OBProxy 地址不能为空")
	}
	portStr := promptLine(reader, "OBProxy 端口", "2883")
	port, _ := strconv.Atoi(portStr)
	if port <= 0 {
		port = 2883
	}
	ver := promptLine(reader, "OB 版本", "4.3.5.0")
	sysUser := promptLine(reader, "sys 租户管理员用户名", "root")
	sysPwd, err := promptHidden(fmt.Sprintf("输入 %s@sys 密码 (可回车留空稍后补录): ", sysUser))
	if err != nil {
		return err
	}
	err = cli.UpsertCluster(ctx, protocol.ClusterUpsertReq{
		ClusterName: name, SourceType: "direct", OBVersion: ver,
		OBProxyHost: host, OBProxyPort: port, SysUser: sysUser, SysPassword: sysPwd,
	})
	sysPwd = ""
	if err != nil {
		return err
	}
	fmt.Printf("✓ 集群 %s (%s:%d) 注册成功\n", name, host, port)
	printCLITip(fmt.Sprintf("obx cluster add --name %s --host %s --port %d --version %s", name, host, port, ver))
	return nil
}

func interactiveSetClusterSys(ctx context.Context, reader *bufio.Reader, cli *client.Client, clusterName, defaultSysUser string) error {
	if defaultSysUser == "" {
		defaultSysUser = "root"
	}
	sysUser := promptLine(reader, "sys 管理员用户名", defaultSysUser)
	sysPwd, err := promptHidden(fmt.Sprintf("输入 %s/%s@sys 密码 (回车跳过管理员更新): ", clusterName, sysUser))
	if err != nil {
		return err
	}
	roUser := promptLine(reader, "可选：sys 自定义只读账号名 (如 view，回车跳过)", "")
	var roPwd string
	if roUser != "" {
		roPwd, err = promptHidden(fmt.Sprintf("输入 %s/%s@sys 密码 (回车跳过): ", clusterName, roUser))
		if err != nil {
			return err
		}
	}
	skipVerify := false
	if sysPwd != "" || (roUser != "" && roPwd != "") {
		skipVerify = !promptYesNo(reader, "是否立即连库校验凭证有效性? [Y/n]: ", true)
	}
	updated := 0
	if sysPwd != "" {
		if err := cli.SetClusterSys(ctx, protocol.ClusterSetSysReq{
			ClusterName: clusterName, Username: sysUser, Password: sysPwd, IsReadOnly: false, SkipVerify: skipVerify,
		}); err != nil {
			return err
		}
		sysPwd = ""
		fmt.Printf("✓ 已纳管 %s/sys 管理员账号 %s\n", clusterName, sysUser)
		updated++
	}
	if roUser != "" && roPwd != "" {
		if err := cli.SetClusterSys(ctx, protocol.ClusterSetSysReq{
			ClusterName: clusterName, Username: roUser, Password: roPwd, IsReadOnly: true, SkipVerify: skipVerify,
		}); err != nil {
			return err
		}
		roPwd = ""
		fmt.Printf("✓ 已纳管 %s/sys 只读账号 %s\n", clusterName, roUser)
		updated++
	}
	if updated == 0 {
		fmt.Println("未输入任何密码，未做变更。")
	} else {
		printCLITip(fmt.Sprintf("obx cluster set-sys %s", clusterName))
	}
	return nil
}

// runTenantInteractiveMenu implements the resource-list-first interactive menu for `obx tenant`.
func runTenantInteractiveMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	for {
		tenants, err := cli.ListTenants(ctx)
		if err != nil {
			return err
		}
		var opts []tui.Option
		for i, t := range tenants {
			nameCol := t.ClusterName + "/" + t.TenantName
			if t.IsSystem {
				nameCol = "[SYS] " + nameCol
			}
			var accParts []string
			for _, a := range t.Accounts {
				mark := "OK"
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
					"v" + t.OBVersion,
					alias,
					accSummary,
				},
				SearchText: t.ClusterName + " " + t.TenantName + " " + t.Alias + " " + t.CompatMode + " " + t.Tags,
			})
		}
		if prof.Role == auth.RoleAdmin {
			opts = append(opts,
				tui.Option{ID: "action:scan", Label: "[+ 扫描集群纳管业务租户]", Detail: "自动发现未纳管租户并生成 onboard_plan.yaml", IsAction: true},
				tui.Option{ID: "action:add_acc", Label: "[+ 手动登记租户/账号凭证]", Detail: "按需补录租户及账号密码 (onboard add-account)", IsAction: true},
			)
		}
		if len(opts) == 0 {
			fmt.Println("当前没有可访问的已纳管租户。")
			return nil
		}

		subtitle := fmt.Sprintf("可见 %d 个租户（当前身份: %s / %s）- 输入关键字过滤，Enter 查看操作，Esc 返回", len(tenants), prof.OSUser, prof.Role)
		headers := []string{"集群/租户", "模式", "版本", "别名", "可用账号"}
		sel, err := tui.SelectTable("租户台账管理 (obx tenant)", subtitle, headers, opts, true)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch {
		case sel.ID == "action:scan":
			if err := interactivePickClusterAndScan(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "扫描失败: %v\n", err)
			}
			pauseBeforeMenu()
		case sel.ID == "action:add_acc":
			if err := interactiveAddAccount(ctx, cli, "", ""); err != nil {
				fmt.Fprintf(os.Stderr, "登记失败: %v\n", err)
			}
			pauseBeforeMenu()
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
	targetKey := t.ClusterName + "/" + t.TenantName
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

		reader := bufio.NewReader(os.Stdin)
		switch sel.ID {
		case "connect":
			printCLITip("obx conn " + targetKey)
			if err := doConnectInteractive(ctx, cli, prof, targetKey, ""); err != nil {
				fmt.Fprintf(os.Stderr, "连接结束: %v\n", err)
				pauseBeforeMenu()
			}
		case "exec":
			dbName := promptLine(reader, "默认数据库 (可回车留空)", "")
			sqlText := promptLine(reader, "要执行的 SQL 语句", "SELECT 1")
			if sqlText != "" {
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
					printCLITip(fmt.Sprintf("obx exec %s -e %q", targetKey, sqlText))
				}
			}
			pauseBeforeMenu()
		case "accounts":
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "USERNAME\tROLE\tSTATUS\tDEFAULT\tLAST_VERIFIED")
			for _, a := range t.Accounts {
				lv := "-"
				if a.LastVerifiedAt != nil {
					lv = a.LastVerifiedAt.Format("2006-01-02 15:04:05")
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", a.Username, a.RoleType, a.CredentialStatus, a.IsDefault, lv)
			}
			_ = w.Flush()
			pauseBeforeMenu()
		case "reveal":
			if err := doRevealForTenant(ctx, cli, prof, t); err != nil {
				fmt.Fprintf(os.Stderr, "解密失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "rescan":
			pools, _ := cli.ListProbePools(ctx)
			useSavedRO := false
			for _, p := range pools {
				if p.PoolType == "readonly" && p.ItemCount > 0 {
					useSavedRO = promptYesNo(reader, fmt.Sprintf("是否使用 Vault 只读候选池 (%d 条) 补探? [Y/n]: ", p.ItemCount), true)
					break
				}
			}
			tryBiz := prof.Env == config.EnvTest && promptYesNo(reader, "TEST 环境: 新增业务账号是否尝试同名密码? [Y/n]: ", true)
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
			if perr == nil && pickedAcc != nil {
				roleOpt, rerr := tui.SelectOne("选择准确的角色归属", "", []tui.Option{
					{ID: "biz", Label: "biz (业务读写)"},
					{ID: "readonly", Label: "readonly (只读)"},
					{ID: "admin", Label: "admin (管理员)"},
					{ID: "sync", Label: "sync (同步)"},
					{ID: "monitor", Label: "monitor (监控)"},
					{ID: "archive", Label: "archive (归档)"},
				}, false)
				if rerr == nil && roleOpt != nil {
					isDef := promptYesNo(reader, "是否同时设为该角色默认连接账号? [y/N]: ", false)
					if err := cli.UpdateAccountMeta(ctx, protocol.UpdateAccountMetaReq{
						ClusterName: t.ClusterName, TenantName: t.TenantName, Username: pickedAcc.ID, RoleType: roleOpt.ID, IsDefault: &isDef,
					}); err != nil {
						fmt.Fprintf(os.Stderr, "修改失败: %v\n", err)
					} else {
						fmt.Printf("✓ 已更新 %s 为 %s\n", pickedAcc.ID, roleOpt.ID)
					}
				}
			}
			pauseBeforeMenu()
		case "add_acc":
			if err := interactiveAddAccount(ctx, cli, t.ClusterName, t.TenantName); err != nil {
				fmt.Fprintf(os.Stderr, "登记失败: %v\n", err)
			} else {
				// Refresh tenant info
				if all, lerr := cli.ListTenants(ctx); lerr == nil {
					for _, nt := range all {
						if nt.ClusterName == t.ClusterName && nt.TenantName == t.TenantName {
							t = nt
							break
						}
					}
				}
			}
			pauseBeforeMenu()
		case "delete":
			warn := fmt.Sprintf("即将从本地台账下线租户 %q（连带清理 %d 个本地账号密文）。", targetKey, len(t.Accounts))
			if confirmTypedName(warn, t.TenantName) {
				resp, err := cli.DeleteTenant(ctx, t.ClusterName, t.TenantName)
				if err != nil {
					fmt.Fprintf(os.Stderr, "删除失败: %v\n", err)
					pauseBeforeMenu()
				} else {
					fmt.Printf("✓ 已从本地下线租户 %s/%s（清理账号 %d 个）\n", resp.ClusterName, resp.TenantName, resp.DeletedAccounts)
					printCLITip(fmt.Sprintf("obx tenant delete %s --yes", targetKey))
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
		var opts []tui.Option
		for _, s := range sources {
			ls := "尚未同步"
			if s.LastSyncAt != nil {
				ls = s.LastSyncAt.Format("2006-01-02 15:04")
			}
			opts = append(opts, tui.Option{
				ID:      "ocp:" + s.Name,
				Label:   s.Name,
				Columns: []string{s.Name, s.Endpoint, s.AuthType, s.AKOrUser, ls},
			})
		}
		opts = append(opts, tui.Option{
			ID:       "action:add",
			Label:    "[+ 添加 OCP 4.x 数据源]",
			Detail:   "配置 AK/SK 或 Basic 凭证，校验连通并同步集群",
			IsAction: true,
		})

		subtitle := fmt.Sprintf("已配置 %d 个 OCP 数据源 - 选择进行操作或新增（Esc 返回）", len(sources))
		headers := []string{"数据源名", "OCP 地址", "鉴权", "账号/AK", "最近同步"}
		sel, err := tui.SelectTable("OCP 4.x 平台接入管理 (obx ocp)", subtitle, headers, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		if sel.ID == "action:add" {
			if err := interactiveOCPSetupAndSync(ctx, bufio.NewReader(os.Stdin), cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
			}
			pauseBeforeMenu()
			continue
		}
		ocpName := strings.TrimPrefix(sel.ID, "ocp:")
		var current *protocol.OCPSourceInfo
		for i := range sources {
			if sources[i].Name == ocpName {
				current = &sources[i]
				break
			}
		}
		if current != nil {
			if err := runOCPDetailMenu(ctx, cli, *current); err != nil {
				fmt.Fprintf(os.Stderr, "操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

func runOCPDetailMenu(ctx context.Context, cli *client.Client, src protocol.OCPSourceInfo) error {
	for {
		subtitle := fmt.Sprintf("地址: %s | 鉴权: %s (%s)", src.Endpoint, src.AuthType, src.AKOrUser)
		opts := []tui.Option{
			{ID: "sync", Label: "发现并勾选同步集群", Detail: "保留本地手工修改过的 OBProxy 地址"},
			{ID: "sync_overwrite", Label: "同步集群并刷新接入地址", Detail: "用 OCP 最新 OBProxy 地址覆盖本地接入点 (--overwrite-endpoint)"},
			{ID: "discover", Label: "测试连通性并预览 OCP 集群列表", Detail: "仅调用 OCP 接口预览，不写库"},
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
		case "discover":
			discovered, err := cli.DiscoverOCPClusters(ctx, src.Name)
			if err != nil {
				fmt.Fprintf(os.Stderr, "OCP 连通性检查失败: %v\n", err)
			} else {
				fmt.Printf("✓ OCP [%s] 连通正常，共发现 %d 个集群:\n", src.Name, len(discovered))
				w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				fmt.Fprintln(w, "OCP_ID\tCLUSTER\tOB_VERSION\tSTATUS\tTENANTS\tOBPROXY\tSOURCE")
				for _, d := range discovered {
					fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s:%d\t%s\n",
						d.OCPClusterID, d.ClusterName, d.OBVersion, d.Status, d.TenantCount, d.OBProxyHost, d.OBProxyPort, d.EndpointSource)
				}
				_ = w.Flush()
			}
			pauseBeforeMenu()
		case "delete":
			if confirmTypedName(fmt.Sprintf("即将删除本地 OCP 数据源 %q（已同步的本地集群与租户不受影响）。", src.Name), src.Name) {
				if err := cli.DeleteOCPSource(ctx, src.Name); err != nil {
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

func interactivePickOCPAndSync(ctx context.Context, cli *client.Client, overwriteEP bool) error {
	sources, err := cli.ListOCPSources(ctx)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		fmt.Println("当前尚未配置任何 OCP 数据源，直接进入接入引导...")
		return interactiveOCPSetupAndSync(ctx, bufio.NewReader(os.Stdin), cli)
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
	return doOnboardScanInteractive(ctx, bufio.NewReader(os.Stdin), cli, sel.ID)
}

func doOnboardScanInteractive(ctx context.Context, reader *bufio.Reader, cli *client.Client, clusterName string) error {
	outFile := promptLine(reader, "输出纳管清单文件路径", "onboard_plan.yaml")
	scanUsers := promptYesNo(reader, "是否尝试用管理员密码扫描租户内非标准账号? [Y/n]: ", true)
	var adminPool []string
	if scanUsers {
		raw, err := promptHidden("输入管理员候选密码 (多个用逗号分隔，可回车跳过): ")
		if err != nil {
			return err
		}
		adminPool = splitCSVNonEmpty(raw)
	}
	plan, err := cli.OnboardScan(ctx, protocol.OnboardScanReq{
		ClusterName: clusterName, AdminPasswords: adminPool, ScanUsers: scanUsers,
	})
	if err != nil {
		return err
	}
	outBytes, err := yaml.Marshal(plan)
	if err != nil {
		return err
	}
	if err := os.WriteFile(outFile, outBytes, 0o600); err != nil {
		return err
	}
	fmt.Printf("✓ 已扫描 %d 个未纳管租户并写入清单: %s (不含明文密码)\n", len(plan.Tenants), outFile)
	printCLITip(fmt.Sprintf("obx onboard scan --cluster %s -o %s", clusterName, outFile))
	if len(plan.Tenants) > 0 && promptYesNo(reader, "是否立即使用内存密码池执行该纳管清单 (onboard apply)? [y/N]: ", false) {
		return interactiveOnboardApplyFile(ctx, reader, cli, outFile)
	}
	return nil
}

func interactiveOnboardApply(ctx context.Context, reader *bufio.Reader, cli *client.Client) error {
	planFile := promptLine(reader, "纳管清单 YAML 路径", "onboard_plan.yaml")
	return interactiveOnboardApplyFile(ctx, reader, cli, planFile)
}

func interactiveOnboardApplyFile(ctx context.Context, reader *bufio.Reader, cli *client.Client, planFile string) error {
	data, err := os.ReadFile(planFile)
	if err != nil {
		return err
	}
	aRaw, err := promptHidden("输入管理员候选密码池 (逗号分隔，仅存内存，回车跳过): ")
	if err != nil {
		return err
	}
	rRaw, err := promptHidden("输入只读候选密码池 (逗号分隔，回车跳过): ")
	if err != nil {
		return err
	}
	bRaw, err := promptHidden("输入业务候选密码池 (逗号分隔，回车跳过): ")
	if err != nil {
		return err
	}
	skipVerify := promptYesNo(reader, "无匹配密码时是否记为 unmanaged（跳过失败）? [y/N]: ", false)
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

func interactiveAddAccount(ctx context.Context, cli *client.Client, clusterName, tenantName string) error {
	reader := bufio.NewReader(os.Stdin)
	if clusterName == "" {
		clusters, err := cli.ListClusters(ctx)
		if err != nil {
			return err
		}
		if len(clusters) == 0 {
			return fmt.Errorf("尚未注册任何集群")
		}
		var opts []tui.Option
		for _, c := range clusters {
			opts = append(opts, tui.Option{ID: c.ClusterName, Label: c.ClusterName, Detail: fmt.Sprintf("v%s %s:%d", c.OBVersion, c.OBProxyHost, c.OBProxyPort)})
		}
		sel, err := tui.SelectOne("选择目标集群", "", opts, len(opts) > 5)
		if err != nil || sel == nil {
			return err
		}
		clusterName = sel.ID
	}
	if tenantName == "" {
		tenantName = promptLine(reader, "租户名称", "")
		if tenantName == "" {
			return fmt.Errorf("租户名称不能为空")
		}
	}
	mode := promptLine(reader, "租户兼容模式 (mysql | oracle)", "mysql")
	roleOpt, err := tui.SelectOne("选择账号角色类型", "", []tui.Option{
		{ID: "biz", Label: "biz (业务读写账号)"},
		{ID: "readonly", Label: "readonly (只读查询账号)"},
		{ID: "admin", Label: "admin (租户管理员账号)"},
		{ID: "sync", Label: "sync (数据同步账号)"},
		{ID: "monitor", Label: "monitor (监控只读账号)"},
		{ID: "archive", Label: "archive (归档运维账号)"},
	}, false)
	if err != nil || roleOpt == nil {
		return err
	}
	username := promptLine(reader, "数据库用户名", "")
	if username == "" {
		return fmt.Errorf("用户名不能为空")
	}
	pwd, err := promptHidden(fmt.Sprintf("输入 %s/%s 用户 %s 密码 (回车记为 unmanaged): ", clusterName, tenantName, username))
	if err != nil {
		return err
	}
	isDef := promptYesNo(reader, "是否设为该角色的默认连接账号? [Y/n]: ", true)
	skipVerify := false
	if pwd != "" {
		skipVerify = !promptYesNo(reader, "是否立即连库校验密码? [Y/n]: ", true)
	}
	err = cli.AddAccount(ctx, protocol.AddAccountReq{
		ClusterName: clusterName, TenantName: tenantName, CompatMode: mode,
		RoleType: roleOpt.ID, Username: username, Password: pwd,
		IsDefault: isDef, SkipVerify: skipVerify,
	})
	pwd = ""
	if err != nil {
		return err
	}
	fmt.Printf("✓ 账号 %s (%s) 已登记至 %s/%s\n", username, roleOpt.ID, clusterName, tenantName)
	printCLITip(fmt.Sprintf("obx onboard add-account %s/%s --role %s -u %s", clusterName, tenantName, roleOpt.ID, username))
	return nil
}

// runSecretInteractiveMenu implements the interactive menu for `obx secret`.
func runSecretInteractiveMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: 敏感凭据管理仅限 admin 角色")
	}
	for {
		opts := []tui.Option{
			{ID: "reveal", Label: "单账号明文密码解密 (30s 阅后即焚)", Detail: "独立屏保护，严禁落入终端滚屏，自动记审计"},
			{ID: "presets", Label: "预设密码管理 (vault_preset)", Detail: "查看、新增、更新或删除供 YAML 引用的加密预设密码"},
		}
		sel, err := tui.SelectOne("敏感凭据与预设密码 (obx secret)", "管理员专属 Vault 凭据中心（Esc 返回）", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "reveal":
			if err := doRevealInteractive(ctx, cli, prof); err != nil {
				fmt.Fprintf(os.Stderr, "解密提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "presets":
			if err := runPresetInteractiveMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

func runPresetInteractiveMenu(ctx context.Context, cli *client.Client) error {
	for {
		list, err := cli.ListPresets(ctx)
		if err != nil {
			return err
		}
		var opts []tui.Option
		for _, p := range list {
			opts = append(opts, tui.Option{
				ID:     "preset:" + p.Name,
				Label:  p.Name,
				Detail: fmt.Sprintf("%s (更新于 %s)", p.Description, p.UpdatedAt.Format("2006-01-02 15:04")),
			})
		}
		opts = append(opts, tui.Option{
			ID:       "action:set",
			Label:    "[+ 新增 / 更新预设密码]",
			Detail:   "加密写入 Vault，供模板 vault_preset 策略引用",
			IsAction: true,
		})
		sel, err := tui.SelectOne("Vault 预设密码列表 (obx secret preset)", fmt.Sprintf("当前 %d 个预设（Esc 返回）", len(list)), opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		reader := bufio.NewReader(os.Stdin)
		if sel.ID == "action:set" {
			name := promptLine(reader, "预设名称 (如 monitor_default)", "")
			if name == "" {
				continue
			}
			desc := promptLine(reader, "说明", "")
			pwd, err := promptHidden(fmt.Sprintf("输入预设 %s 的密码: ", name))
			if err != nil {
				return err
			}
			if pwd != "" {
				if err := cli.SetPreset(ctx, protocol.SecretPresetReq{Name: name, Description: desc, Password: pwd}); err != nil {
					fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
				} else {
					fmt.Printf("✓ 预设 %s 已加密存入 Vault\n", name)
					printCLITip("obx secret preset set " + name)
				}
			}
			pwd = ""
			pauseBeforeMenu()
			continue
		}
		pName := strings.TrimPrefix(sel.ID, "preset:")
		act, err := tui.SelectOne("预设操作 — "+pName, "", []tui.Option{
			{ID: "update", Label: "更新密码"},
			{ID: "delete", Label: "删除该预设"},
		}, false)
		if err != nil || act == nil {
			continue
		}
		switch act.ID {
		case "update":
			desc := promptLine(reader, "更新说明", "")
			pwd, err := promptHidden(fmt.Sprintf("输入预设 %s 的新密码: ", pName))
			if err != nil {
				return err
			}
			if pwd != "" {
				if err := cli.SetPreset(ctx, protocol.SecretPresetReq{Name: pName, Description: desc, Password: pwd}); err != nil {
					fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
				} else {
					fmt.Printf("✓ 预设 %s 已更新\n", pName)
				}
			}
			pwd = ""
			pauseBeforeMenu()
		case "delete":
			if confirmTypedName(fmt.Sprintf("即将删除 Vault 预设密码 %q。", pName), pName) {
				if err := cli.DeletePreset(ctx, pName); err != nil {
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
	acc, err := tui.PickAccountInteractive(t, prof.AllowedAccountRoles)
	if err != nil || acc == nil {
		return err
	}
	var pass string
	if prof.RequireRevealPassword {
		pass, err = promptHidden("请输入 Vault 独立查看口令: ")
		if err != nil {
			return err
		}
	}
	resp, err := cli.RevealSecret(ctx, protocol.SecretRevealReq{
		ClusterName: t.ClusterName, TenantName: t.TenantName,
		Username: acc.Username, VaultPassphrase: pass, Mode: "tui_burn",
	})
	pass = ""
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
			reader := bufio.NewReader(os.Stdin)
			action = promptLine(reader, "动作名筛选 (如 ocp.sync，留空查全部)", "")
			limStr := promptLine(reader, "返回条数", "50")
			if n, err := strconv.Atoi(limStr); err == nil && n > 0 {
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
		var opts []tui.Option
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
		opts = append(opts,
			tui.Option{ID: "action:check", Label: "[检查全部工具与 JDK 健康度]", Detail: "校验二进制文件与 JAVA_HOME 是否就绪", IsAction: true},
			tui.Option{ID: "action:register", Label: "[+ 注册新版本工具]", Detail: "登记多版本 ob-loader-dumper 或 obclient 路径", IsAction: true},
		)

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
			reader := bufio.NewReader(os.Stdin)
			kindOpt, err := tui.SelectOne("选择工具类型", "", []tui.Option{
				{ID: "ob-loader-dumper", Label: "ob-loader-dumper (导数工具 V5.0.0 / 老版本)"},
				{ID: "obclient", Label: "obclient (命令行客户端)"},
			}, false)
			if err != nil || kindOpt == nil {
				continue
			}
			tag := promptLine(reader, "版本标签 (如 v5.0.0)", "")
			dir := promptLine(reader, "安装根目录 (或 obclient 填 PATH)", "")
			if tag == "" || dir == "" {
				fmt.Println("版本标签与目录不能为空。")
				pauseBeforeMenu()
				continue
			}
			javaHome := ""
			if kindOpt.ID == "ob-loader-dumper" {
				javaHome = promptLine(reader, "专用 JAVA_HOME (可回车留空使用系统默认)", "")
			}
			obRange := promptLine(reader, "适用 OB 版本区间", "*")
			isDef := promptYesNo(reader, "设为默认版本? [y/N]: ", false)
			if err := cli.RegisterTool(ctx, protocol.ToolVersionInfo{
				ToolKind: kindOpt.ID, VersionTag: tag, InstallDir: dir,
				JavaHome: javaHome, OBVersionRange: obRange, IsDefault: isDef, Enabled: true,
			}); err != nil {
				fmt.Fprintf(os.Stderr, "注册失败: %v\n", err)
			} else {
				fmt.Printf("✓ 工具 %s (%s) 注册成功\n", kindOpt.ID, tag)
				printCLITip(fmt.Sprintf("obx tool register --kind %s --tag %s --dir %s", kindOpt.ID, tag, dir))
			}
			pauseBeforeMenu()
		default:
			// Selected an existing tool entry — run check directly
			res, err := cli.CheckTools(ctx)
			if err == nil {
				w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				fmt.Fprintln(w, "KIND\tTAG\tHEALTHY\tDETAIL")
				for _, r := range res {
					fmt.Fprintf(w, "%s\t%s\t%v\t%s\n", r.ToolKind, r.VersionTag, r.Healthy, r.Detail)
				}
				_ = w.Flush()
			}
			pauseBeforeMenu()
		}
	}
}

func runKeyRotateInteractive(ctx context.Context, cli *client.Client) error {
	if !confirmTypedName("即将在线生成新 256-bit 主密钥并原子重加密 SQLite 中全部密文凭证。", "rotate") {
		return nil
	}
	resp, err := cli.RotateKey(ctx)
	if err != nil {
		return err
	}
	fmt.Println("✓ " + resp.Message)
	printCLITip("obx key rotate")
	return nil
}

func runTemplateValidateAction(ctx context.Context, cli *client.Client) error {
	if cfg, err := config.Load(flagConfigPath); err == nil {
		if err := config.ValidateTemplates(cfg.Templates.RolesFile, cfg.Templates.BaselinesDir); err != nil {
			return err
		}
		fmt.Println("✓ YAML 模板校验通过（无语法错误及明文泄密风险）")
		printCLITip("obx template validate")
		return nil
	}
	if err := cli.ValidateTemplates(ctx); err != nil {
		return err
	}
	fmt.Println("✓ YAML 模板校验通过")
	printCLITip("obx template validate")
	return nil
}

func printTenantsTable(list []protocol.TenantSummary) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "CLUSTER/TENANT\tMODE\tVERSION\tALIAS\tACCOUNTS")
	for _, t := range list {
		var accs []string
		for _, a := range t.Accounts {
			accs = append(accs, fmt.Sprintf("%s(%s:%s)", a.Username, a.RoleType, a.CredentialStatus))
		}
		fmt.Fprintf(w, "%s/%s\t%s\t%s\t%s\t%s\n", t.ClusterName, t.TenantName, t.CompatMode, t.OBVersion, t.Alias, strings.Join(accs, ", "))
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

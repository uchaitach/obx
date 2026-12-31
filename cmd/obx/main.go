package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/provision"
	"obtool/internal/search"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/transfer/quickexport"
	"obtool/internal/tui"
	"obtool/internal/version"
)

var (
	flagSocketPath      string
	flagConfigPath      string
	flagNonInteractive  bool
	flagPassphraseStdin bool
	flagUIMode          string
)

func main() {
	rootCmd := buildRootCmd()
	if err := rootCmd.Execute(); err != nil {
		if errors.Is(err, tui.ErrCancelled) {
			return
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
	tui.FlushNotice(os.Stderr)
}

func getSocketPath() string {
	if flagSocketPath != "" {
		return flagSocketPath
	}
	if envSock := os.Getenv("OBX_SOCKET"); envSock != "" {
		return envSock
	}
	if cfg, err := config.Load(flagConfigPath); err == nil && cfg.Daemon.SocketPath != "" {
		return cfg.Daemon.SocketPath
	}
	return "/run/obx/obxd.sock"
}

func newClient() *client.Client {
	return client.New(getSocketPath())
}

const chineseUsageTemplate = `用法:{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [子命令]{{end}}{{if gt (len .Aliases) 0}}

别名:
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

常用示例:
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}{{$cmds := .Commands}}{{if eq (len .Groups) 0}}

可用子命令:{{range $cmds}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{else}}{{range $group := .Groups}}{{$hasVisible := false}}{{range $cmds}}{{if and (eq .GroupID $group.ID) .IsAvailableCommand}}{{$hasVisible = true}}{{end}}{{end}}{{if $hasVisible}}

{{$group.Title}}:{{range $cmds}}{{if (and (eq .GroupID $group.ID) .IsAvailableCommand)}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{end}}{{if not .AllChildCommandsHaveGroup}}{{$hasUngrouped := false}}{{range $cmds}}{{if (and (eq .GroupID "") .IsAvailableCommand)}}{{$hasUngrouped = true}}{{end}}{{end}}{{if $hasUngrouped}}

其他命令:{{range $cmds}}{{if (and (eq .GroupID "") .IsAvailableCommand)}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

参数:
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

全局参数:
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasHelpSubCommands}}

补充帮助:{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

提示: 运行 "{{.CommandPath}} <子命令> -h" 查看具体子命令用法。{{end}}
`

func buildRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "obx",
		Short: "obx — OceanBase 跳板机轻量运维工作台",
		Long: "obx — OceanBase 跳板机轻量运维工作台\n" +
			"支持多集群/多版本（OB 2.x/3.x/4.x、MySQL/Oracle）免密连库、运维快查、安全导数与租户治理。\n" +
			"直接运行 `obx` 进入交互工作台；任意命令无参运行均自动进入对应交互菜单。",
		Example: "  obx                          打开交互式主工作台\n" +
			"  obx conn                     模糊搜索并免密连接租户\n" +
			"  obx cluster                  查看集群、配置 sys 凭证或本地下线\n" +
			"  obx onboard                  三层资产缺口发现与一键并发纳管\n" +
			"  obx --ui shell               切换为纯 Shell 编号菜单模式",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			tui.SetUIMode(flagUIMode)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runInteractiveDashboard()
		},
	}

	root.CompletionOptions.DisableDefaultCmd = true
	root.SetHelpCommand(&cobra.Command{Use: "help", Hidden: true})
	root.SetUsageTemplate(chineseUsageTemplate)

	root.PersistentFlags().StringVar(&flagSocketPath, "socket", "", "obxd Unix Socket 路径")
	root.PersistentFlags().StringVar(&flagConfigPath, "config", config.DefaultConfigPath, "配置文件路径")
	root.PersistentFlags().BoolVar(&flagNonInteractive, "non-interactive", false, "非交互脚本模式（缺参直接报错不挂起）")
	root.PersistentFlags().BoolVar(&flagPassphraseStdin, "passphrase-stdin", false, "从标准输入读取 Vault 密码（非交互安全传参）")
	root.PersistentFlags().StringVar(&flagUIMode, "ui", "auto", "交互界面模式: auto | tui | shell (可用 OBX_UI=shell)")
	_ = root.PersistentFlags().MarkHidden("socket")
	_ = root.PersistentFlags().MarkHidden("config")
	root.PersistentFlags().BoolP("help", "h", false, "查看帮助信息")

	root.AddGroup(
		&cobra.Group{ID: "daily", Title: "日常连接与查询"},
		&cobra.Group{ID: "assets", Title: "资产接入与纳管（仅 admin）"},
		&cobra.Group{ID: "security", Title: "凭据安全与审计（仅 admin）"},
		&cobra.Group{ID: "system", Title: "部署与系统维护"},
	)

	connCmd := buildConnCmd()
	inspectCmd := buildInspectCmd()
	execCmd := buildExecCmd()
	dumpCmd := buildDumpCmd()
	loadCmd := buildLoadCmd()
	taskCmd := buildTaskCmd()
	tenantCmd := buildTenantCmd()
	connCmd.GroupID = "daily"
	inspectCmd.GroupID = "daily"
	execCmd.GroupID = "daily"
	dumpCmd.GroupID = "daily"
	loadCmd.GroupID = "daily"
	taskCmd.GroupID = "daily"
	tenantCmd.GroupID = "daily"

	ocpCmd := buildOCPCmd()
	clusterCmd := buildClusterCmd()
	onboardCmd := buildOnboardCmd()
	filterCmd := buildFilterCmd()
	ocpCmd.GroupID = "assets"
	clusterCmd.GroupID = "assets"
	onboardCmd.GroupID = "assets"
	filterCmd.GroupID = "assets"

	secretCmd := buildSecretCmd()
	auditCmd := buildAuditCmd()
	keyCmd := buildKeyCmd()
	secretCmd.GroupID = "security"
	auditCmd.GroupID = "security"
	keyCmd.GroupID = "security"

	initCmd := buildInitCmd()
	upgradeCmd := buildUpgradeCmd()
	toolCmd := buildToolCmd()
	transferPolicyCmd := buildTransferPolicyCmd()
	guardCmd := buildGuardCmd()
	templateCmd := buildTemplateCmd()
	baselineCmd := buildBaselineCmd()
	verCmd := &cobra.Command{
		Use:     "version",
		Short:   "显示版本与 Git 构建信息",
		GroupID: "system",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("obx %s\n", version.Full())
		},
	}
	initCmd.GroupID = "system"
	upgradeCmd.GroupID = "system"
	toolCmd.GroupID = "system"
	transferPolicyCmd.GroupID = "system"
	guardCmd.GroupID = "system"
	templateCmd.GroupID = "system"
	baselineCmd.GroupID = "assets"

	root.AddCommand(
		connCmd, inspectCmd, execCmd, dumpCmd, loadCmd, taskCmd, tenantCmd, clusterCmd, ocpCmd, onboardCmd, filterCmd, baselineCmd,
		secretCmd, auditCmd, keyCmd, initCmd, upgradeCmd, toolCmd, transferPolicyCmd, guardCmd, templateCmd, verCmd,
	)

	// Dynamically hide restricted commands in --help based on obxd session profile when daemon is reachable
	if prof, err := newClient().SessionProfile(context.Background()); err == nil {
		if !prof.CanLoad {
			loadCmd.Hidden = true
		}
		if prof.Role != auth.RoleAdmin {
			hideAdminInspectSubcommands(inspectCmd)
			clusterCmd.Hidden = true
			ocpCmd.Hidden = true
			onboardCmd.Hidden = true
			filterCmd.Hidden = true
			baselineCmd.Hidden = true
			secretCmd.Hidden = true
			keyCmd.Hidden = true
			auditCmd.Hidden = true
			toolCmd.Hidden = true
			transferPolicyCmd.Hidden = true
			guardCmd.Hidden = true
			templateCmd.Hidden = true
			initCmd.Hidden = true
			upgradeCmd.Hidden = true
		}
	}

	return root
}

func runInteractiveDashboard() error {
	ctx := context.Background()
	cli := newClient()
	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		return fmt.Errorf("无法连接 obxd (%s): %w\n提示: 请确认 obxd 服务已启动，或执行 obx init --env test|prod 初始化环境", getSocketPath(), err)
	}

	return tui.RunMenuLoop(ctx, *prof, func(menuID string) (bool, error) {
		switch menuID {
		case "connect":
			return true, doConnectInteractive(ctx, cli, prof, "", "")
		case "inspect":
			return true, runInspectHubMenu(ctx, cli, prof)
		case "dump":
			return true, runDumpWizard(ctx, cli, prof, "")
		case "load":
			return true, runLoadWizard(ctx, cli, prof, "")
		case "tasks":
			return true, runTaskCenterMenu(ctx, cli, prof)
		case "provision":
			return true, runProvisionHubMenu(ctx, cli)
		case "baseline":
			return true, runBaselineManagerMenu(ctx, cli)
		case "secret_reveal":
			return true, doRevealInteractive(ctx, cli, prof)
		case "assets":
			return true, runAssetRegistryMenu(ctx, cli, prof)
		case "admin_center":
			return true, runAdminCenterMenu(ctx, cli, prof)
		default:
			fmt.Printf("\n[%s] 未知菜单项。\n", menuID)
			waitEnter()
			return true, nil
		}
	})
}

func waitEnter() {
	fmt.Print("\n按 Enter 返回主菜单...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func buildConnCmd() *cobra.Command {
	var accountTarget string
	cmd := &cobra.Command{
		Use:   "conn [tenant#cluster | query]",
		Short: "免密连接 OceanBase 租户（支持模糊检索与同名防误连）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			query := ""
			if len(args) == 1 {
				query = args[0]
			}
			return doConnectInteractive(ctx, cli, prof, query, accountTarget)
		},
	}
	cmd.Flags().StringVarP(&accountTarget, "user", "u", "", "指定连接账号名或角色快捷名（ro / biz / admin）")
	return cmd
}

func doConnectInteractive(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, query, accountTarget string) error {
	tenants, err := cli.ListTenants(ctx)
	if err != nil {
		return err
	}
	if len(tenants) == 0 {
		if prof != nil && prof.Role == auth.RoleAdmin {
			return fmt.Errorf("当前暂无已纳管租户，请先在「资产与纳管中心」完成集群与租户纳管")
		}
		return fmt.Errorf("当前暂无可用租户，请联系管理员完成纳管")
	}

	var target *protocol.TenantSummary
	if query == "" {
		if flagNonInteractive || !term.IsTerminal(int(os.Stdin.Fd())) {
			return fmt.Errorf("非交互模式下必须显式指定 <tenant#cluster>")
		}
		target, err = tui.PickTenantInteractive("选择要连接的租户", tenants, "")
		if err != nil || target == nil {
			return err
		}
	} else {
		kind, single, cands := search.ResolveTarget(tenants, query)
		switch kind {
		case search.ResolveNone:
			return fmt.Errorf("未找到匹配 %q 的租户", query)
		case search.ResolveSingle:
			target = single
		case search.ResolveAmbiguous:
			if flagNonInteractive || !term.IsTerminal(int(os.Stdin.Fd())) {
				var names []string
				for _, c := range cands {
					names = append(names, tenantref.Format(c.ClusterName, c.TenantName))
				}
				return fmt.Errorf("匹配到多个租户 (%s)，请使用 <tenant#cluster> 精确指定", strings.Join(names, ", "))
			}
			target, err = tui.PickTenantInteractive(fmt.Sprintf("命中多个同名/相似租户 (%q)，请选择目标", query), cands, "")
			if err != nil || target == nil {
				return err
			}
		}
	}

	if accountTarget == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
		acc, err := tui.PickAccountInteractive(*target, prof.AllowedAccountRoles)
		if err != nil {
			return err
		}
		if acc == nil {
			return nil
		}
		accountTarget = acc.Username
	}

	var manualPwd string
	for _, a := range target.Accounts {
		if (a.Username == accountTarget || a.RoleType == accountTarget) && a.CredentialStatus == "unmanaged" {
			if prof.AllowManualPwdInTest && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				manualPwd, err = promptHidden(fmt.Sprintf("测试环境未纳管账号 %s 临时密码（仅本次使用，不落盘）: ", a.Username))
				if err != nil {
					return err
				}
			}
			break
		}
	}

	code, err := cli.ConnectPTY(protocol.ConnectPTYReq{
		ClusterName:    target.ClusterName,
		TenantName:     target.TenantName,
		AccountTarget:  accountTarget,
		ManualPassword: manualPwd,
	})
	manualPwd = ""
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("obclient 退出码 %d", code)
	}
	return nil
}

func buildExecCmd() *cobra.Command {
	var userFlag, dbFlag, sqlFlag, fileFlag, outFlag string
	var strongReadFlag bool
	cmd := &cobra.Command{
		Use:   "exec <tenant#cluster>",
		Short: "免密执行单条 SQL 或 SQL 文件（支持 -o 直出 Excel/CSV/SQL/MD/TXT/JSON）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if sqlFlag == "" && fileFlag == "" {
				return fmt.Errorf("必须指定 -e <sql> 或 -f <file>")
			}
			sqlText := sqlFlag
			if fileFlag != "" {
				b, err := os.ReadFile(fileFlag)
				if err != nil {
					return err
				}
				sqlText = string(b)
			}
			ctx := context.Background()
			cli := newClient()
			tenants, err := cli.ListTenants(ctx)
			if err != nil {
				return err
			}
			kind, target, cands := search.ResolveTarget(tenants, args[0])
			if kind != search.ResolveSingle || target == nil {
				if kind == search.ResolveAmbiguous {
					var names []string
					for _, c := range cands {
						names = append(names, tenantref.Format(c.ClusterName, c.TenantName))
					}
					return fmt.Errorf("匹配到多个租户 (%s)，请使用 <tenant#cluster> 精确指定", strings.Join(names, ", "))
				}
				return fmt.Errorf("未找到租户 %q", args[0])
			}
			if strings.TrimSpace(outFlag) != "" {
				absOut, err := filepath.Abs(strings.TrimSpace(outFlag))
				if err != nil {
					return err
				}
				fmtName, err := inferQuickFormatOrError(absOut, "")
				if err != nil {
					return err
				}
				dumpReq := protocol.TransferDumpReq{
					Engine:        "quick",
					ClusterName:   target.ClusterName,
					TenantName:    target.TenantName,
					AccountTarget: userFlag,
					Database:      dbFlag,
					ContentMode:   "query",
					Format:        fmtName,
					QuerySQL:      sqlText,
					OutputPath:    absOut,
				}
				if strongReadFlag {
					f := false
					dumpReq.WeakReadOverride = &f
				}
				task, err := cli.StartDump(ctx, dumpReq)
				if err != nil {
					return err
				}
				return watchTransferTask(ctx, cli, task.ID, false)
			}
			resp, err := cli.ExecSQL(ctx, protocol.ExecReq{
				ClusterName:   target.ClusterName,
				TenantName:    target.TenantName,
				AccountTarget: userFlag,
				Database:      dbFlag,
				SQL:           sqlText,
				StrongRead:    strongReadFlag,
			})
			if err != nil {
				return err
			}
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
			return nil
		},
	}
	cmd.Flags().StringVarP(&userFlag, "user", "u", "", "指定连接账号名或角色快捷名（ro / biz / admin）")
	cmd.Flags().StringVarP(&dbFlag, "database", "D", "", "默认数据库")
	cmd.Flags().StringVarP(&sqlFlag, "execute", "e", "", "要执行的 SQL")
	cmd.Flags().StringVarP(&fileFlag, "file", "f", "", "SQL 脚本文件")
	cmd.Flags().StringVarP(&outFlag, "out", "o", "", "将查询结果导出为单文件 (.xlsx/.csv/.sql/.md/.txt/.json)")
	cmd.Flags().BoolVar(&strongReadFlag, "strong-read", false, "强制强一致读（覆盖 prod 下只读账号默认弱读，仅 admin/operator 有效）")
	return cmd
}

func buildDumpCmd() *cobra.Command {
	var engineFlag, userFlag, dbFlag, modeFlag, formatFlag, tablesFlag, excludeFlag string
	var querySQLFlag, whereFlag, outFlag, splitterFlag, quoteFlag, encFlag, memFlag, toolVerFlag string
	var threadFlag, blockSizeFlag int
	var allFlag, skipHeaderFlag, compressFlag, weakReadFlag, includeDDLFlag, bgFlag, verboseFlag, skipPreflightFlag bool

	cmd := &cobra.Command{
		Use:   "dump [tenant#cluster]",
		Short: "数据导出（轻量单文件导出 / 专业 obdumper 目录导出）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			preTarget := ""
			if len(args) == 1 {
				preTarget = args[0]
			}
			if (preTarget == "" || (dbFlag == "" && querySQLFlag == "")) && isInteractiveTTY() {
				return runDumpWizard(ctx, cli, prof, preTarget)
			}
			if preTarget == "" || outFlag == "" {
				return fmt.Errorf("非交互导出必须指定 <tenant#cluster> 与 -o/--out 输出路径（或无参进入交互向导）")
			}
			tenants, err := cli.ListTenants(ctx)
			if err != nil {
				return err
			}
			kind, target, _ := search.ResolveTarget(tenants, preTarget)
			if kind != search.ResolveSingle || target == nil {
				return fmt.Errorf("未能唯一匹配租户 %q，请使用 <tenant#cluster>", preTarget)
			}
			absOut, err := filepath.Abs(outFlag)
			if err != nil {
				return err
			}
			eng := strings.ToLower(strings.TrimSpace(engineFlag))
			if eng == "" {
				if quickexport.FormatFromPath(absOut) != "" {
					eng = "quick"
				} else {
					eng = "obdumper"
				}
			}
			fmtName := strings.ToLower(strings.TrimSpace(formatFlag))
			if fmtName == "" {
				if eng == "quick" {
					fmtName, err = inferQuickFormatOrError(absOut, "")
					if err != nil {
						return err
					}
				} else {
					fmtName = "csv"
				}
			}
			cmode := strings.ToLower(strings.TrimSpace(modeFlag))
			if cmode == "" {
				if strings.TrimSpace(querySQLFlag) != "" {
					cmode = "query"
				} else {
					cmode = "data"
				}
			}
			req := protocol.TransferDumpReq{
				Engine:          eng,
				ClusterName:     target.ClusterName,
				TenantName:      target.TenantName,
				AccountTarget:   userFlag,
				Database:        dbFlag,
				ContentMode:     cmode,
				Format:          fmtName,
				AllObjects:      allFlag,
				ObjectNames:     splitCSVNonEmpty(tablesFlag),
				ExcludeTables:   splitCSVNonEmpty(excludeFlag),
				QuerySQL:        querySQLFlag,
				Where:           whereFlag,
				OutputPath:      absOut,
				ColumnSplitter:  splitterFlag,
				ColumnQuote:     quoteFlag,
				FileEncoding:    encFlag,
				BlockSizeMB:     blockSizeFlag,
				SkipHeader:      skipHeaderFlag,
				Compress:        compressFlag,
				WeakRead:        weakReadFlag,
				Thread:          threadFlag,
				Mem:             memFlag,
				ToolVersion:     toolVerFlag,
				IncludeDDLInSQL: includeDDLFlag,
				Background:      bgFlag,
				Verbose:         verboseFlag,
			}
			if cmd.Flags().Changed("weak-read") {
				v := weakReadFlag
				req.WeakReadOverride = &v
			}
			if !skipPreflightFlag {
				pf, err := cli.TransferPreflight(ctx, protocol.TransferPreflightReq{TaskType: "dump", Dump: &req})
				if err != nil {
					return err
				}
				if !pf.OK {
					printPreflightSummary("导出", pf, req.ClusterName, req.TenantName, req.Database, req.OutputPath, true)
					return fmt.Errorf("导出前置预检未通过，请先修正上述错误项")
				}
			}
			task, err := cli.StartDump(ctx, req)
			if err != nil {
				return err
			}
			if bgFlag {
				fmt.Printf("task_id=%s\nstatus=%s\noutput=%s\n", task.ID, task.Status, task.OutputOrInput)
				return nil
			}
			return watchTransferTask(ctx, cli, task.ID, verboseFlag)
		},
	}
	cmd.Flags().StringVar(&engineFlag, "engine", "", "导出模式: quick（轻量单文件）| obdumper（专业目录）；默认按输出路径推断")
	cmd.Flags().StringVarP(&userFlag, "user", "u", "", "连接账号或角色")
	cmd.Flags().StringVarP(&dbFlag, "database", "D", "", "目标库名/Schema")
	cmd.Flags().StringVar(&modeFlag, "mode", "", "导出内容: data | ddl | ddl_data | query")
	cmd.Flags().StringVar(&formatFlag, "format", "", "导出格式: quick(xlsx/csv/sql/md/txt/json) | obdumper(csv/sql/cut/ddl)")
	cmd.Flags().StringVar(&tablesFlag, "tables", "", "指定导出的表名列表（逗号分隔）")
	cmd.Flags().BoolVar(&allFlag, "all", false, "导出整库全部对象（仅专业导出）")
	cmd.Flags().StringVar(&excludeFlag, "exclude-table", "", "排除的表名列表（逗号分隔）")
	cmd.Flags().StringVar(&querySQLFlag, "query-sql", "", "自定义 SELECT 查询语句导出")
	cmd.Flags().StringVar(&whereFlag, "where", "", "WHERE 过滤条件")
	cmd.Flags().StringVarP(&outFlag, "out", "o", "", "输出路径：轻量导出填文件路径，专业导出填目录路径")
	cmd.Flags().StringVar(&splitterFlag, "column-splitter", "", "列分隔符")
	cmd.Flags().StringVar(&quoteFlag, "column-quote", "", "字段定界符（obdumper < 4.3.5 自动适配）")
	cmd.Flags().StringVar(&encFlag, "encoding", "", "文件编码 (UTF-8 | GBK)")
	cmd.Flags().IntVar(&blockSizeFlag, "block-size", 0, "分片大小 (MB)")
	cmd.Flags().BoolVar(&skipHeaderFlag, "skip-header", false, "不写表头行")
	cmd.Flags().BoolVar(&compressFlag, "compress", false, "启用 GZIP 压缩")
	cmd.Flags().BoolVar(&weakReadFlag, "weak-read", false, "启用弱一致性读")
	cmd.Flags().IntVar(&threadFlag, "thread", 0, "并发线程数（受角色安全配额封顶）")
	cmd.Flags().StringVar(&memFlag, "mem", "", "JVM 内存上限（如 2G/4G）")
	cmd.Flags().StringVar(&toolVerFlag, "tool-version", "", "显式指定 obdumper 版本标签（仅 admin）")
	cmd.Flags().BoolVar(&includeDDLFlag, "include-ddl", false, "轻量 .sql 导出时附带建表 DDL")
	cmd.Flags().BoolVar(&bgFlag, "bg", false, "后台执行并立即返回任务 ID")
	cmd.Flags().BoolVar(&verboseFlag, "verbose", false, "完成后输出详细任务日志")
	cmd.Flags().BoolVar(&skipPreflightFlag, "skip-preflight", false, "跳过 CLI 侧预检直接提交（仍受服务端强校验）")
	return cmd
}

func buildLoadCmd() *cobra.Command {
	var userFlag, dbFlag, srcTypeFlag, modeFlag, formatFlag, tablesFlag, remapFlag string
	var inputFlag, splitterFlag, quoteFlag, encFlag, dateFmtFlag, memFlag, toolVerFlag, confirmTargetFlag string
	var skipHeaderFlag, skipFooterFlag, maxErrFlag, maxDiscFlag, maxTPSFlag, batchFlag, threadFlag int
	var bgFlag, verboseFlag, skipPreflightFlag bool

	cmd := &cobra.Command{
		Use:   "load [tenant#cluster]",
		Short: "安全追加数据导入（生产默认仅 admin，禁止清表/覆盖/直写）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			if !prof.CanLoad {
				return fmt.Errorf("当前环境 (%s) 角色 %s 无数据导入权限（生产环境默认仅 admin 角色可执行）", prof.Env, prof.Role)
			}
			preTarget := ""
			if len(args) == 1 {
				preTarget = args[0]
			}
			if (preTarget == "" || inputFlag == "") && isInteractiveTTY() {
				return runLoadWizard(ctx, cli, prof, preTarget)
			}
			if preTarget == "" || inputFlag == "" || dbFlag == "" {
				return fmt.Errorf("非交互导入必须指定 <tenant#cluster>、-D <db> 与 -f <input>（或无参进入交互向导）")
			}
			tenants, err := cli.ListTenants(ctx)
			if err != nil {
				return err
			}
			kind, target, _ := search.ResolveTarget(tenants, preTarget)
			if kind != search.ResolveSingle || target == nil {
				return fmt.Errorf("未能唯一匹配租户 %q，请使用 <tenant#cluster>", preTarget)
			}
			absIn, err := filepath.Abs(inputFlag)
			if err != nil {
				return err
			}
			if !tenantref.Confirms(confirmTargetFlag, target.ClusterName, target.TenantName) {
				return fmt.Errorf("目标二次确认未通过：非交互导入必须显式传入 --confirm-target %s", tenantref.ShellArg(target.ClusterName, target.TenantName))
			}
			req := protocol.TransferLoadReq{
				ClusterName:    target.ClusterName,
				TenantName:     target.TenantName,
				AccountTarget:  userFlag,
				Database:       dbFlag,
				SourceType:     firstNonEmptyStr(srcTypeFlag, "dump_dir"),
				InputPath:      absIn,
				ContentMode:    firstNonEmptyStr(modeFlag, "data"),
				Format:         firstNonEmptyStr(formatFlag, "csv"),
				TableNames:     splitCSVNonEmpty(tablesFlag),
				RemapTables:    parseRemapPairs(remapFlag),
				ColumnSplitter: splitterFlag,
				ColumnQuote:    quoteFlag,
				FileEncoding:   encFlag,
				SkipHeader:     skipHeaderFlag,
				SkipFooter:     skipFooterFlag,
				DateFormat:     dateFmtFlag,
				MaxErrors:      maxErrFlag,
				MaxDiscards:    maxDiscFlag,
				MaxTPS:         maxTPSFlag,
				BatchSize:      batchFlag,
				Thread:         threadFlag,
				Mem:            memFlag,
				ToolVersion:    toolVerFlag,
				ConfirmTarget:  confirmTargetFlag,
				Background:     bgFlag,
				Verbose:        verboseFlag,
			}
			if !skipPreflightFlag {
				pf, err := cli.TransferPreflight(ctx, protocol.TransferPreflightReq{TaskType: "load", Load: &req})
				if err != nil {
					return err
				}
				if !pf.OK {
					printPreflightSummary("导入", pf, req.ClusterName, req.TenantName, req.Database, req.InputPath, true)
					return fmt.Errorf("导入前置预检未通过，请先修正上述错误项")
				}
			}
			task, err := cli.StartLoad(ctx, req)
			if err != nil {
				return err
			}
			if bgFlag {
				fmt.Printf("task_id=%s\nstatus=%s\ninput=%s\n", task.ID, task.Status, task.OutputOrInput)
				return nil
			}
			return watchTransferTask(ctx, cli, task.ID, verboseFlag)
		},
	}
	cmd.Flags().StringVarP(&userFlag, "user", "u", "", "连接账号或角色")
	cmd.Flags().StringVarP(&dbFlag, "database", "D", "", "目标库名/Schema")
	cmd.Flags().StringVar(&srcTypeFlag, "source-type", "dump_dir", "导入源类型: dump_dir | external_csv | sql_file")
	cmd.Flags().StringVarP(&inputFlag, "file", "f", "", "导入目录或文件路径")
	cmd.Flags().StringVar(&modeFlag, "mode", "data", "导入内容: data | ddl | ddl_data")
	cmd.Flags().StringVar(&formatFlag, "format", "csv", "文件格式: csv | sql | cut | ddl")
	cmd.Flags().StringVar(&tablesFlag, "tables", "", "目标表名列表（逗号分隔）")
	cmd.Flags().StringVar(&remapFlag, "remap-table", "", "表名映射 old1:new1,old2:new2（需 obloader >= 4.3.7）")
	cmd.Flags().StringVar(&splitterFlag, "column-splitter", "", "列分隔符")
	cmd.Flags().StringVar(&quoteFlag, "column-quote", "", "字段定界符")
	cmd.Flags().StringVar(&encFlag, "encoding", "", "文件编码 (UTF-8 | GBK)")
	cmd.Flags().IntVar(&skipHeaderFlag, "skip-header", 0, "跳过表头行数（obloader < 5.0 仅支持填 1，即跳过首行）")
	cmd.Flags().IntVar(&skipFooterFlag, "skip-footer", 0, "跳过表尾行数（需 obloader >= 5.0）")
	cmd.Flags().StringVar(&dateFmtFlag, "date-format", "", "日期时间格式")
	cmd.Flags().IntVar(&maxErrFlag, "max-errors", 0, "最大允许错误行数")
	cmd.Flags().IntVar(&maxDiscFlag, "max-discards", 0, "最大允许丢弃行数")
	cmd.Flags().IntVar(&maxTPSFlag, "max-tps", 0, "最大写入 TPS 限流")
	cmd.Flags().IntVar(&batchFlag, "batch", 0, "批提交大小")
	cmd.Flags().IntVar(&threadFlag, "thread", 0, "并发线程数")
	cmd.Flags().StringVar(&memFlag, "mem", "", "JVM 内存上限")
	cmd.Flags().StringVar(&toolVerFlag, "tool-version", "", "显式指定 obloader 版本标签（仅 admin）")
	cmd.Flags().StringVar(&confirmTargetFlag, "confirm-target", "", "强制二次确认目标（精确输入 tenant#cluster，兼容 cluster/tenant）")
	cmd.Flags().BoolVar(&bgFlag, "bg", false, "后台执行并立即返回任务 ID")
	cmd.Flags().BoolVar(&verboseFlag, "verbose", false, "完成后输出详细任务日志")
	cmd.Flags().BoolVar(&skipPreflightFlag, "skip-preflight", false, "跳过 CLI 侧预检直接提交")
	return cmd
}

func buildTaskCmd() *cobra.Command {
	taskCmd := &cobra.Command{
		Use:   "task",
		Short: "导数任务中心（进度查看、日志与取消中止）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			if isInteractiveTTY() {
				return runTaskCenterMenu(ctx, cli, prof)
			}
			tasks, err := cli.ListTransferTasks(ctx, "", 50)
			if err != nil {
				return err
			}
			printTransferTasksTable(tasks, prof.Role == auth.RoleAdmin)
			return nil
		},
	}

	var statusFlag string
	var limitFlag int
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "查看导数任务列表（非 admin 仅看本人任务）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			tasks, err := cli.ListTransferTasks(ctx, statusFlag, limitFlag)
			if err != nil {
				return err
			}
			printTransferTasksTable(tasks, prof.Role == auth.RoleAdmin)
			return nil
		},
	}
	listCmd.Flags().StringVar(&statusFlag, "status", "", "按状态筛选 (running | success | failed | canceled)")
	listCmd.Flags().IntVar(&limitFlag, "limit", 50, "最大返回条数")

	var tailFlag int
	logsCmd := &cobra.Command{
		Use:   "logs <task_id>",
		Short: "查看指定导数任务日志",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := newClient().GetTransferTaskLogs(context.Background(), args[0], tailFlag)
			if err != nil {
				return err
			}
			fmt.Printf("Task: %s | Status: %s\n", resp.TaskID, resp.Status)
			if resp.ProgressLine != "" {
				fmt.Printf("Progress: %s\n", resp.ProgressLine)
			}
			fmt.Println("----------------------------------------")
			fmt.Print(resp.Content)
			if !strings.HasSuffix(resp.Content, "\n") {
				fmt.Println()
			}
			return nil
		},
	}
	logsCmd.Flags().IntVar(&tailFlag, "tail", 120, "显示日志末尾行数")

	cancelCmd := &cobra.Command{
		Use:   "cancel <task_id>",
		Short: "中止运行中的导数任务并停止后台进程（不回滚已写入数据）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClient().CancelTransferTask(context.Background(), args[0]); err != nil {
				return err
			}
			fmt.Printf("✓ 已发送中止信号给任务 %s\n", args[0])
			return nil
		},
	}

	taskCmd.AddCommand(listCmd, logsCmd, cancelCmd)
	return taskCmd
}

func buildTenantCmd() *cobra.Command {
	tenantCmd := &cobra.Command{
		Use:   "tenant",
		Short: "租户台账管理（无参进入交互列表菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			return runTenantInteractiveMenu(ctx, cli, prof)
		},
	}
	var listStatus string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "查看已纳管租户清单",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListTenantsByStatus(cmd.Context(), listStatus)
			if err != nil {
				return err
			}
			printTenantsTable(list)
			return nil
		},
	}

	listCmd.Flags().StringVar(&listStatus, "status", "", "租户状态（active、missing 或 all，默认隐藏已失效租户）")

	var delYes bool
	delCmd := &cobra.Command{
		Use:   "delete <tenant#cluster>",
		Short: "从跳板机本地台账下线/删除租户及密文（仅 admin，绝不动远端 OB）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cluster, tenant, ok := tenantref.Parse(args[0])
			if !ok {
				return fmt.Errorf("目标格式必须为 <tenant#cluster>")
			}
			target := tenantref.Format(cluster, tenant)
			ctx := context.Background()
			cli := newClient()
			if !delYes {
				if !isInteractiveTTY() {
					return fmt.Errorf("非交互模式执行删除必须显式传入 --yes")
				}
				if !confirmTypedName(fmt.Sprintf("即将从本地台账下线租户 %q 及关联账号密文。", target), tenant) {
					return nil
				}
			}
			resp, err := callWithVaultGuard(ctx, "从本地下线租户 "+target, func(gctx context.Context) (*protocol.TenantDeleteResp, error) {
				return cli.DeleteTenant(gctx, cluster, tenant)
			})
			if err != nil {
				return err
			}
			fmt.Printf("✓ 已从本地下线租户 %s（清理账号 %d 个，历史任务记录 %d 条）\n", tenantref.Format(resp.ClusterName, resp.TenantName), resp.DeletedAccounts, resp.DeletedTasks)
			return nil
		},
	}
	delCmd.Flags().BoolVarP(&delYes, "yes", "y", false, "跳过名称二次确认（适合脚本自动化）")

	var crCluster, crName, crNames, crEnvSuffixes, crAlias, crMode, crWorkload, crUnitSpec, crPrimaryZone, crCharset, crCollation, crLoadType, crBaseline string
	var crBizDBs, crBizUsers, crAdminStrat, crAdminPreset, crBizPwdStrat string
	var crDryRun, crVerbose, crNoBaseline, crNoLoadType bool
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "通过 OCP 标准化创建新租户（无参进入交互向导）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			isBatch := strings.TrimSpace(crNames) != "" || strings.TrimSpace(crEnvSuffixes) != ""
			if crName == "" && !isBatch && isInteractiveTTY() {
				return runProvisionWizard(ctx, cli, prof, crCluster)
			}
			if isBatch && prof.Env != "test" {
				return fmt.Errorf("批量创建多租户（--names / --env-suffixes）仅支持 test 环境")
			}
			if crCluster == "" || crUnitSpec == "" || (!isBatch && crName == "") {
				return fmt.Errorf("非交互建租户时 --cluster、--name、--unit-spec 必填（批量可传 --names 或 --name+<--env-suffixes>，无参进入交互向导）")
			}

			effectiveBizPwdStrat := strings.TrimSpace(crBizPwdStrat)
			if effectiveBizPwdStrat == "" {
				if prof.Env == "test" {
					effectiveBizPwdStrat = "same_as_username"
				} else {
					effectiveBizPwdStrat = "random"
				}
			}

			var meta *protocol.ProvisionMetaResp
			if isBatch || crPrimaryZone == "" {
				meta, err = cli.GetProvisionMeta(ctx, crCluster)
				if err != nil {
					return err
				}
			}
			if crPrimaryZone == "" {
				if len(meta.PrimaryZoneOptions) == 0 {
					return fmt.Errorf("未从 OCP 获取到集群 %s 的 Primary Zone 推荐项", crCluster)
				}
				crPrimaryZone = meta.PrimaryZoneOptions[0].PrimaryZone
			}

			dbs := splitCSVNonEmpty(crBizDBs)
			rawBizUsers := splitCSVNonEmpty(crBizUsers)
			baseReq := protocol.ProvisionReq{
				ClusterName:      crCluster,
				TenantName:       crName,
				SystemAlias:      firstNonEmptyStr(crAlias, crName),
				CompatMode:       firstNonEmptyStr(crMode, "mysql"),
				WorkloadType:     crWorkload,
				UnitSpecName:     crUnitSpec,
				PrimaryZone:      crPrimaryZone,
				Charset:          firstNonEmptyStr(crCharset, "utf8mb4"),
				Collation:        crCollation,
				OCPLoadType:      crLoadType,
				SkipLoadType:     crNoLoadType,
				BaselineName:     crBaseline,
				SkipBaseline:     crNoBaseline,
				BizDatabases:     dbs,
				AdminPwdStrategy: crAdminStrat,
				AdminPwdPreset:   crAdminPreset,
				Verbose:          crVerbose,
			}

			if isBatch {
				batchNames, berr := provision.ExpandBatchTenantNames(splitCSVNonEmpty(crNames), crName, splitCSVNonEmpty(crEnvSuffixes))
				if berr != nil {
					return berr
				}
				existingSet := make(map[string]string, len(meta.ExistingTenants))
				for _, et := range meta.ExistingTenants {
					existingSet[strings.ToLower(strings.TrimSpace(et))] = et
				}
				for _, bn := range batchNames {
					if orig, dup := existingSet[strings.ToLower(bn)]; dup {
						return fmt.Errorf("集群 %s 中已存在同名租户 %q，无法批量创建", crCluster, orig)
					}
				}
				isQuick := len(dbs) == 0 && len(rawBizUsers) == 0
				batchReqs := buildBatchProvisionReqsForNames(
					baseReq, meta, batchNames, strings.TrimSpace(crAlias) == "",
					dbs, rawBizUsers, effectiveBizPwdStrat, nil, isQuick,
				)
				batchPlans, perr := planBatchProvisionReqs(ctx, cli, batchReqs)
				if perr != nil {
					return perr
				}
				if crDryRun {
					printBatchProvisionDryRunSummary(meta, batchPlans)
					if crVerbose {
						printBatchDryRunSQLPreview(batchPlans)
					}
					return nil
				}
				printBatchProvisionDryRunSummary(meta, batchPlans)
				return executeBatchProvision(ctx, cli, batchReqs, crVerbose)
			}

			var bizUsers []protocol.ProvisionBizUserSpec
			if len(rawBizUsers) == 0 {
				uName := crName
				if strings.EqualFold(baseReq.CompatMode, "oracle") {
					uName = strings.ToUpper(uName)
				}
				var boundDBs []string
				if !strings.EqualFold(baseReq.CompatMode, "oracle") {
					boundDBs = append([]string(nil), dbs...)
				}
				bizUsers = append(bizUsers, protocol.ProvisionBizUserSpec{
					Username:         uName,
					Databases:        boundDBs,
					PasswordStrategy: effectiveBizPwdStrat,
				})
			} else {
				for _, u := range rawBizUsers {
					bizUsers = append(bizUsers, protocol.ProvisionBizUserSpec{
						Username:         u,
						Databases:        dbs,
						PasswordStrategy: effectiveBizPwdStrat,
					})
				}
			}
			baseReq.BizUsers = bizUsers

			if crDryRun {
				plan, err := cli.PlanProvision(ctx, baseReq)
				if err != nil {
					return err
				}
				printProvisionDryRunCard(plan)
				return nil
			}
			resp, err := callWithVaultGuard(ctx, "标准化创建租户 "+tenantref.Format(baseReq.ClusterName, baseReq.TenantName), func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
				return cli.ExecuteProvision(gctx, baseReq)
			})
			if err != nil {
				return err
			}
			printProvisionExecSummary(ctx, cli, resp, crVerbose, true)
			return nil
		},
	}
	createCmd.Flags().StringVar(&crCluster, "cluster", "", "目标 OCP 集群名称")
	createCmd.Flags().StringVar(&crName, "name", "", "新租户名称（搭配 --env-suffixes 时作为前缀）")
	createCmd.Flags().StringVar(&crNames, "names", "", "仅 test 环境：批量创建多个租户名（逗号分隔）")
	createCmd.Flags().StringVar(&crEnvSuffixes, "env-suffixes", "", "仅 test 环境：配合 --name 展开环境后缀（如 dev,sit,uat）")
	createCmd.Flags().StringVar(&crAlias, "system", "", "业务系统名称（存入别名并用于安全交付单）")
	createCmd.Flags().StringVar(&crMode, "mode", "mysql", "兼容模式 (mysql | oracle)")
	createCmd.Flags().StringVar(&crWorkload, "workload", "", "OB >= 4.4 业务负载场景 (oltp | htap | olap；OB < 4.4 无需指定)")
	createCmd.Flags().StringVar(&crUnitSpec, "unit-spec", "", "OCP Unit 规格名 (如 4C16G)")
	createCmd.Flags().StringVar(&crPrimaryZone, "primary-zone", "", "Primary Zone 分号序列（留空自动按双主 Zone 租户数均衡推荐）")
	createCmd.Flags().StringVar(&crCharset, "charset", "utf8mb4", "租户字符集 (utf8mb4 | gbk | gb18030)")
	createCmd.Flags().StringVar(&crCollation, "collation", "", "租户字符序（仅 MySQL 模式，留空按字符集自动使用默认字符序）")
	createCmd.Flags().StringVar(&crLoadType, "load-type", "", "OB >= 4.2.5 OCP loadType 覆盖项 (EXPRESS_OLTP|COMPLEX_OLTP|HTAP|OLAP|KV)")
	createCmd.Flags().BoolVar(&crNoLoadType, "no-load-type", false, "OB >= 4.2.5 显式不传 loadType 给 OCP")
	createCmd.Flags().StringVar(&crBaseline, "baseline", "", "指定基线模板名称（留空自动匹配）")
	createCmd.Flags().BoolVar(&crNoBaseline, "no-baseline", false, "显式跳过套用基线参数与全局变量")
	createCmd.Flags().StringVar(&crBizDBs, "biz-dbs", "", "MySQL 业务库名列表（逗号分隔，批量支持 {tenant} 占位符）")
	createCmd.Flags().StringVar(&crBizUsers, "biz-users", "", "业务用户名列表（逗号分隔，批量支持 {tenant} 占位符）")
	createCmd.Flags().StringVar(&crBizPwdStrat, "biz-pwd-strategy", "", "业务用户密码策略 (random | same_as_username；留空时 test 默认 same_as_username(小写)，prod 默认 random)")
	createCmd.Flags().StringVar(&crAdminStrat, "admin-pwd-strategy", "", "管理员密码策略 (vault_preset | random)")
	createCmd.Flags().StringVar(&crAdminPreset, "admin-pwd-preset", "", "管理员绑定的预存密码名")
	createCmd.Flags().BoolVar(&crDryRun, "dry-run", false, "仅输出 Dry-Run 确认卡片，不执行")
	createCmd.Flags().BoolVar(&crVerbose, "verbose", false, "输出详细脱敏执行 SQL")

	resumeCmd := &cobra.Command{
		Use:   "resume [job_id]",
		Short: "断点续跑未完成的建租户任务（仅 admin，不触碰外部老租户）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			if len(args) == 0 {
				if !isInteractiveTTY() {
					return fmt.Errorf("非交互模式必须指定 <job_id>")
				}
				return runProvisionResumeMenu(ctx, cli)
			}
			resp, err := callWithVaultGuard(ctx, "断点续跑部署任务 "+args[0], func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
				return cli.ResumeProvisionJob(gctx, args[0])
			})
			if err != nil {
				return err
			}
			printProvisionExecSummary(ctx, cli, resp, false, true)
			return nil
		},
	}

	jobsCmd := &cobra.Command{
		Use:   "jobs",
		Short: "查看租户标准化创建任务列表",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListProvisionJobs(context.Background(), 30)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "JOB_ID\tTARGET\tSYSTEM\tMODE/WL\tSTAGE\tCAN_RESUME\tOCP_TASK\tUPDATED_AT")
			for _, j := range list {
				resState := "no"
				if j.CanResume {
					resState = "yes"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s/%s\t%s\t%s\t%d\t%s\n",
					j.ID, tenantref.Format(j.ClusterName, j.TenantName), j.SystemAlias, j.CompatMode, strings.ToUpper(j.WorkloadType), j.DisplayStage(), resState, j.OCPTaskID, formatLocalTime(j.UpdatedAt, "2006-01-02 15:04:05"))
			}
			return w.Flush()
		},
	}

	var closeReason string
	closeJobCmd := &cobra.Command{
		Use:   "close-job <job_id>",
		Short: "将未完成建租户任务标记为已人工接管/作废（禁止续跑，不影响租户台账）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			info, err := newClient().CloseProvisionJob(context.Background(), args[0], closeReason)
			if err != nil {
				return err
			}
			fmt.Printf("✓ 已关闭部署任务 %s (%s)，当前状态: %s\n", info.ID, tenantref.Format(info.ClusterName, info.TenantName), info.Stage)
			return nil
		},
	}
	closeJobCmd.Flags().StringVar(&closeReason, "reason", "", "关闭/作废原因（可选，记入审计日志）")

	setWLCmd := &cobra.Command{
		Use:   "set-workload <tenant#cluster> <oltp|htap|olap>",
		Short: "设置租户独立的业务负载场景（用于 OB 4.4+ 基线巡检精确匹配，仅 admin）",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cluster, tenant, ok := tenantref.Parse(args[0])
			if !ok {
				return fmt.Errorf("目标格式必须为 <tenant#cluster>")
			}
			if err := newClient().UpdateTenantWorkload(context.Background(), protocol.UpdateTenantWorkloadReq{
				ClusterName:  cluster,
				TenantName:   tenant,
				WorkloadType: args[1],
			}); err != nil {
				return err
			}
			fmt.Printf("✓ 已更新租户 %s 负载场景为 %s\n", tenantref.Format(cluster, tenant), strings.ToUpper(args[1]))
			return nil
		},
	}

	tenantCmd.AddCommand(listCmd, buildTenantReconcileCmd(), createCmd, resumeCmd, closeJobCmd, jobsCmd, setWLCmd, delCmd)
	return tenantCmd
}

func buildClusterCmd() *cobra.Command {
	clusterCmd := &cobra.Command{
		Use:   "cluster",
		Short: "集群注册与管理（仅 admin，无参进入交互列表菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runClusterInteractiveMenu(context.Background(), newClient())
		},
	}
	var name, host, ver, sysUser, sysPwd, boundTool string
	var port int
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "注册或更新 OB 集群接入信息",
		RunE: func(cmd *cobra.Command, args []string) error {
			if name == "" || host == "" {
				return fmt.Errorf("--name 与 --host 必填")
			}
			if sysPwd == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				p, err := promptHidden(fmt.Sprintf("输入集群 %s sys 租户 %s 密码 (可回车留空): ", name, sysUser))
				if err != nil {
					return err
				}
				sysPwd = p
			}
			err := execWithVaultGuard(context.Background(), "更新集群 "+name+" 接入信息", func(gctx context.Context) error {
				return newClient().UpsertCluster(gctx, protocol.ClusterUpsertReq{
					ClusterName:      name,
					SourceType:       "direct",
					OBVersion:        ver,
					OBProxyHost:      host,
					OBProxyPort:      port,
					SysUser:          sysUser,
					SysPassword:      sysPwd,
					BoundToolVersion: boundTool,
				})
			})
			sysPwd = ""
			if err != nil {
				return err
			}
			fmt.Printf("集群 %s 注册成功\n", name)
			return nil
		},
	}
	addCmd.Flags().StringVar(&name, "name", "", "集群名")
	addCmd.Flags().StringVar(&host, "host", "", "OBProxy 地址")
	addCmd.Flags().IntVar(&port, "port", 2883, "OBProxy 端口")
	addCmd.Flags().StringVar(&ver, "version", "4.3.5.0", "OB 版本")
	addCmd.Flags().StringVar(&sysUser, "sys-user", "root", "sys 租户用户名")
	addCmd.Flags().StringVar(&sysPwd, "sys-password", "", "sys 租户密码")
	addCmd.Flags().StringVar(&boundTool, "tool-version", "", "集群强绑定的导数工具版本标签")
	_ = addCmd.Flags().MarkHidden("sys-password")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "列出已注册集群",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListClusters(context.Background())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "CLUSTER\tSOURCE\tOB_VERSION\tOBPROXY\tTENANTS\tSYS_ADMIN\tSYS_RO\tBOUND_TOOL")
			for _, c := range list {
				sysAdmin := fmt.Sprintf("%s:未纳管", c.SysUser)
				if c.HasSysPwd {
					sysAdmin = fmt.Sprintf("%s:✓", c.SysUser)
				}
				sysRO := "-"
				if c.SysROUser != "" {
					if c.HasSysROPwd {
						sysRO = fmt.Sprintf("%s:✓", c.SysROUser)
					} else {
						sysRO = fmt.Sprintf("%s:未纳管", c.SysROUser)
					}
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s:%d\t%d\t%s\t%s\t%s\n", c.ClusterName, c.SourceType, c.OBVersion, c.OBProxyHost, c.OBProxyPort, c.TenantCount, sysAdmin, sysRO, c.BoundToolVersion)
			}
			return w.Flush()
		},
	}

	var epHost string
	var epPort int
	setEpCmd := &cobra.Command{
		Use:   "set-endpoint <cluster_name>",
		Short: "手工覆盖指定集群的 OBProxy VIP 或域名接入地址",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if epHost == "" {
				return fmt.Errorf("--host 必填")
			}
			if err := newClient().SetClusterEndpoint(context.Background(), protocol.ClusterEndpointReq{
				ClusterName: args[0], OBProxyHost: epHost, OBProxyPort: epPort,
			}); err != nil {
				return err
			}
			fmt.Printf("集群 %s 接入地址已更新为 %s:%d\n", args[0], epHost, epPort)
			return nil
		},
	}
	setEpCmd.Flags().StringVar(&epHost, "host", "", "OBProxy VIP / 域名")
	setEpCmd.Flags().IntVar(&epPort, "port", 2883, "OBProxy SQL 端口")

	var setSysUser, setSysPwd, setSysROUser, setSysROPwd string
	var setSysSkipVerify bool
	setSysCmd := &cobra.Command{
		Use:   "set-sys <cluster_name>",
		Short: "登记或更新集群 sys 租户管理员账号（及可选自定义只读账号，如 view）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			clusterName := args[0]

			// If neither password provided interactively, prompt for admin and optional RO user
			if setSysPwd == "" && setSysROPwd == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				p, err := promptHidden(fmt.Sprintf("输入集群 %s 的 %s@sys 密码 (回车跳过): ", clusterName, setSysUser))
				if err != nil {
					return err
				}
				setSysPwd = p
				if setSysROUser == "" {
					roU, cancelled, ierr := askInput("可选：sys 租户只读账号名", "如 view，直接回车跳过", "如 view，回车跳过", "", nil)
					if ierr != nil {
						return ierr
					}
					if cancelled {
						return nil
					}
					setSysROUser = roU
				}
				if setSysROUser != "" {
					rp, err := promptHidden(fmt.Sprintf("输入集群 %s 的 %s@sys 密码 (回车跳过): ", clusterName, setSysROUser))
					if err != nil {
						return err
					}
					setSysROPwd = rp
				}
			}

			updated := 0
			if setSysPwd != "" {
				if err := execWithVaultGuard(ctx, "更新集群 "+clusterName+" sys 管理员密码", func(gctx context.Context) error {
					return cli.SetClusterSys(gctx, protocol.ClusterSetSysReq{
						ClusterName: clusterName, Username: setSysUser, Password: setSysPwd, IsReadOnly: false, SkipVerify: setSysSkipVerify,
					})
				}); err != nil {
					return err
				}
				setSysPwd = ""
				fmt.Printf("✓ 已纳管 %s/sys 管理员账号 %s\n", clusterName, setSysUser)
				updated++
			}
			if setSysROUser != "" && setSysROPwd != "" {
				if err := execWithVaultGuard(ctx, "更新集群 "+clusterName+" sys 只读密码", func(gctx context.Context) error {
					return cli.SetClusterSys(gctx, protocol.ClusterSetSysReq{
						ClusterName: clusterName, Username: setSysROUser, Password: setSysROPwd, IsReadOnly: true, SkipVerify: setSysSkipVerify,
					})
				}); err != nil {
					return err
				}
				setSysROPwd = ""
				fmt.Printf("✓ 已纳管 %s/sys 只读账号 %s\n", clusterName, setSysROUser)
				updated++
			}
			if updated == 0 {
				fmt.Println("未输入任何密码，未做变更。")
			}
			return nil
		},
	}
	setSysCmd.Flags().StringVar(&setSysUser, "user", "root", "sys 管理员用户名")
	setSysCmd.Flags().StringVar(&setSysPwd, "password", "", "sys 管理员密码")
	setSysCmd.Flags().StringVar(&setSysROUser, "ro-user", "", "可选：sys 租户自定义只读账号名（如 view）")
	setSysCmd.Flags().StringVar(&setSysROPwd, "ro-password", "", "sys 只读账号密码")
	setSysCmd.Flags().BoolVar(&setSysSkipVerify, "skip-verify", false, "跳过线上连通性校验")
	_ = setSysCmd.Flags().MarkHidden("password")
	_ = setSysCmd.Flags().MarkHidden("ro-password")

	var probeClusters, probeSysUser, probeSysROUser string
	probeSysCmd := &cobra.Command{
		Use:   "probe-sys",
		Short: "使用内存候选密码池批量探测并纳管已注册集群的 sys 租户密码",
		RunE: func(cmd *cobra.Command, args []string) error {
			return interactiveProbeClusterSys(context.Background(), newClient(), splitCSVNonEmpty(probeClusters), probeSysUser, probeSysROUser)
		},
	}
	probeSysCmd.Flags().StringVar(&probeClusters, "clusters", "", "指定集群名列表（逗号分隔，留空默认探测所有未纳管 sys 密码的集群）")
	probeSysCmd.Flags().StringVar(&probeSysUser, "user", "root", "sys 管理员用户名")
	probeSysCmd.Flags().StringVar(&probeSysROUser, "ro-user", "", "可选：sys 自定义只读账号名（如 view）")

	var delClusterForce, delClusterYes bool
	delClusterCmd := &cobra.Command{
		Use:   "delete <cluster_name>",
		Short: "从跳板机本地台账下线/删除集群（仅清理本地 SQLite 与 Vault，绝不动远端 OB）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			cname := args[0]

			// Inspect local counts first for transparent confirmation
			tenantCnt, accCnt := 0, 0
			if clusters, err := cli.ListClusters(ctx); err == nil {
				for _, c := range clusters {
					if c.ClusterName == cname {
						tenantCnt = c.TenantCount
						accCnt = c.AccountCount
						break
					}
				}
			}
			if tenantCnt > 0 && !delClusterForce {
				return fmt.Errorf("集群 %q 下还有 %d 个本地纳管租户和 %d 个账号密文；如确认级联清理本地记录请加 --force（绝不动远端 OB）", cname, tenantCnt, accCnt)
			}
			if !delClusterYes {
				if !isInteractiveTTY() {
					return fmt.Errorf("非交互模式执行删除必须显式传入 --yes")
				}
				warn := fmt.Sprintf("即将从本地台账下线集群 %q（将连带清理 %d 个本地纳管租户、%d 个账号密文）。", cname, tenantCnt, accCnt)
				if !confirmTypedName(warn, cname) {
					return nil
				}
			}
			resp, err := callWithVaultGuard(ctx, "从本地下线集群 "+cname, func(gctx context.Context) (*protocol.ClusterDeleteResp, error) {
				return cli.DeleteCluster(gctx, cname, delClusterForce)
			})
			if err != nil {
				return err
			}
			fmt.Printf("✓ 已从本地下线集群 %s（连带清理本地租户 %d 个、账号 %d 个、历史任务 %d 条）\n",
				resp.ClusterName, resp.DeletedTenants, resp.DeletedAccounts, resp.DeletedTasks)
			return nil
		},
	}
	delClusterCmd.Flags().BoolVar(&delClusterForce, "force", false, "级联清理该集群下全部本地纳管租户及账号密文")
	delClusterCmd.Flags().BoolVarP(&delClusterYes, "yes", "y", false, "跳过名称二次确认（适合脚本自动化）")

	clusterCmd.AddCommand(addCmd, listCmd, setEpCmd, setSysCmd, probeSysCmd, delClusterCmd)
	return clusterCmd
}

func buildOCPCmd() *cobra.Command {
	ocpCmd := &cobra.Command{
		Use:   "ocp",
		Short: "OCP 4.x 平台接入与集群同步（仅 admin，无参进入交互列表菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runOCPInteractiveMenu(context.Background(), newClient())
		},
	}

	var name, endpoint, authType, akOrUser, skOrPass string
	var adminAuthType, adminAKOrUser, adminSKOrPass string
	var insecureTLS, noSync, skipAdminVerify bool
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "接入 OCP 4.x 数据源并交互同步集群（支持交互引导或全参数模式）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			if endpoint == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				return interactiveOCPSetupAndSync(ctx, cli)
			}
			if name == "" || endpoint == "" || akOrUser == "" {
				return fmt.Errorf("--name, --endpoint, --ak-or-user 必填（或无参运行进入交互引导）")
			}
			if skOrPass == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				p, err := promptHidden("输入 OCP 查询 SecretKey / 密码: ")
				if err != nil {
					return err
				}
				skOrPass = p
			}
			if adminAKOrUser != "" && adminSKOrPass == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				p, err := promptHidden("输入 OCP 管理 SecretKey / 密码: ")
				if err != nil {
					return err
				}
				adminSKOrPass = p
			}
			if err := execWithVaultGuard(ctx, "保存 OCP 数据源 "+name, func(gctx context.Context) error {
				return cli.UpsertOCPSource(gctx, protocol.OCPSourceUpsertReq{
					Name: name, Endpoint: endpoint, AuthType: authType,
					AKOrUser: akOrUser, SKOrPass: skOrPass, InsecureTLS: insecureTLS,
					AdminAuthType: adminAuthType, AdminAKOrUser: adminAKOrUser,
					AdminSKOrPass: adminSKOrPass, SkipAdminVerify: skipAdminVerify,
				})
			}); err != nil {
				return err
			}
			skOrPass = ""
			adminSKOrPass = ""
			fmt.Printf("OCP 数据源 %s 已验证并保存\n", name)
			if !noSync && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				return interactiveSyncOCPClusters(ctx, cli, name, false)
			}
			return nil
		},
	}
	addCmd.Flags().StringVar(&name, "name", "default-ocp", "数据源名称")
	addCmd.Flags().StringVar(&endpoint, "endpoint", "", "OCP URL (如 http://10.0.0.10:8080)")
	addCmd.Flags().StringVar(&authType, "auth-type", "ak_sk", "查询凭证鉴权类型 (ak_sk | basic)")
	addCmd.Flags().StringVar(&akOrUser, "ak-or-user", "", "查询凭证 AccessKey 或 OCP 用户名")
	addCmd.Flags().StringVar(&skOrPass, "sk-or-pass", "", "查询凭证 SecretKey 或 OCP 密码")
	addCmd.Flags().StringVar(&adminAuthType, "admin-auth-type", "", "管理凭证鉴权类型 (ak_sk | basic，可选，用于建租户)")
	addCmd.Flags().StringVar(&adminAKOrUser, "admin-ak-or-user", "", "管理凭证 AccessKey 或 OCP 用户名（可选，用于建租户）")
	addCmd.Flags().StringVar(&adminSKOrPass, "admin-sk-or-pass", "", "管理凭证 SecretKey 或 OCP 密码")
	addCmd.Flags().BoolVar(&insecureTLS, "insecure-tls", false, "跳过 HTTPS 证书校验")
	addCmd.Flags().BoolVar(&skipAdminVerify, "skip-admin-verify", false, "跳过管理凭证集群列表连通性校验")
	addCmd.Flags().BoolVar(&noSync, "no-sync", false, "仅保存数据源，暂不同步集群")
	_ = addCmd.Flags().MarkHidden("sk-or-pass")
	_ = addCmd.Flags().MarkHidden("admin-sk-or-pass")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "列出已配置的 OCP 数据源",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListOCPSources(context.Background())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tENDPOINT\tAUTH_TYPE\tAK_OR_USER\tADMIN_CRED\tLAST_SYNC")
			for _, o := range list {
				ls := "-"
				if o.LastSyncAt != nil {
					ls = formatLocalTime(*o.LastSyncAt, "2006-01-02 15:04:05")
				}
				adm := "-"
				if o.AdminConfigured {
					adm = o.AdminAuthType + ":" + o.AdminAKOrUser
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", o.Name, o.Endpoint, o.AuthType, o.AKOrUser, adm, ls)
			}
			return w.Flush()
		},
	}

	var edEndpoint, edAuthType, edAK, edSK string
	var edAdminAuthType, edAdminAK, edAdminSK string
	var edInsecureTLS, edClearAdmin, edSkipVerify bool
	editCmd := &cobra.Command{
		Use:   "edit <ocp_name>",
		Short: "编辑已有 OCP 数据源（修改地址/TLS、查询凭证或配置/清空管理凭证）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			ocpName := args[0]

			hasFlag := false
			for _, fn := range []string{
				"endpoint", "insecure-tls",
				"auth-type", "ak-or-user", "sk-or-pass",
				"admin-auth-type", "admin-ak-or-user", "admin-sk-or-pass",
				"clear-admin",
			} {
				if cmd.Flags().Changed(fn) {
					hasFlag = true
					break
				}
			}
			if !hasFlag {
				if isInteractiveTTY() {
					return runOCPEditMenuByName(ctx, cli, ocpName)
				}
				return fmt.Errorf("请至少指定一项修改参数（如 --endpoint / --auth-type / --admin-ak-or-user / --clear-admin）")
			}

			var req protocol.OCPSourceUpdateReq
			req.ClearAdmin = edClearAdmin
			req.SkipAdminVerify = edSkipVerify
			if cmd.Flags().Changed("endpoint") {
				req.Endpoint = &edEndpoint
			}
			if cmd.Flags().Changed("insecure-tls") {
				req.InsecureTLS = &edInsecureTLS
			}
			if cmd.Flags().Changed("auth-type") {
				req.AuthType = &edAuthType
			}
			if cmd.Flags().Changed("ak-or-user") {
				req.AKOrUser = &edAK
			}
			if cmd.Flags().Changed("sk-or-pass") {
				req.SKOrPass = &edSK
			} else if (cmd.Flags().Changed("auth-type") || cmd.Flags().Changed("ak-or-user")) && isInteractiveTTY() {
				p, err := promptHidden("输入新的查询 SecretKey / 密码: ")
				if err != nil {
					return err
				}
				edSK = p
				req.SKOrPass = &edSK
			}

			if cmd.Flags().Changed("admin-auth-type") {
				req.AdminAuthType = &edAdminAuthType
			}
			if cmd.Flags().Changed("admin-ak-or-user") {
				req.AdminAKOrUser = &edAdminAK
			}
			if cmd.Flags().Changed("admin-sk-or-pass") {
				req.AdminSKOrPass = &edAdminSK
			} else if !edClearAdmin && (cmd.Flags().Changed("admin-auth-type") || cmd.Flags().Changed("admin-ak-or-user")) && isInteractiveTTY() {
				p, err := promptHidden("输入管理 SecretKey / 密码: ")
				if err != nil {
					return err
				}
				edAdminSK = p
				req.AdminSKOrPass = &edAdminSK
			}

			if err := execWithVaultGuard(ctx, "更新 OCP 数据源 "+ocpName, func(gctx context.Context) error {
				return cli.UpdateOCPSource(gctx, ocpName, req)
			}); err != nil {
				return err
			}
			edSK = ""
			edAdminSK = ""
			fmt.Printf("✓ OCP 数据源 %s 配置已更新\n", ocpName)
			return nil
		},
	}
	editCmd.Flags().StringVar(&edEndpoint, "endpoint", "", "更新 OCP URL")
	editCmd.Flags().BoolVar(&edInsecureTLS, "insecure-tls", false, "跳过 HTTPS 证书校验")
	editCmd.Flags().StringVar(&edAuthType, "auth-type", "", "查询凭证鉴权类型 (ak_sk | basic)")
	editCmd.Flags().StringVar(&edAK, "ak-or-user", "", "查询凭证 AccessKey 或 OCP 用户名")
	editCmd.Flags().StringVar(&edSK, "sk-or-pass", "", "查询凭证 SecretKey 或 OCP 密码")
	editCmd.Flags().StringVar(&edAdminAuthType, "admin-auth-type", "", "管理凭证鉴权类型 (ak_sk | basic)")
	editCmd.Flags().StringVar(&edAdminAK, "admin-ak-or-user", "", "管理凭证 AccessKey 或 OCP 用户名")
	editCmd.Flags().StringVar(&edAdminSK, "admin-sk-or-pass", "", "管理凭证 SecretKey 或 OCP 密码")
	editCmd.Flags().BoolVar(&edClearAdmin, "clear-admin", false, "清空管理（建租户）凭证")
	editCmd.Flags().BoolVar(&edSkipVerify, "skip-verify", false, "跳过管理凭证集群列表连通性校验")
	_ = editCmd.Flags().MarkHidden("sk-or-pass")
	_ = editCmd.Flags().MarkHidden("admin-sk-or-pass")

	testCmd := &cobra.Command{
		Use:   "test <ocp_name>",
		Short: "分别测试 OCP 查询凭证与管理凭证连通性并预览集群列表",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := newClient().TestOCPSource(context.Background(), args[0])
			if err != nil {
				return err
			}
			printOCPTestReport(resp)
			if !resp.QueryOK {
				return fmt.Errorf("OCP 查询凭证连通性测试失败: %s", resp.QueryError)
			}
			if resp.AdminConfigured && !resp.AdminOK {
				return fmt.Errorf("OCP 管理凭证连通性测试失败: %s", resp.AdminError)
			}
			return nil
		},
	}

	var syncAll, overwriteEP bool
	syncCmd := &cobra.Command{
		Use:   "sync <ocp_name>",
		Short: "从 OCP 发现集群并勾选同步至本地台账",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			if syncAll || flagNonInteractive || !term.IsTerminal(int(os.Stdin.Fd())) {
				resp, err := cli.SyncOCPClusters(ctx, args[0], protocol.OCPSyncReq{
					OverwriteEndpoint: overwriteEP,
				})
				if err != nil {
					return err
				}
				fmt.Printf("已从 OCP [%s] 同步 %d 个集群: %s\n", args[0], resp.SyncedCount, strings.Join(resp.Clusters, ", "))
				return nil
			}
			return interactiveSyncOCPClusters(ctx, cli, args[0], overwriteEP)
		},
	}
	syncCmd.Flags().BoolVar(&syncAll, "all", false, "不弹窗勾选，全量同步该 OCP 下全部集群")
	syncCmd.Flags().BoolVar(&overwriteEP, "overwrite-endpoint", false, "用 OCP 最新 OBProxy 地址覆盖本地手工修改过的接入地址")

	var ocpDelYes bool
	delCmd := &cobra.Command{
		Use:   "delete <ocp_name>",
		Short: "删除已配置的 OCP 数据源（保留已同步的本地集群）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !ocpDelYes && isInteractiveTTY() {
				if !confirmTypedName(fmt.Sprintf("即将删除本地 OCP 数据源 %q（已同步的本地集群不会受影响）。", args[0]), args[0]) {
					return nil
				}
			}
			if err := execWithVaultGuard(context.Background(), "删除本地 OCP 数据源 "+args[0], func(gctx context.Context) error {
				return newClient().DeleteOCPSource(gctx, args[0])
			}); err != nil {
				return err
			}
			fmt.Printf("OCP 数据源 %s 已删除\n", args[0])
			return nil
		},
	}
	delCmd.Flags().BoolVarP(&ocpDelYes, "yes", "y", false, "跳过名称二次确认")

	ocpCmd.AddCommand(addCmd, editCmd, testCmd, listCmd, syncCmd, delCmd)
	return ocpCmd
}

func buildOnboardCmd() *cobra.Command {
	onboardCmd := &cobra.Command{
		Use:   "onboard",
		Short: "老租户批量渐进纳管（仅 admin，无参进入交互菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runOnboardInteractiveMenu(context.Background(), newClient())
		},
	}

	var scanCluster, scanOut string
	var scanUsers bool
	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "扫描未纳管租户并生成无明文密码的纳管清单",
		RunE: func(cmd *cobra.Command, args []string) error {
			if scanCluster == "" {
				return fmt.Errorf("--cluster 必填")
			}
			var adminPool []string
			if scanUsers && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				raw, err := promptHidden("输入用于扫描非标准账号的管理员候选密码 (多个用逗号分隔，可留空跳过): ")
				if err != nil {
					return err
				}
				adminPool = splitCSVNonEmpty(raw)
			}
			plan, err := newClient().OnboardScan(context.Background(), protocol.OnboardScanReq{
				ClusterName:    scanCluster,
				AdminPasswords: adminPool,
				ScanUsers:      scanUsers,
			})
			if err != nil {
				return err
			}
			outBytes, err := yaml.Marshal(plan)
			if err != nil {
				return err
			}
			if scanOut == "" {
				fmt.Print(string(outBytes))
				return nil
			}
			if err := os.WriteFile(scanOut, outBytes, 0o600); err != nil {
				return err
			}
			fmt.Printf("已扫描 %d 个未纳管租户并生成清单: %s\n", len(plan.Tenants), scanOut)
			return nil
		},
	}
	scanCmd.Flags().StringVar(&scanCluster, "cluster", "", "目标集群名称")
	scanCmd.Flags().StringVarP(&scanOut, "output", "o", "onboard_plan.yaml", "输出清单文件路径")
	scanCmd.Flags().BoolVar(&scanUsers, "scan-users", true, "是否用管理员密码尝试扫描租户内非标准账号")

	var planFile, failedOut string
	var skipVerify bool
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "使用内存级候选密码池批量执行纳管清单",
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := os.ReadFile(planFile)
			if err != nil {
				return err
			}
			var adminPool, roPool, bizPool []string
			if term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				aRaw, err := promptHidden("输入管理员候选密码池 (逗号分隔，仅存内存): ")
				if err != nil {
					return err
				}
				adminPool = splitCSVNonEmpty(aRaw)
				rRaw, err := promptHidden("输入只读候选密码池 (逗号分隔，可回车跳过): ")
				if err != nil {
					return err
				}
				roPool = splitCSVNonEmpty(rRaw)
				bRaw, err := promptHidden("输入业务候选密码池 (逗号分隔，可回车跳过): ")
				if err != nil {
					return err
				}
				bizPool = splitCSVNonEmpty(bRaw)
			}
			resp, err := newClient().OnboardApply(context.Background(), protocol.OnboardApplyReq{
				PlanYAML:          string(data),
				AdminPasswords:    adminPool,
				ReadonlyPasswords: roPool,
				BizPasswords:      bizPool,
				SkipVerify:        skipVerify,
			})
			if err != nil {
				return err
			}
			fmt.Printf("纳管完成: managed=%d, unmanaged=%d, failed=%d\n", resp.ManagedCount, resp.UnmanagedCount, resp.FailedCount)
			if resp.FailedPlanYAML != "" && failedOut != "" {
				_ = os.WriteFile(failedOut, []byte(resp.FailedPlanYAML), 0o600)
				fmt.Printf("失败条目已导出至 %s（不含明文密码），补齐后可直接重跑 apply\n", failedOut)
			}
			return nil
		},
	}
	applyCmd.Flags().StringVarP(&planFile, "file", "f", "onboard_plan.yaml", "纳管清单 YAML 文件")
	applyCmd.Flags().StringVar(&failedOut, "failed-out", "failed_plan.yaml", "失败清单输出路径")
	applyCmd.Flags().BoolVar(&skipVerify, "skip-verify", false, "无候选密码时将账号标记为未纳管而不是失败")

	var accRole, accUser, accPwd, accMode, accAlias string
	var accDefault, accSkipVerify bool
	addAccountCmd := &cobra.Command{
		Use:   "add-account <tenant#cluster>",
		Short: "为租户按需补充或登记账号凭证",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cluster, tenant, ok := tenantref.Parse(args[0])
			if !ok {
				return fmt.Errorf("目标格式必须为 <tenant#cluster>")
			}
			target := tenantref.Format(cluster, tenant)
			if accUser == "" || accRole == "" {
				return fmt.Errorf("--role 与 --username 必填")
			}
			if accPwd == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
				p, err := promptHidden(fmt.Sprintf("输入 %s 用户 %s 的密码 (回车标为未纳管): ", target, accUser))
				if err != nil {
					return err
				}
				accPwd = p
			}
			err := execWithVaultGuard(context.Background(), "更新账号 "+accUser+"@"+target+" 凭证", func(gctx context.Context) error {
				return newClient().AddAccount(gctx, protocol.AddAccountReq{
					ClusterName: cluster,
					TenantName:  tenant,
					CompatMode:  accMode,
					Alias:       accAlias,
					RoleType:    accRole,
					Username:    accUser,
					Password:    accPwd,
					IsDefault:   accDefault,
					SkipVerify:  accSkipVerify,
				})
			})
			accPwd = ""
			if err != nil {
				return err
			}
			fmt.Printf("账号 %s 已登记至 %s\n", accUser, target)
			return nil
		},
	}
	addAccountCmd.Flags().StringVar(&accRole, "role", "", "账号角色 (admin|biz|readonly|sync|monitor|archive)")
	addAccountCmd.Flags().StringVarP(&accUser, "username", "u", "", "数据库用户名")
	addAccountCmd.Flags().StringVar(&accPwd, "password", "", "密码")
	addAccountCmd.Flags().StringVar(&accMode, "mode", "mysql", "租户模式 (mysql|oracle，仅首次登记租户时生效)")
	addAccountCmd.Flags().StringVar(&accAlias, "alias", "", "业务别名")
	addAccountCmd.Flags().BoolVar(&accDefault, "default", false, "设为该角色的默认连接账号")
	addAccountCmd.Flags().BoolVar(&accSkipVerify, "skip-verify", false, "跳过线上连通性校验（离线登记）")
	_ = addAccountCmd.Flags().MarkHidden("password")

	var covCluster string
	coverageCmd := &cobra.Command{
		Use:   "coverage",
		Short: "实时比对集群现网租户与本地纳管覆盖率及缺口",
		RunE: func(cmd *cobra.Command, args []string) error {
			if covCluster == "" {
				return fmt.Errorf("--cluster 必填")
			}
			cov, err := newClient().GetClusterCoverage(context.Background(), covCluster)
			if err != nil {
				return err
			}
			fmt.Printf("集群 %s (发现源:%s) -> 现网共 %d | 已纳管 %d | 未纳管缺口 %d | 已忽略 %d\n",
				cov.ClusterName, cov.Source, cov.TotalRemote, cov.ManagedCount, cov.UnmanagedCount, cov.IgnoredCount)
			fmt.Printf("台账漂移: %d\n", cov.DriftCount)
			if cov.DriftCount > 0 || cov.DriftWarning != "" {
				fmt.Printf("运行 obx tenant reconcile --cluster %s 预览。\n", cov.ClusterName)
			}
			if cov.DriftWarning != "" {
				fmt.Fprintln(os.Stderr, cov.DriftWarning)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "TENANT\tMODE\tSTATUS\tACCOUNTS\tHAS_ADMIN\tHAS_RO\tUNMANAGED\tNOTE")
			for _, it := range cov.Items {
				fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%v\t%v\t%d\t%s\n",
					it.TenantName, it.CompatMode, it.Status, it.AccountCount, it.HasAdmin, it.HasReadonly, it.UnmanagedCount, it.IgnoreReason)
			}
			return w.Flush()
		},
	}
	coverageCmd.Flags().StringVar(&covCluster, "cluster", "", "目标集群名称")

	var runCluster string
	var runConcurrency int
	var runUseSaved, runTryBiz bool
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "无中间文件并发扫描并纳管集群未纳管租户（支持复用 Vault 候选池）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if runCluster == "" {
				return fmt.Errorf("--cluster 必填")
			}
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			if !runUseSaved && isInteractiveTTY() {
				_, err := interactiveOnboardCluster(ctx, cli, prof, runCluster, nil)
				return err
			}
			var extraAdm, extraRO []string
			if isInteractiveTTY() && !runUseSaved {
				aRaw, _ := promptHidden("输入管理员候选密码池 (逗号分隔): ")
				extraAdm = splitCSVNonEmpty(aRaw)
				rRaw, _ := promptHidden("输入只读候选密码池 (逗号分隔，可回车跳过): ")
				extraRO = splitCSVNonEmpty(rRaw)
			}
			resp, err := cli.OnboardCluster(ctx, protocol.OnboardClusterReq{
				ClusterName:          runCluster,
				AdminPasswords:       extraAdm,
				ReadonlyPasswords:    extraRO,
				UseSavedAdminPool:    runUseSaved,
				UseSavedReadonlyPool: runUseSaved,
				UseSavedOpsPools:     runUseSaved,
				TryUsernameAsBizPwd:  runTryBiz,
				Concurrency:          runConcurrency,
			})
			if err != nil {
				return err
			}
			printOnboardClusterResult(resp)
			return nil
		},
	}
	runCmd.Flags().StringVar(&runCluster, "cluster", "", "目标集群名称")
	runCmd.Flags().BoolVar(&runUseSaved, "use-saved-pools", true, "复用 Vault 中已保存的管理员及 4 类运维候选密码池")
	runCmd.Flags().BoolVar(&runTryBiz, "try-same-name-biz", true, "测试环境尝试用户名同名业务密码（自动尝试大小写，生产环境自动禁用）")
	runCmd.Flags().IntVar(&runConcurrency, "concurrency", 8, "并发探测协程数")

	poolCmd := &cobra.Command{
		Use:   "pool",
		Short: "管理 Vault 运维候选密码池 (admin / readonly / sync / monitor / archive)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runProbePoolManagerMenu(context.Background(), newClient())
		},
	}
	poolListCmd := &cobra.Command{
		Use:   "list",
		Short: "查看全部运维角色候选密码池状态",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListProbePools(context.Background())
			if err != nil {
				return err
			}
			byType := make(map[string]protocol.ProbePoolInfo, len(list))
			for _, p := range list {
				byType[p.PoolType] = p
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "POOL_TYPE\tITEM_COUNT\tUPDATED_AT")
			for _, role := range store.AllProbePoolTypes {
				if p, ok := byType[role]; ok {
					fmt.Fprintf(w, "%s\t%d\t%s\n", role, p.ItemCount, formatLocalTime(p.UpdatedAt, "2006-01-02 15:04:05"))
				} else {
					fmt.Fprintf(w, "%s\t0\t-\n", role)
				}
			}
			return w.Flush()
		},
	}

	var poolPasswords string
	var poolAppend, poolStdin bool
	poolSetCmd := &cobra.Command{
		Use:   "set <role>",
		Short: "设置或追加指定运维角色的 Vault 候选密码池",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			role := strings.ToLower(strings.TrimSpace(args[0]))
			if !store.IsValidProbePoolType(role) {
				return fmt.Errorf("不支持的角色池 %q（支持: admin, readonly, sync, monitor, archive）", args[0])
			}
			raw := poolPasswords
			if poolStdin {
				b, err := io.ReadAll(os.Stdin)
				if err != nil {
					return err
				}
				raw = strings.ReplaceAll(string(b), "\n", ",")
			} else if raw == "" && isInteractiveTTY() {
				p, err := promptHidden(fmt.Sprintf("输入 %s 候选密码 (逗号分隔): ", role))
				if err != nil {
					return err
				}
				raw = p
			}
			list := splitCSVNonEmpty(raw)
			if len(list) == 0 {
				return fmt.Errorf("请至少提供一个候选密码（通过交互输入、--stdin 或 --passwords）")
			}
			if err := execWithVaultGuard(context.Background(), "更新 "+role+" 候选密码池", func(gctx context.Context) error {
				return newClient().SaveProbePool(gctx, protocol.ProbePoolSetReq{
					PoolType: role, Passwords: list, Append: poolAppend,
				})
			}); err != nil {
				return err
			}
			list = nil
			raw = ""
			fmt.Printf("✓ %s 候选密码池已保存\n", role)
			return nil
		},
	}
	poolSetCmd.Flags().BoolVar(&poolAppend, "append", false, "去重追加到现有候选池（默认覆盖）")
	poolSetCmd.Flags().BoolVar(&poolStdin, "stdin", false, "从标准输入读取逗号或换行分隔的候选密码")
	poolSetCmd.Flags().StringVar(&poolPasswords, "passwords", "", "逗号分隔候选密码列表")
	_ = poolSetCmd.Flags().MarkHidden("passwords")

	var importRolesRaw string
	poolImportCmd := &cobra.Command{
		Use:   "import-presets",
		Short: "从角色模板绑定的预存密码 (secret preset) 一键导入追加到对应候选池",
		RunE: func(cmd *cobra.Command, args []string) error {
			roles := splitCSVNonEmpty(importRolesRaw)
			var resp *protocol.ProbePoolImportPresetsResp
			if err := execWithVaultGuard(context.Background(), "从预存密码导入候选密码池", func(gctx context.Context) error {
				var err error
				resp, err = newClient().ImportPresetsToProbePools(gctx, protocol.ProbePoolImportPresetsReq{Roles: roles})
				return err
			}); err != nil {
				return err
			}
			printProbePoolImportResult(resp)
			return nil
		},
	}
	poolImportCmd.Flags().StringVar(&importRolesRaw, "roles", "", "限定导入角色 (逗号分隔，默认全部 5 类运维角色)")

	var poolDelYes bool
	poolDelCmd := &cobra.Command{
		Use:   "delete <role>",
		Short: "清空指定角色的 Vault 候选密码池",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			role := strings.ToLower(strings.TrimSpace(args[0]))
			if !store.IsValidProbePoolType(role) {
				return fmt.Errorf("不支持的角色池 %q", args[0])
			}
			if !poolDelYes && isInteractiveTTY() {
				if !confirmTypedName("即将清空 Vault 中的 "+role+" 候选密码池。", role) {
					return nil
				}
			}
			if err := execWithVaultGuard(context.Background(), "清空 "+role+" 候选密码池", func(gctx context.Context) error {
				return newClient().DeleteProbePool(gctx, role)
			}); err != nil {
				return err
			}
			fmt.Printf("✓ 已清空 %s 候选密码池\n", role)
			return nil
		},
	}
	poolDelCmd.Flags().BoolVarP(&poolDelYes, "yes", "y", false, "跳过确认")

	poolCmd.AddCommand(poolListCmd, poolSetCmd, poolImportCmd, poolDelCmd)

	var rsCluster, rsTenantsRaw, rsFilter, rsMode, rsRolesRaw string
	var rsUseSaved, rsTryBiz bool
	var rsConcurrency int
	rescanCmd := &cobra.Command{
		Use:   "rescan",
		Short: "第 3 层批量账号治理：并发重扫现网新用户或仅补探已有未纳管运维账号",
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := strings.ToLower(strings.TrimSpace(rsMode))
			if mode == "rescan" {
				mode = "rescan_and_probe"
			} else if mode == "probe-only" {
				mode = "probe_only"
			}
			var targets []protocol.TenantKeyTarget
			if rsTenantsRaw != "" {
				if rsCluster == "" {
					return fmt.Errorf("使用 --tenants 时必须同时指定 --cluster")
				}
				for _, tn := range splitCSVNonEmpty(rsTenantsRaw) {
					targets = append(targets, protocol.TenantKeyTarget{ClusterName: rsCluster, TenantName: tn})
				}
			}
			resp, err := newClient().BatchRescanTenants(context.Background(), protocol.BatchRescanReq{
				ClusterName:         rsCluster,
				Targets:             targets,
				GapFilter:           rsFilter,
				Mode:                mode,
				TargetRoles:         splitCSVNonEmpty(rsRolesRaw),
				UseSavedOpsPools:    rsUseSaved,
				TryUsernameAsBizPwd: rsTryBiz,
				Concurrency:         rsConcurrency,
			})
			if err != nil {
				return err
			}
			printBatchRescanReport(resp)
			return nil
		},
	}
	rescanCmd.Flags().StringVar(&rsCluster, "cluster", "", "限定目标集群名（默认全部已纳管集群）")
	rescanCmd.Flags().StringVar(&rsTenantsRaw, "tenants", "", "限定租户名列表（逗号分隔，需配合 --cluster）")
	rescanCmd.Flags().StringVar(&rsFilter, "filter", "all_gaps", "缺口筛选范围 (all_gaps | ops_gaps | missing_ro | all)")
	rescanCmd.Flags().StringVar(&rsMode, "mode", "rescan", "治理模式 (rescan: 重扫现网+补探 | probe-only: 仅补探已有未纳管)")
	rescanCmd.Flags().StringVar(&rsRolesRaw, "roles", "", "限定补探运维角色 (逗号分隔，默认 readonly,sync,monitor,archive)")
	rescanCmd.Flags().BoolVar(&rsUseSaved, "use-saved-pools", true, "复用 Vault 中已保存的 4 类运维候选密码池")
	rescanCmd.Flags().BoolVar(&rsTryBiz, "try-same-name-biz", false, "测试环境尝试用户名同名业务密码（自动尝试大小写，生产环境自动禁用）")
	rescanCmd.Flags().IntVar(&rsConcurrency, "concurrency", 4, "并发治理协程数")

	onboardCmd.AddCommand(coverageCmd, runCmd, rescanCmd, poolCmd, addAccountCmd, scanCmd, applyCmd)
	return onboardCmd
}

func buildSecretCmd() *cobra.Command {
	secretCmd := &cobra.Command{
		Use:   "secret",
		Short: "敏感凭据与预存密码管理（仅 admin，无参进入交互菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			return runSecretInteractiveMenu(ctx, cli, prof)
		},
	}

	var revealUser, reason, ticket string
	var plain bool
	var tenantID int64
	revealCmd := &cobra.Command{
		Use:   "reveal [tenant#cluster]",
		Short: "DBA 单账号密码解密（默认 30s 阅后即焚弹窗）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var cluster, tenant string
			target := fmt.Sprintf("租户编号 %d", tenantID)
			if len(args) == 1 {
				cluster, tenant, _ = tenantref.Parse(args[0])
				target = tenantref.Format(cluster, tenant)
			}
			if tenantID < 0 || revealUser == "" || (len(args) == 1 && (cluster == "" || tenant == "")) || (tenantID == 0 && len(args) == 0) {
				return fmt.Errorf("用法为 obx secret reveal <tenant#cluster> -u <username> 或 obx secret reveal --tenant-id <id> -u <username>")
			}
			ctx := context.Background()
			cli := newClient()
			mode := "tui_burn"
			if plain {
				mode = "plain"
			}
			resp, err := callWithVaultGuard(ctx, "解密账号 "+revealUser+"@"+target+" 明文密码", func(gctx context.Context) (*protocol.SecretRevealResp, error) {
				pass, _ := client.VaultPassphraseFromContext(gctx)
				return cli.RevealSecret(gctx, protocol.SecretRevealReq{
					TenantID:        tenantID,
					ClusterName:     cluster,
					TenantName:      tenant,
					Username:        revealUser,
					VaultPassphrase: pass,
					Reason:          reason,
					Ticket:          ticket,
					Mode:            mode,
				})
			})
			if err != nil {
				return err
			}
			if plain {
				fmt.Printf("%s %s password: %s\n", tenantref.Format(resp.ClusterName, resp.TenantName), resp.Username, resp.Password)
				return nil
			}
			return tui.ShowBurnAfterReadModal(*resp)
		},
	}
	revealCmd.Flags().Int64Var(&tenantID, "tenant-id", 0, "按本地租户编号查看密码，支持已失效租户")
	revealCmd.Flags().StringVarP(&revealUser, "user", "u", "", "精确的数据库用户名")
	revealCmd.Flags().StringVar(&reason, "reason", "", "查看用途（可选）")
	revealCmd.Flags().StringVar(&ticket, "ticket", "", "关联单号（可选）")
	revealCmd.Flags().BoolVar(&plain, "plain", false, "在终端输出单行明文（默认使用阅后即焚弹窗）")

	presetCmd := &cobra.Command{
		Use:   "preset",
		Short: "管理供新建租户与角色模板引用的预存密码",
	}
	var presetDesc, presetRole string
	presetSetCmd := &cobra.Command{
		Use:   "set <name>",
		Short: "设置或更新加密预存密码",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pwd, err := promptHidden(fmt.Sprintf("输入预存密码 %s 的内容: ", args[0]))
			if err != nil {
				return err
			}
			defer func() { pwd = "" }()
			roleSet := cmd.Flags().Changed("role")
			if err := execWithVaultGuard(context.Background(), "设置预存密码 "+args[0], func(gctx context.Context) error {
				return newClient().SetPreset(gctx, protocol.SecretPresetReq{
					Name:        args[0],
					RoleKey:     presetRole,
					RoleKeySet:  roleSet,
					Description: presetDesc,
					Password:    pwd,
				})
			}); err != nil {
				return err
			}
			fmt.Printf("预存密码 %s 已加密存入 Vault\n", args[0])
			return nil
		},
	}
	presetSetCmd.Flags().StringVar(&presetDesc, "desc", "", "预存密码说明")
	presetSetCmd.Flags().StringVar(&presetRole, "role", "", "归属角色 (admin | readonly | sync | monitor | archive；留空为通用)")

	presetListCmd := &cobra.Command{
		Use:   "list",
		Short: "列出已配置的预存密码",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListPresets(context.Background())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tROLE\tDESCRIPTION\tUPDATED_AT")
			for _, p := range list {
				rk := firstNonEmptyStr(p.RoleKey, "all")
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, rk, p.Description, formatLocalTime(p.UpdatedAt, "2006-01-02 15:04:05"))
			}
			return w.Flush()
		},
	}
	presetDelCmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "删除指定预存密码",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := execWithVaultGuard(context.Background(), "删除预存密码 "+args[0], func(gctx context.Context) error {
				return newClient().DeletePreset(gctx, args[0])
			}); err != nil {
				return err
			}
			fmt.Printf("预存密码 %s 已删除\n", args[0])
			return nil
		},
	}
	presetCmd.AddCommand(presetSetCmd, presetListCmd, presetDelCmd)
	secretCmd.AddCommand(revealCmd, presetCmd, buildVaultPolicyCmd(), buildResetPassphraseCmd())
	return secretCmd
}

func doRevealInteractive(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	tenants, err := cli.ListTenants(ctx)
	if err != nil {
		return err
	}
	t, err := tui.PickTenantInteractive("选择要解密账号密码的租户", tenants, "")
	if err != nil || t == nil {
		return err
	}
	acc, err := tui.PickAccountInteractive(*t, prof.AllowedAccountRoles)
	if err != nil || acc == nil {
		return err
	}
	resp, err := callWithVaultGuard(ctx, "解密账号 "+acc.Username+"@"+tenantref.Format(t.ClusterName, t.TenantName)+" 明文密码", func(gctx context.Context) (*protocol.SecretRevealResp, error) {
		pass, _ := client.VaultPassphraseFromContext(gctx)
		return cli.RevealSecret(gctx, protocol.SecretRevealReq{
			ClusterName:     t.ClusterName,
			TenantName:      t.TenantName,
			Username:        acc.Username,
			VaultPassphrase: pass,
			Mode:            "tui_burn",
		})
	})
	if err != nil {
		return err
	}
	return tui.ShowBurnAfterReadModal(*resp)
}

func buildKeyCmd() *cobra.Command {
	keyCmd := &cobra.Command{
		Use:   "key",
		Short: "主密钥管理（仅 admin，无参进入交互确认）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			_, err := runKeyRotateInteractive(context.Background(), newClient())
			return err
		},
	}
	rotateCmd := &cobra.Command{
		Use:   "rotate",
		Short: "在线生成新主密钥并重加密全部 Vault 凭证",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := callWithVaultGuard(context.Background(), "在线轮换 Vault 主密钥", func(gctx context.Context) (*protocol.KeyRotateResp, error) {
				return newClient().RotateKey(gctx)
			})
			if err != nil {
				return err
			}
			fmt.Println(resp.Message)
			return nil
		},
	}
	keyCmd.AddCommand(rotateCmd)
	return keyCmd
}

func buildAuditCmd() *cobra.Command {
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "操作审计日志（仅 admin，无参进入交互菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runAuditInteractiveMenu(context.Background(), newClient())
		},
	}
	var action string
	var limit int
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "查看操作审计记录",
		RunE: func(cmd *cobra.Command, args []string) error {
			logs, err := newClient().ListAudit(context.Background(), action, limit)
			if err != nil {
				return err
			}
			printAuditLogs(logs)
			return nil
		},
	}
	listCmd.Flags().StringVar(&action, "action", "", "按动作类型筛选")
	listCmd.Flags().IntVar(&limit, "limit", 50, "返回条数")
	auditCmd.AddCommand(listCmd)
	return auditCmd
}

func printAuditLogs(logs []protocol.AuditLogEntry) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tTIME\tUSER(ROLE)\tACTION\tTARGET\tRESULT\tREASON/TICKET")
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
		rt := strings.Trim(l.Reason+" "+l.Ticket, " ")
		fmt.Fprintf(w, "%d\t%s\t%s(%s)\t%s\t%s\t%s\t%s\n",
			l.ID, formatLocalTime(l.CreatedAt, "2006-01-02 15:04:05"), l.OSUser, l.Role, l.Action, target, l.Result, rt)
	}
	_ = w.Flush()
}

func buildToolCmd() *cobra.Command {
	toolCmd := &cobra.Command{
		Use:   "tool",
		Short: "多版本 ob-loader-dumper 与 obclient 注册表管理（仅 admin，无参进入交互菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runToolInteractiveMenu(context.Background(), newClient())
		},
	}
	var kind, tag, dir, javaHome, gcOpts, obRange string
	var isDef bool
	regCmd := &cobra.Command{
		Use:   "register",
		Short: "注册本地导数工具或客户端版本",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClient().RegisterTool(context.Background(), protocol.ToolVersionInfo{
				ToolKind: kind, VersionTag: tag, InstallDir: dir,
				JavaHome: javaHome, GCOpts: gcOpts, OBVersionRange: obRange, IsDefault: isDef, Enabled: true,
			}); err != nil {
				return err
			}
			fmt.Printf("工具 %s (%s) 注册成功\n", kind, tag)
			return nil
		},
	}
	regCmd.Flags().StringVar(&kind, "kind", "ob-loader-dumper", "工具类型 (ob-loader-dumper | obclient)")
	regCmd.Flags().StringVar(&tag, "tag", "", "版本标签 (如 v5.0.0)")
	regCmd.Flags().StringVar(&dir, "dir", "", "安装根目录")
	regCmd.Flags().StringVar(&javaHome, "java-home", "", "专用 JAVA_HOME")
	regCmd.Flags().StringVar(&gcOpts, "gc-opts", "", "专用 JVM GC 参数")
	regCmd.Flags().StringVar(&obRange, "ob-range", "*", "适用 OB 版本区间")
	regCmd.Flags().BoolVar(&isDef, "default", false, "设为默认版本")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "列出已注册工具版本",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListTools(context.Background())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "KIND\tTAG\tDEFAULT\tOB_RANGE\tINSTALL_DIR\tJAVA_HOME")
			for _, t := range list {
				fmt.Fprintf(w, "%s\t%s\t%v\t%s\t%s\t%s\n", t.ToolKind, t.VersionTag, t.IsDefault, t.OBVersionRange, t.InstallDir, t.JavaHome)
			}
			return w.Flush()
		},
	}
	checkCmd := &cobra.Command{
		Use:   "check",
		Short: "检查各版本工具路径与 JDK 健康度",
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := newClient().CheckTools(context.Background())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "KIND\tTAG\tHEALTHY\tDETAIL")
			for _, r := range res {
				fmt.Fprintf(w, "%s\t%s\t%v\t%s\n", r.ToolKind, r.VersionTag, r.Healthy, r.Detail)
			}
			return w.Flush()
		},
	}
	toolCmd.AddCommand(regCmd, listCmd, checkCmd)
	return toolCmd
}

func buildBaselineCmd() *cobra.Command {
	baseCmd := &cobra.Command{
		Use:   "baseline",
		Short: "集群与租户参数/变量基线管理（仅 admin，无参进入交互菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runBaselineManagerMenu(context.Background(), newClient())
		},
	}

	var scope, obVer, mode, wl string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "列出全部集群与租户基线模板",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListBaselines(context.Background(), scope, obVer, mode, wl)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tSCOPE\tOB_VER\tMODE/WL\tLOAD_TYPE\tITEMS")
			for _, b := range list {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n",
					b.Name, b.Scope, b.OBVersion, formatBaselineModeWorkload(b.CompatMode, b.WorkloadType), firstNonEmptyStr(b.OCPLoadType, "-"), len(b.Items))
			}
			return w.Flush()
		},
	}
	listCmd.Flags().StringVar(&scope, "scope", "", "过滤作用域 (cluster | tenant)")
	listCmd.Flags().StringVar(&obVer, "ob-version", "", "过滤 OB 版本 (如 4.3)")
	listCmd.Flags().StringVar(&mode, "mode", "", "过滤兼容模式 (mysql | oracle)")
	listCmd.Flags().StringVar(&wl, "workload", "", "过滤场景 (oltp | htap | olap)")

	var impFile, impBaseline, impFormat, impDefaultKind, impMode string
	var impDryRun bool
	importCmd := &cobra.Command{
		Use:   "import",
		Short: "从 Excel (.xlsx) / CSV 规范表或 SQL/key=value 文本批量导入基线（支持 stdin 与预览校验）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			if strings.TrimSpace(impFile) == "" {
				return fmt.Errorf("必须通过 -f/--file 指定导入文件路径（或使用 - 从标准输入读取）")
			}

			var target *protocol.BaselineProfileInfo
			if strings.TrimSpace(impBaseline) != "" {
				bp, err := cli.GetBaseline(ctx, strings.TrimSpace(impBaseline))
				if err != nil {
					return err
				}
				target = bp
			}

			fmtKind := strings.ToLower(strings.TrimSpace(impFormat))
			if fmtKind == "" {
				fmtKind = "auto"
			}

			var profiles []protocol.BaselineProfileInfo
			if impFile == "-" {
				raw, err := io.ReadAll(os.Stdin)
				if err != nil {
					return err
				}
				if fmtKind == "auto" {
					if target != nil {
						fmtKind = "text"
					} else {
						fmtKind = "csv"
					}
				}
				switch fmtKind {
				case "csv":
					profiles, _, err = provision.ParseBaselineCSVBytes(raw, target)
					if err != nil {
						return err
					}
				case "text":
					if target == nil {
						return fmt.Errorf("SQL / key=value 文本导入必须通过 --baseline 指定目标基线")
					}
					parsed, perr := provision.ParseBaselineText(string(raw), *target, impDefaultKind)
					if perr != nil {
						return perr
					}
					profiles = []protocol.BaselineProfileInfo{*parsed}
				default:
					return fmt.Errorf("标准输入 (-) 不支持格式 %q（支持 csv 或 text）", fmtKind)
				}
			} else {
				if fmtKind == "auto" {
					switch strings.ToLower(filepath.Ext(impFile)) {
					case ".xlsx":
						fmtKind = "xlsx"
					case ".csv":
						fmtKind = "csv"
					default:
						fmtKind = "text"
					}
				}
				switch fmtKind {
				case "xlsx", "csv":
					var err error
					profiles, _, err = provision.ParseBaselineTableFile(impFile, target)
					if err != nil {
						return err
					}
				case "text":
					if target == nil {
						return fmt.Errorf("SQL / key=value 文本导入必须通过 --baseline 指定目标基线")
					}
					raw, err := os.ReadFile(impFile)
					if err != nil {
						return err
					}
					parsed, err := provision.ParseBaselineText(string(raw), *target, impDefaultKind)
					if err != nil {
						return err
					}
					profiles = []protocol.BaselineProfileInfo{*parsed}
				default:
					return fmt.Errorf("不支持的导入格式 %q（支持 auto | xlsx | csv | text）", fmtKind)
				}
			}

			res, err := cli.ImportBaselines(ctx, protocol.BaselineImportReq{
				Mode:     impMode,
				DryRun:   impDryRun,
				Profiles: profiles,
			})
			if err != nil {
				return err
			}
			printBaselineImportSummary(res)
			return nil
		},
	}
	importCmd.Flags().StringVarP(&impFile, "file", "f", "", "待导入文件路径（.xlsx / .csv / .sql / .txt，或 - 从标准输入读取）")
	importCmd.Flags().StringVar(&impBaseline, "baseline", "", "目标基线名称（导入 4 列明细表或 SQL/k=v 文本时必填）")
	importCmd.Flags().StringVar(&impFormat, "format", "auto", "输入格式 (auto | xlsx | csv | text)")
	importCmd.Flags().StringVar(&impDefaultKind, "default-kind", "", "SQL/k=v 文本裸 key=value 行的默认类型 (tenant_param | global_var | cluster_param)")
	importCmd.Flags().StringVar(&impMode, "mode", "merge", "条目合并策略 (merge 增量合并 | replace 整套替换)")
	importCmd.Flags().BoolVar(&impDryRun, "dry-run", false, "仅校验并输出变更预览，不写入保存")

	var expScope, expVer, expMode, expWL, expOut string
	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "导出基线为 Excel (.xlsx) 或 CSV 规范表（不含密码，可用于评审与迁移）",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := newClient().ListBaselines(context.Background(), expScope, expVer, expMode, expWL)
			if err != nil {
				return err
			}
			if err := provision.ExportBaselinesTable(expOut, list); err != nil {
				return err
			}
			fmt.Printf("✓ 已导出 %d 套基线至 %s\n", len(list), expOut)
			return nil
		},
	}
	exportCmd.Flags().StringVarP(&expOut, "output", "o", "obx_baselines.xlsx", "导出文件路径 (.xlsx | .csv)")
	exportCmd.Flags().StringVar(&expScope, "scope", "", "过滤作用域 (cluster | tenant)")
	exportCmd.Flags().StringVar(&expVer, "ob-version", "", "过滤 OB 版本 (如 4.3)")
	exportCmd.Flags().StringVar(&expMode, "mode", "", "过滤兼容模式 (mysql | oracle)")
	exportCmd.Flags().StringVar(&expWL, "workload", "", "过滤场景 (oltp | htap | olap)")

	var tplOut, tplKind, tplScope string
	tplOutCmd := &cobra.Command{
		Use:   "template",
		Short: "生成标准 Excel (.xlsx) 或 CSV 空模板文件及填写示例",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := provision.WriteBaselineTemplate(tplOut, tplKind, tplScope); err != nil {
				return err
			}
			fmt.Printf("✓ 已生成基线空模板: %s (kind=%s)\n", tplOut, tplKind)
			return nil
		},
	}
	tplOutCmd.Flags().StringVarP(&tplOut, "output", "o", "obx_baseline_template.xlsx", "输出模板路径 (.xlsx | .csv)")
	tplOutCmd.Flags().StringVar(&tplKind, "kind", "multi", "模板粒度 (multi 多基线总表 | single 单基线明细表)")
	tplOutCmd.Flags().StringVar(&tplScope, "scope", "tenant", "single 模板示例作用域 (tenant | cluster)")

	delCmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "删除指定基线模板",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClient().DeleteBaseline(context.Background(), args[0]); err != nil {
				return err
			}
			fmt.Printf("基线 %s 已删除\n", args[0])
			return nil
		},
	}

	var diffScope, diffCluster, diffBaseline, diffWorkload, diffOut, diffExportSQL, diffFixParams, diffConfirm string
	var diffAll, diffIncludeCluster, diffJSON bool
	diffCmd := &cobra.Command{
		Use:   "diff [tenant#cluster | cluster]",
		Short: "基线漂移巡检与在线修复（支持单目标/批量汇总及报告、SQL 导出）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}

			// Batch mode: --all or --cluster without positional target
			if diffAll || (diffCluster != "" && len(args) == 0 && diffScope != "cluster") {
				if isInteractiveTTY() && !diffJSON && diffOut == "" {
					return runBatchBaselineDiffFlow(ctx, cli, prof, diffCluster, diffIncludeCluster)
				}
				batch, err := cli.BatchDiffBaseline(ctx, protocol.BaselineBatchDiffReq{
					ClusterName:    diffCluster,
					IncludeCluster: diffIncludeCluster,
					BaselineName:   diffBaseline,
				})
				if err != nil {
					return err
				}
				if diffOut != "" {
					if err := exportBaselineDiffReport(diffOut, batch.Results); err != nil {
						return err
					}
					fmt.Fprintf(os.Stderr, "✓ 已导出批量基线巡检报告: %s\n", diffOut)
				}
				if diffJSON {
					return printJSONIndented(batch)
				}
				printBatchBaselineSummary(batch)
				return nil
			}

			// Interactive wizard when no target given on TTY
			if len(args) == 0 {
				if !isInteractiveTTY() {
					return fmt.Errorf("非交互模式请指定 <tenant#cluster>、--scope cluster <cluster> 或 --all")
				}
				if diffScope == "cluster" {
					clusters, err := cli.ListClusters(ctx)
					if err != nil {
						return err
					}
					var cOpts []tui.Option
					for _, cl := range clusters {
						cOpts = append(cOpts, tui.Option{ID: cl.ClusterName, Label: cl.ClusterName, Detail: "OB " + cl.OBVersion})
					}
					cSel, err := tui.SelectOne("选择要巡检的集群", "", cOpts, true)
					if err != nil || cSel == nil {
						return err
					}
					return runSingleBaselineDiffFlow(ctx, cli, prof, "cluster", cSel.ID, "", diffBaseline)
				}
				tenants, err := cli.ListTenants(ctx)
				if err != nil {
					return err
				}
				t, err := tui.PickTenantInteractive("选择要巡检的租户", tenants, "")
				if err != nil || t == nil {
					return err
				}
				return runSingleBaselineDiffFlow(ctx, cli, prof, "tenant", t.ClusterName, t.TenantName, diffBaseline)
			}

			// Single target mode
			target := strings.TrimSpace(args[0])
			scope := strings.ToLower(strings.TrimSpace(diffScope))
			var clName, tnName string
			if scope == "" && strings.Contains(target, "#") && !strings.Contains(target, "/") {
				// Preserve cluster names containing # when no scope was specified.
				clusters, err := cli.ListClusters(ctx)
				if err != nil {
					return err
				}
				for _, cluster := range clusters {
					if cluster.ClusterName == target {
						scope = "cluster"
						break
					}
				}
			}
			if scope == "cluster" || (!strings.ContainsAny(target, "#/") && scope == "") {
				if strings.Contains(target, "/") {
					return fmt.Errorf("集群级巡检目标应为 <cluster>，当前为 %q", target)
				}
				scope = "cluster"
				clName = target
			} else {
				scope = "tenant"
				var ok bool
				clName, tnName, ok = tenantref.Parse(target)
				if !ok {
					return fmt.Errorf("租户级巡检目标格式必须为 <tenant#cluster>")
				}
			}

			if isInteractiveTTY() && !diffJSON && diffOut == "" && diffExportSQL == "" && diffFixParams == "" {
				return runSingleBaselineDiffFlow(ctx, cli, prof, scope, clName, tnName, diffBaseline)
			}

			resp, err := cli.DiffBaseline(ctx, protocol.BaselineDiffReq{
				Scope:        scope,
				ClusterName:  clName,
				TenantName:   tnName,
				BaselineName: diffBaseline,
				WorkloadType: diffWorkload,
			})
			if err != nil {
				return err
			}
			if resp.NeedsWorkloadPrompt {
				return fmt.Errorf("%s", resp.ErrorMessage)
			}
			if diffOut != "" {
				if err := exportBaselineDiffReport(diffOut, []protocol.BaselineDiffResp{*resp}); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "✓ 已导出基线巡检报告: %s\n", diffOut)
			}
			if diffExportSQL != "" {
				if err := exportBaselineFixSQLFile(diffExportSQL, resp); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "✓ 已导出修复与回滚 SQL 脚本: %s\n", diffExportSQL)
			}

			// Optional controlled non-interactive fix for explicitly named params
			if strings.TrimSpace(diffFixParams) != "" {
				want := make(map[string]bool)
				for _, p := range splitCSVNonEmpty(diffFixParams) {
					want[strings.ToLower(p)] = true
				}
				var sels []protocol.BaselineFixSelection
				for _, it := range resp.Items {
					if it.Status == "DRIFT" && want[strings.ToLower(it.ParamName)] {
						sels = append(sels, protocol.BaselineFixSelection{
							ItemKind:      it.ItemKind,
							ParamName:     it.ParamName,
							ExpectedValue: it.ExpectedValue,
						})
					}
				}
				if len(sels) == 0 {
					return fmt.Errorf("未在漂移项中匹配到待修复参数: %s", diffFixParams)
				}
				fixResp, err := callWithVaultGuard(ctx, "执行基线一键修复", func(gctx context.Context) (*protocol.BaselineFixResp, error) {
					return cli.FixBaseline(gctx, protocol.BaselineFixReq{
						Scope:         scope,
						ClusterName:   clName,
						TenantName:    tnName,
						BaselineName:  resp.BaselineName,
						ConfirmTarget: diffConfirm,
						Items:         sels,
					})
				})
				if err != nil {
					return err
				}
				if diffJSON {
					return printJSONIndented(fixResp)
				}
				printBaselineFixResult(fixResp)
				return nil
			}

			if diffJSON {
				return printJSONIndented(resp)
			}
			printBaselineDiffReport(resp)
			return nil
		},
	}
	diffCmd.Flags().StringVar(&diffScope, "scope", "", "巡检作用域: tenant | cluster")
	diffCmd.Flags().BoolVar(&diffAll, "all", false, "批量巡检全部已纳管租户")
	diffCmd.Flags().StringVar(&diffCluster, "cluster", "", "批量巡检指定集群下全部租户")
	diffCmd.Flags().BoolVar(&diffIncludeCluster, "include-cluster", false, "批量巡检时同时包含集群级参数")
	diffCmd.Flags().StringVar(&diffBaseline, "baseline", "", "显式指定对比基线名称")
	diffCmd.Flags().StringVar(&diffWorkload, "workload", "", "临时覆盖 OB 4.4+ 租户场景 (oltp | htap | olap)")
	diffCmd.Flags().BoolVar(&diffJSON, "json", false, "以 JSON 格式输出结果")
	diffCmd.Flags().StringVarP(&diffOut, "out", "o", "", "导出巡检报告文件 (.xlsx | .csv)")
	diffCmd.Flags().StringVar(&diffExportSQL, "export-sql", "", "导出「修复 SQL + 回滚 SQL」变更脚本")
	diffCmd.Flags().StringVar(&diffFixParams, "fix-params", "", "非交互指定要在线修复的参数名列表（逗号分隔，自动拦截静态/只读参数）")
	diffCmd.Flags().StringVar(&diffConfirm, "confirm-target", "", "生产环境在线修复必填目标确认（tenant#cluster、cluster/tenant 或集群名）")

	baseCmd.AddCommand(listCmd, diffCmd, importCmd, exportCmd, tplOutCmd, delCmd)
	return baseCmd
}

func buildTemplateCmd() *cobra.Command {
	tplCmd := &cobra.Command{
		Use:   "template",
		Short: "数据库化角色模板管理与初始化配置文件校验（仅 admin，无参进入交互菜单）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return cmd.Help()
			}
			return runRoleTemplateManagerMenu(context.Background(), newClient())
		},
	}
	var rolesFile, baselinesDir string
	valCmd := &cobra.Command{
		Use:   "validate",
		Short: "校验 YAML 语法、密码策略与零明文规范",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rolesFile != "" || baselinesDir != "" {
				if err := config.ValidateTemplates(rolesFile, baselinesDir); err != nil {
					return err
				}
				fmt.Println("YAML 模板校验通过（无语法错误及明文泄密风险）")
				return nil
			}
			if cfg, err := config.Load(flagConfigPath); err == nil {
				if err := config.ValidateTemplates(cfg.Templates.RolesFile, cfg.Templates.BaselinesDir); err != nil {
					return err
				}
				fmt.Println("YAML 模板校验通过（无语法错误及明文泄密风险）")
				return nil
			}
			if err := newClient().ValidateTemplates(context.Background()); err != nil {
				return err
			}
			fmt.Println("YAML 模板校验通过")
			return nil
		},
	}
	valCmd.Flags().StringVar(&rolesFile, "roles-file", "", "角色模板文件路径")
	valCmd.Flags().StringVar(&baselinesDir, "baselines-dir", "", "基线目录路径")

	rolesCmd := &cobra.Command{
		Use:   "roles",
		Short: "查看或交互式定制角色模板",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			if isInteractiveTTY() {
				return runRoleTemplateManagerMenu(ctx, cli)
			}
			roles, err := cli.ListRoleTemplates(ctx)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "ROLE\tDEFAULT\tPATTERN\tPWD_STRATEGY\tPRESET")
			for _, r := range roles {
				fmt.Fprintf(w, "%s\t%v\t%s\t%s\t%s\n", r.RoleKey, r.EnabledDefault, r.UsernamePattern, r.PasswordStrategy, firstNonEmptyStr(r.PasswordPreset, "-"))
			}
			return w.Flush()
		},
	}

	tplCmd.AddCommand(rolesCmd, valCmd)
	return tplCmd
}

// init command is defined in init_wizard.go

func promptHidden(prompt string) (string, error) {
	title := strings.TrimRight(strings.TrimSpace(prompt), ":：")
	placeholder := tui.PromptHint("输入密码后按 Enter 确认，Ctrl+U 清空，Esc 取消", "")
	val, cancelled, err := tui.PromptPassword(title, "", placeholder)
	if err != nil {
		return "", err
	}
	if cancelled {
		return "", tui.ErrCancelled
	}
	return val, nil
}

func splitCSVNonEmpty(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

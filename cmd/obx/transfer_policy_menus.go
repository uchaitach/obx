package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/transfer"
	"obtool/internal/tui"
)

func buildTransferPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "transfer-policy",
		Short: "管理导出目录隔离、磁盘水位红线、角色导数配额与日志保留（支持在线热更新）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if flagNonInteractive {
				return fmt.Errorf("非交互模式下请使用子命令: show / set / reset")
			}
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			if prof.Role != auth.RoleAdmin {
				return fmt.Errorf("权限不足: 仅管理员 (admin) 可修改导数保护策略；查看当前策略请运行 obx transfer-policy show")
			}
			return runTransferPolicyMenu(ctx, cli)
		},
	}

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "查看当前生效的导数保护与磁盘水位策略",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			pol, err := newClient().GetTransferPolicy(ctx)
			if err != nil {
				return err
			}
			printTransferPolicy(pol)
			return nil
		},
	}

	var (
		flagDefaultDir      string
		flagEnforceDir      bool
		flagMinFreeMB       uint64
		flagMaxUsagePct     int
		flagViewerThread    int
		flagOpThread        int
		flagAdminThread     int
		flagViewerMem       string
		flagOpMem           string
		flagAdminMem        string
		flagViewerMaxSize   string
		flagOpMaxSize       string
		flagAdminMaxSize    string
		flagQuickMaxRows    int
		flagTaskRetainDays  int
	)
	setCmd := &cobra.Command{
		Use:   "set",
		Short: "在线热更新导数与磁盘保护策略（无需重启 obxd，仅更新传入参数）",
		RunE: func(cmd *cobra.Command, args []string) error {
			req := protocol.TransferPolicyUpdateReq{}
			changed := false
			f := cmd.Flags()
			if f.Changed("default-export-dir") {
				req.DefaultExportDir = &flagDefaultDir
				changed = true
			}
			if f.Changed("enforce-export-dir") {
				req.EnforceExportDirNonAdmin = &flagEnforceDir
				changed = true
			}
			if f.Changed("min-free-mb") {
				req.MinFreeDiskMB = &flagMinFreeMB
				changed = true
			}
			if f.Changed("max-usage-percent") {
				req.MaxDiskUsagePercent = &flagMaxUsagePct
				changed = true
			}
			if f.Changed("viewer-max-thread") {
				req.ViewerMaxThread = &flagViewerThread
				changed = true
			}
			if f.Changed("operator-max-thread") {
				req.OperatorMaxThread = &flagOpThread
				changed = true
			}
			if f.Changed("admin-max-thread") {
				req.AdminMaxThread = &flagAdminThread
				changed = true
			}
			if f.Changed("viewer-max-mem") {
				req.ViewerMaxMem = &flagViewerMem
				changed = true
			}
			if f.Changed("operator-max-mem") {
				req.OperatorMaxMem = &flagOpMem
				changed = true
			}
			if f.Changed("admin-max-mem") {
				req.AdminMaxMem = &flagAdminMem
				changed = true
			}
			if f.Changed("viewer-max-size") {
				req.ViewerMaxFileSize = &flagViewerMaxSize
				changed = true
			}
			if f.Changed("operator-max-size") {
				req.OperatorMaxFileSize = &flagOpMaxSize
				changed = true
			}
			if f.Changed("admin-max-size") {
				req.AdminMaxFileSize = &flagAdminMaxSize
				changed = true
			}
			if f.Changed("quick-max-rows") {
				req.QuickExportMaxRows = &flagQuickMaxRows
				changed = true
			}
			if f.Changed("task-retention-days") {
				req.TaskRetentionDays = &flagTaskRetainDays
				changed = true
			}
			if !changed {
				return fmt.Errorf("请至少指定一项需要更新的参数（可运行 obx transfer-policy set -h 查看可用参数）")
			}

			ctx := context.Background()
			pol, err := callWithVaultGuard(ctx, "更新导数与磁盘保护策略", func(gctx context.Context) (*protocol.TransferPolicyInfo, error) {
				return newClient().UpdateTransferPolicy(gctx, req)
			})
			if err != nil {
				return err
			}
			fmt.Println("✓ 导数与磁盘保护策略已更新并即时生效：")
			printTransferPolicy(pol)
			return nil
		},
	}
	setCmd.Flags().StringVar(&flagDefaultDir, "default-export-dir", "", "默认导出根目录模板（支持 {user}，传空串表示取消默认根目录）")
	setCmd.Flags().BoolVar(&flagEnforceDir, "enforce-export-dir", true, "是否强制锁定非管理员仅可导出到专属默认目录内")
	setCmd.Flags().Uint64Var(&flagMinFreeMB, "min-free-mb", 2048, "分区最小剩余可用空间红线 (MB，0 表示不限)")
	setCmd.Flags().IntVar(&flagMaxUsagePct, "max-usage-percent", 90, "分区最大磁盘使用率红线 (1~99%，0 表示不限)")
	setCmd.Flags().IntVar(&flagViewerThread, "viewer-max-thread", 4, "viewer 角色最大导数并发线程数 (1~64)")
	setCmd.Flags().IntVar(&flagOpThread, "operator-max-thread", 8, "operator 角色最大导数/导入并发线程数 (1~64)")
	setCmd.Flags().IntVar(&flagAdminThread, "admin-max-thread", 16, "admin 角色最大导数/导入并发线程数 (1~64)")
	setCmd.Flags().StringVar(&flagViewerMem, "viewer-max-mem", "2G", "viewer 角色导数 JVM 内存上限（如 2G）")
	setCmd.Flags().StringVar(&flagOpMem, "operator-max-mem", "4G", "operator 角色导数/导入 JVM 内存上限（如 4G）")
	setCmd.Flags().StringVar(&flagAdminMem, "admin-max-mem", "8G", "admin 角色导数/导入 JVM 内存上限（如 8G）")
	setCmd.Flags().StringVar(&flagViewerMaxSize, "viewer-max-size", "2G", "viewer 单任务导出体积上限（如 512M / 2G / 0 不限）")
	setCmd.Flags().StringVar(&flagOpMaxSize, "operator-max-size", "10G", "operator 单任务导出体积上限（如 10G / 0 不限）")
	setCmd.Flags().StringVar(&flagAdminMaxSize, "admin-max-size", "50G", "admin 单任务导出体积上限（如 50G / 0 不限）")
	setCmd.Flags().IntVar(&flagQuickMaxRows, "quick-max-rows", 100000, "轻量快导引擎单次最大允许行数")
	setCmd.Flags().IntVar(&flagTaskRetainDays, "task-retention-days", 30, "导数任务历史日志目录保留天数（1~3650，负数禁用自动清理）")

	resetCmd := &cobra.Command{
		Use:   "reset",
		Short: "清除在线热配置覆写，全部参数恢复为内置默认配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			pol, err := callWithVaultGuard(context.Background(), "恢复导数与磁盘保护默认策略", func(gctx context.Context) (*protocol.TransferPolicyInfo, error) {
				return newClient().ResetTransferPolicy(gctx)
			})
			if err != nil {
				return err
			}
			fmt.Println("✓ 已清空在线策略覆写，恢复为内置默认配置：")
			printTransferPolicy(pol)
			return nil
		},
	}

	cmd.AddCommand(showCmd, setCmd, resetCmd)
	return cmd
}

func printTransferPolicy(pol *protocol.TransferPolicyInfo) {
	if pol == nil {
		return
	}
	src := "内置默认配置"
	if pol.HasOverrides {
		src = "在线热配置 (SQLite 覆写)"
		if pol.UpdatedAt != "" {
			src += " · 更新于 " + formatLocalTimestampStr(pol.UpdatedAt, "2006-01-02 15:04:05")
		}
	}
	fmt.Printf("  配置来源         : %s\n", src)
	if pol.DefaultExportDir == "" {
		fmt.Printf("  默认导出根目录   : <未设置（使用发起人当前工作目录）>\n")
	} else {
		fmt.Printf("  默认导出根目录   : %s（当前用户展开: %s）\n", pol.DefaultExportDir, pol.EffectiveExportDir)
	}
	fmt.Printf("  非管理员路径锁定 : %s\n", policyBoolText(pol.EnforceExportDirNonAdmin))
	fmt.Printf("  最小剩余空间红线 : %s\n", policyMinFreeText(pol.MinFreeDiskMB))
	fmt.Printf("  最大使用率红线   : %s\n", policyMaxUsageText(pol.MaxDiskUsagePercent))
	fmt.Printf("  角色导数配额     : viewer=%d线程/%s内存/%s体积 | operator=%d线程/%s内存/%s体积 | admin=%d线程/%s内存/%s体积\n",
		pol.ViewerMaxThread, pol.ViewerMaxMem, policySizeText(pol.ViewerMaxFileSize),
		pol.OperatorMaxThread, pol.OperatorMaxMem, policySizeText(pol.OperatorMaxFileSize),
		pol.AdminMaxThread, pol.AdminMaxMem, policySizeText(pol.AdminMaxFileSize))
	fmt.Printf("  轻量快导行数上限 : %d 行\n", pol.QuickExportMaxRows)
	fmt.Printf("  任务日志保留天数 : %s\n", policyRetentionText(pol.TaskRetentionDays))
}

func policyRetentionText(days int) string {
	if days < 0 {
		return fmt.Sprintf("%d (禁用自动清理)", days)
	}
	return fmt.Sprintf("%d 天", days)
}

func policyBoolText(v bool) string {
	if v {
		return "已开启"
	}
	return "未开启"
}

func policyMinFreeText(mb uint64) string {
	if mb == 0 {
		return "0 (不限制)"
	}
	return fmt.Sprintf("%d MB (%.2f GB)", mb, float64(mb)/1024.0)
}

func policyMaxUsageText(pct int) string {
	if pct <= 0 {
		return "0 (不限制)"
	}
	return fmt.Sprintf("%d%%", pct)
}

func policySizeText(s string) string {
	v := strings.TrimSpace(s)
	if v == "" || v == "0" {
		return "0 (不限制)"
	}
	return v
}

func runTransferPolicyMenu(ctx context.Context, cli *client.Client) error {
	for {
		pol, err := cli.GetTransferPolicy(ctx)
		if err != nil {
			return err
		}
		dirLabel := "<未设置，使用当前工作目录>"
		if pol.DefaultExportDir != "" {
			dirLabel = pol.DefaultExportDir
		}
		srcState := "当前全部使用内置默认配置"
		if pol.HasOverrides {
			srcState = "当前存在在线覆写配置"
			if pol.UpdatedAt != "" {
				srcState += " (" + formatLocalTimestampStr(pol.UpdatedAt, "2006-01-02 15:04:05") + ")"
			}
		}

		opts := []tui.Option{
			{
				ID:     "default_dir",
				Label:  fmt.Sprintf("设置默认导出根目录模板: %s", dirLabel),
				Detail: "支持 {user} 自动按操作系统账号隔离（如 /data/obx_exports/{user}），留空取消默认根目录",
			},
			{
				ID:     "enforce_dir",
				Label:  fmt.Sprintf("切换非管理员导出路径锁定: %s", policyBoolText(pol.EnforceExportDirNonAdmin)),
				Detail: "启用后 viewer / operator 仅允许导出到其专属默认根目录内部，禁止路径或软链接逃逸",
			},
			{
				ID:     "min_free_mb",
				Label:  fmt.Sprintf("调整磁盘最小剩余空间红线: %s", policyMinFreeText(pol.MinFreeDiskMB)),
				Detail: "输出分区或暂存工作区剩余低于该值时阻断启动并自动熔断清理（0 表示不限）",
			},
			{
				ID:     "max_usage_pct",
				Label:  fmt.Sprintf("调整磁盘最大使用率红线: %s", policyMaxUsageText(pol.MaxDiskUsagePercent)),
				Detail: "分区磁盘使用率达到或超过该百分比时阻断并触发防爆熔断（1~99，0 表示不限）",
			},
			{
				ID:     "role_quota",
				Label:  fmt.Sprintf("调整角色导数并发线程与内存配额 (viewer=%d/%s | operator=%d/%s | admin=%d/%s)", pol.ViewerMaxThread, pol.ViewerMaxMem, pol.OperatorMaxThread, pol.OperatorMaxMem, pol.AdminMaxThread, pol.AdminMaxMem),
				Detail: "控制各角色执行 obdumper / obloader 的最大 --thread 与 JVM 内存上限",
			},
			{
				ID:     "role_size",
				Label:  fmt.Sprintf("调整单任务导出体积上限 (viewer=%s / operator=%s / admin=%s)", policySizeText(pol.ViewerMaxFileSize), policySizeText(pol.OperatorMaxFileSize), policySizeText(pol.AdminMaxFileSize)),
				Detail: "单次导出产物超出上限立即终止并清除半成品（支持 K/M/G/T 或 0 不限）",
			},
			{
				ID:     "quick_rows",
				Label:  fmt.Sprintf("调整轻量快导行数上限: %d 行", pol.QuickExportMaxRows),
				Detail: "控制 obx dump (quick) 与 obx exec -o 的最大导出行数（1~10000000）",
			},
			{
				ID:     "retention_days",
				Label:  fmt.Sprintf("调整导数任务历史日志保留天数: %s", policyRetentionText(pol.TaskRetentionDays)),
				Detail: "定期清理过期任务磁盘目录（保留 SQLite 摘要与审计；负数表示禁用自动清理）",
			},
			{
				ID:     "reset",
				Label:  "恢复为内置默认配置",
				Detail: srcState,
			},
		}

		sel, err := tui.SelectOne("导数与磁盘保护策略配置（免重启即时生效）", "选择要修改的配置项 · Esc 返回", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		var patch *protocol.TransferPolicyUpdateReq
		switch sel.ID {
		case "default_dir":
			val, back, err := askInput(
				"设置默认导出根目录模板",
				"支持 {user} 占位符（例如 /data/obx_exports/{user}）；输入后按 Enter 保存，Ctrl+U 清空并回车可取消设置",
				"/data/obx_exports/{user}",
				pol.DefaultExportDir,
				func(raw string) error {
					trimmed := strings.TrimSpace(raw)
					if trimmed == "" {
						return nil
					}
					return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{DefaultExportDir: &trimmed})
				},
			)
			if err != nil {
				return err
			}
			if !back {
				v := strings.TrimSpace(val)
				patch = &protocol.TransferPolicyUpdateReq{DefaultExportDir: &v}
			}

		case "enforce_dir":
			next := !pol.EnforceExportDirNonAdmin
			patch = &protocol.TransferPolicyUpdateReq{EnforceExportDirNonAdmin: &next}

		case "min_free_mb":
			val, back, err := askInput(
				"磁盘最小剩余空间红线 (MB)",
				"低于该阈值时阻断启动并在运行期熔断清理；输入 0 表示不限制剩余 MB",
				"2048",
				strconv.FormatUint(pol.MinFreeDiskMB, 10),
				func(raw string) error {
					n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
					if err != nil {
						return fmt.Errorf("请输入 >= 0 的整数 (单位 MB)")
					}
					return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{MinFreeDiskMB: &n})
				},
			)
			if err != nil {
				return err
			}
			if !back {
				n, _ := strconv.ParseUint(strings.TrimSpace(val), 10, 64)
				patch = &protocol.TransferPolicyUpdateReq{MinFreeDiskMB: &n}
			}

		case "max_usage_pct":
			val, back, err := askInput(
				"磁盘最大使用率红线 (%)",
				"分区使用率达到或超过该百分比时阻断并触发防爆熔断；请输入 1~99 或 0 (不限)",
				"90",
				strconv.Itoa(pol.MaxDiskUsagePercent),
				func(raw string) error {
					n, err := strconv.Atoi(strings.TrimSpace(raw))
					if err != nil {
						return fmt.Errorf("请输入 0 或 1~99 的整数")
					}
					return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{MaxDiskUsagePercent: &n})
				},
			)
			if err != nil {
				return err
			}
			if !back {
				n, _ := strconv.Atoi(strings.TrimSpace(val))
				patch = &protocol.TransferPolicyUpdateReq{MaxDiskUsagePercent: &n}
			}

		case "role_quota":
			roleOpts := []tui.Option{
				{ID: string(auth.RoleViewer), Label: fmt.Sprintf("修改 viewer 配额 (当前: %d 线程, %s 内存)", pol.ViewerMaxThread, pol.ViewerMaxMem)},
				{ID: string(auth.RoleOperator), Label: fmt.Sprintf("修改 operator 配额 (当前: %d 线程, %s 内存)", pol.OperatorMaxThread, pol.OperatorMaxMem)},
				{ID: string(auth.RoleAdmin), Label: fmt.Sprintf("修改 admin 配额 (当前: %d 线程, %s 内存)", pol.AdminMaxThread, pol.AdminMaxMem)},
			}
			rSel, err := tui.SelectOne("选择要修改并发与内存配额的角色", "Esc 返回上一级", roleOpts, false)
			if err != nil {
				return err
			}
			if rSel != nil {
				curThread, curMem := pol.ViewerMaxThread, pol.ViewerMaxMem
				if rSel.ID == string(auth.RoleOperator) {
					curThread, curMem = pol.OperatorMaxThread, pol.OperatorMaxMem
				} else if rSel.ID == string(auth.RoleAdmin) {
					curThread, curMem = pol.AdminMaxThread, pol.AdminMaxMem
				}
				thVal, back, err := askInput(
					fmt.Sprintf("设置 %s 角色最大并发线程数", rSel.ID),
					"允许范围 1 ~ 64",
					strconv.Itoa(curThread),
					strconv.Itoa(curThread),
					func(raw string) error {
						n, perr := strconv.Atoi(strings.TrimSpace(raw))
						if perr != nil || n < 1 || n > 64 {
							return fmt.Errorf("请输入 1 ~ 64 之间的整数")
						}
						return nil
					},
				)
				if err != nil {
					return err
				}
				if !back {
					memVal, backMem, err := askInput(
						fmt.Sprintf("设置 %s 角色最大 JVM 内存配额", rSel.ID),
						"支持格式如 512M / 2G / 4G / 8G（范围 256M ~ 64G）",
						curMem,
						curMem,
						transfer.ValidateMemExpr,
					)
					if err != nil {
						return err
					}
					if !backMem {
						th, _ := strconv.Atoi(strings.TrimSpace(thVal))
						mv := strings.TrimSpace(memVal)
						switch rSel.ID {
						case string(auth.RoleViewer):
							patch = &protocol.TransferPolicyUpdateReq{ViewerMaxThread: &th, ViewerMaxMem: &mv}
						case string(auth.RoleOperator):
							patch = &protocol.TransferPolicyUpdateReq{OperatorMaxThread: &th, OperatorMaxMem: &mv}
						case string(auth.RoleAdmin):
							patch = &protocol.TransferPolicyUpdateReq{AdminMaxThread: &th, AdminMaxMem: &mv}
						}
					}
				}
			}

		case "role_size":
			roleOpts := []tui.Option{
				{ID: string(auth.RoleViewer), Label: fmt.Sprintf("修改 viewer 体积上限 (当前: %s)", policySizeText(pol.ViewerMaxFileSize))},
				{ID: string(auth.RoleOperator), Label: fmt.Sprintf("修改 operator 体积上限 (当前: %s)", policySizeText(pol.OperatorMaxFileSize))},
				{ID: string(auth.RoleAdmin), Label: fmt.Sprintf("修改 admin 体积上限 (当前: %s)", policySizeText(pol.AdminMaxFileSize))},
			}
			rSel, err := tui.SelectOne("选择要修改单任务体积上限的角色", "Esc 返回上一级", roleOpts, false)
			if err != nil {
				return err
			}
			if rSel != nil {
				curVal := pol.ViewerMaxFileSize
				if rSel.ID == string(auth.RoleOperator) {
					curVal = pol.OperatorMaxFileSize
				} else if rSel.ID == string(auth.RoleAdmin) {
					curVal = pol.AdminMaxFileSize
				}
				val, back, err := askInput(
					fmt.Sprintf("设置 %s 角色单任务导出体积上限", rSel.ID),
					"支持格式如 512M / 2G / 10G / 1.5T，输入 0 表示不限制",
					"2G",
					curVal,
					func(raw string) error {
						_, perr := transfer.ParseSizeBytes(raw)
						return perr
					},
				)
				if err != nil {
					return err
				}
				if !back {
					v := strings.TrimSpace(val)
					switch rSel.ID {
					case string(auth.RoleViewer):
						patch = &protocol.TransferPolicyUpdateReq{ViewerMaxFileSize: &v}
					case string(auth.RoleOperator):
						patch = &protocol.TransferPolicyUpdateReq{OperatorMaxFileSize: &v}
					case string(auth.RoleAdmin):
						patch = &protocol.TransferPolicyUpdateReq{AdminMaxFileSize: &v}
					}
				}
			}

		case "quick_rows":
			val, back, err := askInput(
				"设置轻量快导单次安全行数上限",
				"影响 obx dump (quick) 与 obx exec -o 的单次行数限制（1 ~ 10000000）",
				"100000",
				strconv.Itoa(pol.QuickExportMaxRows),
				func(raw string) error {
					n, err := strconv.Atoi(strings.TrimSpace(raw))
					if err != nil {
						return fmt.Errorf("请输入合法正整数")
					}
					return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{QuickExportMaxRows: &n})
				},
			)
			if err != nil {
				return err
			}
			if !back {
				n, _ := strconv.Atoi(strings.TrimSpace(val))
				patch = &protocol.TransferPolicyUpdateReq{QuickExportMaxRows: &n}
			}

		case "retention_days":
			val, back, err := askInput(
				"设置导数任务历史日志保留天数",
				"输入 1 ~ 3650 表示保留天数，输入负数（如 -1）禁用自动清理",
				"30",
				strconv.Itoa(pol.TaskRetentionDays),
				func(raw string) error {
					n, err := strconv.Atoi(strings.TrimSpace(raw))
					if err != nil {
						return fmt.Errorf("请输入非零整数")
					}
					return transfer.ValidatePolicyUpdate(protocol.TransferPolicyUpdateReq{TaskRetentionDays: &n})
				},
			)
			if err != nil {
				return err
			}
			if !back {
				n, _ := strconv.Atoi(strings.TrimSpace(val))
				patch = &protocol.TransferPolicyUpdateReq{TaskRetentionDays: &n}
			}

		case "reset":
			confirmed, back, err := askConfirm("确认恢复导数保护策略？", "将清除全部在线热配置覆写并立即回退到内置默认配置", false)
			if err != nil {
				return err
			}
			if !back && confirmed {
				if _, err := callWithVaultGuard(ctx, "恢复导数与磁盘保护默认策略", func(gctx context.Context) (*protocol.TransferPolicyInfo, error) {
					return cli.ResetTransferPolicy(gctx)
				}); err != nil {
					fmt.Fprintf(os.Stderr, "\n✗ 重置策略失败: %v\n", err)
					pauseBeforeMenu()
				}
			}
		}

		if patch != nil {
			if _, err := callWithVaultGuard(ctx, "更新导数与磁盘保护策略", func(gctx context.Context) (*protocol.TransferPolicyInfo, error) {
				return cli.UpdateTransferPolicy(gctx, *patch)
			}); err != nil {
				fmt.Fprintf(os.Stderr, "\n✗ 更新策略失败: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

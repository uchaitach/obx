package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

func buildGuardCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "guard",
		Short: "管理数据库连接并发护栏、PTY/SQL 保护阈值与认证冷却熔断（实时生效）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if flagNonInteractive {
				return fmt.Errorf("非交互模式下请使用子命令: status / policy / unlock")
			}
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			if prof.Role != auth.RoleAdmin {
				return fmt.Errorf("权限不足: 仅管理员 (admin) 可管理连接护栏与熔断状态")
			}
			ensureSessionContext(prof)
			return runGuardInteractiveMenu(ctx, cli)
		},
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "查看当前实时连接/导数任务占用、生效护栏参数与认证失败熔断列表",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := newClient().GetGuardStatus(context.Background())
			if err != nil {
				return err
			}
			printGuardStatus(st)
			return nil
		},
	}

	policyCmd := &cobra.Command{
		Use:   "policy",
		Short: "查看或在线调整连接护栏策略参数",
		RunE: func(cmd *cobra.Command, args []string) error {
			pol, err := newClient().GetGuardPolicy(context.Background())
			if err != nil {
				return err
			}
			printGuardPolicy(pol)
			return nil
		},
	}

	var (
		flagSysMax        int
		flagClusterMax    int
		flagTenantMax     int
		flagQueueWait     int
		flagTrGlobalMax   int
		flagTrTenantMax   int
		flagAuthSys         int
		flagAuthTenant      int
		flagCooldownMin     int
		flagMaxProbeAttempt int
		flagInternalSec     int
		flagExecMaxRows   int
		flagPTYIdleMin    int
	)
	policySetCmd := &cobra.Command{
		Use:   "set",
		Short: "在线更新护栏策略参数（立即生效，无需重启 obxd）",
		RunE: func(cmd *cobra.Command, args []string) error {
			req := protocol.GuardPolicyUpdateReq{}
			changed := false
			f := cmd.Flags()
			bindInt := func(flagName string, dst **int, val int) {
				if f.Changed(flagName) {
					v := val
					*dst = &v
					changed = true
				}
			}
			bindInt("sys-max", &req.SysMaxConcurrency, flagSysMax)
			bindInt("cluster-max", &req.ClusterMaxConcurrency, flagClusterMax)
			bindInt("tenant-max", &req.TenantMaxConcurrency, flagTenantMax)
			bindInt("queue-wait", &req.QueueWaitSeconds, flagQueueWait)
			bindInt("transfer-global-max", &req.TransferGlobalMax, flagTrGlobalMax)
			bindInt("transfer-tenant-max", &req.TransferTenantMax, flagTrTenantMax)
			bindInt("auth-fail-sys", &req.AuthFailThresholdSys, flagAuthSys)
			bindInt("auth-fail-tenant", &req.AuthFailThresholdTenant, flagAuthTenant)
			bindInt("auth-cooldown", &req.AuthCooldownMinutes, flagCooldownMin)
			bindInt("max-probe-attempts", &req.MaxOnboardProbeAttempts, flagMaxProbeAttempt)
			bindInt("internal-timeout", &req.InternalQueryTimeoutSeconds, flagInternalSec)
			bindInt("exec-max-rows", &req.ExecMaxRows, flagExecMaxRows)
			bindInt("pty-idle-timeout", &req.PTYIdleTimeoutMinutes, flagPTYIdleMin)
			if !changed {
				return fmt.Errorf("请至少指定一项需要调整的参数（可运行 obx guard policy set -h 查看可用参数）")
			}

			pol, err := callWithVaultGuard(context.Background(), "更新连接护栏策略", func(gctx context.Context) (*protocol.GuardPolicyInfo, error) {
				return newClient().UpdateGuardPolicy(gctx, req)
			})
			if err != nil {
				return err
			}
			fmt.Println("✓ 连接护栏策略已更新并即时生效：")
			printGuardPolicy(pol)
			return nil
		},
	}
	policySetCmd.Flags().IntVar(&flagSysMax, "sys-max", 1, "单集群 sys 租户内部短连接并发上限")
	policySetCmd.Flags().IntVar(&flagClusterMax, "cluster-max", 4, "单集群内部短连接总并发上限")
	policySetCmd.Flags().IntVar(&flagTenantMax, "tenant-max", 2, "单租户内部短连接并发上限")
	policySetCmd.Flags().IntVar(&flagQueueWait, "queue-wait", 5, "内部短连接并发排队等待秒数")
	policySetCmd.Flags().IntVar(&flagTrGlobalMax, "transfer-global-max", 2, "全局同时运行的导数/导入任务上限")
	policySetCmd.Flags().IntVar(&flagTrTenantMax, "transfer-tenant-max", 1, "单租户同时运行的导数/导入任务上限")
	policySetCmd.Flags().IntVar(&flagAuthSys, "auth-fail-sys", 2, "sys 租户账号连续认证失败熔断阈值")
	policySetCmd.Flags().IntVar(&flagAuthTenant, "auth-fail-tenant", 3, "业务租户账号连续认证失败熔断阈值")
	policySetCmd.Flags().IntVar(&flagCooldownMin, "auth-cooldown", 10, "认证失败熔断冷却分钟数")
	policySetCmd.Flags().IntVar(&flagMaxProbeAttempt, "max-probe-attempts", 3, "纳管密码池单账号最大探测上限 (1~20)")
	policySetCmd.Flags().IntVar(&flagInternalSec, "internal-timeout", 15, "内部探活/元查询上下文超时秒数")
	policySetCmd.Flags().IntVar(&flagExecMaxRows, "exec-max-rows", 10000, "obx exec 单次最大返回行数上限")
	policySetCmd.Flags().IntVar(&flagPTYIdleMin, "pty-idle-timeout", 30, "交互式 obx conn 空闲自动断开分钟数（0 表示不限）")

	policyResetCmd := &cobra.Command{
		Use:   "reset",
		Short: "清除自定义护栏策略，恢复当前环境内置默认配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			pol, err := callWithVaultGuard(context.Background(), "恢复连接护栏默认策略", func(gctx context.Context) (*protocol.GuardPolicyInfo, error) {
				return newClient().ResetGuardPolicy(gctx)
			})
			if err != nil {
				return err
			}
			fmt.Println("✓ 已清除自定义策略，恢复环境默认护栏参数：")
			printGuardPolicy(pol)
			return nil
		},
	}

	policyCmd.AddCommand(policySetCmd, policyResetCmd)

	var (
		flagCluster string
		flagTenant  string
		flagUser    string
		flagAll     bool
	)
	unlockCmd := &cobra.Command{
		Use:   "unlock",
		Short: "手动解除指定账号或全部认证失败冷却熔断",
		RunE: func(cmd *cobra.Command, args []string) error {
			req := protocol.GuardUnlockReq{
				ClusterName: strings.TrimSpace(flagCluster),
				TenantName:  strings.TrimSpace(flagTenant),
				Username:    strings.TrimSpace(flagUser),
				All:         flagAll,
			}
			if !req.All && req.ClusterName == "" && req.TenantName == "" && req.Username == "" {
				return fmt.Errorf("请指定 --cluster / --tenant / --user，或使用 --all 解除全部冷却")
			}
			resp, err := callWithVaultGuard(context.Background(), "解除认证冷却熔断", func(gctx context.Context) (*protocol.GuardUnlockResp, error) {
				return newClient().UnlockGuardBreakers(gctx, req)
			})
			if err != nil {
				return err
			}
			fmt.Printf("✓ 已解除 %d 条熔断记录\n", resp.UnlockedCount)
			return nil
		},
	}
	unlockCmd.Flags().StringVar(&flagCluster, "cluster", "", "集群名称")
	unlockCmd.Flags().StringVar(&flagTenant, "tenant", "", "租户名称")
	unlockCmd.Flags().StringVar(&flagUser, "user", "", "数据库用户名")
	unlockCmd.Flags().BoolVar(&flagAll, "all", false, "解除全部认证熔断记录")

	cmd.AddCommand(statusCmd, policyCmd, unlockCmd)
	return cmd
}

func formatGuardItemKindLabel(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "query":
		return "短连接"
	case "pty":
		return "交互终端"
	case "transfer":
		return "导数/导入"
	default:
		return kind
	}
}

func printGuardPolicy(pol *protocol.GuardPolicyInfo) {
	if pol == nil {
		return
	}
	src := fmt.Sprintf("环境内置默认 (%s)", strings.ToUpper(pol.Env))
	if pol.HasOverrides {
		src = "自定义策略（覆盖内置默认）"
		if pol.UpdatedAt != "" {
			src += " · 更新于 " + formatLocalTimestampStr(pol.UpdatedAt, "2006-01-02 15:04:05")
		}
	}
	idleText := "不限制"
	if pol.PTYIdleTimeoutMinutes > 0 {
		idleText = fmt.Sprintf("%d 分钟", pol.PTYIdleTimeoutMinutes)
	}
	fmt.Printf("  配置来源         : %s\n", src)
	fmt.Printf("  短连接并发上限   : sys=%d | 单集群=%d | 单租户=%d | 排队超时=%ds\n",
		pol.SysMaxConcurrency, pol.ClusterMaxConcurrency, pol.TenantMaxConcurrency, pol.QueueWaitSeconds)
	fmt.Printf("  导数/导入并发    : 全局=%d | 单租户=%d\n",
		pol.TransferGlobalMax, pol.TransferTenantMax)
	fmt.Printf("  认证熔断冷却     : sys阈值=%d次 | 租户阈值=%d次 | 冷却=%d分钟 | 纳管探测上限=%d次\n",
		pol.AuthFailThresholdSys, pol.AuthFailThresholdTenant, pol.AuthCooldownMinutes, pol.MaxOnboardProbeAttempts)
	fmt.Printf("  查询与会话限制   : 内部超时=%ds | exec上限=%d行 | PTY空闲=%s\n",
		pol.InternalQueryTimeoutSeconds, pol.ExecMaxRows, idleText)
}

func printGuardStatus(st *protocol.GuardStatusResp) {
	if st == nil {
		return
	}
	fmt.Println("=== 实时护栏策略 ===")
	printGuardPolicy(&st.Policy)
	fmt.Printf("\n=== 实时活跃连接与任务 (短连接=%d | PTY=%d | 导数/导入=%d) ===\n",
		st.ActiveQueries, st.ActivePTYs, st.ActiveTransfers)
	if len(st.ActiveItems) == 0 {
		fmt.Println("  当前无活跃数据库连接或导数任务")
	} else {
		for _, it := range st.ActiveItems {
			fmt.Printf("  - [%s] %s | %s (%s) | os=%s op=%s | 开始=%s\n",
				it.Kind, it.ID, tenantref.Format(it.ClusterName, it.TenantName), it.Username, it.OSUser, it.Op, formatLocalTimestampStr(it.StartedAt, "2006-01-02 15:04:05"))
		}
	}
	fmt.Printf("\n=== 认证失败熔断记录 (%d 条) ===\n", len(st.Breakers))
	if len(st.Breakers) == 0 {
		fmt.Println("  当前无认证失败或冷却记录")
	} else {
		for _, b := range st.Breakers {
			state := "计数中"
			if b.IsActive {
				state = "冷却拦截至 " + formatLocalTimestampStr(b.CooldownUntil, "2006-01-02 15:04:05")
			} else if b.CooldownUntil != "" {
				state = "冷却已过期"
			}
			fmt.Printf("  - %s@%s#%s | 失败 %d/%d | %s | 最近错误: %s\n",
				b.Username, b.TenantName, b.ClusterName, b.FailCount, b.Threshold, state, b.LastError)
		}
	}
}

func formatGuardStatusDetail(st *protocol.GuardStatusResp) string {
	if st == nil {
		return ""
	}
	pol := st.Policy
	src := fmt.Sprintf("环境内置默认 (%s)", strings.ToUpper(pol.Env))
	if pol.HasOverrides {
		src = "自定义策略（覆盖内置默认）"
		if pol.UpdatedAt != "" {
			src += " · 更新于 " + formatLocalTimestampStr(pol.UpdatedAt, "2006-01-02 15:04:05")
		}
	}
	idleText := "不限制"
	if pol.PTYIdleTimeoutMinutes > 0 {
		idleText = fmt.Sprintf("%d 分钟", pol.PTYIdleTimeoutMinutes)
	}

	var sb strings.Builder
	sb.WriteString("【实时护栏策略】\n")
	sb.WriteString(fmt.Sprintf("  配置来源       : %s\n", src))
	sb.WriteString(fmt.Sprintf("  短连接并发上限 : sys=%d · 单集群=%d · 单租户=%d · 排队超时=%ds\n",
		pol.SysMaxConcurrency, pol.ClusterMaxConcurrency, pol.TenantMaxConcurrency, pol.QueueWaitSeconds))
	sb.WriteString(fmt.Sprintf("  导数/导入并发  : 全局=%d · 单租户=%d\n",
		pol.TransferGlobalMax, pol.TransferTenantMax))
	sb.WriteString(fmt.Sprintf("  认证熔断冷却   : sys阈值=%d次 · 租户阈值=%d次 · 冷却=%d分钟 · 探测上限=%d次\n",
		pol.AuthFailThresholdSys, pol.AuthFailThresholdTenant, pol.AuthCooldownMinutes, pol.MaxOnboardProbeAttempts))
	sb.WriteString(fmt.Sprintf("  查询与会话限制 : 内部超时=%ds · exec上限=%d行 · PTY空闲=%s\n",
		pol.InternalQueryTimeoutSeconds, pol.ExecMaxRows, idleText))

	sb.WriteString(fmt.Sprintf("\n【活跃连接与任务】（短连接 %d · PTY %d · 导数 %d）\n",
		st.ActiveQueries, st.ActivePTYs, st.ActiveTransfers))
	if len(st.ActiveItems) == 0 {
		sb.WriteString("  当前无活跃数据库连接或导数任务\n")
	} else {
		rows := make([][]string, 0, len(st.ActiveItems))
		for _, it := range st.ActiveItems {
			rows = append(rows, []string{
				formatGuardItemKindLabel(it.Kind),
				it.ID,
				tenantref.Format(it.ClusterName, it.TenantName),
				it.Username,
				it.OSUser,
				it.Op,
				formatLocalTimestampStr(it.StartedAt, "01-02 15:04:05"),
			})
		}
		sb.WriteString(tui.RenderTable([]string{"类型", "标识", "目标租户", "数据库用户", "系统用户", "操作", "开始时间"}, rows, 0))
	}

	sb.WriteString(fmt.Sprintf("\n【认证熔断记录】（共 %d 条）\n", len(st.Breakers)))
	if len(st.Breakers) == 0 {
		sb.WriteString("  当前无认证失败或冷却记录\n")
	} else {
		rows := make([][]string, 0, len(st.Breakers))
		for _, b := range st.Breakers {
			state := "计数中"
			if b.IsActive {
				state = "冷却至 " + formatLocalTimestampStr(b.CooldownUntil, "01-02 15:04:05")
			} else if b.CooldownUntil != "" {
				state = "已过期"
			}
			rows = append(rows, []string{
				fmt.Sprintf("%s@%s#%s", b.Username, b.TenantName, b.ClusterName),
				fmt.Sprintf("%d/%d", b.FailCount, b.Threshold),
				state,
				b.LastError,
			})
		}
		sb.WriteString(tui.RenderTable([]string{"账号目标", "失败次数", "状态", "最近错误"}, rows, 0))
	}
	return sb.String()
}

func runGuardInteractiveMenu(ctx context.Context, cli *client.Client) error {
	pop := tui.PushBreadcrumb("连接护栏与熔断管理")
	defer pop()

	lastID := ""
	for {
		st, err := cli.GetGuardStatus(ctx)
		if err != nil {
			return err
		}
		pol := st.Policy
		activeBreakers := 0
		for _, b := range st.Breakers {
			if b.IsActive {
				activeBreakers++
			}
		}

		header := fmt.Sprintf("环境 %s · 短连接 %d · PTY %d · 导数 %d · 冷却中 %d/%d\n并发上限: sys %d · 集群 %d · 租户 %d",
			strings.ToUpper(pol.Env), st.ActiveQueries, st.ActivePTYs, st.ActiveTransfers,
			activeBreakers, len(st.Breakers), pol.SysMaxConcurrency, pol.ClusterMaxConcurrency, pol.TenantMaxConcurrency)

		idleSummary := "不限制"
		if pol.PTYIdleTimeoutMinutes > 0 {
			idleSummary = fmt.Sprintf("%d分钟", pol.PTYIdleTimeoutMinutes)
		}
		opts := []tui.Option{
			{ID: "status", Label: "查看实时连接占用与熔断明细", Detail: "浏览正在运行的查询/PTY/导数任务及认证冷却账号"},
			{ID: "concurrency", Label: "调整并发闸门上限", Detail: fmt.Sprintf("sys=%d · 单集群=%d · 单租户=%d · 导数=%d/%d", pol.SysMaxConcurrency, pol.ClusterMaxConcurrency, pol.TenantMaxConcurrency, pol.TransferGlobalMax, pol.TransferTenantMax)},
			{ID: "breaker_cfg", Label: "调整认证熔断与冷却阈值", Detail: fmt.Sprintf("sys=%d · 租户=%d · 冷却=%d分钟 · 探测上限=%d次", pol.AuthFailThresholdSys, pol.AuthFailThresholdTenant, pol.AuthCooldownMinutes, pol.MaxOnboardProbeAttempts)},
			{ID: "session_cfg", Label: "调整查询超时与会话限制", Detail: fmt.Sprintf("内部超时=%ds · exec上限=%d行 · PTY空闲=%s", pol.InternalQueryTimeoutSeconds, pol.ExecMaxRows, idleSummary)},
			{ID: "unlock", Label: "手动解除认证熔断冷却", Detail: fmt.Sprintf("熔断记录 %d 条（冷却中 %d 条）", len(st.Breakers), activeBreakers)},
			{ID: "reset", Label: "恢复环境默认护栏参数", Detail: "清除自定义策略，恢复当前环境内置默认配置"},
		}
		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "连接护栏与熔断管理",
			Subtitle:     header,
			Options:      opts,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil || sel == nil {
			return err
		}
		if sel.ID == tui.RefreshActionID {
			notifyInfo("已刷新实时护栏状态")
			continue
		}
		lastID = sel.ID

		switch sel.ID {
		case "status":
			_ = tui.ShowDetail("实时护栏与熔断明细", fmt.Sprintf("环境 %s · 活跃连接 %d · 熔断记录 %d 条", strings.ToUpper(pol.Env), len(st.ActiveItems), len(st.Breakers)), formatGuardStatusDetail(st))
		case "concurrency":
			changed, err := editGuardConcurrencyInteractive(ctx, cli, pol)
			if err != nil {
				notifyErrPrefix("更新并发闸门上限失败", err)
			} else if changed {
				notifyOK("并发闸门上限已更新并即时生效")
			}
		case "breaker_cfg":
			changed, err := editGuardBreakerCfgInteractive(ctx, cli, pol)
			if err != nil {
				notifyErrPrefix("更新认证熔断阈值失败", err)
			} else if changed {
				notifyOK("认证熔断配置已更新并即时生效")
			}
		case "session_cfg":
			changed, err := editGuardSessionCfgInteractive(ctx, cli, pol)
			if err != nil {
				notifyErrPrefix("更新查询与会话护栏失败", err)
			} else if changed {
				notifyOK("查询与会话护栏参数已更新并即时生效")
			}
		case "unlock":
			unlocked, handled, err := unlockGuardBreakerInteractive(ctx, cli, st.Breakers)
			if err != nil {
				notifyErrPrefix("解除熔断失败", err)
			} else if handled {
				notifyOK("已解除 %d 条熔断记录", unlocked)
			}
		case "reset":
			resetDone, err := confirmAndResetGuardPolicy(ctx, func(rctx context.Context) error {
				_, rerr := callWithVaultGuard(rctx, "恢复默认护栏策略", func(gctx context.Context) (*protocol.GuardPolicyInfo, error) {
					return cli.ResetGuardPolicy(gctx)
				})
				return rerr
			})
			if err != nil {
				notifyErrPrefix("恢复默认护栏策略失败", err)
			} else if resetDone {
				notifyOK("已恢复环境默认护栏策略")
			}
		}
	}
}

func confirmAndResetGuardPolicy(ctx context.Context, resetFn func(context.Context) error) (bool, error) {
	ok, err := confirmRiskAction("恢复默认护栏策略", "确认清除自定义护栏策略并恢复为当前环境内置默认吗？")
	if err != nil || !ok {
		return false, err
	}
	if err := resetFn(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func promptIntField(title, subtitle string, curVal, minVal, maxVal int) (int, bool, error) {
	valStr, cancelled, err := promptInputFn(title, subtitle, strconv.Itoa(curVal), strconv.Itoa(curVal), func(s string) error {
		n, perr := strconv.Atoi(strings.TrimSpace(s))
		if perr != nil || n < minVal || n > maxVal {
			return fmt.Errorf("请输入 %d ~ %d 之间的整数", minVal, maxVal)
		}
		return nil
	})
	if err != nil || cancelled {
		return curVal, false, err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(valStr))
	return n, true, nil
}

func editGuardConcurrencyInteractive(ctx context.Context, cli *client.Client, pol protocol.GuardPolicyInfo) (bool, error) {
	sysMax, ok, err := promptIntField("单集群 sys 租户短连接并发上限", "建议 prod=1 严格串行（1~32）", pol.SysMaxConcurrency, 1, 32)
	if err != nil || !ok {
		return false, err
	}
	clusterMax, ok, err := promptIntField("单集群内部短连接并发上限", "覆盖巡检、纳管、对账与 SQL 执行（1~64）", pol.ClusterMaxConcurrency, 1, 64)
	if err != nil || !ok {
		return false, err
	}
	tenantMax, ok, err := promptIntField("单租户内部短连接并发上限", "1~64", pol.TenantMaxConcurrency, 1, 64)
	if err != nil || !ok {
		return false, err
	}
	trGlobal, ok, err := promptIntField("全局导数/导入任务并发上限", "1~32", pol.TransferGlobalMax, 1, 32)
	if err != nil || !ok {
		return false, err
	}
	trTenant, ok, err := promptIntField("单租户导数/导入任务并发上限", "1~16", pol.TransferTenantMax, 1, 16)
	if err != nil || !ok {
		return false, err
	}
	req := protocol.GuardPolicyUpdateReq{
		SysMaxConcurrency:     &sysMax,
		ClusterMaxConcurrency: &clusterMax,
		TenantMaxConcurrency:  &tenantMax,
		TransferGlobalMax:     &trGlobal,
		TransferTenantMax:     &trTenant,
	}
	if _, err := callWithVaultGuard(ctx, "更新并发闸门上限", func(gctx context.Context) (*protocol.GuardPolicyInfo, error) {
		return cli.UpdateGuardPolicy(gctx, req)
	}); err != nil {
		return false, err
	}
	return true, nil
}

func editGuardBreakerCfgInteractive(ctx context.Context, cli *client.Client, pol protocol.GuardPolicyInfo) (bool, error) {
	authSys, ok, err := promptIntField("sys 租户连续认证失败触发冷却次数", "1~20", pol.AuthFailThresholdSys, 1, 20)
	if err != nil || !ok {
		return false, err
	}
	authTenant, ok, err := promptIntField("业务租户连续认证失败触发冷却次数", "1~20", pol.AuthFailThresholdTenant, 1, 20)
	if err != nil || !ok {
		return false, err
	}
	cooldownMin, ok, err := promptIntField("触发熔断后的冷却分钟数", "1~1440", pol.AuthCooldownMinutes, 1, 1440)
	if err != nil || !ok {
		return false, err
	}
	probeMax, ok, err := promptIntField("纳管密码池单账号最大探测次数", "防锁号探测上限（1~20）", pol.MaxOnboardProbeAttempts, 1, 20)
	if err != nil || !ok {
		return false, err
	}
	req := protocol.GuardPolicyUpdateReq{
		AuthFailThresholdSys:    &authSys,
		AuthFailThresholdTenant: &authTenant,
		AuthCooldownMinutes:     &cooldownMin,
		MaxOnboardProbeAttempts: &probeMax,
	}
	if _, err := callWithVaultGuard(ctx, "更新认证熔断阈值", func(gctx context.Context) (*protocol.GuardPolicyInfo, error) {
		return cli.UpdateGuardPolicy(gctx, req)
	}); err != nil {
		return false, err
	}
	return true, nil
}

func editGuardSessionCfgInteractive(ctx context.Context, cli *client.Client, pol protocol.GuardPolicyInfo) (bool, error) {
	internalSec, ok, err := promptIntField("内部元数据查询与探活超时（秒）", "3~300", pol.InternalQueryTimeoutSeconds, 3, 300)
	if err != nil || !ok {
		return false, err
	}
	execRows, ok, err := promptIntField("obx exec 单次最大返回行数", "100~500000", pol.ExecMaxRows, 100, 500000)
	if err != nil || !ok {
		return false, err
	}
	ptyIdle, ok, err := promptIntField("交互终端 obx conn 空闲自动断开（分钟）", "0 表示不限制（0~1440）", pol.PTYIdleTimeoutMinutes, 0, 1440)
	if err != nil || !ok {
		return false, err
	}
	req := protocol.GuardPolicyUpdateReq{
		InternalQueryTimeoutSeconds: &internalSec,
		ExecMaxRows:                 &execRows,
		PTYIdleTimeoutMinutes:       &ptyIdle,
	}
	if _, err := callWithVaultGuard(ctx, "更新查询与会话护栏参数", func(gctx context.Context) (*protocol.GuardPolicyInfo, error) {
		return cli.UpdateGuardPolicy(gctx, req)
	}); err != nil {
		return false, err
	}
	return true, nil
}

func unlockGuardBreakerInteractive(ctx context.Context, cli *client.Client, breakers []protocol.AuthCircuitBreakerItem) (int, bool, error) {
	if len(breakers) == 0 {
		notifyInfo("当前没有认证失败或冷却记录")
		return 0, false, nil
	}
	opts := []tui.Option{
		{ID: "__ALL__", Label: "▶ 解除全部熔断记录", Detail: fmt.Sprintf("清空全部 %d 条认证冷却状态", len(breakers)), IsAction: true},
	}
	for i, b := range breakers {
		state := fmt.Sprintf("失败 %d/%d", b.FailCount, b.Threshold)
		tone := tui.ToneWarn
		if b.IsActive {
			state += " · 冷却至 " + formatLocalTimestampStr(b.CooldownUntil, "01-02 15:04:05")
			tone = tui.ToneError
		}
		opts = append(opts, tui.Option{
			ID:        strconv.Itoa(i),
			Label:     fmt.Sprintf("%s@%s#%s", b.Username, b.TenantName, b.ClusterName),
			LabelTone: tone,
			Detail:    state + " · " + b.LastError,
		})
	}
	sel, err := tui.Select(tui.SelectConfig{
		Title:    "选择要解除熔断冷却的目标",
		Subtitle: fmt.Sprintf("共 %d 条熔断记录", len(breakers)),
		Options:  opts,
		Paged:    true,
	})
	if err != nil || sel == nil {
		return 0, false, err
	}
	var req protocol.GuardUnlockReq
	if sel.ID == "__ALL__" {
		req.All = true
	} else {
		idx, _ := strconv.Atoi(sel.ID)
		b := breakers[idx]
		req.ClusterName = b.ClusterName
		req.TenantName = b.TenantName
		req.Username = b.Username
	}
	resp, err := callWithVaultGuard(ctx, "解除认证冷却熔断", func(gctx context.Context) (*protocol.GuardUnlockResp, error) {
		return cli.UnlockGuardBreakers(gctx, req)
	})
	if err != nil {
		return 0, false, err
	}
	return resp.UnlockedCount, true, nil
}

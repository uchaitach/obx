package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

func buildFilterCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "filter",
		Short: "管理全局过滤规则（系统用户/系统库）、角色匹配规则与存量台账重算（仅 admin）",
		Long: "管理全局过滤规则（system_user / system_db，支持大小写不敏感通配符 *）、\n" +
			"账号角色匹配规则（sync/monitor/archive/readonly/biz），以及存量台账预览清理与重算。\n" +
			"直接执行 `obx filter` 进入交互管理菜单。",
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
			if prof.Role != auth.RoleAdmin {
				return fmt.Errorf("权限不足: 全局过滤与角色规则治理仅限 admin 角色")
			}
			return runGovernanceRulesMenu(ctx, cli)
		},
	}

	var listKind string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "列出全局系统用户/系统库过滤规则",
		RunE: func(cmd *cobra.Command, args []string) error {
			items, err := newClient().ListGlobalFilterRules(context.Background(), listKind)
			if err != nil {
				return err
			}
			printFilterRulesTable(items)
			return nil
		},
	}
	listCmd.Flags().StringVar(&listKind, "kind", "", "按类别筛选: system_user | system_db")

	var addKind, addMode, addPattern, addRemark string
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "新增自定义过滤规则（支持通配符 *）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if addKind == "" || addPattern == "" {
				return fmt.Errorf("请指定 --kind (system_user|system_db) 与 --pattern")
			}
			item, err := newClient().AddGlobalFilterRule(context.Background(), protocol.UpsertFilterRuleReq{
				RuleKind:   addKind,
				CompatMode: addMode,
				Pattern:    addPattern,
				Remark:     addRemark,
			})
			if err != nil {
				return err
			}
			fmt.Printf("✓ 已保存过滤规则 #%d: kind=%s mode=%s pattern=%s\n", item.ID, item.RuleKind, item.CompatMode, item.Pattern)
			return nil
		},
	}
	addCmd.Flags().StringVar(&addKind, "kind", "", "规则类别: system_user | system_db")
	addCmd.Flags().StringVar(&addMode, "mode", "all", "适用兼容模式: all | mysql | oracle")
	addCmd.Flags().StringVar(&addPattern, "pattern", "", "匹配模式（忽略大小写，支持 * 通配符，如 oms* / *dbmon*）")
	addCmd.Flags().StringVar(&addRemark, "remark", "", "备注说明")

	enableCmd := &cobra.Command{
		Use:   "enable <id>",
		Short: "启用指定过滤规则",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("无效规则 ID %q", args[0])
			}
			if err := newClient().ToggleGlobalFilterRule(context.Background(), id, true); err != nil {
				return err
			}
			fmt.Printf("✓ 已启用过滤规则 #%d\n", id)
			return nil
		},
	}

	disableCmd := &cobra.Command{
		Use:   "disable <id>",
		Short: "禁用指定过滤规则（可用于临时放开内置过滤项，如 test 库）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("无效规则 ID %q", args[0])
			}
			if err := newClient().ToggleGlobalFilterRule(context.Background(), id, false); err != nil {
				return err
			}
			fmt.Printf("✓ 已禁用过滤规则 #%d\n", id)
			return nil
		},
	}

	deleteCmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "删除自定义过滤规则（内置规则不可删除，请用 disable）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("无效规则 ID %q", args[0])
			}
			if err := newClient().DeleteGlobalFilterRule(context.Background(), id); err != nil {
				return err
			}
			fmt.Printf("✓ 已删除自定义过滤规则 #%d\n", id)
			return nil
		},
	}

	resetCmd := &cobra.Command{
		Use:   "reset",
		Short: "恢复系统内置过滤规则为默认启用状态",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClient().ResetGlobalFilterRules(context.Background()); err != nil {
				return err
			}
			fmt.Println("✓ 已恢复系统内置过滤规则为默认启用状态")
			return nil
		},
	}

	roleCmd := &cobra.Command{
		Use:   "role",
		Short: "管理账号角色自动分类规则",
	}
	roleListCmd := &cobra.Command{
		Use:   "list",
		Short: "列出所有账号角色分类规则（按优先级排序）",
		RunE: func(cmd *cobra.Command, args []string) error {
			items, err := newClient().ListAccountRoleRules(context.Background())
			if err != nil {
				return err
			}
			printRoleRulesTable(items)
			return nil
		},
	}

	var roleType, rolePattern, roleRemark string
	var rolePriority int
	roleAddCmd := &cobra.Command{
		Use:   "add",
		Short: "新增自定义账号角色分类规则",
		RunE: func(cmd *cobra.Command, args []string) error {
			if roleType == "" || rolePattern == "" {
				return fmt.Errorf("请指定 --role (sync|monitor|archive|readonly|biz) 与 --pattern")
			}
			item, err := newClient().AddAccountRoleRule(context.Background(), protocol.UpsertRoleRuleReq{
				RoleType: roleType,
				Pattern:  rolePattern,
				Priority: rolePriority,
				Remark:   roleRemark,
			})
			if err != nil {
				return err
			}
			fmt.Printf("✓ 已保存角色规则 #%d: role=%s priority=%d pattern=%s\n", item.ID, item.RoleType, item.Priority, item.Pattern)
			return nil
		},
	}
	roleAddCmd.Flags().StringVar(&roleType, "role", "", "目标角色: sync | monitor | archive | readonly | biz")
	roleAddCmd.Flags().StringVar(&rolePattern, "pattern", "", "用户名匹配模式（支持 * 通配符，如 oms* / *dbmon*）")
	roleAddCmd.Flags().IntVar(&rolePriority, "priority", 50, "匹配优先级（数字越小越优先）")
	roleAddCmd.Flags().StringVar(&roleRemark, "remark", "", "备注说明")

	roleEnableCmd := &cobra.Command{
		Use:   "enable <id>",
		Short: "启用指定角色分类规则",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("无效规则 ID %q", args[0])
			}
			if err := newClient().ToggleAccountRoleRule(context.Background(), id, true); err != nil {
				return err
			}
			fmt.Printf("✓ 已启用角色规则 #%d\n", id)
			return nil
		},
	}
	roleDisableCmd := &cobra.Command{
		Use:   "disable <id>",
		Short: "禁用指定角色分类规则",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("无效规则 ID %q", args[0])
			}
			if err := newClient().ToggleAccountRoleRule(context.Background(), id, false); err != nil {
				return err
			}
			fmt.Printf("✓ 已禁用角色规则 #%d\n", id)
			return nil
		},
	}
	roleDeleteCmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "删除自定义角色分类规则",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("无效规则 ID %q", args[0])
			}
			if err := newClient().DeleteAccountRoleRule(context.Background(), id); err != nil {
				return err
			}
			fmt.Printf("✓ 已删除自定义角色规则 #%d\n", id)
			return nil
		},
	}
	roleResetCmd := &cobra.Command{
		Use:   "reset",
		Short: "恢复系统内置角色分类规则为默认启用状态",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClient().ResetAccountRoleRules(context.Background()); err != nil {
				return err
			}
			fmt.Println("✓ 已恢复系统内置角色分类规则为默认启用状态")
			return nil
		},
	}
	roleCmd.AddCommand(roleListCmd, roleAddCmd, roleEnableCmd, roleDisableCmd, roleDeleteCmd, roleResetCmd)

	var recCluster, recTenant string
	var recApply, recManaged bool
	reconcileCmd := &cobra.Command{
		Use:   "reconcile",
		Short: "按最新规则预览或执行存量租户账号清理与角色重算（默认仅预览）",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := newClient().ReconcileAccounts(context.Background(), protocol.ReconcileAccountsReq{
				ClusterName:         recCluster,
				TenantName:          recTenant,
				DryRun:              !recApply,
				IncludeManagedRoles: recManaged,
			})
			if err != nil {
				return err
			}
			printReconcileReport(resp)
			return nil
		},
	}
	reconcileCmd.Flags().StringVar(&recCluster, "cluster", "", "仅限指定集群名（默认全部）")
	reconcileCmd.Flags().StringVar(&recTenant, "tenant", "", "仅限指定租户名（需配合 --cluster）")
	reconcileCmd.Flags().BoolVar(&recManaged, "include-managed-roles", false, "同时重算已保存密码账号的 role_type（绝不删除已纳管账号）")
	reconcileCmd.Flags().BoolVar(&recApply, "apply", false, "实际落库执行清理与角色修正（不传此参数则仅 Dry-Run 预览）")

	cmd.AddCommand(listCmd, addCmd, enableCmd, disableCmd, deleteCmd, resetCmd, roleCmd, reconcileCmd)
	return cmd
}

func printFilterRulesTable(items []protocol.GlobalFilterRuleInfo) {
	if len(items) == 0 {
		fmt.Println("暂无过滤规则。")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tKIND\tMODE\tPATTERN\tSTATUS\tSOURCE\tREMARK")
	for _, it := range items {
		status := "enabled"
		if !it.Enabled {
			status = "disabled"
		}
		src := "custom"
		if it.IsBuiltin {
			src = "builtin"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", it.ID, it.RuleKind, it.CompatMode, it.Pattern, status, src, it.Remark)
	}
	_ = w.Flush()
}

func printRoleRulesTable(items []protocol.AccountRoleRuleInfo) {
	if len(items) == 0 {
		fmt.Println("暂无账号角色匹配规则。")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tPRIORITY\tROLE\tPATTERN\tSTATUS\tSOURCE\tREMARK")
	for _, it := range items {
		status := "enabled"
		if !it.Enabled {
			status = "disabled"
		}
		src := "custom"
		if it.IsBuiltin {
			src = "builtin"
		}
		fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%s\t%s\t%s\n", it.ID, it.Priority, it.RoleType, it.Pattern, status, src, it.Remark)
	}
	_ = w.Flush()
}

func printReconcileReport(resp *protocol.ReconcileAccountsResp) {
	mode := "预览 (Dry-Run)"
	if !resp.DryRun {
		mode = "已应用 (Applied)"
	}
	fmt.Printf("\n=== 存量租户账号治理 %s ===\n", mode)
	fmt.Printf("扫描租户: %d 个（实时查权: %d, 离线规则降级: %d）\n", resp.TenantsScanned, resp.LiveGrantHits, resp.OfflineFallback)
	for _, w := range resp.Warnings {
		fmt.Printf("  [!] %s\n", w)
	}

	if len(resp.PruneItems) > 0 {
		fmt.Printf("\n[待清理/已清理的系统未纳管账号 (%d 个)]\n", len(resp.PruneItems))
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "TENANT\tMODE\tUSERNAME\tOLD_ROLE\tMATCHED_FILTER")
		for _, p := range resp.PruneItems {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", tenantref.Format(p.ClusterName, p.TenantName), p.CompatMode, p.Username, p.OldRole, p.MatchedPattern)
		}
		_ = w.Flush()
	}

	if len(resp.RoleChanges) > 0 {
		fmt.Printf("\n[待修正/已修正角色归属 (%d 个)]\n", len(resp.RoleChanges))
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "TENANT\tUSERNAME\tCRED_STATUS\tOLD_ROLE\tNEW_ROLE\tREASON")
		for _, c := range resp.RoleChanges {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", tenantref.Format(c.ClusterName, c.TenantName), c.Username, c.CredentialStatus, c.OldRole, c.NewRole, c.Reason)
		}
		_ = w.Flush()
	}

	if len(resp.PruneItems) == 0 && len(resp.RoleChanges) == 0 {
		fmt.Println("\n✓ 存量台账完全符合当前过滤与角色分类规则，无需调整。")
		return
	}
	if resp.DryRun {
		fmt.Printf("\n提示: 以上仅为预览。确认无误后可加 `--apply` 执行（预计清理 %d 个，修正 %d 个）。\n", len(resp.PruneItems), len(resp.RoleChanges))
	} else {
		fmt.Printf("\n✓ 执行完成: 已清理 %d 个未纳管系统账号，已修正 %d 个账号角色归属。\n", resp.PrunedCount, resp.UpdatedCount)
	}
}

func runGovernanceRulesMenu(ctx context.Context, cli *client.Client) error {
	for {
		opts := []tui.Option{
			{ID: "filter_user", Label: "系统用户全局过滤规则 (system_user)", Detail: "过滤 ORAAUDITOR/proxyro 等非业务账号（Oracle 选 Schema 自动叠加）"},
			{ID: "filter_db", Label: "系统库 / Schema 过滤规则 (system_db)", Detail: "导数/浏览时默认隐藏系统库及 test 库，支持启用/禁用与通配符 *"},
			{ID: "role_rules", Label: "账号角色匹配规则 (account_role_rules)", Detail: "定制 sync/monitor/archive/readonly 通配符规则（如 oms*/dlm*/*dbmon*）"},
			{ID: "reconcile", Label: "预览并清理/重算存量账号台账", Detail: "先预览，确认后清理命中过滤的未纳管系统账号并按新规则重算角色"},
		}
		sel, err := tui.SelectOne("全局过滤与角色分类规则管理 (obx filter)", "规则修改即时生效并记录审计日志 | 按 Esc 返回", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "filter_user":
			if err := runFilterKindMenu(ctx, cli, "system_user"); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "filter_db":
			if err := runFilterKindMenu(ctx, cli, "system_db"); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "role_rules":
			if err := runRoleRulesMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "reconcile":
			if err := runInteractiveReconcile(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "存量重算失败: %v\n", err)
			}
			pauseBeforeMenu()
		}
	}
}

func runFilterKindMenu(ctx context.Context, cli *client.Client, kind string) error {
	title := "系统用户过滤规则 (system_user)"
	if kind == "system_db" {
		title = "系统库/Schema 过滤规则 (system_db)"
	}
	for {
		items, err := cli.ListGlobalFilterRules(ctx, kind)
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{ID: "__add__", Label: "+ 新增自定义过滤规则", Detail: "支持大小写不敏感通配符 *（如 oms_mon* / tmp_*）"},
			{ID: "__reset__", Label: "↻ 恢复本类系统内置规则为默认启用"},
		}
		byID := make(map[string]protocol.GlobalFilterRuleInfo, len(items))
		for _, it := range items {
			state := "✓ 启用"
			if !it.Enabled {
				state = "✗ 禁用"
			}
			src := "自定义"
			if it.IsBuiltin {
				src = "内置"
			}
			key := strconv.FormatInt(it.ID, 10)
			byID[key] = it
			opts = append(opts, tui.Option{
				ID:     key,
				Label:  fmt.Sprintf("[%s] %s (%s)", state, it.Pattern, it.CompatMode),
				Detail: fmt.Sprintf("#%d | %s | %s", it.ID, src, it.Remark),
			})
		}
		sel, err := tui.SelectOne(title, "启用规则靠前，禁用自动沉底；内置规则仅可禁用，自定义规则可删除 | Esc 返回", opts, true)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "__add__":
			pat, back := promptLineDefault("匹配模式 (支持 * 通配符，如 tmp_*)", "")
			if back || strings.TrimSpace(pat) == "" {
				continue
			}
			mode, back := promptLineDefault("适用兼容模式 (all / mysql / oracle)", "all")
			if back {
				continue
			}
			remark, _ := promptLineDefault("备注说明（可选）", "")
			if _, err := cli.AddGlobalFilterRule(ctx, protocol.UpsertFilterRuleReq{
				RuleKind: kind, CompatMode: mode, Pattern: pat, Remark: remark,
			}); err != nil {
				fmt.Fprintf(os.Stderr, "新增失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "__reset__":
			if err := cli.ResetGlobalFilterRules(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "恢复失败: %v\n", err)
				pauseBeforeMenu()
			}
		default:
			it, ok := byID[sel.ID]
			if !ok {
				continue
			}
			actOpts := []tui.Option{}
			if it.Enabled {
				actOpts = append(actOpts, tui.Option{ID: "disable", Label: "禁用此规则"})
			} else {
				actOpts = append(actOpts, tui.Option{ID: "enable", Label: "启用此规则"})
			}
			if !it.IsBuiltin {
				actOpts = append(actOpts, tui.Option{ID: "delete", Label: "删除此自定义规则"})
			}
			act, err := tui.SelectOne(fmt.Sprintf("规则 #%d: %s", it.ID, it.Pattern), ruleActionSubtitle(it.IsBuiltin), actOpts, false)
			if err != nil || act == nil {
				continue
			}
			var opErr error
			switch act.ID {
			case "enable":
				opErr = cli.ToggleGlobalFilterRule(ctx, it.ID, true)
			case "disable":
				opErr = cli.ToggleGlobalFilterRule(ctx, it.ID, false)
			case "delete":
				opErr = cli.DeleteGlobalFilterRule(ctx, it.ID)
			}
			if opErr != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", opErr)
				pauseBeforeMenu()
			}
		}
	}
}

func runRoleRulesMenu(ctx context.Context, cli *client.Client) error {
	for {
		items, err := cli.ListAccountRoleRules(ctx)
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{ID: "__add__", Label: "+ 新增账号角色匹配规则", Detail: "按 priority 升序优先匹配，支持通配符 *"},
			{ID: "__reset__", Label: "↻ 恢复内置角色规则为默认启用"},
		}
		byID := make(map[string]protocol.AccountRoleRuleInfo, len(items))
		for _, it := range items {
			state := "✓ 启用"
			if !it.Enabled {
				state = "✗ 禁用"
			}
			src := "自定义"
			if it.IsBuiltin {
				src = "内置"
			}
			key := strconv.FormatInt(it.ID, 10)
			byID[key] = it
			opts = append(opts, tui.Option{
				ID:     key,
				Label:  fmt.Sprintf("[%s] [P%d] %s  ==>  %s", state, it.Priority, it.Pattern, it.RoleType),
				Detail: fmt.Sprintf("#%d | %s | %s", it.ID, src, it.Remark),
			})
		}
		sel, err := tui.SelectOne("账号角色分类规则 (account_role_rules)", "启用规则靠前，禁用自动沉底；内置规则仅可禁用，自定义规则可删除 | Esc 返回", opts, true)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		switch sel.ID {
		case "__add__":
			role, back := promptLineDefault("目标角色 (sync / monitor / archive / readonly / biz)", "monitor")
			if back || strings.TrimSpace(role) == "" {
				continue
			}
			pat, back := promptLineDefault("用户名匹配模式 (支持 * 通配符，如 *dbmon*)", "")
			if back || strings.TrimSpace(pat) == "" {
				continue
			}
			prioStr, _ := promptLineDefault("优先级 (数字越小越优先)", "25")
			prio, _ := strconv.Atoi(strings.TrimSpace(prioStr))
			if prio <= 0 {
				prio = 50
			}
			remark, _ := promptLineDefault("备注说明（可选）", "")
			if _, err := cli.AddAccountRoleRule(ctx, protocol.UpsertRoleRuleReq{
				RoleType: role, Pattern: pat, Priority: prio, Remark: remark,
			}); err != nil {
				fmt.Fprintf(os.Stderr, "新增失败: %v\n", err)
				pauseBeforeMenu()
			}
		case "__reset__":
			if err := cli.ResetAccountRoleRules(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "恢复失败: %v\n", err)
				pauseBeforeMenu()
			}
		default:
			it, ok := byID[sel.ID]
			if !ok {
				continue
			}
			actOpts := []tui.Option{}
			if it.Enabled {
				actOpts = append(actOpts, tui.Option{ID: "disable", Label: "禁用此规则"})
			} else {
				actOpts = append(actOpts, tui.Option{ID: "enable", Label: "启用此规则"})
			}
			if !it.IsBuiltin {
				actOpts = append(actOpts, tui.Option{ID: "delete", Label: "删除此自定义规则"})
			}
			act, err := tui.SelectOne(fmt.Sprintf("角色规则 #%d: %s -> %s", it.ID, it.Pattern, it.RoleType), ruleActionSubtitle(it.IsBuiltin), actOpts, false)
			if err != nil || act == nil {
				continue
			}
			var opErr error
			switch act.ID {
			case "enable":
				opErr = cli.ToggleAccountRoleRule(ctx, it.ID, true)
			case "disable":
				opErr = cli.ToggleAccountRoleRule(ctx, it.ID, false)
			case "delete":
				opErr = cli.DeleteAccountRoleRule(ctx, it.ID)
			}
			if opErr != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", opErr)
				pauseBeforeMenu()
			}
		}
	}
}

func ruleActionSubtitle(isBuiltin bool) string {
	if isBuiltin {
		return "内置规则不可删除，禁用即不生效 | Esc 返回"
	}
	return "自定义规则支持启停或删除 | Esc 返回"
}

func runInteractiveReconcile(ctx context.Context, cli *client.Client) error {
	cluster, back := promptLineDefault("限定集群名（留空处理全部已纳管租户）", "")
	if back {
		return nil
	}
	tenant := ""
	if cluster != "" {
		tenant, back = promptLineDefault("限定租户名（留空处理该集群全部租户）", "")
		if back {
			return nil
		}
	}
	fmt.Fprintln(os.Stderr, "\n正在按最新规则生成存量台账变更预览...")
	dryResp, err := cli.ReconcileAccounts(ctx, protocol.ReconcileAccountsReq{
		ClusterName: strings.TrimSpace(cluster),
		TenantName:  strings.TrimSpace(tenant),
		DryRun:      true,
	})
	if err != nil {
		return err
	}
	printReconcileReport(dryResp)
	if len(dryResp.PruneItems) == 0 && len(dryResp.RoleChanges) == 0 {
		return nil
	}

	ok, err := tui.PromptTypedConfirm("存量台账清理与重算确认", "将按上方预览结果清理与重算本地台账记录（绝不操作远端 OB）。", "yes")
	if err != nil || !ok {
		fmt.Println("已取消执行。")
		return nil
	}

	applied, err := cli.ReconcileAccounts(ctx, protocol.ReconcileAccountsReq{
		ClusterName: strings.TrimSpace(cluster),
		TenantName:  strings.TrimSpace(tenant),
		DryRun:      false,
	})
	if err != nil {
		return err
	}
	printReconcileReport(applied)
	return nil
}

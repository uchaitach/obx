package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"obtool/internal/inspect"
	"obtool/internal/protocol"
	"obtool/internal/search"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

func buildInspectCmd() *cobra.Command {
	inspectCmd := &cobra.Command{
		Use:   "inspect",
		Short: "运维快查：集群与租户只读场景快查、导出与自定义管理（无参进入交互工作台）",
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
			return runInspectHubMenu(ctx, cli, prof)
		},
	}

	// obx inspect list
	var (
		listScope string
		listAll   bool
		listJSON  bool
	)
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "列出当前角色可用的运维快查场景",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			items, err := cli.ListInspectScenarios(ctx, listAll, listScope)
			if err != nil {
				return err
			}
			if listJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(items)
			}
			cols := []string{"KEY", "NAME", "SCOPE", "SOURCE", "ENABLED", "ROLES", "CHANNEL", "CATEGORY"}
			rows := make([][]string, 0, len(items))
			for _, it := range items {
				st := "yes"
				if !it.Enabled {
					st = "no"
				}
				rows = append(rows, []string{
					it.Key, it.Name, it.Scope, it.Source, st, strings.Join(it.AllowedRoles, ","), it.Channel, it.Category,
				})
			}
			fmt.Print(renderAlignedInspectTable(cols, rows, nil))
			return nil
		},
	}
	listCmd.Flags().StringVar(&listScope, "scope", "", "按作用域筛选 (cluster|tenant)")
	listCmd.Flags().BoolVar(&listAll, "all", false, "包含已停用场景（仅 admin）")
	listCmd.Flags().BoolVar(&listJSON, "json", false, "以 JSON 格式输出")

	// obx inspect run <scenario_key>
	var (
		runCluster string
		runTenant  string
		runParams  []string
		runTimeout int
		runJSON    bool
		runOut     string
	)
	runCmd := &cobra.Command{
		Use:   "run <scenario_key>",
		Short: "运行指定的只读运维快查场景（支持 --timeout、--json 与 -o 导出）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if runTimeout < 0 || runTimeout > inspect.MaxTimeoutSeconds {
				return fmt.Errorf("--timeout 必须介于 1 ~ %d 秒之间（0 表示使用场景默认值）", inspect.MaxTimeoutSeconds)
			}
			ctx := context.Background()
			cli := newClient()
			key := strings.TrimSpace(args[0])
			req := protocol.InspectRunReq{
				ScenarioKey:    key,
				ClusterName:    strings.TrimSpace(runCluster),
				Params:         make(map[string]string),
				TimeoutSeconds: runTimeout,
			}
			for _, kv := range runParams {
				idx := strings.IndexByte(kv, '=')
				if idx <= 0 {
					return fmt.Errorf("参数格式错误 %q，请使用 -p key=value", kv)
				}
				req.Params[strings.TrimSpace(kv[:idx])] = strings.TrimSpace(kv[idx+1:])
			}
			if strings.TrimSpace(runTenant) != "" {
				tenants, err := cli.ListTenants(ctx)
				if err != nil {
					return err
				}
				targetExpr := strings.TrimSpace(runTenant)
				if req.ClusterName != "" && !strings.ContainsAny(targetExpr, "#/") {
					targetExpr = tenantref.Format(req.ClusterName, targetExpr)
				}
				kind, target, cands := search.ResolveTarget(tenants, targetExpr)
				if kind != search.ResolveSingle || target == nil {
					if kind == search.ResolveAmbiguous {
						var names []string
						for _, c := range cands {
							names = append(names, tenantref.Format(c.ClusterName, c.TenantName))
						}
						return fmt.Errorf("命中多个租户 (%s)，请使用 <tenant#cluster> 精确指定", strings.Join(names, ", "))
					}
					return fmt.Errorf("未找到租户 %q", runTenant)
				}
				req.ClusterName = target.ClusterName
				req.TenantName = target.TenantName
			}

			resp, err := cli.RunInspectScenario(ctx, req)
			if err != nil {
				return err
			}
			if strings.TrimSpace(runOut) != "" {
				absOut, err := filepath.Abs(strings.TrimSpace(runOut))
				if err != nil {
					return err
				}
				if err := exportInspectResultToFile(resp, absOut, ""); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "已导出快查结果至 %s\n", absOut)
			}
			if runJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(resp)
			}
			var title, subtitle, body string
			if term.IsTerminal(int(os.Stdout.Fd())) {
				contentW := tui.TerminalWidth() - 2
				if contentW < 40 {
					contentW = 40
				}
				title, subtitle, body = renderInspectResultTextWithOptions(resp, nil, nil, inspectRenderOptions{
					ContentWidth:    contentW,
					OmitAfterTables: true,
					SQLHintMode:     "cli",
				})
			} else {
				title, subtitle, body = renderInspectResultTextWithOptions(resp, nil, nil, inspectRenderOptions{
					ContentWidth:    0,
					OmitAfterTables: false,
				})
			}
			fmt.Printf("── %s ──\n%s\n\n%s", title, subtitle, body)
			return nil
		},
	}
	runCmd.Flags().StringVarP(&runCluster, "cluster", "c", "", "目标集群名（集群级场景）")
	runCmd.Flags().StringVarP(&runTenant, "tenant", "t", "", "目标租户（租户级场景，如 tenant#cluster）")
	runCmd.Flags().StringArrayVarP(&runParams, "param", "p", nil, "场景参数，格式 key=value（可多次指定）")
	runCmd.Flags().IntVar(&runTimeout, "timeout", 0, "临时覆写查询超时秒数（1~120，默认使用场景默认值）")
	runCmd.Flags().BoolVar(&runJSON, "json", false, "以 JSON 格式输出")
	runCmd.Flags().StringVarP(&runOut, "out", "o", "", "导出结果至文件（支持 .xlsx/.csv/.md/.txt/.json）")

	// obx inspect sql <scenario_key> (admin only)
	var sqlJSON bool
	sqlCmd := &cobra.Command{
		Use:   "sql <scenario_key>",
		Short: "查看场景底层只读 SQL（仅 admin）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			prev, err := newClient().PreviewInspectScenarioSQL(ctx, strings.TrimSpace(args[0]))
			if err != nil {
				return err
			}
			if sqlJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(prev)
			}
			fmt.Printf("场景: %s (%s) · 作用域:%s · 来源:%s · 通道:%s · 一致性:%s\n",
				prev.ScenarioName, prev.ScenarioKey, prev.Scope, prev.Source, prev.Channel, prev.Consistency)
			for _, it := range prev.Items {
				fmt.Printf("\n── %s [OB %s | %s | %s] ──\n", it.Title, it.OBVersionRange, it.CompatMode, it.Channel)
				if it.Notes != "" {
					fmt.Printf("说明: %s\n", it.Notes)
				}
				fmt.Println(strings.TrimSpace(it.SQL))
			}
			return nil
		},
	}
	sqlCmd.Flags().BoolVar(&sqlJSON, "json", false, "以 JSON 格式输出")

	// obx inspect policy <scenario_key> (admin only)
	var (
		polEnable  bool
		polDisable bool
		polRoles   string
	)
	policyCmd := &cobra.Command{
		Use:   "policy <scenario_key>",
		Short: "调整场景启停状态与开放角色（仅 admin）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if polEnable && polDisable {
				return fmt.Errorf("--enable 与 --disable 不能同时指定")
			}
			req := protocol.InspectPolicyUpdateReq{}
			if polEnable {
				v := true
				req.Enabled = &v
			} else if polDisable {
				v := false
				req.Enabled = &v
			}
			if strings.TrimSpace(polRoles) != "" {
				for _, r := range strings.Split(polRoles, ",") {
					if tr := strings.TrimSpace(r); tr != "" {
						req.AllowedRoles = append(req.AllowedRoles, tr)
					}
				}
			}
			if req.Enabled == nil && len(req.AllowedRoles) == 0 {
				return fmt.Errorf("请至少指定 --enable / --disable 或 --roles")
			}
			ctx := context.Background()
			cli := newClient()
			updated, err := callWithVaultGuard(ctx, "更新运维快查场景策略", func(gctx context.Context) (*protocol.InspectScenarioInfo, error) {
				return cli.UpdateInspectScenarioPolicy(gctx, strings.TrimSpace(args[0]), req)
			})
			if err != nil {
				return err
			}
			fmt.Printf("已更新场景 %s: enabled=%v roles=%s\n", updated.Key, updated.Enabled, strings.Join(updated.AllowedRoles, ","))
			return nil
		},
	}
	policyCmd.Flags().BoolVar(&polEnable, "enable", false, "启用该场景")
	policyCmd.Flags().BoolVar(&polDisable, "disable", false, "停用该场景")
	policyCmd.Flags().StringVar(&polRoles, "roles", "", "开放角色列表，逗号分隔（如 admin,operator,viewer）")

	// obx inspect delete <scenario_key> (admin only)
	var delYes bool
	deleteCmd := &cobra.Command{
		Use:   "delete <scenario_key>",
		Short: "删除自定义运维快查场景（仅 admin）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := strings.TrimSpace(args[0])
			if !delYes {
				return fmt.Errorf("删除自定义场景请附加 --yes 确认参数")
			}
			ctx := context.Background()
			cli := newClient()
			if err := execWithVaultGuard(ctx, "删除自定义运维快查场景", func(gctx context.Context) error {
				return cli.DeleteInspectScenario(gctx, key)
			}); err != nil {
				return err
			}
			fmt.Printf("已删除自定义场景 %s\n", key)
			return nil
		},
	}
	deleteCmd.Flags().BoolVar(&delYes, "yes", false, "确认删除")

	inspectCmd.AddCommand(listCmd, runCmd, sqlCmd, policyCmd, deleteCmd)
	return inspectCmd
}

func hideAdminInspectSubcommands(inspectCmd *cobra.Command) {
	for _, sub := range inspectCmd.Commands() {
		switch sub.Name() {
		case "sql", "policy", "delete":
			sub.Hidden = true
		}
	}
}

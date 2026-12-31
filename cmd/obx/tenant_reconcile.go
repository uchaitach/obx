package main

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/cobra"

	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

func buildTenantReconcileCmd() *cobra.Command {
	var cluster string
	var all, apply, purge, allowEmpty, yes bool
	cmd := &cobra.Command{
		Use:   "reconcile",
		Short: "预览或应用租户对账，或清理本地已失效租户",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cli := cmd.Context(), newClient()
			if purge {
				if !yes {
					return fmt.Errorf("清理已失效租户必须显式传入 --yes")
				}
				list, err := cli.ListTenantsByStatus(ctx, "missing")
				if err != nil {
					return err
				}
				var ids []int64
				for _, t := range list {
					if cluster == "" || cluster == t.ClusterName {
						ids = append(ids, t.ID)
					}
				}
				if len(ids) == 0 {
					fmt.Println("没有可清理的已失效租户。")
					return nil
				}
				return purgeTenantSelection(ctx, cli, ids)
			}
			req := protocol.TenantReconcileReq{ClusterName: cluster, AllowEmptyRemote: allowEmpty}
			if !apply {
				resp, err := cli.ReconcileTenants(ctx, req)
				if err != nil {
					return err
				}
				return printTenantReconcileReport(resp, false)
			}
			resp, err := applyTenantReconcile(ctx, cli, req)
			if err != nil {
				return err
			}
			return printTenantReconcileReport(resp, true)
		},
	}
	cmd.Flags().StringVar(&cluster, "cluster", "", "指定本地集群名")
	cmd.Flags().BoolVar(&all, "all", false, "对全部本地集群操作（默认）")
	cmd.Flags().BoolVar(&apply, "apply", false, "应用对账结果")
	cmd.Flags().BoolVar(&purge, "purge-missing", false, "清理本地已失效租户及其凭据，须配合 --yes")
	cmd.Flags().BoolVar(&allowEmpty, "allow-empty-remote", false, "允许远端返回零条用户租户时标记失效")
	cmd.Flags().BoolVar(&yes, "yes", false, "确认清理本地已失效租户")
	cmd.MarkFlagsMutuallyExclusive("cluster", "all")
	cmd.MarkFlagsMutuallyExclusive("apply", "purge-missing")
	cmd.MarkFlagsMutuallyExclusive("allow-empty-remote", "purge-missing")
	return cmd
}

func applyTenantReconcile(ctx context.Context, cli *client.Client, req protocol.TenantReconcileReq) (*protocol.TenantReconcileResp, error) {
	dryRun := false
	req.DryRun = &dryRun
	return callWithVaultGuard(ctx, "应用租户一致性对账", func(gctx context.Context) (*protocol.TenantReconcileResp, error) {
		return cli.ReconcileTenants(gctx, req)
	})
}

func printTenantReconcileReport(resp *protocol.TenantReconcileResp, applied bool) error {
	failures := 0
	for _, cluster := range resp.Clusters {
		fmt.Println(cluster.ClusterName)
		if cluster.Error != "" {
			fmt.Printf("  查询失败 · %s\n", cluster.Error)
			failures++
		}
		for _, warning := range cluster.Warnings {
			fmt.Printf("  %s\n", warning)
		}
		if cluster.EmptyRemoteBlocked {
			fmt.Println("  可使用 --allow-empty-remote 重新预览。")
		}
		for _, item := range cluster.Items {
			fmt.Printf("  %s · %s\n", reconcileItemName(item), reconcileItemDetail(item))
		}
		if cluster.Error == "" && len(cluster.Items) == 0 && len(cluster.Warnings) == 0 {
			fmt.Println("  台账一致。")
		}
	}
	if applied {
		fmt.Printf("已应用 %d 项变更。\n", resp.Applied)
	}
	if failures > 0 {
		return fmt.Errorf("%d 个集群未完成对账", failures)
	}
	return nil
}

func runAssetRegistryMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	opts := []tui.Option{
		{ID: "tenants", Label: "租户台账管理", Detail: "查看租户与账号、补录凭证和纳管缺口"},
		{ID: "clusters", Label: "集群管理", Detail: "维护集群接入点与 sys 凭证，查看集群下的租户"},
		{ID: "ocp", Label: "OCP 4.x 数据源", Detail: "维护 OCP 接入、测试连通性和同步集群"},
		{ID: "onboard", Label: "老租户纳管", Detail: "巡查集群、租户与账号缺口，按需补录纳管"},
		{ID: "reconcile", Label: "租户一致性对账", Detail: "对比远端租户状态与本地台账，预览并应用变更"},
		{ID: "purge", Label: "失效租户清理", Detail: "查看历史凭证，清理已失效的本地台账记录"},
	}
	pop := tui.PushBreadcrumb("资产与纳管中心")
	defer pop()
	lastID := ""
	for {
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "资产与纳管中心",
			Subtitle: "选择要打开的管理功能",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return err
		}
		lastID = sel.ID
		switch sel.ID {
		case "tenants":
			err = runTenantInteractiveMenu(ctx, cli, prof)
		case "clusters":
			err = runClusterInteractiveMenu(ctx, cli)
		case "ocp":
			err = runOCPInteractiveMenu(ctx, cli)
		case "onboard":
			err = runOnboardInteractiveMenu(ctx, cli)
		case "reconcile":
			err = pickTenantReconcileCluster(ctx, cli)
		case "purge":
			err = runTenantPurgeMenu(ctx, cli, prof)
		}
		if err != nil {
			notifyErr(err)
		}
	}
}

func runTenantPurgeMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	return runTenantPurgeMenuWithList(ctx, func(lctx context.Context) ([]protocol.TenantSummary, error) {
		return cli.ListTenantsByStatus(lctx, "missing")
	}, cli, prof)
}

func runTenantPurgeMenuWithList(ctx context.Context, listFn func(context.Context) ([]protocol.TenantSummary, error), cli *client.Client, prof *protocol.SessionProfile) error {
	hasParent := tui.BreadcrumbDepth() > 0
	pop := tui.PushBreadcrumb("失效租户清理")
	defer pop()

	lastID := ""
	for {
		tenants, err := listFn(ctx)
		if err != nil {
			return err
		}
		if len(tenants) == 0 {
			if hasParent {
				notifyInfo("当前没有已失效租户")
			} else {
				tui.PrintNotice(os.Stderr, tui.Notice{Level: tui.NoticeInfo, Text: "当前没有已失效租户"})
			}
			return nil
		}
		opts := []tui.Option{{ID: "purge", Label: "▶ 选择要清理的失效租户", Detail: fmt.Sprintf("共 %d 个已失效记录，清理仅删除本地台账", len(tenants)), IsAction: true}}
		var choices []tui.Option
		byID := make(map[string]protocol.TenantSummary, len(tenants))
		for _, t := range tenants {
			id := strconv.FormatInt(t.ID, 10)
			name := tenantref.Format(t.ClusterName, t.TenantName)
			reason, since := tenantMissingReason(t.MissingReason), tenantMissingTime(t)
			opts = append(opts, tui.Option{
				ID:          id,
				Label:       name,
				Columns:     []string{name, id, reason, since},
				ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, tui.ToneWarn, tui.ToneMuted},
			})
			choices = append(choices, tui.Option{ID: id, Label: name, Detail: "编号 " + id + " · " + reason + " · " + since})
			byID[id] = t
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:        "失效租户清理",
			Subtitle:     fmt.Sprintf("已失效 %d 个 · 选择租户可查看历史密码", len(tenants)),
			Headers:      []string{"租户#集群", "编号", "失效原因", "失效时间"},
			Options:      opts,
			SearchMode:   tui.SearchImmediate,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil || sel == nil {
			return err
		}
		if sel.ID == tui.RefreshActionID {
			notifyInfo("已刷新失效租户列表")
			continue
		}
		lastID = sel.ID
		if sel.ID != "purge" {
			if err := doRevealForTenant(ctx, cli, prof, byID[sel.ID]); err != nil {
				notifyErr(err)
			}
			continue
		}
		chosen, canceled, err := tui.SelectMultiRequired("选择要清理的已失效租户", "下一步需输入租户名或数量二次确认", choices, nil)
		if err != nil {
			return err
		}
		if canceled {
			continue
		}
		if len(chosen) == 1 {
			t := byID[chosen[0].ID]
			if !confirmTypedName("即将清理 "+tenantref.Format(t.ClusterName, t.TenantName)+" 的本地记录及关联凭据。", t.TenantName) {
				continue
			}
		} else {
			count := strconv.Itoa(len(chosen))
			if !confirmTypedName(fmt.Sprintf("即将清理 %d 个已失效租户。请输入目标数量 %s。", len(chosen), count), count) {
				continue
			}
		}
		var ids []int64
		for _, choice := range chosen {
			ids = append(ids, byID[choice.ID].ID)
		}
		if err := purgeTenantSelection(ctx, cli, ids); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		pauseBeforeMenu()
	}
}

func purgeTenantSelection(ctx context.Context, cli *client.Client, ids []int64) error {
	resp, err := callWithVaultGuard(ctx, "清理本地已失效租户", func(gctx context.Context) (*protocol.TenantPurgeResp, error) {
		return cli.PurgeMissingTenants(gctx, ids)
	})
	if err != nil {
		return err
	}
	fmt.Printf("已清理 %d 个本地租户、%d 个关联账号和 %d 个导数任务。\n", resp.DeletedTenants, resp.DeletedAccounts, resp.DeletedTasks)
	return nil
}

func reconcileItemName(item protocol.TenantReconcileItem) string {
	if item.NewName != "" {
		return item.TenantName + " → " + item.NewName
	}
	return item.TenantName
}

var tenantReconcileActionLabels = map[string]string{
	"backfill": "补全租户编号", "rename": "迁移租户名称", "missing": "标记失效",
	"restore": "恢复台账", "unmanaged": "待纳管", "remote_status": "远端状态",
}

func reconcileItemDetail(item protocol.TenantReconcileItem) string {
	action := tenantReconcileActionLabels[item.Action]
	if item.MissingReason != "" {
		action += " · " + tenantMissingReason(item.MissingReason)
	}
	if item.RemoteStatus != "" && item.RemoteStatus != "NORMAL" {
		action += " · " + remoteTenantStatusLabel(item.RemoteStatus)
	}
	if item.DependsOn > 0 {
		action += fmt.Sprintf(" · 同时应用编号 %d", item.DependsOn)
	}
	return action
}

func tenantStatusLabel(status string) string {
	switch status {
	case "missing":
		return "已失效"
	case "disabled":
		return "已禁用"
	default:
		return "正常"
	}
}

func tenantMissingReason(reason string) string {
	switch reason {
	case "not_found":
		return "远端已找不到租户"
	case "dropping":
		return "远端正在删除"
	case "recyclebin":
		return "远端租户在回收站"
	case "recreated":
		return "原租户已被同名新租户替换"
	default:
		return "原因未知"
	}
}

func remoteTenantStatusLabel(status string) string {
	switch status {
	case "MODIFYING", "OPERATING", "ALTERING":
		return "变更中"
	case "LOCKED":
		return "已锁定"
	case "RESTORE", "RESTORING":
		return "恢复中"
	case "CREATING":
		return "创建中"
	case "UNAVAILABLE":
		return "暂不可用"
	case "DROPPING", "DELETING":
		return "删除中"
	case "RECYCLEBIN", "RECYCLE_BIN", "IN_RECYCLEBIN":
		return "在回收站"
	case "CLONING":
		return "克隆中"
	case "FAILOVER", "SWITCHOVER":
		return "切换中"
	default:
		return "其他远端状态"
	}
}

func tenantMissingTime(t protocol.TenantSummary) string {
	if t.MissingAt == nil {
		return "-"
	}
	return formatLocalTime(*t.MissingAt, "2006-01-02 15:04:05")
}

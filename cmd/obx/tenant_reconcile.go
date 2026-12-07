package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"obtool/internal/client"
	"obtool/internal/protocol"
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
			return applyTenantReconcile(ctx, cli, req)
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

func applyTenantReconcile(ctx context.Context, cli *client.Client, req protocol.TenantReconcileReq) error {
	dryRun := false
	req.DryRun = &dryRun
	resp, err := callWithVaultGuard(ctx, "应用租户一致性对账", func(gctx context.Context) (*protocol.TenantReconcileResp, error) {
		return cli.ReconcileTenants(gctx, req)
	})
	if err != nil {
		return err
	}
	return printTenantReconcileReport(resp, true)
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
		{ID: "tenants", Label: "租户台账管理"},
		{ID: "clusters", Label: "集群管理"},
		{ID: "reconcile", Label: "租户一致性对账"},
		{ID: "purge", Label: "失效租户清理"},
	}
	for {
		sel, err := tui.SelectOne("资产台账与对账", "选择要打开的管理功能", opts, false)
		if err != nil || sel == nil {
			return err
		}
		switch sel.ID {
		case "tenants":
			err = runTenantInteractiveMenu(ctx, cli, prof)
		case "clusters":
			err = runClusterInteractiveMenu(ctx, cli)
		case "reconcile":
			err = pickTenantReconcileCluster(ctx, cli)
		case "purge":
			err = runTenantPurgeMenu(ctx, cli, prof)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			pauseBeforeMenu()
		}
	}
}

func pickTenantReconcileCluster(ctx context.Context, cli *client.Client) error {
	clusters, err := cli.ListClusters(ctx)
	if err != nil {
		return err
	}
	opts := []tui.Option{{ID: "all", Label: "全部集群", IsAction: true}}
	for _, cluster := range clusters {
		opts = append(opts, tui.Option{ID: "cluster:" + cluster.ClusterName, Label: cluster.ClusterName})
	}
	sel, err := tui.SelectOne("租户一致性对账", "选择要预览的集群", opts, true)
	if err != nil || sel == nil {
		return err
	}
	if sel.ID == "all" {
		return runTenantReconcileMenu(ctx, cli, "")
	}
	return runTenantReconcileMenu(ctx, cli, strings.TrimPrefix(sel.ID, "cluster:"))
}

func runTenantReconcileMenu(ctx context.Context, cli *client.Client, clusterName string) error {
	req := protocol.TenantReconcileReq{ClusterName: clusterName}
	for {
		resp, err := cli.ReconcileTenants(ctx, req)
		if err != nil {
			return err
		}
		var data, choices []tui.Option
		items := make(map[string]protocol.TenantReconcileItem)
		for _, cluster := range resp.Clusters {
			for _, warning := range cluster.Warnings {
				data = append(data, tui.Option{ID: "notice", Label: cluster.ClusterName, Columns: []string{cluster.ClusterName, warning}})
			}
			if cluster.Error != "" {
				data = append(data, tui.Option{ID: "notice", Label: cluster.ClusterName, Columns: []string{cluster.ClusterName, "查询失败 · " + cluster.Error}})
			}
			for _, item := range cluster.Items {
				name := cluster.ClusterName + "/" + reconcileItemName(item)
				detail := reconcileItemDetail(item)
				data = append(data, tui.Option{ID: "notice", Label: name, Columns: []string{name, detail}})
				if item.TenantID > 0 && item.Action != "remote_status" {
					id := strconv.FormatInt(item.TenantID, 10)
					choices = append(choices, tui.Option{ID: id, Label: name, Detail: detail})
					items[id] = item
				}
			}
		}
		var options []tui.Option
		if len(choices) > 0 {
			options = append(options, tui.Option{ID: "apply", Label: "选择要应用的变更", IsAction: true})
		}
		if !req.AllowEmptyRemote && hasEmptyRemoteBlock(resp.Clusters) {
			options = append(options, tui.Option{ID: "allow_empty", Label: "允许空盘点结果并重新预览", IsAction: true})
		}
		options = append(options, data...)
		if len(options) == 0 {
			options = append(options, tui.Option{ID: "notice", Label: "台账一致", Columns: []string{"台账一致", ""}})
		}
		sel, err := tui.SelectTable("租户一致性对账预览", "请选择要应用的变更，按退出键返回", []string{"集群与租户", "对账结果"}, options, len(data) > 6)
		if err != nil || sel == nil {
			return err
		}
		switch sel.ID {
		case "allow_empty":
			confirmed, canceled, err := tui.PromptConfirm("允许空盘点结果", "确认远端没有用户租户后，才允许将本地业务租户标记为已失效。", false)
			if err != nil {
				return err
			}
			req.AllowEmptyRemote = confirmed && !canceled
		case "apply":
			chosen, canceled, err := tui.SelectMultiRequired("选择对账变更", "勾选要应用的条目，互换或链式改名需一并选择", choices, nil)
			if err != nil {
				return err
			}
			if canceled {
				continue
			}
			applyReq := req
			for _, choice := range chosen {
				item := items[choice.ID]
				applyReq.TenantIDs = append(applyReq.TenantIDs, item.TenantID)
				applyReq.ExpectedChanges = append(applyReq.ExpectedChanges, item)
			}
			if err := applyTenantReconcile(ctx, cli, applyReq); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
			pauseBeforeMenu()
		}
	}
}

func hasEmptyRemoteBlock(reports []protocol.TenantReconcileCluster) bool {
	for _, report := range reports {
		if report.EmptyRemoteBlocked {
			return true
		}
	}
	return false
}

func runTenantPurgeMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	for {
		tenants, err := cli.ListTenantsByStatus(ctx, "missing")
		if err != nil {
			return err
		}
		if len(tenants) == 0 {
			_, err := tui.SelectOne("失效租户清理", "当前没有已失效租户", nil, false)
			return err
		}
		opts := []tui.Option{{ID: "purge", Label: "选择要清理的租户", IsAction: true}}
		var choices []tui.Option
		byID := make(map[string]protocol.TenantSummary, len(tenants))
		for _, t := range tenants {
			id := strconv.FormatInt(t.ID, 10)
			name := t.ClusterName + "/" + t.TenantName
			reason, since := tenantMissingReason(t.MissingReason), tenantMissingTime(t)
			opts = append(opts, tui.Option{ID: id, Label: name, Columns: []string{name, id, reason, since}})
			choices = append(choices, tui.Option{ID: id, Label: name, Detail: "编号 " + id + " · " + reason + " · " + since})
			byID[id] = t
		}
		sel, err := tui.SelectTable("失效租户清理", "选择租户可查看历史密码", []string{"集群与租户", "编号", "失效原因", "失效时间"}, opts, true)
		if err != nil || sel == nil {
			return err
		}
		if sel.ID != "purge" {
			if err := doRevealForTenant(ctx, cli, prof, byID[sel.ID]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				pauseBeforeMenu()
			}
			continue
		}
		chosen, canceled, err := tui.SelectMultiRequired("选择要清理的已失效租户", "确认选择后需再次输入校验内容", choices, nil)
		if err != nil {
			return err
		}
		if canceled {
			continue
		}
		if len(chosen) == 1 {
			t := byID[chosen[0].ID]
			if !confirmTypedName("即将清理 "+t.ClusterName+"/"+t.TenantName+" 的本地记录及关联凭据。", t.TenantName) {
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

func reconcileItemDetail(item protocol.TenantReconcileItem) string {
	action := map[string]string{
		"backfill": "补全租户编号", "rename": "迁移租户名称", "missing": "标记失效",
		"restore": "恢复台账", "unmanaged": "待纳管", "remote_status": "远端状态",
	}[item.Action]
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

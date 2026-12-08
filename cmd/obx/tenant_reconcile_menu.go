package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

var tenantReconcileActionOrder = []string{"missing", "rename", "restore", "backfill", "unmanaged", "remote_status"}

type tenantReconcileClusterSummary struct {
	report     protocol.TenantReconcileCluster
	counts     map[string]int
	applicable int
}

type tenantReconcilePreview struct {
	clusters     []tenantReconcileClusterSummary
	applicable   int
	unmanaged    int
	remoteStatus int
	failed       int
	emptyBlocked bool
}

type tenantReconcileMenu struct {
	req        protocol.TenantReconcileReq
	preview    tenantReconcilePreview
	previewErr error
	applied    *protocol.TenantReconcileResp
	applyErr   error
}

func pickTenantReconcileCluster(ctx context.Context, cli *client.Client) error {
	clusters, err := cli.ListClusters(ctx)
	if err != nil {
		return err
	}
	opts := []tui.Option{{Label: "全部集群", IsAction: true}}
	for _, cluster := range clusters {
		opts = append(opts, tui.Option{ID: cluster.ClusterName, Label: cluster.ClusterName})
	}
	for {
		sel, err := tui.SelectPagedTable("租户一致性对账", "选择要预览的集群", nil, opts, true)
		if err != nil || sel == nil {
			return err
		}
		if err := runTenantReconcileMenu(ctx, cli, sel.ID); err != nil {
			return err
		}
	}
}

func runTenantReconcileMenu(ctx context.Context, cli *client.Client, clusterName string) error {
	menu := tenantReconcileMenu{req: protocol.TenantReconcileReq{ClusterName: clusterName}}
	menu.refresh(ctx, cli)
	for {
		title, headers, opts := menu.summaryOptions()
		sel, err := tui.SelectPagedTable(title, menu.subtitle(), headers, opts, len(opts) > 9)
		if err != nil || sel == nil {
			return err
		}
		switch sel.ID {
		case "refresh":
			menu.refresh(ctx, cli)
		case "errors":
			if err := browseTenantReconcileRows("对账错误详情", "来源", menu.errorRows()); err != nil {
				return err
			}
		case "allow_empty":
			confirmed, canceled, err := tui.PromptConfirm("允许本次范围的空盘点", "确认远端返回零条用户租户的集群确实为空后，才允许标记失效。", false)
			if err != nil {
				return err
			}
			if confirmed && !canceled {
				menu.req.AllowEmptyRemote = true
				menu.refresh(ctx, cli)
			}
		case "apply":
			if err := menu.apply(ctx, cli); err != nil {
				return err
			}
		default:
			if err := menu.showDetails(sel.ID); err != nil {
				return err
			}
		}
	}
}

func (m *tenantReconcileMenu) refresh(ctx context.Context, cli *client.Client) {
	resp, err := cli.ReconcileTenants(ctx, m.req)
	m.previewErr = err
	m.preview = tenantReconcilePreview{}
	if err == nil {
		m.preview = summarizeTenantReconcile(resp.Clusters)
	}
}

func (m *tenantReconcileMenu) apply(ctx context.Context, cli *client.Client) error {
	var opts []tui.Option
	items := make(map[string]protocol.TenantReconcileItem)
	for _, cluster := range m.preview.clusters {
		if cluster.report.Error != "" {
			continue
		}
		for _, item := range cluster.report.Items {
			if !tenantReconcileItemApplicable(item) {
				continue
			}
			id := strconv.FormatInt(item.TenantID, 10)
			name := tenantref.Format(cluster.report.ClusterName, reconcileItemName(item))
			detail := "编号 " + id + " · " + reconcileItemDetail(item)
			opts = append(opts, tui.Option{ID: id, Label: name, Detail: detail})
			items[id] = item
		}
	}
	chosen, canceled, err := tui.SelectMultiRequired("选择对账变更", "改名及其依赖的变更需一起勾选，可按名称或本地编号筛选", opts, nil)
	if err != nil || canceled || len(chosen) == 0 {
		return err
	}
	req := m.req
	for _, choice := range chosen {
		item := items[choice.ID]
		req.TenantIDs = append(req.TenantIDs, item.TenantID)
		req.ExpectedChanges = append(req.ExpectedChanges, item)
	}
	resp, err := applyTenantReconcile(ctx, cli, req)
	if errors.Is(err, tui.ErrCancelled) {
		return nil
	}
	m.applied, m.applyErr = resp, err
	m.refresh(ctx, cli)
	return nil
}

func tenantReconcileItemApplicable(item protocol.TenantReconcileItem) bool {
	return item.TenantID > 0 && item.Action != "remote_status"
}

func summarizeTenantReconcile(reports []protocol.TenantReconcileCluster) tenantReconcilePreview {
	var preview tenantReconcilePreview
	for _, report := range reports {
		cluster := tenantReconcileClusterSummary{report: report, counts: make(map[string]int)}
		if report.Error != "" {
			preview.failed++
		} else {
			for _, item := range report.Items {
				cluster.counts[item.Action]++
				if tenantReconcileItemApplicable(item) {
					cluster.applicable++
				}
			}
			preview.applicable += cluster.applicable
			preview.unmanaged += cluster.counts["unmanaged"]
			preview.remoteStatus += cluster.counts["remote_status"]
			preview.emptyBlocked = preview.emptyBlocked || report.EmptyRemoteBlocked
		}
		preview.clusters = append(preview.clusters, cluster)
	}
	sort.SliceStable(preview.clusters, func(i, j int) bool {
		return preview.clusters[i].priority() < preview.clusters[j].priority()
	})
	return preview
}

func (c tenantReconcileClusterSummary) priority() int {
	switch {
	case c.report.Error != "":
		return 0
	case c.report.EmptyRemoteBlocked || len(c.report.Warnings) > 0:
		return 1
	case len(c.counts) > 0:
		return 2
	default:
		return 3
	}
}

func (c tenantReconcileClusterSummary) status() string {
	switch {
	case c.report.Error != "":
		return "查询失败"
	case c.report.EmptyRemoteBlocked:
		return "空盘点保护 · 已暂停失效标记"
	case len(c.report.Warnings) > 0:
		return fmt.Sprintf("告警 %d 条", len(c.report.Warnings))
	case c.applicable > 0 || c.counts["unmanaged"] > 0:
		return "有差异"
	case c.counts["remote_status"] > 0:
		return "有远端状态提示"
	default:
		return "台账一致"
	}
}

func (m tenantReconcileMenu) summaryOptions() (string, []string, []tui.Option) {
	title := "租户一致性对账汇总 · "
	var opts []tui.Option
	if m.preview.applicable > 0 {
		opts = append(opts, tui.Option{ID: "apply", Label: fmt.Sprintf("选择要应用的变更（%d 项）", m.preview.applicable), IsAction: true})
	}
	if m.preview.emptyBlocked && !m.req.AllowEmptyRemote {
		opts = append(opts, tui.Option{ID: "allow_empty", Label: "允许空盘点结果并重新预览", IsAction: true})
	}
	if len(m.errorRows()) > 0 {
		opts = append(opts, tui.Option{ID: "errors", Label: "查看错误详情", IsAction: true})
	}
	opts = append(opts, tui.Option{ID: "refresh", Label: "重新盘点", IsAction: true})

	if m.req.ClusterName != "" {
		if len(m.preview.clusters) > 0 {
			opts = append(opts, m.preview.clusters[0].categories()...)
		}
		return title + m.req.ClusterName, nil, opts
	}
	for _, cluster := range m.preview.clusters {
		name := cluster.report.ClusterName
		columns := []string{name, cluster.status(), "-", "-", "-"}
		if cluster.report.Error == "" {
			columns[2] = strconv.Itoa(cluster.applicable)
			columns[3] = strconv.Itoa(cluster.counts["unmanaged"])
			columns[4] = strconv.Itoa(cluster.counts["remote_status"])
		}
		opts = append(opts, tui.Option{ID: "cluster:" + name, Label: name, Columns: columns})
	}
	return title + "全部集群", []string{"集群", "盘点结果", "可应用", "待纳管", "状态提示"}, opts
}

func (m tenantReconcileMenu) subtitle() string {
	var lines []string
	count := len(m.preview.clusters)
	if m.applyErr != nil {
		lines = append(lines, "应用失败 · 查看错误详情")
	} else if m.applied != nil {
		result := fmt.Sprintf("已应用 %d 项变更", m.applied.Applied)
		if m.previewErr == nil && count > m.preview.failed {
			result += fmt.Sprintf(" · 剩余可应用 %d 项", m.preview.applicable)
			if m.preview.failed > 0 {
				result += "（仅已盘点集群）"
			}
		}
		lines = append(lines, result)
		failures := 0
		for _, cluster := range m.applied.Clusters {
			if cluster.Error != "" {
				failures++
			}
		}
		if failures > 0 {
			lines = append(lines, fmt.Sprintf("应用盘点失败 %d 个集群 · 查看错误详情", failures))
		}
	}
	switch {
	case m.previewErr != nil:
		if m.applied != nil || m.applyErr != nil {
			lines = append(lines, "重新盘点失败 · 可重试")
		} else {
			lines = append(lines, "盘点失败 · 可重试")
		}
	case count == 0:
		lines = append(lines, "没有可盘点的集群")
	default:
		if m.req.ClusterName != "" {
			lines = append(lines, m.preview.clusters[0].status())
		}
		line := fmt.Sprintf("已盘点 %d/%d 个集群", count-m.preview.failed, count)
		if m.preview.failed > 0 {
			line += fmt.Sprintf(" · 查询失败 %d 个", m.preview.failed)
		}
		if count > m.preview.failed {
			line += fmt.Sprintf(" · 可应用 %d 项 · 待纳管 %d 个 · 状态提示 %d 条",
				m.preview.applicable, m.preview.unmanaged, m.preview.remoteStatus)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func (m tenantReconcileMenu) errorRows() []tui.Option {
	var rows []tui.Option
	if m.applyErr != nil {
		rows = append(rows, tenantReconcileDetailRow("应用失败", m.applyErr.Error()))
	} else if m.applied != nil {
		for _, cluster := range m.applied.Clusters {
			if cluster.Error != "" {
				rows = append(rows, tenantReconcileDetailRow("应用盘点 · "+cluster.ClusterName, cluster.Error))
			}
		}
	}
	if m.previewErr != nil {
		rows = append(rows, tenantReconcileDetailRow("盘点失败", m.previewErr.Error()))
	}
	return rows
}

func (m tenantReconcileMenu) showDetails(id string) error {
	if m.req.ClusterName != "" {
		if len(m.preview.clusters) > 0 {
			return m.preview.clusters[0].showCategory(id)
		}
		return nil
	}
	for _, cluster := range m.preview.clusters {
		if id == "cluster:"+cluster.report.ClusterName {
			return cluster.browse()
		}
	}
	return nil
}

func (c tenantReconcileClusterSummary) categories() []tui.Option {
	var opts []tui.Option
	if c.report.Error != "" || c.report.EmptyRemoteBlocked || len(c.report.Warnings) > 0 {
		opts = append(opts, tui.Option{ID: "issues", Label: "查看告警与错误", Detail: c.status()})
	}
	for _, action := range tenantReconcileActionOrder {
		if count := c.counts[action]; count > 0 {
			label := fmt.Sprintf("%s（%d）", tenantReconcileActionLabels[action], count)
			opts = append(opts, tui.Option{ID: action, Label: label})
		}
	}
	return opts
}

func (c tenantReconcileClusterSummary) browse() error {
	opts := c.categories()
	if len(opts) == 0 {
		opts = []tui.Option{{ID: "back", Label: "返回"}}
	}
	for {
		sel, err := tui.SelectOne("租户差异 · "+c.report.ClusterName, c.status(), opts, false)
		if err != nil || sel == nil || sel.ID == "back" {
			return err
		}
		if err := c.showCategory(sel.ID); err != nil {
			return err
		}
	}
}

func (c tenantReconcileClusterSummary) showCategory(id string) error {
	var rows []tui.Option
	if id == "issues" {
		if c.report.Error != "" {
			rows = append(rows, tenantReconcileDetailRow("查询失败", c.report.Error))
		}
		for _, warning := range c.report.Warnings {
			rows = append(rows, tenantReconcileDetailRow("告警", warning))
		}
		if c.report.EmptyRemoteBlocked && len(c.report.Warnings) == 0 {
			rows = append(rows, tenantReconcileDetailRow("空盘点保护", "远端返回零条用户租户，已暂停此集群的失效标记。"))
		}
		return browseTenantReconcileRows("告警与错误 · "+c.report.ClusterName, "类型", rows)
	}
	for _, item := range c.report.Items {
		if item.Action == id {
			rows = append(rows, tenantReconcileDetailRow(reconcileItemName(item), reconcileItemDetail(item)))
		}
	}
	return browseTenantReconcileRows(tenantReconcileActionLabels[id]+" · "+c.report.ClusterName, "租户", rows)
}

func tenantReconcileDetailRow(label, detail string) tui.Option {
	return tui.Option{Label: label, Detail: detail, Columns: []string{label, strings.Join(strings.Fields(detail), " ")}}
}

func browseTenantReconcileRows(title, heading string, rows []tui.Option) error {
	for {
		sel, err := tui.SelectPagedTable(title, "选择条目可查看完整内容", []string{heading, "详情"}, rows, len(rows) > 6)
		if err != nil || sel == nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "\n%s · %s\n", sel.Label, sel.Detail)
	}
}

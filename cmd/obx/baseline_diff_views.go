package main

import (
	"fmt"
	"os"
	"strings"

	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

var baselineDiffHeaders = []string{"状态", "类别", "名称", "当前值", "期望值"}

func baselineTargetLabel(scope, cluster, tenant string) string {
	if scope == "tenant" {
		return tenantref.Format(cluster, tenant)
	}
	return cluster
}

func selectBaselineDiffAction(target string, resp *protocol.BaselineDiffResp) (*tui.Option, error) {
	var opts []tui.Option
	if resp.DriftCount+resp.MissingCount > 0 {
		opts = append(opts, tui.Option{ID: "changes", Label: "查看漂移与缺失"})
	}
	if len(resp.Items) > 0 {
		opts = append(opts, tui.Option{ID: "all", Label: "查看全部条目"})
	}
	if resp.FixableCount > 0 {
		opts = append(opts, tui.Option{ID: "fix_multi", Label: "选择在线修复"})
	}
	if resp.DriftCount > 0 {
		opts = append(opts, tui.Option{ID: "export_sql", Label: "导出全部漂移项的修复与回滚 SQL"})
	}
	opts = append(opts,
		tui.Option{ID: "export_report", Label: "导出巡检报告 (.xlsx / .csv)"},
		tui.Option{ID: "switch_baseline", Label: "切换基线"},
	)

	subtitle := fmt.Sprintf("匹配 %d  ·  漂移 %d（可在线修复 %d）  ·  缺失 %d\n基线 %s  ·  OB %s  ·  模式 %s  ·  场景 %s",
		resp.MatchCount, resp.DriftCount, resp.FixableCount, resp.MissingCount,
		resp.BaselineName, resp.OBVersion, firstNonEmptyStr(resp.CompatMode, "-"), firstNonEmptyStr(strings.ToUpper(resp.WorkloadType), "-"))
	lastID := ""
	for {
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "基线漂移巡检 · " + target,
			Subtitle: subtitle,
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return sel, err
		}
		lastID = sel.ID
		switch sel.ID {
		case "changes":
			err = browseBaselineDetails("漂移与缺失 · "+target, baselineDiffHeaders, baselineDiffRows(resp.Items, true))
		case "all":
			err = browseBaselineDetails("全部巡检条目 · "+target, baselineDiffHeaders, baselineDiffRows(resp.Items, false))
		default:
			return sel, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func baselineDiffStatusLabel(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "MATCH":
		return "一致"
	case "DRIFT":
		return "漂移"
	case "MISSING":
		return "缺失"
	default:
		return status
	}
}

func baselineScopeLabel(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "cluster":
		return "集群"
	case "tenant":
		return "租户"
	default:
		return scope
	}
}

func baselineImportModeLabel(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "merge":
		return "增量合并"
	case "replace":
		return "整套替换"
	default:
		return mode
	}
}

func baselineDiffRows(items []protocol.BaselineDiffItem, changesOnly bool) []tui.Option {
	rows := make([]tui.Option, 0, len(items))
	for _, item := range items {
		if changesOnly && item.Status != "DRIFT" && item.Status != "MISSING" {
			continue
		}
		stLabel := baselineDiffStatusLabel(item.Status)
		kind := baselineItemKindLabel(item.ItemKind)
		actual := fmt.Sprintf("%q", item.ActualValue)
		if item.Status == "MISSING" {
			actual = "未查到"
		}
		expected := fmt.Sprintf("%q", item.ExpectedValue)
		detail := fmt.Sprintf("状态 %s  ·  %s  ·  %s\n当前值 %s\n期望值 %s",
			stLabel, kind, firstNonEmptyStr(item.EditLevel, "-"), actual, expected)
		if item.BlockReason != "" {
			detail += "\n不可在线修复原因 " + item.BlockReason
		}
		if item.Comment != "" {
			detail += "\n备注 " + item.Comment
		}
		row := baselineDetailRow(item.ParamName, detail, stLabel, kind, item.ParamName, actual, expected)
		row.ColumnTones = []tui.CellTone{baselineStatusTone(item.Status), tui.ToneMuted, tui.ToneDefault, tui.ToneDefault, tui.ToneInfo}
		row.SearchText = strings.Join([]string{stLabel, item.Status, kind, item.ParamName, actual, expected, item.Comment, item.BlockReason}, " ")
		rows = append(rows, row)
	}
	return rows
}

func reviewBaselineFix(target, baseline string, items []protocol.BaselineDiffItem) (bool, error) {
	globalVars := 0
	for _, item := range items {
		if item.ItemKind == "global_var" {
			globalVars++
		}
	}
	subtitle := fmt.Sprintf("已选 %d 项（参数 %d  ·  全局变量 %d）\n基线 %s",
		len(items), len(items)-globalVars, globalVars, baseline)
	if globalVars > 0 {
		subtitle += "\nSET GLOBAL 变更仅对新建连接生效"
	}
	opts := []tui.Option{
		{ID: "values", Label: "查看变更明细"},
		{ID: "sql", Label: "查看修复与预估回滚 SQL"},
		{ID: "continue", Label: "继续确认"},
		{ID: "cancel", Label: "取消修复"},
	}
	for {
		sel, err := tui.SelectPagedTable("基线漂移修复确认 · "+target, subtitle, nil, opts, false)
		if err != nil || sel == nil {
			return false, err
		}
		switch sel.ID {
		case "values":
			err = browseBaselineDetails("变更明细 · "+target, baselineDiffHeaders, baselineDiffRows(items, false))
		case "sql":
			headers := []string{"类别", "名称", "修复 SQL", "预估回滚 SQL"}
			err = browseBaselineDetails("修复与预估回滚 SQL · "+target, headers, baselinePreviewSQLRows(items))
		case "continue":
			return true, nil
		case "cancel":
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

func baselinePreviewSQLRows(items []protocol.BaselineDiffItem) []tui.Option {
	rows := make([]tui.Option, 0, len(items))
	for _, item := range items {
		kind := baselineItemKindLabel(item.ItemKind)
		fix, rollback := item.FixSQL, item.RollbackSQL
		if fix == "" {
			fix = "无"
		}
		if rollback == "" {
			rollback = "无"
		}
		detail := fmt.Sprintf("修复 SQL\n%s\n\n预估回滚 SQL\n%s", fix, rollback)
		rows = append(rows, baselineDetailRow(item.ParamName, detail, kind, item.ParamName, fix, rollback))
	}
	return rows
}

const (
	baselineFixVerifiedLabel = "回查通过"
	baselineFixReviewLabel   = "待核对"
	baselineFixFailedLabel   = "失败"
	baselineFixBlockedLabel  = "拦截"
)

func baselineFixStatusLabel(item protocol.BaselineFixItemResult) string {
	switch item.Status {
	case "success":
		if item.Verified {
			return baselineFixVerifiedLabel
		}
	case "failed":
		return baselineFixFailedLabel
	case "blocked":
		return baselineFixBlockedLabel
	}
	return baselineFixReviewLabel
}

func showBaselineFixSummary(resp *protocol.BaselineFixResp) error {
	target := baselineTargetLabel(resp.Scope, resp.ClusterName, resp.TenantName)
	var rows, issues []tui.Option
	counts := make(map[string]int)
	for _, item := range resp.Results {
		status := baselineFixStatusLabel(item)
		counts[status]++
		kind := baselineItemKindLabel(item.ItemKind)
		detail := fmt.Sprintf("%s  ·  %s\n执行前值 %q\n期望值 %q", status, kind, item.OldValue, item.NewValue)
		if item.Status == "success" {
			detail += fmt.Sprintf("\n回查值 %q", item.ActualAfter)
		}
		if item.Message != "" {
			detail += "\n说明 " + item.Message
		}
		row := baselineDetailRow(item.ParamName, detail, status, kind, item.ParamName, item.Message)
		row.ColumnTones = []tui.CellTone{baselineStatusTone(status), tui.ToneMuted, tui.ToneDefault, tui.ToneMuted}
		rows = append(rows, row)
		if status != baselineFixVerifiedLabel {
			issues = append(issues, row)
		}
	}

	var opts []tui.Option
	if len(issues) > 0 {
		opts = append(opts, tui.Option{ID: "issues", Label: fmt.Sprintf("查看异常（%d 项）", len(issues))})
	}
	if len(rows) > 0 {
		opts = append(opts, tui.Option{ID: "all", Label: "查看全部结果"})
	}
	if strings.TrimSpace(resp.RollbackScript) != "" {
		opts = append(opts, tui.Option{ID: "rollback", Label: "查看本次实际回滚 SQL", Detail: "输出到终端便于复制"})
	}
	subtitle := fmt.Sprintf("回查通过 %d  ·  待核对 %d  ·  失败 %d  ·  拦截 %d",
		counts[baselineFixVerifiedLabel], counts[baselineFixReviewLabel], counts[baselineFixFailedLabel], counts[baselineFixBlockedLabel])
	headers := []string{"结果", "类别", "名称", "说明"}
	lastID := ""
	for {
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "基线漂移修复结果 · " + target,
			Subtitle: subtitle,
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return err
		}
		lastID = sel.ID
		switch sel.ID {
		case "issues":
			err = browseBaselineDetails("修复异常 · "+target, headers, issues)
		case "all":
			err = browseBaselineDetails("全部修复结果 · "+target, headers, rows)
		case "rollback":
			fmt.Fprintf(os.Stderr, "\n%s", resp.RollbackScript)
			pauseBeforeMenu()
		}
		if err != nil {
			return err
		}
	}
}

func baselineItemKindLabel(kind string) string {
	switch kind {
	case "cluster_param":
		return "集群参数"
	case "tenant_param":
		return "租户参数"
	case "global_var":
		return "全局变量"
	default:
		return kind
	}
}

func baselineDetailRow(label, detail string, columns ...string) tui.Option {
	for i, column := range columns {
		columns[i] = strings.Join(strings.Fields(column), " ")
	}
	return tui.Option{Label: label, Detail: detail, Columns: columns}
}

func browseBaselineDetails(title string, headers []string, rows []tui.Option) error {
	lastID := ""
	for {
		sel, err := tui.Select(tui.SelectConfig{
			Title:      title,
			Subtitle:   fmt.Sprintf("共 %d 项 · 回车查看完整内容", len(rows)),
			Headers:    headers,
			Options:    rows,
			SearchMode: tui.SearchImmediate,
			CursorID:   lastID,
			Paged:      true,
		})
		if err != nil || sel == nil {
			return err
		}
		lastID = sel.ID
		_ = tui.ShowDetail(sel.Label, title, sel.Detail)
	}
}

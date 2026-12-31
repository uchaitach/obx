package main

import (
	"strings"
	"testing"

	"obtool/internal/protocol"
)

func TestBaselineFixStatusLabel(t *testing.T) {
	cases := []struct {
		status   string
		verified bool
		want     string
	}{
		{"success", true, "回查通过"},
		{"success", false, "待核对"},
		{"failed", false, "失败"},
		{"blocked", false, "拦截"},
	}
	for _, tc := range cases {
		item := protocol.BaselineFixItemResult{Status: tc.status, Verified: tc.verified}
		if got := baselineFixStatusLabel(item); got != tc.want {
			t.Errorf("状态 %q、回查 %v 显示为 %q，预期 %q", tc.status, tc.verified, got, tc.want)
		}
	}
}

func TestBaselineDiffRowsRetainFullDetails(t *testing.T) {
	longValue := strings.Repeat("临时值 ", 40)
	items := []protocol.BaselineDiffItem{
		{ParamName: "match", Status: "MATCH"},
		{ParamName: "drift", Status: "DRIFT", ActualValue: longValue, BlockReason: "静态参数需重启"},
		{ParamName: "missing", Status: "MISSING"},
	}
	rows := baselineDiffRows(items, true)
	if len(rows) != 2 || rows[0].Label != "drift" || rows[1].Label != "missing" {
		t.Fatalf("漂移与缺失明细不正确：%+v", rows)
	}
	if !strings.Contains(rows[0].Detail, longValue) || !strings.Contains(rows[0].Detail, items[1].BlockReason) {
		t.Fatalf("漂移明细未保留完整值或原因：%s", rows[0].Detail)
	}
	if rows[0].Columns[0] != "漂移" || rows[1].Columns[0] != "缺失" {
		t.Fatalf("差异状态应展示中文，实际：%v / %v", rows[0].Columns[0], rows[1].Columns[0])
	}
	if !strings.Contains(rows[1].Detail, "当前值 未查到") {
		t.Fatalf("缺失项未显示查询结果：%s", rows[1].Detail)
	}
	if all := baselineDiffRows(items, false); len(all) != len(items) || all[0].Label != "match" || all[0].Columns[0] != "一致" {
		t.Fatalf("全部巡检条目不正确：%+v", all)
	}
}

func TestBaselineDisplayLabels(t *testing.T) {
	if baselineScopeLabel("cluster") != "集群" || baselineScopeLabel("tenant") != "租户" {
		t.Fatalf("unexpected scope labels")
	}
	if baselineImportModeLabel("merge") != "增量合并" || baselineImportModeLabel("replace") != "整套替换" {
		t.Fatalf("unexpected import mode labels")
	}
}

func TestBaselinePreviewKeepsOriginalSQL(t *testing.T) {
	sql := "SET GLOBAL example = 'first\nsecond';"
	rows := baselinePreviewSQLRows([]protocol.BaselineDiffItem{{FixSQL: sql}})
	if !strings.Contains(rows[0].Detail, sql) || strings.Contains(rows[0].Columns[2], "\n") {
		t.Fatalf("SQL 明细或表格预览不正确：%+v", rows)
	}
}

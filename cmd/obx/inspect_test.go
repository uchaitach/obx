package main

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obtool/internal/protocol"
	"obtool/internal/tui"
)

func TestRenderAndExportInspectResult(t *testing.T) {
	resp := &protocol.InspectRunResp{
		ScenarioKey:     "tenant_top_tables",
		ScenarioName:    "TOP 大表统计",
		Scope:           "tenant",
		Source:          "builtin",
		ClusterName:     "ob_prod_01",
		TenantName:      "t_pay",
		OBVersion:       "4.3.5.0",
		CompatMode:      "mysql",
		ExecutedChannel: "sys_ro",
		ReadConsistency: "WEAK",
		ExecutedAt:      time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC),
		Duration:        "120ms",
		Summary: []protocol.InspectKV{
			{Label: "返回对象", Value: "Top 20 / 实得 2"},
			{Label: "汇总占用空间", Value: "12.00 GiB"},
		},
		Sections: []protocol.InspectTextSection{
			{Title: "拓扑概览", Subtitle: "示例子标题", Body: "┌─ zone1 ─┐\n│ ok      │\n└─────────┘"},
		},
		Warnings: []string{"示例提示"},
		Tables: []protocol.InspectTable{
			{
				Title:   "TOP 20 大表空间排行",
				Columns: []string{"排名", "库/Schema", "表名", "占用磁盘"},
				Rows: [][]string{
					{"1", "pay", "orders", "8.00 GiB"},
					{"2", "pay", "order_items", "4.00 GiB"},
				},
			},
		},
	}

	title, subtitle, body := renderInspectResultText(resp)
	if !strings.Contains(title, "t_pay#ob_prod_01") {
		t.Fatalf("unexpected title: %s", title)
	}
	if !strings.Contains(subtitle, "通道:sys只读") || !strings.Contains(subtitle, "一致性:WEAK") {
		t.Fatalf("unexpected subtitle: %s", subtitle)
	}
	if !strings.Contains(body, "orders") || !strings.Contains(body, "示例提示") || !strings.Contains(body, "┌─ zone1 ─┐") {
		t.Fatalf("unexpected body: %s", body)
	}
	resp.Cached = true
	resp.CacheAgeSeconds = 3
	_, cachedSub, _ := renderInspectResultText(resp)
	if !strings.Contains(cachedSub, "缓存快照(3s前)") {
		t.Fatalf("expected cached snapshot marker in subtitle, got: %s", cachedSub)
	}
	resp.Cached = false
	resp.CacheAgeSeconds = 0

	dir := t.TempDir()
	// Test xlsx (multi-sheet zip validation)
	xlsxPath := filepath.Join(dir, "out.xlsx")
	if err := exportInspectResultToFile(resp, xlsxPath, ""); err != nil {
		t.Fatalf("export xlsx: %v", err)
	}
	zr, err := zip.OpenReader(xlsxPath)
	if err != nil {
		t.Fatalf("invalid xlsx zip: %v", err)
	}
	_ = zr.Close()

	// Test csv / md / txt
	for _, ext := range []string{"csv", "md", "txt"} {
		p := filepath.Join(dir, "out."+ext)
		if err := exportInspectResultToFile(resp, p, ""); err != nil {
			t.Fatalf("export %s: %v", ext, err)
		}
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), "orders") {
			t.Fatalf("unexpected %s content: err=%v len=%d", ext, err, len(b))
		}
	}

	// Test json
	jsonPath := filepath.Join(dir, "out.json")
	if err := exportInspectResultToFile(resp, jsonPath, ""); err != nil {
		t.Fatalf("export json: %v", err)
	}
	jb, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var decoded protocol.InspectRunResp
	if err := json.Unmarshal(jb, &decoded); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if decoded.ScenarioKey != "tenant_top_tables" || len(decoded.Tables) != 1 {
		t.Fatalf("unexpected decoded json: %+v", decoded)
	}
}

func TestRenderAlignedInspectTableCJKAndRightAlign(t *testing.T) {
	cols := []string{"Zone", "节点地址", "状态", "承载租户数", "数据占用(磁盘)", "LS 占比"}
	rows := [][]string{
		{"zone1", "170.120.225.72:2882", "ACTIVE", "42", "12.50 GiB", "100.0%"},
		{"zone2", "10.0.0.2:2882", "INACTIVE", "5", "512.0 KiB", "0.0%"},
	}
	out := renderAlignedInspectTable(cols, rows, nil)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines (hdr + sep + 2 rows), got %d:\n%s", len(lines), out)
	}
	// Because numeric columns are right-aligned and the last column is right-aligned,
	// header, separator, and every data row MUST have identical terminal display width!
	wantW := tui.DisplayWidth(lines[1])
	for i, line := range lines {
		if got := tui.DisplayWidth(line); got != wantW {
			t.Fatalf("line %d display width mismatch: got=%d want=%d\nfull table:\n%s", i, got, wantW, out)
		}
	}
	// Verify numeric cells are right-aligned (leading spaces before "5" and "0.0%").
	if !strings.Contains(lines[3], "  5  ") && !strings.Contains(lines[3], "   5  ") {
		t.Fatalf("expected right-aligned numeric cell '5' in row 2:\n%s", out)
	}
	if !strings.HasSuffix(lines[3], "   0.0%") {
		t.Fatalf("expected right-aligned percentage '0.0%%' in row 2:\n%s", out)
	}
}

func TestInspectTimeoutHelpers(t *testing.T) {
	if !isInspectTimeoutError(errors.New("context deadline exceeded")) || !isInspectTimeoutError(errors.New("ERROR 4012 (HY000): Timeout")) {
		t.Fatal("expected timeout errors to be recognized")
	}
	if isInspectTimeoutError(errors.New("access denied")) ||
		isInspectTimeoutError(errors.New("同步数据库会话查询超时 (ob_query_timeout) 失败: access denied")) {
		t.Fatal("non-timeout error should not match")
	}
	if nextInspectRetryTimeout(30) != 60 || nextInspectRetryTimeout(60) != 120 || nextInspectRetryTimeout(120) != 0 {
		t.Fatalf("unexpected retry timeout progression")
	}
}

package main

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obtool/internal/protocol"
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
	if !strings.Contains(body, "orders") || !strings.Contains(body, "示例提示") {
		t.Fatalf("unexpected body: %s", body)
	}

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

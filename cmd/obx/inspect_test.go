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

func TestRenderAndExportAfterTablesSection(t *testing.T) {
	longToken := strings.Repeat("Z", 120)
	commaList := "IN(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35)"
	fullSQL := "-- biz query\nSELECT id, amount, remark FROM pay.orders WHERE token = '" + longToken + "' AND id " + commaList
	resp := &protocol.InspectRunResp{
		ScenarioKey:     "tenant_slow_sql",
		ScenarioName:    "慢 SQL 与高频报错 SQL TOP 榜",
		Scope:           "tenant",
		Source:          "builtin",
		ClusterName:     "c4",
		TenantName:      "t_pay",
		OBVersion:       "4.3.5.3",
		CompatMode:      "mysql",
		ExecutedChannel: "sys_ro",
		ReadConsistency: "WEAK",
		ExecutedAt:      time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		Duration:        "80ms",
		Summary:         []protocol.InspectKV{{Label: "统计范围", Value: "近 15 分钟 · 按总耗时"}},
		Tables: []protocol.InspectTable{
			{
				Title:   "SQL TOP 20 排行（按总耗时）",
				Columns: []string{"#", "SQL_ID", "SQL 摘要"},
				Rows:    [][]string{{"#1", "SQLID_001", "SELECT id, amount..."}},
			},
		},
		Sections: []protocol.InspectTextSection{
			{
				Title:    "Top SQL 完整文本清单",
				Subtitle: "按榜单 #序号 与 SQL_ID 对应",
				Position: "after_tables",
				Body:     "#1 [SQLID_001] · 库:pay · 执行:50\n" + fullSQL,
			},
		},
	}

	_, _, body := renderInspectResultText(resp)
	tblIdx := strings.Index(body, "【SQL TOP 20 排行（按总耗时）】")
	secIdx := strings.Index(body, "【Top SQL 完整文本清单】")
	if tblIdx < 0 || secIdx < 0 || secIdx <= tblIdx {
		t.Fatalf("expected after_tables section rendered after tables, tblIdx=%d secIdx=%d\n%s", tblIdx, secIdx, body)
	}
	// Display rendering should wrap long SQL lines to ~100 columns with 2-space indent.
	secPart := body[secIdx:]
	for _, line := range strings.Split(secPart, "\n") {
		if strings.HasPrefix(line, "  ") && tui.DisplayWidth(line) > 100 {
			t.Fatalf("expected wrapped SQL line <= 100 display cols, got width=%d line=%q", tui.DisplayWidth(line), line)
		}
	}

	dir := t.TempDir()
	// Export must preserve exact raw SQL without injecting spaces into long tokens or comma lists.
	for _, ext := range []string{"csv", "txt"} {
		p := filepath.Join(dir, "slow."+ext)
		if err := exportInspectResultToFile(resp, p, ""); err != nil {
			t.Fatalf("export %s: %v", ext, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if !strings.Contains(content, longToken) || !strings.Contains(content, commaList) || !strings.Contains(content, "#1 [SQLID_001]") {
			t.Fatalf("expected exact unbroken long token & comma list preserved in %s export, got:\n%s", ext, content)
		}
		if ext == "txt" && !strings.Contains(content, "-- biz query\nSELECT id, amount") {
			t.Fatalf("expected .txt export to preserve multiline SQL & single-line comment newline, got:\n%s", content)
		}
	}
	mdPath := filepath.Join(dir, "slow.md")
	if err := exportInspectResultToFile(resp, mdPath, ""); err != nil {
		t.Fatalf("export md: %v", err)
	}
	mdb, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mdb), longToken) || !strings.Contains(string(mdb), commaList) {
		t.Fatalf("expected exact unbroken long token & comma list in md export, got:\n%s", string(mdb))
	}

	jsonPath := filepath.Join(dir, "slow.json")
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
	if len(decoded.Sections) != 1 || !strings.Contains(decoded.Sections[0].Body, fullSQL) {
		t.Fatalf("expected raw unbroken SQL preserved in json export, got: %+v", decoded.Sections)
	}

	xlsxPath := filepath.Join(dir, "slow.xlsx")
	if err := exportInspectResultToFile(resp, xlsxPath, ""); err != nil {
		t.Fatalf("export xlsx: %v", err)
	}
	zr, err := zip.OpenReader(xlsxPath)
	if err != nil {
		t.Fatalf("invalid xlsx: %v", err)
	}
	_ = zr.Close()
}

func TestInspectConditionsSubtitleCandidatesAndTargetSwitchReset(t *testing.T) {
	specs := []protocol.InspectParamSpec{
		{Name: "minutes", Label: "回溯时间窗（分钟）", Type: "int", Default: "15", AllowCustom: true, Options: []protocol.InspectParamOption{{Value: "15", Label: "近 15 分钟"}}},
		{Name: "sort_by", Label: "排序维度", Type: "string", Default: "total_time", Options: []protocol.InspectParamOption{
			{Value: "total_time", Label: "总耗时"},
			{Value: "max_time", Label: "最大单次耗时"},
		}},
		{Name: "db_name", Label: "库名", Type: "string"},
		{Name: "user_name", Label: "用户", Type: "string"},
	}
	resp := &protocol.InspectRunResp{
		ScenarioKey:            "tenant_slow_sql",
		ScenarioName:           "慢 SQL 与高频报错 SQL TOP 榜",
		ClusterName:            "c4",
		TenantName:             "t_pay",
		OBVersion:              "4.3.5.3",
		CompatMode:             "oracle",
		ExecutedChannel:        "sys_ro",
		ReadConsistency:        "WEAK",
		ExecutedAt:             time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC),
		Duration:               "90ms",
		Cached:                 true,
		CacheAgeSeconds:        2,
		RefreshCooldownSeconds: 3,
		Tables: []protocol.InspectTable{
			{
				Title:   "SQL TOP 20 排行",
				Columns: []string{"#", "SQL_ID", "库/用户"},
				Rows: [][]string{
					{"#1", "S1", "AML/APP_RO"},
					{"#2", "S2", "AML/BATCH_USR"},
					{"#3", "S3", "FIN/APP_RO"},
				},
			},
		},
	}

	_, sub, _ := renderInspectResultTextWithParams(resp, specs, map[string]string{"sort_by": "max_time", "user_name": "APP_RO"})
	if !strings.Contains(sub, "刷新冷却中(复用 2s 前快照，3s 后可实时刷新)") {
		t.Fatalf("expected cooldown status in subtitle, got: %s", sub)
	}
	if !strings.Contains(sub, "当前条件: 时间窗:近 15 分钟 · 排序:最大单次耗时 · 库:全部 · 用户:APP_RO") {
		t.Fatalf("expected active conditions line in subtitle, got: %s", sub)
	}

	dbCands := extractInspectParamCandidates("tenant_slow_sql", "db_name", resp)
	if len(dbCands) != 2 || dbCands[0].Value != "AML" || dbCands[1].Value != "FIN" {
		t.Fatalf("unexpected db candidates: %+v", dbCands)
	}
	userCands := extractInspectParamCandidates("tenant_slow_sql", "user_name", resp)
	if len(userCands) != 2 || userCands[0].Value != "APP_RO" || userCands[1].Value != "BATCH_USR" {
		t.Fatalf("unexpected user candidates: %+v", userCands)
	}

	// Target switch keeps universal params and clears target-specific filters
	p := map[string]string{"minutes": "30", "sort_by": "errors", "db_name": "AML", "user_name": "APP_RO", "tenant_filter": "t1"}
	clearTargetSpecificInspectParams(p)
	if p["minutes"] != "30" || p["sort_by"] != "errors" || p["db_name"] != "" || p["user_name"] != "" || p["tenant_filter"] != "" {
		t.Fatalf("unexpected params after target switch reset: %+v", p)
	}
}

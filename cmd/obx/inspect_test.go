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

	_, _, fullBody := renderInspectResultText(resp)
	tblIdx := strings.Index(fullBody, "【SQL TOP 20 排行（按总耗时）】")
	secIdx := strings.Index(fullBody, "【Top SQL 完整文本清单】")
	if tblIdx < 0 || secIdx < 0 || secIdx <= tblIdx {
		t.Fatalf("expected after_tables section rendered after tables, tblIdx=%d secIdx=%d\n%s", tblIdx, secIdx, fullBody)
	}
	// Lossless mode (contentWidth=0, used for 'p' print and piped CLI output) preserves unbroken SQL lines.
	if !strings.Contains(fullBody, longToken) || !strings.Contains(fullBody, commaList) {
		t.Fatalf("expected lossless full-width rendering to keep long SQL unbroken:\n%s", fullBody)
	}

	// Wide interactive display (contentWidth=150) expands past old 100-col hard cap while staying <= 150.
	_, _, wideBody := renderInspectResultTextForWidth(resp, nil, nil, 150)
	wideSec := wideBody[strings.Index(wideBody, "【Top SQL 完整文本清单】"):]
	maxWideSQL := 0
	for _, line := range strings.Split(wideSec, "\n") {
		if strings.HasPrefix(line, "  ") {
			w := tui.DisplayWidth(line)
			if w > 150 {
				t.Fatalf("expected wrapped SQL line <= 150 display cols, got width=%d line=%q", w, line)
			}
			if w > maxWideSQL {
				maxWideSQL = w
			}
		}
	}
	if maxWideSQL <= 100 {
		t.Fatalf("expected wide terminal (150 cols) to wrap SQL wider than old 100-col cap, got max=%d\n%s", maxWideSQL, wideSec)
	}

	// Narrow interactive display (contentWidth=80) wraps dynamically to <= 80 display cols.
	_, _, narrowBody := renderInspectResultTextForWidth(resp, nil, nil, 80)
	narrowSec := narrowBody[strings.Index(narrowBody, "【Top SQL 完整文本清单】"):]
	for _, line := range strings.Split(narrowSec, "\n") {
		if strings.HasPrefix(line, "  ") && tui.DisplayWidth(line) > 80 {
			t.Fatalf("expected wrapped SQL line <= 80 display cols, got width=%d line=%q", tui.DisplayWidth(line), line)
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

func TestInspectAdaptiveSummaryAndSelectiveTableShrink(t *testing.T) {
	sqlID := "8F3A19C04E7B21D9A55C8102F4B61E3A"
	longSummary := "SELECT o.order_id, o.biz_no, o.amount, u.merchant_name FROM pay_core.t_order_main o JOIN pay_core.t_merchant u ON o.mch_id = u.id"
	resp := &protocol.InspectRunResp{
		ScenarioKey:     "tenant_slow_sql",
		ScenarioName:    "慢 SQL 与高频报错 SQL TOP 榜",
		ClusterName:     "ob_prod_01",
		TenantName:      "t_pay",
		OBVersion:       "4.3.5.3",
		CompatMode:      "mysql",
		ExecutedChannel: "sys_ro",
		ReadConsistency: "WEAK",
		ExecutedAt:      time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC),
		Duration:        "85ms",
		Summary: []protocol.InspectKV{
			{Label: "统计范围", Value: "近 15 分钟 · 按总耗时"},
			{Label: "采样SQL", Value: "128 类"},
			{Label: "慢SQL(>=1s)", Value: "9 类"},
			{Label: "报错SQL", Value: "3 类 (142 次)"},
			{Label: "最慢单次", Value: "18.42s"},
			{Label: "累计排队", Value: "6.18s"},
		},
		Tables: []protocol.InspectTable{
			{
				Title:   "SQL TOP 20 排行",
				Columns: []string{"#", "SQL_ID", "库/用户", "执行次数", "总耗时", "最大耗时", "SQL 摘要"},
				Align:   []string{"left", "left", "left", "right", "right", "right", "left"},
				Rows: [][]string{
					{"#1", sqlID, "pay_core/app_rw", "4,820", "142.8s", "18.42s", longSummary},
				},
			},
			{
				Title:   "各节点 MemStore 与内存配额",
				Columns: []string{"节点地址", "Zone", "CPU规格", "内存配额", "活跃MemStore", "已用MemStore", "MemStore上限", "使用率"},
				Rows: [][]string{
					{"170.120.225.72:2882", "zone1", "16C", "64.00 GiB", "8.20 GiB", "14.50 GiB", "32.00 GiB", "45.3%"},
				},
			},
		},
	}

	// 1. Summary wraps by whole KV item within contentWidth=92 without splitting a metric mid-token.
	_, _, adapted92 := renderInspectResultTextForWidth(resp, nil, nil, 92)
	sumStart := strings.Index(adapted92, "【概览摘要】\n")
	tblStart := strings.Index(adapted92, "\n【SQL TOP 20 排行】")
	sumBlock := strings.TrimSpace(adapted92[sumStart+len("【概览摘要】\n") : tblStart])
	sumLines := strings.Split(sumBlock, "\n")
	if len(sumLines) < 2 {
		t.Fatalf("expected summary to wrap into multiple lines at width 92:\n%s", sumBlock)
	}
	for _, ln := range sumLines {
		if w := tui.DisplayWidth(ln); w > 92 {
			t.Fatalf("summary line exceeded width 92 (got %d): %q", w, ln)
		}
	}
	for _, kv := range resp.Summary {
		want := kv.Label + ": " + kv.Value
		if !strings.Contains(sumBlock, want) {
			t.Fatalf("expected whole summary item %q intact after wrap:\n%s", want, sumBlock)
		}
	}

	// 2. At width=130, SQL 摘要 narrows to fit while SQL_ID & numeric metrics stay 100% intact.
	_, _, adapted130 := renderInspectResultTextForWidth(resp, nil, nil, 130)
	if !strings.Contains(adapted130, sqlID) || !strings.Contains(adapted130, "pay_core/app_rw") || !strings.Contains(adapted130, "142.8s") || !strings.Contains(adapted130, "18.42s") {
		t.Fatalf("expected core identifier & numeric columns never truncated at width=130:\n%s", adapted130)
	}
	if strings.Contains(adapted130, longSummary) {
		t.Fatalf("expected long SQL 摘要 column narrowed to fit width=130:\n%s", adapted130)
	}
	// Verify narrowed table fits cleanly within 130 cols and remains aligned.
	sqlTblStart := strings.Index(adapted130, "【SQL TOP 20 排行】")
	memTblStart := strings.Index(adapted130, "【各节点 MemStore 与内存配额】")
	sqlTblLines := strings.Split(strings.TrimSpace(adapted130[sqlTblStart:memTblStart]), "\n")
	if len(sqlTblLines) < 4 {
		t.Fatalf("unexpected sql table lines:\n%s", adapted130[sqlTblStart:memTblStart])
	}
	for _, rowLine := range sqlTblLines[1:] {
		if w := tui.DisplayWidth(rowLine); w > 130 {
			t.Fatalf("expected narrowed SQL table row <= 130 cols, got %d: %q", w, rowLine)
		}
	}

	// 3. Pure metric/identifier table (no summary/description column) is NEVER truncated even at width=60.
	_, _, adapted60 := renderInspectResultTextForWidth(resp, nil, nil, 60)
	for _, mustKeep := range []string{sqlID, "170.120.225.72:2882", "64.00 GiB", "32.00 GiB", "45.3%"} {
		if !strings.Contains(adapted60, mustKeep) {
			t.Fatalf("expected non-shrinkable column value %q preserved intact at width=60:\n%s", mustKeep, adapted60)
		}
	}

	// 4. Lossless mode (contentWidth=0) preserves even long SQL 摘要 untruncated.
	_, _, full := renderInspectResultTextForWidth(resp, nil, nil, 0)
	if !strings.Contains(full, longSummary) {
		t.Fatalf("expected full-width mode (contentWidth=0) to preserve long SQL 摘要 untruncated:\n%s", full)
	}
}

func TestInspectCompactModeAndSingleSQLViewerHelpers(t *testing.T) {
	longSQL := "-- slow query\nSELECT id, order_no, memo FROM pay.orders WHERE tenant_id = 1004 AND token = '" + strings.Repeat("K", 160) + "'"
	resp := &protocol.InspectRunResp{
		ScenarioKey:     "tenant_slow_sql",
		ScenarioName:    "慢 SQL 与高频报错 SQL TOP 榜",
		Scope:           "tenant",
		Source:          "builtin",
		ClusterName:     "c4",
		TenantName:      "t_pay",
		OBVersion:       "4.3.5",
		CompatMode:      "mysql",
		ExecutedChannel: "sys_ro",
		ReadConsistency: "WEAK",
		ExecutedAt:      time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC),
		Duration:        "45ms",
		Tables: []protocol.InspectTable{
			{
				Title:   "SQL TOP 20 排行（按总耗时）",
				Columns: []string{"#", "SQL_ID", "SQL 摘要"},
				Rows:    [][]string{{"#1", "SQLID_999", "SELECT id, order_no..."}},
			},
		},
		SQLItems: []protocol.InspectSQLItem{
			{
				ID:        "#1:SQLID_999",
				Label:     "#1",
				SQLID:     "SQLID_999",
				DB:        "pay",
				User:      "app_rw",
				Metrics:   "执行:50 · 总耗:12.5s · 均耗:250ms · 报错:0",
				Summary:   "SELECT id, order_no...",
				SQL:       longSQL,
				Truncated: true,
			},
		},
		Sections: []protocol.InspectTextSection{
			{
				Title:    "Top SQL 完整文本清单",
				Position: "after_tables",
				Body:     "#1 [SQLID_999] · 库:pay · 执行:50\n" + longSQL,
			},
		},
	}

	// 1. Compact TUI mode omits after_tables appendix and prints a concise 1-line hint for 'v'.
	_, _, tuiBody := renderInspectResultTextWithOptions(resp, nil, nil, inspectRenderOptions{
		ContentWidth:    120,
		OmitAfterTables: true,
		SQLHintMode:     "tui",
	})
	if strings.Contains(tuiBody, "【Top SQL 完整文本清单】") || strings.Contains(tuiBody, strings.Repeat("K", 160)) {
		t.Fatalf("expected compact TUI view to omit after_tables full SQL appendix:\n%s", tuiBody)
	}
	if !strings.Contains(tuiBody, "共采集 1 条完整 SQL") || !strings.Contains(tuiBody, "按 v ") {
		t.Fatalf("expected TUI compact hint guiding 'v' viewer:\n%s", tuiBody)
	}

	// 2. Compact CLI TTY mode omits after_tables and guides -o / --json / pipe / interactive v.
	_, _, cliTTYBody := renderInspectResultTextWithOptions(resp, nil, nil, inspectRenderOptions{
		ContentWidth:    120,
		OmitAfterTables: true,
		SQLHintMode:     "cli",
	})
	if strings.Contains(cliTTYBody, "【Top SQL 完整文本清单】") {
		t.Fatalf("expected CLI TTY output to omit after_tables appendix:\n%s", cliTTYBody)
	}
	if !strings.Contains(cliTTYBody, "-o <文件>") || !strings.Contains(cliTTYBody, "按 v ") {
		t.Fatalf("expected CLI TTY hint:\n%s", cliTTYBody)
	}

	// 3. Piped CLI mode (OmitAfterTables=false, ContentWidth=0) preserves full SQL appendix verbatim.
	_, _, pipedBody := renderInspectResultTextWithOptions(resp, nil, nil, inspectRenderOptions{
		ContentWidth:    0,
		OmitAfterTables: false,
	})
	if !strings.Contains(pipedBody, "【Top SQL 完整文本清单】") || !strings.Contains(pipedBody, longSQL) {
		t.Fatalf("expected piped CLI output to keep full SQL appendix unbroken:\n%s", pipedBody)
	}

	// 4. Legacy fallback: collectInspectSQLItems parses after_tables when SQLItems is empty.
	legacyResp := *resp
	legacyResp.SQLItems = nil
	legacyItems := collectInspectSQLItems(&legacyResp)
	if len(legacyItems) != 1 || legacyItems[0].Label != "#1" || legacyItems[0].SQLID != "SQLID_999" || legacyItems[0].SQL != longSQL {
		t.Fatalf("unexpected legacy fallback SQLItems: %+v", legacyItems)
	}

	// 5. Single .sql file export prepends standard '--' comments and preserves exact raw SQL.
	sqlOut := filepath.Join(t.TempDir(), defaultInspectSQLFilename(resp, resp.SQLItems[0], 1))
	if filepath.Base(sqlOut) != "sql_slow_1_SQLID_999.sql" {
		t.Fatalf("unexpected default sql filename: %s", filepath.Base(sqlOut))
	}
	if err := saveSingleInspectSQLFile(resp, resp.SQLItems[0], sqlOut); err != nil {
		t.Fatalf("saveSingleInspectSQLFile error: %v", err)
	}
	rawBytes, err := os.ReadFile(sqlOut)
	if err != nil {
		t.Fatal(err)
	}
	content := string(rawBytes)
	if !strings.HasPrefix(content, "-- obx 运维快查完整 SQL |") {
		t.Fatalf("expected standard '--' SQL comment header, got:\n%s", content)
	}
	if !strings.Contains(content, "[已达4000字符上限截断]") || !strings.Contains(content, "\n\n"+longSQL+"\n") {
		t.Fatalf("expected truncated marker and exact raw SQL body in .sql file:\n%s", content)
	}

	// 6. Single-view soft wrap fits viewport width cleanly without adding leading indentation.
	wrapped := wrapInspectSQLForSingleView("SELECT 1\n\n"+longSQL, 72)
	if !strings.Contains(wrapped, "SELECT 1\n\n") {
		t.Fatalf("expected intentional blank lines preserved:\n%s", wrapped)
	}
	for _, ln := range strings.Split(wrapped, "\n") {
		if w := tui.DisplayWidth(ln); w > 72 {
			t.Fatalf("wrapped single-SQL line exceeded width 72 (got %d): %q", w, ln)
		}
	}
}

package provision

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obtool/internal/protocol"
)

func TestBaselineExcelAndCSVRoundTripAndTemplates(t *testing.T) {
	dir := t.TempDir()

	// 1. 生成多基线空模板 (.xlsx & .csv) 并直接回导校验通过
	multiXLSX := filepath.Join(dir, "multi_tpl.xlsx")
	if err := WriteBaselineTemplate(multiXLSX, "multi", ""); err != nil {
		t.Fatalf("WriteBaselineTemplate multi xlsx: %v", err)
	}
	parsedMulti, mode, err := ParseBaselineTableFile(multiXLSX, nil)
	if err != nil {
		t.Fatalf("ParseBaselineTableFile multi xlsx failed: %v", err)
	}
	if mode != "multi" || len(parsedMulti) != 3 {
		t.Fatalf("expected 3 baseline profiles from template, got mode=%s len=%d", mode, len(parsedMulti))
	}

	multiCSV := filepath.Join(dir, "multi_tpl.csv")
	if err := WriteBaselineTemplate(multiCSV, "multi", ""); err != nil {
		t.Fatalf("WriteBaselineTemplate multi csv: %v", err)
	}
	parsedCSV, modeCSV, err := ParseBaselineTableFile(multiCSV, nil)
	if err != nil || modeCSV != "multi" || len(parsedCSV) != 3 {
		t.Fatalf("ParseBaselineTableFile multi csv failed: len=%d mode=%s err=%v", len(parsedCSV), modeCSV, err)
	}

	// 2. 导出真实含集群、OB<4.4、OB>=4.4 的多基线总表并环回导入验证空列不移位、中文与符号保留
	src := []protocol.BaselineProfileInfo{
		{
			Name: "cl-4.3", Scope: "cluster", OBVersion: "4.3",
			Items: []protocol.BaselineItemInfo{
				{ItemKind: "cluster_param", ParamName: "syslog_level", ParamValue: "WDIAG", Comment: "日志级别"},
			},
		},
		{
			Name: "ten-4.3-ora", Scope: "tenant", OBVersion: "4.3", CompatMode: "oracle",
			Items: []protocol.BaselineItemInfo{
				{ItemKind: "global_var", ParamName: "nls_date_format", ParamValue: "YYYY-MM-DD HH24:MI:SS", Comment: "日期格式"},
				{ItemKind: "global_var", ParamName: "time_zone", ParamValue: "+08:00", Comment: "东八区"},
			},
		},
		{
			Name: "ten-4.4-htap", Scope: "tenant", OBVersion: "4.4", CompatMode: "mysql", WorkloadType: "htap",
			Items: []protocol.BaselineItemInfo{
				{ItemKind: "tenant_param", ParamName: "undo_retention", ParamValue: "1800", Comment: "多版本"},
			},
		},
	}
	expXLSX := filepath.Join(dir, "export.xlsx")
	if err := ExportBaselinesTable(expXLSX, src); err != nil {
		t.Fatalf("ExportBaselinesTable xlsx: %v", err)
	}
	gotXLSX, _, err := ParseBaselineTableFile(expXLSX, nil)
	if err != nil {
		t.Fatalf("roundtrip ParseBaselineTableFile xlsx: %v", err)
	}
	if len(gotXLSX) != 3 || gotXLSX[0].CompatMode != "" || gotXLSX[1].WorkloadType != "" || gotXLSX[2].WorkloadType != "htap" {
		t.Fatalf("roundtrip metadata mismatch: %+v", gotXLSX)
	}
	if gotXLSX[1].Items[0].ParamValue != "YYYY-MM-DD HH24:MI:SS" || gotXLSX[1].Items[1].ParamValue != "+08:00" {
		t.Fatalf("roundtrip value mismatch: %+v", gotXLSX[1].Items)
	}

	// 3. 单基线明细模板生成与导入校验
	singleXLSX := filepath.Join(dir, "single_tpl.xlsx")
	if err := WriteBaselineTemplate(singleXLSX, "single", "tenant"); err != nil {
		t.Fatalf("WriteBaselineTemplate single xlsx: %v", err)
	}
	target := &protocol.BaselineProfileInfo{
		Name: "ob4.3-mysql", Scope: "tenant", OBVersion: "4.3", CompatMode: "mysql",
	}
	gotSingle, sMode, err := ParseBaselineTableFile(singleXLSX, target)
	if err != nil || sMode != "single" || len(gotSingle) != 1 || len(gotSingle[0].Items) != 2 {
		t.Fatalf("ParseBaselineTableFile single failed: mode=%s res=%+v err=%v", sMode, gotSingle, err)
	}

	// 单基线目标拒绝多基线总表；总表入口拒绝单基线明细表
	if _, _, err := ParseBaselineTableFile(expXLSX, target); err == nil {
		t.Fatalf("expected error importing multi table into single target")
	}
	if _, _, err := ParseBaselineTableFile(singleXLSX, nil); err == nil {
		t.Fatalf("expected error importing single table without target")
	}
}

func TestReadXLSXSharedStringsAndSparseCells(t *testing.T) {
	// 构造含 sharedStrings（含富文本）与稀疏空列（跳过 D/E/F 列直接写 G2）的标准 .xlsx
	dir := t.TempDir()
	path := filepath.Join(dir, "shared.xlsx")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entries := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>`,
		"_rels/.rels":         `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		"xl/workbook.xml":     `<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
		"xl/sharedStrings.xml": `<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="13" uniqueCount="13">
			<si><t>baseline_name</t></si>
			<si><t>scope</t></si>
			<si><t>ob_version</t></si>
			<si><t>compat_mode</t></si>
			<si><t>workload_type</t></si>
			<si><t>item_kind</t></si>
			<si><t>param_name</t></si>
			<si><t>param_value</t></si>
			<si><r><t>备</t></r><r><t>注</t></r></si>
			<si><t>cl-sparse</t></si>
			<si><t>cluster</t></si>
			<si><t>syslog_level</t></si>
			<si><t>WDIAG</t></si>
		</sst>`,
		"xl/worksheets/sheet1.xml": `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
			<row r="1">
				<c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c>
				<c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c><c r="F1" t="s"><v>5</v></c>
				<c r="G1" t="s"><v>6</v></c><c r="H1" t="s"><v>7</v></c><c r="I1" t="s"><v>8</v></c>
			</row>
			<row r="2">
				<c r="A2" t="s"><v>9</v></c><c r="B2" t="s"><v>10</v></c><c r="C2" t="inlineStr"><is><t>4.3</t></is></c>
				<c r="G2" t="s"><v>11</v></c><c r="H2" t="s"><v>12</v></c>
			</row>
		</sheetData></worksheet>`,
	}
	for name, body := range entries {
		f, _ := zw.Create(name)
		_, _ = f.Write([]byte(body))
	}
	_ = zw.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	got, mode, err := ParseBaselineTableFile(path, nil)
	if err != nil {
		t.Fatalf("ParseBaselineTableFile sparse xlsx failed: %v", err)
	}
	if mode != "multi" || len(got) != 1 || got[0].Name != "cl-sparse" || got[0].CompatMode != "" || got[0].Items[0].ItemKind != "cluster_param" || got[0].Items[0].ParamName != "syslog_level" {
		t.Fatalf("sparse cell alignment failed: %+v", got)
	}
}

func TestBaselineTableAtomicErrorAggregation(t *testing.T) {
	rows := [][]string{
		{"baseline_name", "scope", "ob_version", "compat_mode", "workload_type", "item_kind", "param_name", "param_value", "comment"},
		{"# 注释行应被跳过"},
		{"bad-cl", "cluster", "4.3", "mysql", "", "global_var", "syslog_level", "WDIAG", ""},
		{"bad-44", "tenant", "4.4", "oracle", "", "tenant_param", "undo_retention", "1800", ""},
		{"bad-43", "tenant", "4.3", "mysql", "oltp", "tenant_param", "undo_retention", "1800", ""},
		{"dup-base", "tenant", "4.3", "mysql", "", "tenant_param", "undo_retention", "1800", ""},
		{"dup-base", "tenant", "4.3", "mysql", "", "tenant_param", "undo_retention", "900", ""},
		{"sec-leak", "tenant", "4.3", "mysql", "", "tenant_param", "foo", "IDENTIFIED BY 'abc'", ""},
	}
	_, _, err := ParseBaselineTableRows(rows, nil)
	if err == nil {
		t.Fatalf("expected atomic validation error")
	}
	msg := err.Error()
	for _, sub := range []string{"第 3 行", "第 4 行", "第 5 行", "第 7 行", "第 8 行", "已整批拒绝"} {
		if !strings.Contains(msg, sub) {
			t.Fatalf("expected error summary to contain %q, got:\n%s", sub, msg)
		}
	}
}

func TestParseBaselineTextMixedSyntaxAndErrors(t *testing.T) {
	target := protocol.BaselineProfileInfo{
		Name: "ob4.3-mysql", Scope: "tenant", OBVersion: "4.3", CompatMode: "mysql",
	}
	text := `
# 顶层注释忽略
-- SQL 注释忽略
/* 跨行块注释
   应忽略 */
ALTER SYSTEM SET undo_retention = '1800' TENANT = 'all' COMMENT '多版本保留';
ALTER SYSTEM SET enable_sql_audit = true; -- 开启 SQL 审计
SET GLOBAL time_zone = '+08:00'; # 引号内 +08:00 与行尾注释互不干扰
SET @@global.ob_query_timeout = 10000000; -- 10s 超时

[global_var]
nls_date_format = 'YYYY-MM-DD HH24:MI:SS' -- 日期格式

[tenant_param]
default_progressive_merge_num = 0 # 关闭渐进合并
`
	parsed, err := ParseBaselineText(text, target, "global_var")
	if err != nil {
		t.Fatalf("ParseBaselineText failed: %v", err)
	}
	if len(parsed.Items) != 6 {
		t.Fatalf("expected 6 parsed items, got %d: %+v", len(parsed.Items), parsed.Items)
	}
	if parsed.Items[0].ItemKind != "tenant_param" || parsed.Items[0].ParamName != "undo_retention" || parsed.Items[0].ParamValue != "1800" || parsed.Items[0].Comment != "多版本保留" {
		t.Fatalf("unexpected item 0: %+v", parsed.Items[0])
	}
	if parsed.Items[2].ItemKind != "global_var" || parsed.Items[2].ParamValue != "+08:00" || parsed.Items[2].Comment != "引号内 +08:00 与行尾注释互不干扰" {
		t.Fatalf("unexpected item 2: %+v", parsed.Items[2])
	}
	if parsed.Items[4].ItemKind != "global_var" || parsed.Items[4].ParamValue != "YYYY-MM-DD HH24:MI:SS" {
		t.Fatalf("unexpected item 4: %+v", parsed.Items[4])
	}
	if parsed.Items[5].ItemKind != "tenant_param" || parsed.Items[5].ParamName != "default_progressive_merge_num" {
		t.Fatalf("unexpected item 5: %+v", parsed.Items[5])
	}

	// 错误汇总测试：集群基线不允许 SET GLOBAL / 分段 / IDENTIFIED BY / 重复行
	clTarget := protocol.BaselineProfileInfo{Name: "ob4.3-cluster", Scope: "cluster", OBVersion: "4.3"}
	badText := `
SET GLOBAL time_zone = '+08:00';
[global_var]
syslog_level = WDIAG
syslog_level = INFO
ALTER USER root IDENTIFIED BY 'secret';
`
	if _, err := ParseBaselineText(badText, clTarget, "cluster_param"); err == nil {
		t.Fatalf("expected errors on bad cluster text")
	} else if !strings.Contains(err.Error(), "第 2 行") || !strings.Contains(err.Error(), "第 3 行") || !strings.Contains(err.Error(), "第 5 行") || !strings.Contains(err.Error(), "第 6 行") {
		t.Fatalf("expected aggregated line numbers in error, got:\n%s", err.Error())
	}
}

func TestParseHiddenUnderscoreParameters(t *testing.T) {
	target := protocol.BaselineProfileInfo{
		Name: "ob4.3-mysql", Scope: "tenant", OBVersion: "4.3", CompatMode: "mysql",
	}
	text := `
alter system set "_enable_parallel_minor_merge"=FALSE;
alter system set "_stream_rpc_max_wait_timeout"='1200s';
alter system set "_px_join_skew_handling"=TRUE;
alter system set "_pushdown_storage_level"=4;
alter system set '_single_quoted_hidden' = '1';
alter system set ` + "`_backtick_hidden`" + ` = 2;
_bare_hidden_param = ON
`
	parsed, err := ParseBaselineText(text, target, "tenant_param")
	if err != nil {
		t.Fatalf("ParseBaselineText hidden params failed: %v", err)
	}
	if len(parsed.Items) != 7 {
		t.Fatalf("expected 7 hidden param items, got %d: %+v", len(parsed.Items), parsed.Items)
	}
	wantNames := []string{
		"_enable_parallel_minor_merge",
		"_stream_rpc_max_wait_timeout",
		"_px_join_skew_handling",
		"_pushdown_storage_level",
		"_single_quoted_hidden",
		"_backtick_hidden",
		"_bare_hidden_param",
	}
	wantVals := []string{"FALSE", "1200s", "TRUE", "4", "1", "2", "ON"}
	for i := range wantNames {
		if parsed.Items[i].ItemKind != "tenant_param" || parsed.Items[i].ParamName != wantNames[i] || parsed.Items[i].ParamValue != wantVals[i] {
			t.Fatalf("item %d mismatch: got %+v, want (%s=%s)", i, parsed.Items[i], wantNames[i], wantVals[i])
		}
	}

	// 表格中同时出现带引号与不带引号的同一隐藏参数时，必须识别为重复并整批拒绝
	dupRows := [][]string{
		{"item_kind", "param_name", "param_value", "comment"},
		{"tenant_param", `"_enable_parallel_minor_merge"`, "FALSE", ""},
		{"tenant_param", `_enable_parallel_minor_merge`, "TRUE", ""},
	}
	if _, _, err := ParseBaselineTableRows(dupRows, &target); err == nil || !strings.Contains(err.Error(), "重复") {
		t.Fatalf("expected duplicate error for quoted vs unquoted hidden param, got: %v", err)
	}
}

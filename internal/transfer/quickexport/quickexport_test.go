package quickexport

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

func sampleTables() []TableResult {
	return []TableResult{
		{
			Name:       "t_orders",
			CompatMode: "mysql",
			DDL:        "CREATE TABLE `t_orders` (`id` bigint PRIMARY KEY, `customer` varchar(64), `amount` decimal(10,2))",
			Columns:    []string{"id", "customer", "amount", "remark"},
			Rows: [][]CellValue{
				{{Text: "1001"}, {Text: "张三"}, {Text: "128.50"}, {Text: "正常订单"}},
				{{Text: "1002"}, {Text: "O'Reilly"}, {Text: "0042"}, {IsNull: true}},
			},
		},
		{
			Name:       "t_items/2026",
			CompatMode: "mysql",
			Columns:    []string{"item_id", "title"},
			Rows: [][]CellValue{
				{{Text: "1"}, {Text: "A & B <测试>"}},
			},
		},
	}
}

func TestWriteXLSXMultiSheetValidZip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTables(&buf, "xlsx", sampleTables(), false); err != nil {
		t.Fatalf("WriteTables xlsx failed: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("invalid xlsx zip: %v", err)
	}
	files := make(map[string]string)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		files[f.Name] = string(b)
	}
	for _, req := range []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/styles.xml", "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"} {
		if _, ok := files[req]; !ok {
			t.Fatalf("missing required xlsx entry: %s", req)
		}
	}
	if !strings.Contains(files["xl/workbook.xml"], `name="t_orders"`) || !strings.Contains(files["xl/workbook.xml"], `name="t_items_2026"`) {
		t.Fatalf("unexpected workbook sheets: %s", files["xl/workbook.xml"])
	}
	s1 := files["xl/worksheets/sheet1.xml"]
	if !strings.Contains(s1, "张三") || !strings.Contains(s1, `<autoFilter ref="A1:D3"/>`) || !strings.Contains(s1, `state="frozen"`) {
		t.Fatalf("sheet1 missing expected content/autoFilter/freeze: %s", s1)
	}
	// Leading-zero code "0042" must remain string, while "1001" is numeric
	if !strings.Contains(s1, `<c r="C3" t="inlineStr"><is><t xml:space="preserve">0042</t></is></c>`) {
		t.Fatalf("leading-zero string should stay inlineStr: %s", s1)
	}
	if !strings.Contains(files["xl/worksheets/sheet2.xml"], `A &amp; B &lt;测试&gt;`) {
		t.Fatalf("xml escaping failed in sheet2: %s", files["xl/worksheets/sheet2.xml"])
	}
}

func TestWriteCSVWithUTF8BOM(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTables(&buf, "csv", sampleTables()[:1], false); err != nil {
		t.Fatalf("WriteTables csv failed: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) < 3 || raw[0] != 0xEF || raw[1] != 0xBB || raw[2] != 0xBF {
		t.Fatalf("expected UTF-8 BOM at start of CSV")
	}
	text := string(raw[3:])
	if !strings.Contains(text, "id,customer,amount,remark") || !strings.Contains(text, "1001,张三,128.50,正常订单") {
		t.Fatalf("unexpected csv content: %s", text)
	}
}

func TestWriteSQLMDTXTJSON(t *testing.T) {
	tbls := sampleTables()[:1]

	var sqlBuf bytes.Buffer
	if err := WriteTables(&sqlBuf, "sql", tbls, true); err != nil {
		t.Fatalf("WriteTables sql failed: %v", err)
	}
	s := sqlBuf.String()
	if !strings.Contains(s, "CREATE TABLE `t_orders`") || !strings.Contains(s, `O\'Reilly`) || !strings.Contains(s, "NULL") {
		t.Fatalf("unexpected sql output: %s", s)
	}

	var mdBuf bytes.Buffer
	if err := WriteTables(&mdBuf, "md", tbls, false); err != nil {
		t.Fatalf("WriteTables md failed: %v", err)
	}
	if !strings.Contains(mdBuf.String(), "| id | customer | amount | remark |") || !strings.Contains(mdBuf.String(), "| 1001 | 张三 | 128.50 | 正常订单 |") {
		t.Fatalf("unexpected md output: %s", mdBuf.String())
	}

	var txtBuf bytes.Buffer
	if err := WriteTables(&txtBuf, "txt", tbls, false); err != nil {
		t.Fatalf("WriteTables txt failed: %v", err)
	}
	if !strings.Contains(txtBuf.String(), "+---") || !strings.Contains(txtBuf.String(), "张三") {
		t.Fatalf("unexpected txt output: %s", txtBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := WriteTables(&jsonBuf, "json", tbls, false); err != nil {
		t.Fatalf("WriteTables json failed: %v", err)
	}
	if !strings.Contains(jsonBuf.String(), `"customer": "张三"`) || !strings.Contains(jsonBuf.String(), `"remark": null`) {
		t.Fatalf("unexpected json output: %s", jsonBuf.String())
	}
}

func TestIsReadOnlySQLAndWeakHint(t *testing.T) {
	if !IsReadOnlySQL("SELECT * FROM t_orders") || !IsReadOnlySQL("  -- comment\nWITH x AS (SELECT 1) SELECT * FROM x;") {
		t.Fatalf("valid read-only SQL rejected")
	}
	if IsReadOnlySQL("DELETE FROM t_orders") || IsReadOnlySQL("SELECT 1; DROP TABLE t_orders") {
		t.Fatalf("write or multi-statement SQL must be rejected")
	}
	h := injectWeakReadHint("SELECT id FROM t_orders")
	if !strings.Contains(h, "READ_CONSISTENCY(WEAK)") {
		t.Fatalf("weak read hint not injected: %s", h)
	}
}

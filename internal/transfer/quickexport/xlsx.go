package quickexport

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

type xlsxSheet struct {
	name      string
	cols      []string
	colWidths []float64
	rowsXML   bytes.Buffer
	rowCount  int
}

// XLSXWriter writes standard OpenXML (.xlsx) workbooks using only the Go standard library.
// Features: multi-sheet support, bold shaded header row, frozen header pane, autoFilter, auto-fit column widths.
type XLSXWriter struct {
	sheets    []*xlsxSheet
	usedNames map[string]int
}

func NewXLSXWriter() *XLSXWriter {
	return &XLSXWriter{
		usedNames: make(map[string]int),
	}
}

func (w *XLSXWriter) sanitizeSheetName(raw string) string {
	name := strings.TrimSpace(raw)
	if name == "" {
		name = "Sheet"
	}
	replacer := strings.NewReplacer(
		"\\", "_", "/", "_", "?", "_", "*", "_", "[", "_", "]", "_", ":", "_",
	)
	name = replacer.Replace(name)
	// Excel sheet names must be <= 31 UTF-16 code units (approximate via runes).
	runes := []rune(name)
	if len(runes) > 28 {
		name = string(runes[:28])
	}
	lower := strings.ToLower(name)
	if cnt := w.usedNames[lower]; cnt > 0 {
		w.usedNames[lower] = cnt + 1
		name = fmt.Sprintf("%s_%d", name, cnt+1)
	} else {
		w.usedNames[lower] = 1
	}
	return name
}

func (w *XLSXWriter) AddSheet(name string, cols []string) *xlsxSheet {
	sh := &xlsxSheet{
		name:      w.sanitizeSheetName(name),
		cols:      append([]string(nil), cols...),
		colWidths: make([]float64, len(cols)),
	}
	for i, c := range cols {
		sh.colWidths[i] = math.Max(10, visualWidth(c)+4)
	}
	sh.writeRow(cols, true)
	w.sheets = append(w.sheets, sh)
	return sh
}

func (s *xlsxSheet) WriteRow(values []string) {
	s.writeRow(values, false)
}

func (s *xlsxSheet) writeRow(values []string, isHeader bool) {
	s.rowCount++
	fmt.Fprintf(&s.rowsXML, `<row r="%d">`, s.rowCount)
	for i := 0; i < len(s.cols); i++ {
		val := ""
		if i < len(values) {
			val = values[i]
		}
		if w := visualWidth(val) + 3; w > s.colWidths[i] {
			if w > 60 {
				w = 60
			}
			s.colWidths[i] = w
		}
		ref := colLetter(i) + strconv.Itoa(s.rowCount)
		if isHeader {
			fmt.Fprintf(&s.rowsXML, `<c r="%s" s="1" t="inlineStr"><is><t>%s</t></is></c>`, ref, xmlEscapeString(val))
			continue
		}
		if isExcelNumber(val) {
			fmt.Fprintf(&s.rowsXML, `<c r="%s"><v>%s</v></c>`, ref, val)
		} else {
			fmt.Fprintf(&s.rowsXML, `<c r="%s" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>`, ref, xmlEscapeString(val))
		}
	}
	s.rowsXML.WriteString(`</row>`)
}

func (w *XLSXWriter) Save(dst io.Writer) error {
	if len(w.sheets) == 0 {
		w.AddSheet("Sheet1", []string{"(empty)"})
	}
	zw := zip.NewWriter(dst)

	// 1. [Content_Types].xml
	var ct bytes.Buffer
	ct.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	ct.WriteString(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`)
	ct.WriteString(`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`)
	ct.WriteString(`<Default Extension="xml" ContentType="application/xml"/>`)
	ct.WriteString(`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>`)
	ct.WriteString(`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>`)
	for i := range w.sheets {
		fmt.Fprintf(&ct, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, i+1)
	}
	ct.WriteString(`</Types>`)
	if err := writeZipEntry(zw, "[Content_Types].xml", ct.Bytes()); err != nil {
		return err
	}

	// 2. _rels/.rels
	rootRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
		`</Relationships>`
	if err := writeZipEntry(zw, "_rels/.rels", []byte(rootRels)); err != nil {
		return err
	}

	// 3. xl/workbook.xml & xl/_rels/workbook.xml.rels
	var wb bytes.Buffer
	var wbRels bytes.Buffer
	wb.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	wb.WriteString(`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`)
	wbRels.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	wbRels.WriteString(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for i, sh := range w.sheets {
		rid := fmt.Sprintf("rId%d", i+1)
		fmt.Fprintf(&wb, `<sheet name="%s" sheetId="%d" r:id="%s"/>`, xmlEscapeString(sh.name), i+1, rid)
		fmt.Fprintf(&wbRels, `<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, rid, i+1)
	}
	wb.WriteString(`</sheets></workbook>`)
	fmt.Fprintf(&wbRels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`, len(w.sheets)+1)
	wbRels.WriteString(`</Relationships>`)
	if err := writeZipEntry(zw, "xl/workbook.xml", wb.Bytes()); err != nil {
		return err
	}
	if err := writeZipEntry(zw, "xl/_rels/workbook.xml.rels", wbRels.Bytes()); err != nil {
		return err
	}

	// 4. xl/styles.xml (style 0: normal, style 1: bold header with soft gray fill & border)
	stylesXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
		`<fonts count="2">` +
		`<font><sz val="11"/><name val="Calibri"/></font>` +
		`<font><b/><sz val="11"/><name val="Calibri"/></font>` +
		`</fonts>` +
		`<fills count="3">` +
		`<fill><patternFill patternType="none"/></fill>` +
		`<fill><patternFill patternType="gray125"/></fill>` +
		`<fill><patternFill patternType="solid"><fgColor rgb="FFF2F4F7"/><bgColor indexed="64"/></patternFill></fill>` +
		`</fills>` +
		`<borders count="2">` +
		`<border><left/><right/><top/><bottom/><diagonal/></border>` +
		`<border><left style="thin"><color rgb="FFD0D7DE"/></left><right style="thin"><color rgb="FFD0D7DE"/></right><top style="thin"><color rgb="FFD0D7DE"/></top><bottom style="thin"><color rgb="FFD0D7DE"/></bottom><diagonal/></border>` +
		`</borders>` +
		`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
		`<cellXfs count="2">` +
		`<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
		`<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>` +
		`</cellXfs>` +
		`</styleSheet>`
	if err := writeZipEntry(zw, "xl/styles.xml", []byte(stylesXML)); err != nil {
		return err
	}

	// 5. xl/worksheets/sheetN.xml
	for i, sh := range w.sheets {
		var sx bytes.Buffer
		sx.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
		sx.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
		// Freeze top header row
		tabSel := ""
		if i == 0 {
			tabSel = ` tabSelected="1"`
		}
		fmt.Fprintf(&sx, `<sheetViews><sheetView%s workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`, tabSel)
		// Auto-fit column widths
		if len(sh.colWidths) > 0 {
			sx.WriteString(`<cols>`)
			for ci, cw := range sh.colWidths {
				fmt.Fprintf(&sx, `<col min="%d" max="%d" width="%.1f" customWidth="1"/>`, ci+1, ci+1, cw)
			}
			sx.WriteString(`</cols>`)
		}
		sx.WriteString(`<sheetData>`)
		sx.Write(sh.rowsXML.Bytes())
		sx.WriteString(`</sheetData>`)
		if len(sh.cols) > 0 && sh.rowCount >= 1 {
			endRef := colLetter(len(sh.cols)-1) + strconv.Itoa(sh.rowCount)
			fmt.Fprintf(&sx, `<autoFilter ref="A1:%s"/>`, endRef)
		}
		sx.WriteString(`</worksheet>`)
		if err := writeZipEntry(zw, fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1), sx.Bytes()); err != nil {
			return err
		}
	}

	return zw.Close()
}

func writeZipEntry(zw *zip.Writer, name string, data []byte) error {
	f, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

func colLetter(idx int) string {
	var out []byte
	n := idx + 1
	for n > 0 {
		rem := (n - 1) % 26
		out = append([]byte{byte('A' + rem)}, out...)
		n = (n - 1) / 26
	}
	return string(out)
}

func xmlEscapeString(s string) string {
	// Strip illegal XML 1.0 control characters before escaping.
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for _, r := range s {
		if r == 0x09 || r == 0x0A || r == 0x0D || (r >= 0x20 && r <= 0xD7FF) || (r >= 0xE000 && r <= 0xFFFD) || (r >= 0x10000 && r <= 0x10FFFF) {
			cleaned.WriteRune(r)
		}
	}
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(cleaned.String()))
	return buf.String()
}

func visualWidth(s string) float64 {
	var w float64
	for _, r := range s {
		if r == '\n' || r == '\r' {
			break
		}
		if utf8.RuneLen(r) >= 3 {
			w += 2
		} else {
			w += 1
		}
	}
	return w
}

// isExcelNumber returns true for safe numeric values (avoiding long IDs > 15 digits that Excel rounds).
func isExcelNumber(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	// Preserve leading zeros (e.g., "00123", phone/code strings) as text.
	if len(s) > 1 && s[0] == '0' && s[1] != '.' {
		return false
	}
	if strings.HasPrefix(s, "-0") && len(s) > 2 && s[2] != '.' {
		return false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return false
	}
	return true
}

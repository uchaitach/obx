package quickexport

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// TableResult holds an in-memory table/query snapshot for quick export formats.
// Because quick export is strictly bounded (default <= 100,000 rows), keeping
// structured rows enables accurate column-width alignment for TXT/XLSX and clean JSON.
type TableResult struct {
	Name       string
	CompatMode string // mysql | oracle
	DDL        string
	Columns    []string
	Rows       [][]CellValue
}

type CellValue struct {
	IsNull bool
	Text   string
}

func FormatFromPath(path string) string {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".xlsx":
		return "xlsx"
	case ".csv":
		return "csv"
	case ".sql":
		return "sql"
	case ".md", ".markdown":
		return "md"
	case ".txt":
		return "txt"
	case ".json", ".jsonl":
		return "json"
	default:
		return ""
	}
}

func SupportedFormat(f string) bool {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "xlsx", "csv", "sql", "md", "txt", "json":
		return true
	default:
		return false
	}
}

func WriteTables(w io.Writer, format string, tables []TableResult, includeDDLInSQL bool) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "xlsx":
		return writeXLSX(w, tables)
	case "csv":
		return writeCSV(w, tables)
	case "sql":
		return writeSQL(w, tables, includeDDLInSQL)
	case "md":
		return writeMarkdown(w, tables)
	case "txt":
		return writeAlignedText(w, tables)
	case "json":
		return writeJSON(w, tables)
	default:
		return fmt.Errorf("不支持的轻量导出格式: %q（支持 xlsx/csv/sql/md/txt/json）", format)
	}
}

func writeXLSX(w io.Writer, tables []TableResult) error {
	xw := NewXLSXWriter()
	for _, tbl := range tables {
		sh := xw.AddSheet(tbl.Name, tbl.Columns)
		for _, row := range tbl.Rows {
			vals := make([]string, len(tbl.Columns))
			for i := 0; i < len(tbl.Columns) && i < len(row); i++ {
				if row[i].IsNull {
					vals[i] = ""
				} else {
					vals[i] = row[i].Text
				}
			}
			sh.WriteRow(vals)
		}
	}
	return xw.Save(w)
}

func writeCSV(w io.Writer, tables []TableResult) error {
	// Write UTF-8 BOM so Excel/WPS on Windows displays Chinese characters cleanly.
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	for ti, tbl := range tables {
		if len(tables) > 1 {
			if ti > 0 {
				if err := cw.Write([]string{}); err != nil {
					return err
				}
			}
			if err := cw.Write([]string{"# Table: " + tbl.Name}); err != nil {
				return err
			}
		}
		if err := cw.Write(tbl.Columns); err != nil {
			return err
		}
		for _, row := range tbl.Rows {
			vals := make([]string, len(tbl.Columns))
			for i := 0; i < len(tbl.Columns) && i < len(row); i++ {
				if row[i].IsNull {
					vals[i] = ""
				} else {
					vals[i] = row[i].Text
				}
			}
			if err := cw.Write(vals); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

func writeSQL(w io.Writer, tables []TableResult, includeDDL bool) error {
	if _, err := fmt.Fprintln(w, "-- Exported by obx quick export"); err != nil {
		return err
	}
	for _, tbl := range tables {
		isOracle := strings.EqualFold(tbl.CompatMode, "oracle")
		fmt.Fprintf(w, "\n-- Table: %s (%d rows)\n", tbl.Name, len(tbl.Rows))
		if includeDDL && strings.TrimSpace(tbl.DDL) != "" {
			ddl := strings.TrimSpace(tbl.DDL)
			if !strings.HasSuffix(ddl, ";") {
				ddl += ";"
			}
			fmt.Fprintln(w, ddl)
			fmt.Fprintln(w)
		}
		if len(tbl.Rows) == 0 || len(tbl.Columns) == 0 {
			continue
		}
		quotedCols := make([]string, len(tbl.Columns))
		for i, c := range tbl.Columns {
			quotedCols[i] = quoteIdent(c, isOracle)
		}
		colList := strings.Join(quotedCols, ", ")
		tblIdent := quoteIdent(tbl.Name, isOracle)

		if isOracle {
			for _, row := range tbl.Rows {
				fmt.Fprintf(w, "INSERT INTO %s (%s) VALUES (%s);\n", tblIdent, colList, formatSQLRow(row, true))
			}
		} else {
			const batchSize = 100
			for start := 0; start < len(tbl.Rows); start += batchSize {
				end := start + batchSize
				if end > len(tbl.Rows) {
					end = len(tbl.Rows)
				}
				fmt.Fprintf(w, "INSERT INTO %s (%s) VALUES\n", tblIdent, colList)
				for idx := start; idx < end; idx++ {
					sep := ","
					if idx == end-1 {
						sep = ";"
					}
					fmt.Fprintf(w, "  (%s)%s\n", formatSQLRow(tbl.Rows[idx], false), sep)
				}
			}
		}
	}
	return nil
}

func quoteIdent(name string, isOracle bool) string {
	if isOracle {
		return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
	}
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

func formatSQLRow(row []CellValue, isOracle bool) string {
	parts := make([]string, len(row))
	for i, cell := range row {
		if cell.IsNull {
			parts[i] = "NULL"
			continue
		}
		if isOracle {
			parts[i] = "'" + strings.ReplaceAll(cell.Text, "'", "''") + "'"
		} else {
			esc := strings.ReplaceAll(cell.Text, `\`, `\\`)
			esc = strings.ReplaceAll(esc, "'", `\'`)
			esc = strings.ReplaceAll(esc, "\n", `\n`)
			esc = strings.ReplaceAll(esc, "\r", `\r`)
			parts[i] = "'" + esc + "'"
		}
	}
	return strings.Join(parts, ", ")
}

func writeMarkdown(w io.Writer, tables []TableResult) error {
	for ti, tbl := range tables {
		if ti > 0 {
			fmt.Fprintln(w)
		}
		if len(tables) > 1 || tbl.Name != "" {
			fmt.Fprintf(w, "## %s\n\n", tbl.Name)
		}
		if len(tbl.Columns) == 0 {
			continue
		}
		esc := func(s string) string {
			s = strings.ReplaceAll(s, "|", `\|`)
			s = strings.ReplaceAll(s, "\r\n", "<br>")
			s = strings.ReplaceAll(s, "\n", "<br>")
			return s
		}
		hdr := make([]string, len(tbl.Columns))
		sep := make([]string, len(tbl.Columns))
		for i, c := range tbl.Columns {
			hdr[i] = esc(c)
			sep[i] = "---"
		}
		fmt.Fprintf(w, "| %s |\n", strings.Join(hdr, " | "))
		fmt.Fprintf(w, "| %s |\n", strings.Join(sep, " | "))
		for _, row := range tbl.Rows {
			vals := make([]string, len(tbl.Columns))
			for i := 0; i < len(tbl.Columns) && i < len(row); i++ {
				if row[i].IsNull {
					vals[i] = "NULL"
				} else {
					vals[i] = esc(row[i].Text)
				}
			}
			fmt.Fprintf(w, "| %s |\n", strings.Join(vals, " | "))
		}
	}
	return nil
}

func writeAlignedText(w io.Writer, tables []TableResult) error {
	for ti, tbl := range tables {
		if ti > 0 {
			fmt.Fprintln(w)
		}
		if len(tables) > 1 || tbl.Name != "" {
			fmt.Fprintf(w, "=== %s (%d rows) ===\n", tbl.Name, len(tbl.Rows))
		}
		if len(tbl.Columns) == 0 {
			continue
		}
		widths := make([]int, len(tbl.Columns))
		for i, c := range tbl.Columns {
			widths[i] = int(visualWidth(c))
		}
		for _, row := range tbl.Rows {
			for i := 0; i < len(tbl.Columns) && i < len(row); i++ {
				txt := "NULL"
				if !row[i].IsNull {
					txt = sanitizeSingleLine(row[i].Text)
				}
				if l := int(visualWidth(txt)); l > widths[i] {
					widths[i] = l
				}
			}
		}
		border := buildBorderLine(widths)
		fmt.Fprintln(w, border)
		fmt.Fprintln(w, buildDataLine(tbl.Columns, widths))
		fmt.Fprintln(w, border)
		for _, row := range tbl.Rows {
			vals := make([]string, len(tbl.Columns))
			for i := 0; i < len(tbl.Columns) && i < len(row); i++ {
				if row[i].IsNull {
					vals[i] = "NULL"
				} else {
					vals[i] = sanitizeSingleLine(row[i].Text)
				}
			}
			fmt.Fprintln(w, buildDataLine(vals, widths))
		}
		fmt.Fprintln(w, border)
	}
	return nil
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

func buildBorderLine(widths []int) string {
	var b strings.Builder
	b.WriteByte('+')
	for _, w := range widths {
		b.WriteString(strings.Repeat("-", w+2))
		b.WriteByte('+')
	}
	return b.String()
}

func buildDataLine(vals []string, widths []int) string {
	var b strings.Builder
	b.WriteByte('|')
	for i, w := range widths {
		v := ""
		if i < len(vals) {
			v = vals[i]
		}
		pad := w - int(visualWidth(v))
		if pad < 0 {
			pad = 0
		}
		b.WriteByte(' ')
		b.WriteString(v)
		b.WriteString(strings.Repeat(" ", pad))
		b.WriteString(" |")
	}
	return b.String()
}

func writeJSON(w io.Writer, tables []TableResult) error {
	toObjects := func(tbl TableResult) []map[string]any {
		out := make([]map[string]any, 0, len(tbl.Rows))
		for _, row := range tbl.Rows {
			obj := make(map[string]any, len(tbl.Columns))
			for i, col := range tbl.Columns {
				if i < len(row) && !row[i].IsNull {
					obj[col] = row[i].Text
				} else {
					obj[col] = nil
				}
			}
			out = append(out, obj)
		}
		return out
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if len(tables) == 1 {
		return enc.Encode(toObjects(tables[0]))
	}
	bundle := make(map[string][]map[string]any, len(tables))
	for _, tbl := range tables {
		bundle[tbl.Name] = toObjects(tbl)
	}
	return enc.Encode(bundle)
}

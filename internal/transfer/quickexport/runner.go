package quickexport

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"obtool/internal/ob"
	"obtool/internal/tenantref"
)

type Options struct {
	Host            string
	Port            int
	ClusterName     string
	TenantName      string
	CompatMode      string // mysql | oracle
	Username        string
	Password        string
	Database        string
	IsViewer        bool
	WeakRead        bool
	ContentMode     string // data | query
	Format          string // xlsx | csv | sql | md | txt | json
	Tables          []string
	QuerySQL        string
	Where           string
	IncludeColumns  []string
	ExcludeColumns  []string
	IncludeDDLInSQL bool
	OutputPath      string
	MaxRows         int
	MaxBytes        int64
	DiskCheckFn     func() error
	OwnerUID        int
	OwnerGID        int
	LogWriter       io.Writer
	ProgressCb      func(rows int64, line string)
}

type guardedWriter struct {
	ctx         context.Context
	w           io.Writer
	maxBytes    int64
	diskCheckFn func() error
	written     int64
	sinceCheck  int64
}

func (gw *guardedWriter) Write(p []byte) (int, error) {
	if err := gw.ctx.Err(); err != nil {
		return 0, err
	}
	if gw.maxBytes > 0 && gw.written+int64(len(p)) > gw.maxBytes {
		return 0, fmt.Errorf("导出体积已超过角色单任务上限 (%d 字节)，已中止写入并清理半成品", gw.maxBytes)
	}
	n, err := gw.w.Write(p)
	gw.written += int64(n)
	gw.sinceCheck += int64(n)
	if err != nil {
		return n, err
	}
	const checkIntervalBytes = 4 * 1024 * 1024
	if gw.diskCheckFn != nil && gw.sinceCheck >= checkIntervalBytes {
		gw.sinceCheck = 0
		if derr := gw.diskCheckFn(); derr != nil {
			return n, fmt.Errorf("触发磁盘安全水位熔断: %w", derr)
		}
	}
	return n, nil
}

type Result struct {
	TablesExported int
	RowsExported   int64
	BytesWritten   int64
	OutputPath     string
	Duration       time.Duration
}

// Run executes a pure-Go quick export directly to the target output file (atomically via .obx.tmp).
func Run(ctx context.Context, opts Options) (*Result, error) {
	start := time.Now()
	if opts.MaxRows <= 0 {
		opts.MaxRows = 100000
	}
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = FormatFromPath(opts.OutputPath)
	}
	if !SupportedFormat(format) {
		return nil, fmt.Errorf("不支持的轻量快导格式 %q（支持 xlsx/csv/sql/md/txt/json）", format)
	}
	if strings.TrimSpace(opts.OutputPath) == "" {
		return nil, fmt.Errorf("未指定导出文件路径")
	}

	if opts.ContentMode == "query" || strings.TrimSpace(opts.QuerySQL) != "" {
		if opts.IsViewer && !IsReadOnlySQL(opts.QuerySQL) {
			return nil, fmt.Errorf("FORBIDDEN: 只读角色(viewer)仅允许执行只读查询 SQL 导出")
		}
	} else if len(opts.Tables) == 0 {
		return nil, fmt.Errorf("未指定需要导出的表名")
	}

	logf := func(formatStr string, args ...any) {
		if opts.LogWriter != nil {
			fmt.Fprintf(opts.LogWriter, "[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(formatStr, args...))
		}
	}

	logf("开始轻量快导: target=%s db=%s format=%s max_rows=%d", tenantref.Format(opts.ClusterName, opts.TenantName), opts.Database, format, opts.MaxRows)

	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        opts.Host,
		Port:        opts.Port,
		ClusterName: opts.ClusterName,
		TenantName:  opts.TenantName,
		CompatMode:  opts.CompatMode,
		Username:    opts.Username,
		Password:    opts.Password,
		Database:    opts.Database,
	})
	if err != nil {
		return nil, fmt.Errorf("连接目标租户失败: %w", err)
	}
	defer sess.Close()

	if opts.IsViewer && !ob.IsOracleCompat(opts.CompatMode) {
		_, _ = sess.Exec(ctx, `SET SESSION transaction_read_only = 1`)
	}

	var results []TableResult
	var totalRows int64

	if opts.ContentMode == "query" || strings.TrimSpace(opts.QuerySQL) != "" {
		q := strings.TrimSpace(opts.QuerySQL)
		q = strings.TrimRight(q, ";")
		if opts.WeakRead {
			q = injectWeakReadHint(q)
		}
		if opts.IsViewer && ob.IsOracleCompat(opts.CompatMode) {
			q = "SET TRANSACTION READ ONLY;\n" + q
		}
		logf("执行自定义查询导出...")
		tr, n, err := queryTable(ctx, sess, "query_result", opts.CompatMode, q, int64(opts.MaxRows), &totalRows, opts.ProgressCb)
		if err != nil {
			return nil, err
		}
		results = append(results, tr)
		logf("查询导出读取完成: %d 行", n)
	} else {
		isOracle := ob.IsOracleCompat(opts.CompatMode)
		for idx, tbl := range opts.Tables {
			tblName := strings.TrimSpace(tbl)
			if tblName == "" {
				continue
			}
			selectExpr := "*"
			if len(opts.IncludeColumns) > 0 {
				cols := make([]string, 0, len(opts.IncludeColumns))
				for _, c := range opts.IncludeColumns {
					c = strings.TrimSpace(c)
					if c != "" {
						cols = append(cols, quoteIdent(c, isOracle))
					}
				}
				if len(cols) > 0 {
					selectExpr = strings.Join(cols, ", ")
				}
			}
			hint := ""
			if opts.WeakRead {
				hint = "/*+ READ_CONSISTENCY(WEAK) */ "
			}
			q := fmt.Sprintf("SELECT %s%s FROM %s", hint, selectExpr, qualifiedTable(opts.Database, tblName, isOracle))
			if strings.TrimSpace(opts.Where) != "" {
				q += " WHERE " + strings.TrimSpace(opts.Where)
			}
			if opts.IsViewer && isOracle {
				q = "SET TRANSACTION READ ONLY;\n" + q
			}
			logf("[%d/%d] 正在读取表 %s ...", idx+1, len(opts.Tables), tblName)
			tr, n, err := queryTable(ctx, sess, tblName, opts.CompatMode, q, int64(opts.MaxRows), &totalRows, opts.ProgressCb)
			if err != nil {
				return nil, fmt.Errorf("导出表 %s 失败: %w", tblName, err)
			}
			if len(opts.ExcludeColumns) > 0 {
				tr = filterExcludedColumns(tr, opts.ExcludeColumns)
			}
			if format == "sql" && opts.IncludeDDLInSQL {
				tr.DDL = fetchTableDDL(ctx, sess, opts.Database, tblName, isOracle)
			}
			results = append(results, tr)
			logf("[%d/%d] 表 %s 读取完成: %d 行（累计 %d 行）", idx+1, len(opts.Tables), tblName, n, totalRows)
		}
	}

	// Ensure parent directory exists
	parentDir := filepath.Dir(opts.OutputPath)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建输出目录失败: %w", err)
	}
	if opts.DiskCheckFn != nil {
		if derr := opts.DiskCheckFn(); derr != nil {
			return nil, fmt.Errorf("写入前磁盘水位检查未通过: %w", derr)
		}
	}

	tmpPath := opts.OutputPath + ".obx.tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("创建输出文件失败: %w", err)
	}
	gw := &guardedWriter{
		ctx:         ctx,
		w:           f,
		maxBytes:    opts.MaxBytes,
		diskCheckFn: opts.DiskCheckFn,
	}
	writeErr := WriteTables(gw, format, results, opts.IncludeDDLInSQL)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("写入导出文件失败: %w", writeErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("关闭导出文件失败: %w", closeErr)
	}
	if opts.DiskCheckFn != nil {
		if derr := opts.DiskCheckFn(); derr != nil {
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("写入完成校验磁盘水位未通过（已清理半成品）: %w", derr)
		}
	}
	if err := os.Rename(tmpPath, opts.OutputPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("提交输出文件失败: %w", err)
	}
	if os.Geteuid() == 0 && opts.OwnerUID > 0 {
		_ = os.Chown(opts.OutputPath, opts.OwnerUID, opts.OwnerGID)
	}

	var bytesWritten int64
	if st, err := os.Stat(opts.OutputPath); err == nil {
		bytesWritten = st.Size()
	}

	dur := time.Since(start).Round(time.Millisecond)
	logf("轻量快导完成: 文件=%s, 表数=%d, 总行数=%d, 大小=%d 字节, 耗时=%s", opts.OutputPath, len(results), totalRows, bytesWritten, dur)
	return &Result{
		TablesExported: len(results),
		RowsExported:   totalRows,
		BytesWritten:   bytesWritten,
		OutputPath:     opts.OutputPath,
		Duration:       dur,
	}, nil
}

func queryTable(ctx context.Context, sess ob.Session, tableName, compatMode, query string, maxRows int64, totalRows *int64, progressCb func(int64, string)) (TableResult, int64, error) {
	tr := TableResult{
		Name:       tableName,
		CompatMode: compatMode,
	}

	var count int64
	err := sess.QueryStream(ctx, query, func(cols []string, cells []ob.Cell) error {
		if len(tr.Columns) == 0 && len(cols) > 0 {
			tr.Columns = cols
		}
		if cells == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if *totalRows+1 > maxRows {
			return fmt.Errorf("导出行数已超过轻量快导安全上限 %d 行，请切换为专业大导数模式（obdumper）以流式分片导出", maxRows)
		}
		row := make([]CellValue, len(tr.Columns))
		for i := range tr.Columns {
			if i >= len(cells) || !cells[i].Valid {
				row[i] = CellValue{IsNull: true}
			} else {
				row[i] = CellValue{Text: cells[i].Text}
			}
		}
		tr.Rows = append(tr.Rows, row)
		count++
		*totalRows++
		if progressCb != nil && (*totalRows%500 == 0 || *totalRows == 1) {
			progressCb(*totalRows, fmt.Sprintf("正在导出 %s: 已读取 %d 行", tableName, *totalRows))
		}
		return nil
	})
	if err != nil {
		return TableResult{}, count, err
	}
	if progressCb != nil {
		progressCb(*totalRows, fmt.Sprintf("已完成 %s: 共 %d 行", tableName, count))
	}
	return tr, count, nil
}

func qualifiedTable(dbName, tblName string, isOracle bool) string {
	if strings.Contains(tblName, ".") {
		parts := strings.SplitN(tblName, ".", 2)
		return quoteIdent(parts[0], isOracle) + "." + quoteIdent(parts[1], isOracle)
	}
	if dbName != "" {
		return quoteIdent(dbName, isOracle) + "." + quoteIdent(tblName, isOracle)
	}
	return quoteIdent(tblName, isOracle)
}

func fetchTableDDL(ctx context.Context, sess ob.Session, dbName, tblName string, isOracle bool) string {
	if isOracle {
		res, err := sess.Query(ctx, fmt.Sprintf(`SELECT DBMS_METADATA.GET_DDL('TABLE', '%s') FROM DUAL`, strings.ReplaceAll(strings.ToUpper(tblName), "'", "")))
		if err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
			return res.Rows[0][0].String()
		}
		return ""
	}
	res, err := sess.Query(ctx, "SHOW CREATE TABLE "+qualifiedTable(dbName, tblName, false))
	if err == nil && len(res.Rows) > 0 && len(res.Rows[0]) >= 2 {
		return res.Rows[0][1].String()
	}
	return ""
}

func filterExcludedColumns(tr TableResult, exclude []string) TableResult {
	ex := make(map[string]bool, len(exclude))
	for _, c := range exclude {
		ex[strings.ToLower(strings.TrimSpace(c))] = true
	}
	var keepIdx []int
	var newCols []string
	for i, c := range tr.Columns {
		if !ex[strings.ToLower(c)] {
			keepIdx = append(keepIdx, i)
			newCols = append(newCols, c)
		}
	}
	if len(keepIdx) == len(tr.Columns) {
		return tr
	}
	newRows := make([][]CellValue, len(tr.Rows))
	for r, row := range tr.Rows {
		nr := make([]CellValue, len(keepIdx))
		for j, idx := range keepIdx {
			nr[j] = row[idx]
		}
		newRows[r] = nr
	}
	tr.Columns = newCols
	tr.Rows = newRows
	return tr
}

func injectWeakReadHint(sqlText string) string {
	trimmed := strings.TrimSpace(sqlText)
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "SELECT ") && !strings.Contains(upper, "READ_CONSISTENCY") {
		return trimmed[:7] + "/*+ READ_CONSISTENCY(WEAK) */ " + trimmed[7:]
	}
	return sqlText
}

// IsReadOnlySQL checks whether a SQL string is a safe read-only statement.
func IsReadOnlySQL(sqlText string) bool {
	trimmed := strings.TrimSpace(sqlText)
	// Strip leading SQL comments
	for strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "/*") {
		if strings.HasPrefix(trimmed, "--") {
			if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
				trimmed = strings.TrimSpace(trimmed[idx+1:])
			} else {
				return false
			}
		} else if strings.HasPrefix(trimmed, "/*") {
			if idx := strings.Index(trimmed, "*/"); idx >= 0 {
				trimmed = strings.TrimSpace(trimmed[idx+2:])
			} else {
				return false
			}
		}
	}
	upper := strings.ToUpper(trimmed)
	for _, prefix := range []string{"SELECT", "WITH", "SHOW", "DESC", "DESCRIBE", "EXPLAIN"} {
		if strings.HasPrefix(upper, prefix) {
			// Guard against multi-statement smuggling containing write keywords after ';'
			if strings.Contains(strings.TrimRight(trimmed, "; \t\r\n"), ";") {
				return false
			}
			return true
		}
	}
	return false
}

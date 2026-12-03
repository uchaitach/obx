package provision

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/transfer/quickexport"
)

// MultiTableHeaders 定义多基线总表的 9 列标准表头。
var MultiTableHeaders = []string{
	"baseline_name",
	"scope",
	"ob_version",
	"compat_mode",
	"workload_type",
	"item_kind",
	"param_name",
	"param_value",
	"comment",
}

// SingleTableHeaders 定义单基线明细表的 4 列标准表头。
var SingleTableHeaders = []string{
	"item_kind",
	"param_name",
	"param_value",
	"comment",
}

var forbiddenHeaderKeys = map[string]bool{
	"password":      true,
	"pwd":           true,
	"passwd":        true,
	"secret":        true,
	"plain_pwd":     true,
	"root_password": true,
}

var (
	reAlterSystemSet = regexp.MustCompile(`(?is)^ALTER\s+SYSTEM\s+SET\s+(.+)$`)
	reSetGlobal      = regexp.MustCompile(`(?is)^SET\s+(?:GLOBAL\s+|@@GLOBAL\.)(.+)$`)
	reSetSession     = regexp.MustCompile(`(?is)^SET\s+(?:SESSION\s+|@@SESSION\.)`)
	reSetBare        = regexp.MustCompile(`(?is)^SET\s+(.+)$`)
	reKVAssign       = regexp.MustCompile(`^(?:"([A-Za-z_][A-Za-z0-9_.]*)"|'([A-Za-z_][A-Za-z0-9_.]*)'|` + "`" + `([A-Za-z_][A-Za-z0-9_.]*)` + "`" + `|([A-Za-z_][A-Za-z0-9_.]*))\s*=\s*(.+)$`)
	reIdentifiedBy   = regexp.MustCompile(`(?i)\bIDENTIFIED\s+BY\b`)
	reAlterClause    = regexp.MustCompile(`(?is)\s+(?:TENANT\s*=\s*(?:'[^']*'|"[^"]*"|\S+)|SERVER\s*=\s*(?:'[^']*'|"[^"]*"|\S+)|ZONE\s*=\s*(?:'[^']*'|"[^"]*"|\S+)|SCOPE\s*=\s*(?:BOTH|MEMORY|SPFILE))\s*$`)
	reAlterComment   = regexp.MustCompile(`(?is)\s+COMMENT\s*=\s*'((?:''|[^'])*)'\s*$|\s+COMMENT\s+'((?:''|[^'])*)'\s*$`)
)

// ExportBaselinesTable 将基线列表导出为 9 列多基线总表（支持 .xlsx 与 .csv）。
func ExportBaselinesTable(outPath string, profiles []protocol.BaselineProfileInfo) error {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(outPath)))
	switch ext {
	case ".xlsx":
		w := quickexport.NewXLSXWriter()
		sh := w.AddSheet("Baselines", MultiTableHeaders)
		for _, bp := range profiles {
			for _, it := range bp.Items {
				sh.WriteRow([]string{
					bp.Name, bp.Scope, bp.OBVersion, bp.CompatMode, bp.WorkloadType,
					it.ItemKind, it.ParamName, it.ParamValue, it.Comment,
				})
			}
		}
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		return w.Save(f)

	case ".csv":
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
			return err
		}
		cw := csv.NewWriter(f)
		if err := cw.Write(MultiTableHeaders); err != nil {
			return err
		}
		for _, bp := range profiles {
			for _, it := range bp.Items {
				if err := cw.Write([]string{
					bp.Name, bp.Scope, bp.OBVersion, bp.CompatMode, bp.WorkloadType,
					it.ItemKind, it.ParamName, it.ParamValue, it.Comment,
				}); err != nil {
					return err
				}
			}
		}
		cw.Flush()
		return cw.Error()

	default:
		return fmt.Errorf("不支持的导出文件格式 %q（请使用 .xlsx 或 .csv）", ext)
	}
}

// WriteBaselineTemplate 生成标准空模板（kind: multi | single；scope: tenant | cluster）。
func WriteBaselineTemplate(outPath string, kind string, scope string) error {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		kind = "multi"
	}
	if kind != "multi" && kind != "single" {
		return fmt.Errorf("模板类型 %q 不合法（必须为 multi 或 single）", kind)
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = "tenant"
	}

	var headers []string
	var sampleRows [][]string
	if kind == "multi" {
		headers = MultiTableHeaders
		sampleRows = [][]string{
			{"custom-4.3-cluster", "cluster", "4.3", "", "", "cluster_param", "syslog_level", "WDIAG", "集群基线示例：compat_mode 与 workload_type 留空"},
			{"custom-4.3-mysql", "tenant", "4.3", "mysql", "", "tenant_param", "undo_retention", "1800", "OB<4.4 租户参数示例：workload_type 留空"},
			{"custom-4.3-mysql", "tenant", "4.3", "mysql", "", "global_var", "time_zone", "+08:00", "OB<4.4 租户全局变量示例"},
			{"custom-4.4-oracle-htap", "tenant", "4.4", "oracle", "htap", "global_var", "ob_query_timeout", "300000000", "OB>=4.4 租户示例：workload_type 必填 oltp/htap/olap"},
		}
	} else {
		headers = SingleTableHeaders
		if scope == "cluster" {
			sampleRows = [][]string{
				{"cluster_param", "syslog_level", "WDIAG", "集群参数示例"},
				{"cluster_param", "enable_syslog_recycle", "true", "开启日志自动回收"},
			}
		} else {
			sampleRows = [][]string{
				{"tenant_param", "undo_retention", "1800", "租户参数示例"},
				{"global_var", "time_zone", "+08:00", "全局变量示例"},
			}
		}
	}

	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(outPath)))
	switch ext {
	case ".xlsx":
		w := quickexport.NewXLSXWriter()
		sh := w.AddSheet("Baselines", headers)
		for _, r := range sampleRows {
			sh.WriteRow(r)
		}
		if kind == "multi" {
			guide := w.AddSheet("填写说明", []string{"字段名", "是否必填", "允许值与规则说明"})
			guide.WriteRow([]string{"baseline_name", "必填", "基线唯一名称（同文件同名行元数据必须一致）"})
			guide.WriteRow([]string{"scope", "必填", "cluster（集群级）或 tenant（租户级）"})
			guide.WriteRow([]string{"ob_version", "必填", "主次版本号，如 4.2 / 4.3 / 4.4"})
			guide.WriteRow([]string{"compat_mode", "租户必填", "cluster 留空；tenant 填 mysql 或 oracle"})
			guide.WriteRow([]string{"workload_type", "OB>=4.4必填", "cluster 与 OB<4.4 租户留空；OB>=4.4 租户填 oltp / htap / olap"})
			guide.WriteRow([]string{"item_kind", "选填", "cluster_param / tenant_param / global_var（留空按作用域自动补齐）"})
			guide.WriteRow([]string{"param_name", "必填", "参数名或全局变量名（同基线内禁止重复）"})
			guide.WriteRow([]string{"param_value", "必填", "目标值（严禁出现明文密码或 IDENTIFIED BY）"})
			guide.WriteRow([]string{"comment", "选填", "参数说明或规范依据"})
		}
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		return w.Save(f)

	case ".csv":
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
			return err
		}
		cw := csv.NewWriter(f)
		if err := cw.Write(headers); err != nil {
			return err
		}
		for _, r := range sampleRows {
			if err := cw.Write(r); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()

	default:
		return fmt.Errorf("不支持的模板文件格式 %q（请使用 .xlsx 或 .csv）", ext)
	}
}

// ParseBaselineTableFile 读取 .xlsx 或 .csv 文件并按自适应双模式解析校验基线数据（原子错误汇总）。
// target 为 nil 表示多基线总表导入；target 非 nil 表示向单套基线导入 4 列明细表。
func ParseBaselineTableFile(path string, target *protocol.BaselineProfileInfo) ([]protocol.BaselineProfileInfo, string, error) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	var rows [][]string
	var err error
	switch ext {
	case ".xlsx":
		rows, err = readXLSXFirstSheet(path)
	case ".csv":
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, "", rerr
		}
		rows, err = readCSVRows(data)
	default:
		return nil, "", fmt.Errorf("不支持的表格格式 %q（仅支持 .xlsx 或 .csv）", ext)
	}
	if err != nil {
		return nil, "", err
	}
	return ParseBaselineTableRows(rows, target)
}

// ParseBaselineCSVBytes 解析内存或 stdin 传入的 CSV 字节流。
func ParseBaselineCSVBytes(data []byte, target *protocol.BaselineProfileInfo) ([]protocol.BaselineProfileInfo, string, error) {
	rows, err := readCSVRows(data)
	if err != nil {
		return nil, "", err
	}
	return ParseBaselineTableRows(rows, target)
}

// ParseBaselineTableRows 自适应识别多基线总表（9列）或单基线明细表（4列），并执行全量原子校验。
func ParseBaselineTableRows(rows [][]string, target *protocol.BaselineProfileInfo) ([]protocol.BaselineProfileInfo, string, error) {
	headerIdx := -1
	for i, r := range rows {
		if isSkippableTableRow(r) {
			continue
		}
		headerIdx = i
		break
	}
	if headerIdx < 0 {
		return nil, "", fmt.Errorf("表格内容为空，未找到有效表头")
	}

	colMap := make(map[string]int)
	var secErrors []string
	for idx, rawH := range rows[headerIdx] {
		key := normalizeTableHeader(rawH)
		if key == "" {
			continue
		}
		if forbiddenHeaderKeys[key] {
			secErrors = append(secErrors, fmt.Sprintf("第 %d 行表头包含违禁明文字段 %q", headerIdx+1, rawH))
		}
		if _, exists := colMap[key]; !exists {
			colMap[key] = idx
		}
	}
	if len(secErrors) > 0 {
		return nil, "", fmt.Errorf("安全校验未通过:\n  - %s", strings.Join(secErrors, "\n  - "))
	}

	_, hasBaselineName := colMap["baseline_name"]
	_, hasParamName := colMap["param_name"]
	_, hasParamValue := colMap["param_value"]

	if !hasParamName || !hasParamValue {
		return nil, "", fmt.Errorf("第 %d 行表头缺少必需列 param_name 或 param_value", headerIdx+1)
	}

	tableMode := "single"
	if hasBaselineName {
		tableMode = "multi"
	}

	if target == nil && tableMode == "single" {
		return nil, tableMode, fmt.Errorf("检测到 4 列单基线明细表，未包含 baseline_name 列；请通过 --baseline <基线名> 指定目标基线或在单基线详情中导入")
	}
	if target != nil && tableMode == "multi" {
		return nil, tableMode, fmt.Errorf("当前正在向单套基线 %q 导入，但文件为多基线总表（含 baseline_name 列）；请改用 4 列单基线明细表或到基线总菜单导入", target.Name)
	}

	if tableMode == "single" {
		return parseSingleTableRows(rows, headerIdx, colMap, *target)
	}
	return parseMultiTableRows(rows, headerIdx, colMap)
}

func parseSingleTableRows(rows [][]string, headerIdx int, colMap map[string]int, target protocol.BaselineProfileInfo) ([]protocol.BaselineProfileInfo, string, error) {
	var errs []string
	seenItems := make(map[string]int)
	var items []protocol.BaselineItemInfo

	for i := headerIdx + 1; i < len(rows); i++ {
		r := rows[i]
		if isSkippableTableRow(r) {
			continue
		}
		lineNo := i + 1
		kind := strings.ToLower(cellAt(r, colMap, "item_kind"))
		pname := store.StripParamNameQuotes(cellAt(r, colMap, "param_name"))
		pval := cellAt(r, colMap, "param_value")
		comment := cellAt(r, colMap, "comment")

		if pname == "" {
			errs = append(errs, fmt.Sprintf("第 %d 行: param_name 不能为空", lineNo))
			continue
		}
		if pval == "" {
			errs = append(errs, fmt.Sprintf("第 %d 行: 参数 %s 的 param_value 不能为空", lineNo, pname))
			continue
		}
		if reIdentifiedBy.MatchString(pval) {
			errs = append(errs, fmt.Sprintf("第 %d 行: 安全拦截，参数值包含敏感明文语法 IDENTIFIED BY", lineNo))
			continue
		}
		if kind == "" {
			if target.Scope == "cluster" {
				kind = "cluster_param"
			} else {
				kind = "tenant_param"
			}
		}
		if target.Scope == "cluster" && kind != "cluster_param" {
			errs = append(errs, fmt.Sprintf("第 %d 行: 集群基线仅允许 cluster_param，不支持 %q", lineNo, kind))
			continue
		}
		if target.Scope == "tenant" && kind != "tenant_param" && kind != "global_var" {
			errs = append(errs, fmt.Sprintf("第 %d 行: 租户基线仅允许 tenant_param 或 global_var，不支持 %q", lineNo, kind))
			continue
		}

		dupKey := kind + "|" + strings.ToLower(pname)
		if prevLine, dup := seenItems[dupKey]; dup {
			errs = append(errs, fmt.Sprintf("第 %d 行: 条目 [%s] %s 与第 %d 行重复", lineNo, kind, pname, prevLine))
			continue
		}
		seenItems[dupKey] = lineNo

		items = append(items, protocol.BaselineItemInfo{
			ItemKind:   kind,
			ParamName:  pname,
			ParamValue: pval,
			Comment:    comment,
		})
	}

	if len(errs) == 0 && len(items) == 0 {
		errs = append(errs, "未在表格中解析到任何有效参数或变量条目")
	}
	if len(errs) > 0 {
		return nil, "single", formatBatchValidationErrors(errs)
	}
	out := target
	out.Items = items
	return []protocol.BaselineProfileInfo{out}, "single", nil
}

func parseMultiTableRows(rows [][]string, headerIdx int, colMap map[string]int) ([]protocol.BaselineProfileInfo, string, error) {
	for _, reqCol := range []string{"baseline_name", "scope", "ob_version"} {
		if _, ok := colMap[reqCol]; !ok {
			return nil, "multi", fmt.Errorf("第 %d 行表头缺少必需列 %s", headerIdx+1, reqCol)
		}
	}

	type accProfile struct {
		profile   protocol.BaselineProfileInfo
		firstLine int
		seenItems map[string]int
	}
	var order []string
	accMap := make(map[string]*accProfile)
	var errs []string

	for i := headerIdx + 1; i < len(rows); i++ {
		r := rows[i]
		if isSkippableTableRow(r) {
			continue
		}
		lineNo := i + 1
		bname := cellAt(r, colMap, "baseline_name")
		scope := strings.ToLower(cellAt(r, colMap, "scope"))
		obVer := normalizeOBVersionCell(cellAt(r, colMap, "ob_version"))
		mode := strings.ToLower(cellAt(r, colMap, "compat_mode"))
		if mode == "common" {
			mode = ""
		}
		wl := strings.ToLower(cellAt(r, colMap, "workload_type"))
		if wl == "common" {
			wl = ""
		}
		kind := strings.ToLower(cellAt(r, colMap, "item_kind"))
		pname := store.StripParamNameQuotes(cellAt(r, colMap, "param_name"))
		pval := cellAt(r, colMap, "param_value")
		comment := cellAt(r, colMap, "comment")

		if bname == "" {
			errs = append(errs, fmt.Sprintf("第 %d 行: baseline_name 不能为空", lineNo))
			continue
		}
		if pname == "" {
			errs = append(errs, fmt.Sprintf("第 %d 行: param_name 不能为空", lineNo))
			continue
		}
		if pval == "" {
			errs = append(errs, fmt.Sprintf("第 %d 行: 参数 %s 的 param_value 不能为空", lineNo, pname))
			continue
		}
		if reIdentifiedBy.MatchString(pval) {
			errs = append(errs, fmt.Sprintf("第 %d 行: 安全拦截，参数值包含敏感明文语法 IDENTIFIED BY", lineNo))
			continue
		}

		tmpProfile := protocol.BaselineProfileInfo{
			Name:         bname,
			Scope:        scope,
			OBVersion:    obVer,
			CompatMode:   mode,
			WorkloadType: wl,
			Items: []protocol.BaselineItemInfo{{
				ItemKind:   kind,
				ParamName:  pname,
				ParamValue: pval,
				Comment:    comment,
			}},
		}
		if verr := store.ValidateAndNormalizeBaselineProfile(&tmpProfile); verr != nil {
			errs = append(errs, fmt.Sprintf("第 %d 行: %v", lineNo, verr))
			continue
		}
		normItem := tmpProfile.Items[0]

		acc, exists := accMap[tmpProfile.Name]
		if !exists {
			acc = &accProfile{
				profile: protocol.BaselineProfileInfo{
					Name:         tmpProfile.Name,
					Scope:        tmpProfile.Scope,
					OBVersion:    tmpProfile.OBVersion,
					CompatMode:   tmpProfile.CompatMode,
					WorkloadType: tmpProfile.WorkloadType,
				},
				firstLine: lineNo,
				seenItems: make(map[string]int),
			}
			accMap[tmpProfile.Name] = acc
			order = append(order, tmpProfile.Name)
		} else {
			if acc.profile.Scope != tmpProfile.Scope ||
				acc.profile.OBVersion != tmpProfile.OBVersion ||
				acc.profile.CompatMode != tmpProfile.CompatMode ||
				acc.profile.WorkloadType != tmpProfile.WorkloadType {
				errs = append(errs, fmt.Sprintf("第 %d 行: 基线 %q 的元数据 (%s/%s/%s/%s) 与第 %d 行 (%s/%s/%s/%s) 不一致",
					lineNo, tmpProfile.Name,
					tmpProfile.Scope, tmpProfile.OBVersion, tmpProfile.CompatMode, tmpProfile.WorkloadType,
					acc.firstLine,
					acc.profile.Scope, acc.profile.OBVersion, acc.profile.CompatMode, acc.profile.WorkloadType))
				continue
			}
		}

		dupKey := normItem.ItemKind + "|" + strings.ToLower(normItem.ParamName)
		if prevLine, dup := acc.seenItems[dupKey]; dup {
			errs = append(errs, fmt.Sprintf("第 %d 行: 基线 %q 内条目 [%s] %s 与第 %d 行重复", lineNo, tmpProfile.Name, normItem.ItemKind, normItem.ParamName, prevLine))
			continue
		}
		acc.seenItems[dupKey] = lineNo
		acc.profile.Items = append(acc.profile.Items, normItem)
	}

	if len(errs) == 0 && len(order) == 0 {
		errs = append(errs, "未在表格中解析到任何有效参数或变量条目")
	}
	if len(errs) > 0 {
		return nil, "multi", formatBatchValidationErrors(errs)
	}

	out := make([]protocol.BaselineProfileInfo, 0, len(order))
	for _, name := range order {
		out = append(out, accMap[name].profile)
	}
	return out, "multi", nil
}

// ParseBaselineText 混合解析 SQL（ALTER SYSTEM SET / SET GLOBAL）与 key=value 文本，执行全量原子校验。
func ParseBaselineText(content string, target protocol.BaselineProfileInfo, defaultKind string) (*protocol.BaselineProfileInfo, error) {
	defaultKind = strings.ToLower(strings.TrimSpace(defaultKind))
	if defaultKind == "" {
		if target.Scope == "cluster" {
			defaultKind = "cluster_param"
		} else {
			defaultKind = "tenant_param"
		}
	}
	if target.Scope == "cluster" && defaultKind != "cluster_param" {
		return nil, fmt.Errorf("集群基线默认条目类型只能为 cluster_param，当前为 %q", defaultKind)
	}
	if target.Scope == "tenant" && defaultKind != "tenant_param" && defaultKind != "global_var" {
		return nil, fmt.Errorf("租户基线默认条目类型必须为 tenant_param 或 global_var，当前为 %q", defaultKind)
	}

	var errs []string
	var items []protocol.BaselineItemInfo
	seenItems := make(map[string]int)
	currentSection := ""
	inBlockComment := false

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimPrefix(rawLine, "\uFEFF"))
		if line == "" {
			continue
		}
		if inBlockComment {
			if endIdx := strings.Index(line, "*/"); endIdx >= 0 {
				inBlockComment = false
				line = strings.TrimSpace(line[endIdx+2:])
				if line == "" {
					continue
				}
			} else {
				continue
			}
		}
		if strings.HasPrefix(line, "/*") {
			if endIdx := strings.Index(line, "*/"); endIdx >= 0 {
				line = strings.TrimSpace(line[endIdx+2:])
				if line == "" {
					continue
				}
			} else {
				inBlockComment = true
				continue
			}
		}
		if strings.HasPrefix(line, "--") || strings.HasPrefix(line, "#") {
			continue
		}

		// 分段头：[tenant_param] / [global_var] / [cluster_param]
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "cluster_param", "tenant_param", "global_var":
				if target.Scope == "cluster" && sec != "cluster_param" {
					errs = append(errs, fmt.Sprintf("第 %d 行: 集群基线不支持分段 [%s]", lineNo, sec))
					continue
				}
				if target.Scope == "tenant" && sec == "cluster_param" {
					errs = append(errs, fmt.Sprintf("第 %d 行: 租户基线不支持分段 [cluster_param]", lineNo))
					continue
				}
				currentSection = sec
				continue
			default:
				errs = append(errs, fmt.Sprintf("第 %d 行: 未知分段头 [%s]（仅支持 cluster_param / tenant_param / global_var）", lineNo, sec))
				continue
			}
		}

		stmt, inlineComment := splitQuoteSafeComment(line)
		stmt = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt), ";"))
		if stmt == "" {
			continue
		}
		if reIdentifiedBy.MatchString(stmt) {
			errs = append(errs, fmt.Sprintf("第 %d 行: 安全拦截，禁止导入含 IDENTIFIED BY 明文密码语句", lineNo))
			continue
		}

		var itemKind, pname, pval, comment string
		comment = inlineComment

		if m := reAlterSystemSet.FindStringSubmatch(stmt); len(m) == 2 {
			body := strings.TrimSpace(m[1])
			// 循环剥离末尾 COMMENT / TENANT / SERVER / ZONE / SCOPE 子句
			for {
				if cm := reAlterComment.FindStringSubmatch(body); len(cm) == 3 {
					cText := cm[1]
					if cText == "" {
						cText = cm[2]
					}
					cText = strings.ReplaceAll(cText, "''", "'")
					if comment == "" {
						comment = strings.TrimSpace(cText)
					}
					body = strings.TrimSpace(body[:len(body)-len(cm[0])])
					continue
				}
				if cl := reAlterClause.FindString(body); cl != "" {
					body = strings.TrimSpace(body[:len(body)-len(cl)])
					continue
				}
				break
			}
			var rawVal string
			var ok bool
			pname, rawVal, ok = parseKVAssign(body)
			if !ok {
				errs = append(errs, fmt.Sprintf("第 %d 行: 无法解析 ALTER SYSTEM SET 语句 %q", lineNo, line))
				continue
			}
			if target.Scope == "cluster" {
				itemKind = "cluster_param"
			} else {
				itemKind = "tenant_param"
			}
			pval = unquoteParamValue(rawVal)
		} else if m := reSetGlobal.FindStringSubmatch(stmt); len(m) == 2 {
			if target.Scope == "cluster" {
				errs = append(errs, fmt.Sprintf("第 %d 行: 集群基线不支持全局变量语句 SET GLOBAL", lineNo))
				continue
			}
			var rawVal string
			var ok bool
			pname, rawVal, ok = parseKVAssign(strings.TrimSpace(m[1]))
			if !ok {
				errs = append(errs, fmt.Sprintf("第 %d 行: 无法解析 SET GLOBAL 语句 %q", lineNo, line))
				continue
			}
			itemKind = "global_var"
			pval = unquoteParamValue(rawVal)
		} else if reSetSession.MatchString(stmt) {
			errs = append(errs, fmt.Sprintf("第 %d 行: 基线仅管理全局变量，不支持会话变量 %q", lineNo, line))
			continue
		} else if reSetBare.MatchString(stmt) {
			errs = append(errs, fmt.Sprintf("第 %d 行: 请显式使用 SET GLOBAL <name> = <val> 或裸 key = value，当前语句存在歧义: %q", lineNo, line))
			continue
		} else if kName, rawVal, ok := parseKVAssign(stmt); ok {
			itemKind = currentSection
			if itemKind == "" {
				itemKind = defaultKind
			}
			pname = kName
			pval = unquoteParamValue(rawVal)
		} else {
			errs = append(errs, fmt.Sprintf("第 %d 行: 无法识别的语法 %q", lineNo, line))
			continue
		}

		if strings.TrimSpace(pval) == "" {
			errs = append(errs, fmt.Sprintf("第 %d 行: 参数 %s 的目标值不能为空", lineNo, pname))
			continue
		}
		dupKey := itemKind + "|" + strings.ToLower(pname)
		if prevLine, dup := seenItems[dupKey]; dup {
			errs = append(errs, fmt.Sprintf("第 %d 行: 条目 [%s] %s 与第 %d 行重复", lineNo, itemKind, pname, prevLine))
			continue
		}
		seenItems[dupKey] = lineNo

		items = append(items, protocol.BaselineItemInfo{
			ItemKind:   itemKind,
			ParamName:  pname,
			ParamValue: pval,
			Comment:    comment,
		})
	}

	if len(errs) == 0 && len(items) == 0 {
		errs = append(errs, "未解析到任何有效参数或全局变量条目")
	}
	if len(errs) > 0 {
		return nil, formatBatchValidationErrors(errs)
	}
	out := target
	out.Items = items
	return &out, nil
}

func formatBatchValidationErrors(errs []string) error {
	const maxShow = 20
	if len(errs) <= maxShow {
		return fmt.Errorf("校验未通过（共 %d 处错误，已整批拒绝）:\n  - %s", len(errs), strings.Join(errs, "\n  - "))
	}
	shown := errs[:maxShow]
	return fmt.Errorf("校验未通过（共 %d 处错误，仅展示前 %d 处，已整批拒绝）:\n  - %s\n  ... 另有 %d 处错误",
		len(errs), maxShow, strings.Join(shown, "\n  - "), len(errs)-maxShow)
}

func normalizeTableHeader(raw string) string {
	s := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF")))
	s = strings.NewReplacer(" ", "_", "-", "_").Replace(s)
	switch s {
	case "baseline_name", "基线名", "基线名称", "profile_name", "name":
		return "baseline_name"
	case "scope", "作用域":
		return "scope"
	case "ob_version", "ob版本", "version":
		return "ob_version"
	case "compat_mode", "兼容模式", "模式", "mode":
		return "compat_mode"
	case "workload_type", "负载场景", "场景", "workload":
		return "workload_type"
	case "item_kind", "条目类型", "类型", "kind":
		return "item_kind"
	case "param_name", "参数名", "参数/变量名", "参数名称", "key":
		return "param_name"
	case "param_value", "目标值", "参数值", "值", "value":
		return "param_value"
	case "comment", "备注", "备注说明", "说明":
		return "comment"
	default:
		return s
	}
}

func normalizeOBVersionCell(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "OB ")
	v = strings.TrimPrefix(v, "ob ")
	v = strings.TrimPrefix(v, "v")
	return strings.TrimSpace(v)
}

func isSkippableTableRow(row []string) bool {
	firstNonEmpty := ""
	for _, c := range row {
		t := strings.TrimSpace(c)
		if t != "" {
			if firstNonEmpty == "" {
				firstNonEmpty = t
			}
			break
		}
	}
	if firstNonEmpty == "" {
		return true
	}
	return strings.HasPrefix(firstNonEmpty, "#")
}

func cellAt(row []string, colMap map[string]int, col string) string {
	idx, ok := colMap[col]
	if !ok || idx < 0 || idx >= len(row) {
		return ""
	}
	return strings.TrimSpace(row[idx])
}

func splitQuoteSafeComment(line string) (string, string) {
	var inQuote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == inQuote {
				if ch == '\'' && i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		if ch == '#' {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		}
		if ch == '-' && i+1 < len(line) && line[i+1] == '-' {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+2:])
		}
	}
	return strings.TrimSpace(line), ""
}

func parseKVAssign(s string) (name, rawVal string, ok bool) {
	m := reKVAssign.FindStringSubmatch(strings.TrimSpace(s))
	if len(m) != 6 {
		return "", "", false
	}
	for i := 1; i <= 4; i++ {
		if m[i] != "" {
			return m[i], m[5], true
		}
	}
	return "", "", false
}

func unquoteParamValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(s[1:len(s)-1], `\"`, `"`)
	}
	return s
}

func readCSVRows(data []byte) ([][]string, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	return r.ReadAll()
}

func readXLSXFirstSheet(path string) ([][]string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("打开 Excel 文件失败: %w", err)
	}
	defer zr.Close()

	files := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		files[strings.TrimPrefix(f.Name, "/")] = f
	}

	var shared []string
	if ssf, ok := files["xl/sharedStrings.xml"]; ok {
		ssBytes, err := readZipFileBytes(ssf)
		if err != nil {
			return nil, fmt.Errorf("读取 sharedStrings 失败: %w", err)
		}
		shared, err = parseXLSXSharedStrings(ssBytes)
		if err != nil {
			return nil, fmt.Errorf("解析 sharedStrings 失败: %w", err)
		}
	}

	sheetPath, err := resolveFirstSheetPath(files)
	if err != nil {
		return nil, err
	}
	sf, ok := files[sheetPath]
	if !ok {
		return nil, fmt.Errorf("Excel 工作表 %s 不存在", sheetPath)
	}
	sheetBytes, err := readZipFileBytes(sf)
	if err != nil {
		return nil, err
	}
	return parseXLSXWorksheet(sheetBytes, shared)
}

func readZipFileBytes(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func resolveFirstSheetPath(files map[string]*zip.File) (string, error) {
	wbFile, hasWB := files["xl/workbook.xml"]
	relsFile, hasRels := files["xl/_rels/workbook.xml.rels"]
	if hasWB && hasRels {
		wbBytes, err := readZipFileBytes(wbFile)
		if err == nil {
			relsBytes, err2 := readZipFileBytes(relsFile)
			if err2 == nil {
				rid := extractFirstSheetRID(wbBytes)
				if rid != "" {
					if target := extractRelTarget(relsBytes, rid); target != "" {
						target = strings.TrimPrefix(target, "/")
						if !strings.HasPrefix(target, "xl/") {
							target = "xl/" + strings.TrimPrefix(target, "./")
						}
						if _, ok := files[target]; ok {
							return target, nil
						}
					}
				}
			}
		}
	}
	if _, ok := files["xl/worksheets/sheet1.xml"]; ok {
		return "xl/worksheets/sheet1.xml", nil
	}
	return "", fmt.Errorf("未在 Excel 文件中找到有效的工作表")
}

func extractFirstSheetRID(wbBytes []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(wbBytes))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "sheet" {
			for _, attr := range se.Attr {
				if attr.Name.Local == "id" {
					return attr.Value
				}
			}
		}
	}
}

func extractRelTarget(relsBytes []byte, rid string) string {
	dec := xml.NewDecoder(bytes.NewReader(relsBytes))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "Relationship" {
			var idVal, targetVal string
			for _, attr := range se.Attr {
				switch attr.Name.Local {
				case "Id":
					idVal = attr.Value
				case "Target":
					targetVal = attr.Value
				}
			}
			if idVal == rid {
				return targetVal
			}
		}
	}
}

func parseXLSXSharedStrings(data []byte) ([]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var out []string
	var inSI, inRPh, inT bool
	var sb strings.Builder

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				inSI = true
				sb.Reset()
			case "rPh":
				inRPh = true
			case "t":
				if inSI && !inRPh {
					inT = true
				}
			}
		case xml.CharData:
			if inSI && inT && !inRPh {
				sb.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "rPh":
				inRPh = false
			case "si":
				out = append(out, sb.String())
				inSI = false
			}
		}
	}
	return out, nil
}

func parseXLSXWorksheet(data []byte, shared []string) ([][]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var rows [][]string
	var curRow []string
	var inRow, inCell bool
	var cellType string
	var cellColIdx int
	var cellVal strings.Builder
	var inVal, inInlineT bool

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "row":
				inRow = true
				curRow = nil
			case "c":
				if inRow {
					inCell = true
					cellType = ""
					cellColIdx = len(curRow)
					cellVal.Reset()
					for _, attr := range t.Attr {
						switch attr.Name.Local {
						case "r":
							if idx := xlsxColRefToIndex(attr.Value); idx >= 0 {
								cellColIdx = idx
							}
						case "t":
							cellType = attr.Value
						}
					}
				}
			case "v":
				if inCell {
					inVal = true
				}
			case "t":
				if inCell && cellType == "inlineStr" {
					inInlineT = true
				}
			}
		case xml.CharData:
			if inCell && (inVal || inInlineT) {
				cellVal.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				inVal = false
			case "t":
				inInlineT = false
			case "c":
				if inCell {
					val := cellVal.String()
					switch cellType {
					case "s":
						if idx, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && idx >= 0 && idx < len(shared) {
							val = shared[idx]
						}
					case "b":
						if strings.TrimSpace(val) == "1" {
							val = "true"
						} else if strings.TrimSpace(val) == "0" {
							val = "false"
						}
					}
					for len(curRow) <= cellColIdx {
						curRow = append(curRow, "")
					}
					curRow[cellColIdx] = val
					inCell = false
				}
			case "row":
				if inRow {
					rows = append(rows, curRow)
					inRow = false
				}
			}
		}
	}
	return rows, nil
}

func xlsxColRefToIndex(ref string) int {
	col := 0
	found := false
	for i := 0; i < len(ref); i++ {
		ch := ref[i]
		if ch >= 'a' && ch <= 'z' {
			ch = ch - 'a' + 'A'
		}
		if ch >= 'A' && ch <= 'Z' {
			col = col*26 + int(ch-'A'+1)
			found = true
		} else {
			break
		}
	}
	if !found {
		return -1
	}
	return col - 1
}

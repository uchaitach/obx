package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"obtool/internal/inspect"
	"obtool/internal/protocol"
	"obtool/internal/tui"
)

// collectInspectSQLItems returns viewable full-SQL items from an inspect response.
// It prefers structured resp.SQLItems and falls back to parsing legacy after_tables
// "#N [...]" blocks when talking to an older daemon.
func collectInspectSQLItems(resp *protocol.InspectRunResp) []protocol.InspectSQLItem {
	if resp == nil {
		return nil
	}
	if len(resp.SQLItems) > 0 {
		out := make([]protocol.InspectSQLItem, 0, len(resp.SQLItems))
		for _, it := range resp.SQLItems {
			if strings.TrimSpace(it.SQL) == "" {
				continue
			}
			out = append(out, it)
		}
		return out
	}
	var out []protocol.InspectSQLItem
	for _, sec := range resp.Sections {
		if sec.Position != "after_tables" || strings.TrimSpace(sec.Body) == "" {
			continue
		}
		blocks := strings.Split(strings.TrimSpace(sec.Body), "\n\n")
		for idx, b := range blocks {
			lines := strings.Split(strings.TrimSpace(b), "\n")
			if len(lines) < 2 {
				continue
			}
			hdr := strings.TrimSpace(lines[0])
			if !strings.HasPrefix(hdr, "#") {
				continue
			}
			rawSQL := strings.TrimSpace(strings.Join(lines[1:], "\n"))
			if rawSQL == "" || rawSQL == "(SQL Audit 未记录文本)" {
				continue
			}
			label := fmt.Sprintf("#%d", idx+1)
			sqlID := ""
			if sp := strings.IndexByte(hdr, ' '); sp > 0 {
				label = hdr[:sp]
			}
			if lb := strings.IndexByte(hdr, '['); lb >= 0 {
				if rb := strings.IndexByte(hdr[lb+1:], ']'); rb > 0 {
					tag := strings.TrimSpace(hdr[lb+1 : lb+1+rb])
					if tag != "" && tag != "-" {
						sqlID = tag
					}
				}
			}
			metrics := ""
			if sep := strings.Index(hdr, " · "); sep >= 0 {
				metrics = strings.TrimSpace(hdr[sep+len(" · "):])
			}
			out = append(out, protocol.InspectSQLItem{
				ID:        fmt.Sprintf("legacy:%d:%s", idx+1, label),
				Label:     label,
				SQLID:     sqlID,
				Metrics:   metrics,
				Summary:   inspect.TruncateSingleLine(rawSQL, 64),
				SQL:       rawSQL,
				Truncated: strings.Contains(hdr, "已达4000字符上限截断"),
			})
		}
	}
	return out
}

func runInspectSQLViewer(resp *protocol.InspectRunResp) error {
	items := collectInspectSQLItems(resp)
	if len(items) == 0 {
		notifyInfo("当前结果中没有可查看的完整 SQL 文本")
		return nil
	}
	if len(items) == 1 {
		_, err := showSingleInspectSQL(resp, items, 0)
		return err
	}

	pop := tui.PushBreadcrumb("完整SQL")
	defer pop()

	hasRole := false
	hasSQLID := false
	for _, it := range items {
		if it.Role != "" {
			hasRole = true
		}
		if it.SQLID != "" {
			hasSQLID = true
		}
	}

	var headers []string
	switch {
	case hasRole:
		headers = []string{"标识", "角色", "用户", "关键信息", "SQL 摘要"}
	case hasSQLID:
		headers = []string{"标识", "SQL_ID", "库/用户", "核心指标", "SQL 摘要"}
	default:
		headers = []string{"标识", "库/用户", "核心指标", "SQL 摘要"}
	}

	opts := make([]tui.Option, 0, len(items))
	indexByID := make(map[string]int, len(items))
	for i, it := range items {
		id := it.ID
		if id == "" {
			id = fmt.Sprintf("sql:%d", i+1)
		}
		indexByID[id] = i

		summary := it.Summary
		if summary == "" {
			summary = inspect.TruncateSingleLine(it.SQL, 64)
		}
		if it.Truncated {
			summary += " [4000截断]"
		}
		dbUser := formatInspectSQLDBUser(it.DB, it.User)

		var cols []string
		var tones []tui.CellTone
		switch {
		case hasRole:
			roleTone := tui.ToneDefault
			switch it.Role {
			case "根阻塞源":
				roleTone = tui.ToneError
			case "阻塞源(亦在等待)":
				roleTone = tui.ToneWarn
			case "等待方":
				roleTone = tui.ToneInfo
			}
			cols = []string{it.Label, fallbackInspectDash(it.Role), fallbackInspectDash(it.User), fallbackInspectDash(it.Metrics), summary}
			tones = []tui.CellTone{tui.ToneInfo, roleTone, tui.ToneDefault, tui.ToneMuted, tui.ToneDefault}
		case hasSQLID:
			cols = []string{it.Label, fallbackInspectDash(it.SQLID), dbUser, fallbackInspectDash(it.Metrics), summary}
			tones = []tui.CellTone{tui.ToneInfo, tui.ToneDefault, tui.ToneDefault, tui.ToneMuted, tui.ToneDefault}
		default:
			cols = []string{it.Label, dbUser, fallbackInspectDash(it.Metrics), summary}
			tones = []tui.CellTone{tui.ToneInfo, tui.ToneDefault, tui.ToneMuted, tui.ToneDefault}
		}

		// Include stripped rank number and full SQL text in SearchText so typing "3", SQL_ID,
		// user/db name, role, or a table name deep inside the SQL matches immediately.
		plainLabel := strings.TrimPrefix(it.Label, "#")
		searchText := strings.Join([]string{
			it.Label, plainLabel, it.Role, it.SQLID, it.DB, it.User, it.Metrics, it.SQL,
		}, " ")

		opts = append(opts, tui.Option{
			ID:          id,
			Label:       it.Label,
			Detail:      fmt.Sprintf("%s · %s", fallbackInspectDash(it.Metrics), summary),
			Columns:     cols,
			ColumnTones: tones,
			SearchText:  searchText,
		})
	}

	lastID := ""
	for {
		sel, err := tui.Select(tui.SelectConfig{
			Title:      fmt.Sprintf("完整 SQL 定位与查看 · %s (%s)", resp.ScenarioName, formatInspectTargetLabel(resp)),
			Subtitle:   fmt.Sprintf("共 %d 条完整 SQL · 直接输入序号、SQL_ID、库/用户或关键字即时筛选，回车查看并支持一键复制或保存 .sql", len(items)),
			Headers:    headers,
			Options:    opts,
			SearchMode: tui.SearchImmediate,
			CursorID:   lastID,
			Paged:      true,
		})
		if err != nil {
			if errors.Is(err, tui.ErrCancelled) {
				return nil
			}
			return err
		}
		if sel == nil {
			return nil
		}
		idx, ok := indexByID[sel.ID]
		if !ok {
			return nil
		}
		lastIdx, err := showSingleInspectSQL(resp, items, idx)
		if err != nil {
			return err
		}
		if lastIdx >= 0 && lastIdx < len(opts) {
			lastID = opts[lastIdx].ID
		}
	}
}

func showSingleInspectSQL(resp *protocol.InspectRunResp, items []protocol.InspectSQLItem, startIdx int) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	idx := startIdx
	if idx < 0 {
		idx = 0
	}
	if idx >= len(items) {
		idx = len(items) - 1
	}

	var notice *tui.Notice
	for {
		item := items[idx]
		title, subtitle := formatSingleInspectSQLHeader(resp, item, idx, len(items))
		actions := []tui.DetailAction{
			{Key: "c", ID: "copy", Label: "复制SQL"},
			{Key: "e", ID: "save", Label: "保存.sql"},
		}
		if len(items) > 1 {
			actions = append(actions,
				tui.DetailAction{Key: "[", ID: "prev", Label: "上一条"},
				tui.DetailAction{Key: "]", ID: "next", Label: "下一条"},
			)
		}

		curNotice := notice
		notice = nil
		actID, err := tui.ShowDetailView(tui.DetailViewConfig{
			Title:     title,
			Subtitle:  subtitle,
			Body:      item.SQL,
			Actions:   actions,
			Notice:    curNotice,
			HidePrint: true,
			Render: func(cw int) (string, string) {
				return subtitle, wrapInspectSQLForSingleView(item.SQL, cw)
			},
		})
		if err != nil {
			return idx, err
		}

		switch actID {
		case "copy":
			if cerr := tui.CopyToClipboard(nil, item.SQL); cerr != nil {
				notice = &tui.Notice{
					Level: tui.NoticeError,
					Text:  "复制失败: " + cerr.Error(),
					Hint:  "可按 e 保存为单条 .sql 文件",
				}
				continue
			}
			runeCnt := len([]rune(item.SQL))
			hint := "若所用终端未开启远程剪贴板写入权限，可按 e 保存为单条 .sql 文件"
			if len(item.SQL) > tui.ClipboardSoftLimitBytes {
				hint = "该 SQL 体积较大，如终端剪贴板发生截断，建议按 e 保存为单条 .sql 文件"
			}
			notice = &tui.Notice{
				Level: tui.NoticeSuccess,
				Text:  fmt.Sprintf("已发送纯 SQL 到本机剪贴板（%s 字符）", inspect.FormatCount(int64(runeCnt))),
				Hint:  hint,
			}

		case "save":
			defaultName := defaultInspectSQLFilename(resp, item, idx+1)
			outPath, cancelled, ierr := askInput("保存单条 SQL 文件", "输入保存路径或直接回车使用默认文件名", defaultName, defaultName, validateNonEmpty("保存路径"))
			if ierr != nil {
				notice = &tui.Notice{Level: tui.NoticeError, Text: "读取路径失败: " + ierr.Error()}
				continue
			}
			if cancelled {
				continue
			}
			absPath, aerr := filepath.Abs(strings.TrimSpace(outPath))
			if aerr != nil {
				notice = &tui.Notice{Level: tui.NoticeError, Text: "解析路径失败: " + aerr.Error()}
				continue
			}
			if serr := saveSingleInspectSQLFile(resp, item, absPath); serr != nil {
				notice = &tui.Notice{Level: tui.NoticeError, Text: "保存失败: " + serr.Error()}
				continue
			}
			notice = &tui.Notice{
				Level: tui.NoticeSuccess,
				Text:  fmt.Sprintf("已保存完整 SQL 至 %s", absPath),
			}

		case "prev":
			if idx > 0 {
				idx--
			} else {
				notice = &tui.Notice{Level: tui.NoticeInfo, Text: "已是第 1 条 SQL"}
			}

		case "next":
			if idx < len(items)-1 {
				idx++
			} else {
				notice = &tui.Notice{Level: tui.NoticeInfo, Text: fmt.Sprintf("已是最后 1 条 SQL（共 %d 条）", len(items))}
			}

		default:
			return idx, nil
		}
	}
}

func formatSingleInspectSQLHeader(resp *protocol.InspectRunResp, item protocol.InspectSQLItem, idx, total int) (title, subtitle string) {
	var headParts []string
	if item.Role != "" {
		headParts = append(headParts, item.Role)
	}
	if item.Label != "" {
		headParts = append(headParts, item.Label)
	}
	if item.SQLID != "" {
		headParts = append(headParts, item.SQLID)
	}
	heading := strings.Join(headParts, " · ")
	if heading == "" {
		heading = fmt.Sprintf("#%d", idx+1)
	}
	title = fmt.Sprintf("完整 SQL 详情 (%d/%d) · %s", idx+1, total, heading)

	var subParts []string
	if resp != nil {
		if target := formatInspectTargetLabel(resp); target != "" {
			subParts = append(subParts, "目标:"+target)
		}
		if resp.ScenarioName != "" {
			subParts = append(subParts, resp.ScenarioName)
		}
	}
	if dbUser := formatInspectSQLDBUser(item.DB, item.User); dbUser != "-" {
		subParts = append(subParts, "库/用户:"+dbUser)
	}
	if item.Metrics != "" {
		subParts = append(subParts, item.Metrics)
	}
	subParts = append(subParts, fmt.Sprintf("长度:%s 字符", inspect.FormatCount(int64(len([]rune(item.SQL))))))
	if item.Truncated {
		subParts = append(subParts, "已达4000字符上限截断")
	}
	subtitle = strings.Join(subParts, " · ")
	return title, subtitle
}

// formatSingleSQLFileContent builds a standalone .sql file with 1-2 lines of standard `--` SQL comments
// recording source & key metrics followed by the exact raw SQL text.
func formatSingleSQLFileContent(resp *protocol.InspectRunResp, item protocol.InspectSQLItem) string {
	var sb strings.Builder
	var line1 []string
	line1 = append(line1, "obx 运维快查完整 SQL")
	if resp != nil {
		if resp.ScenarioName != "" {
			line1 = append(line1, "场景: "+resp.ScenarioName)
		}
		if target := formatInspectTargetLabel(resp); target != "" {
			line1 = append(line1, "目标: "+target)
		}
		if !resp.ExecutedAt.IsZero() {
			line1 = append(line1, "快照: "+formatLocalTime(resp.ExecutedAt, "2006-01-02 15:04:05"))
		}
	}
	sb.WriteString("-- " + strings.Join(line1, " | ") + "\n")

	var line2 []string
	if item.Role != "" {
		line2 = append(line2, "角色: "+item.Role)
	}
	if item.Label != "" {
		line2 = append(line2, "条目: "+item.Label)
	}
	if item.SQLID != "" {
		line2 = append(line2, "SQL_ID: "+item.SQLID)
	}
	if dbUser := formatInspectSQLDBUser(item.DB, item.User); dbUser != "-" {
		line2 = append(line2, "库/用户: "+dbUser)
	}
	if item.Metrics != "" {
		line2 = append(line2, item.Metrics)
	}
	if item.Truncated {
		line2 = append(line2, "[已达4000字符上限截断]")
	}
	if len(line2) > 0 {
		sb.WriteString("-- " + strings.Join(line2, " | ") + "\n")
	}
	sb.WriteString("\n")
	sb.WriteString(strings.TrimRight(item.SQL, "\n"))
	sb.WriteString("\n")
	return sb.String()
}

func saveSingleInspectSQLFile(resp *protocol.InspectRunResp, item protocol.InspectSQLItem, outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(outPath, []byte(formatSingleSQLFileContent(resp, item)), 0o644)
}

func defaultInspectSQLFilename(resp *protocol.InspectRunResp, item protocol.InspectSQLItem, seq int) string {
	var parts []string
	parts = append(parts, "sql")
	if resp != nil && resp.ScenarioKey != "" {
		switch resp.ScenarioKey {
		case "tenant_slow_sql":
			parts = append(parts, "slow")
		case "tenant_active_sessions":
			parts = append(parts, "sess")
		case "tenant_lock_waits":
			parts = append(parts, "lock")
		default:
			parts = append(parts, sanitizeSQLFilenameToken(resp.ScenarioKey))
		}
	}
	labelTok := sanitizeSQLFilenameToken(strings.TrimPrefix(strings.TrimPrefix(item.Label, "#"), "会话 "))
	if labelTok != "" {
		parts = append(parts, labelTok)
	} else {
		parts = append(parts, fmt.Sprintf("%d", seq))
	}
	if idTok := sanitizeSQLFilenameToken(item.SQLID); idTok != "" {
		parts = append(parts, idTok)
	}
	return strings.Join(parts, "_") + ".sql"
}

func sanitizeSQLFilenameToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var sb strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			sb.WriteRune(r)
		case r == ' ' || r == '/' || r == ':' || r == '#':
			sb.WriteByte('_')
		}
	}
	out := strings.Trim(sb.String(), "_")
	for strings.Contains(out, "__") {
		out = strings.ReplaceAll(out, "__", "_")
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

// wrapInspectSQLForSingleView soft-wraps logical SQL lines to fit maxWidth cells for comfortable reading
// without adding extra leading indentation, while preserving intentional blank lines and line breaks.
func wrapInspectSQLForSingleView(sqlText string, maxWidth int) string {
	normalized := strings.ReplaceAll(strings.ReplaceAll(sqlText, "\r\n", "\n"), "\r", "\n")
	if maxWidth <= 0 {
		return normalized
	}
	if maxWidth < 24 {
		maxWidth = 24
	}
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			out = append(out, "")
			continue
		}
		if tui.DisplayWidth(line) <= maxWidth {
			out = append(out, line)
			continue
		}
		out = append(out, wrapInspectDisplayLine(line, maxWidth, ""))
	}
	return strings.Join(out, "\n")
}

func formatInspectSQLDBUser(db, user string) string {
	db = strings.TrimSpace(db)
	user = strings.TrimSpace(user)
	if db == "-" {
		db = ""
	}
	if user == "-" {
		user = ""
	}
	switch {
	case db != "" && user != "":
		return db + "/" + user
	case db != "":
		return db
	case user != "":
		return user
	default:
		return "-"
	}
}

func fallbackInspectDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

package tui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

const (
	ModeAuto  = "auto"
	ModeTUI   = "tui"
	ModeShell = "shell"
)

var configuredUIMode = ModeAuto

// SetUIMode sets the active interactive rendering mode ("auto", "tui", "shell").
func SetUIMode(mode string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeShell:
		configuredUIMode = ModeShell
	case ModeTUI:
		configuredUIMode = ModeTUI
	default:
		configuredUIMode = ModeAuto
	}
}

// EffectiveUIMode resolves the active UI mode considering flags, OBX_UI, and TERM.
func EffectiveUIMode() string {
	if configuredUIMode == ModeShell || configuredUIMode == ModeTUI {
		return configuredUIMode
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("OBX_UI"))) {
	case ModeShell:
		return ModeShell
	case ModeTUI:
		return ModeTUI
	}
	termEnv := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	if termEnv == "" || termEnv == "dumb" {
		return ModeShell
	}
	return ModeTUI
}

// IsShellMode returns true when pure shell numbered menus should be used instead of Bubble Tea.
func IsShellMode() bool {
	return EffectiveUIMode() == ModeShell
}

// Option represents an item in a unified inline TUI / shell selection list or table.
type Option struct {
	ID         string
	Label      string // Display title; selector auto-renders numbering for non-table lists, so callers must not prepend "1. "
	Detail     string
	Columns    []string // optional structured columns for table alignment
	SearchText string
	IsAction   bool // highlights [+ Add / Action] rows
}

var leadingNumPrefixRe = regexp.MustCompile(`^[0-9]+\.\s+`)

func stripLeadingNumberPrefix(label string) string {
	return leadingNumPrefixRe.ReplaceAllString(label, "")
}

// formatNumberedLabel formats 1-based item numbers right-aligned to the width of total.
func formatNumberedLabel(idx, total int, label string) string {
	digits := len(strconv.Itoa(total))
	if digits < 1 {
		digits = 1
	}
	return fmt.Sprintf("%*d. %s", digits, idx+1, stripLeadingNumberPrefix(label))
}

func (o Option) matchText() string {
	var parts []string
	if o.Label != "" {
		parts = append(parts, o.Label)
	}
	if o.Detail != "" {
		parts = append(parts, o.Detail)
	}
	if len(o.Columns) > 0 {
		parts = append(parts, strings.Join(o.Columns, " "))
	}
	if o.SearchText != "" {
		parts = append(parts, o.SearchText)
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func optionMatchesTokens(o Option, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	hay := o.matchText()
	for _, tok := range tokens {
		if !strings.Contains(hay, tok) {
			return false
		}
	}
	return true
}

func filterOptions(opts []Option, query string) []Option {
	q := strings.TrimSpace(strings.ToLower(query))
	if q == "" {
		return opts
	}
	tokens := strings.Fields(q)
	var out []Option
	for _, o := range opts {
		if optionMatchesTokens(o, tokens) {
			out = append(out, o)
		}
	}
	return out
}

// SelectOne renders a 2-column (Label + Detail) inline selector with exact display-width alignment.
func SelectOne(title, subtitle string, opts []Option, searchable bool) (*Option, error) {
	return SelectTableDefault(title, subtitle, nil, opts, searchable, "")
}

// SelectOneDefault renders a 2-column inline selector and pre-positions the cursor on defaultID if present.
func SelectOneDefault(title, subtitle string, opts []Option, searchable bool, defaultID string) (*Option, error) {
	return SelectTableDefault(title, subtitle, nil, opts, searchable, defaultID)
}

// SelectTable renders a multi-column aligned inline table selector (or pure Shell fallback).
// Returns (nil, nil) if the user cancels / goes back via Esc/q/0.
func SelectTable(title, subtitle string, headers []string, opts []Option, searchable bool) (*Option, error) {
	return SelectTableDefault(title, subtitle, headers, opts, searchable, "")
}

// SelectPagedTable bounds long lists in both the TUI and the numbered menu.
func SelectPagedTable(title, subtitle string, headers []string, opts []Option, searchable bool) (*Option, error) {
	if len(opts) == 0 {
		return nil, nil
	}
	if IsShellMode() {
		pageSize := ComputePageSize(TerminalHeight(), 10+strings.Count(subtitle, "\n"), 4, 20)
		return selectTableShellPaged(os.Stdin, os.Stderr, title, subtitle, headers, opts, searchable, "", pageSize)
	}
	return selectTableTUI(title, subtitle, headers, opts, searchable)
}

// SelectTableDefault renders a multi-column aligned inline table selector with optional defaultID pre-selection.
func SelectTableDefault(title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string) (*Option, error) {
	if len(opts) == 0 {
		return nil, nil
	}
	if IsShellMode() {
		return selectTableShellDefault(os.Stdin, os.Stderr, title, subtitle, headers, opts, searchable, defaultID)
	}
	return selectTableTUIDefault(title, subtitle, headers, opts, searchable, defaultID)
}

func computeSelectorLayout(headers []string, opts []Option, maxRowWidth int, withNumPrefix bool) (isTable bool, colWidths []int, labelWidth int) {
	var tableRows [][]string
	for _, o := range opts {
		if !o.IsAction && len(o.Columns) > 0 {
			isTable = true
			tableRows = append(tableRows, o.Columns)
		}
	}
	if isTable {
		colWidths = ComputeColumnWidths(headers, tableRows, maxRowWidth, 2)
		// Compute label width for action rows underneath
		for _, o := range opts {
			if o.IsAction {
				w := DisplayWidth(o.Label)
				if withNumPrefix {
					w += 3
				}
				if w > labelWidth {
					labelWidth = w
				}
			}
		}
		if labelWidth < 20 {
			labelWidth = 20
		}
		return true, colWidths, labelWidth
	}

	// Standard 2-column layout (Label + Detail)
	rows := make([][]string, 0, len(opts))
	hasDetail := false
	for i, o := range opts {
		var lbl string
		if withNumPrefix {
			lbl = formatNumberedLabel(i, len(opts), o.Label)
		} else {
			lbl = stripLeadingNumberPrefix(o.Label)
		}
		if o.Detail != "" {
			hasDetail = true
		}
		rows = append(rows, []string{lbl, o.Detail})
	}
	if !hasDetail {
		colWidths = []int{maxRowWidth}
		return false, colWidths, maxRowWidth
	}
	colWidths = ComputeColumnWidths(nil, rows, maxRowWidth, 3)
	return false, colWidths, colWidths[0]
}

func selectOneShell(in io.Reader, out io.Writer, title, subtitle string, opts []Option, searchable bool) (*Option, error) {
	return selectTableShellDefault(in, out, title, subtitle, nil, opts, searchable, "")
}

func selectTableShell(in io.Reader, out io.Writer, title, subtitle string, headers []string, opts []Option, searchable bool) (*Option, error) {
	return selectTableShellDefault(in, out, title, subtitle, headers, opts, searchable, "")
}

func selectTableShellDefault(in io.Reader, out io.Writer, title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string) (*Option, error) {
	return selectTableShellPaged(in, out, title, subtitle, headers, opts, searchable, defaultID, 0)
}

func selectTableShellPaged(in io.Reader, out io.Writer, title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string, pageSize int) (*Option, error) {
	reader := bufio.NewReader(in)
	query := ""
	page := 0
	termW := TerminalWidth()
	for {
		matches := filterOptions(opts, query)
		start, end, pages := 0, len(matches), 1
		if pageSize > 0 && len(matches) > pageSize {
			pages = (len(matches) + pageSize - 1) / pageSize
			start = page * pageSize
			end = min(start+pageSize, len(matches))
		}
		visible := matches[start:end]
		fmt.Fprintf(out, "\n=== %s ===\n", title)
		if subtitle != "" {
			fmt.Fprintf(out, "%s\n", subtitle)
		}
		if query != "" {
			fmt.Fprintf(out, "当前筛选: %q (输入 / 清空筛选)\n", query)
		}

		maxRowWidth := termW - 8
		if maxRowWidth < 50 {
			maxRowWidth = 50
		}
		isTable, colWidths, actionLblW := computeSelectorLayout(headers, visible, maxRowWidth, false)
		startsWithAction := len(visible) > 0 && visible[0].IsAction
		headerPrinted := !startsWithAction
		if !startsWithAction && isTable && len(headers) > 0 {
			fmt.Fprintf(out, "      %s\n", FormatRow(headers, colWidths, 2))
			fmt.Fprintf(out, "      %s\n", FormatDivider(maxRowWidth))
		}

		if len(visible) == 0 {
			fmt.Fprintln(out, "  (无匹配项)")
		} else {
			prevAction := false
			for i, o := range visible {
				if isTable && !o.IsAction && !headerPrinted && len(headers) > 0 {
					fmt.Fprintf(out, "      %s\n", FormatDivider(maxRowWidth))
					fmt.Fprintf(out, "      %s\n", FormatRow(headers, colWidths, 2))
					fmt.Fprintf(out, "      %s\n", FormatDivider(maxRowWidth))
					headerPrinted = true
				}
				if isTable && o.IsAction && !prevAction && i > 0 {
					fmt.Fprintf(out, "      %s\n", FormatDivider(maxRowWidth))
				}
				prevAction = o.IsAction
				number := start + i + 1
				if isTable && !o.IsAction && len(o.Columns) > 0 {
					fmt.Fprintf(out, "  %2d) %s\n", number, FormatRow(o.Columns, colWidths, 2))
				} else if isTable && o.IsAction {
					if o.Detail != "" {
						fmt.Fprintf(out, "  %2d) %s  %s\n", number, PadRight(o.Label, actionLblW), TruncateWidth(o.Detail, maxRowWidth-actionLblW-2))
					} else {
						fmt.Fprintf(out, "  %2d) %s\n", number, o.Label)
					}
				} else if len(colWidths) >= 2 && o.Detail != "" {
					fmt.Fprintf(out, "  %2d) %s   %s\n", number, PadRight(stripLeadingNumberPrefix(o.Label), colWidths[0]), TruncateWidth(o.Detail, colWidths[1]))
				} else {
					fmt.Fprintf(out, "  %2d) %s\n", number, stripLeadingNumberPrefix(o.Label))
				}
			}
		}
		defaultIdx := -1
		if defaultID != "" {
			for i, o := range visible {
				if o.ID == defaultID {
					defaultIdx = i
					break
				}
			}
		}
		fmt.Fprintln(out, "   0) 返回 / 退出")
		if pages > 1 {
			fmt.Fprintf(out, "第 %d/%d 页 · 显示 %d-%d / 共 %d 项 (n/p 翻页)\n", page+1, pages, start+1, end, len(matches))
		}
		switch {
		case defaultIdx >= 0 && searchable:
			fmt.Fprintf(out, "请输入编号 [默认 %d] (或输入关键字筛选，0/q 返回): ", start+defaultIdx+1)
		case defaultIdx >= 0:
			fmt.Fprintf(out, "请输入编号 [默认 %d] (0/q 返回): ", start+defaultIdx+1)
		case searchable:
			fmt.Fprint(out, "请输入编号 (或输入关键字筛选，0/q 返回): ")
		default:
			fmt.Fprint(out, "请输入编号 (0/q 返回): ")
		}
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return nil, nil
		}
		ans := strings.TrimSpace(line)
		if ans == "" {
			if defaultIdx >= 0 {
				chosen := visible[defaultIdx]
				return &chosen, nil
			}
			return nil, nil
		}
		if ans == "0" || strings.EqualFold(ans, "q") || strings.EqualFold(ans, "quit") || strings.EqualFold(ans, "back") {
			return nil, nil
		}
		if pages > 1 {
			switch strings.ToLower(ans) {
			case "n":
				page = min(page+1, pages-1)
				continue
			case "p":
				page = max(page-1, 0)
				continue
			}
		}
		if idx, convErr := strconv.Atoi(ans); convErr == nil {
			if idx > start && idx <= end {
				chosen := matches[idx-1]
				return &chosen, nil
			}
			fmt.Fprintf(out, "无效编号 %d，请重新输入。\n", idx)
			continue
		}
		if searchable {
			query = strings.TrimPrefix(ans, "/")
			page = 0
			continue
		}
		fmt.Fprintln(out, "请输入有效编号。")
	}
}

type selectorModel struct {
	title             string
	subtitle          string
	multilineSubtitle bool
	headers           []string
	all               []Option
	filtered          []Option
	searchable        bool
	input             textinput.Model
	cursor            int
	offset            int
	width             int
	height            int
	selected          *Option
	cancelled         bool
	quitting          bool
}

func newSelectorModel(title, subtitle string, headers []string, opts []Option, searchable bool) selectorModel {
	return newSelectorModelDefault(title, subtitle, headers, opts, searchable, "")
}

func newSelectorModelDefault(title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string) selectorModel {
	ti := textinput.New()
	ti.Placeholder = "输入关键字实时过滤..."
	// Leave ti.Width = 0 to avoid bubbles v0.20.0 placeholderView slice panic with multi-cell CJK text.
	if searchable {
		ti.Focus()
	}
	m := selectorModel{
		title:      title,
		subtitle:   subtitle,
		headers:    headers,
		all:        opts,
		filtered:   opts,
		searchable: searchable,
		input:      ti,
		width:      TerminalWidth(),
		height:     TerminalHeight(),
	}
	if defaultID != "" {
		for i, o := range m.filtered {
			if o.ID == defaultID {
				m.cursor = i
				m.ensureVisible(m.pageSize())
				break
			}
		}
	}
	return m
}

func (m selectorModel) pageSize() int {
	overhead := 10
	if m.multilineSubtitle {
		overhead += strings.Count(m.subtitle, "\n")
	}
	return ComputePageSize(m.height, overhead, 4, 16)
}

func (m *selectorModel) applyFilter() {
	m.filtered = filterOptions(m.all, m.input.Value())
	if m.cursor >= len(m.filtered) {
		m.cursor = 0
		m.offset = 0
	}
}

func (m *selectorModel) ensureVisible(maxShow int) {
	if maxShow <= 0 {
		maxShow = 1
	}
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+maxShow {
		m.offset = m.cursor - maxShow + 1
	}
	if m.offset < 0 {
		m.offset = 0
	}
}

func (m selectorModel) Init() tea.Cmd {
	if m.searchable {
		return textinput.Blink
	}
	return nil
}

func (m selectorModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	ps := m.pageSize()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
			m.ensureVisible(m.pageSize())
		}
		return m, nil
	case tea.KeyMsg:
		k := msg.String()
		switch k {
		case "ctrl+c", "esc":
			m.cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "q":
			if !m.searchable {
				m.cancelled = true
				m.quitting = true
				return m, tea.Quit
			}
		case "up", "ctrl+p":
			if m.cursor > 0 {
				m.cursor--
				m.ensureVisible(ps)
			}
			return m, nil
		case "down", "ctrl+n":
			if m.cursor+1 < len(m.filtered) {
				m.cursor++
				m.ensureVisible(ps)
			}
			return m, nil
		case "pgup":
			if len(m.filtered) > 0 {
				m.cursor -= ps
				if m.cursor < 0 {
					m.cursor = 0
				}
				m.ensureVisible(ps)
			}
			return m, nil
		case "pgdown":
			if len(m.filtered) > 0 {
				m.cursor += ps
				if m.cursor >= len(m.filtered) {
					m.cursor = len(m.filtered) - 1
				}
				m.ensureVisible(ps)
			}
			return m, nil
		case "k":
			if !m.searchable {
				if m.cursor > 0 {
					m.cursor--
					m.ensureVisible(ps)
				}
				return m, nil
			}
		case "j":
			if !m.searchable {
				if m.cursor+1 < len(m.filtered) {
					m.cursor++
					m.ensureVisible(ps)
				}
				return m, nil
			}
		case "enter":
			if len(m.filtered) > 0 && m.cursor < len(m.filtered) {
				c := m.filtered[m.cursor]
				m.selected = &c
			}
			m.quitting = true
			return m, tea.Quit
		}
		// Quick number keys 1-9 when not in searchable input mode
		if !m.searchable && len(k) == 1 && k[0] >= '1' && k[0] <= '9' {
			idx := int(k[0] - '1')
			if idx < len(m.filtered) {
				c := m.filtered[idx]
				m.selected = &c
				m.quitting = true
				return m, tea.Quit
			}
		}
	}

	if m.searchable {
		prev := m.input.Value()
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		if m.input.Value() != prev {
			m.applyFilter()
		}
		return m, cmd
	}
	return m, nil
}

func (m selectorModel) View() string {
	if m.quitting {
		return ""
	}
	maxShow := m.pageSize()
	termW := m.width
	if termW <= 0 {
		termW = 100
	}
	maxRowW := termW - 4 // leave 2 cols for "> " prefix + 2 cols right margin
	if maxRowW < 48 {
		maxRowW = 48
	}

	headerStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	colHdrStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("250"))
	selStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57"))
	actStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	withNum := !m.searchable
	isTable, colWidths, actionLblW := computeSelectorLayout(m.headers, m.all, maxRowW, withNum)
	div := dimStyle.Render(FormatDivider(termW))

	var sb strings.Builder
	sb.WriteString("\n" + headerStyle.Render(m.title) + "\n")
	if m.subtitle != "" {
		if m.multilineSubtitle {
			for line := range strings.SplitSeq(m.subtitle, "\n") {
				sb.WriteString(dimStyle.Render(TruncateWidth(line, termW-2)) + "\n")
			}
		} else {
			sb.WriteString(dimStyle.Render(TruncateWidth(m.subtitle, termW-2)) + "\n")
		}
	}
	if m.searchable {
		sb.WriteString("搜索: " + m.input.View() + "\n")
	}
	sb.WriteString(div + "\n")

	if len(m.filtered) == 0 {
		if isTable && len(m.headers) > 0 {
			sb.WriteString("  " + colHdrStyle.Render(FormatRow(m.headers, colWidths, 2)) + "\n")
			sb.WriteString(div + "\n")
		}
		sb.WriteString(dimStyle.Render("  (无匹配项)") + "\n")
	} else {
		end := m.offset + maxShow
		if end > len(m.filtered) {
			end = len(m.filtered)
		}
		startsWithAction := m.filtered[m.offset].IsAction
		headerPrinted := !startsWithAction
		if !startsWithAction && isTable && len(m.headers) > 0 {
			sb.WriteString("  " + colHdrStyle.Render(FormatRow(m.headers, colWidths, 2)) + "\n")
			sb.WriteString(div + "\n")
		}
		prevAction := false
		for i := m.offset; i < end; i++ {
			o := m.filtered[i]
			if isTable && !o.IsAction && !headerPrinted && len(m.headers) > 0 {
				sb.WriteString(div + "\n")
				sb.WriteString("  " + colHdrStyle.Render(FormatRow(m.headers, colWidths, 2)) + "\n")
				sb.WriteString(div + "\n")
				headerPrinted = true
			}
			if isTable && o.IsAction && !prevAction && i > m.offset {
				sb.WriteString(div + "\n")
			}
			prevAction = o.IsAction

			if isTable && !o.IsAction && len(o.Columns) > 0 {
				rowText := FormatRow(o.Columns, colWidths, 2)
				if i == m.cursor {
					sb.WriteString(selStyle.Render("> "+rowText) + "\n")
				} else {
					sb.WriteString("  " + rowText + "\n")
				}
				continue
			}

			// 2-column or action row with uniform display-width padding on both selected & unselected states
			lbl := o.Label
			if withNum && !isTable {
				lbl = formatNumberedLabel(i, len(m.filtered), lbl)
			}

			lblW := actionLblW
			gapStr := "  "
			detailMax := maxRowW - lblW - 2
			if !isTable && len(colWidths) >= 2 {
				lblW = colWidths[0]
				gapStr = "   "
				detailMax = colWidths[1]
			}
			paddedLbl := PadRight(lbl, lblW)
			detailTxt := ""
			if o.Detail != "" && detailMax > 4 {
				detailTxt = TruncateWidth(o.Detail, detailMax)
			}

			if i == m.cursor {
				fullLine := "> " + paddedLbl
				if detailTxt != "" {
					fullLine += gapStr + PadRight(detailTxt, detailMax)
				}
				sb.WriteString(selStyle.Render(fullLine) + "\n")
			} else {
				renderedLbl := paddedLbl
				if o.IsAction {
					renderedLbl = actStyle.Render(paddedLbl)
				}
				if detailTxt != "" {
					sb.WriteString("  " + renderedLbl + gapStr + dimStyle.Render(detailTxt) + "\n")
				} else {
					sb.WriteString("  " + renderedLbl + "\n")
				}
			}
		}
		if len(m.filtered) > maxShow {
			sb.WriteString(dimStyle.Render(fmt.Sprintf("  ... 显示 %d-%d / 共 %d 项 (PgUp/PgDn 翻页)", m.offset+1, end, len(m.filtered))) + "\n")
		}
	}

	if m.searchable {
		sb.WriteString("\n" + dimStyle.Render("方向键选择 | 直接输入过滤 | Enter 确认 | Esc 返回") + "\n")
	} else {
		sb.WriteString("\n" + dimStyle.Render("方向键或 1-9 快捷选择 | Enter 确认 | Esc/q 返回") + "\n")
	}
	return sb.String()
}

func selectTableTUI(title, subtitle string, headers []string, opts []Option, searchable bool) (*Option, error) {
	m := newSelectorModel(title, subtitle, headers, opts, searchable)
	m.multilineSubtitle = true
	return runSelector(m)
}

func selectTableTUIDefault(title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string) (*Option, error) {
	return runSelector(newSelectorModelDefault(title, subtitle, headers, opts, searchable, defaultID))
}

func runSelector(m selectorModel) (*Option, error) {
	fm, err := tea.NewProgram(m).Run()
	if err != nil {
		return nil, err
	}
	res := fm.(selectorModel)
	if res.cancelled {
		return nil, nil
	}
	return res.selected, nil
}

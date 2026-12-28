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
)

const (
	ModeAuto  = "auto"
	ModeTUI   = "tui"
	ModeShell = "shell"

	// RefreshActionID is returned as Option.ID when the user triggers manual refresh ('r' / Ctrl+R).
	RefreshActionID = "__tui_refresh__"
)

// SearchMode controls how filtering behaves in selectors.
type SearchMode int

const (
	// SearchOnDemand keeps 1-9 / j/k / g/G / q shortcuts active in browse mode and opens inline filtering on '/'.
	SearchOnDemand SearchMode = iota
	// SearchImmediate focuses the filter input immediately and uses two-stage Esc (clear filter -> return).
	SearchImmediate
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
	ID          string
	Label       string // Display title; selector auto-renders numbering for non-table lists, so callers must not prepend "1. "
	Detail      string
	Columns     []string   // optional structured plain-text columns for table alignment
	ColumnTones []CellTone // optional per-column semantic tones (applied only on unselected rows)
	LabelTone   CellTone   // optional semantic tone for non-table label (applied only on unselected rows)
	SearchText  string
	PreviewFn   func(maxWidth int) string // optional fixed single-line footer preview rendered for the highlighted row in TUI mode
	IsAction    bool                      // highlights [+ / ▶ / ✓] action rows
}

// SelectConfig configures the unified inline TUI / shell selector.
type SelectConfig struct {
	Title              string
	Subtitle           string
	Headers            []string
	Options            []Option
	SearchMode         SearchMode
	DefaultID          string  // Explicit business default: highlighted in TUI and chosen on empty Enter in Shell mode
	CursorID           string  // Last-visited cursor memory: restored in TUI and sets initial page in Shell mode without changing empty-Enter back behavior
	AllowRefresh       bool    // Enables manual refresh via 'r' (browse) / Ctrl+R (search) / 'r' (shell), returning RefreshActionID
	Notice             *Notice // Optional explicit inline flash notice; if nil, automatically consumes SetNextNotice()
	Paged              bool    // Automatically paginates long lists in Shell mode when true
	PreviewPlaceholder string  // Optional muted placeholder shown in the fixed preview line when the highlighted option has no PreviewFn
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

func searchModeFromBool(searchable bool) SearchMode {
	if searchable {
		return SearchImmediate
	}
	return SearchOnDemand
}

// Select renders a unified selector configured by SelectConfig.
// Returns (nil, nil) if the user cancels / goes back via Esc/q/0.
func Select(cfg SelectConfig) (*Option, error) {
	if len(cfg.Options) == 0 {
		return nil, nil
	}
	if cfg.Notice == nil {
		cfg.Notice = ConsumeNotice()
	}
	if IsShellMode() {
		pageSize := 0
		if cfg.Paged {
			overhead := 10 + strings.Count(cfg.Subtitle, "\n") + NoticeLines(cfg.Notice)
			pageSize = ComputePageSize(TerminalHeight(), overhead, 4, 20)
		}
		return selectTableShellConfig(os.Stdin, os.Stderr, cfg, pageSize)
	}
	return runSelector(newSelectorModelConfig(cfg))
}

// SelectOne renders a 2-column (Label + Detail) inline selector with exact display-width alignment.
func SelectOne(title, subtitle string, opts []Option, searchable bool) (*Option, error) {
	return Select(SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
		Paged:      true,
	})
}

// SelectOneDefault renders a 2-column inline selector and pre-positions the cursor on defaultID if present.
func SelectOneDefault(title, subtitle string, opts []Option, searchable bool, defaultID string) (*Option, error) {
	return Select(SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
		DefaultID:  defaultID,
		Paged:      true,
	})
}

// SelectTable renders a multi-column aligned inline table selector (or pure Shell fallback).
// Returns (nil, nil) if the user cancels / goes back via Esc/q/0.
func SelectTable(title, subtitle string, headers []string, opts []Option, searchable bool) (*Option, error) {
	return Select(SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Headers:    headers,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
		Paged:      true,
	})
}

// SelectPagedTable bounds long lists in both the TUI and the numbered menu.
func SelectPagedTable(title, subtitle string, headers []string, opts []Option, searchable bool) (*Option, error) {
	return Select(SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Headers:    headers,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
		Paged:      true,
	})
}

// SelectTableDefault renders a multi-column aligned inline table selector with optional defaultID pre-selection.
func SelectTableDefault(title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string) (*Option, error) {
	return Select(SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Headers:    headers,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
		DefaultID:  defaultID,
		Paged:      true,
	})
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
		// Compute label width for action rows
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
	return selectTableShellConfig(in, out, SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Headers:    headers,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
		DefaultID:  defaultID,
		Paged:      pageSize > 0,
	}, pageSize)
}

func selectTableShellConfig(in io.Reader, out io.Writer, cfg SelectConfig, pageSize int) (*Option, error) {
	reader := bufio.NewReader(in)
	query := ""
	page := 0
	termW := TerminalWidth()
	searchableImmediate := cfg.SearchMode == SearchImmediate

	// Honor CursorID (or DefaultID when CursorID is empty) for initial page placement ONLY.
	// Empty Enter selection strictly honors cfg.DefaultID, never cfg.CursorID.
	if pageSize > 0 {
		focusID := cfg.CursorID
		if focusID == "" {
			focusID = cfg.DefaultID
		}
		if focusID != "" {
			for i, o := range cfg.Options {
				if o.ID == focusID {
					page = i / pageSize
					break
				}
			}
		}
	}

	notice := cfg.Notice
	for {
		matches := filterOptions(cfg.Options, query)
		start, end, pages := 0, len(matches), 1
		if pageSize > 0 && len(matches) > pageSize {
			pages = (len(matches) + pageSize - 1) / pageSize
			if page >= pages {
				page = pages - 1
			}
			if page < 0 {
				page = 0
			}
			start = page * pageSize
			end = min(start+pageSize, len(matches))
		} else {
			page = 0
		}
		visible := matches[start:end]

		if ctxBar := RenderContextBar(termW); ctxBar != "" {
			fmt.Fprintf(out, "\n%s\n=== %s ===\n", ctxBar, cfg.Title)
		} else {
			fmt.Fprintf(out, "\n=== %s ===\n", cfg.Title)
		}
		if cfg.Subtitle != "" {
			fmt.Fprintf(out, "%s\n", cfg.Subtitle)
		}
		if notice != nil {
			PrintNotice(out, *notice)
			notice = nil
		}
		if query != "" {
			fmt.Fprintf(out, "当前筛选: %q (输入 / 清空筛选)\n", query)
		}

		maxRowWidth := termW - 8
		if maxRowWidth < 50 {
			maxRowWidth = 50
		}
		isTable, colWidths, actionLblW := computeSelectorLayout(cfg.Headers, visible, maxRowWidth, false)
		shellTableDiv := FormatFitDivider(ColumnsTotalWidth(colWidths, 2), maxRowWidth+2)
		startsWithAction := len(visible) > 0 && visible[0].IsAction
		headerPrinted := !startsWithAction
		if !startsWithAction && isTable && len(cfg.Headers) > 0 {
			fmt.Fprintf(out, "      %s\n", FormatRow(cfg.Headers, colWidths, 2))
			fmt.Fprintf(out, "      %s\n", shellTableDiv)
		}

		if len(visible) == 0 {
			fmt.Fprintln(out, "  (无匹配项)")
		} else {
			prevAction := false
			for i, o := range visible {
				if isTable && !o.IsAction && !headerPrinted && len(cfg.Headers) > 0 {
					fmt.Fprintf(out, "      %s\n", shellTableDiv)
					fmt.Fprintf(out, "      %s\n", FormatRow(cfg.Headers, colWidths, 2))
					fmt.Fprintf(out, "      %s\n", shellTableDiv)
					headerPrinted = true
				}
				if isTable && o.IsAction && !prevAction && i > 0 {
					fmt.Fprintf(out, "      %s\n", shellTableDiv)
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

		// Business default lookup (strictly from cfg.DefaultID, never cfg.CursorID).
		defaultIdx := -1
		if cfg.DefaultID != "" {
			for i, o := range visible {
				if o.ID == cfg.DefaultID {
					defaultIdx = i
					break
				}
			}
		}
		fmt.Fprintln(out, "   0) 返回 / 退出")
		if pages > 1 {
			fmt.Fprintf(out, "第 %d/%d 页 · 显示 %d-%d / 共 %d 项 (n/p 翻页)\n", page+1, pages, start+1, end, len(matches))
		}

		var hintParts []string
		if searchableImmediate {
			hintParts = append(hintParts, "关键字筛选")
		} else {
			hintParts = append(hintParts, "/词筛选")
		}
		if cfg.AllowRefresh {
			hintParts = append(hintParts, "r 刷新")
		}
		hintParts = append(hintParts, "0/q 返回")
		if defaultIdx >= 0 {
			fmt.Fprintf(out, "请输入编号 [默认 %d] (%s): ", start+defaultIdx+1, strings.Join(hintParts, "，"))
		} else {
			fmt.Fprintf(out, "请输入编号 (%s): ", strings.Join(hintParts, "，"))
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
		// Check explicit refresh BEFORE text filter fallback so 'r' never falls into search!
		if cfg.AllowRefresh && strings.EqualFold(ans, "r") {
			return &Option{ID: RefreshActionID}, nil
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
		if strings.HasPrefix(ans, "/") {
			query = strings.TrimSpace(strings.TrimPrefix(ans, "/"))
			page = 0
			continue
		}
		if searchableImmediate {
			query = ans
			page = 0
			continue
		}
		fmt.Fprintln(out, "请输入有效编号。")
	}
}

type selectorModel struct {
	title        string
	subtitle     string
	headers      []string
	all          []Option
	filtered     []Option
	searchMode   SearchMode
	searching    bool
	allowRefresh       bool
	notice             *Notice
	hasPreview         bool
	previewPlaceholder string
	input              textinput.Model
	cursor       int
	offset       int
	width        int
	height       int
	selected     *Option
	cancelled    bool
	quitting     bool
}

func newSelectorModel(title, subtitle string, headers []string, opts []Option, searchable bool) selectorModel {
	return newSelectorModelConfig(SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Headers:    headers,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
	})
}

func newSelectorModelDefault(title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string) selectorModel {
	return newSelectorModelConfig(SelectConfig{
		Title:      title,
		Subtitle:   subtitle,
		Headers:    headers,
		Options:    opts,
		SearchMode: searchModeFromBool(searchable),
		DefaultID:  defaultID,
	})
}

func newSelectorModelConfig(cfg SelectConfig) selectorModel {
	ti := textinput.New()
	ti.Placeholder = "输入关键字实时过滤（空格多词）..."
	// Leave ti.Width = 0 to avoid bubbles v0.20.0 placeholderView slice panic with multi-cell CJK text.
	searching := cfg.SearchMode == SearchImmediate
	if searching {
		ti.Focus()
	}
	hasPreview := cfg.PreviewPlaceholder != ""
	if !hasPreview {
		for _, o := range cfg.Options {
			if o.PreviewFn != nil {
				hasPreview = true
				break
			}
		}
	}
	m := selectorModel{
		title:              cfg.Title,
		subtitle:           cfg.Subtitle,
		headers:            cfg.Headers,
		all:                cfg.Options,
		filtered:           cfg.Options,
		searchMode:         cfg.SearchMode,
		searching:          searching,
		allowRefresh:       cfg.AllowRefresh,
		notice:             cfg.Notice,
		hasPreview:         hasPreview,
		previewPlaceholder: cfg.PreviewPlaceholder,
		input:              ti,
		width:              TerminalWidth(),
		height:             TerminalHeight(),
	}
	focusID := cfg.CursorID
	if focusID == "" {
		focusID = cfg.DefaultID
	}
	if focusID != "" {
		for i, o := range m.filtered {
			if o.ID == focusID {
				m.cursor = i
				m.ensureVisible(m.pageSize())
				break
			}
		}
	}
	return m
}

func (m selectorModel) pageSize() int {
	overhead := 9
	if RenderContextBar(m.width) != "" {
		overhead++
	}
	if m.subtitle != "" {
		overhead += strings.Count(m.subtitle, "\n") + 1
	}
	if m.notice != nil {
		overhead += NoticeLines(m.notice)
	}
	if m.searching || m.input.Value() != "" {
		overhead++
	}
	if m.hasPreview {
		overhead += 2
	}
	return ComputePageSize(m.height, overhead, 4, 16)
}

func (m *selectorModel) applyFilter() {
	m.filtered = filterOptions(m.all, m.input.Value())
	if m.cursor >= len(m.filtered) {
		m.cursor = 0
		m.offset = 0
	}
	m.ensureVisible(m.pageSize())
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
	if m.searching {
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
		case "ctrl+c":
			m.cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "esc":
			if m.searching {
				if m.searchMode == SearchOnDemand {
					m.input.SetValue("")
					m.input.Blur()
					m.searching = false
					m.applyFilter()
					return m, nil
				}
				// SearchImmediate: two-stage Esc (clear non-empty query first, cancel on second Esc).
				if m.input.Value() != "" {
					m.input.SetValue("")
					m.applyFilter()
					return m, nil
				}
			}
			m.cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "ctrl+u":
			if m.searching {
				m.input.SetValue("")
				m.applyFilter()
				return m, nil
			}
		case "ctrl+r":
			if m.allowRefresh {
				m.selected = &Option{ID: RefreshActionID}
				m.quitting = true
				return m, tea.Quit
			}
		case "q":
			if !m.searching {
				m.cancelled = true
				m.quitting = true
				return m, tea.Quit
			}
		case "/":
			if !m.searching {
				m.searching = true
				m.input.Focus()
				return m, textinput.Blink
			}
		case "r":
			if !m.searching && m.allowRefresh {
				m.selected = &Option{ID: RefreshActionID}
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
		case "home":
			if len(m.filtered) > 0 {
				m.cursor = 0
				m.ensureVisible(ps)
			}
			return m, nil
		case "end":
			if len(m.filtered) > 0 {
				m.cursor = len(m.filtered) - 1
				m.ensureVisible(ps)
			}
			return m, nil
		case "g":
			if !m.searching && len(m.filtered) > 0 {
				m.cursor = 0
				m.ensureVisible(ps)
				return m, nil
			}
		case "G":
			if !m.searching && len(m.filtered) > 0 {
				m.cursor = len(m.filtered) - 1
				m.ensureVisible(ps)
				return m, nil
			}
		case "k":
			if !m.searching {
				if m.cursor > 0 {
					m.cursor--
					m.ensureVisible(ps)
				}
				return m, nil
			}
		case "j":
			if !m.searching {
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
		// Quick number keys 1-9 when in browse mode
		if !m.searching && len(k) == 1 && k[0] >= '1' && k[0] <= '9' {
			idx := int(k[0] - '1')
			if idx < len(m.filtered) {
				c := m.filtered[idx]
				m.selected = &c
				m.quitting = true
				return m, tea.Quit
			}
		}
	}

	if m.searching {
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

	th := currentTheme()
	withNum := !m.searching
	isTable, colWidths, actionLblW := computeSelectorLayout(m.headers, m.all, maxRowW, withNum)
	contentW := selectorContentWidth(isTable, colWidths, actionLblW, m.all, maxRowW)
	div := th.dim.Render(FormatFitDivider(contentW, termW))

	var sb strings.Builder
	if ctxBar := RenderContextBar(termW); ctxBar != "" {
		sb.WriteString("\n" + ctxBar + "\n")
	} else {
		sb.WriteString("\n")
	}
	sb.WriteString(th.title.Render(TruncateWidth(m.title, termW-2)) + "\n")
	if m.subtitle != "" {
		for line := range strings.SplitSeq(m.subtitle, "\n") {
			sb.WriteString(th.dim.Render(TruncateWidth(line, termW-2)) + "\n")
		}
	}
	if m.notice != nil {
		sb.WriteString(FormatNotice(*m.notice, termW-2) + "\n")
	}
	if m.searching {
		sb.WriteString("搜索: " + m.input.View() + "\n")
	}
	sb.WriteString(div + "\n")

	if len(m.filtered) == 0 {
		if isTable && len(m.headers) > 0 {
			sb.WriteString("  " + th.colHeader.Render(FormatRow(m.headers, colWidths, 2)) + "\n")
			sb.WriteString(div + "\n")
		}
		if m.input.Value() != "" {
			sb.WriteString(th.dim.Render("  (无匹配项，按 Esc 清空筛选)") + "\n")
		} else {
			sb.WriteString(th.dim.Render("  (无匹配项)") + "\n")
		}
	} else {
		end := m.offset + maxShow
		if end > len(m.filtered) {
			end = len(m.filtered)
		}
		startsWithAction := m.filtered[m.offset].IsAction
		headerPrinted := !startsWithAction
		if !startsWithAction && isTable && len(m.headers) > 0 {
			sb.WriteString("  " + th.colHeader.Render(FormatRow(m.headers, colWidths, 2)) + "\n")
			sb.WriteString(div + "\n")
		}
		prevAction := false
		for i := m.offset; i < end; i++ {
			o := m.filtered[i]
			if isTable && !o.IsAction && !headerPrinted && len(m.headers) > 0 {
				sb.WriteString(div + "\n")
				sb.WriteString("  " + th.colHeader.Render(FormatRow(m.headers, colWidths, 2)) + "\n")
				sb.WriteString(div + "\n")
				headerPrinted = true
			}
			if isTable && o.IsAction && !prevAction && i > m.offset {
				sb.WriteString(div + "\n")
			}
			prevAction = o.IsAction

			if isTable && !o.IsAction && len(o.Columns) > 0 {
				if i == m.cursor {
					// Selected row ALWAYS uses plain unstyled text before wrapping with selected background.
					rowText := FormatRow(o.Columns, colWidths, 2)
					sb.WriteString(th.selected.Render("> "+rowText) + "\n")
				} else {
					rowText := FormatRowStyled(o.Columns, o.ColumnTones, colWidths, 2, ColorsEnabled())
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
				sb.WriteString(th.selected.Render(fullLine) + "\n")
			} else {
				renderedLbl := paddedLbl
				if o.IsAction {
					renderedLbl = th.action.Render(paddedLbl)
				} else if o.LabelTone != ToneDefault {
					renderedLbl = RenderTone(o.LabelTone, paddedLbl)
				}
				if detailTxt != "" {
					sb.WriteString("  " + renderedLbl + gapStr + th.dim.Render(detailTxt) + "\n")
				} else {
					sb.WriteString("  " + renderedLbl + "\n")
				}
			}
		}
		if len(m.filtered) > maxShow {
			pageInfo := fmt.Sprintf("  显示 %d-%d / 共 %d 项 (PgUp/PgDn 翻页)", m.offset+1, end, len(m.filtered))
			sb.WriteString(th.dim.Render(TruncateWidth(pageInfo, termW-2)) + "\n")
		} else if m.searching && m.input.Value() != "" && len(m.filtered) == 1 {
			sb.WriteString(RenderTone(ToneSuccess, TruncateWidth("  仅 1 项匹配，按 Enter 直达", termW-2)) + "\n")
		}
	}

	if m.hasPreview {
		sb.WriteString(div + "\n")
		previewMaxW := termW - 4
		if previewMaxW < 16 {
			previewMaxW = 16
		}
		if len(m.filtered) > 0 && m.cursor >= 0 && m.cursor < len(m.filtered) && m.filtered[m.cursor].PreviewFn != nil {
			previewText := m.filtered[m.cursor].PreviewFn(previewMaxW)
			sb.WriteString("  " + renderPreviewLine(previewText, false, previewMaxW, th) + "\n")
		} else {
			placeholder := m.previewPlaceholder
			if placeholder == "" {
				placeholder = "当前账号: -"
			}
			sb.WriteString("  " + renderPreviewLine(placeholder, true, previewMaxW, th) + "\n")
		}
	}

	var footerParts []string
	if m.searching {
		footerParts = append(footerParts, "↑/↓ 选择", "直接输入过滤", "Enter 确认")
		if m.allowRefresh {
			footerParts = append(footerParts, "Ctrl+R 刷新")
		}
		if m.searchMode == SearchOnDemand {
			footerParts = append(footerParts, "Esc 退出搜索")
		} else if m.input.Value() != "" {
			footerParts = append(footerParts, "Esc 清空筛选")
		} else {
			footerParts = append(footerParts, "Esc 返回")
		}
	} else {
		footerParts = append(footerParts, "方向键或 1-9 快捷选择", "/ 搜索", "Enter 确认")
		if m.allowRefresh {
			footerParts = append(footerParts, "r 刷新")
		}
		footerParts = append(footerParts, "Esc/q 返回")
	}
	sb.WriteString("\n" + th.dim.Render(TruncateWidth(strings.Join(footerParts, " | "), termW-2)) + "\n")
	return sb.String()
}

func selectTableTUI(title, subtitle string, headers []string, opts []Option, searchable bool) (*Option, error) {
	return runSelector(newSelectorModel(title, subtitle, headers, opts, searchable))
}

func selectTableTUIDefault(title, subtitle string, headers []string, opts []Option, searchable bool, defaultID string) (*Option, error) {
	return runSelector(newSelectorModelDefault(title, subtitle, headers, opts, searchable, defaultID))
}

func selectorContentWidth(isTable bool, colWidths []int, actionLblW int, opts []Option, maxRowW int) int {
	w := 0
	if isTable {
		w = 2 + ColumnsTotalWidth(colWidths, 2)
		for _, o := range opts {
			if !o.IsAction {
				continue
			}
			aw := 2 + actionLblW
			if o.Detail != "" {
				aw += 2 + DisplayWidth(o.Detail)
			}
			if aw > w {
				w = aw
			}
		}
	} else if len(colWidths) >= 2 {
		w = 2 + ColumnsTotalWidth(colWidths, 3)
	} else {
		for _, o := range opts {
			if lw := 6 + DisplayWidth(stripLeadingNumberPrefix(o.Label)); lw > w {
				w = lw
			}
		}
	}
	if limit := maxRowW + 2; w > limit {
		w = limit
	}
	return w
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

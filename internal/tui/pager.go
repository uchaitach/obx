package tui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/term"
)

// DetailAction defines an extra single-key action available in ShowDetailWithActions / ShowDetailView.
type DetailAction struct {
	Key   string // single lowercase key e.g. "r", "e", "s"
	ID    string // returned action ID when triggered
	Label string // footer hint text e.g. "刷新重跑"
}

// DetailRenderFunc dynamically renders subtitle and body for the active terminal content width (in cells).
// Returning an empty subtitle preserves the static fallback subtitle.
type DetailRenderFunc func(contentWidth int) (subtitle string, body string)

// DetailViewConfig configures an interactive detail viewer with optional width-aware dynamic re-rendering
// and an untruncated full-width fallback body for 'p' (print-to-terminal) and non-TTY output.
type DetailViewConfig struct {
	Title     string
	Subtitle  string
	Body      string
	Render    DetailRenderFunc
	Actions   []DetailAction
	Notice    *Notice // Optional explicit inline flash notice; if nil, automatically consumes SetNextNotice() in interactive mode
	HidePrint bool    // Hides the built-in 'p' print-to-terminal shortcut (e.g. single-SQL viewer with copy/save actions)
}

type detailModel struct {
	title         string
	baseSubtitle  string
	subtitle      string
	fullBody      string
	renderFn      DetailRenderFunc
	renderedWidth int
	rawLines      []string
	wrapped       bool
	xOffset       int
	yOffset       int
	width         int
	height        int
	searching     bool
	searchInput   textinput.Model
	query         string
	matches       []int // line indices in active display lines
	matchPos      int
	actions       []DetailAction
	notice        *Notice
	hidePrint     bool
	triggeredID   string
	printOnExit   bool
	quitting      bool
}

func newDetailModel(title, subtitle, body string) detailModel {
	return newDetailModelConfig(DetailViewConfig{
		Title:    title,
		Subtitle: subtitle,
		Body:     body,
	})
}

func newDetailModelWithActions(title, subtitle, body string, actions []DetailAction) detailModel {
	return newDetailModelConfig(DetailViewConfig{
		Title:    title,
		Subtitle: subtitle,
		Body:     body,
		Actions:  actions,
	})
}

func splitDetailBodyLines(body string) []string {
	normalized := strings.ReplaceAll(body, "\r\n", "\n")
	rawLines := strings.Split(strings.TrimRight(normalized, "\n"), "\n")
	if len(rawLines) == 1 && rawLines[0] == "" {
		return []string{"(无内容)"}
	}
	return rawLines
}

func newDetailModelConfig(cfg DetailViewConfig) detailModel {
	ti := textinput.New()
	ti.Placeholder = "输入关键字页内搜索..."
	// Keep ti.Width = 0 for bubbles v0.20.0 CJK safety.
	m := detailModel{
		title:        cfg.Title,
		baseSubtitle: cfg.Subtitle,
		subtitle:     cfg.Subtitle,
		fullBody:     cfg.Body,
		renderFn:     cfg.Render,
		rawLines:     splitDetailBodyLines(cfg.Body),
		width:        TerminalWidth(),
		height:       TerminalHeight(),
		searchInput:  ti,
		actions:      cfg.Actions,
		notice:       cfg.Notice,
		hidePrint:    cfg.HidePrint,
	}
	if m.renderFn != nil {
		m.refreshRenderedContent()
	}
	return m
}

func (m *detailModel) refreshRenderedContent() {
	if m.renderFn == nil {
		return
	}
	cw := m.contentWidth()
	if m.renderedWidth == cw && len(m.rawLines) > 0 {
		return
	}
	sub, body := m.renderFn(cw)
	if sub != "" {
		m.subtitle = sub
	} else {
		m.subtitle = m.baseSubtitle
	}
	m.rawLines = splitDetailBodyLines(body)
	m.renderedWidth = cw
	if m.query != "" {
		m.recomputeMatches()
	}
}

func (m detailModel) effectiveTermWidth() int {
	if m.width <= 0 {
		return 100
	}
	return m.width
}

func (m detailModel) contentWidth() int {
	w := m.effectiveTermWidth() - 4
	if w < 32 {
		w = 32
	}
	return w
}

func wrapDetailTokens(text string, sep string, maxWidth int, contIndent string) []string {
	if maxWidth <= 0 || DisplayWidth(text) <= maxWidth {
		return []string{text}
	}
	parts := strings.Split(text, sep)
	if len(parts) <= 1 {
		return wrapLineByWidth(text, maxWidth)
	}
	var out []string
	cur := ""
	sepW := DisplayWidth(sep)
	for i, part := range parts {
		if i == 0 {
			if DisplayWidth(part) > maxWidth {
				wrapped := wrapLineByWidth(part, maxWidth)
				out = append(out, wrapped[:len(wrapped)-1]...)
				cur = wrapped[len(wrapped)-1]
			} else {
				cur = part
			}
			continue
		}
		pw := DisplayWidth(part)
		if cur != "" && DisplayWidth(cur)+sepW+pw <= maxWidth {
			cur += sep + part
			continue
		}
		if cur != "" {
			out = append(out, cur)
		}
		line := contIndent + part
		if DisplayWidth(line) > maxWidth {
			wrapped := wrapLineByWidth(line, maxWidth)
			out = append(out, wrapped[:len(wrapped)-1]...)
			cur = wrapped[len(wrapped)-1]
		} else {
			cur = line
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

func (m detailModel) subtitleLines(maxWidth int) []string {
	if m.subtitle == "" {
		return nil
	}
	if maxWidth < 20 {
		maxWidth = 20
	}
	var out []string
	for line := range strings.SplitSeq(m.subtitle, "\n") {
		switch {
		case DisplayWidth(line) <= maxWidth:
			out = append(out, line)
		case strings.Contains(line, " · "):
			contIndent := ""
			if strings.HasPrefix(line, "当前条件: ") && maxWidth > 24 {
				contIndent = "  "
			}
			out = append(out, wrapDetailTokens(line, " · ", maxWidth, contIndent)...)
		case strings.Contains(line, " | "):
			out = append(out, wrapDetailTokens(line, " | ", maxWidth, "")...)
		default:
			out = append(out, wrapLineByWidth(line, maxWidth)...)
		}
	}
	return out
}

func (m detailModel) footerLines(maxWidth int, canHScroll bool) []string {
	if maxWidth < 24 {
		maxWidth = 24
	}
	var navParts []string
	if canHScroll {
		navParts = []string{"↑/↓ 滚动", "←/→ 横移", "H/L 半屏", "0/$ 首尾", "w 换行", "/ 搜索"}
		if !m.hidePrint {
			navParts = append(navParts, "p 打印复制")
		}
		navParts = append(navParts, "q/Esc 返回")
	} else {
		navParts = []string{"↑/↓ 滚动", "←/→ 横移", "w 换行", "/ 搜索"}
		if !m.hidePrint {
			navParts = append(navParts, "p 打印到终端复制")
		}
		navParts = append(navParts, "q/Esc 返回")
	}
	var actParts []string
	for _, act := range m.actions {
		if act.Key != "" && act.Label != "" {
			actParts = append(actParts, act.Key+" "+act.Label)
		}
	}

	if len(actParts) == 0 {
		return wrapDetailTokens(strings.Join(navParts, " | "), " | ", maxWidth, "")
	}
	combined := append(append([]string(nil), actParts...), navParts...)
	single := strings.Join(combined, " | ")
	if DisplayWidth(single) <= maxWidth {
		return []string{single}
	}
	var out []string
	out = append(out, wrapDetailTokens(strings.Join(actParts, " | "), " | ", maxWidth, "")...)
	out = append(out, wrapDetailTokens(strings.Join(navParts, " | "), " | ", maxWidth, "")...)
	return out
}

func (m detailModel) pageSize() int {
	termW := m.effectiveTermWidth()
	cw := m.contentWidth()
	canHScroll := !m.wrapped && m.maxLineWidth() > cw
	// Base chrome: leading blank(1) + title(1) + top/bottom dividers(2) + status(1) + safety buffer(1) = 6
	overhead := 6
	if RenderContextBar(termW) != "" {
		overhead++
	}
	overhead += len(m.subtitleLines(termW - 2))
	if m.notice != nil {
		if rendered := FormatNotice(*m.notice, termW-2); rendered != "" {
			overhead += strings.Count(rendered, "\n") + 1
		}
	}
	if m.searching || m.query != "" {
		overhead++
	}
	overhead += len(m.footerLines(termW-2, canHScroll))
	return ComputePageSize(m.height, overhead, 5, 0)
}

func (m detailModel) displayLines() []string {
	if !m.wrapped {
		return m.rawLines
	}
	w := m.contentWidth()
	var out []string
	for _, line := range m.rawLines {
		out = append(out, wrapLineByWidth(line, w)...)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

func wrapLineByWidth(line string, maxWidth int) []string {
	if maxWidth <= 0 || DisplayWidth(line) <= maxWidth {
		return []string{line}
	}
	var out []string
	var cur strings.Builder
	curW := 0
	for _, r := range line {
		rw := runeDisplayWidth(r)
		if curW+rw > maxWidth && curW > 0 {
			out = append(out, cur.String())
			cur.Reset()
			curW = 0
		}
		cur.WriteRune(r)
		curW += rw
	}
	if cur.Len() > 0 || len(out) == 0 {
		out = append(out, cur.String())
	}
	return out
}

// sliceLineByDisplayWidth slices a plain line starting at cell offset startCol up to maxWidth cells.
func sliceLineByDisplayWidth(line string, startCol, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if startCol < 0 {
		startCol = 0
	}
	col := 0
	var sb strings.Builder
	outW := 0
	for _, r := range line {
		rw := runeDisplayWidth(r)
		if col+rw <= startCol {
			col += rw
			continue
		}
		if col < startCol {
			// Wide rune straddling startCol: emit a leading space to keep columns aligned.
			if outW+1 <= maxWidth {
				sb.WriteByte(' ')
				outW++
			}
			col += rw
			continue
		}
		if outW+rw > maxWidth {
			break
		}
		sb.WriteRune(r)
		outW += rw
		col += rw
	}
	return sb.String()
}

func (m *detailModel) recomputeMatches() {
	m.matches = m.matches[:0]
	m.matchPos = 0
	q := strings.ToLower(strings.TrimSpace(m.query))
	if q == "" {
		return
	}
	lines := m.displayLines()
	for i, line := range lines {
		if strings.Contains(strings.ToLower(StripANSI(line)), q) {
			m.matches = append(m.matches, i)
		}
	}
	if len(m.matches) > 0 {
		m.yOffset = m.matches[0]
		m.clampScroll()
	}
}

func (m *detailModel) clampScroll() {
	lines := m.displayLines()
	ps := m.pageSize()
	maxY := len(lines) - ps
	if maxY < 0 {
		maxY = 0
	}
	if m.yOffset > maxY {
		m.yOffset = maxY
	}
	if m.yOffset < 0 {
		m.yOffset = 0
	}
	if m.wrapped || m.xOffset < 0 {
		m.xOffset = 0
	} else {
		maxOff := m.maxLineWidth() - m.contentWidth()
		if maxOff < 0 {
			maxOff = 0
		}
		if m.xOffset > maxOff {
			m.xOffset = maxOff
		}
	}
}

func (m detailModel) maxLineWidth() int {
	maxW := 0
	for _, l := range m.rawLines {
		if w := DisplayWidth(StripANSI(l)); w > maxW {
			maxW = w
		}
	}
	return maxW
}

func (m detailModel) Init() tea.Cmd { return nil }

func (m detailModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.renderFn != nil {
		m.refreshRenderedContent()
	}
	ps := m.pageSize()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		if m.renderFn != nil {
			m.refreshRenderedContent()
		}
		m.clampScroll()
		return m, nil
	case tea.KeyMsg:
		k := msg.String()
		if m.searching {
			switch k {
			case "ctrl+c":
				m.quitting = true
				return m, tea.Quit
			case "esc":
				m.searching = false
				m.searchInput.Blur()
				m.searchInput.SetValue("")
				m.query = ""
				m.matches = nil
				return m, nil
			case "enter":
				m.query = strings.TrimSpace(m.searchInput.Value())
				m.searching = false
				m.searchInput.Blur()
				m.recomputeMatches()
				return m, nil
			}
			var cmd tea.Cmd
			m.searchInput, cmd = m.searchInput.Update(msg)
			return m, cmd
		}

		// Honor caller-registered single-key actions before fallback nav aliases (e.g. 'f' filter vs page-down),
		// while keeping core exit/search keys ('ctrl+c', 'esc', '/') always intact.
		if k != "ctrl+c" && k != "esc" && k != "/" {
			for _, act := range m.actions {
				if act.Key != "" && k == act.Key {
					m.triggeredID = act.ID
					m.quitting = true
					return m, tea.Quit
				}
			}
		}

		switch k {
		case "ctrl+c", "q":
			m.quitting = true
			return m, tea.Quit
		case "esc":
			if m.query != "" {
				m.query = ""
				m.matches = nil
				return m, nil
			}
			m.quitting = true
			return m, tea.Quit
		case "p":
			if !m.hidePrint {
				m.printOnExit = true
				m.quitting = true
				return m, tea.Quit
			}
			return m, nil
		case "/":
			m.searching = true
			m.searchInput.SetValue(m.query)
			m.searchInput.CursorEnd()
			m.searchInput.Focus()
			return m, textinput.Blink
		case "w":
			m.wrapped = !m.wrapped
			m.xOffset = 0
			m.recomputeMatches()
			m.clampScroll()
			return m, nil
		case "up", "k":
			m.yOffset--
			m.clampScroll()
			return m, nil
		case "down", "j":
			m.yOffset++
			m.clampScroll()
			return m, nil
		case "pgup", "b":
			m.yOffset -= ps
			m.clampScroll()
			return m, nil
		case "pgdown", "f", " ":
			m.yOffset += ps
			m.clampScroll()
			return m, nil
		case "g", "home":
			m.yOffset = 0
			m.clampScroll()
			return m, nil
		case "G", "end":
			m.yOffset = len(m.displayLines())
			m.clampScroll()
			return m, nil
		case "left", "h":
			if !m.wrapped {
				m.xOffset -= 8
				if m.xOffset < 0 {
					m.xOffset = 0
				}
			}
			return m, nil
		case "right", "l":
			if !m.wrapped {
				maxOff := m.maxLineWidth() - m.contentWidth()
				if maxOff < 0 {
					maxOff = 0
				}
				m.xOffset += 8
				if m.xOffset > maxOff {
					m.xOffset = maxOff
				}
			}
			return m, nil
		case "H", "shift+left":
			if !m.wrapped {
				step := m.contentWidth() / 2
				if step < 16 {
					step = 16
				}
				m.xOffset -= step
				if m.xOffset < 0 {
					m.xOffset = 0
				}
			}
			return m, nil
		case "L", "shift+right":
			if !m.wrapped {
				maxOff := m.maxLineWidth() - m.contentWidth()
				if maxOff < 0 {
					maxOff = 0
				}
				step := m.contentWidth() / 2
				if step < 16 {
					step = 16
				}
				m.xOffset += step
				if m.xOffset > maxOff {
					m.xOffset = maxOff
				}
			}
			return m, nil
		case "0":
			m.xOffset = 0
			return m, nil
		case "$":
			if !m.wrapped {
				maxOff := m.maxLineWidth() - m.contentWidth()
				if maxOff < 0 {
					maxOff = 0
				}
				m.xOffset = maxOff
			}
			return m, nil
		case "n":
			if len(m.matches) > 0 {
				m.matchPos = (m.matchPos + 1) % len(m.matches)
				m.yOffset = m.matches[m.matchPos]
				m.clampScroll()
			}
			return m, nil
		case "N":
			if len(m.matches) > 0 {
				m.matchPos = (m.matchPos - 1 + len(m.matches)) % len(m.matches)
				m.yOffset = m.matches[m.matchPos]
				m.clampScroll()
			}
			return m, nil
		}
	}
	return m, nil
}

func (m detailModel) View() string {
	if m.quitting {
		return ""
	}
	if m.renderFn != nil {
		m.refreshRenderedContent()
		m.clampScroll()
	}
	termW := m.effectiveTermWidth()
	th := currentTheme()
	div := th.dim.Render(FormatFullDivider(termW))
	lines := m.displayLines()
	ps := m.pageSize()
	cw := m.contentWidth()
	maxW := m.maxLineWidth()
	canHScroll := !m.wrapped && maxW > cw

	matchSet := make(map[int]bool, len(m.matches))
	for _, idx := range m.matches {
		matchSet[idx] = true
	}

	var sb strings.Builder
	if ctxBar := RenderContextBar(termW); ctxBar != "" {
		sb.WriteString("\n" + ctxBar + "\n")
	} else {
		sb.WriteString("\n")
	}
	sb.WriteString(th.title.Render(TruncateWidth(m.title, termW-2)) + "\n")
	for _, line := range m.subtitleLines(termW - 2) {
		sb.WriteString(th.dim.Render(line) + "\n")
	}
	if m.notice != nil {
		if rendered := FormatNotice(*m.notice, termW-2); rendered != "" {
			sb.WriteString(rendered + "\n")
		}
	}
	if m.searching {
		sb.WriteString("搜索: " + m.searchInput.View() + "\n")
	} else if m.query != "" {
		searchSummary := fmt.Sprintf("搜索: %q (命中 %d 行 · n/N 跳转 · Esc 清除)", m.query, len(m.matches))
		sb.WriteString(th.dim.Render(TruncateWidth(searchSummary, termW-2)) + "\n")
	}
	sb.WriteString(div + "\n")

	end := m.yOffset + ps
	if end > len(lines) {
		end = len(lines)
	}
	for i := m.yOffset; i < end; i++ {
		raw := lines[i]
		if m.wrapped {
			if matchSet[i] {
				sb.WriteString(th.badge.Render("▸ ") + raw + "\n")
			} else {
				sb.WriteString("  " + raw + "\n")
			}
			continue
		}

		plain := StripANSI(raw)
		lineW := DisplayWidth(plain)
		hasLeft := m.xOffset > 0 && lineW > 0
		hasRight := lineW > m.xOffset+cw

		prefix := "  "
		switch {
		case matchSet[i] && hasLeft:
			prefix = th.badge.Render("«▸")
		case matchSet[i]:
			prefix = th.badge.Render("▸ ")
		case hasLeft:
			prefix = th.warn.Render("« ")
		}

		var visible string
		if m.xOffset == 0 && !hasRight {
			visible = raw
		} else if hasRight {
			innerW := cw - 1
			if innerW < 8 {
				innerW = 8
			}
			seg := sliceLineByDisplayWidth(plain, m.xOffset, innerW)
			if pad := innerW - DisplayWidth(seg); pad > 0 {
				seg += strings.Repeat(" ", pad)
			}
			visible = seg + th.warn.Render("»")
		} else {
			visible = sliceLineByDisplayWidth(plain, m.xOffset, cw)
		}
		sb.WriteString(prefix + visible + "\n")
	}

	sb.WriteString(div + "\n")
	var status string
	switch {
	case m.wrapped:
		status = fmt.Sprintf("第 %d-%d / 共 %d 行 · 模式:换行", m.yOffset+1, end, len(lines))
	case canHScroll:
		visStart := m.xOffset + 1
		visEnd := m.xOffset + cw
		if visEnd > maxW {
			visEnd = maxW
		}
		remRight := maxW - visEnd
		if remRight > 0 {
			status = fmt.Sprintf("第 %d-%d / 共 %d 行 · 横向 %d-%d / %d 列 (右余 %d 列)", m.yOffset+1, end, len(lines), visStart, visEnd, maxW, remRight)
		} else {
			status = fmt.Sprintf("第 %d-%d / 共 %d 行 · 横向 %d-%d / %d 列 (已到最右)", m.yOffset+1, end, len(lines), visStart, visEnd, maxW)
		}
	default:
		status = fmt.Sprintf("第 %d-%d / 共 %d 行 · 模式:全宽", m.yOffset+1, end, len(lines))
	}
	sb.WriteString(th.dim.Render(TruncateWidth(status, termW-2)) + "\n")
	for _, fl := range m.footerLines(termW-2, canHScroll) {
		sb.WriteString(th.dim.Render(fl) + "\n")
	}
	return sb.String()
}

// ShowDetail opens an inline scrollable viewer for multi-line content.
// Pressing 'p' exits and prints the complete untruncated body to stderr so users can select and copy it.
// In --ui shell or non-TTY environments it degrades gracefully without truncating values.
func ShowDetail(title, subtitle, body string) error {
	_, err := showDetailViewWithIO(os.Stdin, os.Stderr, term.IsTerminal(int(os.Stdin.Fd())), DetailViewConfig{
		Title:    title,
		Subtitle: subtitle,
		Body:     body,
	})
	return err
}

// ShowDetailWithActions opens an inline scrollable viewer with optional single-key actions (e.g. r/e/s).
// It returns the triggered action ID, or "" if closed normally (including after pressing 'p' to print).
func ShowDetailWithActions(title, subtitle, body string, actions []DetailAction) (string, error) {
	return showDetailViewWithIO(os.Stdin, os.Stderr, term.IsTerminal(int(os.Stdin.Fd())), DetailViewConfig{
		Title:    title,
		Subtitle: subtitle,
		Body:     body,
		Actions:  actions,
	})
}

// ShowDetailView opens an inline scrollable viewer with optional dynamic width-aware re-rendering.
func ShowDetailView(cfg DetailViewConfig) (string, error) {
	return showDetailViewWithIO(os.Stdin, os.Stderr, term.IsTerminal(int(os.Stdin.Fd())), cfg)
}

func showDetailWithIO(in io.Reader, out io.Writer, isTTY bool, title, subtitle, body string) error {
	_, err := showDetailViewWithIO(in, out, isTTY, DetailViewConfig{
		Title:    title,
		Subtitle: subtitle,
		Body:     body,
	})
	return err
}

func showDetailWithActionsIO(in io.Reader, out io.Writer, isTTY bool, title, subtitle, body string, actions []DetailAction) (string, error) {
	return showDetailViewWithIO(in, out, isTTY, DetailViewConfig{
		Title:    title,
		Subtitle: subtitle,
		Body:     body,
		Actions:  actions,
	})
}

func showDetailViewWithIO(in io.Reader, out io.Writer, isTTY bool, cfg DetailViewConfig) (string, error) {
	if !isTTY {
		printFullDetail(out, cfg.Title, cfg.Subtitle, cfg.Body)
		return "", nil
	}
	if cfg.Notice == nil {
		cfg.Notice = ConsumeNotice()
	}
	if IsShellMode() {
		if cfg.Notice != nil {
			PrintNotice(out, *cfg.Notice)
		}
		viewSub := cfg.Subtitle
		viewBody := cfg.Body
		if cfg.Render != nil {
			cw := TerminalWidth() - 4
			if cw < 32 {
				cw = 32
			}
			if sub, body := cfg.Render(cw); body != "" {
				viewBody = body
				if sub != "" {
					viewSub = sub
				}
			}
		}
		return showDetailShellWithFullBody(in, out, cfg.Title, viewSub, viewBody, cfg.Subtitle, cfg.Body, ComputePageSize(TerminalHeight(), 8, 6, 0), cfg.Actions)
	}
	m := newDetailModelConfig(cfg)
	fm, err := tea.NewProgram(m).Run()
	if err != nil {
		return "", err
	}
	res := fm.(detailModel)
	if res.printOnExit {
		printFullDetail(out, cfg.Title, cfg.Subtitle, cfg.Body)
	}
	return res.triggeredID, nil
}

func printFullDetail(out io.Writer, title, subtitle, body string) {
	if title != "" {
		fmt.Fprintf(out, "\n── %s ──\n", title)
	}
	if subtitle != "" {
		fmt.Fprintf(out, "%s\n", subtitle)
	}
	fmt.Fprintf(out, "%s\n", strings.TrimRight(body, "\n"))
}

func showDetailShell(in io.Reader, out io.Writer, title, subtitle, body string, pageSize int) error {
	_, err := showDetailShellWithActions(in, out, title, subtitle, body, pageSize, nil)
	return err
}

func showDetailShellWithActions(in io.Reader, out io.Writer, title, subtitle, body string, pageSize int, actions []DetailAction) (string, error) {
	return showDetailShellWithFullBody(in, out, title, subtitle, body, subtitle, body, pageSize, actions)
}

func showDetailShellWithFullBody(in io.Reader, out io.Writer, title, subtitle, body, fullSubtitle, fullBody string, pageSize int, actions []DetailAction) (string, error) {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(body, "\r\n", "\n"), "\n"), "\n")
	actionPrompt := func() string {
		var parts []string
		for _, act := range actions {
			if act.Key != "" && act.Label != "" {
				parts = append(parts, act.Key+" "+act.Label)
			}
		}
		return strings.Join(parts, " | ")
	}
	matchAction := func(ans string) (string, bool) {
		for _, act := range actions {
			if act.Key != "" && strings.EqualFold(ans, act.Key) {
				return act.ID, true
			}
		}
		return "", false
	}

	if pageSize <= 0 || len(lines) <= pageSize {
		printFullDetail(out, title, subtitle, body)
		if len(actions) == 0 {
			return "", nil
		}
		reader := bufio.NewReader(in)
		fmt.Fprintf(out, "\n%s | q 返回: ", actionPrompt())
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return "", nil
		}
		ans := strings.TrimSpace(line)
		if id, ok := matchAction(ans); ok {
			return id, nil
		}
		return "", nil
	}
	reader := bufio.NewReader(in)
	offset := 0
	for {
		end := offset + pageSize
		if end > len(lines) {
			end = len(lines)
		}
		fmt.Fprintf(out, "\n=== %s (%d-%d / 共 %d 行) ===\n", title, offset+1, end, len(lines))
		if subtitle != "" && offset == 0 {
			fmt.Fprintf(out, "%s\n", subtitle)
		}
		for i := offset; i < end; i++ {
			fmt.Fprintln(out, lines[i])
		}
		extra := actionPrompt()
		if extra != "" {
			fmt.Fprintf(out, "Enter/n 下一页 | p 上一页 | a 全部输出 | /词 搜索 | %s | q 关闭: ", extra)
		} else {
			fmt.Fprint(out, "Enter/n 下一页 | p 上一页 | a 全部输出 | /词 搜索 | q 关闭: ")
		}
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return "", nil
		}
		ans := strings.TrimSpace(line)
		if id, ok := matchAction(ans); ok {
			return id, nil
		}
		switch {
		case strings.EqualFold(ans, "q") || ans == "0":
			return "", nil
		case strings.EqualFold(ans, "a"):
			printFullDetail(out, title, fullSubtitle, fullBody)
			return "", nil
		case strings.EqualFold(ans, "p"):
			offset -= pageSize
			if offset < 0 {
				offset = 0
			}
		case strings.HasPrefix(ans, "/"):
			kw := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(ans, "/")))
			if kw == "" {
				continue
			}
			found := -1
			for i := 0; i < len(lines); i++ {
				if strings.Contains(strings.ToLower(lines[i]), kw) {
					found = i
					break
				}
			}
			if found >= 0 {
				offset = found
			} else {
				fmt.Fprintf(out, "未找到 %q。\n", kw)
			}
		default:
			if end >= len(lines) {
				return "", nil
			}
			offset = end
		}
	}
}

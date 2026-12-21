package tui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

// DetailAction defines an extra single-key action available in ShowDetailWithActions.
type DetailAction struct {
	Key   string // single lowercase key e.g. "r", "e", "s"
	ID    string // returned action ID when triggered
	Label string // footer hint text e.g. "刷新重跑"
}

type detailModel struct {
	title       string
	subtitle    string
	body        string
	rawLines    []string
	wrapped     bool
	xOffset     int
	yOffset     int
	width       int
	height      int
	searching   bool
	searchInput textinput.Model
	query       string
	matches     []int // line indices in active display lines
	matchPos    int
	actions     []DetailAction
	triggeredID string
	printOnExit bool
	quitting    bool
}

func newDetailModel(title, subtitle, body string) detailModel {
	return newDetailModelWithActions(title, subtitle, body, nil)
}

func newDetailModelWithActions(title, subtitle, body string, actions []DetailAction) detailModel {
	normalized := strings.ReplaceAll(body, "\r\n", "\n")
	rawLines := strings.Split(strings.TrimRight(normalized, "\n"), "\n")
	if len(rawLines) == 1 && rawLines[0] == "" {
		rawLines = []string{"(无内容)"}
	}
	ti := textinput.New()
	ti.Placeholder = "输入关键字页内搜索..."
	// Keep ti.Width = 0 for bubbles v0.20.0 CJK safety.
	return detailModel{
		title:       title,
		subtitle:    subtitle,
		body:        body,
		rawLines:    rawLines,
		width:       TerminalWidth(),
		height:      TerminalHeight(),
		searchInput: ti,
		actions:     actions,
	}
}

func (m detailModel) contentWidth() int {
	w := m.width - 4
	if w < 32 {
		w = 32
	}
	return w
}

func (m detailModel) pageSize() int {
	overhead := 8
	if RenderContextBar(m.width) != "" {
		overhead++
	}
	if m.subtitle != "" {
		overhead += strings.Count(m.subtitle, "\n") + 1
	}
	if m.searching || m.query != "" {
		overhead++
	}
	return ComputePageSize(m.height, overhead, 5, 28)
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
		rw := lipgloss.Width(string(r))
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
		rw := lipgloss.Width(string(r))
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
	}
}

func (m detailModel) maxLineWidth() int {
	maxW := 0
	for _, l := range m.rawLines {
		if w := DisplayWidth(l); w > maxW {
			maxW = w
		}
	}
	return maxW
}

func (m detailModel) Init() tea.Cmd { return nil }

func (m detailModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	ps := m.pageSize()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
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
			m.printOnExit = true
			m.quitting = true
			return m, tea.Quit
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
		case "0":
			m.xOffset = 0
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
	termW := m.width
	if termW <= 0 {
		termW = 100
	}
	th := currentTheme()
	div := th.dim.Render(FormatDivider(termW))
	lines := m.displayLines()
	ps := m.pageSize()
	cw := m.contentWidth()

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
	if m.subtitle != "" {
		for line := range strings.SplitSeq(m.subtitle, "\n") {
			sb.WriteString(th.dim.Render(TruncateWidth(line, termW-2)) + "\n")
		}
	}
	if m.searching {
		sb.WriteString("搜索: " + m.searchInput.View() + "\n")
	} else if m.query != "" {
		sb.WriteString(th.dim.Render(fmt.Sprintf("搜索: %q (命中 %d 行 · n/N 跳转 · Esc 清除)", m.query, len(m.matches))) + "\n")
	}
	sb.WriteString(div + "\n")

	end := m.yOffset + ps
	if end > len(lines) {
		end = len(lines)
	}
	for i := m.yOffset; i < end; i++ {
		raw := lines[i]
		visible := raw
		if !m.wrapped {
			visible = sliceLineByDisplayWidth(StripANSI(raw), m.xOffset, cw)
			if m.xOffset == 0 && DisplayWidth(raw) <= cw {
				visible = raw
			}
		}
		if matchSet[i] {
			sb.WriteString(th.badge.Render("▸ ") + visible + "\n")
		} else {
			sb.WriteString("  " + visible + "\n")
		}
	}

	sb.WriteString(div + "\n")
	modeLabel := "横滚"
	if m.wrapped {
		modeLabel = "换行"
	} else if m.xOffset > 0 {
		modeLabel = fmt.Sprintf("横滚 +%d", m.xOffset)
	}
	status := fmt.Sprintf("第 %d-%d / 共 %d 行 · 模式:%s", m.yOffset+1, end, len(lines), modeLabel)
	sb.WriteString(th.dim.Render(status) + "\n")
	footerParts := []string{"↑/↓ 滚动", "←/→ 横移", "w 换行", "/ 搜索"}
	for _, act := range m.actions {
		if act.Key != "" && act.Label != "" {
			footerParts = append(footerParts, act.Key+" "+act.Label)
		}
	}
	footerParts = append(footerParts, "p 打印到终端复制", "q/Esc 返回")
	sb.WriteString(th.dim.Render(strings.Join(footerParts, " | ")) + "\n")
	return sb.String()
}

// ShowDetail opens an inline scrollable viewer for multi-line content.
// Pressing 'p' exits and prints the complete untruncated body to stderr so users can select and copy it.
// In --ui shell or non-TTY environments it degrades gracefully without truncating values.
func ShowDetail(title, subtitle, body string) error {
	return showDetailWithIO(os.Stdin, os.Stderr, term.IsTerminal(int(os.Stdin.Fd())), title, subtitle, body)
}

// ShowDetailWithActions opens an inline scrollable viewer with optional single-key actions (e.g. r/e/s).
// It returns the triggered action ID, or "" if closed normally (including after pressing 'p' to print).
func ShowDetailWithActions(title, subtitle, body string, actions []DetailAction) (string, error) {
	return showDetailWithActionsIO(os.Stdin, os.Stderr, term.IsTerminal(int(os.Stdin.Fd())), title, subtitle, body, actions)
}

func showDetailWithIO(in io.Reader, out io.Writer, isTTY bool, title, subtitle, body string) error {
	_, err := showDetailWithActionsIO(in, out, isTTY, title, subtitle, body, nil)
	return err
}

func showDetailWithActionsIO(in io.Reader, out io.Writer, isTTY bool, title, subtitle, body string, actions []DetailAction) (string, error) {
	if !isTTY {
		printFullDetail(out, title, subtitle, body)
		return "", nil
	}
	if IsShellMode() {
		return showDetailShellWithActions(in, out, title, subtitle, body, ComputePageSize(TerminalHeight(), 8, 6, 24), actions)
	}
	m := newDetailModelWithActions(title, subtitle, body, actions)
	fm, err := tea.NewProgram(m).Run()
	if err != nil {
		return "", err
	}
	res := fm.(detailModel)
	if res.printOnExit {
		printFullDetail(out, title, subtitle, body)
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
			printFullDetail(out, title, subtitle, body)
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

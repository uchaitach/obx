package tui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type optionMultiModel struct {
	title             string
	subtitle          string
	opts              []Option
	filtered          []int
	selected          map[string]bool
	onlySelected      bool
	requireAtLeastOne bool
	hintMsg           string
	input             textinput.Model
	cursor            int
	offset            int
	width             int
	height            int
	confirmed         bool
	cancelled         bool
	quitting          bool
}

func newOptionMultiModel(title, subtitle string, opts []Option, initialSelected map[string]bool, requireAtLeastOne bool) optionMultiModel {
	sel := make(map[string]bool, len(opts))
	for _, o := range opts {
		if initialSelected != nil && initialSelected[o.ID] {
			sel[o.ID] = true
		}
	}
	ti := textinput.New()
	ti.Placeholder = "输入关键字实时过滤（支持空格多词）..."
	ti.Focus()

	m := optionMultiModel{
		title:             title,
		subtitle:          subtitle,
		opts:              opts,
		selected:          sel,
		requireAtLeastOne: requireAtLeastOne,
		input:             ti,
		width:             TerminalWidth(),
		height:            TerminalHeight(),
	}
	m.refreshFilter()
	return m
}

func (m optionMultiModel) pageSize() int {
	overhead := 11
	if m.subtitle != "" {
		overhead++
	}
	if m.hintMsg != "" {
		overhead++
	}
	return ComputePageSize(m.height, overhead, 4, 16)
}

func (m *optionMultiModel) refreshFilter() {
	var curID string
	if m.cursor >= 0 && m.cursor < len(m.filtered) {
		curID = m.opts[m.filtered[m.cursor]].ID
	}
	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(m.input.Value())))
	m.filtered = m.filtered[:0]
	for i, o := range m.opts {
		if m.onlySelected && !m.selected[o.ID] {
			continue
		}
		if optionMatchesTokens(o, tokens) {
			m.filtered = append(m.filtered, i)
		}
	}
	m.cursor = 0
	m.offset = 0
	if curID != "" {
		for pos, idx := range m.filtered {
			if m.opts[idx].ID == curID {
				m.cursor = pos
				break
			}
		}
	}
	m.ensureVisible(m.pageSize())
}

func (m *optionMultiModel) ensureVisible(maxShow int) {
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

func (m *optionMultiModel) toggleCurrent() {
	if len(m.filtered) == 0 || m.cursor < 0 || m.cursor >= len(m.filtered) {
		return
	}
	id := m.opts[m.filtered[m.cursor]].ID
	if m.selected[id] {
		delete(m.selected, id)
	} else {
		m.selected[id] = true
	}
	m.hintMsg = ""
	if m.onlySelected {
		m.refreshFilter()
	}
}

func (m *optionMultiModel) toggleAllVisible() {
	if len(m.filtered) == 0 {
		return
	}
	allOn := true
	for _, idx := range m.filtered {
		if !m.selected[m.opts[idx].ID] {
			allOn = false
			break
		}
	}
	for _, idx := range m.filtered {
		id := m.opts[idx].ID
		if allOn {
			delete(m.selected, id)
		} else {
			m.selected[id] = true
		}
	}
	m.hintMsg = ""
	if m.onlySelected {
		m.refreshFilter()
	}
}

func (m optionMultiModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m optionMultiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
			if m.input.Value() != "" || m.onlySelected {
				m.input.SetValue("")
				m.onlySelected = false
				m.hintMsg = ""
				m.refreshFilter()
				return m, nil
			}
			m.cancelled = true
			m.quitting = true
			return m, tea.Quit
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
		case "tab":
			m.toggleCurrent()
			return m, nil
		case " ":
			if m.input.Value() == "" {
				m.toggleCurrent()
				return m, nil
			}
		case "ctrl+a":
			m.toggleAllVisible()
			return m, nil
		case "ctrl+o":
			m.onlySelected = !m.onlySelected
			m.hintMsg = ""
			m.refreshFilter()
			return m, nil
		case "enter":
			if m.requireAtLeastOne && len(m.selected) == 0 {
				m.hintMsg = "请先按 Tab 勾选至少 1 项，或按 Esc 返回上一步"
				return m, nil
			}
			m.confirmed = true
			m.quitting = true
			return m, tea.Quit
		}
	}

	prev := m.input.Value()
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	if m.input.Value() != prev {
		m.hintMsg = ""
		m.refreshFilter()
	}
	return m, cmd
}

func (m optionMultiModel) selectedPreview(maxLen int) string {
	var names []string
	for _, o := range m.opts {
		if m.selected[o.ID] {
			names = append(names, o.Label)
			if len(names) >= 4 {
				break
			}
		}
	}
	if len(names) == 0 {
		return fmt.Sprintf("已选 0 / %d 项", len(m.opts))
	}
	summary := strings.Join(names, ", ")
	if len(m.selected) > len(names) {
		summary += fmt.Sprintf(" 等 %d 项", len(m.selected))
	}
	return TruncateWidth(fmt.Sprintf("已选 %d / %d 项: %s", len(m.selected), len(m.opts), summary), maxLen)
}

func (m optionMultiModel) View() string {
	if m.quitting {
		return ""
	}
	termW := m.width
	if termW <= 0 {
		termW = 100
	}
	maxRowW := termW - 4
	if maxRowW < 48 {
		maxRowW = 48
	}

	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	subStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	selStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57"))
	badgeStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	var sb strings.Builder
	sb.WriteString("\n" + titleStyle.Render(TruncateWidth(m.title, termW-2)) + "\n")
	if m.subtitle != "" {
		sb.WriteString(subStyle.Render(TruncateWidth(m.subtitle, termW-2)) + "\n")
	}
	searchLine := "搜索: " + m.input.View()
	if m.onlySelected {
		searchLine += "  " + badgeStyle.Render("[仅看已选]")
	}
	sb.WriteString(searchLine + "\n")
	sb.WriteString(dimStyle.Render(FormatDivider(termW)) + "\n")

	ps := m.pageSize()
	if len(m.filtered) == 0 {
		if m.onlySelected {
			sb.WriteString(dimStyle.Render("  (暂无已勾选项，按 Ctrl+O 返回全部)") + "\n")
		} else {
			sb.WriteString(dimStyle.Render("  (无匹配项，按 Esc 清空搜索)") + "\n")
		}
	} else {
		end := m.offset + ps
		if end > len(m.filtered) {
			end = len(m.filtered)
		}
		for pos := m.offset; pos < end; pos++ {
			o := m.opts[m.filtered[pos]]
			box := "[ ]"
			if m.selected[o.ID] {
				box = "[x]"
			}
			line := fmt.Sprintf("%s %s", box, o.Label)
			if o.Detail != "" {
				line += "  " + o.Detail
			}
			line = TruncateWidth(line, maxRowW)
			if pos == m.cursor {
				sb.WriteString(selStyle.Render("> "+line) + "\n")
			} else {
				sb.WriteString("  " + line + "\n")
			}
		}
		sb.WriteString(dimStyle.Render(fmt.Sprintf("  显示 %d-%d / 匹配 %d (共 %d 项 | PgUp/PgDn 翻页)", m.offset+1, end, len(m.filtered), len(m.opts))) + "\n")
	}

	sb.WriteString("\n" + subStyle.Render(m.selectedPreview(termW-2)) + "\n")
	if m.hintMsg != "" {
		sb.WriteString(warnStyle.Render("! "+TruncateWidth(m.hintMsg, termW-4)) + "\n")
	}
	sb.WriteString(dimStyle.Render("↑/↓ 移动 | Tab 勾选 | Ctrl+A 全选当前 | Ctrl+O 仅看已选 | Enter 确认 | Esc 清空/返回") + "\n")
	return sb.String()
}

// SelectMulti presents a searchable, viewport-paginated multi-select list with Inline TUI and --ui shell fallback.
// Returns (selectedOptions, cancelled, error).
func SelectMulti(title, subtitle string, opts []Option, initialSelected map[string]bool) ([]Option, bool, error) {
	return selectMultiInternal(title, subtitle, opts, initialSelected, false)
}

// SelectMultiRequired behaves like SelectMulti but prompts instead of returning empty selection on Enter.
func SelectMultiRequired(title, subtitle string, opts []Option, initialSelected map[string]bool) ([]Option, bool, error) {
	return selectMultiInternal(title, subtitle, opts, initialSelected, true)
}

func selectMultiInternal(title, subtitle string, opts []Option, initialSelected map[string]bool, requireAtLeastOne bool) ([]Option, bool, error) {
	if len(opts) == 0 {
		return nil, false, nil
	}
	if IsShellMode() {
		return selectMultiShell(title, subtitle, opts, initialSelected, requireAtLeastOne)
	}
	m := newOptionMultiModel(title, subtitle, opts, initialSelected, requireAtLeastOne)
	finalModel, err := tea.NewProgram(m).Run()
	if err != nil {
		return nil, false, err
	}
	res := finalModel.(optionMultiModel)
	if res.cancelled || !res.confirmed {
		return nil, true, nil
	}
	var out []Option
	for _, o := range opts {
		if res.selected[o.ID] {
			out = append(out, o)
		}
	}
	return out, false, nil
}

func selectMultiShell(title, subtitle string, opts []Option, initialSelected map[string]bool, requireAtLeastOne bool) ([]Option, bool, error) {
	const shellPageSize = 20
	selected := make(map[string]bool, len(opts))
	for _, o := range opts {
		if initialSelected != nil && initialSelected[o.ID] {
			selected[o.ID] = true
		}
	}

	query := ""
	page := 0
	reader := bufio.NewReader(os.Stdin)

	for {
		tokens := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
		var filtered []int
		for i, o := range opts {
			if optionMatchesTokens(o, tokens) {
				filtered = append(filtered, i)
			}
		}
		totalPages := (len(filtered) + shellPageSize - 1) / shellPageSize
		if totalPages == 0 {
			totalPages = 1
		}
		if page >= totalPages {
			page = totalPages - 1
		}
		if page < 0 {
			page = 0
		}

		start := page * shellPageSize
		end := start + shellPageSize
		if end > len(filtered) {
			end = len(filtered)
		}

		fmt.Fprintf(os.Stderr, "\n%s\n", title)
		if subtitle != "" {
			fmt.Fprintf(os.Stderr, "%s\n", subtitle)
		}
		if query != "" {
			fmt.Fprintf(os.Stderr, "当前过滤: %q (匹配 %d/%d)\n", query, len(filtered), len(opts))
		}
		if len(filtered) == 0 {
			fmt.Fprintln(os.Stderr, "  (无匹配项)")
		} else {
			for i := start; i < end; i++ {
				o := opts[filtered[i]]
				mark := "[ ]"
				if selected[o.ID] {
					mark = "[x]"
				}
				if o.Detail != "" {
					fmt.Fprintf(os.Stderr, "  %d. %s %s  (%s)\n", i+1, mark, o.Label, o.Detail)
				} else {
					fmt.Fprintf(os.Stderr, "  %d. %s %s\n", i+1, mark, o.Label)
				}
			}
		}
		fmt.Fprintf(os.Stderr, "第 %d/%d 页 | 已选 %d/%d 项\n", page+1, totalPages, len(selected), len(opts))
		fmt.Fprint(os.Stderr, "输入编号切换(如 1,2) | /词 过滤(/ 清空) | n/p 翻页 | all/none | 回车/done 确认 | q 取消: ")
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return nil, true, nil
		}
		ans := strings.TrimSpace(line)
		switch {
		case strings.EqualFold(ans, "q"):
			return nil, true, nil
		case ans == "" || strings.EqualFold(ans, "done"):
			if requireAtLeastOne && len(selected) == 0 {
				fmt.Fprintln(os.Stderr, "请至少勾选 1 项，或输入 q 取消。")
				continue
			}
			var out []Option
			for _, o := range opts {
				if selected[o.ID] {
					out = append(out, o)
				}
			}
			return out, false, nil
		case strings.EqualFold(ans, "n"):
			if page+1 < totalPages {
				page++
			}
		case strings.EqualFold(ans, "p"):
			if page > 0 {
				page--
			}
		case strings.HasPrefix(ans, "/"):
			query = strings.TrimSpace(strings.TrimPrefix(ans, "/"))
			page = 0
		case strings.EqualFold(ans, "all"):
			for _, idx := range filtered {
				selected[opts[idx].ID] = true
			}
		case strings.EqualFold(ans, "none"):
			for _, idx := range filtered {
				delete(selected, opts[idx].ID)
			}
		default:
			toggled := false
			for _, tok := range strings.Split(ans, ",") {
				n, convErr := strconv.Atoi(strings.TrimSpace(tok))
				if convErr == nil && n >= 1 && n <= len(filtered) {
					id := opts[filtered[n-1]].ID
					if selected[id] {
						delete(selected, id)
					} else {
						selected[id] = true
					}
					toggled = true
				}
			}
			if !toggled {
				fmt.Fprintln(os.Stderr, "未识别输入，请重输。")
			}
		}
	}
}

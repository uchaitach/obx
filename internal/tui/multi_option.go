package tui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type optionMultiModel struct {
	title     string
	subtitle  string
	opts      []Option
	selected  map[int]bool
	cursor    int
	width     int
	confirmed bool
	cancelled bool
}

func newOptionMultiModel(title, subtitle string, opts []Option, initialSelected map[string]bool) optionMultiModel {
	sel := make(map[int]bool, len(opts))
	for i, o := range opts {
		if initialSelected != nil && initialSelected[o.ID] {
			sel[i] = true
		}
	}
	return optionMultiModel{
		title:    title,
		subtitle: subtitle,
		opts:     opts,
		selected: sel,
		width:    TerminalWidth(),
	}
}

func (m optionMultiModel) Init() tea.Cmd { return nil }

func (m optionMultiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		return m, nil
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc", "q":
			m.cancelled = true
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor+1 < len(m.opts) {
				m.cursor++
			}
		case " ":
			if len(m.opts) > 0 {
				m.selected[m.cursor] = !m.selected[m.cursor]
			}
		case "a":
			allOn := true
			for i := range m.opts {
				if !m.selected[i] {
					allOn = false
					break
				}
			}
			for i := range m.opts {
				m.selected[i] = !allOn
			}
		case "enter":
			m.confirmed = true
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m optionMultiModel) View() string {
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
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	var sb strings.Builder
	sb.WriteString("\n" + titleStyle.Render(m.title) + "\n")
	if m.subtitle != "" {
		sb.WriteString(subStyle.Render(m.subtitle) + "\n")
	}
	sb.WriteString(FormatDivider(termW) + "\n")

	selCount := 0
	for i, o := range m.opts {
		box := "[ ]"
		if m.selected[i] {
			box = "[x]"
			selCount++
		}
		line := fmt.Sprintf("%s %s", box, o.Label)
		if o.Detail != "" {
			line += "  " + o.Detail
		}
		line = TruncateWidth(line, maxRowW)
		if i == m.cursor {
			sb.WriteString(selStyle.Render("> "+line) + "\n")
		} else {
			sb.WriteString("  " + line + "\n")
		}
	}

	sb.WriteString(fmt.Sprintf("\n%s\n", dimStyle.Render(fmt.Sprintf("已选 %d/%d 项 | Space 勾选/取消 | a 全选/反选 | Enter 确认 | Esc 取消", selCount, len(m.opts)))))
	return sb.String()
}

// SelectMulti presents a generic multi-select list with Inline TUI and --ui shell fallback.
// Returns (selectedOptions, cancelled, error).
func SelectMulti(title, subtitle string, opts []Option, initialSelected map[string]bool) ([]Option, bool, error) {
	if len(opts) == 0 {
		return nil, false, nil
	}
	if IsShellMode() {
		return selectMultiShell(title, subtitle, opts, initialSelected)
	}
	m := newOptionMultiModel(title, subtitle, opts, initialSelected)
	finalModel, err := tea.NewProgram(m).Run()
	if err != nil {
		return nil, false, err
	}
	res := finalModel.(optionMultiModel)
	if res.cancelled || !res.confirmed {
		return nil, true, nil
	}
	var out []Option
	for i, o := range opts {
		if res.selected[i] {
			out = append(out, o)
		}
	}
	return out, false, nil
}

func selectMultiShell(title, subtitle string, opts []Option, initialSelected map[string]bool) ([]Option, bool, error) {
	fmt.Fprintf(os.Stderr, "\n%s\n", title)
	if subtitle != "" {
		fmt.Fprintf(os.Stderr, "%s\n", subtitle)
	}
	var defIdx []string
	for i, o := range opts {
		mark := "[ ]"
		if initialSelected != nil && initialSelected[o.ID] {
			mark = "[x]"
			defIdx = append(defIdx, strconv.Itoa(i+1))
		}
		if o.Detail != "" {
			fmt.Fprintf(os.Stderr, "  %d. %s %s  (%s)\n", i+1, mark, o.Label, o.Detail)
		} else {
			fmt.Fprintf(os.Stderr, "  %d. %s %s\n", i+1, mark, o.Label)
		}
	}
	fmt.Fprintf(os.Stderr, "输入编号逗号分隔 (如 1,2 | all 全选 | none 全不选 | 回车保留默认 [%s] | q 取消): ", strings.Join(defIdx, ","))
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.TrimSpace(line)
	if strings.EqualFold(line, "q") {
		return nil, true, nil
	}
	if strings.EqualFold(line, "none") {
		return nil, false, nil
	}
	if strings.EqualFold(line, "all") {
		return append([]Option(nil), opts...), false, nil
	}
	if line == "" {
		var out []Option
		for _, o := range opts {
			if initialSelected != nil && initialSelected[o.ID] {
				out = append(out, o)
			}
		}
		return out, false, nil
	}
	picked := make(map[int]bool)
	for _, tok := range strings.Split(line, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(tok))
		if err == nil && n >= 1 && n <= len(opts) {
			picked[n-1] = true
		}
	}
	var out []Option
	for i, o := range opts {
		if picked[i] {
			out = append(out, o)
		}
	}
	return out, false, nil
}

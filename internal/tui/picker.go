package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"obtool/internal/protocol"
	"obtool/internal/search"
	"obtool/internal/tenantref"
)

type PickerModel struct {
	title     string
	items     []protocol.TenantSummary
	filtered  []search.Match
	input     textinput.Model
	cursor    int
	offset    int
	width     int
	height    int
	Selected  *protocol.TenantSummary
	Cancelled bool
	quitting  bool
}

func NewPickerModel(title string, items []protocol.TenantSummary, initialQuery string) PickerModel {
	ti := textinput.New()
	ti.Placeholder = "按租户、集群、别名或模式搜索（如 pay test 或 pay#test）"
	ti.Focus()
	ti.SetValue(initialQuery)
	// Leave ti.Width = 0 to avoid bubbles v0.20.0 placeholderView slice panic with multi-cell CJK placeholders.

	m := PickerModel{
		title:  title,
		items:  items,
		input:  ti,
		width:  TerminalWidth(),
		height: TerminalHeight(),
	}
	m.refreshFilter()
	return m
}

func (m PickerModel) pageSize() int {
	return ComputePageSize(m.height, 10, 4, 14)
}

func (m *PickerModel) refreshFilter() {
	m.filtered = search.MatchTenants(m.items, m.input.Value(), time.Now())
	if m.cursor >= len(m.filtered) {
		m.cursor = 0
		m.offset = 0
	}
}

func (m *PickerModel) ensureVisible(maxShow int) {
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

func (m PickerModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m PickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
		switch msg.String() {
		case "ctrl+c", "esc":
			m.Cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "enter":
			if len(m.filtered) > 0 && m.cursor < len(m.filtered) {
				sel := m.filtered[m.cursor].Tenant
				m.Selected = &sel
			}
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
		}
	}

	var cmd tea.Cmd
	prev := m.input.Value()
	m.input, cmd = m.input.Update(msg)
	if m.input.Value() != prev {
		m.refreshFilter()
	}
	return m, cmd
}

func tenantRowCells(t protocol.TenantSummary) []string {
	nameCol := tenantref.Format(t.ClusterName, t.TenantName)
	if t.IsSystem {
		nameCol = "[SYS] " + nameCol
	}
	alias := t.Alias
	if alias == "" {
		alias = "-"
	}
	return []string{
		nameCol,
		t.CompatMode,
		"v" + t.OBVersion,
		alias,
		formatAccountBadges(t.Accounts),
	}
}

func (m PickerModel) View() string {
	if m.quitting {
		return ""
	}
	maxShow := m.pageSize()
	termW := m.width
	if termW <= 0 {
		termW = 100
	}
	maxRowW := termW - 4
	if maxRowW < 54 {
		maxRowW = 54
	}

	headerStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	colHdrStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("250"))
	selStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	headers := []string{"租户#集群", "模式", "版本", "别名", "可用账号"}
	allRows := make([][]string, len(m.items))
	for i, it := range m.items {
		allRows[i] = tenantRowCells(it)
	}
	widths := ComputeColumnWidths(headers, allRows, maxRowW, 2)
	div := dimStyle.Render(FormatDivider(termW))

	var sb strings.Builder
	sb.WriteString("\n" + headerStyle.Render(m.title) + "\n")
	sb.WriteString("搜索: " + m.input.View() + "\n")
	sb.WriteString(div + "\n")
	sb.WriteString("  " + colHdrStyle.Render(FormatRow(headers, widths, 2)) + "\n")
	sb.WriteString(div + "\n")

	if len(m.filtered) == 0 {
		sb.WriteString(dimStyle.Render("  (无匹配租户)") + "\n")
	} else {
		end := m.offset + maxShow
		if end > len(m.filtered) {
			end = len(m.filtered)
		}
		for i := m.offset; i < end; i++ {
			row := FormatRow(tenantRowCells(m.filtered[i].Tenant), widths, 2)
			if i == m.cursor {
				sb.WriteString(selStyle.Render("> "+row) + "\n")
			} else {
				sb.WriteString("  " + row + "\n")
			}
		}
		if len(m.filtered) > maxShow {
			sb.WriteString(dimStyle.Render(fmt.Sprintf("  ... 显示 %d-%d / 共 %d 个租户 (PgUp/PgDn 翻页)", m.offset+1, end, len(m.filtered))) + "\n")
		}
	}

	sb.WriteString("\n" + dimStyle.Render("方向键选择 | Enter 确认 | Esc 取消") + "\n")
	return sb.String()
}

func formatAccountBadges(accs []protocol.AccountSummary) string {
	if len(accs) == 0 {
		return "无可用账号"
	}
	var parts []string
	for _, a := range accs {
		mark := "OK"
		if a.CredentialStatus != "managed" {
			mark = "未纳管"
		}
		parts = append(parts, fmt.Sprintf("%s(%s:%s)", a.Username, a.RoleType, mark))
	}
	return strings.Join(parts, ", ")
}

func tenantPickerOption(i int, t protocol.TenantSummary) Option {
	cells := tenantRowCells(t)
	return Option{
		ID:         fmt.Sprintf("%d", i),
		Label:      cells[0],
		Columns:    cells,
		SearchText: tenantref.Legacy(t.ClusterName, t.TenantName) + " " + t.Alias + " " + t.CompatMode + " " + t.Tags,
	}
}

func PickTenantInteractive(title string, items []protocol.TenantSummary, initialQuery string) (*protocol.TenantSummary, error) {
	if IsShellMode() {
		opts := make([]Option, 0, len(items))
		for i, t := range items {
			opts = append(opts, tenantPickerOption(i, t))
		}
		sel, err := SelectTable(title, "", []string{"租户#集群", "模式", "版本", "别名", "可用账号"}, opts, true)
		if err != nil || sel == nil {
			return nil, err
		}
		for i := range items {
			if sel.ID == fmt.Sprintf("%d", i) {
				chosen := items[i]
				return &chosen, nil
			}
		}
		return nil, nil
	}
	m := NewPickerModel(title, items, initialQuery)
	finalModel, err := tea.NewProgram(m).Run()
	if err != nil {
		return nil, err
	}
	pm := finalModel.(PickerModel)
	if pm.Cancelled {
		return nil, nil
	}
	return pm.Selected, nil
}

package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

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
	overhead := 10
	if RenderContextBar(m.width) != "" {
		overhead++
	}
	return ComputePageSize(m.height, overhead, 4, 14)
}

func (m *PickerModel) refreshFilter() {
	m.filtered = search.MatchTenants(m.items, m.input.Value(), time.Now())
	if m.cursor >= len(m.filtered) {
		m.cursor = 0
		m.offset = 0
	}
	m.ensureVisible(m.pageSize())
}

func (m *PickerModel) ensureVisible(maxShow int) {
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
		case "ctrl+c":
			m.Cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "esc":
			if m.input.Value() != "" {
				m.input.SetValue("")
				m.refreshFilter()
				return m, nil
			}
			m.Cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "ctrl+u":
			m.input.SetValue("")
			m.refreshFilter()
			return m, nil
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

func tenantRowTones(t protocol.TenantSummary) []CellTone {
	nameTone := ToneDefault
	if t.IsSystem {
		nameTone = ToneInfo
	}
	accTone := ToneSuccess
	if len(t.Accounts) == 0 {
		accTone = ToneError
	} else {
		for _, a := range t.Accounts {
			if a.CredentialStatus != "managed" {
				accTone = ToneWarn
				break
			}
		}
	}
	return []CellTone{nameTone, ToneMuted, ToneMuted, ToneMuted, accTone}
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

	th := currentTheme()
	headers := []string{"租户#集群", "模式", "版本", "别名", "可用账号"}
	allRows := make([][]string, len(m.items))
	for i, it := range m.items {
		allRows[i] = tenantRowCells(it)
	}
	widths := ComputeColumnWidths(headers, allRows, maxRowW, 2)
	div := th.dim.Render(FormatDivider(termW))

	var sb strings.Builder
	if ctxBar := RenderContextBar(termW); ctxBar != "" {
		sb.WriteString("\n" + ctxBar + "\n")
	} else {
		sb.WriteString("\n")
	}
	sb.WriteString(th.title.Render(TruncateWidth(m.title, termW-2)) + "\n")
	sb.WriteString("搜索: " + m.input.View() + "\n")
	sb.WriteString(div + "\n")
	sb.WriteString("  " + th.colHeader.Render(FormatRow(headers, widths, 2)) + "\n")
	sb.WriteString(div + "\n")

	if len(m.filtered) == 0 {
		if m.input.Value() != "" {
			sb.WriteString(th.dim.Render("  (无匹配租户，按 Esc 清空筛选)") + "\n")
		} else {
			sb.WriteString(th.dim.Render("  (无匹配租户)") + "\n")
		}
	} else {
		end := m.offset + maxShow
		if end > len(m.filtered) {
			end = len(m.filtered)
		}
		for i := m.offset; i < end; i++ {
			t := m.filtered[i].Tenant
			cells := tenantRowCells(t)
			if i == m.cursor {
				row := FormatRow(cells, widths, 2)
				sb.WriteString(th.selected.Render("> "+row) + "\n")
			} else {
				row := FormatRowStyled(cells, tenantRowTones(t), widths, 2, ColorsEnabled())
				sb.WriteString("  " + row + "\n")
			}
		}
		if len(m.filtered) > maxShow {
			sb.WriteString(th.dim.Render(fmt.Sprintf("  显示 %d-%d / 共 %d 个租户 (PgUp/PgDn 翻页)", m.offset+1, end, len(m.filtered))) + "\n")
		} else if m.input.Value() != "" && len(m.filtered) == 1 {
			sb.WriteString(RenderTone(ToneSuccess, "  仅 1 项匹配，按 Enter 直达") + "\n")
		}
	}

	escHint := "Esc 返回"
	if m.input.Value() != "" {
		escHint = "Esc 清空筛选"
	}
	sb.WriteString("\n" + th.dim.Render("↑/↓ 选择 | 直接输入过滤 | Ctrl+U 清空 | Enter 确认 | "+escHint) + "\n")
	return sb.String()
}

func formatAccountBadges(accs []protocol.AccountSummary) string {
	if len(accs) == 0 {
		return "无可用账号"
	}
	var parts []string
	for _, a := range accs {
		mark := "已纳管"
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
		ID:          fmt.Sprintf("%d", i),
		Label:       cells[0],
		Columns:     cells,
		ColumnTones: tenantRowTones(t),
		SearchText:  tenantref.Legacy(t.ClusterName, t.TenantName) + " " + t.Alias + " " + t.CompatMode + " " + t.Tags,
	}
}

func PickTenantInteractive(title string, items []protocol.TenantSummary, initialQuery string) (*protocol.TenantSummary, error) {
	if IsShellMode() {
		opts := make([]Option, 0, len(items))
		for i, t := range items {
			opts = append(opts, tenantPickerOption(i, t))
		}
		sel, err := Select(SelectConfig{
			Title:      title,
			Headers:    []string{"租户#集群", "模式", "版本", "别名", "可用账号"},
			Options:    opts,
			SearchMode: SearchImmediate,
			Paged:      true,
		})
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

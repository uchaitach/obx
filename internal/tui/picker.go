package tui

import (
	"fmt"
	"sort"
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
	overhead := 12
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
	accSummary, _ := FormatTenantAccountsSummary(t.Accounts)
	return []string{
		nameCol,
		t.CompatMode,
		"v" + t.OBVersion,
		alias,
		accSummary,
	}
}

func tenantRowTones(t protocol.TenantSummary) []CellTone {
	nameTone := ToneDefault
	if t.IsSystem {
		nameTone = ToneInfo
	}
	_, accTone := FormatTenantAccountsSummary(t.Accounts)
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
	div := th.dim.Render(FormatFitDivider(2+ColumnsTotalWidth(widths, 2), termW))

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
			sb.WriteString(th.dim.Render("  (暂无可选租户)") + "\n")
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
			pageInfo := fmt.Sprintf("  显示 %d-%d / 共 %d 个租户 (PgUp/PgDn 翻页)", m.offset+1, end, len(m.filtered))
			sb.WriteString(th.dim.Render(TruncateWidth(pageInfo, termW-2)) + "\n")
		} else if m.input.Value() != "" && len(m.filtered) == 1 {
			sb.WriteString(RenderTone(ToneSuccess, TruncateWidth("  仅 1 项匹配，按 Enter 直达", termW-2)) + "\n")
		}
	}

	sb.WriteString(div + "\n")
	previewMaxW := termW - 4
	if previewMaxW < 16 {
		previewMaxW = 16
	}
	if len(m.filtered) > 0 && m.cursor >= 0 && m.cursor < len(m.filtered) {
		previewText := FormatTenantAccountsPreview(m.filtered[m.cursor].Tenant.Accounts, previewMaxW)
		sb.WriteString("  " + renderPreviewLine(previewText, false, previewMaxW, th) + "\n")
	} else {
		sb.WriteString("  " + renderPreviewLine("当前账号: -", true, previewMaxW, th) + "\n")
	}

	escHint := "Esc 返回"
	if m.input.Value() != "" {
		escHint = "Esc 清空筛选"
	}
	footer := TruncateWidth("↑/↓ 选择 | 直接输入过滤 | Ctrl+U 清空 | Enter 确认 | "+escHint, termW-2)
	sb.WriteString("\n" + th.dim.Render(footer) + "\n")
	return sb.String()
}

type coreAccountRoleSpec struct {
	order int
	label string
}

func coreLoginRoleSpec(roleType string) (coreAccountRoleSpec, bool) {
	switch strings.ToLower(strings.TrimSpace(roleType)) {
	case "admin":
		return coreAccountRoleSpec{order: 0, label: "管理"}, true
	case "biz":
		return coreAccountRoleSpec{order: 1, label: "业务"}, true
	case "readonly":
		return coreAccountRoleSpec{order: 2, label: "只读"}, true
	default:
		return coreAccountRoleSpec{}, false
	}
}

// FormatTenantAccountsSummary returns a compact Chinese summary and semantic tone for interactive
// tenant tables, counting only core interactive login roles (admin/biz/readonly).
func FormatTenantAccountsSummary(accs []protocol.AccountSummary) (string, CellTone) {
	managedCnt := 0
	unmanagedCnt := 0
	var hasManagedRole [3]bool
	roleLabels := [3]string{"管理", "业务", "只读"}

	for _, a := range accs {
		spec, ok := coreLoginRoleSpec(a.RoleType)
		if !ok {
			continue
		}
		if a.CredentialStatus == "managed" {
			managedCnt++
			hasManagedRole[spec.order] = true
		} else {
			unmanagedCnt++
		}
	}

	if managedCnt == 0 && unmanagedCnt == 0 {
		return "无可用账号", ToneError
	}
	if managedCnt == 0 {
		return fmt.Sprintf("0可用 · %d未纳管", unmanagedCnt), ToneWarn
	}

	roles := make([]string, 0, 3)
	for i, present := range hasManagedRole {
		if present {
			roles = append(roles, roleLabels[i])
		}
	}
	base := fmt.Sprintf("%d可用 (%s)", managedCnt, strings.Join(roles, "/"))
	if unmanagedCnt > 0 {
		return fmt.Sprintf("%s · %d未纳管", base, unmanagedCnt), ToneWarn
	}
	return base, ToneSuccess
}

type coreAccountEntry struct {
	order     int
	isDefault bool
	username  string
	token     string
}

func collectCoreAccountTokens(accs []protocol.AccountSummary) (managed []string, unmanaged []string) {
	var mEntries, uEntries []coreAccountEntry
	for _, a := range accs {
		spec, ok := coreLoginRoleSpec(a.RoleType)
		if !ok {
			continue
		}
		name := a.Username
		if a.IsDefault {
			name += "*"
		}
		entry := coreAccountEntry{
			order:     spec.order,
			isDefault: a.IsDefault,
			username:  a.Username,
			token:     fmt.Sprintf("%s[%s]", name, spec.label),
		}
		if a.CredentialStatus == "managed" {
			mEntries = append(mEntries, entry)
		} else {
			uEntries = append(uEntries, entry)
		}
	}
	sortEntries := func(entries []coreAccountEntry) []string {
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].order != entries[j].order {
				return entries[i].order < entries[j].order
			}
			if entries[i].isDefault != entries[j].isDefault {
				return entries[i].isDefault
			}
			return entries[i].username < entries[j].username
		})
		out := make([]string, len(entries))
		for i, e := range entries {
			out[i] = e.token
		}
		return out
	}
	return sortEntries(mEntries), sortEntries(uEntries)
}

func joinTokensWithinWidth(prefix string, tokens []string, maxWidth int) (text string, allFit bool, fitted int) {
	if len(tokens) == 0 {
		return TruncateWidth(prefix, maxWidth), true, 0
	}
	full := prefix + strings.Join(tokens, " · ")
	if DisplayWidth(full) <= maxWidth {
		return full, true, len(tokens)
	}
	for k := len(tokens) - 1; k >= 1; k-- {
		cand := prefix + strings.Join(tokens[:k], " · ") + fmt.Sprintf(" ...+%d", len(tokens)-k)
		if DisplayWidth(cand) <= maxWidth {
			return cand, false, k
		}
	}
	fallback := prefix + tokens[0]
	if len(tokens) > 1 {
		fallback += fmt.Sprintf(" ...+%d", len(tokens)-1)
	}
	return TruncateWidth(fallback, maxWidth), false, 0
}

// FormatTenantAccountsPreview formats a fixed single-line account preview for the highlighted
// tenant row, displaying only core login roles (admin/biz/readonly) and truncating whole entries
// with "...+N" when exceeding maxWidth.
func FormatTenantAccountsPreview(accs []protocol.AccountSummary, maxWidth int) string {
	if maxWidth <= 0 {
		maxWidth = 80
	}
	managed, unmanaged := collectCoreAccountTokens(accs)
	if len(managed) == 0 && len(unmanaged) == 0 {
		return TruncateWidth("当前账号: 无可用登录账号", maxWidth)
	}
	if len(unmanaged) == 0 {
		res, _, _ := joinTokensWithinWidth("当前账号: ", managed, maxWidth)
		return TruncateWidth(res, maxWidth)
	}
	if len(managed) == 0 {
		res, _, _ := joinTokensWithinWidth("当前账号: 无可用 | 未纳管: ", unmanaged, maxWidth)
		return TruncateWidth(res, maxWidth)
	}

	const prefix = "当前账号: "
	const unmPrefix = " | 未纳管: "
	full := prefix + strings.Join(managed, " · ") + unmPrefix + strings.Join(unmanaged, " · ")
	if DisplayWidth(full) <= maxWidth {
		return full
	}

	unmCompact := fmt.Sprintf(" | 未纳管: %d个", len(unmanaged))
	managedFull := prefix + strings.Join(managed, " · ")
	if DisplayWidth(managedFull)+DisplayWidth(unmCompact) <= maxWidth {
		remWidth := maxWidth - DisplayWidth(managedFull)
		unmText, _, fitted := joinTokensWithinWidth(unmPrefix, unmanaged, remWidth)
		if fitted > 0 {
			return managedFull + unmText
		}
		return managedFull + unmCompact
	}

	leftBudget := maxWidth - DisplayWidth(unmCompact)
	if leftBudget > DisplayWidth(prefix)+4 {
		leftText, _, _ := joinTokensWithinWidth(prefix, managed, leftBudget)
		return TruncateWidth(leftText+unmCompact, maxWidth)
	}
	return TruncateWidth(managedFull+unmCompact, maxWidth)
}

func renderPreviewLine(text string, isPlaceholder bool, maxWidth int, th themeStyles) string {
	clipped := TruncateWidth(text, maxWidth)
	if isPlaceholder {
		return th.dim.Render(clipped)
	}
	const prefix = "当前账号: "
	if !strings.HasPrefix(clipped, prefix) {
		return clipped
	}
	rest := strings.TrimPrefix(clipped, prefix)
	if rest == "无可用登录账号" {
		return th.dim.Render(prefix) + th.err.Render(rest)
	}
	const unmSep = " | 未纳管: "
	if idx := strings.Index(rest, unmSep); idx >= 0 {
		left := rest[:idx]
		right := rest[idx:]
		if left == "无可用" {
			return th.dim.Render(prefix) + th.warn.Render(left) + th.warn.Render(right)
		}
		return th.dim.Render(prefix) + left + th.warn.Render(right)
	}
	return th.dim.Render(prefix) + rest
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

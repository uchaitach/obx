package tui

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"obtool/internal/auth"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
)

type ActionResult struct {
	SelectedMenu string
	Quit         bool
}

type DashboardModel struct {
	profile  protocol.SessionProfile
	cursor   int
	width    int
	chosen   string
	status   string
	quitting bool
}

func NewDashboardModel(profile protocol.SessionProfile) DashboardModel {
	return DashboardModel{
		profile: profile,
		width:   TerminalWidth(),
	}
}

func (m DashboardModel) Init() tea.Cmd {
	return nil
}

func (m DashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		return m, nil
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "q", "esc":
			m.chosen = ""
			m.quitting = true
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor+1 < len(m.profile.Menus) {
				m.cursor++
			}
		case "enter":
			if len(m.profile.Menus) > 0 && m.cursor < len(m.profile.Menus) {
				m.chosen = m.profile.Menus[m.cursor].ID
				m.quitting = true
				return m, tea.Quit
			}
		default:
			k := msg.String()
			if len(k) == 1 && k[0] >= '1' && k[0] <= '9' {
				idx := int(k[0] - '1')
				if idx < len(m.profile.Menus) {
					m.chosen = m.profile.Menus[idx].ID
					m.quitting = true
					return m, tea.Quit
				}
			}
		}
	}
	return m, nil
}

func (m DashboardModel) View() string {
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

	envBadgeColor := lipgloss.Color("36")
	if m.profile.Env == "prod" {
		envBadgeColor = lipgloss.Color("196")
	}
	envBadge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(envBadgeColor).
		Padding(0, 1).Render(strings.ToUpper(m.profile.Env))

	roleBadge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39")).
		Render(fmt.Sprintf("%s (%s)", m.profile.OSUser, m.profile.Role))

	selStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	// Compute exact display-cell widths across all menu items
	rows := make([][]string, len(m.profile.Menus))
	for i, item := range m.profile.Menus {
		rows[i] = []string{formatNumberedLabel(i, len(m.profile.Menus), item.Label), item.Description}
	}
	widths := ComputeColumnWidths(nil, rows, maxRowW, 3)

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("\nobx - OceanBase 跳板机轻量运维工作台  %s   当前身份: %s\n", envBadge, roleBadge))
	sb.WriteString(dimStyle.Render(FormatDivider(termW)) + "\n")

	for i := range m.profile.Menus {
		lbl := PadRight(rows[i][0], widths[0])
		desc := PadRight(rows[i][1], widths[1])
		if i == m.cursor {
			sb.WriteString(selStyle.Render("> "+lbl+"   "+desc) + "\n")
		} else {
			sb.WriteString("  " + lbl + "   " + dimStyle.Render(TruncateWidth(rows[i][1], widths[1])) + "\n")
		}
	}
	if m.status != "" {
		sb.WriteString("\n" + m.status + "\n")
	}
	sb.WriteString("\n" + dimStyle.Render("方向键或 1-9 快捷选择 | Enter 进入 | q 退出") + "\n")
	return sb.String()
}

func RunMenuLoop(ctx context.Context, profile protocol.SessionProfile, onSelect func(menuID string) (keepLoop bool, err error)) error {
	for {
		var chosen string
		if IsShellMode() {
			opts := make([]Option, 0, len(profile.Menus))
			for _, it := range profile.Menus {
				opts = append(opts, Option{ID: it.ID, Label: it.Label, Detail: it.Description})
			}
			title := fmt.Sprintf("obx [%s] - 轻量运维工作台 (当前身份: %s / %s)", strings.ToUpper(profile.Env), profile.OSUser, profile.Role)
			sel, err := SelectOne(title, "", opts, false)
			if err != nil {
				return err
			}
			if sel == nil {
				return nil
			}
			chosen = sel.ID
		} else {
			m := NewDashboardModel(profile)
			finalModel, err := tea.NewProgram(m).Run()
			if err != nil {
				return err
			}
			dm := finalModel.(DashboardModel)
			chosen = dm.chosen
		}
		if chosen == "" {
			return nil
		}
		keep, err := onSelect(chosen)
		if err != nil {
			fmt.Printf("操作提示: %v\n", err)
		}
		if !keep {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func PickAccountInteractive(tenant protocol.TenantSummary, allowedRoles []string) (*protocol.AccountSummary, error) {
	var valid []protocol.AccountSummary
	allowedSet := make(map[string]bool)
	for _, r := range allowedRoles {
		allowedSet[r] = true
	}
	for _, a := range tenant.Accounts {
		if allowedSet[a.RoleType] {
			valid = append(valid, a)
		}
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("租户 %s 下没有当前角色可用的账号", tenantref.Format(tenant.ClusterName, tenant.TenantName))
	}
	if len(valid) == 1 {
		return &valid[0], nil
	}

	opts := make([]Option, 0, len(valid))
	for i, a := range valid {
		status := "已纳管"
		if a.CredentialStatus != "managed" {
			status = "未纳管"
		}
		defTag := ""
		if a.IsDefault {
			defTag = "默认"
		}
		opts = append(opts, Option{
			ID:      fmt.Sprintf("%d", i),
			Label:   a.Username,
			Columns: []string{a.Username, a.RoleType, status, defTag},
		})
	}
	sel, err := SelectTable(
		fmt.Sprintf("选择 %s 的连接账号", tenantref.Format(tenant.ClusterName, tenant.TenantName)),
		"",
		[]string{"用户名", "角色", "凭证状态", "标记"},
		opts,
		false,
	)
	if err != nil || sel == nil {
		return nil, err
	}
	for i := range valid {
		if sel.ID == fmt.Sprintf("%d", i) {
			return &valid[i], nil
		}
	}
	return nil, nil
}

var _ = auth.RoleAdmin

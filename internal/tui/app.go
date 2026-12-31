package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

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
	notice   *Notice
	quitting bool
}

func NewDashboardModel(profile protocol.SessionProfile) DashboardModel {
	return NewDashboardModelWithState(profile, "", nil)
}

func NewDashboardModelWithState(profile protocol.SessionProfile, cursorID string, notice *Notice) DashboardModel {
	m := DashboardModel{
		profile: profile,
		width:   TerminalWidth(),
		notice:  notice,
	}
	if cursorID != "" {
		for i, item := range profile.Menus {
			if item.ID == cursorID {
				m.cursor = i
				break
			}
		}
	}
	return m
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
		case "g", "home":
			m.cursor = 0
		case "G", "end":
			if len(m.profile.Menus) > 0 {
				m.cursor = len(m.profile.Menus) - 1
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

	th := currentTheme()
	upperEnv := strings.ToUpper(m.profile.Env)
	envBadge := "[" + upperEnv + "]"
	if ColorsEnabled() {
		if strings.EqualFold(m.profile.Env, "prod") {
			envBadge = th.envProd.Render(upperEnv)
		} else {
			envBadge = th.envTest.Render(upperEnv)
		}
	}
	roleText := fmt.Sprintf("%s (%s)", m.profile.OSUser, m.profile.Role)
	roleBadge := th.title.Render(roleText)

	// Compute exact display-cell widths across all menu items
	rows := make([][]string, len(m.profile.Menus))
	for i, item := range m.profile.Menus {
		rows[i] = []string{formatNumberedLabel(i, len(m.profile.Menus), item.Label), item.Description}
	}
	widths := ComputeColumnWidths(nil, rows, maxRowW, 3)

	headerLine := fmt.Sprintf("obx - OceanBase 跳板机轻量运维工作台  %s   当前身份: %s", envBadge, roleBadge)
	contentW := 2 + ColumnsTotalWidth(widths, 3)
	if hw := DisplayWidth(StripANSI(headerLine)); hw > contentW {
		contentW = hw
	}

	var sb strings.Builder
	sb.WriteString("\n" + headerLine + "\n")
	if m.notice != nil {
		sb.WriteString(FormatNotice(*m.notice, termW-2) + "\n")
	}
	sb.WriteString(th.dim.Render(FormatFitDivider(contentW, termW)) + "\n")

	for i := range m.profile.Menus {
		lbl := PadRight(rows[i][0], widths[0])
		desc := PadRight(rows[i][1], widths[1])
		if i == m.cursor {
			sb.WriteString(th.selected.Render("> "+lbl+"   "+desc) + "\n")
		} else {
			sb.WriteString("  " + lbl + "   " + th.dim.Render(TruncateWidth(rows[i][1], widths[1])) + "\n")
		}
	}
	sb.WriteString("\n" + th.dim.Render(TruncateWidth("方向键或 1-9 快捷选择 | Enter 进入 | q 退出", termW-2)) + "\n")
	return sb.String()
}

func RunMenuLoop(ctx context.Context, profile protocol.SessionProfile, onSelect func(menuID string) (keepLoop bool, err error)) error {
	SetSessionContext(profile.Env, profile.OSUser, string(profile.Role))
	defer ResetSessionContext()
	popRoot := PushBreadcrumb("主工作台")
	defer popRoot()

	lastMenuID := ""
	for {
		notice := ConsumeNotice()
		var chosen string
		if IsShellMode() {
			opts := make([]Option, 0, len(profile.Menus))
			for _, it := range profile.Menus {
				opts = append(opts, Option{ID: it.ID, Label: it.Label, Detail: it.Description})
			}
			title := fmt.Sprintf("obx [%s] - 轻量运维工作台 (当前身份: %s / %s)", strings.ToUpper(profile.Env), profile.OSUser, profile.Role)
			sel, err := Select(SelectConfig{
				Title:    title,
				Options:  opts,
				CursorID: lastMenuID,
				Notice:   notice,
				Paged:    true,
			})
			if err != nil {
				return err
			}
			if sel == nil {
				return nil
			}
			chosen = sel.ID
		} else {
			m := NewDashboardModelWithState(profile, lastMenuID, notice)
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
		lastMenuID = chosen
		keep, err := onSelect(chosen)
		if err != nil && !errors.Is(err, ErrCancelled) {
			SetErrorNotice(err.Error(), "")
		}
		if !keep {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func FormatAccountRoleLabel(roleType string) string {
	switch strings.ToLower(strings.TrimSpace(roleType)) {
	case "admin":
		return "管理"
	case "biz":
		return "业务"
	case "readonly":
		return "只读"
	case "sync":
		return "同步"
	case "monitor":
		return "监控"
	case "archive":
		return "归档"
	default:
		return roleType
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
		return nil, fmt.Errorf("租户 %s 下没有当前权限可用的账号", tenantref.Format(tenant.ClusterName, tenant.TenantName))
	}
	if len(valid) == 1 {
		return &valid[0], nil
	}

	opts := make([]Option, 0, len(valid))
	defaultID := ""
	for i, a := range valid {
		status := "已纳管"
		statusTone := ToneSuccess
		if a.CredentialStatus != "managed" {
			status = "未纳管"
			statusTone = ToneWarn
		}
		defTag := ""
		defTone := ToneDefault
		if a.IsDefault {
			defTag = "默认"
			defTone = ToneInfo
			if defaultID == "" {
				defaultID = fmt.Sprintf("%d", i)
			}
		}
		roleLabel := FormatAccountRoleLabel(a.RoleType)
		opts = append(opts, Option{
			ID:          fmt.Sprintf("%d", i),
			Label:       a.Username,
			Columns:     []string{a.Username, roleLabel, status, defTag},
			ColumnTones: []CellTone{ToneDefault, ToneMuted, statusTone, defTone},
			SearchText:  a.Username + " " + a.RoleType + " " + roleLabel + " " + status,
		})
	}
	sel, err := Select(SelectConfig{
		Title:     fmt.Sprintf("选择 %s 的连接账号", tenantref.Format(tenant.ClusterName, tenant.TenantName)),
		Headers:   []string{"用户名", "角色", "凭证状态", "标记"},
		Options:   opts,
		DefaultID: defaultID,
		Paged:     true,
	})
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

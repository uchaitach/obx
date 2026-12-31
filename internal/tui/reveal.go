package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"obtool/internal/protocol"
	"obtool/internal/tenantref"
)

type tickMsg time.Time

type RevealModel struct {
	resp      protocol.SecretRevealResp
	remaining int
	showPlain bool
}

func NewRevealModel(resp protocol.SecretRevealResp) RevealModel {
	sec := resp.BurnSeconds
	if sec <= 0 {
		sec = 30
	}
	return RevealModel{
		resp:      resp,
		remaining: sec,
		showPlain: true,
	}
}

func (m RevealModel) Init() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m RevealModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tickMsg:
		m.remaining--
		if m.remaining <= 0 {
			m.resp.Password = ""
			return m, tea.Quit
		}
		return m, tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
	case tea.KeyMsg:
		switch msg.String() {
		case "m":
			m.showPlain = !m.showPlain
			return m, nil
		default:
			// Any other key immediately burns and exits
			m.resp.Password = ""
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m RevealModel) View() string {
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("196")).
		Padding(1, 3)

	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196")).
		Render("🔒 敏感凭据阅后即焚窗口（不写入终端滚屏历史）")

	pwdDisplay := strings.Repeat("*", len(m.resp.Password))
	if m.showPlain {
		pwdDisplay = m.resp.Password
	}

	connection := fmt.Sprintf("  接入地址  : %s:%d\n  连接命令  : %s\n", m.resp.OBProxyHost, m.resp.OBProxyPort, m.resp.ConnectStr)
	if m.resp.ConnectStr == "" {
		connection = "  台账状态  : 已失效\n"
	}
	body := fmt.Sprintf(
		"%s\n\n"+
			"  租户#集群 : %s (%s)\n"+
			"  账号名称  : %s [%s]\n"+
			"  明文密码  : %s\n"+
			"%s\n"+
			"  ⏳ 将在 %d 秒后自动清屏销毁 · 按 [m] 切换掩码 · 按任意其他键立即关闭",
		title,
		tenantref.Format(m.resp.ClusterName, m.resp.TenantName), m.resp.CompatMode,
		m.resp.Username, FormatAccountRoleLabel(m.resp.RoleType),
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("226")).Render(pwdDisplay),
		connection,
		m.remaining,
	)
	return "\n" + box.Render(body) + "\n"
}

// ShowBurnAfterReadModal opens an alternate-screen TUI modal so plaintext never hits terminal scrollback.
func ShowBurnAfterReadModal(resp protocol.SecretRevealResp) error {
	m := NewRevealModel(resp)
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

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

	"obtool/internal/protocol"
)

type ClusterMultiModel struct {
	title        string
	clusters     []protocol.OCPDiscoveredCluster
	filtered     []int
	selected     map[int]bool
	onlySelected bool
	input        textinput.Model
	cursor       int
	offset       int
	width        int
	height       int
	confirmed    bool
	cancelled    bool
	quitting     bool
}

func NewClusterMultiModel(title string, clusters []protocol.OCPDiscoveredCluster) ClusterMultiModel {
	sel := make(map[int]bool, len(clusters))
	for i, c := range clusters {
		if strings.EqualFold(c.Status, "RUNNING") || c.Status == "" {
			sel[i] = true
		}
	}
	ti := textinput.New()
	ti.Placeholder = "输入集群名/版本/状态过滤..."
	ti.Focus()

	m := ClusterMultiModel{
		title:    title,
		clusters: clusters,
		selected: sel,
		input:    ti,
		width:    TerminalWidth(),
		height:   TerminalHeight(),
	}
	m.refreshFilter()
	return m
}

func (m ClusterMultiModel) pageSize() int {
	return ComputePageSize(m.height, 12, 4, 15)
}

func (m *ClusterMultiModel) refreshFilter() {
	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(m.input.Value())))
	m.filtered = m.filtered[:0]
	for i, c := range m.clusters {
		if m.onlySelected && !m.selected[i] {
			continue
		}
		hay := strings.ToLower(c.ClusterName + " " + c.OBVersion + " " + c.Status + " " + c.OBProxyHost)
		ok := true
		for _, tok := range tokens {
			if !strings.Contains(hay, tok) {
				ok = false
				break
			}
		}
		if ok {
			m.filtered = append(m.filtered, i)
		}
	}
	if m.cursor >= len(m.filtered) {
		m.cursor = 0
		m.offset = 0
	}
	m.ensureVisible(m.pageSize())
}

func (m *ClusterMultiModel) ensureVisible(maxShow int) {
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

func (m ClusterMultiModel) Init() tea.Cmd { return textinput.Blink }

func (m ClusterMultiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
			m.cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "esc":
			if m.input.Value() != "" || m.onlySelected {
				m.input.SetValue("")
				m.onlySelected = false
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
			if len(m.filtered) > 0 && m.cursor < len(m.filtered) {
				idx := m.filtered[m.cursor]
				m.selected[idx] = !m.selected[idx]
				if m.onlySelected {
					m.refreshFilter()
				}
			}
			return m, nil
		case " ":
			if m.input.Value() == "" && len(m.filtered) > 0 && m.cursor < len(m.filtered) {
				idx := m.filtered[m.cursor]
				m.selected[idx] = !m.selected[idx]
				if m.onlySelected {
					m.refreshFilter()
				}
				return m, nil
			}
		case "ctrl+a":
			if len(m.filtered) > 0 {
				allSelected := true
				for _, idx := range m.filtered {
					if !m.selected[idx] {
						allSelected = false
						break
					}
				}
				for _, idx := range m.filtered {
					m.selected[idx] = !allSelected
				}
				if m.onlySelected {
					m.refreshFilter()
				}
			}
			return m, nil
		case "ctrl+o":
			m.onlySelected = !m.onlySelected
			m.refreshFilter()
			return m, nil
		case "enter":
			m.confirmed = true
			m.quitting = true
			return m, tea.Quit
		}
	}

	prev := m.input.Value()
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	if m.input.Value() != prev {
		m.refreshFilter()
	}
	return m, cmd
}

func ocpClusterCells(box string, c protocol.OCPDiscoveredCluster) []string {
	ep := fmt.Sprintf("%s:%d (%s)", c.OBProxyHost, c.OBProxyPort, c.EndpointSource)
	if c.OBProxyHost == "" {
		ep = "(未匹配到 OBProxy)"
	}
	return []string{
		box,
		c.ClusterName,
		"v" + c.OBVersion,
		c.Status,
		fmt.Sprintf("%d", c.TenantCount),
		ep,
	}
}

func (m ClusterMultiModel) View() string {
	if m.quitting {
		return ""
	}
	termW := m.width
	if termW <= 0 {
		termW = 100
	}
	maxRowW := termW - 4
	if maxRowW < 54 {
		maxRowW = 54
	}

	hdr := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	colHdr := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("250"))
	selStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57"))
	badgeStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	dim := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	headers := []string{"选", "集群名", "版本", "状态", "租户", "OBProxy 接入"}
	allRows := make([][]string, len(m.clusters))
	for i, c := range m.clusters {
		box := "[ ]"
		if m.selected[i] {
			box = "[x]"
		}
		allRows[i] = ocpClusterCells(box, c)
	}
	widths := ComputeColumnWidths(headers, allRows, maxRowW, 2)
	div := dim.Render(FormatDivider(termW))

	var sb strings.Builder
	sb.WriteString("\n" + hdr.Render(TruncateWidth(m.title, termW-2)) + "\n")
	searchLine := "搜索: " + m.input.View()
	if m.onlySelected {
		searchLine += "  " + badgeStyle.Render("[仅看已选]")
	}
	sb.WriteString(searchLine + "\n")
	sb.WriteString(div + "\n")
	sb.WriteString("  " + colHdr.Render(FormatRow(headers, widths, 2)) + "\n")
	sb.WriteString(div + "\n")

	ps := m.pageSize()
	if len(m.filtered) == 0 {
		sb.WriteString(dim.Render("  (无匹配集群)") + "\n")
	} else {
		end := m.offset + ps
		if end > len(m.filtered) {
			end = len(m.filtered)
		}
		for pos := m.offset; pos < end; pos++ {
			idx := m.filtered[pos]
			line := FormatRow(allRows[idx], widths, 2)
			if pos == m.cursor {
				sb.WriteString(selStyle.Render("> "+line) + "\n")
			} else {
				sb.WriteString("  " + line + "\n")
			}
		}
		if len(m.filtered) > ps {
			sb.WriteString(dim.Render(fmt.Sprintf("  显示 %d-%d / 匹配 %d (共 %d 个 | PgUp/PgDn 翻页)", m.offset+1, end, len(m.filtered), len(m.clusters))) + "\n")
		}
	}

	count := 0
	for _, v := range m.selected {
		if v {
			count++
		}
	}
	sb.WriteString(fmt.Sprintf("\n已选中 %d / %d 个集群\n", count, len(m.clusters)))
	sb.WriteString(dim.Render("↑/↓ 移动 | Tab 勾选 | Ctrl+A 全选当前 | Ctrl+O 仅看已选 | Enter 确认同步 | Esc 清空/返回") + "\n")
	return sb.String()
}

func PickClustersMulti(title string, clusters []protocol.OCPDiscoveredCluster) ([]protocol.OCPDiscoveredCluster, error) {
	if len(clusters) == 0 {
		return nil, nil
	}
	if IsShellMode() {
		termW := TerminalWidth()
		headers := []string{"集群名", "版本", "状态", "租户", "OBProxy 接入"}
		rows := make([][]string, len(clusters))
		for i, c := range clusters {
			cells := ocpClusterCells("", c)
			rows[i] = cells[1:]
		}
		widths := ComputeColumnWidths(headers, rows, termW-8, 2)
		fmt.Fprintf(os.Stderr, "\n=== %s ===\n", title)
		fmt.Fprintf(os.Stderr, "      %s\n", FormatRow(headers, widths, 2))
		fmt.Fprintf(os.Stderr, "      %s\n", FormatDivider(termW-6))
		for i := range clusters {
			fmt.Fprintf(os.Stderr, "  %2d) %s\n", i+1, FormatRow(rows[i], widths, 2))
		}
		fmt.Fprint(os.Stderr, "输入要同步的编号 (逗号分隔，输入 all 全选，0/q 取消) [all]: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		ans := strings.TrimSpace(line)
		if ans == "0" || strings.EqualFold(ans, "q") {
			return nil, nil
		}
		if ans == "" || strings.EqualFold(ans, "all") {
			return clusters, nil
		}
		var out []protocol.OCPDiscoveredCluster
		seen := map[int]bool{}
		for _, tok := range strings.Split(ans, ",") {
			idx, err := strconv.Atoi(strings.TrimSpace(tok))
			if err == nil && idx >= 1 && idx <= len(clusters) && !seen[idx] {
				seen[idx] = true
				out = append(out, clusters[idx-1])
			}
		}
		return out, nil
	}
	m := NewClusterMultiModel(title, clusters)
	finalModel, err := tea.NewProgram(m).Run()
	if err != nil {
		return nil, err
	}
	res := finalModel.(ClusterMultiModel)
	if res.cancelled || !res.confirmed {
		return nil, nil
	}
	var out []protocol.OCPDiscoveredCluster
	for i, c := range res.clusters {
		if res.selected[i] {
			out = append(out, c)
		}
	}
	return out, nil
}

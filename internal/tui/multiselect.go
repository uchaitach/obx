package tui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"obtool/internal/protocol"
)

type ClusterMultiModel struct {
	title     string
	clusters  []protocol.OCPDiscoveredCluster
	selected  map[int]bool
	cursor    int
	width     int
	confirmed bool
	cancelled bool
}

func NewClusterMultiModel(title string, clusters []protocol.OCPDiscoveredCluster) ClusterMultiModel {
	sel := make(map[int]bool, len(clusters))
	for i, c := range clusters {
		if strings.EqualFold(c.Status, "RUNNING") || c.Status == "" {
			sel[i] = true
		}
	}
	return ClusterMultiModel{
		title:    title,
		clusters: clusters,
		selected: sel,
		width:    TerminalWidth(),
	}
}

func (m ClusterMultiModel) Init() tea.Cmd { return nil }

func (m ClusterMultiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
			if m.cursor+1 < len(m.clusters) {
				m.cursor++
			}
		case " ":
			if len(m.clusters) > 0 {
				m.selected[m.cursor] = !m.selected[m.cursor]
			}
		case "a":
			allSelected := true
			for i := range m.clusters {
				if !m.selected[i] {
					allSelected = false
					break
				}
			}
			for i := range m.clusters {
				m.selected[i] = !allSelected
			}
		case "enter":
			m.confirmed = true
			return m, tea.Quit
		}
	}
	return m, nil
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
	dim := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	headers := []string{"选", "集群名", "版本", "状态", "租户", "OBProxy 接入"}
	rows := make([][]string, len(m.clusters))
	for i, c := range m.clusters {
		box := "[ ]"
		if m.selected[i] {
			box = "[x]"
		}
		rows[i] = ocpClusterCells(box, c)
	}
	widths := ComputeColumnWidths(headers, rows, maxRowW, 2)
	div := dim.Render(FormatDivider(termW))

	var sb strings.Builder
	sb.WriteString("\n" + hdr.Render(m.title) + "\n")
	sb.WriteString(div + "\n")
	sb.WriteString("  " + colHdr.Render(FormatRow(headers, widths, 2)) + "\n")
	sb.WriteString(div + "\n")

	for i := range m.clusters {
		line := FormatRow(rows[i], widths, 2)
		if i == m.cursor {
			sb.WriteString(selStyle.Render("> "+line) + "\n")
		} else {
			sb.WriteString("  " + line + "\n")
		}
	}

	count := 0
	for _, v := range m.selected {
		if v {
			count++
		}
	}
	sb.WriteString(fmt.Sprintf("\n已选中 %d / %d 个集群\n", count, len(m.clusters)))
	sb.WriteString(dim.Render("方向键移动 | Space 勾选/取消 | a 全选/反选 | Enter 确认同步 | Esc 取消") + "\n")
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

package inspect

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

type topoTenantReplica struct {
	tenantName   string
	unitCount    int
	maxCPU       float64
	memBytes     int64
	hasUnit      bool
	leaderCnt    int64
	followerCnt  int64
	hasReplicas  bool
}

func (r topoTenantReplica) roleBadge() string {
	if !r.hasReplicas {
		return "[U]"
	}
	switch {
	case r.leaderCnt > 0 && r.followerCnt > 0:
		return "[L+F]"
	case r.leaderCnt > 0:
		return "[L]"
	case r.followerCnt > 0:
		return "[F]"
	default:
		return "[U]"
	}
}

func (r topoTenantReplica) roleRank() int {
	switch r.roleBadge() {
	case "[L]":
		return 0
	case "[L+F]":
		return 1
	case "[F]":
		return 2
	default:
		return 3
	}
}

func (r topoTenantReplica) specText() string {
	if !r.hasUnit {
		return "-"
	}
	cpuStr := formatCPUShort(r.maxCPU)
	memStr := FormatCompactBytes(r.memBytes)
	base := fmt.Sprintf("%sC/%s", cpuStr, memStr)
	if r.unitCount > 1 {
		return fmt.Sprintf("%s*%d", base, r.unitCount)
	}
	return base
}

type topoServerCard struct {
	region        string
	zone          string
	addr          string
	status        string
	isRS          bool
	hasCap        bool
	cpuCap        float64
	cpuAssigned   float64
	memCap        int64
	memAssigned   int64
	hasDataDisk   bool
	dataDiskCap   int64
	dataDiskInUse int64
	replicas      []topoTenantReplica
}

type topoZoneColumn struct {
	region  string
	zone    string
	servers []topoServerCard
}

func formatCPUShort(v float64) string {
	s := fmt.Sprintf("%.1f", v)
	return strings.TrimSuffix(s, ".0")
}

func cellWidth(s string) int {
	return lipgloss.Width(s)
}

func truncateCells(s string, maxW int) string {
	if maxW <= 0 || cellWidth(s) <= maxW {
		return s
	}
	if maxW <= 3 {
		var sb strings.Builder
		w := 0
		for _, r := range s {
			rw := lipgloss.Width(string(r))
			if w+rw > maxW {
				break
			}
			sb.WriteRune(r)
			w += rw
		}
		return sb.String()
	}
	limit := maxW - 3
	var sb strings.Builder
	w := 0
	for _, r := range s {
		rw := lipgloss.Width(string(r))
		if w+rw > limit {
			break
		}
		sb.WriteRune(r)
		w += rw
	}
	sb.WriteString("...")
	return sb.String()
}

func padRightCells(s string, width int) string {
	t := truncateCells(s, width)
	pad := width - cellWidth(t)
	if pad > 0 {
		return t + strings.Repeat(" ", pad)
	}
	return t
}

// buildClusterTopologyGrid renders a horizontal Region/Zone × vertical OBServer ASCII topology grid.
func buildClusterTopologyGrid(cols []topoZoneColumn, replicaUnit string, tenantFilter string) string {
	if len(cols) == 0 {
		return "(无节点数据)"
	}
	sort.Slice(cols, func(i, j int) bool {
		if cols[i].region != cols[j].region {
			return cols[i].region < cols[j].region
		}
		return cols[i].zone < cols[j].zone
	})

	const colsPerRow = 3
	var groups []string
	for start := 0; start < len(cols); start += colsPerRow {
		end := start + colsPerRow
		if end > len(cols) {
			end = len(cols)
		}
		groups = append(groups, renderTopologyRowGroup(cols[start:end], tenantFilter))
	}
	res := strings.Join(groups, "\n\n")
	if replicaUnit != "" {
		res += "\n图例: [L] 仅Leader  [L+F] 混合  [F] 仅Follower  [U] 仅Unit  |  (L/F 计数单位: " + replicaUnit + ")"
	}
	return res
}

func renderTopologyRowGroup(cols []topoZoneColumn, tenantFilter string) string {
	// Precompute formatted content lines per server in each column, then measure uniform box width.
	type renderedServer struct {
		headerLine string
		capLine    string
		repLines   []string
	}
	colRendered := make([][]renderedServer, len(cols))
	colInnerW := make([]int, len(cols))

	for ci, col := range cols {
		title := col.zone
		if col.region != "" {
			title = col.region + " / " + col.zone
		}
		innerW := cellWidth(title) + 4
		if innerW < 38 {
			innerW = 38
		}
		rsList := make([]renderedServer, 0, len(col.servers))
		for _, srv := range col.servers {
			hdr := fmt.Sprintf("%s [%s]", srv.addr, strings.ToUpper(fallbackDash(srv.status)))
			if srv.isRS {
				hdr += "[RS]"
			}
			var capLine string
			if !srv.hasCap {
				capLine = "资源容量: -"
			} else {
				capParts := []string{
					fmt.Sprintf("CPU %s/%sC", formatCPUShort(srv.cpuAssigned), formatCPUShort(srv.cpuCap)),
					fmt.Sprintf("MEM %s/%s", FormatCompactBytes(srv.memAssigned), FormatCompactBytes(srv.memCap)),
				}
				if srv.hasDataDisk && srv.dataDiskCap > 0 {
					pct := float64(srv.dataDiskInUse) * 100.0 / float64(srv.dataDiskCap)
					capParts = append(capParts, fmt.Sprintf("DISK %.0f%%", pct))
				}
				capLine = strings.Join(capParts, " | ")
			}

			reps := append([]topoTenantReplica(nil), srv.replicas...)
			sort.Slice(reps, func(i, j int) bool {
				ri, rj := reps[i].roleRank(), reps[j].roleRank()
				if ri != rj {
					return ri < rj
				}
				if reps[i].memBytes != reps[j].memBytes {
					return reps[i].memBytes > reps[j].memBytes
				}
				return reps[i].tenantName < reps[j].tenantName
			})

			// Compute aligned sub-columns inside this server card.
			nameW := 6
			specW := 4
			for _, r := range reps {
				if w := cellWidth(truncateCells(r.tenantName, 20)); w > nameW {
					nameW = w
				}
				if w := cellWidth(r.specText()); w > specW {
					specW = w
				}
			}

			var repLines []string
			if len(reps) == 0 {
				if tenantFilter != "" {
					repLines = append(repLines, "(无匹配租户副本)")
				} else {
					repLines = append(repLines, "(无业务租户副本)")
				}
			} else {
				for _, r := range reps {
					cntText := "(L:- F:-)"
					if r.hasReplicas {
						cntText = fmt.Sprintf("(L:%d F:%d)", r.leaderCnt, r.followerCnt)
					}
					badge := padRightCells(r.roleBadge(), 5)
					name := padRightCells(truncateCells(r.tenantName, 20), nameW)
					spec := padRightCells(r.specText(), specW)
					line := fmt.Sprintf("%s %s %s %s", badge, name, spec, cntText)
					repLines = append(repLines, line)
				}
			}

			if w := cellWidth(hdr); w > innerW {
				innerW = w
			}
			if w := cellWidth(capLine); w > innerW {
				innerW = w
			}
			for _, l := range repLines {
				if w := cellWidth(l); w > innerW {
					innerW = w
				}
			}
			rsList = append(rsList, renderedServer{
				headerLine: hdr,
				capLine:    capLine,
				repLines:   repLines,
			})
		}
		if innerW > 58 {
			innerW = 58
		}
		colInnerW[ci] = innerW
		colRendered[ci] = rsList
	}

	// Build each Zone column as a slice of equal-width box lines.
	colLines := make([][]string, len(cols))
	maxLines := 0
	for ci, col := range cols {
		innerW := colInnerW[ci]
		title := col.zone
		if col.region != "" {
			title = col.region + " / " + col.zone
		}
		title = truncateCells(title, innerW-2)
		dashRem := innerW + 2 - 2 - cellWidth(title) - 1
		if dashRem < 1 {
			dashRem = 1
		}
		var lines []string
		lines = append(lines, "┌─ "+title+" "+strings.Repeat("─", dashRem)+"┐")
		if len(colRendered[ci]) == 0 {
			lines = append(lines, "│ "+padRightCells("(无 OBServer)", innerW)+" │")
		}
		for si, rs := range colRendered[ci] {
			if si > 0 {
				lines = append(lines, "├"+strings.Repeat("─", innerW+2)+"┤")
			}
			lines = append(lines, "│ "+padRightCells(rs.headerLine, innerW)+" │")
			lines = append(lines, "│ "+padRightCells(rs.capLine, innerW)+" │")
			lines = append(lines, "│ "+strings.Repeat("-", innerW)+" │")
			for _, rl := range rs.repLines {
				lines = append(lines, "│ "+padRightCells(rl, innerW)+" │")
			}
		}
		lines = append(lines, "└"+strings.Repeat("─", innerW+2)+"┘")
		colLines[ci] = lines
		if len(lines) > maxLines {
			maxLines = len(lines)
		}
	}

	var sb strings.Builder
	for rowIdx := 0; rowIdx < maxLines; rowIdx++ {
		if rowIdx > 0 {
			sb.WriteByte('\n')
		}
		parts := make([]string, len(cols))
		for ci := range cols {
			boxW := colInnerW[ci] + 4
			if rowIdx < len(colLines[ci]) {
				parts[ci] = colLines[ci][rowIdx]
			} else {
				parts[ci] = strings.Repeat(" ", boxW)
			}
		}
		sb.WriteString(strings.TrimRight(strings.Join(parts, " "), " "))
	}
	return sb.String()
}

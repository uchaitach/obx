package inspect

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

const (
	resourceWarnPct = 80.0
	usageBarWidth   = 10
)

type topoTenantReplica struct {
	tenantName  string
	unitCount   int
	maxCPU      float64
	memBytes    int64
	hasUnit     bool
	leaderCnt   int64
	followerCnt int64
	hasReplicas bool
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

func (r topoTenantReplica) specText() string {
	if !r.hasUnit {
		return "-"
	}
	cnt := r.unitCount
	if cnt <= 0 {
		cnt = 1
	}
	perCPU := r.maxCPU / float64(cnt)
	perMem := r.memBytes / int64(cnt)
	base := fmt.Sprintf("%sC/%s", formatCPUShort(perCPU), FormatCompactBytes(perMem))
	if cnt > 1 {
		return fmt.Sprintf("%s x%d", base, cnt)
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
	hasLogDisk    bool
	logDiskCap    int64
	logDiskInUse  int64
	hasTenants    bool
	tenantCount   int
	hasUnits      bool
	unitCount     int
	hasReplicas   bool
	leaderCnt     int64
	followerCnt   int64
}

type topoZoneColumn struct {
	region     string
	zone       string
	zoneStatus string
	servers    []topoServerCard
}

func formatCPUShort(v float64) string {
	if v < 0 {
		v = 0
	}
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

func renderUsageBar(pct float64, width int) string {
	if width <= 0 {
		width = usageBarWidth
	}
	filled := int(math.Round(pct / 100.0 * float64(width)))
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", width-filled) + "]"
}

func formatResourceBarLine(label string, usedStr, capStr string, pct float64, ok bool) string {
	tag := fmt.Sprintf("%-4s", label)
	if !ok {
		return tag + " -"
	}
	warnMark := ""
	if pct >= resourceWarnPct {
		warnMark = "!"
	}
	return fmt.Sprintf("%s %s %s/%s (%.0f%%)%s", tag, renderUsageBar(pct, usageBarWidth), usedStr, capStr, pct, warnMark)
}

// buildClusterTopologyGrid renders a horizontal Region/Zone × vertical OBServer compact topology grid.
// Each OBServer card has a fixed 6-line layout regardless of tenant count.
func buildClusterTopologyGrid(cols []topoZoneColumn, replicaUnit string) string {
	if len(cols) == 0 {
		return "(无节点数据)"
	}
	sorted := append([]topoZoneColumn(nil), cols...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].region != sorted[j].region {
			return sorted[i].region < sorted[j].region
		}
		return sorted[i].zone < sorted[j].zone
	})

	const colsPerRow = 3
	var groups []string
	for start := 0; start < len(sorted); start += colsPerRow {
		end := start + colsPerRow
		if end > len(sorted) {
			end = len(sorted)
		}
		groups = append(groups, renderTopologyRowGroup(sorted[start:end]))
	}
	res := strings.Join(groups, "\n\n")
	if replicaUnit != "" {
		res += "\n图例: 水位条 ≥80% 标 !  |  L/F 计数单位: " + replicaUnit
	}
	return res
}

func zoneHeaderTitle(col topoZoneColumn) string {
	base := col.zone
	if col.region != "" {
		base = col.region + " / " + col.zone
	}
	nodePart := fmt.Sprintf("%d节点", len(col.servers))
	if st := strings.ToUpper(strings.TrimSpace(col.zoneStatus)); st != "" {
		return fmt.Sprintf("%s (%s · %s)", base, st, nodePart)
	}
	return fmt.Sprintf("%s (%s)", base, nodePart)
}

func renderTopologyRowGroup(cols []topoZoneColumn) string {
	type renderedServer struct {
		lines [6]string
	}
	colRendered := make([][]renderedServer, len(cols))
	colInnerW := make([]int, len(cols))

	for ci, col := range cols {
		title := zoneHeaderTitle(col)
		innerW := cellWidth(title) + 2
		if innerW < 38 {
			innerW = 38
		}
		rsList := make([]renderedServer, 0, len(col.servers))
		for _, srv := range col.servers {
			hdr := fmt.Sprintf("%s [%s]", srv.addr, strings.ToUpper(fallbackDash(srv.status)))
			if srv.isRS {
				hdr += "[RS]"
			}

			cpuOK := srv.hasCap && srv.cpuCap > 0
			cpuPct := 0.0
			if cpuOK {
				cpuPct = srv.cpuAssigned * 100.0 / srv.cpuCap
			}
			cpuLine := formatResourceBarLine("CPU", formatCPUShort(srv.cpuAssigned), formatCPUShort(srv.cpuCap)+"C", cpuPct, cpuOK)

			memOK := srv.hasCap && srv.memCap > 0
			memPct := 0.0
			if memOK {
				memPct = float64(srv.memAssigned) * 100.0 / float64(srv.memCap)
			}
			memLine := formatResourceBarLine("MEM", FormatCompactBytes(srv.memAssigned), FormatCompactBytes(srv.memCap), memPct, memOK)

			dataOK := srv.hasDataDisk && srv.dataDiskCap > 0
			dataPct := 0.0
			if dataOK {
				dataPct = float64(srv.dataDiskInUse) * 100.0 / float64(srv.dataDiskCap)
			}
			dataLine := formatResourceBarLine("DATA", FormatCompactBytes(srv.dataDiskInUse), FormatCompactBytes(srv.dataDiskCap), dataPct, dataOK)

			logOK := srv.hasLogDisk && srv.logDiskCap > 0
			logPct := 0.0
			if logOK {
				logPct = float64(srv.logDiskInUse) * 100.0 / float64(srv.logDiskCap)
			}
			logLine := formatResourceBarLine("LOG", FormatCompactBytes(srv.logDiskInUse), FormatCompactBytes(srv.logDiskCap), logPct, logOK)

			tText := "-"
			if srv.hasTenants {
				tText = strconv.Itoa(srv.tenantCount)
			}
			uText := "-"
			if srv.hasUnits {
				uText = strconv.Itoa(srv.unitCount)
			}
			lfText := "L:- F:-"
			if srv.hasReplicas {
				lfText = fmt.Sprintf("L:%d F:%d", srv.leaderCnt, srv.followerCnt)
			}
			loadLine := fmt.Sprintf("承载: %s 租户 · %s Unit · %s", tText, uText, lfText)

			rs := renderedServer{
				lines: [6]string{hdr, cpuLine, memLine, dataLine, logLine, loadLine},
			}
			for _, l := range rs.lines {
				if w := cellWidth(l); w > innerW {
					innerW = w
				}
			}
			rsList = append(rsList, rs)
		}
		if innerW > 48 {
			innerW = 48
		}
		colInnerW[ci] = innerW
		colRendered[ci] = rsList
	}

	colLines := make([][]string, len(cols))
	maxLines := 0
	for ci, col := range cols {
		innerW := colInnerW[ci]
		title := truncateCells(zoneHeaderTitle(col), innerW-2)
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
			for _, rl := range rs.lines {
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

// summarizeLocality compacts OceanBase LOCALITY strings like
// "FULL{1}@zone1, FULL{1}@zone2, READONLY{1}@zone3" into "2F1R".
func summarizeLocality(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	counts := make(map[string]int)
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if at := strings.Index(item, "@"); at >= 0 {
			item = strings.TrimSpace(item[:at])
		}
		if item == "" {
			continue
		}
		cnt := 1
		typeName := item
		if lb := strings.Index(item, "{"); lb >= 0 {
			typeName = strings.TrimSpace(item[:lb])
			if rb := strings.Index(item[lb+1:], "}"); rb >= 0 {
				inner := strings.TrimSpace(item[lb+1 : lb+1+rb])
				if n, err := strconv.Atoi(inner); err == nil && n > 0 {
					cnt = n
				}
			}
		}
		upper := strings.ToUpper(strings.TrimSpace(typeName))
		if upper == "" {
			continue
		}
		var code string
		switch upper {
		case "FULL", "F":
			code = "F"
		case "READONLY", "R":
			code = "R"
		case "LOGONLY", "L":
			code = "L"
		case "ENCRYPTION_LOGONLY", "E":
			code = "E"
		case "COLUMNSTORE", "C":
			code = "C"
		default:
			code = upper[:1]
		}
		counts[code] += cnt
	}
	if len(counts) == 0 {
		return ""
	}
	order := []string{"F", "R", "L", "E", "C"}
	seen := make(map[string]bool, len(order))
	var sb strings.Builder
	for _, k := range order {
		if n := counts[k]; n > 0 {
			sb.WriteString(strconv.Itoa(n))
			sb.WriteString(k)
			seen[k] = true
		}
	}
	var extras []string
	for k := range counts {
		if !seen[k] {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)
	for _, k := range extras {
		sb.WriteString(strconv.Itoa(counts[k]))
		sb.WriteString(k)
	}
	return sb.String()
}

func isTenantStatusNormal(st string) bool {
	u := strings.ToUpper(strings.TrimSpace(st))
	return u == "NORMAL" || u == "TENANT_STATUS_NORMAL"
}

func normalizeTenantStatusDisplay(st string) string {
	trimmed := strings.TrimSpace(st)
	if trimmed == "" {
		return "-"
	}
	u := strings.ToUpper(trimmed)
	if strings.HasPrefix(u, "TENANT_STATUS_") {
		return strings.TrimPrefix(u, "TENANT_STATUS_")
	}
	return u
}

func normalizeBuildVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "("); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

func shortBuildVersion(normalized string) string {
	if normalized == "" {
		return "-"
	}
	if idx := strings.Index(normalized, "-"); idx > 0 {
		head := normalized[:idx]
		tail := normalized[idx+1:]
		if len(tail) > 8 {
			tail = tail[:8]
		}
		if tail != "" {
			return head + "-" + tail
		}
		return head
	}
	return normalized
}

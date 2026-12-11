package tui

import (
	"strings"
)

// ComputeFullColumnWidths computes natural display-cell column widths without any truncation.
func ComputeFullColumnWidths(headers []string, rows [][]string) []int {
	numCols := len(headers)
	for _, r := range rows {
		if len(r) > numCols {
			numCols = len(r)
		}
	}
	if numCols == 0 {
		return nil
	}
	widths := make([]int, numCols)
	for i, h := range headers {
		if w := DisplayWidth(h); w > widths[i] {
			widths[i] = w
		}
	}
	for _, r := range rows {
		for i, cell := range r {
			if w := DisplayWidth(cell); w > widths[i] {
				widths[i] = w
			}
		}
	}
	for i := range widths {
		if widths[i] < 2 {
			widths[i] = 2
		}
	}
	return widths
}

// RenderTable formats headers and rows into a CJK-width-aligned plain-text table.
// When maxWidth <= 0, no column truncation is applied and all cell values remain intact.
func RenderTable(headers []string, rows [][]string, maxWidth int) string {
	return RenderTableStyled(headers, rows, nil, maxWidth)
}

// RenderTableStyled formats headers and rows with optional per-cell semantic tones.
// When maxWidth <= 0, no column truncation is applied and all cell values remain intact.
func RenderTableStyled(headers []string, rows [][]string, tones [][]CellTone, maxWidth int) string {
	var widths []int
	if maxWidth > 0 {
		widths = ComputeColumnWidths(headers, rows, maxWidth, 2)
	} else {
		widths = ComputeFullColumnWidths(headers, rows)
	}
	if len(widths) == 0 {
		return ""
	}
	th := currentTheme()
	totalW := 2 * (len(widths) - 1)
	for _, w := range widths {
		totalW += w
	}
	divW := totalW
	if maxWidth > 0 && divW > maxWidth {
		divW = maxWidth
	}
	if divW < 20 {
		divW = 20
	}

	var sb strings.Builder
	if len(headers) > 0 {
		hdrLine := strings.TrimRight(FormatRow(headers, widths, 2), " ")
		if ColorsEnabled() {
			sb.WriteString(th.colHeader.Render(hdrLine) + "\n")
			sb.WriteString(th.dim.Render(strings.Repeat("-", divW)) + "\n")
		} else {
			sb.WriteString(hdrLine + "\n")
			sb.WriteString(strings.Repeat("-", divW) + "\n")
		}
	}
	if len(rows) == 0 {
		sb.WriteString(RenderTone(ToneMuted, "(无数据)") + "\n")
		return sb.String()
	}
	for i, r := range rows {
		var rowTones []CellTone
		if i < len(tones) {
			rowTones = tones[i]
		}
		if len(rowTones) > 0 && ColorsEnabled() {
			sb.WriteString(FormatRowStyled(r, rowTones, widths, 2, true) + "\n")
		} else {
			sb.WriteString(strings.TrimRight(FormatRow(r, widths, 2), " ") + "\n")
		}
	}
	return sb.String()
}

package tui

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	"github.com/rivo/uniseg"
	"golang.org/x/term"
)

// eastAsianWidthCond treats Unicode East Asian Ambiguous characters (such as '·',
// arrows, and box-drawing symbols) as 2 cells wide so inline Bubble Tea views never
// physically wrap and leave ghost rows on CJK SSH clients (Xshell/FinalShell/MobaXterm).
var eastAsianWidthCond = &runewidth.Condition{
	EastAsianWidth:     true,
	StrictEmojiNeutral: true,
}

func graphemeDisplayWidth(cluster string) int {
	w := lipgloss.Width(cluster)
	if ew := eastAsianWidthCond.StringWidth(cluster); ew > w {
		w = ew
	}
	return w
}

func runeDisplayWidth(r rune) int {
	w := lipgloss.Width(string(r))
	if ew := eastAsianWidthCond.RuneWidth(r); ew > w {
		w = ew
	}
	return w
}

// DisplayWidth returns the conservative rendered terminal cell width of s
// (CJK=2, East Asian Ambiguous=2, ASCII=1, ANSI codes=0).
func DisplayWidth(s string) int {
	if s == "" {
		return 0
	}
	maxW := 0
	for line := range strings.SplitSeq(StripANSI(s), "\n") {
		w := lipgloss.Width(line)
		if ew := eastAsianWidthCond.StringWidth(line); ew > w {
			w = ew
		}
		if w > maxW {
			maxW = w
		}
	}
	return maxW
}

// TerminalWidth returns the current terminal column width, falling back to 100.
func TerminalWidth() int {
	for _, f := range []*os.File{os.Stdout, os.Stderr, os.Stdin} {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			return w
		}
	}
	return 100
}

// TerminalHeight returns the current terminal row height, falling back to 24.
func TerminalHeight() int {
	for _, f := range []*os.File{os.Stdout, os.Stderr, os.Stdin} {
		if _, h, err := term.GetSize(int(f.Fd())); err == nil && h > 0 {
			return h
		}
	}
	return 24
}

// ComputePageSize computes a safe visible row count that fits strictly inside termH.
func ComputePageSize(termH, overhead, minRows, maxRows int) int {
	if termH <= 0 {
		termH = 24
	}
	avail := termH - overhead
	if avail < minRows {
		avail = minRows
	}
	if maxRows > 0 && avail > maxRows {
		avail = maxRows
	}
	return avail
}

// InlineStatus prints a transient single-line status hint on stderr that can be wiped by ClearInlineStatus.
func InlineStatus(msg string) {
	if !IsShellMode() && term.IsTerminal(int(os.Stderr.Fd())) {
		fmt.Fprintf(os.Stderr, "\r\033[2K%s", msg)
		return
	}
	fmt.Fprintf(os.Stderr, "%s\n", msg)
}

// ClearInlineStatus erases the transient status line written by InlineStatus in TTY mode.
func ClearInlineStatus() {
	if !IsShellMode() && term.IsTerminal(int(os.Stderr.Fd())) {
		fmt.Fprint(os.Stderr, "\r\033[2K")
	}
}

// TruncateWidth truncates s to fit within maxWidth terminal cells using pure ASCII "..."
// to avoid East Asian ambiguous-width ellipsis rendering drift across SSH clients.
func TruncateWidth(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if DisplayWidth(s) <= maxWidth {
		return s
	}
	if maxWidth <= 3 {
		var sb strings.Builder
		w := 0
		g := uniseg.NewGraphemes(s)
		for g.Next() {
			cluster := g.Str()
			rw := graphemeDisplayWidth(cluster)
			if w+rw > maxWidth {
				break
			}
			sb.WriteString(cluster)
			w += rw
		}
		return sb.String()
	}

	limit := maxWidth - 3
	var sb strings.Builder
	w := 0
	g := uniseg.NewGraphemes(s)
	for g.Next() {
		cluster := g.Str()
		rw := graphemeDisplayWidth(cluster)
		if w+rw > limit {
			break
		}
		sb.WriteString(cluster)
		w += rw
	}
	sb.WriteString("...")
	return sb.String()
}

// PadRight pads (or truncates) s so its exact terminal cell width equals width.
func PadRight(s string, width int) string {
	if width <= 0 {
		return ""
	}
	t := TruncateWidth(s, width)
	pad := width - DisplayWidth(t)
	if pad > 0 {
		return t + strings.Repeat(" ", pad)
	}
	return t
}

// ComputeColumnWidths calculates display-cell column widths across headers and rows,
// shrinking wide columns gracefully so the table never wraps past maxTotalWidth.
func ComputeColumnWidths(headers []string, rows [][]string, maxTotalWidth, gap int) []int {
	numCols := len(headers)
	for _, r := range rows {
		if len(r) > numCols {
			numCols = len(r)
		}
	}
	if numCols == 0 {
		return nil
	}
	if gap <= 0 {
		gap = 2
	}
	if maxTotalWidth <= 0 {
		maxTotalWidth = 96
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

	// Ensure every non-empty column has at least 2 cells
	for i := range widths {
		if widths[i] < 2 {
			widths[i] = 2
		}
	}

	totalGap := gap * (numCols - 1)
	sumWidths := func() int {
		s := totalGap
		for _, w := range widths {
			s += w
		}
		return s
	}

	// Shrink gracefully if total width exceeds terminal budget.
	// Prefer shrinking the last column (typically description/accounts) first, then the widest column.
	const minColWidth = 8
	for sumWidths() > maxTotalWidth {
		excess := sumWidths() - maxTotalWidth
		last := numCols - 1
		if widths[last] > minColWidth+6 {
			shrink := excess
			if widths[last]-shrink < minColWidth+6 {
				shrink = widths[last] - (minColWidth + 6)
			}
			widths[last] -= shrink
			continue
		}
		// Find widest shrinkable column
		widestIdx := -1
		widestVal := minColWidth
		for i, w := range widths {
			if w > widestVal {
				widestVal = w
				widestIdx = i
			}
		}
		if widestIdx == -1 {
			break
		}
		widths[widestIdx]--
	}

	return widths
}

// FormatRow formats cells into an aligned single line using precomputed display-cell widths.
func FormatRow(cells []string, widths []int, gap int) string {
	if len(widths) == 0 {
		return ""
	}
	sep := strings.Repeat(" ", gap)
	parts := make([]string, len(widths))
	for i, w := range widths {
		val := ""
		if i < len(cells) {
			val = cells[i]
		}
		parts[i] = PadRight(val, w)
	}
	return strings.Join(parts, sep)
}

// ColumnsTotalWidth returns the total display-cell width occupied by widths separated by gap spaces.
func ColumnsTotalWidth(widths []int, gap int) int {
	if len(widths) == 0 {
		return 0
	}
	if gap < 0 {
		gap = 0
	}
	total := gap * (len(widths) - 1)
	for _, w := range widths {
		total += w
	}
	return total
}

// FormatDivider returns a compact ASCII horizontal divider constrained to terminal width (capped at 120)
// for short prompts, confirmations, and simple forms.
func FormatDivider(termWidth int) string {
	w := termWidth - 2
	if w < 40 {
		w = 40
	}
	if w > 120 {
		w = 120
	}
	return strings.Repeat("-", w)
}

// FormatFullDivider returns an ASCII horizontal divider spanning the full terminal width without a 120-col cap
// for detail viewers and wide content screens.
func FormatFullDivider(termWidth int) string {
	w := termWidth - 2
	if w < 40 {
		w = 40
	}
	return strings.Repeat("-", w)
}

// FormatFitDivider returns an ASCII horizontal divider sized to fit contentWidth within termWidth,
// avoiding both stubby lines under wide tables and sprawling empty lines under compact menus.
func FormatFitDivider(contentWidth, termWidth int) string {
	maxW := termWidth - 2
	if maxW < 40 {
		maxW = 40
	}
	if contentWidth <= 0 {
		return FormatDivider(termWidth)
	}
	w := contentWidth
	minW := 60
	if minW > maxW {
		minW = maxW
	}
	if w < minW {
		w = minW
	}
	if w > maxW {
		w = maxW
	}
	return strings.Repeat("-", w)
}

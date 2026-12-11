package tui

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/charmbracelet/lipgloss"
)

// CellTone represents semantic coloring applied to table cells or status badges.
type CellTone int

const (
	ToneDefault CellTone = iota
	ToneSuccess
	ToneWarn
	ToneError
	ToneInfo
	ToneMuted
)

// NoticeLevel represents the severity of an inline flash notice banner.
type NoticeLevel int

const (
	NoticeInfo NoticeLevel = iota
	NoticeSuccess
	NoticeWarn
	NoticeError
)

// Notice represents a transient one-shot feedback banner rendered above the next menu/list.
type Notice struct {
	Level NoticeLevel
	Text  string
	Hint  string
}

var (
	ansiCSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

	uiStateMu   sync.Mutex
	sessionEnv  string
	sessionUser string
	sessionRole string
	breadcrumbs []string
	nextNotice  *Notice
)

// ColorsEnabled reports whether ANSI styling should be emitted.
// Returns false in --ui shell mode or when NO_COLOR is set.
func ColorsEnabled() bool {
	if IsShellMode() {
		return false
	}
	if _, ok := os.LookupEnv("NO_COLOR"); ok && os.Getenv("NO_COLOR") != "" {
		return false
	}
	return true
}

// StripANSI removes ANSI CSI escape sequences from s.
func StripANSI(s string) string {
	return ansiCSIRe.ReplaceAllString(s, "")
}

// PromptHint returns shellHint when running in shell mode and tuiHint in inline TUI mode.
func PromptHint(tuiHint, shellHint string) string {
	if IsShellMode() {
		return shellHint
	}
	return tuiHint
}

type themeStyles struct {
	title      lipgloss.Style
	colHeader  lipgloss.Style
	selected   lipgloss.Style
	action     lipgloss.Style
	dim        lipgloss.Style
	success    lipgloss.Style
	warn       lipgloss.Style
	err        lipgloss.Style
	info       lipgloss.Style
	envProd    lipgloss.Style
	envTest    lipgloss.Style
	breadcrumb lipgloss.Style
	badge      lipgloss.Style
}

func currentTheme() themeStyles {
	if !ColorsEnabled() {
		plain := lipgloss.NewStyle()
		return themeStyles{
			title:      plain,
			colHeader:  plain,
			selected:   plain,
			action:     plain,
			dim:        plain,
			success:    plain,
			warn:       plain,
			err:        plain,
			info:       plain,
			envProd:    plain,
			envTest:    plain,
			breadcrumb: plain,
			badge:      plain,
		}
	}
	return themeStyles{
		title:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39")),
		colHeader:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("250")),
		selected:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57")),
		action:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42")),
		dim:        lipgloss.NewStyle().Foreground(lipgloss.Color("244")),
		success:    lipgloss.NewStyle().Foreground(lipgloss.Color("42")),
		warn:       lipgloss.NewStyle().Foreground(lipgloss.Color("214")),
		err:        lipgloss.NewStyle().Foreground(lipgloss.Color("196")),
		info:       lipgloss.NewStyle().Foreground(lipgloss.Color("39")),
		envProd:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color("196")).Padding(0, 1),
		envTest:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color("36")).Padding(0, 1),
		breadcrumb: lipgloss.NewStyle().Foreground(lipgloss.Color("246")),
		badge:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214")),
	}
}

// RenderTone styles plain text according to a semantic CellTone, respecting NO_COLOR and shell mode.
func RenderTone(tone CellTone, text string) string {
	if text == "" || tone == ToneDefault || !ColorsEnabled() {
		return text
	}
	th := currentTheme()
	switch tone {
	case ToneSuccess:
		return th.success.Render(text)
	case ToneWarn:
		return th.warn.Render(text)
	case ToneError:
		return th.err.Render(text)
	case ToneInfo:
		return th.info.Render(text)
	case ToneMuted:
		return th.dim.Render(text)
	default:
		return text
	}
}

// SetSessionContext records the active environment and user identity for context headers.
func SetSessionContext(env, osUser, role string) {
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	sessionEnv = strings.TrimSpace(env)
	sessionUser = strings.TrimSpace(osUser)
	sessionRole = strings.TrimSpace(role)
}

// ResetSessionContext clears session context, breadcrumbs, and pending notices.
func ResetSessionContext() {
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	sessionEnv = ""
	sessionUser = ""
	sessionRole = ""
	breadcrumbs = nil
	nextNotice = nil
}

// PushBreadcrumb appends a navigation segment to the active breadcrumb trail and returns an idempotent pop function.
func PushBreadcrumb(label string) func() {
	label = strings.TrimSpace(label)
	if label == "" {
		return func() {}
	}
	uiStateMu.Lock()
	breadcrumbs = append(breadcrumbs, label)
	idx := len(breadcrumbs) - 1
	uiStateMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			uiStateMu.Lock()
			defer uiStateMu.Unlock()
			if idx >= 0 && idx < len(breadcrumbs) {
				breadcrumbs = breadcrumbs[:idx]
			}
		})
	}
}

// CurrentBreadcrumb returns the current breadcrumb path joined by " › ".
func CurrentBreadcrumb() string {
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	if len(breadcrumbs) == 0 {
		return ""
	}
	return strings.Join(breadcrumbs, " › ")
}

// BreadcrumbDepth returns the active navigation depth (0 when outside any parent menu).
func BreadcrumbDepth() int {
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	return len(breadcrumbs)
}

// RefreshRetryHint returns the mode-accurate manual refresh retry hint for the given search mode.
func RefreshRetryHint(mode SearchMode) string {
	if IsShellMode() {
		return "可输入 r 重试刷新"
	}
	if mode == SearchImmediate {
		return "可按 Ctrl+R 重试刷新"
	}
	return "可按 r 重试刷新"
}

// RefreshOrBackHint returns the mode-accurate refresh-or-back hint for the given search mode.
func RefreshOrBackHint(mode SearchMode) string {
	if IsShellMode() {
		return "输入 r 重试刷新，或输入 0 返回列表刷新"
	}
	if mode == SearchImmediate {
		return "按 Ctrl+R 重试刷新，或按 Esc 返回列表刷新"
	}
	return "按 r 重试刷新，或按 Esc 返回列表刷新"
}

func snapshotContext() (env, user, role string, crumbs []string) {
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	if len(breadcrumbs) > 0 {
		crumbs = append([]string(nil), breadcrumbs...)
	}
	return sessionEnv, sessionUser, sessionRole, crumbs
}

// RenderContextBar renders the compact single-line environment badge + breadcrumb trail.
// Returns "" when neither session environment nor breadcrumbs have been initialized.
func RenderContextBar(termW int) string {
	env, _, _, crumbs := snapshotContext()
	if env == "" && len(crumbs) == 0 {
		return ""
	}
	if termW <= 0 {
		termW = 100
	}
	maxW := termW - 2
	if maxW < 24 {
		maxW = 24
	}
	th := currentTheme()

	var envPlain, envStyled string
	if env != "" {
		upper := strings.ToUpper(env)
		if ColorsEnabled() {
			envPlain = " " + upper + " "
			if strings.EqualFold(env, "prod") {
				envStyled = th.envProd.Render(upper)
			} else {
				envStyled = th.envTest.Render(upper)
			}
		} else {
			envPlain = "[" + upper + "]"
			envStyled = envPlain
		}
	}

	crumbText := formatBreadcrumbsFit(crumbs, maxW-DisplayWidth(envPlain)-2)
	if envStyled == "" {
		return th.breadcrumb.Render(crumbText)
	}
	if crumbText == "" {
		return envStyled
	}
	return envStyled + "  " + th.breadcrumb.Render(crumbText)
}

func formatBreadcrumbsFit(crumbs []string, budget int) string {
	if len(crumbs) == 0 {
		return ""
	}
	full := strings.Join(crumbs, " › ")
	if budget <= 0 || DisplayWidth(full) <= budget {
		return full
	}
	// Preserve trailing segments (at least the last 2 if possible) by eliding from the left.
	for start := 1; start < len(crumbs); start++ {
		candidate := "... › " + strings.Join(crumbs[start:], " › ")
		if DisplayWidth(candidate) <= budget {
			return candidate
		}
	}
	return TruncateWidth(crumbs[len(crumbs)-1], budget)
}

// SetNextNotice queues a one-shot inline notice for the next interactive menu/selector.
func SetNextNotice(n Notice) {
	if strings.TrimSpace(n.Text) == "" {
		return
	}
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	cp := n
	nextNotice = &cp
}

// SetSuccessNotice queues a success inline notice.
func SetSuccessNotice(text string) {
	SetNextNotice(Notice{Level: NoticeSuccess, Text: text})
}

// SetWarnNotice queues a warning inline notice with optional actionable hint.
func SetWarnNotice(text, hint string) {
	SetNextNotice(Notice{Level: NoticeWarn, Text: text, Hint: hint})
}

// SetErrorNotice queues an error inline notice with optional actionable hint.
func SetErrorNotice(text, hint string) {
	SetNextNotice(Notice{Level: NoticeError, Text: text, Hint: hint})
}

// SetInfoNotice queues an informational inline notice.
func SetInfoNotice(text string) {
	SetNextNotice(Notice{Level: NoticeInfo, Text: text})
}

// ConsumeNotice pops and returns any queued one-shot inline notice.
func ConsumeNotice() *Notice {
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	n := nextNotice
	nextNotice = nil
	return n
}

// ClearNotice drops any queued inline notice without returning it.
func ClearNotice() {
	uiStateMu.Lock()
	defer uiStateMu.Unlock()
	nextNotice = nil
}

// FormatNotice renders a notice with semantic icon/color and optional hint.
func FormatNotice(n Notice, maxWidth int) string {
	if strings.TrimSpace(n.Text) == "" {
		return ""
	}
	var icon string
	var tone CellTone
	switch n.Level {
	case NoticeSuccess:
		icon = "✓"
		tone = ToneSuccess
	case NoticeWarn:
		icon = "!"
		tone = ToneWarn
	case NoticeError:
		icon = "✗"
		tone = ToneError
	default:
		icon = "●"
		tone = ToneInfo
	}
	line := icon + " " + strings.TrimSpace(n.Text)
	if maxWidth > 0 {
		line = TruncateWidth(line, maxWidth)
	}
	out := RenderTone(tone, line)
	if hint := strings.TrimSpace(n.Hint); hint != "" {
		hintLine := "  ↳ " + hint
		if maxWidth > 0 {
			hintLine = TruncateWidth(hintLine, maxWidth)
		}
		out += "\n" + RenderTone(ToneMuted, hintLine)
	}
	return out
}

// PrintNotice writes a formatted semantic notice to w.
func PrintNotice(w io.Writer, n Notice) {
	if w == nil || strings.TrimSpace(n.Text) == "" {
		return
	}
	fmt.Fprintln(w, FormatNotice(n, 0))
}

// FlushNotice consumes and prints any pending inline notice to w.
// Returns true if a notice was printed.
func FlushNotice(w io.Writer) bool {
	n := ConsumeNotice()
	if n == nil || strings.TrimSpace(n.Text) == "" {
		return false
	}
	PrintNotice(w, *n)
	return true
}

// NoticeLines returns the line count occupied by a rendered notice (for viewport overhead budgeting).
func NoticeLines(n *Notice) int {
	if n == nil || strings.TrimSpace(n.Text) == "" {
		return 0
	}
	if strings.TrimSpace(n.Hint) != "" {
		return 2
	}
	return 1
}

// FormatRowStyled formats cells using precomputed widths while applying optional per-cell tones.
// Cells are truncated and padded as plain text first so ANSI escapes never affect alignment.
func FormatRowStyled(cells []string, tones []CellTone, widths []int, gap int, styled bool) string {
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
		padded := PadRight(val, w)
		if styled && i < len(tones) && tones[i] != ToneDefault {
			parts[i] = RenderTone(tones[i], padded)
		} else {
			parts[i] = padded
		}
	}
	return strings.Join(parts, sep)
}

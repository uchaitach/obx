package tui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

// ErrCancelled is returned when a user cancels an interactive prompt via Esc or Ctrl+C.
var ErrCancelled = errors.New("cancelled")

type inputModel struct {
	title      string
	subtitle   string
	input      textinput.Model
	validate   func(string) error
	isPassword bool
	errMsg     string
	width      int
	confirmed  bool
	cancelled  bool
	quitting   bool
}

func newInputModel(title, subtitle, placeholder, initialVal string, validate func(string) error) inputModel {
	return newInputModelWithMode(title, subtitle, placeholder, initialVal, false, validate)
}

func newPasswordModel(title, subtitle, placeholder string) inputModel {
	return newInputModelWithMode(title, subtitle, placeholder, "", true, nil)
}

func newInputModelWithMode(title, subtitle, placeholder, initialVal string, isPassword bool, validate func(string) error) inputModel {
	ti := textinput.New()
	if placeholder != "" {
		ti.Placeholder = placeholder
	} else if isPassword {
		ti.Placeholder = "输入密码后按 Enter 确认，Ctrl+U 清空，Esc 返回..."
	} else {
		ti.Placeholder = "输入内容后按 Enter 确认，Ctrl+U 清空，Esc 返回..."
	}
	if isPassword {
		ti.EchoMode = textinput.EchoPassword
		ti.EchoCharacter = '*'
	}
	// Leave ti.Width = 0 to avoid bubbles v0.20.0 placeholderView slice panic with multi-cell CJK text.
	if initialVal != "" && !isPassword {
		ti.SetValue(initialVal)
		ti.CursorEnd()
	}
	ti.Focus()

	return inputModel{
		title:      title,
		subtitle:   subtitle,
		input:      ti,
		validate:   validate,
		isPassword: isPassword,
		width:      TerminalWidth(),
	}
}

func (m inputModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m inputModel) rawValue() string {
	if m.isPassword {
		return strings.TrimRight(m.input.Value(), "\r\n")
	}
	return strings.TrimSpace(m.input.Value())
}

func (m inputModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		return m, nil
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			m.cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "ctrl+u":
			m.input.SetValue("")
			m.errMsg = ""
			return m, nil
		case "enter":
			val := m.rawValue()
			if m.validate != nil {
				if err := m.validate(val); err != nil {
					m.errMsg = err.Error()
					return m, nil
				}
			}
			m.confirmed = true
			m.quitting = true
			return m, tea.Quit
		}
	}

	prev := m.input.Value()
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	if m.input.Value() != prev {
		m.errMsg = ""
	}
	return m, cmd
}

func (m inputModel) View() string {
	if m.quitting {
		return ""
	}
	termW := m.width
	if termW <= 0 {
		termW = 100
	}

	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	subStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	var sb strings.Builder
	sb.WriteString("\n" + titleStyle.Render(TruncateWidth(m.title, termW-2)) + "\n")
	if m.subtitle != "" {
		for _, line := range strings.Split(m.subtitle, "\n") {
			sb.WriteString(subStyle.Render(TruncateWidth(line, termW-2)) + "\n")
		}
	}
	sb.WriteString(dimStyle.Render(FormatDivider(termW)) + "\n")
	sb.WriteString("> " + m.input.View() + "\n")
	if m.errMsg != "" {
		sb.WriteString(errStyle.Render("✗ "+TruncateWidth(m.errMsg, termW-4)) + "\n")
	}
	sb.WriteString("\n" + dimStyle.Render("Enter 确认 | Ctrl+U 清空内容 | Esc 返回上一步") + "\n")
	return sb.String()
}

// PromptInput displays a single-line Inline TUI text prompt with Esc back-navigation,
// Ctrl+U clear, optional validation, and automatic viewport cleanup on exit.
// Returns (value, cancelled, error).
func PromptInput(title, subtitle, placeholder, initialVal string, validate func(string) error) (string, bool, error) {
	if IsShellMode() || !term.IsTerminal(int(os.Stdin.Fd())) {
		return promptInputShell(os.Stdin, os.Stderr, title, subtitle, initialVal, validate)
	}
	m := newInputModel(title, subtitle, placeholder, initialVal, validate)
	fm, err := tea.NewProgram(m).Run()
	if err != nil {
		return initialVal, false, err
	}
	res := fm.(inputModel)
	if res.cancelled || !res.confirmed {
		return initialVal, true, nil
	}
	return res.rawValue(), false, nil
}

func promptInputShell(r io.Reader, w io.Writer, title, subtitle, initialVal string, validate func(string) error) (string, bool, error) {
	reader := bufio.NewReader(r)
	for {
		if subtitle != "" {
			fmt.Fprintf(w, "\n%s (%s)\n", title, subtitle)
		}
		if initialVal != "" {
			fmt.Fprintf(w, "%s [默认: %s] (输入 - 清空 | < 返回): ", title, initialVal)
		} else {
			fmt.Fprintf(w, "%s (输入 < 返回): ", title)
		}
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return initialVal, true, nil
		}
		val := strings.TrimSpace(line)
		if val == "<" {
			return initialVal, true, nil
		}
		if val == "-" {
			val = ""
		} else if val == "" {
			val = initialVal
		}
		if validate != nil {
			if verr := validate(val); verr != nil {
				fmt.Fprintf(w, "[!] 输入无效: %v\n", verr)
				continue
			}
		}
		return val, false, nil
	}
}

// PromptPassword displays a masked Inline TUI password prompt with Esc cancellation,
// Ctrl+U clear, and automatic viewport cleanup. Does not trim leading/trailing spaces
// in the submitted password. Falls back to term.ReadPassword / stdin in shell or non-TTY mode.
func PromptPassword(title, subtitle, placeholder string) (string, bool, error) {
	return PromptPasswordValidated(title, subtitle, placeholder, nil)
}

// PromptPasswordValidated displays a masked password prompt with optional validation.
func PromptPasswordValidated(title, subtitle, placeholder string, validate func(string) error) (string, bool, error) {
	if IsShellMode() || !term.IsTerminal(int(os.Stdin.Fd())) {
		return promptPasswordFallback(os.Stdin, os.Stderr, title, subtitle, validate)
	}
	m := newInputModelWithMode(title, subtitle, placeholder, "", true, validate)
	fm, err := tea.NewProgram(m).Run()
	if err != nil {
		return "", false, err
	}
	res := fm.(inputModel)
	if res.cancelled || !res.confirmed {
		return "", true, nil
	}
	return res.rawValue(), false, nil
}

func promptPasswordFallback(r io.Reader, w io.Writer, title, subtitle string, validate func(string) error) (string, bool, error) {
	var reader *bufio.Reader
	for {
		if subtitle != "" {
			fmt.Fprintf(w, "\n%s (%s)\n", title, subtitle)
		}
		trimmed := strings.TrimRight(title, " ")
		if strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "：") {
			fmt.Fprintf(w, "%s ", trimmed)
		} else {
			fmt.Fprintf(w, "%s: ", trimmed)
		}
		fd := int(os.Stdin.Fd())
		var pwd string
		if r == os.Stdin && term.IsTerminal(fd) {
			b, err := term.ReadPassword(fd)
			fmt.Fprintln(w)
			if err != nil {
				return "", true, err
			}
			pwd = string(b)
		} else {
			if reader == nil {
				reader = bufio.NewReader(r)
			}
			line, err := reader.ReadString('\n')
			if err != nil && len(line) == 0 {
				return "", true, err
			}
			pwd = strings.TrimRight(line, "\r\n")
		}
		if pwd == "<" {
			return "", true, nil
		}
		if validate != nil {
			if verr := validate(pwd); verr != nil {
				fmt.Fprintf(w, "[!] 输入无效: %v\n", verr)
				continue
			}
		}
		return pwd, false, nil
	}
}

type confirmModel struct {
	title     string
	subtitle  string
	cursorYes bool
	width     int
	confirmed bool
	cancelled bool
	quitting  bool
}

func newConfirmModel(title, subtitle string, defaultYes bool) confirmModel {
	return confirmModel{
		title:     title,
		subtitle:  subtitle,
		cursorYes: defaultYes,
		width:     TerminalWidth(),
	}
}

func (m confirmModel) Init() tea.Cmd {
	return nil
}

func (m confirmModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
			m.quitting = true
			return m, tea.Quit
		case "up", "down", "left", "right", "j", "k", "h", "l", "tab":
			m.cursorYes = !m.cursorYes
			return m, nil
		case "y", "Y":
			m.cursorYes = true
			m.confirmed = true
			m.quitting = true
			return m, tea.Quit
		case "n", "N":
			m.cursorYes = false
			m.confirmed = true
			m.quitting = true
			return m, tea.Quit
		case "enter":
			m.confirmed = true
			m.quitting = true
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m confirmModel) View() string {
	if m.quitting {
		return ""
	}
	termW := m.width
	if termW <= 0 {
		termW = 100
	}

	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	subStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	selectedStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("27")).Padding(0, 1)
	normalStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Padding(0, 1)

	var sb strings.Builder
	sb.WriteString("\n" + titleStyle.Render(TruncateWidth(m.title, termW-2)) + "\n")
	if m.subtitle != "" {
		for _, line := range strings.Split(m.subtitle, "\n") {
			sb.WriteString(subStyle.Render(TruncateWidth(line, termW-2)) + "\n")
		}
	}
	sb.WriteString(dimStyle.Render(FormatDivider(termW)) + "\n")

	yesLabel := "是 (y)"
	noLabel := "否 (n)"
	if m.cursorYes {
		sb.WriteString("  " + selectedStyle.Render("▸ "+yesLabel) + "\n")
		sb.WriteString("  " + normalStyle.Render("  "+noLabel) + "\n")
	} else {
		sb.WriteString("  " + normalStyle.Render("  "+yesLabel) + "\n")
		sb.WriteString("  " + selectedStyle.Render("▸ "+noLabel) + "\n")
	}
	sb.WriteString("\n" + dimStyle.Render("方向键/Tab 切换 | y/n 快捷确认 | Enter 确认 | Esc 取消") + "\n")
	return sb.String()
}

// PromptConfirm renders an inline confirmation dialog supporting arrow keys, y/n shortcuts,
// Enter to accept default, and Esc to cancel. Returns (yes, cancelled, error).
func PromptConfirm(title, subtitle string, defaultYes bool) (bool, bool, error) {
	if IsShellMode() || !term.IsTerminal(int(os.Stdin.Fd())) {
		return promptConfirmShell(os.Stdin, os.Stderr, title, subtitle, defaultYes)
	}
	m := newConfirmModel(title, subtitle, defaultYes)
	fm, err := tea.NewProgram(m).Run()
	if err != nil {
		return false, false, err
	}
	res := fm.(confirmModel)
	if res.cancelled || !res.confirmed {
		return false, true, nil
	}
	return res.cursorYes, false, nil
}

func promptConfirmShell(r io.Reader, w io.Writer, title, subtitle string, defaultYes bool) (bool, bool, error) {
	if subtitle != "" {
		fmt.Fprintf(w, "\n%s\n", subtitle)
	}
	defHint := "[y/N]"
	if defaultYes {
		defHint = "[Y/n]"
	}
	fmt.Fprintf(w, "%s %s (输入 < 返回): ", title, defHint)
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && len(line) == 0 {
		return false, true, nil
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "<" {
		return false, true, nil
	}
	if ans == "" {
		return defaultYes, false, nil
	}
	return ans == "y" || ans == "yes", false, nil
}

// PromptTypedConfirm enforces typing an exact target string to confirm a destructive action.
// Empty Enter or Esc cancels cleanly and returns (false, nil).
func PromptTypedConfirm(title, warning, expected string, alternatives ...string) (bool, error) {
	if IsShellMode() || !term.IsTerminal(int(os.Stdin.Fd())) {
		return promptTypedConfirmShell(os.Stdin, os.Stderr, title, warning, expected, alternatives...)
	}
	subtitle := warning
	if subtitle != "" {
		subtitle += "\n"
	}
	subtitle += fmt.Sprintf("请输入 %q 确认（直接回车或按 Esc 取消）", expected)
	val, cancelled, err := PromptInput(title, subtitle, fmt.Sprintf("输入 %s 确认，或 Esc 取消", expected), "", func(v string) error {
		if v == "" || typedConfirmMatches(v, expected, alternatives) {
			return nil
		}
		return fmt.Errorf("输入不匹配，请准确输入 %q 或按 Esc 取消", expected)
	})
	if err != nil {
		return false, err
	}
	if cancelled || !typedConfirmMatches(val, expected, alternatives) {
		return false, nil
	}
	return true, nil
}

func promptTypedConfirmShell(r io.Reader, w io.Writer, title, warning, expected string, alternatives ...string) (bool, error) {
	fmt.Fprintf(w, "\n[!] %s\n", title)
	if warning != "" {
		for _, line := range strings.Split(warning, "\n") {
			fmt.Fprintf(w, "    %s\n", line)
		}
	}
	fmt.Fprintf(w, "    请输入 %q 确认（回车或 < 取消）: ", expected)
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && len(line) == 0 {
		return false, nil
	}
	val := strings.TrimSpace(line)
	if val == "<" || !typedConfirmMatches(val, expected, alternatives) {
		return false, nil
	}
	return true, nil
}

func typedConfirmMatches(input, expected string, alternatives []string) bool {
	if input == "" {
		return false
	}
	if input == expected {
		return true
	}
	for _, alternative := range alternatives {
		if input == alternative {
			return true
		}
	}
	return false
}

type multilineModel struct {
	title     string
	subtitle  string
	area      textarea.Model
	validate  func(string) error
	errMsg    string
	width     int
	confirmed bool
	cancelled bool
	quitting  bool
}

func newMultilineModel(title, subtitle, placeholder string, validate func(string) error) multilineModel {
	ta := textarea.New()
	if placeholder != "" {
		ta.Placeholder = placeholder
	} else {
		ta.Placeholder = "请粘贴或输入 SQL / key=value 文本，完成后按 Ctrl+D 提交..."
	}
	w := TerminalWidth() - 4
	if w < 50 {
		w = 50
	}
	if w > 100 {
		w = 100
	}
	ta.SetWidth(w)
	ta.SetHeight(10)
	ta.CharLimit = 0
	ta.ShowLineNumbers = true
	ta.Focus()

	return multilineModel{
		title:    title,
		subtitle: subtitle,
		area:     ta,
		validate: validate,
		width:    TerminalWidth(),
	}
}

func (m multilineModel) Init() tea.Cmd {
	return textarea.Blink
}

func (m multilineModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
			w := msg.Width - 4
			if w < 40 {
				w = 40
			}
			if w > 110 {
				w = 110
			}
			m.area.SetWidth(w)
		}
		return m, nil
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			m.cancelled = true
			m.quitting = true
			return m, tea.Quit
		case "ctrl+u":
			m.area.Reset()
			m.errMsg = ""
			return m, nil
		case "ctrl+d", "ctrl+s":
			val := strings.TrimSpace(m.area.Value())
			if m.validate != nil {
				if err := m.validate(val); err != nil {
					m.errMsg = err.Error()
					return m, nil
				}
			}
			m.confirmed = true
			m.quitting = true
			return m, tea.Quit
		}
	}

	prev := m.area.Value()
	var cmd tea.Cmd
	m.area, cmd = m.area.Update(msg)
	if m.area.Value() != prev {
		m.errMsg = ""
	}
	return m, cmd
}

func (m multilineModel) View() string {
	if m.quitting {
		return ""
	}
	termW := m.width
	if termW <= 0 {
		termW = 100
	}
	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	subStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	var sb strings.Builder
	sb.WriteString("\n" + titleStyle.Render(TruncateWidth(m.title, termW-2)) + "\n")
	if m.subtitle != "" {
		for _, line := range strings.Split(m.subtitle, "\n") {
			sb.WriteString(subStyle.Render(TruncateWidth(line, termW-2)) + "\n")
		}
	}
	sb.WriteString(dimStyle.Render(FormatDivider(termW)) + "\n")
	sb.WriteString(m.area.View() + "\n")
	if m.errMsg != "" {
		sb.WriteString(errStyle.Render("✗ "+TruncateWidth(m.errMsg, termW-4)) + "\n")
	}
	sb.WriteString("\n" + dimStyle.Render("Enter 换行 | Ctrl+D / Ctrl+S 提交 | Ctrl+U 清空 | Esc 取消返回") + "\n")
	return sb.String()
}

// PromptMultilineInput 展示支持直接粘贴的多行文本输入框（Ctrl+D/Ctrl+S 提交，Esc 取消）。
func PromptMultilineInput(title, subtitle, placeholder string, validate func(string) error) (string, bool, error) {
	if IsShellMode() || !term.IsTerminal(int(os.Stdin.Fd())) {
		return promptMultilineShell(os.Stdin, os.Stderr, title, subtitle, validate)
	}
	m := newMultilineModel(title, subtitle, placeholder, validate)
	fm, err := tea.NewProgram(m).Run()
	if err != nil {
		return "", false, err
	}
	res := fm.(multilineModel)
	if res.cancelled || !res.confirmed {
		return "", true, nil
	}
	return strings.TrimSpace(res.area.Value()), false, nil
}

func promptMultilineShell(r io.Reader, w io.Writer, title, subtitle string, validate func(string) error) (string, bool, error) {
	fmt.Fprintf(w, "\n%s\n", title)
	if subtitle != "" {
		fmt.Fprintf(w, "%s\n", subtitle)
	}
	fmt.Fprintln(w, "请逐行输入或粘贴内容，单独输入 END 或 . 并回车提交（输入 < 取消）:")
	scanner := bufio.NewScanner(r)
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "<" && len(lines) == 0 {
			return "", true, nil
		}
		if trimmed == "END" || trimmed == "." {
			break
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return "", false, err
	}
	val := strings.TrimSpace(strings.Join(lines, "\n"))
	if validate != nil {
		if err := validate(val); err != nil {
			return "", false, err
		}
	}
	return val, false, nil
}

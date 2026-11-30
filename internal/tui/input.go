package tui

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

type inputModel struct {
	title     string
	subtitle  string
	input     textinput.Model
	validate  func(string) error
	errMsg    string
	width     int
	confirmed bool
	cancelled bool
	quitting  bool
}

func newInputModel(title, subtitle, placeholder, initialVal string, validate func(string) error) inputModel {
	ti := textinput.New()
	if placeholder != "" {
		ti.Placeholder = placeholder
	} else {
		ti.Placeholder = "输入内容后按 Enter 确认，Ctrl+U 清空，Esc 返回..."
	}
	// Leave ti.Width = 0 to avoid bubbles v0.20.0 placeholderView slice panic with multi-cell CJK text.
	if initialVal != "" {
		ti.SetValue(initialVal)
		ti.CursorEnd()
	}
	ti.Focus()

	return inputModel{
		title:    title,
		subtitle: subtitle,
		input:    ti,
		validate: validate,
		width:    TerminalWidth(),
	}
}

func (m inputModel) Init() tea.Cmd {
	return textinput.Blink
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
			val := strings.TrimSpace(m.input.Value())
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
		sb.WriteString(subStyle.Render(TruncateWidth(m.subtitle, termW-2)) + "\n")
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
		return promptInputShell(title, subtitle, initialVal, validate)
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
	return strings.TrimSpace(res.input.Value()), false, nil
}

func promptInputShell(title, subtitle, initialVal string, validate func(string) error) (string, bool, error) {
	reader := bufio.NewReader(os.Stdin)
	for {
		if subtitle != "" {
			fmt.Fprintf(os.Stderr, "\n%s (%s)\n", title, subtitle)
		}
		if initialVal != "" {
			fmt.Fprintf(os.Stderr, "%s [默认: %s] (输入 - 清空 | < 返回): ", title, initialVal)
		} else {
			fmt.Fprintf(os.Stderr, "%s (输入 < 返回): ", title)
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
				fmt.Fprintf(os.Stderr, "[!] 输入无效: %v\n", verr)
				continue
			}
		}
		return val, false, nil
	}
}

package tui

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

func sendKeys(m tea.Model, keys ...tea.KeyMsg) tea.Model {
	for _, k := range keys {
		m, _ = m.Update(k)
	}
	return m
}

func typeRunes(m tea.Model, s string) tea.Model {
	for _, r := range s {
		m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return m
}

func TestInputModelValidationCtrlUAndEsc(t *testing.T) {
	m := newInputModel("输入端口", "默认 2883", "输入中文占位提示不越界", "", func(v string) error {
		if v != "2883" {
			return errors.New("必须是 2883")
		}
		return nil
	})

	// Ensure CJK placeholder with Width=0 renders cleanly
	view := m.View()
	if !strings.Contains(view, "输入端口") {
		t.Fatalf("expected title in view, got %q", view)
	}

	// Type invalid value -> enter -> error shown, not quitting
	var tm tea.Model = m
	tm = typeRunes(tm, "bad")
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	im := tm.(inputModel)
	if im.confirmed || im.quitting || im.errMsg != "必须是 2883" {
		t.Fatalf("expected validation error without quitting, got %+v", im)
	}

	// Type one rune -> clears error
	tm = typeRunes(tm, "1")
	im = tm.(inputModel)
	if im.errMsg != "" {
		t.Fatalf("expected error cleared on edit, got %q", im.errMsg)
	}

	// Ctrl+U clears input
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	im = tm.(inputModel)
	if im.input.Value() != "" {
		t.Fatalf("expected empty value after Ctrl+U, got %q", im.input.Value())
	}

	// Valid value -> Enter confirms and clears View
	tm = typeRunes(tm, "2883")
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	im = tm.(inputModel)
	if !im.confirmed || im.cancelled || im.rawValue() != "2883" || im.View() != "" {
		t.Fatalf("expected clean confirm and empty view, got %+v", im)
	}

	// Esc cancels
	mEsc := newInputModel("标题", "", "", "abc", nil)
	tmEsc, _ := mEsc.Update(tea.KeyMsg{Type: tea.KeyEsc})
	imEsc := tmEsc.(inputModel)
	if !imEsc.cancelled || imEsc.confirmed || imEsc.View() != "" {
		t.Fatalf("expected cancelled state on Esc, got %+v", imEsc)
	}
}

func TestPasswordModelPreservesSpacesAndMasks(t *testing.T) {
	m := newPasswordModel("输入密码", "", "")
	if m.input.EchoMode != textinput.EchoPassword {
		t.Fatalf("expected EchoPassword mode")
	}
	if m.input.Value() != "" {
		t.Fatalf("password prompt must not prefill initial value")
	}

	var tm tea.Model = m
	tm = typeRunes(tm, "  Sec#1 ")
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	im := tm.(inputModel)
	if !im.confirmed || im.rawValue() != "  Sec#1 " {
		t.Fatalf("password spaces must be preserved, got %q", im.rawValue())
	}

	// Esc cancels password input
	m2 := newPasswordModel("输入密码", "", "")
	tm2, _ := m2.Update(tea.KeyMsg{Type: tea.KeyEsc})
	im2 := tm2.(inputModel)
	if !im2.cancelled || im2.confirmed {
		t.Fatalf("expected password cancel on Esc")
	}
}

func TestConfirmModelNavigationAndShortcuts(t *testing.T) {
	// Default No -> toggle with arrow -> Enter -> Yes
	m := newConfirmModel("设为默认版本?", "副标题", false)
	if m.cursorYes {
		t.Fatalf("expected default No")
	}
	var tm tea.Model = m
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyUp})
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	cm := tm.(confirmModel)
	if !cm.confirmed || !cm.cursorYes || cm.cancelled || cm.View() != "" {
		t.Fatalf("expected toggle to Yes and confirm, got %+v", cm)
	}

	// Shortcut 'n' immediately confirms No
	tmN, _ := newConfirmModel("删除?", "", true).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	cmN := tmN.(confirmModel)
	if !cmN.confirmed || cmN.cursorYes {
		t.Fatalf("expected shortcut n -> false")
	}

	// Shortcut 'y' immediately confirms Yes
	tmY, _ := newConfirmModel("删除?", "", false).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	cmY := tmY.(confirmModel)
	if !cmY.confirmed || !cmY.cursorYes {
		t.Fatalf("expected shortcut y -> true")
	}

	// Esc cancels
	tmEsc, _ := newConfirmModel("删除?", "", true).Update(tea.KeyMsg{Type: tea.KeyEsc})
	cmEsc := tmEsc.(confirmModel)
	if !cmEsc.cancelled || cmEsc.confirmed {
		t.Fatalf("expected cancel on Esc")
	}
}

func TestShellInputAndConfirmFallbacks(t *testing.T) {
	var out bytes.Buffer
	val, cancelled, err := promptInputShell(strings.NewReader("<\n"), &out, "名称", "", "def", nil)
	if err != nil || !cancelled || val != "def" {
		t.Fatalf("expected '<' to cancel shell input, got val=%q cancelled=%v err=%v", val, cancelled, err)
	}

	yes, cancelled, err := promptConfirmShell(strings.NewReader("<\n"), &out, "继续?", "", true)
	if err != nil || !cancelled || yes {
		t.Fatalf("expected '<' to cancel shell confirm, got yes=%v cancelled=%v err=%v", yes, cancelled, err)
	}

	ok, err := promptTypedConfirmShell(strings.NewReader("t_pay\n"), &out, "危险操作", "不可逆", "t_pay")
	if err != nil || !ok {
		t.Fatalf("expected typed confirm match, got ok=%v err=%v", ok, err)
	}
}

func TestShellTypedConfirmAlternative(t *testing.T) {
	for input, want := range map[string]bool{
		"pay#prod\n": true,
		"prod/pay\n": true,
		"pay#test\n": false,
		"test/pay\n": false,
		"PAY#prod\n": false,
		"pay\n":      false,
		"<\n":        false,
		"\n":         false,
	} {
		var out strings.Builder
		ok, err := promptTypedConfirmShell(strings.NewReader(input), &out, "导入确认", "", "pay#prod", "prod/pay")
		if err != nil || ok != want || !strings.Contains(out.String(), "pay#prod") {
			t.Errorf("confirm %q = %v, %v; want %v and the new target in the prompt", input, ok, err, want)
		}
	}
}

func TestMultilineModelPasteCtrlDAndEsc(t *testing.T) {
	m := newMultilineModel("粘贴 SQL", "支持多行", "中文占位提示不越界", func(v string) error {
		if v == "" {
			return errors.New("不能为空")
		}
		return nil
	})
	if !strings.Contains(m.View(), "粘贴 SQL") {
		t.Fatalf("expected title in multiline view")
	}

	// 空内容按 Ctrl+D -> 触发校验报错不退出
	var tm tea.Model = m
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
	mm := tm.(multilineModel)
	if mm.confirmed || mm.quitting || mm.errMsg != "不能为空" {
		t.Fatalf("expected validation error on empty Ctrl+D, got %+v", mm)
	}

	// 输入多行并按 Ctrl+D 提交
	tm = typeRunes(tm, "undo_retention = 1800")
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
	mm = tm.(multilineModel)
	if !mm.confirmed || mm.cancelled || mm.View() != "" || mm.area.Value() != "undo_retention = 1800" {
		t.Fatalf("expected multiline confirm and clean view, got %+v", mm)
	}

	// Esc 取消
	mEsc := newMultilineModel("粘贴", "", "", nil)
	tmEsc, _ := mEsc.Update(tea.KeyMsg{Type: tea.KeyEsc})
	mmEsc := tmEsc.(multilineModel)
	if !mmEsc.cancelled || mmEsc.confirmed || mmEsc.View() != "" {
		t.Fatalf("expected multiline cancel on Esc")
	}

	// Shell 模式多行降级读取
	var out bytes.Buffer
	val, cancelled, err := promptMultilineShell(strings.NewReader("a = 1\nb = 2\nEND\n"), &out, "输入", "", nil)
	if err != nil || cancelled || val != "a = 1\nb = 2" {
		t.Fatalf("unexpected shell multiline result: val=%q cancelled=%v err=%v", val, cancelled, err)
	}
}

func TestPasswordValidatedModelAndFallback(t *testing.T) {
	nonEmpty := func(v string) error {
		if strings.TrimSpace(v) == "" {
			return errors.New("密码不能为空")
		}
		return nil
	}

	// TUI 密码校验拦截空提交
	m := newInputModelWithMode("输入管理员密码", "", "", "", true, nonEmpty)
	tm, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	im := tm.(inputModel)
	if im.confirmed || im.quitting || im.errMsg != "密码不能为空" {
		t.Fatalf("expected validation error on empty password, got %+v", im)
	}

	// Fallback 密码校验循环，输入 < 退出，不合规提示重输，合规返回
	var out bytes.Buffer
	pwd, cancelled, err := promptPasswordFallback(strings.NewReader("\nSec#2026\n"), &out, "输入密码", "", nonEmpty)
	if err != nil || cancelled || pwd != "Sec#2026" {
		t.Fatalf("unexpected validated fallback result: pwd=%q cancelled=%v err=%v", pwd, cancelled, err)
	}
	if !strings.Contains(out.String(), "密码不能为空") {
		t.Fatalf("expected validation error message in fallback output:\n%s", out.String())
	}

	pwdCancel, cancelled2, err := promptPasswordFallback(strings.NewReader("<\n"), &out, "输入密码", "", nonEmpty)
	if err != nil || !cancelled2 || pwdCancel != "" {
		t.Fatalf("expected '<' to cancel password fallback, got pwd=%q cancelled=%v err=%v", pwdCancel, cancelled2, err)
	}
}

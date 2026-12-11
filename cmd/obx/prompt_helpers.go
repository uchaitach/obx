package main

import (
	"fmt"
	"strconv"
	"strings"

	"obtool/internal/tui"
)

func askInput(title, subtitle, placeholder, defaultVal string, validate func(string) error) (string, bool, error) {
	return tui.PromptInput(title, subtitle, placeholder, defaultVal, validate)
}

func askPassword(title, subtitle string) (string, bool, error) {
	return tui.PromptPassword(title, subtitle, "")
}

func askPasswordValidated(title, subtitle string, validate func(string) error) (string, bool, error) {
	return tui.PromptPasswordValidated(title, subtitle, "", validate)
}

func askPasswordConfirmed(title, subtitle string) (string, bool, error) {
	for {
		first, cancelled, err := askPasswordValidated(title, subtitle, validateNonEmpty("密码"))
		if err != nil || cancelled {
			return "", true, err
		}
		second, cancelled, err := askPasswordValidated("再次输入确认密码", tui.PromptHint("需与上次输入一致（按 Esc 重新输入密码）", "需与上次输入一致"), func(s string) error {
			if s != first {
				return fmt.Errorf("两次输入的密码不一致，%s", tui.PromptHint("请重试或按 Esc 重输首遍密码", "请重试"))
			}
			return nil
		})
		if err != nil {
			return "", true, err
		}
		if cancelled {
			continue
		}
		return second, false, nil
	}
}

func askConfirm(title, subtitle string, defaultYes bool) (bool, bool, error) {
	return tui.PromptConfirm(title, subtitle, defaultYes)
}

func validatePort(raw string) error {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 1 || v > 65535 {
		return fmt.Errorf("请输入合法端口号 (1 - 65535)")
	}
	return nil
}

func validateNonEmpty(label string) func(string) error {
	return func(raw string) error {
		if strings.TrimSpace(raw) == "" {
			return fmt.Errorf("%s不能为空", label)
		}
		return nil
	}
}

func validatePositiveInt(label string) func(string) error {
	return func(raw string) error {
		v, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || v <= 0 {
			return fmt.Errorf("%s必须是大于 0 的整数", label)
		}
		return nil
	}
}

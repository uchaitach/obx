---
trigger: model_decision
description: "在编写或修改 obx 交互菜单、配置面板或 internal/tui 终端交互组件时启用。"
---

# obx TUI 交互开发规范

1. **严禁在 `tui.Option.Label` 中硬编码数字序号**：
   - `internal/tui/selector.go` 中的 `SelectOne` 与纯 Shell 模式 `selectOneShell` 会按列表实际下标自动动态生成编号（`1. `、`2. ` / `1) `、`2) `）并绑定快捷数字键。
   - 调用方构造 `tui.Option{Label: ...}` 时严禁前置 `"1. "`、`fmt.Sprintf("%d. ", ...)` 或 `stepNo + ". "` 等手工序号，以免出现 `1. 1.` 重复编号或在条件显隐字段时序号错位。
   - 改动 `cmd/obx` 或 `internal/tui` 菜单后必须通过 `TestNoManualNumberPrefixInOptionLabels` 与 `TestStripLeadingNumberPrefixAndNoDoubleNumbering` 回归测试。
2. **全仓交互输入统一走 `internal/tui` 原语**：
   - 文本、密码、确认与危险操作二次确认统一使用 `tui.PromptInput` / `tui.PromptPassword` / `tui.PromptConfirm` / `tui.PromptTypedConfirm`（或 `cmd/obx/prompt_helpers.go` 中的 `askInput` / `askPassword` / `askConfirm`），禁止新增裸 `bufio.ReadString` 或无 `Esc` 退出通道的阻塞输入。
   - 使用 `bubbles/textinput` v0.20.0 配合中文 `Placeholder` 时必须保持 `ti.Width = 0`，避免宽字符切片越界 panic。

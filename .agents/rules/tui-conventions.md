---
trigger: glob
globs: "cmd/obx/**/*.go, internal/tui/**/*.go"
---

# obx TUI 交互开发规范

1. **严禁在 `tui.Option.Label` 中硬编码数字序号**：
   - `internal/tui/selector.go` 中的 `SelectOne` 与纯 Shell 模式 `selectOneShell` 会按列表实际下标自动动态生成编号（`1. `、`2. ` / `1) `、`2) `）并绑定快捷数字键。
   - 调用方构造 `tui.Option{Label: ...}` 时严禁前置 `"1. "`、`fmt.Sprintf("%d. ", ...)` 或 `stepNo + ". "` 等手工序号，以免出现 `1. 1.` 重复编号或在条件显隐字段时序号错位。
   - 改动 `cmd/obx` 或 `internal/tui` 菜单后必须通过 `TestNoManualNumberPrefixInOptionLabels` 与 `TestStripLeadingNumberPrefixAndNoDoubleNumbering` 回归测试。
2. **全仓交互输入统一走 `internal/tui` 原语**：
   - 文本、密码、确认与危险操作二次确认统一使用 `tui.PromptInput` / `tui.PromptPassword` / `tui.PromptConfirm` / `tui.PromptTypedConfirm`（或 `cmd/obx/prompt_helpers.go` 中的 `askInput` / `askPassword` / `askConfirm`），禁止新增裸 `bufio.ReadString` 或无 `Esc` 退出通道的阻塞输入。
   - 使用 `bubbles/textinput` v0.20.0 配合中文 `Placeholder` 时必须保持 `ti.Width = 0`，避免宽字符切片越界 panic。
3. **资源列表页操作项统一置顶**：
   - 资源列表页（`tui.SelectTable` / `tui.SelectOne` 展示动态数据行 + 全局操作项）中的 `IsAction: true` 操作入口必须统一置于 `opts` 顶部（先操作区、后分割线与数据行），避免列表数据较多时用户必须滚动到底部。
   - 固定短表单底部的最终确认/提交按钮（如 `[✓ 确认保存...]`、`[✓ 完成高级配置]`）保持在底部。
4. **双模式快捷键提示统一走 `tui.PromptHint`**：
   - `cmd/obx/` 交互文案中涉及 `Esc` 等 Inline TUI 快捷键提示时，必须通过 `tui.PromptHint(tuiHint, shellHint)` 适配 Shell 回退模式，严禁裸写含 `Esc` 的静态字符串（受 `TestNoHardcodedEscHintOutsidePromptHintInCmdObx` 约束）。

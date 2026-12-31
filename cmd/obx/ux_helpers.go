package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"obtool/internal/protocol"
	"obtool/internal/tui"
)

// Injectable interactive hooks for deterministic unit tests.
var (
	promptConfirmFn = askConfirm
	promptInputFn   = tui.PromptInput
	selectMenuFn    = tui.Select
)

func actionableHint(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "connection refused") || strings.Contains(low, "no such file or directory") || strings.Contains(msg, "无法连接 obxd"):
		return "请确认 obxd 服务已启动，或执行 obx init 初始化环境"
	case strings.Contains(msg, "权限不足") || strings.Contains(low, "forbidden"):
		return "当前角色无此权限，请切换具备对应权限的系统账号"
	case strings.Contains(msg, "冷却") || strings.Contains(low, "cooldown") || strings.Contains(msg, "熔断"):
		return "目标账号处于认证冷却期，可在「连接护栏与熔断管理」手动解锁"
	case strings.Contains(msg, "尚未纳管") && strings.Contains(low, "sys"):
		return "请先在「集群管理」中配置或探测该集群的 sys 凭证"
	case strings.Contains(msg, "OCP") && (strings.Contains(msg, "401") || strings.Contains(msg, "403") || strings.Contains(msg, "管理凭证")):
		return "请检查「OCP 4.x 数据源」中的认证账号与管理权限配置"
	default:
		return ""
	}
}

func notifyErr(err error) {
	if err == nil || errors.Is(err, tui.ErrCancelled) {
		return
	}
	tui.SetErrorNotice(err.Error(), actionableHint(err))
}

func notifyErrPrefix(prefix string, err error) {
	if err == nil || errors.Is(err, tui.ErrCancelled) {
		return
	}
	tui.SetErrorNotice(prefix+": "+err.Error(), actionableHint(err))
}

func notifyOK(format string, args ...any) {
	tui.SetSuccessNotice(fmt.Sprintf(format, args...))
}

func notifyWarn(text, hint string) {
	tui.SetWarnNotice(text, hint)
}

func notifyInfo(format string, args ...any) {
	tui.SetInfoNotice(fmt.Sprintf(format, args...))
}

func ensureSessionContext(prof *protocol.SessionProfile) {
	if prof == nil {
		return
	}
	if tui.RenderContextBar(80) == "" {
		tui.SetSessionContext(prof.Env, prof.OSUser, string(prof.Role))
	}
}

func credentialStatusLabelAndTone(managed bool) (string, tui.CellTone) {
	if managed {
		return "已纳管", tui.ToneSuccess
	}
	return "未纳管", tui.ToneWarn
}

func transferStatusLabelAndTone(status string) (string, tui.CellTone) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running":
		return "运行中", tui.ToneInfo
	case "success":
		return "已完成", tui.ToneSuccess
	case "failed":
		return "已失败", tui.ToneError
	case "canceled":
		return "已取消", tui.ToneWarn
	default:
		return status, tui.ToneMuted
	}
}

func baselineStatusTone(status string) tui.CellTone {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "MATCH", "CLEAN", "PASS", "一致", "回查通过":
		return tui.ToneSuccess
	case "DRIFT", "MISSING", "WARN", "NEED_ATTN", "漂移", "缺失", "待核对":
		return tui.ToneWarn
	case "FAILED", "ERROR", "BLOCKED", "失败", "拦截":
		return tui.ToneError
	default:
		return tui.ToneDefault
	}
}

func confirmRiskAction(title, subtitle string) (bool, error) {
	yes, cancelled, err := promptConfirmFn(title, subtitle, false)
	if err != nil {
		return false, err
	}
	if cancelled || !yes {
		return false, nil
	}
	return true, nil
}

func confirmAndRunGlobalFilterReset(ctx context.Context, resetFn func(context.Context) error) (bool, error) {
	ok, err := confirmRiskAction(
		"恢复系统过滤默认规则",
		"将把当前内置系统过滤规则全部恢复为默认启用状态，确定继续吗？",
	)
	if err != nil || !ok {
		return false, err
	}
	if err := resetFn(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func confirmAndRunRoleRulesReset(ctx context.Context, resetFn func(context.Context) error) (bool, error) {
	ok, err := confirmRiskAction(
		"恢复账号角色默认规则",
		"将把内置账号角色匹配规则恢复为默认启用状态，确定继续吗？",
	)
	if err != nil || !ok {
		return false, err
	}
	if err := resetFn(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func confirmAndRunTransferCancel(ctx context.Context, taskID string, cancelFn func(context.Context, string) error) (bool, error) {
	ok, err := confirmRiskAction(
		"中止运行中任务",
		fmt.Sprintf("确定中止任务 %s 吗？后台进程将立即停止，已写入的不完整数据不会自动回滚。", taskID),
	)
	if err != nil || !ok {
		return false, err
	}
	if err := cancelFn(ctx, taskID); err != nil {
		return false, err
	}
	return true, nil
}

func printStderrNotice(level tui.NoticeLevel, text, hint string) {
	tui.PrintNotice(os.Stderr, tui.Notice{Level: level, Text: text, Hint: hint})
}

func writeAlignedTable(w io.Writer, headers []string, rows [][]string, maxWidth int) {
	fmt.Fprint(w, tui.RenderTable(headers, rows, maxWidth))
}

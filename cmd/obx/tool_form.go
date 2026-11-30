package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/tui"
)

var (
	toolDirSemverRe    = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?)`)
	toolTagSemverRe    = regexp.MustCompile(`\d+\.\d+`)
	obRangeSegmentRe   = regexp.MustCompile(`^(?:\*|\d+\.[xX*]|\d+(?:\.\d+)*)$`)
)

func detectToolVersionFromDir(kind, installDir string) string {
	dir := strings.TrimSpace(installDir)
	if dir == "" {
		return ""
	}
	if kind == "obclient" && strings.EqualFold(dir, "PATH") {
		return "system-path"
	}

	base := filepath.Base(filepath.Clean(dir))
	if m := toolDirSemverRe.FindStringSubmatch(base); len(m) >= 2 {
		return "v" + m[1]
	}

	if kind == "ob-loader-dumper" {
		matches, _ := filepath.Glob(filepath.Join(dir, "lib", "*ob-loader-dumper*.jar"))
		for _, p := range matches {
			if m := toolDirSemverRe.FindStringSubmatch(filepath.Base(p)); len(m) >= 2 {
				return "v" + m[1]
			}
		}
	}
	return ""
}

func inspectToolPaths(kind, installDir, javaHome string) []string {
	dir := strings.TrimSpace(installDir)
	jh := strings.TrimSpace(javaHome)
	if dir == "" {
		return []string{"尚未填写安装根目录"}
	}

	var warns []string
	switch kind {
	case "ob-loader-dumper":
		dumper := filepath.Join(dir, "bin", "obdumper")
		if _, err := os.Stat(dumper); err != nil {
			warns = append(warns, fmt.Sprintf("缺少 %s", dumper))
		}
		loader := filepath.Join(dir, "bin", "obloader")
		if _, err := os.Stat(loader); err != nil {
			warns = append(warns, fmt.Sprintf("缺少 %s", loader))
		}
		if jh != "" {
			javaBin := filepath.Join(jh, "bin", "java")
			if _, err := os.Stat(javaBin); err != nil {
				warns = append(warns, fmt.Sprintf("缺少 %s", javaBin))
			}
		}
	case "obclient":
		if strings.EqualFold(dir, "PATH") {
			if _, err := exec.LookPath("obclient"); err != nil {
				warns = append(warns, "PATH 中未找到 obclient 可执行文件")
			}
		} else {
			cand := filepath.Join(dir, "bin", "obclient")
			if _, err := os.Stat(cand); err != nil {
				if info, derr := os.Stat(dir); derr != nil || info.IsDir() {
					warns = append(warns, fmt.Sprintf("缺少 %s", cand))
				}
			}
		}
	}
	return warns
}

func validateToolVersionTag(kind, tag string) error {
	t := strings.TrimSpace(tag)
	if t == "" {
		return fmt.Errorf("版本标签不能为空")
	}
	if kind == "ob-loader-dumper" && !toolTagSemverRe.MatchString(t) {
		return fmt.Errorf("ob-loader-dumper 版本标签用于跨版本参数适配，必须包含版本号（如 v3.2.0、4.3.5、v5.0.0）")
	}
	return nil
}

func validateOBVersionRange(expr string) error {
	s := strings.TrimSpace(expr)
	if s == "" {
		return fmt.Errorf("适用 OB 版本区间不能为空")
	}
	parts := strings.Split(s, ",")
	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		p = strings.TrimPrefix(strings.TrimPrefix(p, "v"), "V")
		if p == "" || !obRangeSegmentRe.MatchString(p) {
			return fmt.Errorf("格式无效：请使用英文逗号分隔的通配/版本前缀，例如 *、4.x 或 2.x,3.x")
		}
	}
	return nil
}

func describeOBVersionRange(expr string) string {
	s := strings.TrimSpace(expr)
	switch s {
	case "":
		return "未设置"
	case "*":
		return "适用全部 OB 版本"
	case "4.x":
		return "仅 OB 4.x 系列"
	case "2.x,3.x":
		return "OB 2.x 与 3.x 系列"
	case "3.x":
		return "仅 OB 3.x 系列"
	case "2.x":
		return "仅 OB 2.x 系列"
	default:
		return "自定义规则"
	}
}

func pickOBVersionRange(current string) (string, bool, error) {
	opts := []tui.Option{
		{ID: "*", Label: "*  (全部版本)", Detail: "适用全部 OceanBase 版本（通用兜底）"},
		{ID: "4.x", Label: "4.x", Detail: "仅 OceanBase 4.x 系列（如 4.2 / 4.3）"},
		{ID: "2.x,3.x", Label: "2.x,3.x", Detail: "OceanBase 2.x 与 3.x 系列（老版导数工具常用）"},
		{ID: "3.x", Label: "3.x", Detail: "仅 OceanBase 3.x 系列"},
		{ID: "2.x", Label: "2.x", Detail: "仅 OceanBase 2.x 系列"},
		{ID: "custom", Label: "自定义版本规则...", Detail: "输入英文逗号分隔的通配/前缀（例如 4.2,4.3 或 2.x,3.x）", IsAction: true},
	}
	sel, err := tui.SelectOne("选择适用 OB 版本区间", fmt.Sprintf("当前规则: %s（Esc 返回配置面板）", firstNonEmptyStr(current, "*")), opts, false)
	if err != nil {
		return current, false, err
	}
	if sel == nil {
		return current, true, nil
	}
	if sel.ID != "custom" {
		return sel.ID, false, nil
	}
	customVal, cancelled, err := askInput(
		"自定义 OB 版本区间规则",
		"英文逗号分隔，支持 * / X.x / 精确前缀（示例：4.2,4.3 或 2.x,3.x）",
		"例如: 4.2,4.3 或 2.x,3.x",
		current,
		validateOBVersionRange,
	)
	if err != nil || cancelled {
		return current, cancelled, err
	}
	return customVal, false, nil
}

func runToolFormPanel(ctx context.Context, cli *client.Client, initial *protocol.ToolVersionInfo) (bool, error) {
	editMode := initial != nil
	var tv protocol.ToolVersionInfo
	if editMode {
		tv = *initial
		if tv.OBVersionRange == "" {
			tv.OBVersionRange = "*"
		}
		tv.Enabled = true
	} else {
		kindOpt, err := tui.SelectOne("注册多版本工具 — 选择工具类型", "请选择需要注册的客户端或导数工具（Esc 返回）", []tui.Option{
			{ID: "ob-loader-dumper", Label: "ob-loader-dumper", Detail: "导数工具（含 obdumper / obloader，支持 V5.0.0 与历史版本）"},
			{ID: "obclient", Label: "obclient", Detail: "OceanBase 命令行客户端"},
		}, false)
		if err != nil || kindOpt == nil {
			return false, err
		}
		tv = protocol.ToolVersionInfo{
			ToolKind:       kindOpt.ID,
			OBVersionRange: "*",
			Enabled:        true,
		}
	}

	notice := ""
	for {
		dirDetail := "请先输入安装根目录"
		if tv.ToolKind == "ob-loader-dumper" {
			dirDetail = "需包含 bin/obdumper 与 bin/obloader（如 /usr/local/ob-loader-dumper-4.3.5）"
		} else if tv.ToolKind == "obclient" {
			dirDetail = "填 PATH 使用系统环境 obclient，或填包含 bin/obclient 的安装根目录"
		}
		dirLabel := firstNonEmptyStr(tv.InstallDir, "<必填>")

		tagLabel := firstNonEmptyStr(tv.VersionTag, "<必填>")
		rangeLabel := fmt.Sprintf("%s (%s)", tv.OBVersionRange, describeOBVersionRange(tv.OBVersionRange))
		defLabel := "否"
		if tv.IsDefault {
			defLabel = "是（设为该类型默认）"
		}

		warns := inspectToolPaths(tv.ToolKind, tv.InstallDir, tv.JavaHome)
		saveDetail := "✓ 本地路径检测通过"
		if len(warns) > 0 {
			saveDetail = fmt.Sprintf("⚠ 本地检测 %d 项提醒: %s", len(warns), strings.Join(warns, "；"))
		}

		var opts []tui.Option
		opts = append(opts, tui.Option{
			ID:     "install_dir",
			Label:  "1. 安装根目录: " + dirLabel,
			Detail: dirDetail,
		})
		if !editMode {
			opts = append(opts, tui.Option{
				ID:     "version_tag",
				Label:  "2. 版本标签: " + tagLabel,
				Detail: "用于版本路由与参数适配（含版本号如 v3.2.0 / 4.3.5 / v5.0.0，填目录后自动探测）",
			})
		}
		if tv.ToolKind == "ob-loader-dumper" {
			jhLabel := firstNonEmptyStr(tv.JavaHome, "使用系统默认 JDK")
			stepNo := "3"
			if editMode {
				stepNo = "2"
			}
			opts = append(opts, tui.Option{
				ID:     "java_home",
				Label:  stepNo + ". 专用 JAVA_HOME: " + jhLabel,
				Detail: "留空使用系统默认 java，老版本导数工具可指定专用 JDK 8 目录",
			})
		}
		opts = append(opts,
			tui.Option{
				ID:     "ob_range",
				Label:  "适用 OB 版本区间: " + rangeLabel,
				Detail: "用于按集群版本自动匹配工具（点选预设或自定义逗号分隔规则）",
			},
			tui.Option{
				ID:     "is_default",
				Label:  "设为默认版本: " + defLabel,
				Detail: "按下 Enter 原地切换 是 / 否",
			},
			tui.Option{
				ID:       "action:save",
				Label:    "[✓ 确认保存工具配置]",
				Detail:   saveDetail,
				IsAction: true,
			},
		)

		title := fmt.Sprintf("注册 %s 工具", tv.ToolKind)
		sub := "上下选择字段修改；填写安装根目录后将自动探测版本标签（Esc 放弃返回）"
		if editMode {
			title = fmt.Sprintf("编辑 %s (%s)", tv.ToolKind, tv.VersionTag)
			sub = "主键 (工具类型 + 版本标签) 已锁定，可修改路径与适用区间（Esc 放弃返回）"
		}
		if notice != "" {
			sub = "[!] " + notice + "\n" + sub
		}

		sel, err := tui.SelectOne(title, sub, opts, false)
		if err != nil {
			return false, err
		}
		if sel == nil {
			return false, nil
		}
		notice = ""

		switch sel.ID {
		case "install_dir":
			placeholder := "例如: /usr/local/ob-loader-dumper-4.3.5"
			if tv.ToolKind == "obclient" {
				placeholder = "填 PATH 或安装目录（如 /usr/local/obclient）"
			}
			val, cancelled, err := askInput("输入安装根目录", dirDetail, placeholder, tv.InstallDir, validateNonEmpty("安装根目录"))
			if err != nil {
				return false, err
			}
			if cancelled {
				continue
			}
			tv.InstallDir = val
			if !editMode && strings.TrimSpace(tv.VersionTag) == "" {
				if detected := detectToolVersionFromDir(tv.ToolKind, val); detected != "" {
					tv.VersionTag = detected
					notice = fmt.Sprintf("已从安装目录自动探测并预填版本标签: %s", detected)
				}
			}
		case "version_tag":
			val, cancelled, err := askInput(
				"输入工具版本标签",
				"用于多版本路由与参数适配，需包含版本号（如 v3.2.0 / 4.3.5 / v5.0.0，是否带 v 均可）",
				"例如: v3.2.0 或 v5.0.0",
				tv.VersionTag,
				func(v string) error { return validateToolVersionTag(tv.ToolKind, v) },
			)
			if err != nil {
				return false, err
			}
			if !cancelled {
				tv.VersionTag = val
			}
		case "java_home":
			val, cancelled, err := askInput(
				"输入专用 JAVA_HOME",
				"若需使用系统默认 JDK 请清空后回车（或 Ctrl+U 清空）",
				"如 /usr/lib/jvm/java-8-openjdk，可留空",
				tv.JavaHome,
				nil,
			)
			if err != nil {
				return false, err
			}
			if !cancelled {
				tv.JavaHome = val
			}
		case "ob_range":
			rng, cancelled, err := pickOBVersionRange(tv.OBVersionRange)
			if err != nil {
				return false, err
			}
			if !cancelled {
				tv.OBVersionRange = rng
			}
		case "is_default":
			tv.IsDefault = !tv.IsDefault
		case "action:save":
			if strings.TrimSpace(tv.InstallDir) == "" {
				notice = "请先填写安装根目录"
				continue
			}
			if err := validateToolVersionTag(tv.ToolKind, tv.VersionTag); err != nil {
				notice = err.Error()
				continue
			}
			if err := validateOBVersionRange(tv.OBVersionRange); err != nil {
				notice = err.Error()
				continue
			}
			if len(warns) > 0 {
				detail := strings.Join(warns, "\n") + "\n本地路径检测未通过，是否仍强制保存该工具配置？"
				ok, cancelled, err := askConfirm("本地路径检测发现异常", detail, false)
				if err != nil {
					return false, err
				}
				if cancelled || !ok {
					notice = "已取消保存，请修正路径后再提交"
					continue
				}
			}
			if err := cli.RegisterTool(ctx, tv); err != nil {
				return false, err
			}
			fmt.Printf("✓ 工具 %s (%s) 配置已保存\n", tv.ToolKind, tv.VersionTag)
			printCLITip(fmt.Sprintf("obx tool register --kind %s --tag %s --dir %s", tv.ToolKind, tv.VersionTag, tv.InstallDir))
			return true, nil
		}
	}
}

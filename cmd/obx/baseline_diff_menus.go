package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/transfer/quickexport"
	"obtool/internal/tui"
)

func runSingleBaselineDiffFlow(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, scope, clusterName, tenantName, explicitBaseline string) error {
	if scope == "" {
		scope = "tenant"
	}
	curBaseline := explicitBaseline
	curWorkload := ""

	for {
		targetLabel := clusterName
		if scope == "tenant" {
			targetLabel = tenantref.Format(clusterName, tenantName)
		}
		tui.InlineStatus(fmt.Sprintf("正在连库巡检 %s (%s) 参数与全局变量...", targetLabel, scope))
		resp, err := cli.DiffBaseline(ctx, protocol.BaselineDiffReq{
			Scope:        scope,
			ClusterName:  clusterName,
			TenantName:   tenantName,
			BaselineName: curBaseline,
			WorkloadType: curWorkload,
		})
		tui.ClearInlineStatus()
		if err != nil {
			return err
		}

		// OB >= 4.4 tenant with unset workload_type -> prompt once and persist to tenants.workload_type
		if resp.NeedsWorkloadPrompt {
			fmt.Fprintf(os.Stderr, "\n[!] %s\n", resp.ErrorMessage)
			wlSel, err := tui.SelectOne(
				fmt.Sprintf("为 OB %s 租户 %s 标定独立的业务负载场景", resp.OBVersion, targetLabel),
				"4.4+ 融合版本以租户自身独立场景匹配基线，标定后自动存入元库",
				[]tui.Option{
					{ID: "oltp", Label: "OLTP 交易场景", Detail: "匹配 ob4.4-*-oltp 基线"},
					{ID: "htap", Label: "HTAP 混合场景", Detail: "匹配 ob4.4-*-htap 基线"},
					{ID: "olap", Label: "OLAP 分析场景", Detail: "匹配 ob4.4-*-olap 基线"},
				},
				false,
			)
			if err != nil || wlSel == nil {
				return err
			}
			if err := cli.UpdateTenantWorkload(ctx, protocol.UpdateTenantWorkloadReq{
				ClusterName:  clusterName,
				TenantName:   tenantName,
				WorkloadType: wlSel.ID,
			}); err != nil {
				return fmt.Errorf("保存租户场景失败: %w", err)
			}
			curWorkload = wlSel.ID
			fmt.Fprintf(os.Stderr, "✓ 已为 %s 持久化标定场景: %s\n", targetLabel, strings.ToUpper(wlSel.ID))
			continue
		}

		printBaselineDiffReport(resp)
		printCLITip(buildBaselineDiffCLI(scope, clusterName, tenantName, curBaseline))

		var opts []tui.Option
		if resp.FixableCount > 0 {
			opts = append(opts, tui.Option{
				ID:     "fix_multi",
				Label:  fmt.Sprintf("复选框多选勾选并执行受控对齐修复 (%d 项可动态安全修复)", resp.FixableCount),
				Detail: "Space 逐项勾选 1 项或多项，自动跳过只读/需重启参数，附带回滚 SQL 与强确认",
			})
		}
		if resp.DriftCount > 0 {
			opts = append(opts, tui.Option{
				ID:     "export_sql",
				Label:  "一键导出「修复 SQL + 回滚 SQL」脚本文件",
				Detail: "包含全部漂移项（含需重启参数的注释提示），用于生产变更审批单",
			})
		}
		opts = append(opts,
			tui.Option{ID: "export_report", Label: "导出本次巡检明细报告 (.xlsx / .csv)", Detail: "使用内置纯 Go 所见即所得表格引擎"},
			tui.Option{ID: "switch_baseline", Label: "切换其他基线模板重新对比"},
			tui.Option{ID: "back", Label: "返回上级菜单"},
		)

		sel, err := tui.SelectOne("基线漂移巡检操作: "+targetLabel, fmt.Sprintf("基线: %s | MATCH=%d DRIFT=%d MISSING=%d (可在线修复=%d)", resp.BaselineName, resp.MatchCount, resp.DriftCount, resp.MissingCount, resp.FixableCount), opts, false)
		if err != nil || sel == nil || sel.ID == "back" {
			return err
		}

		switch sel.ID {
		case "fix_multi":
			if err := runInteractiveBaselineFix(ctx, cli, prof, resp); err != nil {
				fmt.Fprintf(os.Stderr, "\n[!] 修复流程异常: %v\n", err)
				pauseBeforeMenu()
			}
			// Loop back to re-diff and show updated status!

		case "export_sql":
			ts := time.Now().Format("20060102_150405")
			safeName := strings.ReplaceAll(targetLabel, "/", "_")
			defPath := fmt.Sprintf("baseline_fix_%s_%s.sql", safeName, ts)
			outPath, back := promptLineDefault("请输入 SQL 脚本保存路径", defPath)
			if back {
				continue
			}
			if err := exportBaselineFixSQLFile(outPath, resp); err != nil {
				fmt.Fprintf(os.Stderr, "[!] 导出 SQL 失败: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "\n✓ 已导出修复与回滚 SQL 脚本: %s\n", outPath)
			}
			pauseBeforeMenu()

		case "export_report":
			ts := time.Now().Format("20060102_150405")
			safeName := strings.ReplaceAll(targetLabel, "/", "_")
			defPath := fmt.Sprintf("baseline_diff_%s_%s.xlsx", safeName, ts)
			outPath, back := promptLineDefault("请输入巡检报告保存路径 (.xlsx / .csv)", defPath)
			if back {
				continue
			}
			if err := exportBaselineDiffReport(outPath, []protocol.BaselineDiffResp{*resp}); err != nil {
				fmt.Fprintf(os.Stderr, "[!] 导出报告失败: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "\n✓ 已导出基线巡检报告: %s\n", outPath)
			}
			pauseBeforeMenu()

		case "switch_baseline":
			list, err := cli.ListBaselines(ctx, scope, "", "", "")
			if err != nil {
				fmt.Fprintf(os.Stderr, "加载基线列表失败: %v\n", err)
				pauseBeforeMenu()
				continue
			}
			var bOpts []tui.Option
			for _, b := range list {
				bOpts = append(bOpts, tui.Option{
					ID:     b.Name,
					Label:  b.Name,
					Detail: fmt.Sprintf("OB %s · %s · %d 项", b.OBVersion, formatBaselineModeWorkload(b.CompatMode, b.WorkloadType), len(b.Items)),
				})
			}
			bSel, _ := tui.SelectOne("选择要临时切换对比的基线模板", "", bOpts, true)
			if bSel != nil {
				curBaseline = bSel.ID
			}
		}
	}
}

func runInteractiveBaselineFix(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, resp *protocol.BaselineDiffResp) error {
	var fixOpts []tui.Option
	itemMap := make(map[string]protocol.BaselineDiffItem)
	var blockedNotes []string

	for _, it := range resp.Items {
		if it.Status != "DRIFT" {
			continue
		}
		if !it.CanOnlineFix {
			blockedNotes = append(blockedNotes, fmt.Sprintf("  - %s [%s]: %s", it.ParamName, it.EditLevel, it.BlockReason))
			continue
		}
		key := it.ItemKind + ":" + it.ParamName
		itemMap[key] = it
		fixOpts = append(fixOpts, tui.Option{
			ID:     key,
			Label:  fmt.Sprintf("%s (%s)", it.ParamName, it.ItemKind),
			Detail: fmt.Sprintf("当前: %s  ->  期望: %s  [%s]", it.ActualValue, it.ExpectedValue, it.EditLevel),
		})
	}
	if len(blockedNotes) > 0 {
		fmt.Fprintf(os.Stderr, "\n\033[33m以下漂移项受安全护栏保护，不可在线勾选（请使用导出 SQL 走变更窗口）:\033[0m\n%s\n", strings.Join(blockedNotes, "\n"))
	}
	if len(fixOpts) == 0 {
		fmt.Fprintln(os.Stderr, "没有可在线安全修复的动态漂移项。")
		pauseBeforeMenu()
		return nil
	}

	chosen, canceled, err := tui.SelectMultiRequired(
		"勾选要执行在线对齐修复的漂移项",
		"提示：请跳过业务刻意调过的合法例外参数",
		fixOpts,
		nil,
	)
	if err != nil || canceled || len(chosen) == 0 {
		return err
	}

	// Build preview card: before/after + fix SQL + rollback SQL
	var selections []protocol.BaselineFixSelection
	var fixSQLs, rbSQLs []string
	hasGlobalVar := false
	fmt.Fprintf(os.Stderr, "\n\033[1;33m════════════════════ 对齐修复变更确认单 ════════════════════\033[0m\n")
	target := resp.ClusterName
	if resp.Scope == "tenant" {
		target = tenantref.Format(resp.ClusterName, resp.TenantName)
	}
	fmt.Fprintf(os.Stderr, "  目标   : %s (%s)\n", target, resp.Scope)
	fmt.Fprintf(os.Stderr, "  基线   : %s\n", resp.BaselineName)
	fmt.Fprintf(os.Stderr, "  已选   : %d 项动态参数/变量\n\n", len(chosen))
	for _, c := range chosen {
		it := itemMap[c.ID]
		selections = append(selections, protocol.BaselineFixSelection{
			ItemKind:      it.ItemKind,
			ParamName:     it.ParamName,
			ExpectedValue: it.ExpectedValue,
		})
		if it.ItemKind == "global_var" {
			hasGlobalVar = true
		}
		fmt.Fprintf(os.Stderr, "  • %-32s %s  -->  \033[32m%s\033[0m\n", it.ParamName, it.ActualValue, it.ExpectedValue)
		fixSQLs = append(fixSQLs, it.FixSQL)
		if it.RollbackSQL != "" {
			rbSQLs = append(rbSQLs, it.RollbackSQL)
		}
	}
	fmt.Fprintln(os.Stderr, "\n  [将执行的修复 SQL]")
	for _, s := range fixSQLs {
		fmt.Fprintf(os.Stderr, "    %s\n", s)
	}
	fmt.Fprintln(os.Stderr, "\n  [对应的回滚 SQL]")
	for _, s := range rbSQLs {
		fmt.Fprintf(os.Stderr, "    %s\n", s)
	}
	if hasGlobalVar {
		fmt.Fprintf(os.Stderr, "\n  \033[33m提示：包含 SET GLOBAL 变量变更，仅对新建立的数据库连接生效。\033[0m\n")
	}
	fmt.Fprintf(os.Stderr, "\033[1;33m════════════════════════════════════════════════════════════\033[0m\n")

	confirmTarget := target
	if prof.Env == config.EnvProd {
		var alternatives []string
		if resp.Scope == "tenant" {
			alternatives = append(alternatives, tenantref.Legacy(resp.ClusterName, resp.TenantName))
		}
		ok, cerr := tui.PromptTypedConfirm("[生产环境强确认] 在线执行参数修复",
			"将对生产环境在线变更参数/变量（上方已展示对应回滚 SQL）。", target, alternatives...)
		if cerr != nil || !ok {
			fmt.Fprintln(os.Stderr, "已取消在线修复。")
			pauseBeforeMenu()
			return nil
		}
	} else {
		yes, cancelled, cerr := askConfirm(fmt.Sprintf("确认在测试环境对 %s 执行以上 %d 项修复？", target, len(selections)), "", false)
		if cerr != nil || cancelled || !yes {
			fmt.Fprintln(os.Stderr, "已取消在线修复。")
			pauseBeforeMenu()
			return nil
		}
	}

	fixResp, err := callWithVaultGuard(ctx, "执行基线一键修复", func(gctx context.Context) (*protocol.BaselineFixResp, error) {
		return cli.FixBaseline(gctx, protocol.BaselineFixReq{
			Scope:         resp.Scope,
			ClusterName:   resp.ClusterName,
			TenantName:    resp.TenantName,
			BaselineName:  resp.BaselineName,
			ConfirmTarget: confirmTarget,
			Items:         selections,
		})
	})
	if err != nil {
		return err
	}

	printBaselineFixResult(fixResp)
	pauseBeforeMenu()
	return nil
}

func runBatchBaselineDiffFlow(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterFilter string, includeCluster bool) error {
	fmt.Fprintln(os.Stderr, "\n正在并发执行批量基线漂移巡检...")
	batch, err := cli.BatchDiffBaseline(ctx, protocol.BaselineBatchDiffReq{
		ClusterName:    clusterFilter,
		IncludeCluster: includeCluster,
	})
	if err != nil {
		return err
	}

	for {
		printBatchBaselineSummary(batch)
		opts := []tui.Option{
			{ID: "__export__", Label: "[导出多 Sheet 批量巡检报告 (.xlsx / .csv)]", Detail: "Sheet1 总览汇总 + Sheet2 全部漂移明细", IsAction: true},
		}
		for i, r := range batch.Results {
			target := r.ClusterName
			if r.Scope == "tenant" {
				target = tenantref.Format(r.ClusterName, r.TenantName)
			}
			status := "CLEAN"
			if r.ErrorMessage != "" || r.NeedsWorkloadPrompt {
				status = "NEED_ATTN"
			} else if r.DriftCount > 0 || r.MissingCount > 0 {
				status = fmt.Sprintf("DRIFT(%d)", r.DriftCount)
			}
			opts = append(opts, tui.Option{
				ID:    fmt.Sprintf("idx:%d", i),
				Label: fmt.Sprintf("[%s] %s (%s)", status, target, r.Scope),
				Detail: fmt.Sprintf("OB %s · 基线: %s · MATCH=%d DRIFT=%d MISSING=%d",
					r.OBVersion, firstNonEmptyStr(r.BaselineName, "-"), r.MatchCount, r.DriftCount, r.MissingCount),
			})
		}
		opts = append(opts, tui.Option{ID: "__back__", Label: "返回上级菜单", IsAction: true})

		sel, err := tui.SelectOne(
			"批量基线巡检总览（选中单目标可钻取深查与受控修复）",
			fmt.Sprintf("共 %d 个目标 | 正常 %d | 存在漂移 %d | 待处理/异常 %d", batch.TotalTargets, batch.CleanTargets, batch.DriftTargets, batch.ErrorTargets),
			opts,
			true,
		)
		if err != nil || sel == nil || sel.ID == "__back__" {
			return err
		}
		if sel.ID == "__export__" {
			ts := time.Now().Format("20060102_150405")
			defPath := fmt.Sprintf("baseline_batch_report_%s.xlsx", ts)
			outPath, back := promptLineDefault("请输入批量巡检报告保存路径 (.xlsx / .csv)", defPath)
			if back {
				continue
			}
			if err := exportBaselineDiffReport(outPath, batch.Results); err != nil {
				fmt.Fprintf(os.Stderr, "[!] 导出报告失败: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "\n✓ 已导出批量基线巡检报告: %s\n", outPath)
			}
			pauseBeforeMenu()
			continue
		}
		if strings.HasPrefix(sel.ID, "idx:") {
			idx, _ := strconv.Atoi(strings.TrimPrefix(sel.ID, "idx:"))
			if idx >= 0 && idx < len(batch.Results) {
				r := batch.Results[idx]
				if err := runSingleBaselineDiffFlow(ctx, cli, prof, r.Scope, r.ClusterName, r.TenantName, ""); err != nil {
					fmt.Fprintf(os.Stderr, "巡检失败: %v\n", err)
					pauseBeforeMenu()
				}
				// Refresh batch after drill-down
				if refreshed, rerr := cli.BatchDiffBaseline(ctx, protocol.BaselineBatchDiffReq{
					ClusterName: clusterFilter, IncludeCluster: includeCluster,
				}); rerr == nil {
					batch = refreshed
				}
			}
		}
	}
}

func printBaselineDiffReport(resp *protocol.BaselineDiffResp) {
	target := resp.ClusterName
	if resp.Scope == "tenant" {
		target = tenantref.Format(resp.ClusterName, resp.TenantName)
	}
	fmt.Printf("\n── 基线漂移巡检报告: %s (%s) ─────────────────────────\n", target, resp.Scope)
	fmt.Printf("  OB版本: %s | 兼容模式: %s | 租户场景: %s | 对比基线: %s\n",
		resp.OBVersion, firstNonEmptyStr(resp.CompatMode, "-"), firstNonEmptyStr(strings.ToUpper(resp.WorkloadType), "-"), resp.BaselineName)
	fmt.Printf("  统计  : MATCH=%d | DRIFT=%d (可在线修复=%d) | MISSING=%d\n\n",
		resp.MatchCount, resp.DriftCount, resp.FixableCount, resp.MissingCount)

	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "STATUS\tKIND\tPARAM_NAME\tACTUAL\tEXPECTED\tEDIT_LEVEL\tNOTE")
	for _, it := range resp.Items {
		note := it.Comment
		if it.BlockReason != "" {
			note = it.BlockReason
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Status, it.ItemKind, it.ParamName, firstNonEmptyStr(it.ActualValue, "<missing>"), it.ExpectedValue, firstNonEmptyStr(it.EditLevel, "-"), note)
	}
	_ = w.Flush()
}

func printBatchBaselineSummary(batch *protocol.BaselineBatchDiffResp) {
	fmt.Printf("\n── 批量基线巡检总览 (共 %d 个目标 | 正常 %d | 漂移 %d | 异常/待标定 %d) ──\n\n",
		batch.TotalTargets, batch.CleanTargets, batch.DriftTargets, batch.ErrorTargets)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "SCOPE\tTARGET\tOB_VER\tBASELINE\tMATCH\tDRIFT\tMISSING\tSTATUS")
	for _, r := range batch.Results {
		target := r.ClusterName
		if r.Scope == "tenant" {
			target = tenantref.Format(r.ClusterName, r.TenantName)
		}
		st := "OK"
		if r.NeedsWorkloadPrompt {
			st = "NEEDS_WORKLOAD(4.4)"
		} else if r.ErrorMessage != "" {
			st = "ERROR: " + r.ErrorMessage
		} else if r.DriftCount > 0 || r.MissingCount > 0 {
			st = "DRIFT"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\n",
			r.Scope, target, firstNonEmptyStr(r.OBVersion, "-"), firstNonEmptyStr(r.BaselineName, "-"),
			r.MatchCount, r.DriftCount, r.MissingCount, st)
	}
	_ = w.Flush()
}

func printBaselineFixResult(res *protocol.BaselineFixResp) {
	target := res.ClusterName
	if res.Scope == "tenant" {
		target = tenantref.Format(res.ClusterName, res.TenantName)
	}
	fmt.Printf("\n── 受控对齐修复结果: %s (成功 %d / 拦截 %d / 失败 %d) ──\n\n", target, res.Succeeded, res.Blocked, res.Failed)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "PARAM\tSTATUS\tVERIFIED\tOLD -> NEW (AFTER)\tMESSAGE")
	for _, r := range res.Results {
		fmt.Fprintf(w, "%s\t%s\t%v\t%s -> %s (%s)\t%s\n",
			r.ParamName, r.Status, r.Verified, r.OldValue, r.NewValue, firstNonEmptyStr(r.ActualAfter, "-"), r.Message)
	}
	_ = w.Flush()
	if strings.TrimSpace(res.RollbackScript) != "" {
		fmt.Printf("\n[回滚 SQL 快照]\n%s", res.RollbackScript)
	}
}

func exportBaselineFixSQLFile(outPath string, resp *protocol.BaselineDiffResp) error {
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString(resp.FullFixSQL)
	if strings.TrimSpace(resp.FullRollbackSQL) != "" {
		sb.WriteString("\n-- ==========================================================\n")
		sb.WriteString("-- 以下为对应的回滚 SQL（保留备查，执行修复时请勿直接运行以下段落）\n")
		sb.WriteString("-- ==========================================================\n\n")
		sb.WriteString(resp.FullRollbackSQL)
	}
	return os.WriteFile(abs, []byte(sb.String()), 0o640)
}

func exportBaselineDiffReport(outPath string, results []protocol.BaselineDiffResp) error {
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return err
	}
	fmtName := quickexport.FormatFromPath(abs)
	if fmtName == "" {
		fmtName = "xlsx"
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}

	summaryTbl := quickexport.TableResult{
		Name:    "巡检总览",
		Columns: []string{"作用域", "目标", "OB版本", "兼容模式", "场景", "基线名", "MATCH", "DRIFT", "MISSING", "状态/说明"},
	}
	detailTbl := quickexport.TableResult{
		Name:    "漂移明细",
		Columns: []string{"目标", "基线名", "状态", "类型", "参数名", "当前值", "基线期望值", "生效级别", "可在线修复", "说明"},
	}

	for _, r := range results {
		target := r.ClusterName
		if r.Scope == "tenant" {
			target = tenantref.Format(r.ClusterName, r.TenantName)
		}
		st := "OK"
		if r.ErrorMessage != "" {
			st = r.ErrorMessage
		} else if r.DriftCount > 0 || r.MissingCount > 0 {
			st = "DRIFT"
		}
		summaryTbl.Rows = append(summaryTbl.Rows, []quickexport.CellValue{
			{Text: r.Scope}, {Text: target}, {Text: r.OBVersion}, {Text: r.CompatMode},
			{Text: firstNonEmptyStr(r.WorkloadType, "common")}, {Text: r.BaselineName},
			{Text: strconv.Itoa(r.MatchCount)}, {Text: strconv.Itoa(r.DriftCount)},
			{Text: strconv.Itoa(r.MissingCount)}, {Text: st},
		})
		for _, it := range r.Items {
			note := it.Comment
			if it.BlockReason != "" {
				note = it.BlockReason
			}
			detailTbl.Rows = append(detailTbl.Rows, []quickexport.CellValue{
				{Text: target}, {Text: r.BaselineName}, {Text: it.Status}, {Text: it.ItemKind},
				{Text: it.ParamName}, {Text: it.ActualValue}, {Text: it.ExpectedValue},
				{Text: it.EditLevel}, {Text: strconv.FormatBool(it.CanOnlineFix)}, {Text: note},
			})
		}
	}

	f, err := os.OpenFile(abs, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	return quickexport.WriteTables(f, fmtName, []quickexport.TableResult{summaryTbl, detailTbl}, false)
}

func buildBaselineDiffCLI(scope, cluster, tenant, baseline string) string {
	var parts []string
	if scope == "cluster" {
		parts = []string{"obx baseline diff --scope cluster", cluster}
	} else {
		parts = []string{"obx baseline diff", tenantref.ShellArg(cluster, tenant)}
	}
	if baseline != "" {
		parts = append(parts, "--baseline", baseline)
	}
	return strings.Join(parts, " ")
}

func printJSONIndented(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

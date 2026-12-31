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
	_, err := runSingleBaselineDiffFlowWithState(ctx, cli, prof, scope, clusterName, tenantName, explicitBaseline)
	return err
}

func runSingleBaselineDiffFlowWithState(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, scope, clusterName, tenantName, explicitBaseline string) (bool, error) {
	if scope == "" {
		scope = "tenant"
	}
	targetLabel := baselineTargetLabel(scope, clusterName, tenantName)
	pop := tui.PushBreadcrumb("基线巡检 · " + targetLabel)
	defer pop()

	curBaseline := explicitBaseline
	curWorkload := ""
	mutated := false

	for {
		var resp *protocol.BaselineDiffResp
		err := tui.RunWithSpinner(ctx, fmt.Sprintf("正在巡检 %s 参数与全局变量", targetLabel), func(sctx context.Context) error {
			var derr error
			resp, derr = cli.DiffBaseline(sctx, protocol.BaselineDiffReq{
				Scope:        scope,
				ClusterName:  clusterName,
				TenantName:   tenantName,
				BaselineName: curBaseline,
				WorkloadType: curWorkload,
			})
			return derr
		})
		if err != nil {
			return mutated, err
		}

		// OB >= 4.4 tenant with unset workload_type -> prompt once and persist to tenants.workload_type
		if resp.NeedsWorkloadPrompt {
			notifyWarn(resp.ErrorMessage, "")
			wlSel, err := tui.SelectOne(
				fmt.Sprintf("为 OB %s 租户 %s 指定业务负载场景", resp.OBVersion, targetLabel),
				"OB 4.4+ 按租户负载场景匹配基线，选定后将自动保存",
				[]tui.Option{
					{ID: "oltp", Label: "OLTP (交易型)", Detail: "匹配 ob4.4-*-oltp 基线"},
					{ID: "htap", Label: "HTAP (混合型)", Detail: "匹配 ob4.4-*-htap 基线"},
					{ID: "olap", Label: "OLAP (分析型)", Detail: "匹配 ob4.4-*-olap 基线"},
				},
				false,
			)
			if err != nil || wlSel == nil {
				return mutated, err
			}
			if err := cli.UpdateTenantWorkload(ctx, protocol.UpdateTenantWorkloadReq{
				ClusterName:  clusterName,
				TenantName:   tenantName,
				WorkloadType: wlSel.ID,
			}); err != nil {
				return mutated, fmt.Errorf("保存租户场景失败: %w", err)
			}
			curWorkload = wlSel.ID
			mutated = true
			notifyOK("已保存 %s 业务负载场景: %s", targetLabel, strings.ToUpper(wlSel.ID))
			continue
		}

		sel, err := selectBaselineDiffAction(targetLabel, resp)
		if err != nil || sel == nil || sel.ID == "back" {
			return mutated, err
		}

		switch sel.ID {
		case "fix_multi":
			fixed, ferr := runInteractiveBaselineFix(ctx, cli, prof, resp)
			if ferr != nil {
				notifyErrPrefix("基线修复异常", ferr)
			}
			if fixed {
				mutated = true
			}

		case "export_sql":
			ts := time.Now().Format("20060102_150405")
			safeName := strings.ReplaceAll(targetLabel, "/", "_")
			defPath := fmt.Sprintf("baseline_fix_%s_%s.sql", safeName, ts)
			outPath, back := promptLineDefault("请输入 SQL 脚本保存路径", defPath)
			if back {
				continue
			}
			if err := exportBaselineFixSQLFile(outPath, resp); err != nil {
				notifyErrPrefix("导出 SQL 失败", err)
			} else {
				notifyOK("已导出修复与回滚 SQL 脚本: %s", outPath)
			}

		case "export_report":
			ts := time.Now().Format("20060102_150405")
			safeName := strings.ReplaceAll(targetLabel, "/", "_")
			defPath := fmt.Sprintf("baseline_diff_%s_%s.xlsx", safeName, ts)
			outPath, back := promptLineDefault("请输入巡检报告保存路径 (.xlsx / .csv)", defPath)
			if back {
				continue
			}
			if err := exportBaselineDiffReport(outPath, []protocol.BaselineDiffResp{*resp}); err != nil {
				notifyErrPrefix("导出报告失败", err)
			} else {
				notifyOK("已导出基线巡检报告: %s", outPath)
			}

		case "switch_baseline":
			list, err := cli.ListBaselines(ctx, scope, "", "", "")
			if err != nil {
				notifyErrPrefix("加载基线列表失败", err)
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

func runInteractiveBaselineFix(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, resp *protocol.BaselineDiffResp) (bool, error) {
	var fixOpts []tui.Option
	itemMap := make(map[string]protocol.BaselineDiffItem)
	var blocked int
	rowWidth := max(24, tui.TerminalWidth()-14)

	for _, it := range resp.Items {
		if it.Status != "DRIFT" {
			continue
		}
		if !it.CanOnlineFix {
			blocked++
			continue
		}
		key := it.ItemKind + ":" + it.ParamName
		itemMap[key] = it
		label := fmt.Sprintf("%s (%s)", it.ParamName, baselineItemKindLabel(it.ItemKind))
		detail := fmt.Sprintf("%q → %q  [%s]", it.ActualValue, it.ExpectedValue, it.EditLevel)
		if tui.IsShellMode() {
			label = tui.TruncateWidth(label, rowWidth/2)
		}
		fixOpts = append(fixOpts, tui.Option{
			ID:         key,
			Label:      label,
			Detail:     tui.TruncateWidth(detail, rowWidth-min(tui.DisplayWidth(label), rowWidth/2)),
			SearchText: it.ParamName + " " + detail,
		})
	}
	if len(fixOpts) == 0 {
		notifyInfo("没有可在线修复的动态漂移项")
		return false, nil
	}

	subtitle := "请跳过业务有意调整的参数"
	if blocked > 0 {
		subtitle += fmt.Sprintf(" · %d 项不可在线修复（原因见巡检明细）", blocked)
	}
	chosen, canceled, err := tui.SelectMultiRequired(
		"勾选要在线修复的漂移项",
		subtitle,
		fixOpts,
		nil,
	)
	if err != nil || canceled || len(chosen) == 0 {
		return false, err
	}

	target := baselineTargetLabel(resp.Scope, resp.ClusterName, resp.TenantName)
	items := make([]protocol.BaselineDiffItem, 0, len(chosen))
	selections := make([]protocol.BaselineFixSelection, 0, len(chosen))
	for _, c := range chosen {
		it := itemMap[c.ID]
		items = append(items, it)
		selections = append(selections, protocol.BaselineFixSelection{
			ItemKind:      it.ItemKind,
			ParamName:     it.ParamName,
			ExpectedValue: it.ExpectedValue,
		})
	}
	proceed, err := reviewBaselineFix(target, resp.BaselineName, items)
	if err != nil || !proceed {
		return false, err
	}

	if prof.Env == config.EnvProd {
		var alternatives []string
		if resp.Scope == "tenant" {
			alternatives = append(alternatives, tenantref.Legacy(resp.ClusterName, resp.TenantName))
		}
		ok, cerr := tui.PromptTypedConfirm("生产环境在线修复确认",
			fmt.Sprintf("即将对生产环境在线修复 %d 项参数/变量，请核对目标名称。", len(selections)), target, alternatives...)
		if cerr != nil || !ok {
			notifyInfo("已取消在线修复")
			return false, nil
		}
	} else {
		yes, cancelled, cerr := askConfirm(fmt.Sprintf("确认在测试环境对 %s 执行 %d 项修复？", target, len(selections)), "", false)
		if cerr != nil || cancelled || !yes {
			notifyInfo("已取消在线修复")
			return false, nil
		}
	}

	var fixResp *protocol.BaselineFixResp
	err = tui.RunWithSpinner(ctx, fmt.Sprintf("正在对 %s 执行 %d 项基线修复与回查", target, len(selections)), func(sctx context.Context) error {
		var ferr error
		fixResp, ferr = callWithVaultGuard(sctx, "执行基线在线修复", func(gctx context.Context) (*protocol.BaselineFixResp, error) {
			return cli.FixBaseline(gctx, protocol.BaselineFixReq{
				Scope:         resp.Scope,
				ClusterName:   resp.ClusterName,
				TenantName:    resp.TenantName,
				BaselineName:  resp.BaselineName,
				ConfirmTarget: target,
				Items:         selections,
			})
		})
		return ferr
	})
	if err != nil {
		return false, err
	}

	return true, showBaselineFixSummary(fixResp)
}

func runBatchBaselineDiffFlow(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterFilter string, includeCluster bool) error {
	fetchBatch := func(fctx context.Context) (*protocol.BaselineBatchDiffResp, error) {
		var res *protocol.BaselineBatchDiffResp
		err := tui.RunWithSpinner(fctx, "正在并发执行批量基线漂移巡检", func(sctx context.Context) error {
			var berr error
			res, berr = cli.BatchDiffBaseline(sctx, protocol.BaselineBatchDiffReq{
				ClusterName:    clusterFilter,
				IncludeCluster: includeCluster,
			})
			return berr
		})
		return res, err
	}
	singleDiff := func(sctx context.Context, p *protocol.SessionProfile, scope, clusterName, tenantName, explicitBaseline string) (bool, error) {
		return runSingleBaselineDiffFlowWithState(sctx, cli, p, scope, clusterName, tenantName, explicitBaseline)
	}
	return runBatchBaselineDiffFlowWithOps(ctx, prof, fetchBatch, singleDiff, exportBaselineDiffReport)
}

func runBatchBaselineDiffFlowWithOps(
	ctx context.Context,
	prof *protocol.SessionProfile,
	fetchBatch func(context.Context) (*protocol.BaselineBatchDiffResp, error),
	singleDiffFn func(context.Context, *protocol.SessionProfile, string, string, string, string) (bool, error),
	exportFn func(string, []protocol.BaselineDiffResp) error,
) error {
	pop := tui.PushBreadcrumb("批量基线巡检")
	defer pop()

	batch, err := fetchBatch(ctx)
	if err != nil {
		return err
	}

	lastID := ""
	for {
		opts := []tui.Option{
			{ID: "__export__", Label: "▶ 导出批量巡检报告 (.xlsx / .csv)", Detail: "含总览汇总与全部漂移明细两个 Sheet", IsAction: true},
		}
		byID := make(map[string]protocol.BaselineDiffResp, len(batch.Results))
		for _, r := range batch.Results {
			target := baselineTargetLabel(r.Scope, r.ClusterName, r.TenantName)
			scopeDisp := baselineScopeLabel(r.Scope)
			status := "一致"
			tone := tui.ToneSuccess
			if r.ErrorMessage != "" || r.NeedsWorkloadPrompt {
				status = "待处理"
				tone = tui.ToneError
			} else if r.DriftCount > 0 || r.MissingCount > 0 {
				status = fmt.Sprintf("漂移(%d)", r.DriftCount)
				tone = tui.ToneWarn
			}
			id := r.Scope + ":" + target
			byID[id] = r
			opts = append(opts, tui.Option{
				ID:          id,
				Label:       target,
				Columns:     []string{status, target, scopeDisp, "v" + r.OBVersion, firstNonEmptyStr(r.BaselineName, "-"), fmt.Sprintf("%d/%d/%d", r.MatchCount, r.DriftCount, r.MissingCount)},
				ColumnTones: []tui.CellTone{tone, tui.ToneDefault, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted},
				SearchText:  status + " " + target + " " + r.Scope + " " + scopeDisp + " " + r.OBVersion + " " + r.BaselineName,
			})
		}

		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "批量基线巡检总览",
			Subtitle:     fmt.Sprintf("共 %d 目标 · 一致 %d · 漂移 %d · 待处理 %d（回车查看详情与修复）", batch.TotalTargets, batch.CleanTargets, batch.DriftTargets, batch.ErrorTargets),
			Headers:      []string{"状态", "目标", "范围", "版本", "基线", "匹配/漂移/缺失"},
			Options:      opts,
			SearchMode:   tui.SearchImmediate,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil || sel == nil {
			return err
		}
		if sel.ID == tui.RefreshActionID {
			if refreshed, rerr := fetchBatch(ctx); rerr != nil {
				notifyWarn("刷新批量巡检失败: "+rerr.Error(), tui.RefreshRetryHint(tui.SearchImmediate))
			} else {
				batch = refreshed
				notifyInfo("已重新执行批量基线巡检")
			}
			continue
		}
		lastID = sel.ID
		if sel.ID == "__export__" {
			ts := time.Now().Format("20060102_150405")
			defPath := fmt.Sprintf("baseline_batch_report_%s.xlsx", ts)
			outPath, back := promptLineDefault("请输入批量巡检报告保存路径 (.xlsx / .csv)", defPath)
			if back {
				continue
			}
			if err := exportFn(outPath, batch.Results); err != nil {
				notifyErrPrefix("导出报告失败", err)
			} else {
				notifyOK("已导出批量基线巡检报告: %s", outPath)
			}
			continue
		}
		if r, ok := byID[sel.ID]; ok {
			mutated, derr := singleDiffFn(ctx, prof, r.Scope, r.ClusterName, r.TenantName, "")
			if mutated {
				if refreshed, rerr := fetchBatch(ctx); rerr != nil {
					if derr != nil {
						notifyWarn("变更已生效，但单目标重查与刷新批量总览均失败: "+rerr.Error(), tui.RefreshRetryHint(tui.SearchImmediate))
					} else {
						notifyWarn("修复已生效，但刷新批量总览失败: "+rerr.Error(), tui.RefreshRetryHint(tui.SearchImmediate))
					}
				} else {
					batch = refreshed
					if derr != nil {
						notifyWarn("变更已生效且批量总览已刷新，单目标重查失败: "+derr.Error(), "")
					}
				}
			} else if derr != nil {
				notifyErrPrefix("巡检失败", derr)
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

func printJSONIndented(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

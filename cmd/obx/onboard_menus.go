package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/tui"
)

// runOnboardInteractiveMenu implements the zero-file 3-layer asset coverage & onboarding hub.
func runOnboardInteractiveMenu(ctx context.Context, cli *client.Client) error {
	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		return err
	}
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: 资产纳管仅限 admin 角色")
	}

	ensureSessionContext(prof)
	pop := tui.PushBreadcrumb("老租户纳管")
	defer pop()

	lastID := ""
	for {
		opts := []tui.Option{
			{ID: "layer1", Label: "OCP → 集群覆盖缺口 (第 1 层)", Detail: "发现尚未纳管的新集群，支持一键导入或标记忽略 (OCP 元库/备库等)"},
			{ID: "layer2", Label: "集群 → 租户缺口与并发纳管 (第 2 层)", Detail: "实时比对现网租户，一键并发纳管或单租户补录（不污染正常连库列表）"},
			{ID: "layer3", Label: "已纳管租户 → 账号缺口治理 (第 3 层)", Detail: "筛选缺只读/未纳管账号，重扫租户新用户、补密或修正角色归属"},
			{ID: "legacy", Label: "高级: 离线 YAML 清单模式 (scan / apply)", Detail: "需导出 YAML 人工逐条审阅后再执行的传统两步流程"},
		}
		sub := fmt.Sprintf("三层零文件资产治理 · 环境 %s", strings.ToUpper(prof.Env))
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "老租户纳管",
			Subtitle: sub,
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		lastID = sel.ID

		switch sel.ID {
		case "layer1":
			if err := runLayer1ClusterGapMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		case "layer2":
			if _, err := runLayer2PickClusterMenu(ctx, cli, prof); err != nil {
				notifyErr(err)
			}
		case "layer3":
			if err := runLayer3AccountGovernanceMenu(ctx, cli, prof); err != nil {
				notifyErr(err)
			}
		case "legacy":
			if err := runLegacyYAMLOnboardMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		}
	}
}

// --- Layer 1: OCP -> Cluster Coverage & Ignore Management ---

func runLayer1ClusterGapMenu(ctx context.Context, cli *client.Client) error {
	sources, err := cli.ListOCPSources(ctx)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		fmt.Println("当前尚未配置 OCP 数据源，先进入 OCP 接入引导...")
		if err := interactiveOCPSetupAndSync(ctx, cli); err != nil {
			if errors.Is(err, tui.ErrCancelled) {
				return nil
			}
			return err
		}
		pauseBeforeMenu()
		return nil
	}

	srcName := sources[0].Name
	if len(sources) > 1 {
		var sOpts []tui.Option
		for _, s := range sources {
			sOpts = append(sOpts, tui.Option{ID: s.Name, Label: s.Name, Detail: s.Endpoint})
		}
		picked, err := tui.SelectOne("选择要巡检的 OCP 数据源", "", sOpts, false)
		if err != nil || picked == nil {
			return err
		}
		srcName = picked.ID
	}

	pop := tui.PushBreadcrumb("第 1 层 · " + srcName)
	defer pop()

	lastID := ""
	for {
		var discovered []protocol.OCPDiscoveredCluster
		var localClusters []protocol.ClusterInfo
		var ignoredList []protocol.IgnoredAssetInfo
		if err := tui.RunWithSpinner(ctx, fmt.Sprintf("正在从 OCP [%s] 比对集群覆盖缺口", srcName), func(sctx context.Context) error {
			var derr error
			discovered, derr = cli.DiscoverOCPClusters(sctx, srcName)
			if derr != nil {
				return derr
			}
			localClusters, derr = cli.ListClusters(sctx)
			if derr != nil {
				return derr
			}
			ignoredList, derr = cli.ListIgnoredAssets(sctx, "cluster")
			return derr
		}); err != nil {
			return err
		}

		localMap := make(map[string]protocol.ClusterInfo, len(localClusters))
		for _, c := range localClusters {
			localMap[c.ClusterName] = c
		}
		ignoredMap := make(map[string]string, len(ignoredList))
		for _, ig := range ignoredList {
			ignoredMap[ig.ClusterName] = ig.Reason
		}

		var unmanagedOpts, managedOpts []tui.Option
		var unmanagedDiscovered []protocol.OCPDiscoveredCluster
		managedCnt, gapCnt, ignoredCnt := 0, 0, 0

		for _, dc := range discovered {
			ep := fmt.Sprintf("%s:%d", dc.OBProxyHost, dc.OBProxyPort)
			if dc.OBProxyHost == "" {
				ep = "(未匹配 OBProxy)"
			}
			if reason, ig := ignoredMap[dc.ClusterName]; ig {
				ignoredCnt++
				_ = reason
				continue
			}
			if lc, ok := localMap[dc.ClusterName]; ok {
				managedCnt++
				managedOpts = append(managedOpts, tui.Option{
					ID:          "managed:" + dc.ClusterName,
					Label:       dc.ClusterName,
					Columns:     []string{dc.ClusterName, "已纳管", "v" + dc.OBVersion, ep, fmt.Sprintf("本地租户:%d", lc.TenantCount)},
					ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneSuccess, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted},
					SearchText:  dc.ClusterName + " 已纳管",
				})
			} else {
				gapCnt++
				unmanagedDiscovered = append(unmanagedDiscovered, dc)
				unmanagedOpts = append(unmanagedOpts, tui.Option{
					ID:          "gap:" + dc.ClusterName,
					Label:       dc.ClusterName,
					Columns:     []string{dc.ClusterName, "未纳管", "v" + dc.OBVersion, ep, fmt.Sprintf("OCP租户:%d", dc.TenantCount)},
					ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneWarn, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted},
					SearchText:  dc.ClusterName + " 未纳管",
				})
			}
		}

		var opts []tui.Option
		if len(unmanagedDiscovered) > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:sync_all_gaps",
				Label:    fmt.Sprintf("▶ 勾选导入未纳管集群 (%d 个)", len(unmanagedDiscovered)),
				Detail:   "一次性勾选同步至 obx 本地台账",
				IsAction: true,
			})
		}
		if ignoredCnt > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:ignored_list",
				Label:    fmt.Sprintf("▶ 查看/恢复已忽略集群 (%d 个)", ignoredCnt),
				Detail:   "查看 OCP 元库/备集群等忽略项并可取消忽略",
				IsAction: true,
			})
		}
		opts = append(opts, unmanagedOpts...)
		opts = append(opts, managedOpts...)

		sub := fmt.Sprintf("OCP %s · 远端 %d · 已纳管 %d · 未纳管 %d · 已忽略 %d",
			srcName, len(discovered), managedCnt, gapCnt, ignoredCnt)
		headers := []string{"集群名", "纳管状态", "版本", "OBProxy 接入", "备注"}
		searchMode := tui.SearchOnDemand
		if len(discovered) > 8 {
			searchMode = tui.SearchImmediate
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:        "第 1 层 · OCP 集群覆盖缺口",
			Subtitle:     sub,
			Headers:      headers,
			Options:      opts,
			SearchMode:   searchMode,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == tui.RefreshActionID {
			notifyInfo("已刷新 OCP 集群覆盖缺口")
			continue
		}
		lastID = sel.ID

		switch {
		case sel.ID == "action:sync_all_gaps":
			selected, err := tui.PickClustersMulti("勾选要导入 obx 的未纳管集群", unmanagedDiscovered)
			if err != nil {
				notifyErr(err)
			} else if len(selected) > 0 {
				var ids []int64
				for _, s := range selected {
					ids = append(ids, s.OCPClusterID)
				}
				resp, err := cli.SyncOCPClusters(ctx, srcName, protocol.OCPSyncReq{ClusterIDs: ids})
				if err != nil {
					notifyErrPrefix("导入集群失败", err)
				} else {
					notifyOK("已导入 %d 个集群: %s", resp.SyncedCount, strings.Join(resp.Clusters, ", "))
				}
			}

		case sel.ID == "action:ignored_list":
			if err := runIgnoredClustersSubMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}

		case strings.HasPrefix(sel.ID, "gap:"):
			cname := strings.TrimPrefix(sel.ID, "gap:")
			var target *protocol.OCPDiscoveredCluster
			for i := range unmanagedDiscovered {
				if unmanagedDiscovered[i].ClusterName == cname {
					target = &unmanagedDiscovered[i]
					break
				}
			}
			if target == nil {
				continue
			}
			act, err := tui.SelectOne("未纳管集群 -> "+cname, "选择导入或标记为忽略", []tui.Option{
				{ID: "import", Label: "立即导入该集群到 obx", Detail: "同步 OBProxy 接入信息后进入租户纳管"},
				{ID: "ignore", Label: "标记为「忽略」（如 OCP 元库/备集群）", Detail: "后续巡检默认隐藏，随时可恢复"},
			}, false)
			if err != nil || act == nil {
				continue
			}
			if act.ID == "import" {
				resp, err := cli.SyncOCPClusters(ctx, srcName, protocol.OCPSyncReq{ClusterIDs: []int64{target.OCPClusterID}})
				if err != nil {
					fmt.Fprintf(os.Stderr, "导入失败: %v\n", err)
				} else {
					fmt.Printf("✓ 已导入集群 %s\n", strings.Join(resp.Clusters, ", "))
				}
				pauseBeforeMenu()
			} else if act.ID == "ignore" {
				reason, cancelled, rerr := askInput("输入忽略原因", "如 OCP元库 / 备集群，直接回车用默认值", "例如: 非业务纳管集群", "非业务纳管集群", nil)
				if rerr != nil {
					fmt.Fprintf(os.Stderr, "输入失败: %v\n", rerr)
				} else if cancelled {
					continue
				} else if err := cli.IgnoreAsset(ctx, protocol.IgnoreAssetReq{AssetType: "cluster", ClusterName: cname, Reason: reason}); err != nil {
					fmt.Fprintf(os.Stderr, "标记失败: %v\n", err)
				} else {
					fmt.Printf("✓ 已将集群 %s 标记为忽略\n", cname)
				}
				pauseBeforeMenu()
			}

		case strings.HasPrefix(sel.ID, "managed:"):
			cname := strings.TrimPrefix(sel.ID, "managed:")
			prof, _ := cli.SessionProfile(ctx)
			if _, err := runLayer2ClusterTenantGapMenu(ctx, cli, prof, cname); err != nil {
				notifyErrPrefix("检查集群租户缺口失败", err)
			}
		}
	}
}

func runIgnoredClustersSubMenu(ctx context.Context, cli *client.Client) error {
	for {
		list, err := cli.ListIgnoredAssets(ctx, "cluster")
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("当前没有已忽略的集群。")
			return nil
		}
		var opts []tui.Option
		for _, ig := range list {
			r := ig.Reason
			if r == "" {
				r = "-"
			}
			opts = append(opts, tui.Option{
				ID:      ig.ClusterName,
				Label:   ig.ClusterName,
				Columns: []string{ig.ClusterName, r, formatLocalTime(ig.CreatedAt, "2006-01-02 15:04")},
			})
		}
		sel, err := tui.SelectTable("已忽略的 OCP 集群（选中可恢复显示）", "选中条目可取消忽略", []string{"集群名", "忽略原因", "标记时间"}, opts, false)
		if err != nil || sel == nil {
			return err
		}
		ok, cancelled, cerr := askConfirm(fmt.Sprintf("确定取消忽略集群 %s?", sel.ID), "恢复后将在资产缺口巡检中重新显示", true)
		if cerr != nil {
			return cerr
		}
		if !cancelled && ok {
			if err := cli.UnignoreAsset(ctx, "cluster", sel.ID, ""); err != nil {
				fmt.Fprintf(os.Stderr, "取消失败: %v\n", err)
			} else {
				fmt.Printf("✓ 已恢复显示集群 %s\n", sel.ID)
			}
			pauseBeforeMenu()
		}
	}
}

// --- Layer 2: Cluster -> Tenant Coverage & One-Step Concurrent Onboarding ---

func runLayer2PickClusterMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) (bool, error) {
	return runLayer2PickClusterMenuWithOps(
		ctx,
		prof,
		cli.ListClusters,
		func(gctx context.Context, p *protocol.SessionProfile, cname string) (bool, error) {
			return runLayer2ClusterTenantGapMenu(gctx, cli, p, cname)
		},
	)
}

func runLayer2PickClusterMenuWithOps(
	ctx context.Context,
	prof *protocol.SessionProfile,
	listClustersFn func(context.Context) ([]protocol.ClusterInfo, error),
	openClusterGapFn func(context.Context, *protocol.SessionProfile, string) (bool, error),
) (bool, error) {
	pop := tui.PushBreadcrumb("第 2 层 · 选择集群")
	defer pop()

	var clusters []protocol.ClusterInfo
	hasSnapshot := false
	needFetch := true
	anyMutated := false
	lastID := ""

	for {
		if needFetch {
			fetched, err := listClustersFn(ctx)
			if err != nil {
				if !hasSnapshot {
					return anyMutated, err
				}
				retryMode := tui.SearchOnDemand
				if len(clusters) > 5 {
					retryMode = tui.SearchImmediate
				}
				notifyWarn("刷新集群列表失败: "+err.Error(), tui.RefreshRetryHint(retryMode))
			} else {
				clusters = fetched
				hasSnapshot = true
			}
			needFetch = false
		}
		if len(clusters) == 0 {
			return anyMutated, fmt.Errorf("尚未注册任何集群，请先通过第 1 层或 `obx ocp add` 导入集群")
		}
		var opts []tui.Option
		for _, c := range clusters {
			opts = append(opts, tui.Option{
				ID:         c.ClusterName,
				Label:      c.ClusterName,
				Columns:    []string{c.ClusterName, "v" + c.OBVersion, fmt.Sprintf("%s:%d", c.OBProxyHost, c.OBProxyPort), strconv.Itoa(c.TenantCount), c.SourceType},
				SearchText: c.ClusterName + " " + c.OBVersion + " " + c.OBProxyHost,
			})
		}
		headers := []string{"集群名", "版本", "OBProxy 接入", "本地已纳管租户", "来源"}
		searchMode := tui.SearchOnDemand
		if len(clusters) > 5 {
			searchMode = tui.SearchImmediate
		}
		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "第 2 层 · 选择要检查租户缺口的集群",
			Subtitle:     "实时对比现网租户并支持一步并发纳管",
			Headers:      headers,
			Options:      opts,
			SearchMode:   searchMode,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil || sel == nil {
			return anyMutated, err
		}
		if sel.ID == tui.RefreshActionID {
			needFetch = true
			notifyInfo("已刷新集群列表")
			continue
		}
		lastID = sel.ID
		subMutated, gerr := openClusterGapFn(ctx, prof, sel.ID)
		if gerr != nil {
			notifyErrPrefix("检查集群 "+sel.ID+" 失败", gerr)
		}
		if subMutated {
			anyMutated = true
			needFetch = true
		}
	}
}

func runLayer2ClusterTenantGapMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterName string) (bool, error) {
	return runLayer2ClusterTenantGapMenuWithOps(
		ctx,
		prof,
		clusterName,
		func(gctx context.Context, cname string) (*protocol.ClusterTenantCoverageResp, error) {
			var cov *protocol.ClusterTenantCoverageResp
			err := tui.RunWithSpinner(gctx, fmt.Sprintf("正在实时比对集群 %s 的远端租户缺口", cname), func(sctx context.Context) error {
				var cerr error
				cov, cerr = cli.GetClusterCoverage(sctx, cname)
				return cerr
			})
			return cov, err
		},
		func(rctx context.Context, cname string) (bool, error) {
			return runTenantReconcileMenuWithState(rctx, cli, cname)
		},
		func(octx context.Context, p *protocol.SessionProfile, cname string, targets []string) (bool, error) {
			return interactiveOnboardCluster(octx, cli, p, cname, targets)
		},
		func(ictx context.Context, cname string) (bool, error) {
			return runIgnoredTenantsSubMenu(ictx, cli, cname)
		},
		func(ictx context.Context, req protocol.IgnoreAssetReq) error {
			return cli.IgnoreAsset(ictx, req)
		},
		func(mctx context.Context, p *protocol.SessionProfile, cname, tname string) (bool, error) {
			all, lerr := cli.ListTenants(mctx)
			if lerr != nil {
				return false, lerr
			}
			for _, t := range all {
				if t.ClusterName == cname && t.TenantName == tname {
					return runLayer3SingleTenantGovMenu(mctx, cli, p, t)
				}
			}
			return false, nil
		},
	)
}

func runLayer2ClusterTenantGapMenuWithOps(
	ctx context.Context,
	prof *protocol.SessionProfile,
	clusterName string,
	fetchCoverageFn func(context.Context, string) (*protocol.ClusterTenantCoverageResp, error),
	reconcileFn func(context.Context, string) (bool, error),
	onboardFn func(context.Context, *protocol.SessionProfile, string, []string) (bool, error),
	ignoredSubMenuFn func(context.Context, string) (bool, error),
	ignoreAssetFn func(context.Context, protocol.IgnoreAssetReq) error,
	openManagedFn func(context.Context, *protocol.SessionProfile, string, string) (bool, error),
) (bool, error) {
	pop := tui.PushBreadcrumb("第 2 层 · " + clusterName)
	defer pop()

	var cov *protocol.ClusterTenantCoverageResp
	hasSnapshot := false
	needFetch := true
	mutated := false
	lastID := ""

	for {
		if needFetch {
			fetched, err := fetchCoverageFn(ctx, clusterName)
			if err != nil {
				if !hasSnapshot {
					return mutated, err
				}
				retryMode := tui.SearchOnDemand
				if len(cov.Items) > 8 {
					retryMode = tui.SearchImmediate
				}
				notifyWarn("刷新集群租户缺口失败: "+err.Error(), tui.RefreshRetryHint(retryMode))
			} else {
				cov = fetched
				hasSnapshot = true
			}
			needFetch = false
		}

		var unmanagedItems []protocol.ClusterTenantGapItem
		var gapOpts, managedOpts []tui.Option
		ignoredCount := 0
		for _, it := range cov.Items {
			if it.Status == "unmanaged" {
				unmanagedItems = append(unmanagedItems, it)
				gapOpts = append(gapOpts, tui.Option{
					ID:          "gap:" + it.TenantName,
					Label:       it.TenantName,
					Columns:     []string{it.TenantName, it.CompatMode, "未纳管", "无可用管理员凭证（不入连库列表）"},
					ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, tui.ToneWarn, tui.ToneMuted},
					SearchText:  it.TenantName + " " + it.CompatMode + " 未纳管",
				})
			} else if it.Status == "drift" {
				gapOpts = append(gapOpts, tui.Option{
					ID:          "drift:" + it.TenantName,
					Label:       it.TenantName,
					Columns:     []string{it.TenantName, it.CompatMode, "待对账", "查看台账漂移"},
					ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, tui.ToneError, tui.ToneMuted},
				})
			} else if it.Status == "ignored" {
				ignoredCount++
			}
		}
		for _, it := range cov.Items {
			if it.Status == "managed" {
				roTag := "缺只读"
				if it.HasReadonly {
					roTag = "只读已纳管"
				}
				managedOpts = append(managedOpts, tui.Option{
					ID:          "managed:" + it.TenantName,
					Label:       it.TenantName,
					Columns:     []string{it.TenantName, it.CompatMode, "已纳管", fmt.Sprintf("账号 %d · %s · 未纳管 %d", it.AccountCount, roTag, it.UnmanagedCount)},
					ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, tui.ToneSuccess, tui.ToneMuted},
					SearchText:  it.TenantName + " " + it.CompatMode + " 已纳管",
				})
			}
		}

		var opts []tui.Option
		if cov.DriftCount > 0 || cov.DriftWarning != "" {
			opts = append(opts, tui.Option{ID: "action:reconcile", Label: "▶ 租户一致性对账", Detail: cov.DriftWarning, IsAction: true})
		}
		if len(unmanagedItems) > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:onboard_all",
				Label:    fmt.Sprintf("▶ 一键并发纳管全部未纳管租户 (%d 个)", len(unmanagedItems)),
				Detail:   "自动区分测试/生产业务密码策略，未匹配管理员密码不入库",
				IsAction: true,
			})
		}
		if len(unmanagedItems) > 1 {
			opts = append(opts, tui.Option{
				ID:       "action:onboard_select",
				Label:    "▶ 勾选部分未纳管租户批量纳管",
				Detail:   "多选指定租户，并发探测入库",
				IsAction: true,
			})
		}
		if ignoredCount > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:ignored_tenants",
				Label:    fmt.Sprintf("▶ 查看/恢复已忽略租户 (%d 个)", ignoredCount),
				Detail:   "管理当前集群下已标记忽略的租户",
				IsAction: true,
			})
		}
		opts = append(opts, gapOpts...)
		opts = append(opts, managedOpts...)

		sub := fmt.Sprintf("来源 %s · 现网 %d · 已纳管 %d · 未纳管 %d · 已忽略 %d · 漂移 %d",
			cov.Source, cov.TotalRemote, cov.ManagedCount, cov.UnmanagedCount, cov.IgnoredCount, cov.DriftCount)
		headers := []string{"租户名", "模式", "状态", "账号与凭证概览"}
		searchMode := tui.SearchOnDemand
		if len(cov.Items) > 8 {
			searchMode = tui.SearchImmediate
		}
		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "第 2 层 · 集群租户缺口 · " + clusterName,
			Subtitle:     sub,
			Headers:      headers,
			Options:      opts,
			SearchMode:   searchMode,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return mutated, err
		}
		if sel == nil {
			return mutated, nil
		}
		if sel.ID == tui.RefreshActionID {
			needFetch = true
			notifyInfo("已刷新集群租户缺口")
			continue
		}
		lastID = sel.ID

		switch {
		case sel.ID == "action:reconcile" || strings.HasPrefix(sel.ID, "drift:"):
			subMutated, rerr := reconcileFn(ctx, clusterName)
			if subMutated {
				mutated = true
				needFetch = true
			}
			if rerr != nil {
				return mutated, rerr
			}
		case sel.ID == "action:onboard_all":
			subMutated, oerr := onboardFn(ctx, prof, clusterName, nil)
			if subMutated {
				mutated = true
				needFetch = true
			}
			if oerr != nil {
				if errors.Is(oerr, tui.ErrCancelled) {
					continue
				}
				notifyErrPrefix("批量纳管失败", oerr)
			} else if subMutated {
				pauseBeforeMenu()
			}

		case sel.ID == "action:onboard_select":
			multiOpts := make([]tui.Option, 0, len(unmanagedItems))
			for _, it := range unmanagedItems {
				multiOpts = append(multiOpts, tui.Option{
					ID:     it.TenantName,
					Label:  it.TenantName,
					Detail: it.CompatMode + " | 未纳管",
				})
			}
			chosen, canceled, merr := tui.SelectMultiRequired(
				"勾选要批量纳管的未纳管租户 · "+clusterName,
				"选择需要并发纳管的未纳管租户",
				multiOpts,
				nil,
			)
			if merr != nil {
				notifyErrPrefix("选择失败", merr)
			} else if !canceled && len(chosen) > 0 {
				var selectedNames []string
				for _, c := range chosen {
					selectedNames = append(selectedNames, c.ID)
				}
				subMutated, oerr := onboardFn(ctx, prof, clusterName, selectedNames)
				if subMutated {
					mutated = true
					needFetch = true
				}
				if oerr != nil {
					if errors.Is(oerr, tui.ErrCancelled) {
						continue
					}
					notifyErrPrefix("批量纳管失败", oerr)
				} else if subMutated {
					pauseBeforeMenu()
				}
			}

		case sel.ID == "action:ignored_tenants":
			subMutated, ierr := ignoredSubMenuFn(ctx, clusterName)
			if ierr != nil {
				notifyErrPrefix("读取已忽略租户失败", ierr)
			}
			if subMutated {
				mutated = true
				needFetch = true
			}

		case strings.HasPrefix(sel.ID, "gap:"):
			tname := strings.TrimPrefix(sel.ID, "gap:")
			act, err := selectMenuFn(tui.SelectConfig{
				Title:    "未纳管租户 · " + tenantref.Format(clusterName, tname),
				Subtitle: "无密码租户可在此单独补录或忽略",
				Options: []tui.Option{
					{ID: "onboard_one", Label: "输入/探测密码并纳管该租户", Detail: "使用候选池或手工输入的管理员密码验证纳管并扫描用户"},
					{ID: "ignore", Label: "标记为「忽略」", Detail: "备租户或临时租户，巡检默认隐藏"},
				},
				Paged: true,
			})
			if err != nil || act == nil {
				continue
			}
			if act.ID == "onboard_one" {
				subMutated, oerr := onboardFn(ctx, prof, clusterName, []string{tname})
				if subMutated {
					mutated = true
					needFetch = true
				}
				if oerr != nil {
					if errors.Is(oerr, tui.ErrCancelled) {
						continue
					}
					notifyErrPrefix("纳管失败", oerr)
				} else if subMutated {
					pauseBeforeMenu()
				}
			} else if act.ID == "ignore" {
				reason, cancelled, rerr := promptInputFn("输入忽略原因", "可回车使用默认原因", "无需纳管", "无需纳管", nil)
				if rerr != nil {
					notifyErrPrefix("输入失败", rerr)
				} else if cancelled {
					continue
				} else if err := ignoreAssetFn(ctx, protocol.IgnoreAssetReq{
					AssetType: "tenant", ClusterName: clusterName, TenantName: tname, Reason: reason,
				}); err != nil {
					notifyErrPrefix("标记失败", err)
				} else {
					mutated = true
					needFetch = true
					notifyOK("已忽略租户 %s", tenantref.Format(clusterName, tname))
				}
			}

		case strings.HasPrefix(sel.ID, "managed:"):
			tname := strings.TrimPrefix(sel.ID, "managed:")
			subMutated, merr := openManagedFn(ctx, prof, clusterName, tname)
			if merr != nil {
				notifyErrPrefix("打开租户账号治理失败", merr)
			}
			if subMutated {
				mutated = true
				needFetch = true
			}
		}
	}
}

func runIgnoredTenantsSubMenu(ctx context.Context, cli *client.Client, clusterName string) (bool, error) {
	mutated := false
	for {
		list, err := cli.ListIgnoredAssets(ctx, "tenant")
		if err != nil {
			return mutated, err
		}
		var opts []tui.Option
		for _, ig := range list {
			if ig.ClusterName != clusterName {
				continue
			}
			r := ig.Reason
			if r == "" {
				r = "-"
			}
			opts = append(opts, tui.Option{
				ID:      ig.TenantName,
				Label:   ig.TenantName,
				Columns: []string{ig.TenantName, r, formatLocalTime(ig.CreatedAt, "2006-01-02 15:04")},
			})
		}
		if len(opts) == 0 {
			notifyInfo("集群 %s 下没有已忽略租户", clusterName)
			return mutated, nil
		}
		sel, err := tui.SelectTable("已忽略租户 · "+clusterName, "选中可取消忽略并恢复至缺口列表", []string{"租户名", "忽略原因", "标记时间"}, opts, false)
		if err != nil || sel == nil {
			return mutated, err
		}
		ok, cancelled, cerr := askConfirm(fmt.Sprintf("确定恢复租户 %s?", tenantref.Format(clusterName, sel.ID)), "恢复后将在租户缺口列表中重新显示", true)
		if cerr != nil {
			return mutated, cerr
		}
		if !cancelled && ok {
			if err := cli.UnignoreAsset(ctx, "tenant", clusterName, sel.ID); err != nil {
				notifyErrPrefix("恢复忽略租户失败", err)
			} else {
				mutated = true
				notifyOK("已恢复显示租户 %s", tenantref.Format(clusterName, sel.ID))
			}
		}
	}
}

func interactiveOnboardCluster(
	ctx context.Context,
	cli *client.Client,
	prof *protocol.SessionProfile,
	clusterName string,
	targetTenants []string,
) (bool, error) {
	pools, _ := cli.ListProbePools(ctx)
	poolCount := map[string]int{}
	for _, p := range pools {
		poolCount[p.PoolType] = p.ItemCount
	}

	var useSavedAdmin, useSavedOps bool
	var extraAdmin, extraRO []string

	// 1. Admin candidate pool (no duplicate prompts!)
	if poolCount["admin"] > 0 {
		yes, cancelled, err := askConfirm(fmt.Sprintf("检测到 Vault 已保存管理员候选池 (%d 条)，是否直接复用?", poolCount["admin"]), "", true)
		if err != nil || cancelled {
			return false, tui.ErrCancelled
		}
		useSavedAdmin = yes

		appendAdm, cancelled, err := askConfirm("是否额外追加本次临时管理员候选密码?", "", false)
		if err != nil || cancelled {
			return false, tui.ErrCancelled
		}
		if appendAdm {
			raw, cancelled, err := askPassword("输入追加的管理员候选密码", "多个用逗号分隔")
			if err != nil || cancelled {
				return false, tui.ErrCancelled
			}
			extraAdmin = splitCSVNonEmpty(raw)
		}
	} else {
		raw, cancelled, err := askPassword("输入管理员候选密码池", "多个用逗号分隔，仅本次使用，可保存到 Vault")
		if err != nil || cancelled {
			return false, tui.ErrCancelled
		}
		extraAdmin = splitCSVNonEmpty(raw)
		if len(extraAdmin) > 0 {
			savePool, cancelled, err := askConfirm("是否将该管理员候选池加密存入 Vault 以便后续其余集群一键复用?", "", true)
			if err != nil || cancelled {
				return false, tui.ErrCancelled
			}
			if savePool {
				if serr := execWithVaultGuard(ctx, "保存管理员候选密码池", func(gctx context.Context) error {
					return cli.SaveProbePool(gctx, protocol.ProbePoolSetReq{PoolType: "admin", Passwords: extraAdmin})
				}); serr != nil {
					fmt.Fprintf(os.Stderr, "  ! 保存 Vault 管理员池提示: %v\n", serr)
				} else {
					fmt.Printf("  ✓ 已保存 %d 条管理员候选密码到 Vault\n", len(extraAdmin))
				}
			}
		}
	}

	if !useSavedAdmin && len(extraAdmin) == 0 {
		return false, fmt.Errorf("未提供任何管理员候选密码，已取消")
	}

	// 2. Ops candidate pools (readonly / sync / monitor / archive)
	opsSummary := formatSavedOpsSummary(poolCount)
	if opsSummary != "" {
		yes, cancelled, err := askConfirm(fmt.Sprintf("检测到 Vault 已保存运维候选池 (%s)，是否一键复用?", opsSummary), "涵盖 readonly / sync / monitor / archive 对应角色探测", true)
		if err != nil || cancelled {
			return false, tui.ErrCancelled
		}
		useSavedOps = yes

		appendRO, cancelled, err := askConfirm("是否额外追加本次临时只读候选密码?", "", false)
		if err != nil || cancelled {
			return false, tui.ErrCancelled
		}
		if appendRO {
			raw, cancelled, err := askPassword("输入追加的只读候选密码", "多个用逗号分隔")
			if err != nil || cancelled {
				return false, tui.ErrCancelled
			}
			extraRO = splitCSVNonEmpty(raw)
		}
	} else {
		raw, cancelled, err := askPassword("输入只读账号候选密码池", "逗号分隔，未知可回车跳过，不影响纳管")
		if err != nil || cancelled {
			return false, tui.ErrCancelled
		}
		extraRO = splitCSVNonEmpty(raw)
		if len(extraRO) > 0 {
			savePool, cancelled, err := askConfirm("是否将该只读候选池加密存入 Vault 以便后续复用?", "", true)
			if err != nil || cancelled {
				return false, tui.ErrCancelled
			}
			if savePool {
				if serr := execWithVaultGuard(ctx, "保存只读候选密码池", func(gctx context.Context) error {
					return cli.SaveProbePool(gctx, protocol.ProbePoolSetReq{PoolType: "readonly", Passwords: extraRO})
				}); serr != nil {
					fmt.Fprintf(os.Stderr, "  ! 保存 Vault 只读池提示: %v\n", serr)
				} else {
					fmt.Printf("  ✓ 已保存 %d 条只读候选密码到 Vault\n", len(extraRO))
				}
			}
		}
	}

	// 3. Environment-aware biz account strategy
	tryBizSameName := false
	if prof != nil && prof.Env == config.EnvTest {
		yes, cancelled, err := askConfirm("当前为 TEST 环境：业务账号是否自动尝试「与用户名同名的密码（含大小写变体）」?", "仅测试环境开放", true)
		if err != nil || cancelled {
			return false, tui.ErrCancelled
		}
		tryBizSameName = yes
	} else {
		fmt.Println("当前为 PROD 环境：已自动跳过业务密码批量探测（业务账号仅登记用户名并标为 unmanaged，后续按需补录）。")
	}

	var resp *protocol.OnboardClusterResp
	err := tui.RunWithSpinner(ctx, fmt.Sprintf("正在并发扫描与纳管集群 %s（防锁号保护已开启）", clusterName), func(sctx context.Context) error {
		var oerr error
		resp, oerr = cli.OnboardCluster(sctx, protocol.OnboardClusterReq{
			ClusterName:          clusterName,
			TenantNames:          targetTenants,
			AdminPasswords:       extraAdmin,
			ReadonlyPasswords:    extraRO,
			UseSavedAdminPool:    useSavedAdmin,
			UseSavedReadonlyPool: useSavedOps,
			UseSavedOpsPools:     useSavedOps,
			TryUsernameAsBizPwd:  tryBizSameName,
			Concurrency:          8,
		})
		return oerr
	})
	extraAdmin = nil
	extraRO = nil
	if err != nil {
		return false, err
	}

	printOnboardClusterResult(resp)
	changed := resp != nil && (resp.OnboardedTenants > 0 || resp.ManagedAccounts > 0 || resp.UnmanagedAccounts > 0)
	return changed, nil
}

func printOnboardClusterResult(resp *protocol.OnboardClusterResp) {
	fmt.Printf("\n✓ 集群 %s 纳管执行完成: 新纳管租户 %d 个 | 未匹配管理员(留第2层待处理) %d 个 | 已纳管账号 %d | 待补录账号(unmanaged) %d\n\n",
		resp.ClusterName, resp.OnboardedTenants, resp.UnmatchedTenants, resp.ManagedAccounts, resp.UnmanagedAccounts)
	if len(resp.Results) == 0 {
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "TENANT\tMODE\tRESULT\tMANAGED_ACC\tUNMANAGED_ACC\tDETAIL")
	for _, r := range resp.Results {
		resLabel := "已纳管"
		if r.Status == "unmatched_admin" {
			resLabel = "未纳管(管理员未匹配)"
		} else if r.Status == "failed" {
			resLabel = "失败"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\n",
			r.TenantName, r.CompatMode, resLabel, r.ManagedAccounts, r.UnmanagedAccounts, r.Message)
	}
	_ = w.Flush()
}

// --- Layer 3: Managed Tenants -> Account Gaps & Governance ---

type tenantOpsGapSummary struct {
	HasRO        bool
	HasOpsGap    bool
	HasAnyGap    bool
	UnmanagedCnt int
	OpsGapLabel  string
}

func summarizeTenantOpsGap(t protocol.TenantSummary) tenantOpsGapSummary {
	hasRO := false
	unmanagedCnt := 0
	opsUnm := map[string]int{}
	bizUnm := 0
	for _, a := range t.Accounts {
		if a.RoleType == "readonly" && a.CredentialStatus == "managed" {
			hasRO = true
		}
		if a.CredentialStatus != "managed" {
			unmanagedCnt++
			switch a.RoleType {
			case "readonly", "sync", "monitor", "archive":
				opsUnm[a.RoleType]++
			default:
				bizUnm++
			}
		}
	}
	hasOpsGap := !hasRO || len(opsUnm) > 0
	hasAnyGap := !hasRO || unmanagedCnt > 0

	var parts []string
	if !hasRO {
		parts = append(parts, "缺只读")
	}
	for _, r := range store.OpsProbePoolTypes {
		if n := opsUnm[r]; n > 0 {
			short := r
			if r == "readonly" {
				short = "ro"
			} else if r == "monitor" {
				short = "mon"
			} else if r == "archive" {
				short = "arch"
			}
			parts = append(parts, fmt.Sprintf("%s(%d)", short, n))
		}
	}
	label := "完整"
	if len(parts) > 0 {
		label = strings.Join(parts, "+")
	} else if bizUnm > 0 {
		label = fmt.Sprintf("仅业务未纳管(%d)", bizUnm)
	}
	return tenantOpsGapSummary{
		HasRO:        hasRO,
		HasOpsGap:    hasOpsGap,
		HasAnyGap:    hasAnyGap,
		UnmanagedCnt: unmanagedCnt,
		OpsGapLabel:  label,
	}
}

func formatSavedOpsSummary(poolCount map[string]int) string {
	var parts []string
	labels := map[string]string{
		"readonly": "ro",
		"sync":     "sync",
		"monitor":  "mon",
		"archive":  "arch",
	}
	for _, r := range store.OpsProbePoolTypes {
		if c := poolCount[r]; c > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", labels[r], c))
		}
	}
	return strings.Join(parts, " / ")
}

func runLayer3AccountGovernanceMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	return runLayer3AccountGovernanceMenuWithOps(
		ctx,
		prof,
		cli.ListTenants,
		func(bctx context.Context, p *protocol.SessionProfile, all, filtered []protocol.TenantSummary, filterTitle, filterMode, filterCluster string) (bool, error) {
			return runLayer3BatchGovWizard(bctx, cli, p, all, filtered, filterTitle, filterMode, filterCluster)
		},
		func(sctx context.Context, p *protocol.SessionProfile, t protocol.TenantSummary) (bool, error) {
			return runLayer3SingleTenantGovMenu(sctx, cli, p, t)
		},
	)
}

func runLayer3AccountGovernanceMenuWithOps(
	ctx context.Context,
	prof *protocol.SessionProfile,
	listTenantsFn func(context.Context) ([]protocol.TenantSummary, error),
	batchGovFn func(context.Context, *protocol.SessionProfile, []protocol.TenantSummary, []protocol.TenantSummary, string, string, string) (bool, error),
	singleGovFn func(context.Context, *protocol.SessionProfile, protocol.TenantSummary) (bool, error),
) error {
	pop := tui.PushBreadcrumb("第 3 层 · 账号缺口治理")
	defer pop()

	filterMode := "all_gaps"
	filterCluster := ""
	var allTenants []protocol.TenantSummary
	hasSnapshot := false
	needFetch := true
	lastID := ""

	for {
		if needFetch {
			fetched, err := listTenantsFn(ctx)
			if err != nil {
				if !hasSnapshot {
					return err
				}
				retryMode := tui.SearchOnDemand
				if len(allTenants) > 8 {
					retryMode = tui.SearchImmediate
				}
				notifyWarn("刷新账号缺口视图失败: "+err.Error(), tui.RefreshRetryHint(retryMode))
			} else {
				allTenants = fetched
				hasSnapshot = true
			}
			needFetch = false
		}

		var businessTenants []protocol.TenantSummary
		for _, t := range allTenants {
			if !t.IsSystem {
				businessTenants = append(businessTenants, t)
			}
		}

		var filteredTenants []protocol.TenantSummary
		var rowOpts []tui.Option
		gapCount, opsGapCount := 0, 0
		for _, t := range businessTenants {
			sum := summarizeTenantOpsGap(t)
			if sum.HasAnyGap {
				gapCount++
			}
			if sum.HasOpsGap {
				opsGapCount++
			}
			switch filterMode {
			case "missing_ro":
				if sum.HasRO {
					continue
				}
			case "ops_gaps":
				if !sum.HasOpsGap {
					continue
				}
			case "all_gaps":
				if !sum.HasAnyGap {
					continue
				}
			case "cluster":
				if filterCluster != "" && t.ClusterName != filterCluster {
					continue
				}
			}

			filteredTenants = append(filteredTenants, t)
			label := tenantref.Format(t.ClusterName, t.TenantName)
			rowOpts = append(rowOpts, tui.Option{
				ID:         tenantStableOptionID(t),
				Label:      label,
				Columns:    []string{label, t.CompatMode, "v" + t.OBVersion, sum.OpsGapLabel, fmt.Sprintf("共%d账号 / 未纳管%d", len(t.Accounts), sum.UnmanagedCnt)},
				SearchText: tenantref.Legacy(t.ClusterName, t.TenantName) + " " + t.Alias + " " + sum.OpsGapLabel,
			})
		}

		filterTitle := map[string]string{
			"all_gaps":   fmt.Sprintf("全部存在账号缺口 (%d)", gapCount),
			"ops_gaps":   fmt.Sprintf("仅运维账号缺口 (%d)", opsGapCount),
			"missing_ro": "仅缺只读账号",
			"cluster":    "按集群: " + filterCluster,
			"all":        fmt.Sprintf("全部已纳管租户 (%d)", len(businessTenants)),
		}[filterMode]

		opts := []tui.Option{
			{ID: "action:batch_gov", Label: "▶ 批量账号治理 (重扫 / 补探 / 规则纠偏)", Detail: fmt.Sprintf("当前视图 %d 个租户；支持按当前筛选/集群/多选批量并发治理", len(filteredTenants)), IsAction: true},
			{ID: "action:filter", Label: "▶ 筛选视图: " + filterTitle, Detail: "切换: 全部缺口 / 仅运维账号缺口 / 仅缺只读 / 按集群 / 全部租户", IsAction: true},
		}
		opts = append(opts, rowOpts...)

		sub := fmt.Sprintf("已纳管业务租户 %d · 总缺口 %d · 运维缺口 %d", len(businessTenants), gapCount, opsGapCount)
		headers := []string{"租户#集群", "模式", "版本", "运维缺口", "账号明细"}
		searchMode := tui.SearchOnDemand
		if len(businessTenants) > 8 {
			searchMode = tui.SearchImmediate
		}
		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "第 3 层 · 已纳管租户账号缺口治理",
			Subtitle:     sub,
			Headers:      headers,
			Options:      opts,
			SearchMode:   searchMode,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == tui.RefreshActionID {
			needFetch = true
			notifyInfo("已刷新租户账号缺口视图")
			continue
		}
		lastID = sel.ID

		switch {
		case sel.ID == "action:batch_gov":
			subMutated, berr := batchGovFn(ctx, prof, businessTenants, filteredTenants, filterTitle, filterMode, filterCluster)
			if berr != nil && !errors.Is(berr, tui.ErrCancelled) {
				notifyErrPrefix("批量治理失败", berr)
			}
			if subMutated {
				needFetch = true
			}
		case sel.ID == "action:filter":
			fSel, ferr := selectMenuFn(tui.SelectConfig{
				Title: "切换第 3 层账号治理筛选视图",
				Options: []tui.Option{
					{ID: "all_gaps", Label: fmt.Sprintf("全部存在账号缺口租户 (%d 个)", gapCount), Detail: "缺只读或存在任意未纳管账号"},
					{ID: "ops_gaps", Label: fmt.Sprintf("仅运维账号缺口租户 (%d 个)", opsGapCount), Detail: "缺只读或存在未纳管的 readonly/sync/monitor/archive 账号"},
					{ID: "missing_ro", Label: "仅看缺只读账号/只读未纳管", Detail: "优先补齐只读观测账号"},
					{ID: "cluster", Label: "按集群筛选", Detail: "仅查看某个集群下的已纳管租户"},
					{ID: "all", Label: fmt.Sprintf("显示全部已纳管业务租户 (%d 个)", len(businessTenants)), Detail: "全量视图，支持重扫新增用户与调整角色"},
				},
				DefaultID: filterMode,
				Paged:     true,
			})
			if ferr != nil || fSel == nil {
				continue
			}
			if fSel.ID == "cluster" {
				cSet := make(map[string]int)
				for _, t := range businessTenants {
					cSet[t.ClusterName]++
				}
				var cNames []string
				for cn := range cSet {
					cNames = append(cNames, cn)
				}
				sort.Strings(cNames)
				if len(cNames) == 0 {
					continue
				}
				var cOpts []tui.Option
				for _, cn := range cNames {
					cOpts = append(cOpts, tui.Option{ID: cn, Label: cn, Detail: fmt.Sprintf("%d 个已纳管租户", cSet[cn])})
				}
				cSel, cerr := tui.SelectOne("选择要筛选的集群", "", cOpts, len(cOpts) > 6)
				if cerr != nil || cSel == nil {
					continue
				}
				filterCluster = cSel.ID
				filterMode = "cluster"
			} else {
				filterCluster = ""
				filterMode = fSel.ID
			}
		case strings.HasPrefix(sel.ID, "tenant:"):
			for _, t := range businessTenants {
				if tenantStableOptionID(t) == sel.ID {
					subMutated, serr := singleGovFn(ctx, prof, t)
					if serr != nil {
						notifyErrPrefix("账号治理失败", serr)
					}
					if subMutated {
						needFetch = true
					}
					break
				}
			}
		}
	}
}

func runLayer3BatchGovWizard(
	ctx context.Context,
	cli *client.Client,
	prof *protocol.SessionProfile,
	allTenants []protocol.TenantSummary,
	filteredTenants []protocol.TenantSummary,
	filterLabel string,
	filterMode string,
	filterCluster string,
) (bool, error) {
	actSel, err := tui.SelectOne("第 3 层批量账号治理 — 选择治理动作", "统一并发受控处理，严格遵守锁定阈值保护", []tui.Option{
		{ID: "rescan_and_probe", Label: "批量并发重扫现网账号 + 运维池补探", Detail: "连库发现新增账号并按 4 类运维密码池补全凭证"},
		{ID: "probe_only", Label: "批量仅补探已有 unmanaged 运维账号", Detail: "免拉全量用户表，仅对台账中未纳管的运维账号用候选池试密"},
		{ID: "reconcile", Label: "规则清理与角色重算", Detail: "先预览，按过滤与角色规则清理/修正存量台账"},
	}, false)
	if err != nil || actSel == nil {
		return false, tui.ErrCancelled
	}
	if actSel.ID == "reconcile" {
		if err := runInteractiveReconcile(ctx, cli); err != nil {
			return false, err
		}
		return true, nil
	}
	mode := actSel.ID

	if len(allTenants) == 0 {
		notifyInfo("当前没有可治理的已纳管业务租户")
		return false, nil
	}

	var scopeOpts []tui.Option
	if len(filteredTenants) > 0 {
		scopeOpts = append(scopeOpts, tui.Option{
			ID:     "filtered",
			Label:  fmt.Sprintf("当前筛选视图全部租户 (%d 个)", len(filteredTenants)),
			Detail: "范围: " + filterLabel,
		})
	}
	scopeOpts = append(scopeOpts,
		tui.Option{ID: "by_cluster", Label: "按指定集群选择", Detail: "对该集群下满足缺口/全量的已纳管租户执行"},
		tui.Option{ID: "pick_multi", Label: "多选勾选指定租户", Detail: "从已纳管业务租户中自由勾选目标"},
	)
	scopeSel, err := tui.SelectOne("步骤 2/3: 圈定批量治理范围", "", scopeOpts, false)
	if err != nil || scopeSel == nil {
		return false, tui.ErrCancelled
	}

	var targets []protocol.TenantKeyTarget
	cliCluster := ""
	cliFilter := ""
	switch scopeSel.ID {
	case "filtered":
		for _, t := range filteredTenants {
			targets = append(targets, protocol.TenantKeyTarget{ClusterName: t.ClusterName, TenantName: t.TenantName})
		}
		if filterMode == "cluster" {
			cliCluster = filterCluster
			cliFilter = "all"
		} else {
			cliFilter = filterMode
		}
	case "by_cluster":
		cSet := map[string]int{}
		for _, t := range allTenants {
			cSet[t.ClusterName]++
		}
		var cNames []string
		for cn := range cSet {
			cNames = append(cNames, cn)
		}
		sort.Strings(cNames)
		var cOpts []tui.Option
		for _, cn := range cNames {
			cOpts = append(cOpts, tui.Option{ID: cn, Label: cn, Detail: fmt.Sprintf("%d 个已纳管租户", cSet[cn])})
		}
		cSel, cerr := tui.SelectOne("选择目标集群", "", cOpts, len(cOpts) > 6)
		if cerr != nil || cSel == nil {
			return false, tui.ErrCancelled
		}
		cliCluster = cSel.ID
		gSel, gerr := tui.SelectOne("选择集群内筛选条件 — "+cliCluster, "", []tui.Option{
			{ID: "ops_gaps", Label: "仅运维账号缺口租户", Detail: "缺只读或存在未纳管运维账号"},
			{ID: "all_gaps", Label: "全部存在账号缺口租户", Detail: "缺只读或存在任意未纳管账号"},
			{ID: "all", Label: "该集群全部已纳管租户", Detail: "全量执行"},
		}, false)
		if gerr != nil || gSel == nil {
			return false, tui.ErrCancelled
		}
		cliFilter = gSel.ID
		for _, t := range allTenants {
			if t.ClusterName != cliCluster {
				continue
			}
			sum := summarizeTenantOpsGap(t)
			if cliFilter == "all" || (cliFilter == "ops_gaps" && sum.HasOpsGap) || (cliFilter == "all_gaps" && sum.HasAnyGap) {
				targets = append(targets, protocol.TenantKeyTarget{ClusterName: t.ClusterName, TenantName: t.TenantName})
			}
		}
	case "pick_multi":
		var mOpts []tui.Option
		targetByID := make(map[string]protocol.TenantKeyTarget, len(allTenants))
		for _, t := range allTenants {
			sum := summarizeTenantOpsGap(t)
			id := strconv.FormatInt(t.ID, 10)
			targetByID[id] = protocol.TenantKeyTarget{ClusterName: t.ClusterName, TenantName: t.TenantName}
			label := tenantref.Format(t.ClusterName, t.TenantName)
			mOpts = append(mOpts, tui.Option{
				ID:      id,
				Label:   label,
				Columns: []string{label, t.CompatMode, sum.OpsGapLabel, fmt.Sprintf("未纳管:%d", sum.UnmanagedCnt)},
			})
		}
		picked, cancelled, merr := tui.SelectMultiRequired("勾选要批量治理的租户", "", mOpts, nil)
		if merr != nil {
			return false, merr
		}
		if cancelled || len(picked) == 0 {
			return false, tui.ErrCancelled
		}
		for _, p := range picked {
			if target, ok := targetByID[p.ID]; ok {
				targets = append(targets, target)
			}
		}
	}

	if len(targets) == 0 {
		notifyInfo("所选范围内没有符合条件的租户")
		return false, nil
	}

	pools, _ := cli.ListProbePools(ctx)
	poolCount := map[string]int{}
	for _, p := range pools {
		poolCount[p.PoolType] = p.ItemCount
	}

	roleScopeSel, err := tui.SelectOne("步骤 3/3: 选择要补探的目标运维角色", "已保存候选池: "+nonEmptyOr(formatSavedOpsSummary(poolCount), "均未配置"), []tui.Option{
		{ID: "all_ops", Label: "全部 4 类运维角色 (readonly / sync / monitor / archive)", Detail: "按账号角色自动路由各自对应的 Vault 候选池"},
		{ID: "custom", Label: "自定义勾选目标运维角色", Detail: "例如仅针对 sync / monitor 补探"},
	}, false)
	if err != nil || roleScopeSel == nil {
		return false, tui.ErrCancelled
	}

	var targetRoles []string
	if roleScopeSel.ID == "custom" {
		rOpts := []tui.Option{
			{ID: "readonly", Label: "readonly (只读账号)", Detail: fmt.Sprintf("Vault 候选池: %d 条", poolCount["readonly"])},
			{ID: "sync", Label: "sync (数据同步账号)", Detail: fmt.Sprintf("Vault 候选池: %d 条", poolCount["sync"])},
			{ID: "monitor", Label: "monitor (监控采集账号)", Detail: fmt.Sprintf("Vault 候选池: %d 条", poolCount["monitor"])},
			{ID: "archive", Label: "archive (归档账号)", Detail: fmt.Sprintf("Vault 候选池: %d 条", poolCount["archive"])},
		}
		picked, cancelled, rerr := tui.SelectMultiRequired("勾选目标运维角色", "", rOpts, nil)
		if rerr != nil {
			return false, rerr
		}
		if cancelled || len(picked) == 0 {
			return false, tui.ErrCancelled
		}
		for _, p := range picked {
			targetRoles = append(targetRoles, p.ID)
		}
	}

	useSavedOps := false
	if formatSavedOpsSummary(poolCount) != "" {
		yes, cancelled, cerr := askConfirm(fmt.Sprintf("是否复用 Vault 已保存的运维候选池 (%s)?", formatSavedOpsSummary(poolCount)), "", true)
		if cerr != nil || cancelled {
			return false, tui.ErrCancelled
		}
		useSavedOps = yes
	} else {
		fmt.Println("提示：当前尚未配置任何运维候选密码池（可通过「Vault 候选密码池管理」预设）。")
		if mode == "probe_only" {
			yes, cancelled, cerr := askConfirm("未配置候选池，是否改输入本次只读临时候选密码?", "", false)
			if cerr != nil || cancelled || !yes {
				return false, tui.ErrCancelled
			}
		}
	}

	var extraByRole map[string][]string
	if !useSavedOps {
		raw, cancelled, perr := askPassword("输入本次临时只读 (readonly) 候选密码", "逗号分隔，可回车跳过")
		if perr != nil || cancelled {
			return false, tui.ErrCancelled
		}
		if list := splitCSVNonEmpty(raw); len(list) > 0 {
			extraByRole = map[string][]string{"readonly": list}
		}
	}

	tryBiz := false
	if mode == "rescan_and_probe" && prof != nil && prof.Env == config.EnvTest {
		yes, cancelled, cerr := askConfirm("TEST 环境: 新增业务账号是否尝试同名密码（自动尝试大小写）?", "仅测试环境开放", false)
		if cerr != nil || cancelled {
			return false, tui.ErrCancelled
		}
		tryBiz = yes
	}

	req := protocol.BatchRescanReq{
		ClusterName:         cliCluster,
		GapFilter:           cliFilter,
		Mode:                mode,
		TargetRoles:         targetRoles,
		UseSavedOpsPools:    useSavedOps,
		RolePasswords:       extraByRole,
		TryUsernameAsBizPwd: tryBiz,
		Concurrency:         4,
	}
	if cliFilter == "" {
		req.Targets = targets
	}
	var resp *protocol.BatchRescanResp
	err = tui.RunWithSpinner(ctx, fmt.Sprintf("正在批量治理 %d 个租户（模式: %s，并发: 4）", len(targets), mode), func(sctx context.Context) error {
		var berr error
		resp, berr = cli.BatchRescanTenants(sctx, req)
		return berr
	})
	extraByRole = nil
	if err != nil {
		return false, err
	}
	printBatchRescanReport(resp)
	pauseBeforeMenu()
	changed := resp != nil && (resp.NewAccounts > 0 || resp.NewlyManaged > 0 || resp.SucceededTenants > 0)
	return changed, nil
}

func printBatchRescanReport(resp *protocol.BatchRescanResp) {
	fmt.Printf("\n✓ 批量账号治理完成 [%s]: 共 %d 个租户 | 成功 %d | 跳过 %d | 失败 %d | 新发现 %d 账号 | 新纳管 %d 凭证 | 剩余未纳管 %d\n\n",
		resp.Mode, resp.TotalTenants, resp.SucceededTenants, resp.SkippedTenants, resp.FailedTenants,
		resp.NewAccounts, resp.NewlyManaged, resp.RemainingUnmanaged)
	if len(resp.Results) == 0 {
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "TENANT\tSTATUS\tNEW_ACC\tNEWLY_MANAGED\tREMAIN_UNMANAGED\tDETAIL")
	for _, r := range resp.Results {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\n",
			tenantref.Format(r.ClusterName, r.TenantName), r.Status, r.NewAccounts, r.NewlyManaged, r.RemainingUnmanaged, r.Message)
	}
	_ = w.Flush()
}

func nonEmptyOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func runLayer3SingleTenantGovMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, t protocol.TenantSummary) (bool, error) {
	return runLayer3SingleTenantGovMenuWithOps(
		ctx,
		prof,
		t,
		cli.ListTenants,
		func(rctx context.Context, cur protocol.TenantSummary) (bool, error) {
			pools, _ := cli.ListProbePools(rctx)
			poolCount := map[string]int{}
			for _, p := range pools {
				poolCount[p.PoolType] = p.ItemCount
			}
			useSavedOps := false
			var extraRO []string
			if summary := formatSavedOpsSummary(poolCount); summary != "" {
				yes, cancelled, cerr := askConfirm(fmt.Sprintf("是否复用 Vault 运维候选池 (%s) 尝试补探?", summary), "", true)
				if cerr != nil || cancelled {
					return false, nil
				}
				useSavedOps = yes
			}
			if !useSavedOps {
				raw, cancelled, rerr := askPassword("输入只读候选密码池", "逗号分隔，仅探测只读账号，可回车跳过")
				if rerr != nil || cancelled {
					return false, nil
				}
				extraRO = splitCSVNonEmpty(raw)
			}
			tryBiz := false
			if prof != nil && prof.Env == config.EnvTest {
				yes, cancelled, cerr := askConfirm("TEST 环境: 新增业务账号是否尝试同名密码（自动尝试大小写）?", "仅测试环境开放", true)
				if cerr != nil || cancelled {
					return false, nil
				}
				tryBiz = yes
			}
			var resp *protocol.RescanTenantResp
			err := tui.RunWithSpinner(rctx, "正在重扫租户账号并补探运维池", func(sctx context.Context) error {
				var serr error
				resp, serr = cli.RescanTenant(sctx, protocol.RescanTenantReq{
					ClusterName: cur.ClusterName, TenantName: cur.TenantName,
					ReadonlyPasswords: extraRO, UseSavedReadonlyPool: useSavedOps, UseSavedOpsPools: useSavedOps, TryUsernameAsBizPwd: tryBiz,
				})
				return serr
			})
			extraRO = nil
			if err != nil {
				return false, err
			}
			notifyOK("%s", resp.Message)
			return true, nil
		},
		func(actx context.Context, cur protocol.TenantSummary) (bool, error) {
			return interactiveAddAccount(actx, cli, cur.ClusterName, cur.TenantName)
		},
		func(pctx context.Context, req protocol.AddAccountReq) error {
			key := tenantref.Format(req.ClusterName, req.TenantName)
			return execWithVaultGuard(pctx, "更新账号 "+key+"/"+req.Username+" 凭证", func(gctx context.Context) error {
				return cli.AddAccount(gctx, req)
			})
		},
		cli.UpdateAccountMeta,
	)
}

func runLayer3SingleTenantGovMenuWithOps(
	ctx context.Context,
	prof *protocol.SessionProfile,
	t protocol.TenantSummary,
	listTenantsFn func(context.Context) ([]protocol.TenantSummary, error),
	rescanFn func(context.Context, protocol.TenantSummary) (bool, error),
	addAccFn func(context.Context, protocol.TenantSummary) (bool, error),
	updatePwdFn func(context.Context, protocol.AddAccountReq) error,
	updateMetaFn func(context.Context, protocol.UpdateAccountMetaReq) error,
) (bool, error) {
	key := tenantref.Format(t.ClusterName, t.TenantName)
	pop := tui.PushBreadcrumb(key)
	defer pop()

	mutated := false
	lastID := ""
	refreshCurrent := func(opLabel string) {
		all, lerr := listTenantsFn(ctx)
		if lerr != nil {
			notifyWarn(opLabel+"已生效，但刷新租户账号失败: "+lerr.Error(), tui.RefreshOrBackHint(tui.SearchOnDemand))
			return
		}
		if nt, ok := findTenantInList(all, t); ok {
			t = nt
		}
	}

	for {
		opts := []tui.Option{
			{ID: "action:rescan", Label: "▶ 重扫租户内新增用户并补探运维池", Detail: "自动发现新增账号并按角色路由 Vault 运维候选池", IsAction: true},
			{ID: "action:add_acc", Label: "+ 登记/补充新账号凭证", Detail: "手工新增或覆盖账号密码", IsAction: true},
		}
		for _, a := range t.Accounts {
			stLabel, stTone := credentialStatusLabelAndTone(a.CredentialStatus == "managed")
			defMark := ""
			if a.IsDefault {
				defMark = "默认"
			}
			opts = append(opts, tui.Option{
				ID:          "acc:" + a.Username,
				Label:       a.Username,
				Columns:     []string{a.Username, a.RoleType, stLabel, defMark},
				ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, stTone, tui.ToneInfo},
			})
		}

		sub := fmt.Sprintf("共 %d 个账号 · 选择账号补录密码/修正角色，或重扫新增用户", len(t.Accounts))
		sel, err := selectMenuFn(tui.SelectConfig{
			Title:        "租户账号治理 · " + key,
			Subtitle:     sub,
			Headers:      []string{"用户名", "角色归属", "凭证状态", "默认"},
			Options:      opts,
			CursorID:     lastID,
			AllowRefresh: true,
			Paged:        true,
		})
		if err != nil {
			return mutated, err
		}
		if sel == nil {
			return mutated, nil
		}
		if sel.ID == tui.RefreshActionID {
			if all, lerr := listTenantsFn(ctx); lerr != nil {
				notifyWarn("刷新租户账号失败: "+lerr.Error(), tui.RefreshRetryHint(tui.SearchOnDemand))
			} else if nt, ok := findTenantInList(all, t); ok {
				t = nt
				notifyInfo("已刷新租户账号列表")
			} else {
				return true, nil
			}
			continue
		}
		lastID = sel.ID

		switch {
		case sel.ID == "action:rescan":
			changed, rerr := rescanFn(ctx, t)
			if rerr != nil {
				notifyErrPrefix("重扫失败", rerr)
			}
			if changed {
				mutated = true
				refreshCurrent("重扫租户账号")
			}

		case sel.ID == "action:add_acc":
			saved, aerr := addAccFn(ctx, t)
			if aerr != nil {
				notifyErrPrefix("登记失败", aerr)
			}
			if saved {
				mutated = true
				refreshCurrent("登记账号凭证")
			}

		case strings.HasPrefix(sel.ID, "acc:"):
			uname := strings.TrimPrefix(sel.ID, "acc:")
			var curAcc *protocol.AccountSummary
			for i := range t.Accounts {
				if t.Accounts[i].Username == uname {
					curAcc = &t.Accounts[i]
					break
				}
			}
			if curAcc == nil {
				continue
			}
			act, err := selectMenuFn(tui.SelectConfig{
				Title: fmt.Sprintf("账号治理 · %s (%s / %s)", uname, curAcc.RoleType, curAcc.CredentialStatus),
				Options: []tui.Option{
					{ID: "set_pwd", Label: "录入 / 更新密码并校验", Detail: "补全密码将账号转为 managed（支持普通只读/业务账号）"},
					{ID: "set_role", Label: "修正角色归属 (admin / biz / readonly / ...)", Detail: "解决自动启发式识别角色不清晰问题"},
					{ID: "set_def", Label: "设为该角色的默认连接账号", Detail: "免密直连不指定 -u 时优先使用该账号"},
				},
				Paged: true,
			})
			if err != nil || act == nil {
				continue
			}
			switch act.ID {
			case "set_pwd":
				pwd, cancelled, perr := askPassword(fmt.Sprintf("输入 %s 用户 %s 的新密码", key, uname), "")
				if perr != nil {
					notifyErrPrefix("输入失败", perr)
				} else if cancelled {
					continue
				} else if pwd != "" {
					verifyConn, cancelled, cerr := promptConfirmFn("是否立即连库校验密码?", "建议校验密码正确性后再保存", true)
					if cerr != nil || cancelled {
						pwd = ""
						continue
					}
					skipV := !verifyConn
					err := updatePwdFn(ctx, protocol.AddAccountReq{
						ClusterName: t.ClusterName, TenantName: t.TenantName, CompatMode: t.CompatMode,
						RoleType: curAcc.RoleType, Username: uname, Password: pwd, IsDefault: curAcc.IsDefault, SkipVerify: skipV,
					})
					pwd = ""
					if err != nil {
						notifyErrPrefix("更新失败", err)
					} else {
						mutated = true
						notifyOK("账号 %s 凭证已加密纳管", uname)
						refreshCurrent("更新账号凭证")
					}
				}
			case "set_role":
				roleOpt, rerr := selectMenuFn(tui.SelectConfig{
					Title:    "为 " + uname + " 选择准确的角色归属",
					Subtitle: "当前角色: " + curAcc.RoleType,
					Options: []tui.Option{
						{ID: "biz", Label: "biz (业务读写账号)"},
						{ID: "readonly", Label: "readonly (只读查询账号)"},
						{ID: "admin", Label: "admin (租户管理员账号)"},
						{ID: "sync", Label: "sync (数据同步账号)"},
						{ID: "monitor", Label: "monitor (监控账号)"},
						{ID: "archive", Label: "archive (归档账号)"},
					},
					DefaultID: curAcc.RoleType,
					Paged:     true,
				})
				if rerr == nil && roleOpt != nil {
					if err := updateMetaFn(ctx, protocol.UpdateAccountMetaReq{
						ClusterName: t.ClusterName, TenantName: t.TenantName, Username: uname, RoleType: roleOpt.ID,
					}); err != nil {
						notifyErrPrefix("更新角色失败", err)
					} else {
						mutated = true
						notifyOK("已将 %s 的角色归属更新为 %s", uname, roleOpt.ID)
						refreshCurrent("更新账号角色")
					}
				}
			case "set_def":
				tFlag := true
				if err := updateMetaFn(ctx, protocol.UpdateAccountMetaReq{
					ClusterName: t.ClusterName, TenantName: t.TenantName, Username: uname, RoleType: curAcc.RoleType, IsDefault: &tFlag,
				}); err != nil {
					notifyErrPrefix("设置默认失败", err)
				} else {
					mutated = true
					notifyOK("已将 %s 设为 %s 角色默认连接账号", uname, curAcc.RoleType)
					refreshCurrent("设置默认账号")
				}
			}
		}
	}
}

// --- Vault Probe Pool Manager ---

func runProbePoolManagerMenu(ctx context.Context, cli *client.Client) error {
	roleLabels := map[string]string{
		"admin":    "管理员 (admin)",
		"readonly": "只读 (readonly)",
		"sync":     "数据同步 (sync)",
		"monitor":  "监控采集 (monitor)",
		"archive":  "数据归档 (archive)",
	}
	for {
		pools, err := cli.ListProbePools(ctx)
		if err != nil {
			return err
		}
		info := map[string]string{}
		countMap := map[string]int{}
		for _, r := range store.AllProbePoolTypes {
			info[r] = "未配置"
		}
		for _, p := range pools {
			countMap[p.PoolType] = p.ItemCount
			info[p.PoolType] = fmt.Sprintf("已加密保存 %d 条 (更新于 %s)", p.ItemCount, formatLocalTime(p.UpdatedAt, "2006-01-02 15:04"))
		}

		opts := []tui.Option{
			{ID: "action:import_presets", Label: "▶ 从角色预存密码一键导入追加", Detail: "读取角色模板绑定的预存密码，去重追加到对应运维角色池", IsAction: true},
		}
		for _, role := range store.AllProbePoolTypes {
			opts = append(opts, tui.Option{
				ID:     "role:" + role,
				Label:  roleLabels[role],
				Detail: info[role],
			})
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "Vault 候选密码池管理",
			Subtitle: "支持 5 类运维角色独立建池 (AES-256-GCM)，随主密钥原子轮换",
			Options:  opts,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return err
		}

		if sel.ID == "action:import_presets" {
			yes, cancelled, cerr := askConfirm("确认将角色模板绑定的预存密码 (secret preset) 导入追加到各角色候选池?", "已有密码不会重复添加", true)
			if cerr != nil || cancelled || !yes {
				continue
			}
			var resp *protocol.ProbePoolImportPresetsResp
			if err := execWithVaultGuard(ctx, "从预设密码导入候选密码池", func(gctx context.Context) error {
				var ierr error
				resp, ierr = cli.ImportPresetsToProbePools(gctx, protocol.ProbePoolImportPresetsReq{})
				return ierr
			}); err != nil {
				fmt.Fprintf(os.Stderr, "导入失败: %v\n", err)
			} else {
				printProbePoolImportResult(resp)
			}
			pauseBeforeMenu()
			continue
		}

		pt := strings.TrimPrefix(sel.ID, "role:")
		subOpts := []tui.Option{
			{ID: "set", Label: "设置 / 追加候选密码", Detail: info[pt]},
		}
		if countMap[pt] > 0 {
			subOpts = append(subOpts, tui.Option{
				ID:     "delete",
				Label:  "清空该角色候选密码池",
				Detail: "从 SQLite 移除 " + pt + " 候选密文",
			})
		}
		act, err := tui.SelectOne("管理候选密码池 — "+roleLabels[pt], info[pt], subOpts, false)
		if err != nil || act == nil {
			continue
		}
		switch act.ID {
		case "set":
			appendMode := false
			if countMap[pt] > 0 {
				yes, cancelled, cerr := askConfirm("是否追加到现有候选池?", "选择「否」将覆盖替换现有候选池", true)
				if cerr != nil || cancelled {
					continue
				}
				appendMode = yes
			}
			raw, cancelled, rerr := askPassword(fmt.Sprintf("输入 %s 候选密码", pt), "多个用逗号分隔")
			if rerr != nil {
				return rerr
			}
			if cancelled {
				continue
			}
			list := splitCSVNonEmpty(raw)
			if len(list) > 0 {
				if err := execWithVaultGuard(ctx, "更新 "+pt+" 候选密码池", func(gctx context.Context) error {
					return cli.SaveProbePool(gctx, protocol.ProbePoolSetReq{
						PoolType: pt, Passwords: list, Append: appendMode,
					})
				}); err != nil {
					fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
				} else {
					fmt.Printf("✓ %s 候选密码池已加密更新\n", pt)
				}
			}
			pauseBeforeMenu()
		case "delete":
			yes, cancelled, cerr := askConfirm(fmt.Sprintf("确定清空 Vault 中的 %s 候选密码池?", pt), "清空后将无法再跨集群复用该池", false)
			if cerr != nil || cancelled || !yes {
				continue
			}
			if err := execWithVaultGuard(ctx, "清空 "+pt+" 候选密码池", func(gctx context.Context) error {
				return cli.DeleteProbePool(gctx, pt)
			}); err != nil {
				fmt.Fprintf(os.Stderr, "清空提示: %v\n", err)
			} else {
				fmt.Printf("✓ 已清空 %s 候选密码池\n", pt)
			}
			pauseBeforeMenu()
		}
	}
}

func printProbePoolImportResult(resp *protocol.ProbePoolImportPresetsResp) {
	if len(resp.Imported) == 0 && len(resp.Skipped) == 0 {
		fmt.Println("未发现可导入的预设密码。")
		return
	}
	for _, it := range resp.Imported {
		fmt.Printf("  ✓ [%s] <- 预设 %s（新增 %d 条，当前共 %d 条）\n", it.PoolType, it.PresetName, it.Added, it.TotalCount)
	}
	if len(resp.Skipped) > 0 {
		fmt.Printf("  - 跳过: %s\n", strings.Join(resp.Skipped, ", "))
	}
}

func runLegacyYAMLOnboardMenu(ctx context.Context, cli *client.Client) error {
	for {
		opts := []tui.Option{
			{ID: "scan", Label: "生成离线纳管清单 (onboard scan)", Detail: "导出无明文 onboard_plan.yaml 供离线审阅"},
			{ID: "apply", Label: "执行离线纳管清单 (onboard apply)", Detail: "读取 YAML 清单执行纳管"},
		}
		sel, err := tui.SelectOne("高级: 离线 YAML 纳管计划", "适合需要文件审阅与 Git 留档的流程", opts, false)
		if err != nil || sel == nil {
			return err
		}
		switch sel.ID {
		case "scan":
			if err := interactivePickClusterAndScan(ctx, cli); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "扫描失败: %v\n", err)
			}
			pauseBeforeMenu()
		case "apply":
			if err := interactiveOnboardApply(ctx, cli); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "纳管执行失败: %v\n", err)
			}
			pauseBeforeMenu()
		}
	}
}

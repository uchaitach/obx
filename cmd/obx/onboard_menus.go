package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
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

	for {
		pools, _ := cli.ListProbePools(ctx)
		poolMap := make(map[string]int)
		for _, p := range pools {
			poolMap[p.PoolType] = p.ItemCount
		}
		poolHint := fmt.Sprintf("admin:%d条 / readonly:%d条（可跨集群一键复用）", poolMap["admin"], poolMap["readonly"])

		opts := []tui.Option{
			{ID: "layer1", Label: "OCP -> 集群覆盖缺口 (第 1 层)", Detail: "发现尚未纳管的新集群，支持一键导入或标记忽略 (OCP元库/备库等)"},
			{ID: "layer2", Label: "集群 -> 租户缺口与并发纳管 (第 2 层)", Detail: "实时比对现网租户，一键并发纳管或单租户补录（不污染正常连库列表）"},
			{ID: "layer3", Label: "已纳管租户 -> 账号缺口治理 (第 3 层)", Detail: "筛选缺只读/未纳管账号，重扫租户新用户、补密或修正角色归属"},
			{ID: "pools", Label: "Vault 候选密码池管理", Detail: poolHint},
			{ID: "add_acc", Label: "单租户按需补录/新增账号", Detail: "直接为指定租户登记业务/只读/管理员账号 (onboard add-account)"},
			{ID: "filters", Label: "全局过滤与角色分类规则管理", Detail: "定制系统用户/系统库过滤、角色匹配规则与存量台账清理重算 (obx filter)"},
			{ID: "legacy", Label: "高级: 离线 YAML 清单模式 (scan / apply)", Detail: "需导出 YAML 人工逐条审阅后再执行的传统两步流程"},
		}
		sub := fmt.Sprintf("三层零文件资产治理 | 当前环境: %s | 按 Esc 返回", strings.ToUpper(prof.Env))
		sel, err := tui.SelectOne("资产缺口与老租户纳管中心 (obx onboard)", sub, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch sel.ID {
		case "layer1":
			if err := runLayer1ClusterGapMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "第 1 层巡检提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "layer2":
			if err := runLayer2PickClusterMenu(ctx, cli, prof); err != nil {
				fmt.Fprintf(os.Stderr, "第 2 层纳管提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "layer3":
			if err := runLayer3AccountGovernanceMenu(ctx, cli, prof); err != nil {
				fmt.Fprintf(os.Stderr, "第 3 层账号治理提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "pools":
			if err := runProbePoolManagerMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "密码池操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "add_acc":
			saved, err := interactiveAddAccount(ctx, cli, "", "")
			if err != nil {
				fmt.Fprintf(os.Stderr, "账号登记失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				pauseBeforeMenu()
			}
		case "filters":
			if err := runGovernanceRulesMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "规则治理操作提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "legacy":
			if err := runLegacyYAMLOnboardMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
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

	for {
		discovered, err := cli.DiscoverOCPClusters(ctx, srcName)
		if err != nil {
			return err
		}
		localClusters, err := cli.ListClusters(ctx)
		if err != nil {
			return err
		}
		ignoredList, err := cli.ListIgnoredAssets(ctx, "cluster")
		if err != nil {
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
					ID:         "managed:" + dc.ClusterName,
					Label:      dc.ClusterName,
					Columns:    []string{dc.ClusterName, "已纳管", "v" + dc.OBVersion, ep, fmt.Sprintf("本地租户:%d", lc.TenantCount)},
					SearchText: dc.ClusterName + " 已纳管",
				})
			} else {
				gapCnt++
				unmanagedDiscovered = append(unmanagedDiscovered, dc)
				unmanagedOpts = append(unmanagedOpts, tui.Option{
					ID:         "gap:" + dc.ClusterName,
					Label:      dc.ClusterName,
					Columns:    []string{dc.ClusterName, "未纳管", "v" + dc.OBVersion, ep, fmt.Sprintf("OCP租户:%d", dc.TenantCount)},
					SearchText: dc.ClusterName + " 未纳管",
				})
			}
		}

		var opts []tui.Option
		if len(unmanagedDiscovered) > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:sync_all_gaps",
				Label:    fmt.Sprintf("[▶ 勾选导入未纳管集群 (%d 个)]", len(unmanagedDiscovered)),
				Detail:   "一次性勾选同步至 obx 本地台账",
				IsAction: true,
			})
		}
		if ignoredCnt > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:ignored_list",
				Label:    fmt.Sprintf("[查看/恢复已忽略集群 (%d 个)]", ignoredCnt),
				Detail:   "查看 OCP 元库/备集群等忽略项并可取消忽略",
				IsAction: true,
			})
		}
		opts = append(opts, unmanagedOpts...)
		opts = append(opts, managedOpts...)

		sub := fmt.Sprintf("OCP [%s]: 远端 %d | 已纳管 %d | 未纳管缺口 %d | 已忽略 %d",
			srcName, len(discovered), managedCnt, gapCnt, ignoredCnt)
		headers := []string{"集群名", "纳管状态", "版本", "OBProxy 接入", "备注"}
		sel, err := tui.SelectTable("第 1 层: OCP -> 集群覆盖缺口", sub, headers, opts, len(discovered) > 6)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch {
		case sel.ID == "action:sync_all_gaps":
			selected, err := tui.PickClustersMulti("勾选要导入 obx 的未纳管集群", unmanagedDiscovered)
			if err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
			} else if len(selected) > 0 {
				var ids []int64
				for _, s := range selected {
					ids = append(ids, s.OCPClusterID)
				}
				resp, err := cli.SyncOCPClusters(ctx, srcName, protocol.OCPSyncReq{ClusterIDs: ids})
				if err != nil {
					fmt.Fprintf(os.Stderr, "导入失败: %v\n", err)
				} else {
					fmt.Printf("✓ 已导入 %d 个集群: %s\n", resp.SyncedCount, strings.Join(resp.Clusters, ", "))
				}
			}
			pauseBeforeMenu()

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
			if err := runLayer2ClusterTenantGapMenu(ctx, cli, prof, cname); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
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
				Columns: []string{ig.ClusterName, r, ig.CreatedAt.Format("2006-01-02 15:04")},
			})
		}
		sel, err := tui.SelectTable("已忽略的 OCP 集群（选中可恢复显示）", "按 Esc 返回", []string{"集群名", "忽略原因", "标记时间"}, opts, false)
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

func runLayer2PickClusterMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	for {
		clusters, err := cli.ListClusters(ctx)
		if err != nil {
			return err
		}
		if len(clusters) == 0 {
			return fmt.Errorf("尚未注册任何集群，请先通过第 1 层或 `obx ocp add` 导入集群")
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
		sel, err := tui.SelectTable("第 2 层: 选择要检查租户缺口的集群", "实时对比现网租户并支持一步并发纳管（Esc 返回）", headers, opts, len(clusters) > 5)
		if err != nil || sel == nil {
			return err
		}
		if err := runLayer2ClusterTenantGapMenu(ctx, cli, prof, sel.ID); err != nil {
			fmt.Fprintf(os.Stderr, "检查集群 %s 失败: %v\n", sel.ID, err)
			pauseBeforeMenu()
		}
	}
}

func runLayer2ClusterTenantGapMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterName string) error {
	for {
		cov, err := cli.GetClusterCoverage(ctx, clusterName)
		if err != nil {
			return err
		}

		var unmanagedItems []protocol.ClusterTenantGapItem
		var gapOpts, managedOpts []tui.Option
		ignoredCount := 0
		for _, it := range cov.Items {
			if it.Status == "unmanaged" {
				unmanagedItems = append(unmanagedItems, it)
				gapOpts = append(gapOpts, tui.Option{
					ID:         "gap:" + it.TenantName,
					Label:      it.TenantName,
					Columns:    []string{it.TenantName, it.CompatMode, "未纳管", "无可用管理员凭证（不入连库列表）"},
					SearchText: it.TenantName + " " + it.CompatMode + " 未纳管",
				})
			} else if it.Status == "ignored" {
				ignoredCount++
			}
		}
		for _, it := range cov.Items {
			if it.Status == "managed" {
				roTag := "缺只读"
				if it.HasReadonly {
					roTag = "只读OK"
				}
				managedOpts = append(managedOpts, tui.Option{
					ID:         "managed:" + it.TenantName,
					Label:      it.TenantName,
					Columns:    []string{it.TenantName, it.CompatMode, "已纳管", fmt.Sprintf("账号:%d | %s | 未纳管:%d", it.AccountCount, roTag, it.UnmanagedCount)},
					SearchText: it.TenantName + " " + it.CompatMode + " 已纳管",
				})
			}
		}

		// Pin batch actions at the very top so they remain visible on the first screen even when >14 tenants exist.
		var opts []tui.Option
		if len(unmanagedItems) > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:onboard_all",
				Label:    fmt.Sprintf("[▶ 一键并发纳管全部未纳管租户 (%d 个)]", len(unmanagedItems)),
				Detail:   "自动区分测试/生产业务密码策略，未匹配管理员密码不入库",
				IsAction: true,
			})
		}
		if len(unmanagedItems) > 1 {
			opts = append(opts, tui.Option{
				ID:       "action:onboard_select",
				Label:    "[▶ 勾选部分未纳管租户批量纳管]",
				Detail:   "Space 复选框多选指定租户，并发探测入库",
				IsAction: true,
			})
		}
		if ignoredCount > 0 {
			opts = append(opts, tui.Option{
				ID:       "action:ignored_tenants",
				Label:    fmt.Sprintf("[查看/恢复已忽略租户 (%d 个)]", ignoredCount),
				Detail:   "管理当前集群下已标记忽略的租户",
				IsAction: true,
			})
		}
		opts = append(opts, gapOpts...)
		opts = append(opts, managedOpts...)

		sub := fmt.Sprintf("来源:%s | 现网共 %d 个租户 -> 已纳管 %d | 未纳管缺口 %d | 已忽略 %d",
			cov.Source, cov.TotalRemote, cov.ManagedCount, cov.UnmanagedCount, cov.IgnoredCount)
		headers := []string{"租户名", "模式", "状态", "账号与凭证概览"}
		sel, err := tui.SelectTable("第 2 层: 集群租户缺口 — "+clusterName, sub, headers, opts, len(cov.Items) > 6)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch {
		case sel.ID == "action:onboard_all":
			if err := interactiveOnboardCluster(ctx, cli, prof, clusterName, nil); err != nil {
				if errors.Is(err, tui.ErrCancelled) {
					continue
				}
				fmt.Fprintf(os.Stderr, "批量纳管失败: %v\n", err)
			}
			pauseBeforeMenu()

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
				"勾选要批量纳管的未纳管租户 — "+clusterName,
				"打字过滤 | Tab 勾选 | Ctrl+A 全选当前 | Enter 开始并发纳管 | Esc 返回",
				multiOpts,
				nil,
			)
			if merr != nil {
				fmt.Fprintf(os.Stderr, "选择失败: %v\n", merr)
				pauseBeforeMenu()
			} else if !canceled && len(chosen) > 0 {
				var selectedNames []string
				for _, c := range chosen {
					selectedNames = append(selectedNames, c.ID)
				}
				if err := interactiveOnboardCluster(ctx, cli, prof, clusterName, selectedNames); err != nil {
					if errors.Is(err, tui.ErrCancelled) {
						continue
					}
					fmt.Fprintf(os.Stderr, "批量纳管失败: %v\n", err)
				}
				pauseBeforeMenu()
			}

		case sel.ID == "action:ignored_tenants":
			if err := runIgnoredTenantsSubMenu(ctx, cli, clusterName); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}

		case strings.HasPrefix(sel.ID, "gap:"):
			tname := strings.TrimPrefix(sel.ID, "gap:")
			act, err := tui.SelectOne("未纳管租户 -> "+clusterName+"/"+tname, "选择操作（无密码租户可在此单独补录或忽略）", []tui.Option{
				{ID: "onboard_one", Label: "输入/探测密码并纳管该租户", Detail: "使用候选池或手工输入的管理员密码验证纳管并扫描用户"},
				{ID: "ignore", Label: "标记为「忽略」", Detail: "备租户或临时租户，巡检默认隐藏"},
			}, false)
			if err != nil || act == nil {
				continue
			}
			if act.ID == "onboard_one" {
				if err := interactiveOnboardCluster(ctx, cli, prof, clusterName, []string{tname}); err != nil {
					if errors.Is(err, tui.ErrCancelled) {
						continue
					}
					fmt.Fprintf(os.Stderr, "纳管失败: %v\n", err)
				}
				pauseBeforeMenu()
			} else if act.ID == "ignore" {
				reason, cancelled, rerr := askInput("输入忽略原因", "可回车使用默认原因", "无需纳管", "无需纳管", nil)
				if rerr != nil {
					fmt.Fprintf(os.Stderr, "输入失败: %v\n", rerr)
				} else if cancelled {
					continue
				} else if err := cli.IgnoreAsset(ctx, protocol.IgnoreAssetReq{
					AssetType: "tenant", ClusterName: clusterName, TenantName: tname, Reason: reason,
				}); err != nil {
					fmt.Fprintf(os.Stderr, "标记失败: %v\n", err)
				} else {
					fmt.Printf("✓ 已忽略租户 %s/%s\n", clusterName, tname)
				}
				pauseBeforeMenu()
			}

		case strings.HasPrefix(sel.ID, "managed:"):
			tname := strings.TrimPrefix(sel.ID, "managed:")
			if all, lerr := cli.ListTenants(ctx); lerr == nil {
				for _, t := range all {
					if t.ClusterName == clusterName && t.TenantName == tname {
						_ = runLayer3SingleTenantGovMenu(ctx, cli, prof, t)
						break
					}
				}
			}
		}
	}
}

func runIgnoredTenantsSubMenu(ctx context.Context, cli *client.Client, clusterName string) error {
	for {
		list, err := cli.ListIgnoredAssets(ctx, "tenant")
		if err != nil {
			return err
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
				Columns: []string{ig.TenantName, r, ig.CreatedAt.Format("2006-01-02 15:04")},
			})
		}
		if len(opts) == 0 {
			fmt.Printf("集群 %s 下没有已忽略租户。\n", clusterName)
			return nil
		}
		sel, err := tui.SelectTable("已忽略租户 — "+clusterName, "选中可取消忽略并恢复至缺口列表（Esc 返回）", []string{"租户名", "忽略原因", "标记时间"}, opts, false)
		if err != nil || sel == nil {
			return err
		}
		ok, cancelled, cerr := askConfirm(fmt.Sprintf("确定恢复租户 %s/%s?", clusterName, sel.ID), "恢复后将在租户缺口列表中重新显示", true)
		if cerr != nil {
			return cerr
		}
		if !cancelled && ok {
			if err := cli.UnignoreAsset(ctx, "tenant", clusterName, sel.ID); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
			} else {
				fmt.Printf("✓ 已恢复显示租户 %s/%s\n", clusterName, sel.ID)
			}
			pauseBeforeMenu()
		}
	}
}

func interactiveOnboardCluster(
	ctx context.Context,
	cli *client.Client,
	prof *protocol.SessionProfile,
	clusterName string,
	targetTenants []string,
) error {
	pools, _ := cli.ListProbePools(ctx)
	poolCount := map[string]int{}
	for _, p := range pools {
		poolCount[p.PoolType] = p.ItemCount
	}

	var useSavedAdmin, useSavedRO bool
	var extraAdmin, extraRO []string

	// 1. Admin candidate pool (no duplicate prompts!)
	if poolCount["admin"] > 0 {
		yes, cancelled, err := askConfirm(fmt.Sprintf("检测到 Vault 已保存管理员候选池 (%d 条)，是否直接复用?", poolCount["admin"]), "", true)
		if err != nil || cancelled {
			return tui.ErrCancelled
		}
		useSavedAdmin = yes

		appendAdm, cancelled, err := askConfirm("是否额外追加本次临时管理员候选密码?", "", false)
		if err != nil || cancelled {
			return tui.ErrCancelled
		}
		if appendAdm {
			raw, cancelled, err := askPassword("输入追加的管理员候选密码", "多个用逗号分隔；Esc 取消")
			if err != nil || cancelled {
				return tui.ErrCancelled
			}
			extraAdmin = splitCSVNonEmpty(raw)
		}
	} else {
		raw, cancelled, err := askPassword("输入管理员候选密码池", "多个用逗号分隔，仅本次使用，可保存到 Vault；Esc 取消")
		if err != nil || cancelled {
			return tui.ErrCancelled
		}
		extraAdmin = splitCSVNonEmpty(raw)
		if len(extraAdmin) > 0 {
			savePool, cancelled, err := askConfirm("是否将该管理员候选池加密存入 Vault 以便后续其余集群一键复用?", "", true)
			if err != nil || cancelled {
				return tui.ErrCancelled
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
		return fmt.Errorf("未提供任何管理员候选密码，已取消")
	}

	// 2. Readonly candidate pool
	if poolCount["readonly"] > 0 {
		yes, cancelled, err := askConfirm(fmt.Sprintf("检测到 Vault 已保存只读候选池 (%d 条)，是否直接复用?", poolCount["readonly"]), "", true)
		if err != nil || cancelled {
			return tui.ErrCancelled
		}
		useSavedRO = yes

		appendRO, cancelled, err := askConfirm("是否额外追加本次临时只读候选密码?", "", false)
		if err != nil || cancelled {
			return tui.ErrCancelled
		}
		if appendRO {
			raw, cancelled, err := askPassword("输入追加的只读候选密码", "多个用逗号分隔；Esc 取消")
			if err != nil || cancelled {
				return tui.ErrCancelled
			}
			extraRO = splitCSVNonEmpty(raw)
		}
	} else {
		raw, cancelled, err := askPassword("输入只读账号候选密码池", "逗号分隔，未知可回车跳过，不影响纳管；Esc 取消")
		if err != nil || cancelled {
			return tui.ErrCancelled
		}
		extraRO = splitCSVNonEmpty(raw)
		if len(extraRO) > 0 {
			savePool, cancelled, err := askConfirm("是否将该只读候选池加密存入 Vault 以便后续复用?", "", true)
			if err != nil || cancelled {
				return tui.ErrCancelled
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
		yes, cancelled, err := askConfirm("当前为 TEST 环境：业务账号是否自动尝试「与用户名同名的密码」?", "仅测试环境开放", true)
		if err != nil || cancelled {
			return tui.ErrCancelled
		}
		tryBizSameName = yes
	} else {
		fmt.Println("当前为 PROD 环境：已自动跳过业务密码批量探测（业务账号仅登记用户名并标为 unmanaged，后续按需补录）。")
	}

	fmt.Printf("\n正在并发扫描与纳管集群 %s（防锁号保护已开启）...\n", clusterName)
	resp, err := cli.OnboardCluster(ctx, protocol.OnboardClusterReq{
		ClusterName:          clusterName,
		TenantNames:          targetTenants,
		AdminPasswords:       extraAdmin,
		ReadonlyPasswords:    extraRO,
		UseSavedAdminPool:    useSavedAdmin,
		UseSavedReadonlyPool: useSavedRO,
		TryUsernameAsBizPwd:  tryBizSameName,
		Concurrency:          8,
	})
	extraAdmin = nil
	extraRO = nil
	if err != nil {
		return err
	}

	printOnboardClusterResult(resp)
	printCLITip(fmt.Sprintf("obx onboard run --cluster %s", clusterName))
	return nil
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

func runLayer3AccountGovernanceMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	filterMode := "all_gaps"
	for {
		allTenants, err := cli.ListTenants(ctx)
		if err != nil {
			return err
		}
		var businessTenants []protocol.TenantSummary
		for _, t := range allTenants {
			if !t.IsSystem {
				businessTenants = append(businessTenants, t)
			}
		}

		var opts []tui.Option
		gapCount := 0
		for _, t := range businessTenants {
			hasRO := false
			unmanagedCnt := 0
			for _, a := range t.Accounts {
				if a.RoleType == "readonly" && a.CredentialStatus == "managed" {
					hasRO = true
				}
				if a.CredentialStatus != "managed" {
					unmanagedCnt++
				}
			}
			isGap := !hasRO || unmanagedCnt > 0
			if isGap {
				gapCount++
			}
			switch filterMode {
			case "missing_ro":
				if hasRO {
					continue
				}
			case "all_gaps":
				if !isGap {
					continue
				}
			}

			roLabel := "只读:OK"
			if !hasRO {
				roLabel = "缺只读"
			}
			key := t.ClusterName + "/" + t.TenantName
			opts = append(opts, tui.Option{
				ID:         "tenant:" + key,
				Label:      key,
				Columns:    []string{key, t.CompatMode, "v" + t.OBVersion, roLabel, fmt.Sprintf("共%d账号 / 未纳管%d", len(t.Accounts), unmanagedCnt)},
				SearchText: key + " " + t.Alias + " " + roLabel,
			})
		}

		opts = append(opts,
			tui.Option{ID: "filter:all_gaps", Label: "[筛选: 全部存在账号缺口租户]", Detail: fmt.Sprintf("缺只读或存在 unmanaged 账号 (%d 个)", gapCount), IsAction: true},
			tui.Option{ID: "filter:missing_ro", Label: "[筛选: 仅看缺只读账号/只读未纳管]", Detail: "优先补齐只读观测账号", IsAction: true},
			tui.Option{ID: "filter:all", Label: "[显示全部已纳管业务租户]", Detail: fmt.Sprintf("全量 %d 个租户，支持重扫新增用户与调整角色", len(businessTenants)), IsAction: true},
		)

		sub := fmt.Sprintf("已纳管业务租户 %d 个（存在账号缺口 %d 个）| 选中租户可重扫用户/补密/修正角色（Esc 返回）", len(businessTenants), gapCount)
		headers := []string{"集群/租户", "模式", "版本", "只读状态", "账号明细"}
		sel, err := tui.SelectTable("第 3 层: 已纳管租户账号缺口治理", sub, headers, opts, len(businessTenants) > 6)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		if strings.HasPrefix(sel.ID, "filter:") {
			filterMode = strings.TrimPrefix(sel.ID, "filter:")
			continue
		}
		if strings.HasPrefix(sel.ID, "tenant:") {
			targetKey := strings.TrimPrefix(sel.ID, "tenant:")
			for _, t := range businessTenants {
				if t.ClusterName+"/"+t.TenantName == targetKey {
					if err := runLayer3SingleTenantGovMenu(ctx, cli, prof, t); err != nil {
						fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
						pauseBeforeMenu()
					}
					break
				}
			}
		}
	}
}

func runLayer3SingleTenantGovMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, t protocol.TenantSummary) error {
	key := t.ClusterName + "/" + t.TenantName
	for {
		// Refresh latest accounts for this tenant
		if all, err := cli.ListTenants(ctx); err == nil {
			for _, nt := range all {
				if nt.ClusterName == t.ClusterName && nt.TenantName == t.TenantName {
					t = nt
					break
				}
			}
		}

		var opts []tui.Option
		for _, a := range t.Accounts {
			stLabel := "已纳管(OK)"
			if a.CredentialStatus != "managed" {
				stLabel = "未纳管(unmanaged)"
			}
			defMark := ""
			if a.IsDefault {
				defMark = "默认"
			}
			opts = append(opts, tui.Option{
				ID:      "acc:" + a.Username,
				Label:   a.Username,
				Columns: []string{a.Username, a.RoleType, stLabel, defMark},
			})
		}
		opts = append(opts,
			tui.Option{ID: "action:rescan", Label: "[+ 重扫租户内新增用户并补探只读池]", Detail: "自动发现租户内后来新建的数据库账号", IsAction: true},
			tui.Option{ID: "action:add_acc", Label: "[+ 登记/补充新账号凭证]", Detail: "手工新增或覆盖账号密码", IsAction: true},
		)

		sub := fmt.Sprintf("选择某个账号以补录密码/修正角色归属，或重扫该租户新增用户（Esc 返回）")
		sel, err := tui.SelectTable("租户账号治理 - "+key, sub, []string{"用户名", "角色归属", "凭证状态", "默认"}, opts, false)
		if err != nil || sel == nil {
			return err
		}

		switch {
		case sel.ID == "action:rescan":
			pools, _ := cli.ListProbePools(ctx)
			useSavedRO := false
			var extraRO []string
			cancelledFlow := false
			for _, p := range pools {
				if p.PoolType == "readonly" && p.ItemCount > 0 {
					yes, cancelled, cerr := askConfirm(fmt.Sprintf("是否使用 Vault 只读候选池 (%d 条) 尝试补探?", p.ItemCount), "", true)
					if cerr != nil || cancelled {
						cancelledFlow = true
						break
					}
					useSavedRO = yes
					break
				}
			}
			if cancelledFlow {
				continue
			}
			if !useSavedRO {
				raw, cancelled, rerr := askPassword("输入只读候选密码池", "逗号分隔，仅探测只读账号，可回车跳过；Esc 取消")
				if rerr != nil || cancelled {
					continue
				}
				extraRO = splitCSVNonEmpty(raw)
			}
			tryBiz := false
			if prof != nil && prof.Env == config.EnvTest {
				yes, cancelled, cerr := askConfirm("TEST 环境: 新增业务账号是否尝试同名密码?", "仅测试环境开放", true)
				if cerr != nil || cancelled {
					continue
				}
				tryBiz = yes
			}
			resp, err := cli.RescanTenant(ctx, protocol.RescanTenantReq{
				ClusterName: t.ClusterName, TenantName: t.TenantName,
				ReadonlyPasswords: extraRO, UseSavedReadonlyPool: useSavedRO, TryUsernameAsBizPwd: tryBiz,
			})
			extraRO = nil
			if err != nil {
				fmt.Fprintf(os.Stderr, "重扫失败: %v\n", err)
			} else {
				fmt.Println("✓ " + resp.Message)
			}
			pauseBeforeMenu()

		case sel.ID == "action:add_acc":
			saved, err := interactiveAddAccount(ctx, cli, t.ClusterName, t.TenantName)
			if err != nil {
				fmt.Fprintf(os.Stderr, "登记失败: %v\n", err)
				pauseBeforeMenu()
			} else if saved {
				pauseBeforeMenu()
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
			act, err := tui.SelectOne(fmt.Sprintf("账号治理 -> %s (%s / %s)", uname, curAcc.RoleType, curAcc.CredentialStatus), "", []tui.Option{
				{ID: "set_pwd", Label: "录入 / 更新密码并校验", Detail: "补全密码将账号转为 managed（支持普通只读/业务账号）"},
				{ID: "set_role", Label: "修正角色归属 (admin / biz / readonly / ...)", Detail: "解决自动启发式识别角色不清晰问题"},
				{ID: "set_def", Label: "设为该角色的默认连接账号", Detail: "免密直连不指定 -u 时优先使用该账号"},
			}, false)
			if err != nil || act == nil {
				continue
			}
			switch act.ID {
			case "set_pwd":
				pwd, cancelled, perr := askPassword(fmt.Sprintf("输入 %s 用户 %s 的新密码", key, uname), "按 Esc 取消")
				if perr != nil {
					fmt.Fprintf(os.Stderr, "输入失败: %v\n", perr)
				} else if cancelled {
					continue
				} else if pwd != "" {
					verifyConn, cancelled, cerr := askConfirm("是否立即连库校验密码?", "建议校验密码正确性后再保存", true)
					if cerr != nil || cancelled {
						pwd = ""
						continue
					}
					skipV := !verifyConn
					err := execWithVaultGuard(ctx, "更新账号 "+key+"/"+uname+" 凭证", func(gctx context.Context) error {
						return cli.AddAccount(gctx, protocol.AddAccountReq{
							ClusterName: t.ClusterName, TenantName: t.TenantName, CompatMode: t.CompatMode,
							RoleType: curAcc.RoleType, Username: uname, Password: pwd, IsDefault: curAcc.IsDefault, SkipVerify: skipV,
						})
					})
					pwd = ""
					if err != nil {
						fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
					} else {
						fmt.Printf("✓ 账号 %s 凭证已加密纳管\n", uname)
					}
				}
				pauseBeforeMenu()
			case "set_role":
				roleOpt, rerr := tui.SelectOne("为 "+uname+" 选择准确的角色归属", "当前角色: "+curAcc.RoleType, []tui.Option{
					{ID: "biz", Label: "biz (业务读写账号)"},
					{ID: "readonly", Label: "readonly (只读查询账号)"},
					{ID: "admin", Label: "admin (租户管理员账号)"},
					{ID: "sync", Label: "sync (数据同步账号)"},
					{ID: "monitor", Label: "monitor (监控账号)"},
					{ID: "archive", Label: "archive (归档账号)"},
				}, false)
				if rerr == nil && roleOpt != nil {
					if err := cli.UpdateAccountMeta(ctx, protocol.UpdateAccountMetaReq{
						ClusterName: t.ClusterName, TenantName: t.TenantName, Username: uname, RoleType: roleOpt.ID,
					}); err != nil {
						fmt.Fprintf(os.Stderr, "更新角色失败: %v\n", err)
					} else {
						fmt.Printf("✓ 已将 %s 的角色归属更新为 %s\n", uname, roleOpt.ID)
					}
					pauseBeforeMenu()
				}
			case "set_def":
				tFlag := true
				if err := cli.UpdateAccountMeta(ctx, protocol.UpdateAccountMetaReq{
					ClusterName: t.ClusterName, TenantName: t.TenantName, Username: uname, RoleType: curAcc.RoleType, IsDefault: &tFlag,
				}); err != nil {
					fmt.Fprintf(os.Stderr, "设置默认失败: %v\n", err)
				} else {
					fmt.Printf("✓ 已将 %s 设为 %s 角色默认连接账号\n", uname, curAcc.RoleType)
				}
				pauseBeforeMenu()
			}
		}
	}
}

// --- Vault Probe Pool Manager ---

func runProbePoolManagerMenu(ctx context.Context, cli *client.Client) error {
	for {
		pools, err := cli.ListProbePools(ctx)
		if err != nil {
			return err
		}
		info := map[string]string{"admin": "未配置", "readonly": "未配置"}
		for _, p := range pools {
			info[p.PoolType] = fmt.Sprintf("已加密保存 %d 条 (更新于 %s)", p.ItemCount, p.UpdatedAt.Format("2006-01-02 15:04"))
		}
		opts := []tui.Option{
			{ID: "set_admin", Label: "设置 / 追加管理员候选密码池", Detail: info["admin"]},
			{ID: "set_ro", Label: "设置 / 追加只读候选密码池", Detail: info["readonly"]},
			{ID: "del_admin", Label: "清空管理员候选密码池", Detail: "从 SQLite 移除管理员候选密文"},
			{ID: "del_ro", Label: "清空只读候选密码池", Detail: "从 SQLite 移除只读候选密文"},
		}
		sel, err := tui.SelectOne("Vault 候选密码池管理", "加密存储于 Vault (AES-256-GCM)，随 obx key rotate 原子轮换（Esc 返回）", opts, false)
		if err != nil || sel == nil {
			return err
		}
		switch sel.ID {
		case "set_admin", "set_ro":
			pt := "admin"
			if sel.ID == "set_ro" {
				pt = "readonly"
			}
			appendMode := false
			if info[pt] != "未配置" {
				yes, cancelled, cerr := askConfirm("是否追加到现有候选池?", "选择「否」将覆盖替换现有候选池", true)
				if cerr != nil || cancelled {
					continue
				}
				appendMode = yes
			}
			raw, cancelled, rerr := askPassword(fmt.Sprintf("输入 %s 候选密码", pt), "多个用逗号分隔；Esc 取消")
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
		case "del_admin", "del_ro":
			pt := "admin"
			if sel.ID == "del_ro" {
				pt = "readonly"
			}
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

func runLegacyYAMLOnboardMenu(ctx context.Context, cli *client.Client) error {
	for {
		opts := []tui.Option{
			{ID: "scan", Label: "生成离线纳管清单 (onboard scan)", Detail: "导出无明文 onboard_plan.yaml 供离线审阅"},
			{ID: "apply", Label: "执行离线纳管清单 (onboard apply)", Detail: "读取 YAML 清单执行纳管"},
		}
		sel, err := tui.SelectOne("高级: 离线 YAML 纳管计划", "适合需要文件审阅与 Git 留档的流程（Esc 返回）", opts, false)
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

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/provision"
	"obtool/internal/store"
	"obtool/internal/tui"
)

// runProvisionHubMenu is the main interactive hub for standardized tenant provisioning & templates.
func runProvisionHubMenu(ctx context.Context, cli *client.Client) error {
	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		return err
	}
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: 租户标准化部署仅限 admin 角色")
	}

	for {
		jobs, _ := cli.ListProvisionJobs(ctx, 30)
		pendingCnt := 0
		for _, j := range jobs {
			if j.CanResume {
				pendingCnt++
			}
		}
		resumeDetail := "仅针对 obx 阶段 1 已建租户且 8 小时内未完成的任务（含远端现状预检，绝不误伤已投产租户）"
		if pendingCnt > 0 {
			resumeDetail = fmt.Sprintf("当前有 %d 个未完成任务在有效窗口内可安全断点续跑", pendingCnt)
		}

		opts := []tui.Option{
			{ID: "create", Label: "新建标准化租户 (OCP API 向导)", Detail: "拉取 OCP 规格/拓扑、双主 Zone 均衡推荐、自动建库建号刷基线与双交付单"},
			{ID: "resume", Label: "断点续跑未完成部署任务", Detail: resumeDetail},
			{ID: "jobs", Label: "历史部署记录与重打交付单", Detail: fmt.Sprintf("共 %d 条部署记录，可重新打印安全/研发交付单", len(jobs))},
			{ID: "roles", Label: "角色模板管理 (含按类预存密码绑定)", Detail: "工具内定制 admin/readonly/sync/monitor/archive 命名、权限与预存密码"},
			{ID: "baselines", Label: "参数与变量基线管理 (集群 / 租户)", Detail: "按 OB版本 × 模式 / 场景(4.4+)维护基线，支持 Excel/CSV 与 SQL/k=v 批量导入导出"},
		}
		sel, err := tui.SelectOne("租户标准化部署中心 (obx tenant create)", "基于 OCP 4.x API · 数据库化模板 · 两阶段幂等容错（Esc 返回）", opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch sel.ID {
		case "create":
			if err := runProvisionWizard(ctx, cli, prof, ""); err != nil {
				fmt.Fprintf(os.Stderr, "部署提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "resume":
			if err := runProvisionResumeMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "续跑提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "jobs":
			if err := runProvisionJobsHistoryMenu(ctx, cli, prof); err != nil {
				fmt.Fprintf(os.Stderr, "查询提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "roles":
			if err := runRoleTemplateManagerMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "角色模板提示: %v\n", err)
				pauseBeforeMenu()
			}
		case "baselines":
			if err := runBaselineManagerMenu(ctx, cli); err != nil {
				fmt.Fprintf(os.Stderr, "基线管理提示: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

// runProvisionWizard implements the 6-step select-first wizard with confirmation-page partial edits.
func runProvisionWizard(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, preCluster string) error {
	// Step [1/6]: Select OCP-backed cluster
	clusterName := strings.TrimSpace(preCluster)
	if clusterName == "" {
		clusters, err := cli.ListClusters(ctx)
		if err != nil {
			return err
		}
		var ocpOpts []tui.Option
		for _, c := range clusters {
			if c.OCPSourceID <= 0 || c.OCPClusterID <= 0 {
				continue
			}
			ocpOpts = append(ocpOpts, tui.Option{
				ID:    c.ClusterName,
				Label: c.ClusterName,
				Columns: []string{
					c.ClusterName,
					"v" + c.OBVersion,
					fmt.Sprintf("%s:%d", c.OBProxyHost, c.OBProxyPort),
					fmt.Sprintf("%d", c.TenantCount),
				},
				SearchText: c.ClusterName + " " + c.OBVersion + " " + c.OBProxyHost,
			})
		}
		if len(ocpOpts) == 0 {
			return fmt.Errorf("当前没有关联 OCP 的集群；请先执行 obx ocp 同步集群")
		}
		sel, err := tui.SelectTable("[1/6] 选择目标集群 (仅 OCP 纳管集群)", "选择要在哪个集群创建新租户（Esc 取消）", []string{"集群名", "OB版本", "OBProxy 接入", "已纳管租户"}, ocpOpts, len(ocpOpts) > 5)
		if err != nil || sel == nil {
			return err
		}
		clusterName = sel.ID
	}

	fmt.Fprintf(os.Stderr, "正在从 OCP 实时拉取集群 %s 的 Zone 拓扑、租户分布与 Unit 规格...\n", clusterName)
	meta, err := cli.GetProvisionMeta(ctx, clusterName)
	if err != nil {
		return err
	}
	if !meta.OCPAdminConfigured {
		return fmt.Errorf("OCP 数据源 %q 尚未配置独立的管理/建租户凭证，无法发起建租户（请先执行 obx ocp edit %s 或在 obx ocp 编辑菜单配置管理凭证）", meta.OCPSourceName, meta.OCPSourceName)
	}

	req := protocol.ProvisionReq{
		ClusterName: clusterName,
		Charset:     "utf8mb4",
	}

	// Step [2/6]: Compat mode + workload (OB >= 4.4)
	if ok, err := wizardStepModeAndWorkload(meta, &req); err != nil || !ok {
		return err
	}

	// Step [3/6]: Unit spec, Primary Zone (balanced zone1/zone2 recommendation), charset, OB>=4.3 loadType
	if ok, err := wizardStepResources(meta, &req); err != nil || !ok {
		return err
	}

	// Step [4/6]: Tenant name, system alias, business DBs & business users (fast path for 1-to-1)
	if ok, err := wizardStepBizIdentity(prof, &req); err != nil || !ok {
		return err
	}

	// Step [5/6]: Ops role selection & password strategy (vault_preset vs random)
	if ok, err := wizardStepRolesAndPasswords(meta, &req); err != nil || !ok {
		return err
	}

	// Step [6/6]: Match & confirm tenant baseline
	if ok, err := wizardStepBaseline(meta, &req); err != nil || !ok {
		return err
	}

	// Confirmation Loop: Dry-Run card + partial edit menu (jump back straight to Dry-Run without restarting!)
	for {
		plan, err := cli.PlanProvision(ctx, req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "\n[!] 计划校验未通过: %v\n", err)
		} else {
			printProvisionDryRunCard(plan)
		}

		act, err := tui.SelectOne("Dry-Run 部署确认", "确认无误后开始执行，或直接选择需要微调的模块", []tui.Option{
			{ID: "exec", Label: "▶ 确认并开始执行标准化创建", Detail: "阶段1: OCP建租户并立即加密落库管理员 -> 阶段2: 建库建账号刷基线"},
			{ID: "exec_verbose", Label: "▶ 确认执行 (详细输出每条脱敏 SQL)", Detail: "同上，额外逐条显示执行语句"},
			{ID: "edit_res", Label: "✎ 修改资源规格 / Primary Zone / loadType", Detail: fmt.Sprintf("%s | %s", req.UnitSpecName, req.PrimaryZone)},
			{ID: "edit_biz", Label: "✎ 修改租户名 / 系统名 / 业务库与业务账号", Detail: fmt.Sprintf("%s (%s)", req.TenantName, req.SystemAlias)},
			{ID: "edit_roles", Label: "✎ 修改运维角色与密码策略", Detail: "调整勾选角色或切换预存固定密码/随机密码"},
			{ID: "edit_base", Label: "✎ 修改参数与变量基线模板", Detail: req.BaselineName},
			{ID: "cancel", Label: "✕ 取消部署并返回", Detail: "不做任何远端变更"},
		}, false)
		if err != nil || act == nil || act.ID == "cancel" {
			return nil
		}

		switch act.ID {
		case "edit_res":
			draft := req
			if ok, _ := wizardStepResources(meta, &draft); ok {
				req = draft
			}
		case "edit_biz":
			draft := req
			if ok, _ := wizardStepBizIdentity(prof, &draft); ok {
				req = draft
			}
		case "edit_roles":
			draft := req
			if ok, _ := wizardStepRolesAndPasswords(meta, &draft); ok {
				req = draft
			}
		case "edit_base":
			draft := req
			if ok, _ := wizardStepBaseline(meta, &draft); ok {
				req = draft
			}
		case "exec", "exec_verbose":
			if err != nil {
				pauseBeforeMenu()
				continue
			}
			req.Verbose = act.ID == "exec_verbose"
			fmt.Fprintf(os.Stderr, "\n⏳ [阶段 1/2] 正在通过 OCP 创建租户 %s/%s（并等待任务就绪与路由探活）...\n", req.ClusterName, req.TenantName)
			resp, execErr := callWithVaultGuard(ctx, "标准化创建租户 "+req.ClusterName+"/"+req.TenantName, func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
				return cli.ExecuteProvision(gctx, req)
			})
			if execErr != nil {
				fmt.Fprintf(os.Stderr, "\n✗ 部署未完全成功: %v\n", execErr)
				pauseBeforeMenu()
				return nil
			}
			printProvisionExecSummary(ctx, cli, resp, req.Verbose)
			pauseBeforeMenu()
			return nil
		}
	}
}

func wizardStepModeAndWorkload(meta *protocol.ProvisionMetaResp, req *protocol.ProvisionReq) (bool, error) {
	modeOpt, err := tui.SelectOne("[2/6] 选择租户兼容模式", "目标集群: "+req.ClusterName+" (OB "+meta.OBVersion+")", []tui.Option{
		{ID: "mysql", Label: "MySQL 兼容模式", Detail: "默认字符集 utf8mb4，支持独立业务库与库级读写授权"},
		{ID: "oracle", Label: "Oracle 兼容模式", Detail: "用户即 Schema（默认大写），自动授予常用开发与只读字典权限"},
	}, false)
	if err != nil || modeOpt == nil {
		return false, err
	}
	req.CompatMode = modeOpt.ID

	if store.IsVersionAtLeast44(meta.OBVersion) {
		wlOpt, err := tui.SelectOne("[2/6] 选择业务负载场景 (OB >= 4.4)", "自动匹配对应场景基线并联动 OCP loadType", []tui.Option{
			{ID: "oltp", Label: "OLTP (交易型场景)", Detail: "低延迟高并发交易，默认联动 EXPRESS_OLTP"},
			{ID: "htap", Label: "HTAP (混合型场景)", Detail: "交易与分析混合负载，默认联动 HTAP"},
			{ID: "olap", Label: "OLAP (分析型场景)", Detail: "大查询高并行分析，默认联动 OLAP"},
		}, false)
		if err != nil || wlOpt == nil {
			return false, err
		}
		req.WorkloadType = wlOpt.ID
	} else {
		req.WorkloadType = ""
	}
	return true, nil
}

func wizardStepResources(meta *protocol.ProvisionMetaResp, req *protocol.ProvisionReq) (bool, error) {
	// 1. Unit spec (fuzzy searchable table from OCP)
	var specOpts []tui.Option
	for _, s := range meta.UnitSpecs {
		specOpts = append(specOpts, tui.Option{
			ID:    s.Name,
			Label: s.Name,
			Columns: []string{
				s.Name,
				fmt.Sprintf("%.0f~%.0f C", s.MinCPU, s.MaxCPU),
				fmt.Sprintf("%.0f~%.0f GB", s.MinMemGB, s.MaxMemGB),
			},
			SearchText: fmt.Sprintf("%s %.0fC %.0fG", s.Name, s.MaxCPU, s.MaxMemGB),
		})
	}
	if len(specOpts) == 0 {
		return false, fmt.Errorf("OCP 未返回可用 Unit 规格")
	}
	specSel, err := tui.SelectTable("[3/6] 选择 OCP Unit 规格 (Unit 数量默认=1)", "直接输入关键字模糊过滤（如 4C16G）", []string{"规格名", "CPU", "内存"}, specOpts, true)
	if err != nil || specSel == nil {
		return false, err
	}
	req.UnitSpecName = specSel.ID

	// 2. Primary Zone (balanced zone1/zone2 recommendation)
	var pzOpts []tui.Option
	for _, o := range meta.PrimaryZoneOptions {
		lbl := o.PrimaryZone
		if o.Recommended {
			lbl += "  [推荐]"
		}
		pzOpts = append(pzOpts, tui.Option{
			ID:     o.PrimaryZone,
			Label:  lbl,
			Detail: o.Reason,
		})
	}
	pzSel, err := tui.SelectOne("[3/6] 选择 Primary Zone (按集群业务租户数均衡推荐，禁 RANDOM/逗号)", "Zone 之间统一使用分号分隔；默认仅在主承载 Zone 间均衡", pzOpts, false)
	if err != nil || pzSel == nil {
		return false, err
	}
	req.PrimaryZone = pzSel.ID

	// 3. Charset
	csSel, err := tui.SelectOne("[3/6] 选择租户字符集", "白名单默认 %，副本形态跟随集群", []tui.Option{
		{ID: "utf8mb4", Label: "utf8mb4 (推荐默认)", Detail: "完整 UTF-8 支持"},
		{ID: "gbk", Label: "gbk", Detail: "中文传统系统兼容"},
		{ID: "utf8", Label: "utf8", Detail: "3 字节 UTF-8"},
	}, false)
	if err != nil || csSel == nil {
		return false, err
	}
	req.Charset = csSel.ID

	// 4. OB >= 4.3 loadType (default from matched baseline or workload, allow dropdown tweak)
	req.OCPLoadType = ""
	if meta.SupportsLoadType {
		defLT := store.DefaultOCPLoadType(meta.OBVersion, req.WorkloadType)
		for _, b := range meta.Baselines {
			if b.Scope == "tenant" && b.CompatMode == req.CompatMode && b.WorkloadType == req.WorkloadType && b.OCPLoadType != "" {
				defLT = b.OCPLoadType
				break
			}
		}
		ltDetail := "OB 4.3+ 创建默认建议值（建完后再由 obx 基线覆写最终规范）"
		if req.WorkloadType != "" {
			ltDetail = fmt.Sprintf("由 %s 场景基线自动联动（建完后再由 obx 基线覆写最终规范）", strings.ToUpper(req.WorkloadType))
		}
		ltOpts := []tui.Option{
			{ID: defLT, Label: defLT + "  [推荐默认]", Detail: ltDetail},
			{ID: "EXPRESS_OLTP", Label: "EXPRESS_OLTP", Detail: "高吞吐核心交易型"},
			{ID: "COMPLEX_OLTP", Label: "COMPLEX_OLTP", Detail: "复杂事务 / 联表交易型"},
			{ID: "OLAP", Label: "OLAP", Detail: "纯分析 / 数仓型"},
			{ID: "HTAP", Label: "HTAP", Detail: "混合交易与分析型"},
			{ID: "", Label: "(不传 loadType)", Detail: "由 OCP 走默认创建，全靠 obx 基线参数控制"},
		}
		// Deduplicate default option
		var dedup []tui.Option
		seen := make(map[string]bool)
		for _, o := range ltOpts {
			if seen[o.ID] {
				continue
			}
			seen[o.ID] = true
			dedup = append(dedup, o)
		}
		ltSel, err := tui.SelectOne(fmt.Sprintf("[3/6] 确认 OB %s 的 OCP loadType 参数", meta.OBVersion), "仅 OB >= 4.3 展示此项，OB 4.2 及以下自动省略", dedup, false)
		if err != nil || ltSel == nil {
			return false, err
		}
		req.OCPLoadType = ltSel.ID
	}
	return true, nil
}

func wizardStepBizIdentity(prof *protocol.SessionProfile, req *protocol.ProvisionReq) (bool, error) {
	tname, cancelled, err := askInput("[4/6] 输入租户名称", "例如: t_pay（Esc 取消）", "例如: t_pay", req.TenantName, validateNonEmpty("租户名称"))
	if err != nil || cancelled {
		return false, err
	}
	req.TenantName = tname

	defAlias := req.SystemAlias
	if defAlias == "" {
		defAlias = tname
	}
	alias, cancelled, err := askInput("[4/6] 输入业务系统名称", "存入别名并用于给安全部门的交付单", "例如: 支付核心系统", defAlias, nil)
	if err != nil || cancelled {
		return false, err
	}
	req.SystemAlias = alias

	pwdStratOpts := []tui.Option{
		{ID: "random", Label: "自动生成 18 位强随机密码 (推荐)", Detail: "自动避开 @#'\"$`\\ 高危字符，加密存入 Vault"},
		{ID: "prompt", Label: "手动输入业务用户密码", Detail: "掩码输入，加密存入 Vault"},
	}
	if prof.Env == "test" {
		pwdStratOpts = append(pwdStratOpts, tui.Option{ID: "same_as_username", Label: "与业务用户名同名 (仅测试环境)", Detail: "测试环境快捷选项"})
	}

	if req.CompatMode == "mysql" {
		defDB := tname
		if len(req.BizDatabases) > 0 {
			defDB = strings.Join(req.BizDatabases, ",")
		}
		rawDBs, cancelled, err := askInput("[4/6] 输入业务数据库名", "多个用逗号分隔，默认与租户同名", "例如: app_db1,app_db2", defDB, validateNonEmpty("业务数据库名"))
		if err != nil || cancelled {
			return false, err
		}
		req.BizDatabases = splitCSVNonEmpty(rawDBs)
		if len(req.BizDatabases) == 0 {
			req.BizDatabases = []string{tname}
		}

		defUsers := tname
		if len(req.BizUsers) > 0 {
			var us []string
			for _, u := range req.BizUsers {
				us = append(us, u.Username)
			}
			defUsers = strings.Join(us, ",")
		}
		rawUsers, cancelled, err := askInput("[4/6] 输入业务用户名", "多个用逗号分隔，均默认附带全租户只读 SELECT ON *.*", "例如: app_rw", defUsers, validateNonEmpty("业务用户名"))
		if err != nil || cancelled {
			return false, err
		}
		usernames := splitCSVNonEmpty(rawUsers)
		if len(usernames) == 0 {
			usernames = []string{tname}
		}

		stratSel, err := tui.SelectOne("[4/6] 业务用户密码策略", "适用于本次创建的业务用户", pwdStratOpts, false)
		if err != nil || stratSel == nil {
			return false, err
		}

		var specs []protocol.ProvisionBizUserSpec
		for _, u := range usernames {
			bound := append([]string(nil), req.BizDatabases...)
			// Fast path: skip DB mapping prompt when only 1 DB or 1 user!
			if len(req.BizDatabases) > 1 && len(usernames) > 1 {
				var dbOpts []tui.Option
				initSel := make(map[string]bool)
				for _, d := range req.BizDatabases {
					dbOpts = append(dbOpts, tui.Option{ID: d, Label: d})
					initSel[d] = true
				}
				picked, cancelled, err := tui.SelectMulti(fmt.Sprintf("[4/6] 为业务用户 %s 勾选拥有读写权限的业务库", u), "全租户只读权限将默认自动赋予", dbOpts, initSel)
				if err != nil || cancelled {
					return false, err
				}
				bound = nil
				for _, p := range picked {
					bound = append(bound, p.ID)
				}
			}
			manualPwd := ""
			if stratSel.ID == "prompt" {
				p, cancelled, perr := askPassword(fmt.Sprintf("输入业务用户 %s 的密码", u), "必填；按 Esc 返回")
				if perr != nil || cancelled {
					return false, perr
				}
				manualPwd = p
			}
			specs = append(specs, protocol.ProvisionBizUserSpec{
				Username:         u,
				Databases:        bound,
				PasswordStrategy: stratSel.ID,
				ManualPassword:   manualPwd,
			})
		}
		req.BizUsers = specs
	} else {
		// Oracle mode: user == Schema, no separate DB mapping
		defUsers := strings.ToUpper(tname)
		if len(req.BizUsers) > 0 {
			var us []string
			for _, u := range req.BizUsers {
				us = append(us, u.Username)
			}
			defUsers = strings.Join(us, ",")
		}
		rawUsers, cancelled, err := askInput("[4/6] 输入 Oracle 业务用户/Schema 名", "多个用逗号分隔，默认大写，附带全租户只读", "例如: APP_CORE", defUsers, validateNonEmpty("业务用户"))
		if err != nil || cancelled {
			return false, err
		}
		usernames := splitCSVNonEmpty(rawUsers)
		if len(usernames) == 0 {
			usernames = []string{strings.ToUpper(tname)}
		}
		stratSel, err := tui.SelectOne("[4/6] Oracle 业务用户密码策略", "适用于本次创建的业务用户", pwdStratOpts, false)
		if err != nil || stratSel == nil {
			return false, err
		}
		var specs []protocol.ProvisionBizUserSpec
		for _, u := range usernames {
			u = strings.ToUpper(u)
			manualPwd := ""
			if stratSel.ID == "prompt" {
				p, cancelled, perr := askPassword(fmt.Sprintf("输入业务用户 %s 的密码", u), "必填；按 Esc 返回")
				if perr != nil || cancelled {
					return false, perr
				}
				manualPwd = p
			}
			specs = append(specs, protocol.ProvisionBizUserSpec{
				Username:         u,
				PasswordStrategy: stratSel.ID,
				ManualPassword:   manualPwd,
			})
		}
		req.BizDatabases = nil
		req.BizUsers = specs
	}
	return true, nil
}

func wizardStepRolesAndPasswords(meta *protocol.ProvisionMetaResp, req *protocol.ProvisionReq) (bool, error) {
	presetSet := make(map[string]bool, len(meta.Presets))
	for _, p := range meta.Presets {
		presetSet[p.Name] = true
	}

	// Admin password strategy
	var adminTpl protocol.RoleTemplateInfo
	var opsOpts []tui.Option
	initSel := make(map[string]bool)
	for _, rt := range meta.RoleTemplates {
		if rt.RoleKey == "admin" {
			adminTpl = rt
			continue
		}
		uname := strings.ReplaceAll(rt.UsernamePattern, "{tenant}", req.TenantName)
		if req.CompatMode == "oracle" {
			uname = strings.ToUpper(uname)
		}
		pDesc := rt.PasswordStrategy
		if rt.PasswordStrategy == "vault_preset" {
			stTag := "✓已存"
			if !presetSet[rt.PasswordPreset] {
				stTag = "未录入"
			}
			pDesc = fmt.Sprintf("预存固定密码:%s(%s)", rt.PasswordPreset, stTag)
		}
		opsOpts = append(opsOpts, tui.Option{
			ID:     rt.RoleKey,
			Label:  fmt.Sprintf("%-10s -> %s", rt.RoleKey, uname),
			Detail: fmt.Sprintf("%s | %s", pDesc, rt.DisplayName),
		})
		if rt.EnabledDefault {
			initSel[rt.RoleKey] = true
		}
	}

	// Choose admin password mode (supports Vault fixed preset or random or manual)
	var adminOpts []tui.Option
	if adminTpl.PasswordPreset != "" && presetSet[adminTpl.PasswordPreset] {
		adminOpts = append(adminOpts, tui.Option{
			ID:     "preset:" + adminTpl.PasswordPreset,
			Label:  fmt.Sprintf("使用预存固定管理员密码 (%s) [免手输]", adminTpl.PasswordPreset),
			Detail: "从 Vault 自动读取统一管理员密码",
		})
	}
	for _, p := range meta.Presets {
		if p.Name == adminTpl.PasswordPreset {
			continue
		}
		adminOpts = append(adminOpts, tui.Option{
			ID:     "preset:" + p.Name,
			Label:  fmt.Sprintf("使用预存密码: %s", p.Name),
			Detail: p.Description,
		})
	}
	adminOpts = append(adminOpts,
		tui.Option{ID: "random", Label: "自动生成 18 位强随机管理员密码", Detail: "一户一密，自动加密入 Vault"},
		tui.Option{ID: "prompt", Label: "手动输入管理员密码", Detail: "掩码输入，仅存 Vault"},
	)

	admSel, err := tui.SelectOne("[5/6] 租户管理员密码策略 (root / SYS)", "支持按类预存固定密码或强随机密码", adminOpts, false)
	if err != nil || admSel == nil {
		return false, err
	}
	switch {
	case strings.HasPrefix(admSel.ID, "preset:"):
		req.AdminPwdStrategy = "vault_preset"
		req.AdminPwdPreset = strings.TrimPrefix(admSel.ID, "preset:")
		req.AdminManualPwd = ""
	case admSel.ID == "prompt":
		p, cancelled, perr := askPassword("输入租户管理员密码", "按 Esc 返回")
		if perr != nil || cancelled {
			return false, perr
		}
		req.AdminPwdStrategy = "prompt"
		req.AdminPwdPreset = ""
		req.AdminManualPwd = p
	default:
		req.AdminPwdStrategy = "random"
		req.AdminPwdPreset = ""
		req.AdminManualPwd = ""
	}

	// Multi-select ops roles to create
	picked, cancelled, err := tui.SelectMulti("[5/6] 勾选本次同步创建的标准化运维账号", "默认勾选配置可在「角色模板管理」随时定制", opsOpts, initSel)
	if err != nil || cancelled {
		return false, err
	}
	pickedSet := make(map[string]bool, len(picked))
	for _, p := range picked {
		pickedSet[p.ID] = true
	}

	var overrides []protocol.ProvisionRoleOverride
	for _, rt := range meta.RoleTemplates {
		if rt.RoleKey == "admin" {
			continue
		}
		ov := protocol.ProvisionRoleOverride{
			RoleKey:          rt.RoleKey,
			Enabled:          pickedSet[rt.RoleKey],
			PasswordStrategy: rt.PasswordStrategy,
			PasswordPreset:   rt.PasswordPreset,
		}
		if ov.Enabled && ov.PasswordStrategy == "vault_preset" && !presetSet[ov.PasswordPreset] {
			fmt.Fprintf(os.Stderr, "[!] 角色 %s 绑定的预存密码 %q 尚未在 Vault 录入，自动切为强随机密码（也可在「预存密码管理」先录入）。\n", rt.RoleKey, ov.PasswordPreset)
			ov.PasswordStrategy = "random"
		}
		if ov.Enabled && ov.PasswordStrategy == "prompt" {
			p, cancelled, perr := askPassword(fmt.Sprintf("输入运维账号 (%s) 密码", rt.RoleKey), "按 Esc 返回")
			if perr != nil || cancelled {
				return false, perr
			}
			ov.ManualPassword = p
		}
		overrides = append(overrides, ov)
	}
	req.RoleOverrides = overrides
	return true, nil
}

func wizardStepBaseline(meta *protocol.ProvisionMetaResp, req *protocol.ProvisionReq) (bool, error) {
	is44 := store.IsVersionAtLeast44(meta.OBVersion)
	var opts []tui.Option
	for _, b := range meta.Baselines {
		if b.Scope != "tenant" || b.CompatMode != req.CompatMode {
			continue
		}
		tag := ""
		if strings.HasPrefix(meta.OBVersion, b.OBVersion) {
			if (!is44 && b.WorkloadType == "") || (is44 && b.WorkloadType == req.WorkloadType) {
				tag = "  [推荐匹配]"
			}
		}
		opts = append(opts, tui.Option{
			ID:     b.Name,
			Label:  b.Name + tag,
			Detail: fmt.Sprintf("OB %s | %s | %d项 | %s", b.OBVersion, formatBaselineModeWorkload(b.CompatMode, b.WorkloadType), len(b.Items), b.Description),
		})
	}
	opts = append(opts, tui.Option{ID: "", Label: "(暂不套用基线参数)", Detail: "仅建租户与账号，不下发参数与全局变量"})
	sub := "OB < 4.4 按 OB版本 × 兼容模式匹配"
	if is44 {
		sub = "OB >= 4.4 按 OB版本 × 兼容模式 × 场景(OLTP/HTAP/OLAP)匹配"
	}
	sel, err := tui.SelectOne("[6/6] 确认要套用的租户参数与全局变量基线", sub, opts, len(opts) > 6)
	if err != nil || sel == nil {
		return false, err
	}
	req.BaselineName = sel.ID
	return true, nil
}

func printProvisionDryRunCard(plan *protocol.ProvisionPlanResp) {
	fmt.Println("\n==================== Dry-Run 部署确认卡片 ====================")
	fmt.Printf("目标集群     : %s (OB %s)\n", plan.ClusterName, plan.OBVersion)
	fmt.Printf("租户 / 系统名 : %s / %s\n", plan.TenantName, plan.SystemAlias)
	fmt.Printf("模式 / 场景   : %s / %s\n", strings.ToUpper(plan.CompatMode), firstNonEmptyStr(strings.ToUpper(plan.WorkloadType), "-"))
	fmt.Printf("资源与拓扑   : Unit=%s (x%d) | Zones=%s | PrimaryZone=%s | 白名单=%s\n",
		plan.UnitSpecName, plan.UnitCount, strings.Join(plan.Zones, ","), plan.PrimaryZone, plan.Whitelist)
	if plan.OCPLoadType != "" {
		fmt.Printf("OCP loadType : %s\n", plan.OCPLoadType)
	}
	fmt.Printf("字符集 / 基线 : %s | 基线=%s (参数 %d 项, 变量 %d 项)\n",
		plan.Charset, plan.BaselineName, len(plan.TenantParams), len(plan.GlobalVars))
	if len(plan.BizDatabases) > 0 {
		fmt.Printf("业务库 (MySQL): %s\n", strings.Join(plan.BizDatabases, ", "))
	}

	fmt.Println("\n账号与授权矩阵 (密码均已脱敏):")
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  ROLE\tUSER (OB三段式)\tPWD_STRATEGY\tGRANTS")
	for _, a := range plan.Accounts {
		ps := a.PasswordStrategy
		if a.PasswordStrategy == "vault_preset" && a.PasswordPreset != "" {
			ps = "preset:" + a.PasswordPreset
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", a.RoleType, a.OBUserThreePart, ps, a.GrantSummary)
	}
	_ = w.Flush()
	fmt.Println("==============================================================")
}

func printProvisionExecSummary(ctx context.Context, cli *client.Client, resp *protocol.ProvisionExecResp, verbose bool) {
	job := resp.Job
	plan := job.Plan

	fmt.Println("\n[阶段 1/2] OCP 创建租户本体")
	if plan != nil {
		ltInfo := ""
		if plan.OCPLoadType != "" {
			ltInfo = ", loadType=" + plan.OCPLoadType
		}
		fmt.Printf("  ✓ OCP 任务 #%d 完成 (%s/%s, %s, PrimaryZone=%s%s, 耗时 %s)\n",
			job.OCPTaskID, job.ClusterName, job.TenantName, plan.UnitSpecName, plan.PrimaryZone, ltInfo, resp.OCPDuration)
	} else {
		fmt.Printf("  ✓ OCP 任务 #%d 完成 (%s/%s)\n", job.OCPTaskID, job.ClusterName, job.TenantName)
	}
	fmt.Println("  ✓ 租户元数据与管理员凭证已加密落库")

	// Summarize Phase 2 by category (clean non-spammy progress summary)
	fmt.Println("\n[阶段 2/2] 租户内标准化初始化")
	catTotal := make(map[string]int)
	catOK := make(map[string]int)
	catNames := make(map[string][]string)
	var failedSteps []protocol.ProvisionStepStatus

	for _, st := range job.Steps {
		if st.Category == "ocp" {
			continue
		}
		catTotal[st.Category]++
		if st.Status == "success" || st.Status == "skipped" {
			catOK[st.Category]++
			catNames[st.Category] = append(catNames[st.Category], st.Target)
		} else if st.Status == "failed" {
			failedSteps = append(failedSteps, st)
		}
	}

	if catTotal["route"] > 0 {
		fmt.Printf("  ✓ 路由探活就绪 (%d/%d)\n", catOK["route"], catTotal["route"])
	}
	if catTotal["database"] > 0 {
		fmt.Printf("  ✓ 业务库创建 (%d/%d): %s\n", catOK["database"], catTotal["database"], strings.Join(catNames["database"], ", "))
	}
	if catTotal["biz_user"] > 0 {
		fmt.Printf("  ✓ 业务账号创建与授权 (%d/%d): %s (均含全租户只读)\n", catOK["biz_user"], catTotal["biz_user"], strings.Join(catNames["biz_user"], ", "))
	}
	if catTotal["ops_user"] > 0 {
		fmt.Printf("  ✓ 运维账号创建与授权 (%d/%d): %s\n", catOK["ops_user"], catTotal["ops_user"], strings.Join(catNames["ops_user"], ", "))
	}
	if catTotal["tenant_param"] > 0 || catTotal["global_var"] > 0 {
		bName := ""
		if plan != nil && plan.BaselineName != "" {
			bName = " [" + plan.BaselineName + "]"
		}
		fmt.Printf("  ✓ 基线参数下发 (%d/%d) · 全局变量下发 (%d/%d)%s\n",
			catOK["tenant_param"], catTotal["tenant_param"], catOK["global_var"], catTotal["global_var"], bName)
	}

	if verbose && plan != nil && len(plan.DryRunSQLPreview) > 0 {
		fmt.Println("\n[Verbose 脱敏执行语句清单]")
		for _, sqlLine := range plan.DryRunSQLPreview {
			fmt.Println("  " + sqlLine)
		}
	}

	if len(failedSteps) > 0 {
		fmt.Println("\n[!] 以下步骤失败（可执行断点续跑）:")
		for _, fs := range failedSteps {
			fmt.Printf("  ✗ [%s] %s: %s\n", fs.Category, fs.Target, fs.Detail)
		}
		printCLITip("obx tenant resume " + job.ID)
	}

	if resp.Handoff != nil {
		if resp.Handoff.SecurityTextRedacted {
			if resp.Handoff.DevText != "" {
				fmt.Println()
				fmt.Println(resp.Handoff.DevText)
			}
			promptConfirmProvisionSecurityHandoff(ctx, cli, resp)
		} else {
			fmt.Println()
			fmt.Println(resp.Handoff.SecurityText)
			fmt.Println()
			fmt.Println(resp.Handoff.DevText)
		}
	}
	fmt.Printf("\n任务编号: %s | 状态: %s\n", job.ID, job.Stage)
}

func runProvisionResumeMenu(ctx context.Context, cli *client.Client) error {
	jobs, err := cli.ListProvisionJobs(ctx, 30)
	if err != nil {
		return err
	}
	var opts []tui.Option
	for _, j := range jobs {
		if !j.CanResume {
			continue
		}
		opts = append(opts, tui.Option{
			ID:     j.ID,
			Label:  fmt.Sprintf("%s/%s (%s) [%s]", j.ClusterName, j.TenantName, j.CompatMode, j.Stage),
			Detail: fmt.Sprintf("Job=%s | 创建于 %s | %s", j.ID, j.CreatedAt.Format("01-02 15:04"), j.ErrorMessage),
		})
	}
	if len(opts) == 0 {
		fmt.Println("当前没有满足条件的可续跑部署任务（阶段 1 失败、超过 8 小时或已关单任务请在历史部署记录查看）。")
		pauseBeforeMenu()
		return nil
	}
	sel, err := tui.SelectOne("选择要断点续跑的部署任务", "将先探测远端 OB 现状防误续跑，再重放未完成步骤（Esc 返回）", opts, false)
	if err != nil || sel == nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "正在续跑任务 %s...\n", sel.ID)
	resp, err := callWithVaultGuard(ctx, "断点续跑部署任务 "+sel.ID, func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
		return cli.ResumeProvisionJob(gctx, sel.ID)
	})
	if err != nil {
		return err
	}
	printProvisionExecSummary(ctx, cli, resp, false)
	printCLITip("obx tenant resume " + sel.ID)
	pauseBeforeMenu()
	return nil
}

func runProvisionJobsHistoryMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	jobs, err := cli.ListProvisionJobs(ctx, 30)
	if err != nil {
		return err
	}
	if len(jobs) == 0 {
		fmt.Println("暂无租户标准化部署记录。")
		pauseBeforeMenu()
		return nil
	}
	var opts []tui.Option
	for _, j := range jobs {
		opts = append(opts, tui.Option{
			ID: j.ID,
			Columns: []string{
				j.ID,
				j.ClusterName + "/" + j.TenantName,
				j.SystemAlias,
				j.CompatMode + "/" + firstNonEmptyStr(strings.ToUpper(j.WorkloadType), "-"),
				j.Stage,
				j.CreatedAt.Format("01-02 15:04"),
			},
			SearchText: j.ID + " " + j.ClusterName + " " + j.TenantName + " " + j.SystemAlias + " " + j.Stage,
		})
	}
	sel, err := tui.SelectTable("历史标准化部署记录", "选择一条任务查看详情、重打双交付单、断点续跑或标记关单（Esc 返回）", []string{"任务ID", "集群/租户", "系统名", "模式/场景", "状态", "时间"}, opts, true)
	if err != nil || sel == nil {
		return err
	}

	var selectedJob *protocol.ProvisionJobInfo
	for i := range jobs {
		if jobs[i].ID == sel.ID {
			selectedJob = &jobs[i]
			break
		}
	}
	if selectedJob == nil {
		return nil
	}

	ocpDone := false
	for _, st := range selectedJob.Steps {
		if st.StepKey == "ocp:create" && (st.Status == "success" || st.Status == "skipped") {
			ocpDone = true
			break
		}
	}

	var actOpts []tui.Option
	if ocpDone {
		actOpts = append(actOpts, tui.Option{
			ID:     "handoff",
			Label:  "打印安全部门 & 研发人员双交付单",
			Detail: "纯文本可复制（安全单仅含业务用户；研发单不含业务密码）",
		})
	}
	if selectedJob.CanResume {
		actOpts = append(actOpts, tui.Option{
			ID:     "resume",
			Label:  "断点续跑该任务",
			Detail: "先执行远端 OB 现状预检，确认未外部接管后再续跑剩余步骤",
		})
	}
	if selectedJob.Stage != "completed" && selectedJob.Stage != "abandoned" {
		actOpts = append(actOpts, tui.Option{
			ID:     "close",
			Label:  "标记已人工接管 / 作废（永久禁止续跑）",
			Detail: "外部已手工补齐或不再需要该任务时锁定关闭，不影响本地租户台账",
		})
	}
	if len(actOpts) == 0 {
		msg := fmt.Sprintf("任务 %s 当前状态: %s", selectedJob.ID, selectedJob.Stage)
		if selectedJob.ResumeBlockReason != "" {
			msg += "（" + selectedJob.ResumeBlockReason + "）"
		}
		fmt.Println(msg)
		pauseBeforeMenu()
		return nil
	}

	sub := fmt.Sprintf("状态: %s | OCP任务: #%d", selectedJob.Stage, selectedJob.OCPTaskID)
	if selectedJob.ResumeBlockReason != "" {
		sub += " | " + selectedJob.ResumeBlockReason
	}
	act, err := tui.SelectOne("任务操作 — "+sel.ID, sub, actOpts, false)
	if err != nil || act == nil {
		return err
	}
	switch act.ID {
	case "handoff":
		ho, err := callWithVaultGuard(ctx, "重打任务 "+sel.ID+" 双交付单", func(gctx context.Context) (*protocol.ProvisionHandoffResp, error) {
			pass, _ := client.VaultPassphraseFromContext(gctx)
			return cli.RenderProvisionHandoff(gctx, sel.ID, protocol.ProvisionHandoffReq{
				VaultPassphrase: pass,
				IncludeROPass:   true,
			})
		})
		if err != nil {
			if errors.Is(err, tui.ErrCancelled) {
				return nil
			}
			return err
		}
		fmt.Println()
		fmt.Println(ho.SecurityText)
		fmt.Println()
		fmt.Println(ho.DevText)
		pauseBeforeMenu()
	case "resume":
		resp, err := callWithVaultGuard(ctx, "断点续跑部署任务 "+sel.ID, func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
			return cli.ResumeProvisionJob(gctx, sel.ID)
		})
		if err != nil {
			return err
		}
		printProvisionExecSummary(ctx, cli, resp, false)
		pauseBeforeMenu()
	case "close":
		reason, cancelled, rerr := askInput("输入关闭/作废原因（可选）", "例如：已由 DBA 手工补齐，按 Esc 取消", "可回车留空", "", nil)
		if rerr != nil || cancelled {
			return rerr
		}
		yes, cancelled, cerr := askConfirm("确认永久关闭该部署任务?", "标记为已人工接管/作废后不可再续跑，本地已纳管租户台账不受影响", false)
		if cerr != nil || cancelled || !yes {
			return cerr
		}
		info, err := cli.CloseProvisionJob(ctx, sel.ID, reason)
		if err != nil {
			return err
		}
		fmt.Printf("✓ 任务 %s 已标记关闭（当前状态: %s）\n", info.ID, info.Stage)
		printCLITip("obx tenant close-job " + sel.ID)
		pauseBeforeMenu()
	}
	return nil
}

// --- Database-backed Role Template Manager ---

func runRoleTemplateManagerMenu(ctx context.Context, cli *client.Client) error {
	for {
		roles, err := cli.ListRoleTemplates(ctx)
		if err != nil {
			return err
		}
		presets, _ := cli.ListPresets(ctx)
		presetNames := make(map[string]bool)
		for _, p := range presets {
			presetNames[p.Name] = true
		}

		var opts []tui.Option
		for _, r := range roles {
			en := "默认启用"
			if !r.EnabledDefault {
				en = "按需勾选"
			}
			ps := r.PasswordStrategy
			if r.PasswordStrategy == "vault_preset" {
				st := "✓"
				if !presetNames[r.PasswordPreset] {
					st = "未设"
				}
				ps = fmt.Sprintf("preset:%s(%s)", r.PasswordPreset, st)
			}
			opts = append(opts, tui.Option{
				ID:      r.RoleKey,
				Label:   r.RoleKey,
				Columns: []string{r.RoleKey, r.DisplayName, r.UsernamePattern, ps, en},
			})
		}
		sel, err := tui.SelectTable("数据库化角色模板管理 (obx template roles)", "选择角色修改命名规则、默认勾选或绑定按类预存固定密码（Esc 返回）",
			[]string{"角色键", "显示名", "用户名规则", "密码策略", "默认状态"}, opts, false)
		if err != nil || sel == nil {
			return err
		}

		var cur protocol.RoleTemplateInfo
		for _, r := range roles {
			if r.RoleKey == sel.ID {
				cur = r
				break
			}
		}

		act, err := tui.SelectOne("编辑角色模板 — "+cur.RoleKey, cur.Description, []tui.Option{
			{ID: "pattern", Label: "修改用户名规则", Detail: fmt.Sprintf("当前: %s (可写固定名如 ro_user 或占位符 ro_{tenant})", cur.UsernamePattern)},
			{ID: "password", Label: "修改密码策略 / 绑定按类预存密码", Detail: fmt.Sprintf("当前: %s (%s)", cur.PasswordStrategy, cur.PasswordPreset)},
			{ID: "toggle", Label: "切换建租户默认勾选状态", Detail: fmt.Sprintf("当前默认启用: %v", cur.EnabledDefault)},
		}, false)
		if err != nil || act == nil {
			continue
		}

		switch act.ID {
		case "pattern":
			if cur.RoleKey == "admin" {
				fmt.Println("提示: admin 用户名固定由兼容模式决定 (MySQL=root / Oracle=SYS)。")
				pauseBeforeMenu()
				continue
			}
			pat, cancelled, err := askInput("输入新用户名规则", "固定名（如 ro_user）或含 {tenant} 占位符（如 ro_{tenant}）", "例如: ro_{tenant}", cur.UsernamePattern, validateNonEmpty("用户名规则"))
			if err != nil {
				return err
			}
			if cancelled {
				continue
			}
			cur.UsernamePattern = pat
		case "password":
			var pOpts []tui.Option
			for _, p := range presets {
				pOpts = append(pOpts, tui.Option{ID: "preset:" + p.Name, Label: "绑定预存固定密码: " + p.Name, Detail: p.Description})
			}
			pOpts = append(pOpts,
				tui.Option{ID: "new_preset", Label: "[+ 新建并绑定预存固定密码]", Detail: "立即加密存入 Vault 并绑定到该角色"},
				tui.Option{ID: "random", Label: "自动生成强随机密码 (random)", Detail: "一户一密"},
				tui.Option{ID: "prompt", Label: "建租户时手动输入 (prompt)", Detail: "每次掩码输入"},
			)
			ps, err := tui.SelectOne("选择角色 "+cur.RoleKey+" 的密码策略", "", pOpts, false)
			if err != nil || ps == nil {
				continue
			}
			switch {
			case ps.ID == "new_preset":
				pname, cancelled, perr := askInput("输入预存密码名称", "用于角色模板引用的唯一标识", "例如: monitor_default", cur.RoleKey+"_default", validateNonEmpty("预存密码名称"))
				if perr != nil || cancelled {
					continue
				}
				pdesc, cancelled, derr := askInput("输入说明", "可选描述", "例如: 统一固定密码", cur.DisplayName+"统一固定密码", nil)
				if derr != nil || cancelled {
					continue
				}
				pwd, cancelled, werr := askPassword("输入预存密码", "必填；按 Esc 取消")
				if werr != nil || cancelled || pwd == "" {
					continue
				}
				if err := execWithVaultGuard(ctx, "保存预设密码 "+pname, func(gctx context.Context) error {
					return cli.SetPreset(gctx, protocol.SecretPresetReq{Name: pname, Description: pdesc, Password: pwd})
				}); err != nil {
					fmt.Fprintf(os.Stderr, "保存预存密码失败: %v\n", err)
					pauseBeforeMenu()
					continue
				}
				pwd = ""
				cur.PasswordStrategy = "vault_preset"
				cur.PasswordPreset = pname
			case strings.HasPrefix(ps.ID, "preset:"):
				cur.PasswordStrategy = "vault_preset"
				cur.PasswordPreset = strings.TrimPrefix(ps.ID, "preset:")
			default:
				cur.PasswordStrategy = ps.ID
			}
		case "toggle":
			cur.EnabledDefault = !cur.EnabledDefault
		}

		if err := cli.SaveRoleTemplate(ctx, cur); err != nil {
			fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
		} else {
			fmt.Printf("✓ 角色模板 %s 已更新并持久化到元库\n", cur.RoleKey)
		}
		pauseBeforeMenu()
	}
}

// --- Database-backed Baseline Manager (Cluster & Tenant) ---

func runBaselineManagerMenu(ctx context.Context, cli *client.Client) error {
	for {
		list, err := cli.ListBaselines(ctx, "", "", "", "")
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{ID: "action:diff_tenant", Label: "[▶ 单租户基线漂移巡检与受控修复]", Detail: "只读对比 + 复选框多选修复 + 导出修复/回滚 SQL 与 Excel 报告", IsAction: true},
			{ID: "action:diff_cluster", Label: "[▶ 集群级参数漂移巡检与受控修复]", Detail: "通过 sys 租户核对集群参数基线（含静态/只读参数护栏）", IsAction: true},
			{ID: "action:diff_batch", Label: "[▶ 整集群 / 全量租户批量巡检与导出报告]", Detail: "并发巡检汇总表 + 一键导出多 Sheet Excel + 钻取单目标修复", IsAction: true},
			{ID: "action:new", Label: "[+ 新建集群或租户基线模板]", Detail: "按 OB版本 / 作用域(cluster|tenant) / 模式 / 场景(4.4+) 创建", IsAction: true},
			{ID: "action:import_table", Label: "[↓ 从 Excel/CSV 规范表批量导入基线]", Detail: "支持 .xlsx / .csv 多基线总表；原子校验 + 增量合并/整套替换 + 预览确认", IsAction: true},
			{ID: "action:export_table", Label: "[↑ 导出全部基线为 Excel/CSV 规范表]", Detail: "支持 .xlsx / .csv，用于评审或跨跳板机迁移", IsAction: true},
			{ID: "action:gen_template", Label: "[+ 生成 Excel/CSV 多基线空模板]", Detail: "生成标准 9 列模板及填写示例", IsAction: true},
		}
		for _, b := range list {
			modeWL := formatBaselineModeWorkload(b.CompatMode, b.WorkloadType)
			opts = append(opts, tui.Option{
				ID:    "bp:" + b.Name,
				Label: b.Name,
				Columns: []string{
					b.Name,
					b.Scope,
					"OB " + b.OBVersion,
					modeWL,
					firstNonEmptyStr(b.OCPLoadType, "-"),
					fmt.Sprintf("%d 项", len(b.Items)),
				},
				SearchText: b.Name + " " + b.Scope + " " + b.OBVersion + " " + modeWL,
			})
		}
		sel, err := tui.SelectTable("参数与变量基线管理 (obx baseline)", "集群按版本、租户 <4.4 按模式、>=4.4 按 OLTP/HTAP/OLAP 维护；支持 Excel/CSV 与 SQL/k=v 批量导入（Esc 返回）",
			[]string{"基线名", "作用域", "OB版本", "模式/场景", "loadType", "条目数"}, opts, true)
		if err != nil || sel == nil {
			return err
		}

		switch {
		case sel.ID == "action:diff_tenant":
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			tenants, err := cli.ListTenants(ctx)
			if err != nil {
				return err
			}
			t, err := tui.PickTenantInteractive("选择要巡检的 OceanBase 租户", tenants, "")
			if err != nil || t == nil {
				continue
			}
			if err := runSingleBaselineDiffFlow(ctx, cli, prof, "tenant", t.ClusterName, t.TenantName, ""); err != nil {
				fmt.Fprintf(os.Stderr, "巡检失败: %v\n", err)
				pauseBeforeMenu()
			}

		case sel.ID == "action:diff_cluster":
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			clusters, err := cli.ListClusters(ctx)
			if err != nil {
				return err
			}
			var cOpts []tui.Option
			for _, cl := range clusters {
				cOpts = append(cOpts, tui.Option{ID: cl.ClusterName, Label: cl.ClusterName, Detail: fmt.Sprintf("OB %s · %s:%d", cl.OBVersion, cl.OBProxyHost, cl.OBProxyPort)})
			}
			cSel, err := tui.SelectOne("选择要巡检集群级参数的集群", "", cOpts, true)
			if err != nil || cSel == nil {
				continue
			}
			if err := runSingleBaselineDiffFlow(ctx, cli, prof, "cluster", cSel.ID, "", ""); err != nil {
				fmt.Fprintf(os.Stderr, "集群巡检失败: %v\n", err)
				pauseBeforeMenu()
			}

		case sel.ID == "action:diff_batch":
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			clusters, _ := cli.ListClusters(ctx)
			cOpts := []tui.Option{{ID: "__all__", Label: "全部已纳管集群与租户（含集群级参数）"}}
			for _, cl := range clusters {
				cOpts = append(cOpts, tui.Option{ID: cl.ClusterName, Label: "仅集群: " + cl.ClusterName, Detail: fmt.Sprintf("OB %s · %d 个租户", cl.OBVersion, cl.TenantCount)})
			}
			cSel, err := tui.SelectOne("选择批量基线巡检范围", "", cOpts, true)
			if err != nil || cSel == nil {
				continue
			}
			cFilter := cSel.ID
			if cFilter == "__all__" {
				cFilter = ""
			}
			if err := runBatchBaselineDiffFlow(ctx, cli, prof, cFilter, true); err != nil {
				fmt.Fprintf(os.Stderr, "批量巡检失败: %v\n", err)
				pauseBeforeMenu()
			}

		case sel.ID == "action:new":
			created, err := interactiveCreateBaselinePanel(ctx, cli)
			if err != nil {
				fmt.Fprintf(os.Stderr, "创建失败: %v\n", err)
				pauseBeforeMenu()
			} else if created {
				pauseBeforeMenu()
			}

		case sel.ID == "action:import_table":
			if err := runInteractiveBatchTableImport(ctx, cli, nil); err != nil {
				fmt.Fprintf(os.Stderr, "导入失败:\n%v\n", err)
				pauseBeforeMenu()
			}

		case sel.ID == "action:export_table":
			outPath, cancelled, oerr := askInput("输入导出文件路径 (.xlsx / .csv)", "导出全部基线为 9 列标准规范表", "例如: obx_baselines.xlsx", "obx_baselines.xlsx", validateNonEmpty("导出文件路径"))
			if oerr != nil || cancelled {
				continue
			}
			if err := provision.ExportBaselinesTable(outPath, list); err != nil {
				fmt.Fprintf(os.Stderr, "导出失败: %v\n", err)
			} else {
				fmt.Printf("✓ 已导出 %d 套基线至 %s\n", len(list), outPath)
			}
			pauseBeforeMenu()

		case sel.ID == "action:gen_template":
			outPath, cancelled, oerr := askInput("输入空模板保存路径 (.xlsx / .csv)", "生成 9 列多基线标准空模板（含示例与填写说明）", "例如: obx_baseline_template.xlsx", "obx_baseline_template.xlsx", validateNonEmpty("模板文件路径"))
			if oerr != nil || cancelled {
				continue
			}
			if err := provision.WriteBaselineTemplate(outPath, "multi", ""); err != nil {
				fmt.Fprintf(os.Stderr, "生成模板失败: %v\n", err)
			} else {
				fmt.Printf("✓ 已生成多基线空模板: %s\n", outPath)
			}
			pauseBeforeMenu()

		case strings.HasPrefix(sel.ID, "bp:"):
			bname := strings.TrimPrefix(sel.ID, "bp:")
			if err := runBaselineDetailMenu(ctx, cli, bname); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

func interactiveCreateBaselinePanel(ctx context.Context, cli *client.Client) (bool, error) {
	scopeSel, err := tui.SelectOne("新建基线模板 — 选择作用域", "选择是租户级还是集群级参数基线（Esc 返回）", []tui.Option{
		{ID: "tenant", Label: "租户参数与全局变量基线 (tenant)", Detail: "OB < 4.4 按 版本×模式；OB >= 4.4 按 版本×模式×(OLTP/HTAP/OLAP)"},
		{ID: "cluster", Label: "集群参数基线 (cluster)", Detail: "按 OB版本 维护集群级参数，用于集群漂移巡检与对齐修复"},
	}, false)
	if err != nil || scopeSel == nil {
		return false, err
	}
	bp := protocol.BaselineProfileInfo{
		Scope:     scopeSel.ID,
		OBVersion: "4.3",
	}
	if bp.Scope == "tenant" {
		bp.CompatMode = "mysql"
		bp.OCPLoadType = "EXPRESS_OLTP"
	}
	suggestName := func() string {
		if bp.Scope == "cluster" {
			return fmt.Sprintf("ob%s-cluster-custom", bp.OBVersion)
		}
		if store.IsVersionAtLeast44(bp.OBVersion) && bp.WorkloadType != "" {
			return fmt.Sprintf("ob%s-%s-%s-custom", bp.OBVersion, bp.CompatMode, bp.WorkloadType)
		}
		return fmt.Sprintf("ob%s-%s-custom", bp.OBVersion, bp.CompatMode)
	}
	nameCustom := false
	bp.Name = suggestName()
	notice := ""

	for {
		is44 := store.IsVersionAtLeast44(bp.OBVersion)
		var opts []tui.Option
		opts = append(opts, tui.Option{ID: "ob_ver", Label: "适用 OB 版本: " + bp.OBVersion, Detail: "如 4.2 / 4.3 / 4.4"})
		if bp.Scope == "tenant" {
			opts = append(opts, tui.Option{ID: "mode", Label: "兼容模式: " + bp.CompatMode, Detail: "mysql 或 oracle"})
			if is44 {
				if bp.WorkloadType == "" {
					bp.WorkloadType = "oltp"
					bp.OCPLoadType = store.DefaultOCPLoadType(bp.OBVersion, bp.WorkloadType)
				}
				opts = append(opts, tui.Option{ID: "wl", Label: "负载场景 (OB >= 4.4): " + strings.ToUpper(bp.WorkloadType), Detail: "OLTP / HTAP / OLAP"})
			} else {
				bp.WorkloadType = ""
			}
			if provision.SupportsLoadType(bp.OBVersion) {
				opts = append(opts, tui.Option{
					ID:     "load_type",
					Label:  "OCP loadType (OB >= 4.3): " + firstNonEmptyStr(bp.OCPLoadType, "(不设置)"),
					Detail: "EXPRESS_OLTP / COMPLEX_OLTP / OLAP / HTAP",
				})
			}
		}
		opts = append(opts,
			tui.Option{ID: "name", Label: "基线唯一名称: " + firstNonEmptyStr(bp.Name, "<必填>"), Detail: "支持自动生成或自定义"},
			tui.Option{ID: "desc", Label: "说明: " + firstNonEmptyStr(bp.Description, "(可选)"), Detail: "补充基线适用业务或规范来源"},
			tui.Option{ID: "save", Label: "[✓ 确认创建基线]", Detail: "创建后可在列表进入单条维护或批量导入参数", IsAction: true},
		)

		sub := fmt.Sprintf("作用域: %s（点选字段修改，Esc 放弃返回）", bp.Scope)
		if notice != "" {
			sub = "[!] " + notice + "\n" + sub
		}
		sel, err := tui.SelectOne("新建参数与变量基线", sub, opts, false)
		if err != nil || sel == nil {
			return false, err
		}
		notice = ""
		switch sel.ID {
		case "ob_ver":
			v, cancelled, err := askInput("输入适用 OB 版本", "如 4.2 / 4.3 / 4.4", "例如: 4.3", bp.OBVersion, validateNonEmpty("适用 OB 版本"))
			if err != nil {
				return false, err
			}
			if !cancelled {
				bp.OBVersion = v
				if bp.Scope == "tenant" {
					if store.IsVersionAtLeast44(bp.OBVersion) {
						if bp.WorkloadType == "" {
							bp.WorkloadType = "oltp"
						}
					} else {
						bp.WorkloadType = ""
					}
					bp.OCPLoadType = store.DefaultOCPLoadType(bp.OBVersion, bp.WorkloadType)
				}
				if !nameCustom {
					bp.Name = suggestName()
				}
			}
		case "mode":
			mSel, err := tui.SelectOne("选择兼容模式", "", []tui.Option{{ID: "mysql", Label: "mysql"}, {ID: "oracle", Label: "oracle"}}, false)
			if err != nil {
				return false, err
			}
			if mSel != nil {
				bp.CompatMode = mSel.ID
				if !nameCustom {
					bp.Name = suggestName()
				}
			}
		case "wl":
			wSel, err := tui.SelectOne("选择负载场景 (OB >= 4.4)", "", []tui.Option{
				{ID: "oltp", Label: "OLTP (交易型)"},
				{ID: "htap", Label: "HTAP (混合型)"},
				{ID: "olap", Label: "OLAP (分析型)"},
			}, false)
			if err != nil {
				return false, err
			}
			if wSel != nil {
				bp.WorkloadType = wSel.ID
				bp.OCPLoadType = store.DefaultOCPLoadType(bp.OBVersion, bp.WorkloadType)
				if !nameCustom {
					bp.Name = suggestName()
				}
			}
		case "load_type":
			ltSel, err := tui.SelectOne("选择默认 OCP loadType (OB >= 4.3)", "", []tui.Option{
				{ID: "EXPRESS_OLTP", Label: "EXPRESS_OLTP", Detail: "高吞吐核心交易型"},
				{ID: "COMPLEX_OLTP", Label: "COMPLEX_OLTP", Detail: "复杂事务 / 联表交易型"},
				{ID: "OLAP", Label: "OLAP", Detail: "纯分析 / 数仓型"},
				{ID: "HTAP", Label: "HTAP", Detail: "混合交易与分析型"},
				{ID: "", Label: "(不设置)", Detail: "留空清除 loadType 映射"},
			}, false)
			if err != nil {
				return false, err
			}
			if ltSel != nil {
				bp.OCPLoadType = ltSel.ID
			}
		case "name":
			v, cancelled, err := askInput("输入基线唯一名称", "", "例如: ob4.3-mysql-custom", bp.Name, validateNonEmpty("基线名称"))
			if err != nil {
				return false, err
			}
			if !cancelled {
				bp.Name = v
				nameCustom = true
			}
		case "desc":
			v, cancelled, err := askInput("输入基线说明", "可选，直接回车跳过", "例如: 核心交易标准规范", bp.Description, nil)
			if err != nil {
				return false, err
			}
			if !cancelled {
				bp.Description = v
			}
		case "save":
			if strings.TrimSpace(bp.Name) == "" {
				notice = "基线唯一名称不能为空"
				continue
			}
			if bp.Scope != "tenant" || !provision.SupportsLoadType(bp.OBVersion) {
				bp.OCPLoadType = ""
			}
			if _, err := cli.SaveBaseline(ctx, bp); err != nil {
				return false, err
			}
			fmt.Printf("✓ 基线 %s 已创建，请在列表中进入添加或批量导入参数。\n", bp.Name)
			return true, nil
		}
	}
}

func runBaselineDetailMenu(ctx context.Context, cli *client.Client, name string) error {
	for {
		bp, err := cli.GetBaseline(ctx, name)
		if err != nil || bp == nil {
			return err
		}
		fmt.Printf("\n基线: %s | 作用域: %s | OB %s | 模式/场景: %s | loadType=%s\n",
			bp.Name, bp.Scope, bp.OBVersion, formatBaselineModeWorkload(bp.CompatMode, bp.WorkloadType), firstNonEmptyStr(bp.OCPLoadType, "-"))
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "  KIND\tPARAM_NAME\tVALUE\tCOMMENT")
		for _, it := range bp.Items {
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", it.ItemKind, it.ParamName, it.ParamValue, it.Comment)
		}
		_ = w.Flush()

		act, err := tui.SelectOne("基线操作 — "+bp.Name, "", []tui.Option{
			{ID: "add_item", Label: "新增 / 更新单条参数或变量"},
			{ID: "import_table", Label: "批量导入：从 Excel/CSV 明细表 (.xlsx/.csv)", Detail: "4 列明细表，支持增量合并 / 整套替换与预览确认"},
			{ID: "import_text", Label: "批量导入：从 SQL / key=value 文本（文件或直接粘贴）", Detail: "支持 ALTER SYSTEM SET / SET GLOBAL / key=value 混合解析"},
			{ID: "gen_template", Label: "生成当前基线的 Excel/CSV 明细空模板", Detail: "生成 4 列明细表空模板及填写示例"},
			{ID: "del_item", Label: "删除某个参数或变量条目"},
			{ID: "set_lt", Label: "修改默认 OCP loadType 映射 (OB >= 4.3)"},
			{ID: "delete", Label: "删除整套基线"},
		}, false)
		if err != nil || act == nil {
			return nil
		}

		switch act.ID {
		case "add_item":
			kind := "cluster_param"
			if bp.Scope == "tenant" {
				kSel, _ := tui.SelectOne("条目类型", "", []tui.Option{
					{ID: "tenant_param", Label: "租户参数 (ALTER SYSTEM SET)"},
					{ID: "global_var", Label: "全局变量 (SET GLOBAL)"},
				}, false)
				if kSel == nil {
					continue
				}
				kind = kSel.ID
			}
			pn, cancelled, perr := askInput("输入参数/变量名", "例如: ob_query_timeout", "必填，Esc 取消", "", validateNonEmpty("参数/变量名"))
			if perr != nil || cancelled {
				continue
			}
			pv, cancelled, verr := askInput("输入目标值", fmt.Sprintf("参数 %s 的目标设定值", pn), "目标值", "", validateNonEmpty("目标值"))
			if verr != nil || cancelled {
				continue
			}
			cm, cancelled, cerr := askInput("输入备注说明", "可选，直接回车跳过", "备注说明", "", nil)
			if cerr != nil || cancelled {
				continue
			}
			replaced := false
			for i := range bp.Items {
				if bp.Items[i].ItemKind == kind && bp.Items[i].ParamName == pn {
					bp.Items[i].ParamValue = pv
					bp.Items[i].Comment = cm
					replaced = true
					break
				}
			}
			if !replaced {
				bp.Items = append(bp.Items, protocol.BaselineItemInfo{ItemKind: kind, ParamName: pn, ParamValue: pv, Comment: cm})
			}
			if _, err := cli.SaveBaseline(ctx, *bp); err != nil {
				return err
			}
			fmt.Printf("✓ 已保存 %s = %s\n", pn, pv)

		case "import_table":
			if err := runInteractiveBatchTableImport(ctx, cli, bp); err != nil {
				fmt.Fprintf(os.Stderr, "导入失败:\n%v\n", err)
				pauseBeforeMenu()
			}

		case "import_text":
			if err := runInteractiveTextImport(ctx, cli, bp); err != nil {
				fmt.Fprintf(os.Stderr, "导入失败:\n%v\n", err)
				pauseBeforeMenu()
			}

		case "gen_template":
			defName := fmt.Sprintf("%s_items_template.xlsx", bp.Name)
			outPath, cancelled, oerr := askInput("输入明细模板保存路径 (.xlsx / .csv)", "生成 4 列单基线明细空模板", defName, defName, validateNonEmpty("模板路径"))
			if oerr != nil || cancelled {
				continue
			}
			if err := provision.WriteBaselineTemplate(outPath, "single", bp.Scope); err != nil {
				fmt.Fprintf(os.Stderr, "生成模板失败: %v\n", err)
			} else {
				fmt.Printf("✓ 已生成单基线明细模板: %s\n", outPath)
			}
			pauseBeforeMenu()

		case "del_item":
			if len(bp.Items) == 0 {
				continue
			}
			var iOpts []tui.Option
			for i, it := range bp.Items {
				iOpts = append(iOpts, tui.Option{ID: fmt.Sprintf("%d", i), Label: fmt.Sprintf("[%s] %s = %s", it.ItemKind, it.ParamName, it.ParamValue)})
			}
			dSel, _ := tui.SelectOne("选择要删除的条目", "", iOpts, false)
			if dSel == nil {
				continue
			}
			var next []protocol.BaselineItemInfo
			for i, it := range bp.Items {
				if fmt.Sprintf("%d", i) != dSel.ID {
					next = append(next, it)
				}
			}
			bp.Items = next
			if _, err := cli.SaveBaseline(ctx, *bp); err != nil {
				return err
			}
			fmt.Println("✓ 条目已删除")

		case "set_lt":
			if bp.Scope != "tenant" || !provision.SupportsLoadType(bp.OBVersion) {
				fmt.Println("提示: 仅 OB >= 4.3 租户基线支持默认 OCP loadType 映射。")
				pauseBeforeMenu()
				continue
			}
			ltSel, lerr := tui.SelectOne("选择默认 OCP loadType 映射 (OB >= 4.3)", fmt.Sprintf("当前值: %s（Esc 返回）", firstNonEmptyStr(bp.OCPLoadType, "(未设置)")), []tui.Option{
				{ID: "EXPRESS_OLTP", Label: "EXPRESS_OLTP", Detail: "高吞吐核心交易型"},
				{ID: "COMPLEX_OLTP", Label: "COMPLEX_OLTP", Detail: "复杂事务 / 联表交易型"},
				{ID: "OLAP", Label: "OLAP", Detail: "纯分析 / 数仓型"},
				{ID: "HTAP", Label: "HTAP", Detail: "混合交易与分析型"},
				{ID: "", Label: "(清空不设置)", Detail: "清除 loadType 映射"},
			}, false)
			if lerr != nil || ltSel == nil {
				continue
			}
			bp.OCPLoadType = ltSel.ID
			if _, err := cli.SaveBaseline(ctx, *bp); err != nil {
				return err
			}
			fmt.Println("✓ 已更新 loadType 映射")

		case "delete":
			if confirmTypedName(fmt.Sprintf("即将删除基线模板 %q。", bp.Name), bp.Name) {
				if err := cli.DeleteBaseline(ctx, bp.Name); err != nil {
					return err
				}
				fmt.Printf("✓ 基线 %s 已删除\n", bp.Name)
				return nil
			}
		}
	}
}

func runInteractiveBatchTableImport(ctx context.Context, cli *client.Client, target *protocol.BaselineProfileInfo) error {
	title := "输入 Excel/CSV 多基线总表路径 (.xlsx / .csv)"
	sub := "需包含 9 列总表表头；解析时将执行全量原子校验"
	defPath := "obx_baselines.xlsx"
	if target != nil {
		title = fmt.Sprintf("输入导入至 %s 的明细表路径 (.xlsx / .csv)", target.Name)
		sub = "需包含 4 列明细表头 (item_kind, param_name, param_value, comment)"
		defPath = fmt.Sprintf("%s_items.xlsx", target.Name)
	}
	inPath, cancelled, err := askInput(title, sub, defPath, "", validateNonEmpty("导入文件路径"))
	if err != nil || cancelled {
		return err
	}
	modeSel, err := tui.SelectOne("选择条目合并策略", "", []tui.Option{
		{ID: "merge", Label: "增量合并 (merge，推荐)", Detail: "新增并覆盖同名项，保留原有未提及项"},
		{ID: "replace", Label: "整套替换 (replace)", Detail: "以导入文件为准，清空目标基线原有其余条目"},
	}, false)
	if err != nil || modeSel == nil {
		return err
	}

	profiles, _, err := provision.ParseBaselineTableFile(inPath, target)
	if err != nil {
		return err
	}
	return confirmAndApplyBaselineImport(ctx, cli, profiles, modeSel.ID)
}

func runInteractiveTextImport(ctx context.Context, cli *client.Client, target *protocol.BaselineProfileInfo) error {
	srcSel, err := tui.SelectOne("选择 SQL / key=value 文本来源 — "+target.Name, "支持 ALTER SYSTEM SET / SET GLOBAL / key=value 混合语法及 [tenant_param]/[global_var] 分段", []tui.Option{
		{ID: "paste", Label: "在终端直接粘贴多行文本", Detail: "支持多行粘贴与行内编辑，Ctrl+D 提交"},
		{ID: "file", Label: "从本地文件读取 (.sql / .txt / .conf)", Detail: "指定跳板机本地文本文件路径"},
	}, false)
	if err != nil || srcSel == nil {
		return err
	}

	defaultKind := "cluster_param"
	if target.Scope == "tenant" {
		kSel, kerr := tui.SelectOne("选择裸 key=value 行的默认条目类型", "SQL 语句 (ALTER SYSTEM SET / SET GLOBAL) 与 [分段头] 将自动识别不受此项影响", []tui.Option{
			{ID: "tenant_param", Label: "租户参数 (tenant_param)"},
			{ID: "global_var", Label: "全局变量 (global_var)"},
		}, false)
		if kerr != nil || kSel == nil {
			return kerr
		}
		defaultKind = kSel.ID
	}

	modeSel, err := tui.SelectOne("选择条目合并策略", "", []tui.Option{
		{ID: "merge", Label: "增量合并 (merge，推荐)", Detail: "新增并覆盖同名项，保留原有未提及项"},
		{ID: "replace", Label: "整套替换 (replace)", Detail: "以本次文本为准，清空原有其余条目"},
	}, false)
	if err != nil || modeSel == nil {
		return err
	}

	var content string
	switch srcSel.ID {
	case "file":
		inPath, cancelled, ierr := askInput("输入文本文件路径", "支持 .sql / .txt / .conf", "例如: baseline_items.sql", "", validateNonEmpty("文件路径"))
		if ierr != nil || cancelled {
			return ierr
		}
		raw, rerr := os.ReadFile(inPath)
		if rerr != nil {
			return rerr
		}
		content = string(raw)
	case "paste":
		pasted, cancelled, perr := tui.PromptMultilineInput(
			"粘贴 SQL / key=value 参数文本 — "+target.Name,
			"支持 ALTER SYSTEM SET / SET GLOBAL / k=v / [tenant_param] / [global_var]；空行与 --/# 注释自动忽略",
			"示例:\nALTER SYSTEM SET undo_retention = '1800';\nSET GLOBAL ob_query_timeout = 10000000;",
			validateNonEmpty("粘贴内容"),
		)
		if perr != nil || cancelled {
			return perr
		}
		content = pasted
	}

	parsed, err := provision.ParseBaselineText(content, *target, defaultKind)
	if err != nil {
		return err
	}
	return confirmAndApplyBaselineImport(ctx, cli, []protocol.BaselineProfileInfo{*parsed}, modeSel.ID)
}

func confirmAndApplyBaselineImport(ctx context.Context, cli *client.Client, profiles []protocol.BaselineProfileInfo, mode string) error {
	preview, err := cli.ImportBaselines(ctx, protocol.BaselineImportReq{
		Mode:     mode,
		DryRun:   true,
		Profiles: profiles,
	})
	if err != nil {
		return err
	}
	printBaselineImportSummary(preview)

	ok, cancelled, err := tui.PromptConfirm(
		fmt.Sprintf("确认按 %s 模式写入以上基线变更?", mode),
		fmt.Sprintf("新建 %d 套 / 更新 %d 套 | 新增 %d 项 / 更新 %d 项 / 保留 %d 项 / 删除 %d 项",
			preview.ProfilesCreated, preview.ProfilesUpdated, preview.ItemsAdded, preview.ItemsUpdated, preview.ItemsKept, preview.ItemsRemoved),
		true,
	)
	if err != nil || cancelled || !ok {
		fmt.Println("已取消导入，元库未发生变更。")
		pauseBeforeMenu()
		return err
	}

	res, err := cli.ImportBaselines(ctx, protocol.BaselineImportReq{
		Mode:     mode,
		DryRun:   false,
		Profiles: profiles,
	})
	if err != nil {
		return err
	}
	fmt.Printf("✓ 导入成功 (%s): 新建 %d 套 / 更新 %d 套 | 新增 %d 项 / 更新 %d 项 / 保留 %d 项 / 删除 %d 项\n",
		res.Mode, res.ProfilesCreated, res.ProfilesUpdated, res.ItemsAdded, res.ItemsUpdated, res.ItemsKept, res.ItemsRemoved)
	pauseBeforeMenu()
	return nil
}

func printBaselineImportSummary(res *protocol.BaselineImportResp) {
	label := "导入结果"
	if res.DryRun {
		label = "导入变更预览 (Dry-Run)"
	}
	fmt.Printf("\n── %s [模式: %s] ─────────────────────────\n", label, res.Mode)
	fmt.Printf("  基线汇总: 新建 %d 套 | 更新 %d 套\n", res.ProfilesCreated, res.ProfilesUpdated)
	fmt.Printf("  条目汇总: 新增 %d 项 | 更新 %d 项 | 保留 %d 项 | 删除 %d 项\n\n",
		res.ItemsAdded, res.ItemsUpdated, res.ItemsKept, res.ItemsRemoved)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  ACTION\tBASELINE\tSCOPE\tOB_VER\tMODE/WL\t+ADD\t~UPD\t=KEEP\t-DEL")
	for _, p := range res.Previews {
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\n",
			strings.ToUpper(p.Action), p.Name, p.Scope, p.OBVersion, formatBaselineModeWorkload(p.CompatMode, p.WorkloadType),
			p.ItemsAdded, p.ItemsUpdated, p.ItemsKept, p.ItemsRemoved)
	}
	_ = w.Flush()
}

func formatBaselineModeWorkload(compatMode, workloadType string) string {
	cm := strings.TrimSpace(compatMode)
	wl := strings.ToUpper(strings.TrimSpace(workloadType))
	if cm == "" && wl == "" {
		return "-"
	}
	if wl == "" {
		return cm
	}
	if cm == "" {
		return wl
	}
	return cm + "/" + wl
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

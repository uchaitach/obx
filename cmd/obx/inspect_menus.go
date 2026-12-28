package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/inspect"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/transfer/quickexport"
	"obtool/internal/tui"
)

// runInspectHubMenu is the top-level interactive workbench for `obx inspect`.
func runInspectHubMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	ensureSessionContext(prof)
	pop := tui.PushBreadcrumb("运维快查")
	defer pop()

	var scenarios []protocol.InspectScenarioInfo
	needFetch := true
	lastID := ""

	for {
		if needFetch {
			fetched, err := cli.ListInspectScenarios(ctx, false, "")
			if err != nil {
				if len(scenarios) == 0 {
					return err
				}
				notifyWarn("刷新运维快查场景列表失败: "+err.Error(), tui.RefreshRetryHint(tui.SearchOnDemand))
			} else {
				scenarios = fetched
			}
			needFetch = false
		}

		var opts []tui.Option
		if prof.Role == auth.RoleAdmin {
			opts = append(opts,
				tui.Option{ID: "action:add_custom", Label: "+ 新增自定义查询场景", Detail: "录入受控只读 SQL，支持按 OB 版本/模式配置多变体与安全入参", IsAction: true},
				tui.Option{ID: "action:manage", Label: "管理场景授权与自定义场景", Detail: "启停内置/自定义场景、按角色分配可见权限、编辑或删除自定义场景", IsAction: true},
			)
		}

		scenarioByKey := make(map[string]protocol.InspectScenarioInfo, len(scenarios))
		for _, sc := range scenarios {
			scenarioByKey[sc.Key] = sc
			scopeLabel := "租户级"
			scopeTone := tui.ToneInfo
			if sc.Scope == "cluster" {
				scopeLabel = "集群级"
				scopeTone = tui.ToneWarn
			}
			srcLabel := "内置"
			if sc.Source == "custom" {
				srcLabel = "自定义"
			}
			opts = append(opts, tui.Option{
				ID:    "sc:" + sc.Key,
				Label: sc.Name,
				Detail: fmt.Sprintf("%s · %s · %s · %s",
					scopeLabel, sc.Category, srcLabel, sc.Description),
				Columns:     []string{sc.Name, scopeLabel, sc.Category, srcLabel, formatInspectChannelLabel(sc.Channel), sc.Description},
				ColumnTones: []tui.CellTone{tui.ToneDefault, scopeTone, tui.ToneDefault, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted},
			})
		}

		if len(scenarios) == 0 && prof.Role != auth.RoleAdmin {
			notifyInfo("当前角色暂无已授权可用的运维快查场景，如需开放请联系管理员")
			return nil
		}

		subtitle := fmt.Sprintf("当前角色 %s 可用 %d 个只读快查场景（%s）",
			prof.Role, len(scenarios), tui.PromptHint("按 / 搜索，r 刷新，Esc 返回", "输入 /词 过滤，r 刷新，0 返回"))
		sel, err := tui.Select(tui.SelectConfig{
			Title:        "运维快查",
			Subtitle:     subtitle,
			Headers:      []string{"场景名称", "作用域", "分类", "来源", "默认通道", "说明"},
			Options:      opts,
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
			continue
		}
		lastID = sel.ID

		switch sel.ID {
		case "action:add_custom":
			if saved, err := runInspectCustomEditorWizard(ctx, cli, nil); err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
			} else if saved != nil {
				notifyOK("已保存自定义场景「%s」(%s)", saved.Name, saved.Key)
				needFetch = true
			}
		case "action:manage":
			if changed, err := runInspectManageMenu(ctx, cli, prof); err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
			} else if changed {
				needFetch = true
			}
		default:
			key := strings.TrimPrefix(sel.ID, "sc:")
			sc, ok := scenarioByKey[key]
			if !ok {
				continue
			}
			if err := runInspectScenarioInteractiveFlow(ctx, cli, prof, sc, "", nil); err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
			}
		}
	}
}

// runInspectForClusterMenu provides the shortcut inside Cluster Detail.
func runInspectForClusterMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clusterName string) error {
	pop := tui.PushBreadcrumb("运维快查")
	defer pop()

	scenarios, err := cli.ListInspectScenarios(ctx, false, "cluster")
	if err != nil {
		return err
	}
	if len(scenarios) == 0 {
		notifyWarn("当前角色没有可用的集群级运维快查场景", "")
		return nil
	}

	lastID := ""
	for {
		opts := make([]tui.Option, 0, len(scenarios))
		byKey := make(map[string]protocol.InspectScenarioInfo, len(scenarios))
		for _, sc := range scenarios {
			byKey[sc.Key] = sc
			srcLabel := "内置"
			if sc.Source == "custom" {
				srcLabel = "自定义"
			}
			opts = append(opts, tui.Option{
				ID:      sc.Key,
				Label:   sc.Name,
				Detail:  sc.Description,
				Columns: []string{sc.Name, sc.Category, srcLabel, sc.Description},
			})
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "集群运维快查 · " + clusterName,
			Subtitle: fmt.Sprintf("目标集群 %s · 共 %d 个适用场景（%s）", clusterName, len(scenarios), tui.PromptHint("按 / 搜索，Esc 返回", "输入 /词 过滤，0 返回")),
			Headers:  []string{"场景名称", "分类", "来源", "说明"},
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return err
		}
		lastID = sel.ID
		if sc, ok := byKey[sel.ID]; ok {
			if err := runInspectScenarioInteractiveFlow(ctx, cli, prof, sc, clusterName, nil); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErr(err)
			}
		}
	}
}

// runInspectForTenantMenu provides the shortcut inside Tenant Detail.
func runInspectForTenantMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, t protocol.TenantSummary) error {
	pop := tui.PushBreadcrumb("运维快查")
	defer pop()

	scenarios, err := cli.ListInspectScenarios(ctx, false, "tenant")
	if err != nil {
		return err
	}
	if len(scenarios) == 0 {
		notifyWarn("当前角色没有可用的租户级运维快查场景", "")
		return nil
	}

	targetKey := tenantref.Format(t.ClusterName, t.TenantName)
	lastID := ""
	for {
		opts := make([]tui.Option, 0, len(scenarios))
		byKey := make(map[string]protocol.InspectScenarioInfo, len(scenarios))
		for _, sc := range scenarios {
			byKey[sc.Key] = sc
			srcLabel := "内置"
			if sc.Source == "custom" {
				srcLabel = "自定义"
			}
			opts = append(opts, tui.Option{
				ID:      sc.Key,
				Label:   sc.Name,
				Detail:  sc.Description,
				Columns: []string{sc.Name, sc.Category, srcLabel, sc.Description},
			})
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "租户运维快查 · " + targetKey,
			Subtitle: fmt.Sprintf("模式 %s · 版本 v%s · 共 %d 个适用场景（%s）", t.CompatMode, t.OBVersion, len(scenarios), tui.PromptHint("按 / 搜索，Esc 返回", "输入 /词 过滤，0 返回")),
			Headers:  []string{"场景名称", "分类", "来源", "说明"},
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return err
		}
		lastID = sel.ID
		if sc, ok := byKey[sel.ID]; ok {
			if err := runInspectScenarioInteractiveFlow(ctx, cli, prof, sc, t.ClusterName, &t); err != nil && !errors.Is(err, tui.ErrCancelled) {
				notifyErr(err)
			}
		}
	}
}

func runInspectScenarioInteractiveFlow(
	ctx context.Context,
	cli *client.Client,
	prof *protocol.SessionProfile,
	sc protocol.InspectScenarioInfo,
	presetCluster string,
	presetTenant *protocol.TenantSummary,
) error {
	req := protocol.InspectRunReq{
		ScenarioKey: sc.Key,
		Params:      make(map[string]string),
	}

	if sc.Scope == "cluster" {
		cname := strings.TrimSpace(presetCluster)
		if cname == "" {
			picked, err := pickInspectCluster(ctx, cli, sc.Name)
			if err != nil || picked == "" {
				return err
			}
			cname = picked
		}
		req.ClusterName = cname
	} else {
		var t *protocol.TenantSummary
		if presetTenant != nil {
			t = presetTenant
		} else {
			picked, err := pickInspectTenant(ctx, cli, sc.Name)
			if err != nil || picked == nil {
				return err
			}
			t = picked
		}
		req.ClusterName = t.ClusterName
		req.TenantName = t.TenantName
	}

	// Streamlined entry: skip all optional or defaulted params (they can be adjusted in-place on the result screen via 'f' / 'o').
	// Only prompt upfront for mandatory custom-scenario params that have no default value.
	for _, p := range sc.Params {
		if !p.Required || strings.TrimSpace(p.Default) != "" {
			continue
		}
		val, cancelled, err := promptSingleInspectParamValue(sc.Name, p, "", nil)
		if err != nil {
			return err
		}
		if cancelled {
			return tui.ErrCancelled
		}
		if strings.TrimSpace(val) != "" {
			req.Params[p.Name] = strings.TrimSpace(val)
		}
	}

	return executeAndShowInspectResult(ctx, cli, prof, sc, req)
}

func pickInspectTenant(ctx context.Context, cli *client.Client, scenarioName string) (*protocol.TenantSummary, error) {
	tenants, err := cli.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	var active []protocol.TenantSummary
	for _, item := range tenants {
		if !item.IsSystem && !strings.EqualFold(item.Status, "missing") {
			active = append(active, item)
		}
	}
	if len(active) == 0 {
		return nil, fmt.Errorf("暂无可用的已纳管业务租户")
	}
	return tui.PickTenantInteractive("选择目标租户 · "+scenarioName, active, "")
}

func pickInspectCluster(ctx context.Context, cli *client.Client, scenarioName string) (string, error) {
	targets, err := cli.ListInspectTargets(ctx)
	if err != nil {
		return "", err
	}
	if targets == nil || len(targets.Clusters) == 0 {
		return "", fmt.Errorf("暂无可用的已纳管集群")
	}
	opts := make([]tui.Option, 0, len(targets.Clusters))
	for _, c := range targets.Clusters {
		sysBadge := "sys 已纳管"
		tone := tui.ToneSuccess
		if !c.HasSysCred {
			sysBadge = "sys 未纳管"
			tone = tui.ToneWarn
		}
		ep := "-"
		if strings.TrimSpace(c.OBProxyHost) != "" && c.OBProxyPort > 0 {
			ep = fmt.Sprintf("%s:%d", c.OBProxyHost, c.OBProxyPort)
		} else if strings.TrimSpace(c.OBProxyHost) != "" {
			ep = c.OBProxyHost
		}
		tenantDisp := strconv.Itoa(c.TenantCount)
		verDisp := "v" + c.OBVersion
		if strings.TrimSpace(c.OBVersion) == "" {
			verDisp = "-"
		}
		opts = append(opts, tui.Option{
			ID:          c.ClusterName,
			Label:       c.ClusterName,
			Detail:      fmt.Sprintf("OB %s · %s · %d 租户 · %s", verDisp, ep, c.TenantCount, sysBadge),
			Columns:     []string{c.ClusterName, verDisp, ep, tenantDisp, sysBadge},
			ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, tui.ToneMuted, tui.ToneInfo, tone},
			SearchText:  strings.Join([]string{c.ClusterName, c.OBVersion, ep, sysBadge}, " "),
		})
	}
	sub := fmt.Sprintf("共 %d 个已纳管集群（%s）",
		len(targets.Clusters), tui.PromptHint("直接输入关键字搜索，↑/↓ 选择，Esc 返回", "直接输入关键字过滤，输入编号选择，0 返回"))
	sel, err := tui.Select(tui.SelectConfig{
		Title:      "选择目标集群 · " + scenarioName,
		Subtitle:   sub,
		Headers:    []string{"集群名", "OB 版本", "OBProxy 接入", "租户", "sys 凭证"},
		Options:    opts,
		SearchMode: tui.SearchImmediate,
		Paged:      true,
	})
	if err != nil || sel == nil {
		return "", err
	}
	return sel.ID, nil
}

func isInspectTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	// Strip session variable name so non-timeout errors setting ob_query_timeout are not misclassified.
	sanitized := strings.ReplaceAll(msg, "ob_query_timeout", "")
	return strings.Contains(sanitized, "context deadline exceeded") ||
		strings.Contains(sanitized, "i/o timeout") ||
		strings.Contains(sanitized, "timeout") ||
		strings.Contains(sanitized, "error 4012") ||
		strings.Contains(sanitized, "ora-04012") ||
		strings.Contains(sanitized, "obe-04012")
}

func nextInspectRetryTimeout(cur int) int {
	if cur <= 0 {
		cur = inspect.DefaultTimeoutSeconds
	}
	if cur < 60 {
		return 60
	}
	if cur < inspect.MaxTimeoutSeconds {
		return inspect.MaxTimeoutSeconds
	}
	return 0
}

func findInspectSortParam(params []protocol.InspectParamSpec) *protocol.InspectParamSpec {
	for i := range params {
		if params[i].Name == "sort_by" && len(params[i].Options) > 0 {
			return &params[i]
		}
	}
	return nil
}

func cloneInspectParams(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		if strings.TrimSpace(v) != "" {
			dst[k] = strings.TrimSpace(v)
		}
	}
	return dst
}

// clearTargetSpecificInspectParams resets target-scoped filters (db/user/tenant) when switching target cluster/tenant,
// while keeping universal settings such as time window, sort_by, top_n, and thresholds.
func clearTargetSpecificInspectParams(params map[string]string) {
	delete(params, "db_name")
	delete(params, "user_name")
	delete(params, "tenant_filter")
}

func executeAndShowInspectResult(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, sc protocol.InspectScenarioInfo, req protocol.InspectRunReq) error {
	defaultTimeoutSec := sc.TimeoutSeconds
	if defaultTimeoutSec <= 0 {
		defaultTimeoutSec = inspect.DefaultTimeoutSeconds
	}
	if req.Params == nil {
		req.Params = make(map[string]string)
	}
	var resp *protocol.InspectRunResp
	runOnce := func(runReq protocol.InspectRunReq) (*protocol.InspectRunResp, error) {
		var out *protocol.InspectRunResp
		err := tui.RunWithSpinner(ctx, "正在执行运维快查...", func(sctx context.Context) error {
			r, err := cli.RunInspectScenario(sctx, runReq)
			if err != nil {
				return err
			}
			out = r
			return nil
		})
		return out, err
	}
	runWithTimeoutRetry := func(runReq *protocol.InspectRunReq) (*protocol.InspectRunResp, error) {
		for {
			r, err := runOnce(*runReq)
			if err == nil {
				return r, nil
			}
			if !isInspectTimeoutError(err) {
				return nil, err
			}
			cur := runReq.TimeoutSeconds
			if cur <= 0 {
				cur = defaultTimeoutSec
			}
			next := nextInspectRetryTimeout(cur)
			if next <= cur {
				return nil, err
			}
			ok, cancelled, cerr := askConfirm(
				fmt.Sprintf("查询超时（当前 %ds），是否临时调大超时至 %ds 立即重试？", cur, next),
				err.Error(),
				true,
			)
			if cerr != nil || cancelled || !ok {
				return nil, err
			}
			runReq.TimeoutSeconds = next
		}
	}

	firstResp, err := runWithTimeoutRetry(&req)
	if err != nil {
		return err
	}
	resp = firstResp

	sortParam := findInspectSortParam(sc.Params)
	buildActions := func(curResp *protocol.InspectRunResp) []tui.DetailAction {
		var actions []tui.DetailAction
		if len(collectInspectSQLItems(curResp)) > 0 {
			actions = append(actions, tui.DetailAction{Key: "v", ID: "view_sql", Label: "查看完整SQL"})
		}
		if len(sc.Params) > 0 {
			actions = append(actions, tui.DetailAction{Key: "f", ID: "filter", Label: "筛选/条件"})
		}
		if sortParam != nil {
			actions = append(actions, tui.DetailAction{Key: "o", ID: "sort", Label: "切换排序"})
		}
		if sc.Scope == "cluster" {
			actions = append(actions, tui.DetailAction{Key: "t", ID: "target", Label: "切换集群"})
		} else {
			actions = append(actions, tui.DetailAction{Key: "t", ID: "target", Label: "切换租户"})
		}
		actions = append(actions,
			tui.DetailAction{Key: "r", ID: "refresh", Label: "刷新重跑"},
			tui.DetailAction{Key: "e", ID: "export", Label: "导出文件"},
		)
		if prof.Role == auth.RoleAdmin {
			actions = append(actions, tui.DetailAction{Key: "s", ID: "sql", Label: "查看底层SQL"})
		}
		return actions
	}

	for {
		actions := buildActions(resp)
		fullTitle, fullSubtitle, fullBody := renderInspectResultTextWithOptions(resp, sc.Params, req.Params, inspectRenderOptions{
			ContentWidth:    0,
			OmitAfterTables: true,
			SQLHintMode:     "tui",
		})
		actID, err := tui.ShowDetailView(tui.DetailViewConfig{
			Title:    fullTitle,
			Subtitle: fullSubtitle,
			Body:     fullBody,
			Actions:  actions,
			Render: func(cw int) (string, string) {
				_, sub, body := renderInspectResultTextWithOptions(resp, sc.Params, req.Params, inspectRenderOptions{
					ContentWidth:    cw,
					OmitAfterTables: true,
					SQLHintMode:     "tui",
				})
				return sub, body
			},
		})
		if err != nil {
			return err
		}
		switch actID {
		case "view_sql":
			if verr := runInspectSQLViewer(resp); verr != nil {
				notifyErr(verr)
			}

		case "filter":
			nextParams, apply, ferr := promptInspectFiltersPanel(sc, req.Params, resp)
			if ferr != nil {
				if !errors.Is(ferr, tui.ErrCancelled) {
					notifyErr(ferr)
				}
				continue
			}
			if !apply {
				continue
			}
			tryReq := req
			tryReq.Params = nextParams
			tryReq.ForceRefresh = false
			nextResp, rerr := runWithTimeoutRetry(&tryReq)
			if rerr != nil {
				notifyErr(rerr)
				continue
			}
			req = tryReq
			resp = nextResp

		case "sort":
			if sortParam == nil {
				continue
			}
			curSort := effectiveInspectParamValue(*sortParam, req.Params)
			nextSort, changed, serr := promptInspectSortQuickPick(sc.Name, *sortParam, curSort)
			if serr != nil {
				if !errors.Is(serr, tui.ErrCancelled) {
					notifyErr(serr)
				}
				continue
			}
			if !changed {
				continue
			}
			tryReq := req
			tryReq.Params = cloneInspectParams(req.Params)
			tryReq.Params[sortParam.Name] = nextSort
			tryReq.ForceRefresh = false
			nextResp, rerr := runWithTimeoutRetry(&tryReq)
			if rerr != nil {
				notifyErr(rerr)
				continue
			}
			req = tryReq
			resp = nextResp

		case "target":
			tryReq := req
			tryReq.Params = cloneInspectParams(req.Params)
			tryReq.ForceRefresh = false
			if sc.Scope == "cluster" {
				picked, perr := pickInspectCluster(ctx, cli, sc.Name)
				if perr != nil {
					if !errors.Is(perr, tui.ErrCancelled) {
						notifyErr(perr)
					}
					continue
				}
				if picked == "" || picked == req.ClusterName {
					continue
				}
				tryReq.ClusterName = picked
			} else {
				picked, perr := pickInspectTenant(ctx, cli, sc.Name)
				if perr != nil {
					if !errors.Is(perr, tui.ErrCancelled) {
						notifyErr(perr)
					}
					continue
				}
				if picked == nil || (picked.ClusterName == req.ClusterName && picked.TenantName == req.TenantName) {
					continue
				}
				tryReq.ClusterName = picked.ClusterName
				tryReq.TenantName = picked.TenantName
			}
			clearTargetSpecificInspectParams(tryReq.Params)
			nextResp, rerr := runWithTimeoutRetry(&tryReq)
			if rerr != nil {
				notifyErr(rerr)
				continue
			}
			req = tryReq
			resp = nextResp

		case "refresh":
			tryReq := req
			tryReq.ForceRefresh = true
			nextResp, rerr := runWithTimeoutRetry(&tryReq)
			if rerr != nil {
				notifyErr(rerr)
				continue
			}
			req.TimeoutSeconds = tryReq.TimeoutSeconds
			resp = nextResp

		case "export":
			if outPath, err := promptAndExportInspectResult(resp); err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
			} else if outPath != "" {
				notifyOK("已导出快查结果至 %s", outPath)
			}

		case "sql":
			if err := showInspectSQLPreview(ctx, cli, req.ScenarioKey); err != nil {
				notifyErr(err)
			}

		default:
			return nil
		}
	}
}

type inspectParamCandidate struct {
	Value  string
	Detail string
}

func effectiveInspectParamValue(p protocol.InspectParamSpec, active map[string]string) string {
	if v := strings.TrimSpace(active[p.Name]); v != "" {
		return v
	}
	return strings.TrimSpace(p.Default)
}

func shortInspectParamLabel(p protocol.InspectParamSpec) string {
	switch p.Name {
	case "minutes", "hours":
		return "时间窗"
	case "sort_by":
		return "排序"
	case "db_name":
		return "库"
	case "user_name":
		return "用户"
	case "top_n":
		return "条数"
	case "tenant_filter":
		return "租户"
	case "only_critical":
		return "级别"
	case "min_seconds":
		return "最低耗时"
	case "long_tx_seconds":
		return "长事务阈值"
	default:
		return p.Label
	}
}

func formatInspectParamDisplayValue(p protocol.InspectParamSpec, rawVal string) string {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		val = strings.TrimSpace(p.Default)
	}
	if val == "" {
		return "全部"
	}
	for _, opt := range p.Options {
		if strings.EqualFold(opt.Value, val) {
			return opt.Label
		}
	}
	switch p.Name {
	case "minutes":
		return "近 " + val + " 分钟"
	case "hours":
		return "近 " + val + " 小时"
	case "min_seconds", "long_tx_seconds":
		return val + "s"
	default:
		return val
	}
}

func formatActiveInspectConditions(specs []protocol.InspectParamSpec, active map[string]string) string {
	if len(specs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(specs))
	for _, p := range specs {
		parts = append(parts, fmt.Sprintf("%s:%s", shortInspectParamLabel(p), formatInspectParamDisplayValue(p, active[p.Name])))
	}
	return "当前条件: " + strings.Join(parts, " · ")
}

func extractInspectParamCandidates(scenarioKey, paramName string, resp *protocol.InspectRunResp) []inspectParamCandidate {
	if resp == nil {
		return nil
	}
	switch paramName {
	case "db_name":
		return extractInspectDBCandidates(scenarioKey, resp)
	case "user_name":
		return extractInspectUserCandidates(scenarioKey, resp)
	case "tenant_filter":
		return extractInspectTenantCandidates(resp)
	default:
		return nil
	}
}

func extractInspectDBCandidates(scenarioKey string, resp *protocol.InspectRunResp) []inspectParamCandidate {
	var out []inspectParamCandidate
	seen := make(map[string]bool)
	add := func(val, detail string) {
		v := strings.TrimSpace(val)
		if v == "" || v == "-" {
			return
		}
		k := strings.ToLower(v)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, inspectParamCandidate{Value: v, Detail: detail})
	}
	switch scenarioKey {
	case "tenant_top_tables":
		for _, tbl := range resp.Tables {
			if strings.Contains(tbl.Title, "空间分布汇总") {
				for _, r := range tbl.Rows {
					if len(r) >= 5 {
						add(r[0], fmt.Sprintf("%s 张表 · 总占用 %s", r[1], r[4]))
					} else if len(r) >= 3 {
						add(r[0], fmt.Sprintf("%s 对象 · 总占用 %s", r[1], r[2]))
					}
				}
			}
		}
		if len(out) == 0 && len(resp.Tables) > 0 {
			counts := make(map[string]int)
			var order []string
			for _, r := range resp.Tables[0].Rows {
				if len(r) > 1 {
					v := strings.TrimSpace(r[1])
					if v != "" && v != "-" {
						if counts[v] == 0 {
							order = append(order, v)
						}
						counts[v]++
					}
				}
			}
			for _, v := range order {
				add(v, fmt.Sprintf("当前榜单出现 %d 张表", counts[v]))
			}
		}
	case "tenant_slow_sql":
		if len(resp.Tables) > 0 {
			counts := make(map[string]int)
			var order []string
			for _, r := range resp.Tables[0].Rows {
				if len(r) > 2 {
					parts := strings.SplitN(r[2], "/", 2)
					db := strings.TrimSpace(parts[0])
					if db != "" && db != "-" {
						if counts[db] == 0 {
							order = append(order, db)
						}
						counts[db]++
					}
				}
			}
			for _, v := range order {
				add(v, fmt.Sprintf("当前榜单出现 %d 条", counts[v]))
			}
		}
	case "tenant_active_sessions":
		if len(resp.Tables) > 0 {
			counts := make(map[string]int)
			var order []string
			for _, r := range resp.Tables[0].Rows {
				if len(r) > 2 {
					db := strings.TrimSpace(r[2])
					if db != "" && db != "-" {
						if counts[db] == 0 {
							order = append(order, db)
						}
						counts[db]++
					}
				}
			}
			for _, v := range order {
				add(v, fmt.Sprintf("当前活跃会话 %d 个", counts[v]))
			}
		}
	}
	return out
}

func extractInspectUserCandidates(scenarioKey string, resp *protocol.InspectRunResp) []inspectParamCandidate {
	var out []inspectParamCandidate
	seen := make(map[string]bool)
	add := func(val, detail string) {
		v := strings.TrimSpace(val)
		if v == "" || v == "-" {
			return
		}
		k := strings.ToLower(v)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, inspectParamCandidate{Value: v, Detail: detail})
	}
	switch scenarioKey {
	case "tenant_slow_sql":
		if len(resp.Tables) > 0 {
			counts := make(map[string]int)
			var order []string
			for _, r := range resp.Tables[0].Rows {
				if len(r) > 2 {
					parts := strings.SplitN(r[2], "/", 2)
					if len(parts) == 2 {
						u := strings.TrimSpace(parts[1])
						if u != "" && u != "-" {
							if counts[u] == 0 {
								order = append(order, u)
							}
							counts[u]++
						}
					}
				}
			}
			for _, v := range order {
				add(v, fmt.Sprintf("当前榜单出现 %d 条", counts[v]))
			}
		}
	case "tenant_active_sessions":
		if len(resp.Tables) > 0 {
			counts := make(map[string]int)
			var order []string
			for _, r := range resp.Tables[0].Rows {
				if len(r) > 1 {
					u := strings.TrimSpace(r[1])
					if u != "" && u != "-" {
						if counts[u] == 0 {
							order = append(order, u)
						}
						counts[u]++
					}
				}
			}
			for _, v := range order {
				add(v, fmt.Sprintf("当前活跃会话 %d 个", counts[v]))
			}
		}
		for _, kv := range resp.Summary {
			if kv.Label == "活跃用户分布" {
				for _, seg := range strings.Split(kv.Value, "·") {
					seg = strings.TrimSpace(seg)
					if idx := strings.LastIndex(seg, ":"); idx > 0 {
						add(seg[:idx], fmt.Sprintf("活跃会话 %s 个", strings.TrimSpace(seg[idx+1:])))
					}
				}
			}
		}
	}
	return out
}

func extractInspectTenantCandidates(resp *protocol.InspectRunResp) []inspectParamCandidate {
	var out []inspectParamCandidate
	seen := make(map[string]bool)
	for _, tbl := range resp.Tables {
		if len(tbl.Columns) == 0 || tbl.Columns[0] != "租户名" {
			continue
		}
		for _, r := range tbl.Rows {
			if len(r) == 0 {
				continue
			}
			name := strings.TrimSpace(r[0])
			if name == "" || name == "-" {
				continue
			}
			k := strings.ToLower(name)
			if seen[k] {
				continue
			}
			seen[k] = true
			detail := ""
			if len(r) >= 4 {
				detail = fmt.Sprintf("%s · Primary Zone: %s · %s", r[1], r[3], r[2])
			} else if len(r) >= 2 {
				detail = r[1]
			}
			out = append(out, inspectParamCandidate{Value: name, Detail: detail})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Value) < strings.ToLower(out[j].Value)
	})
	return out
}

func promptInspectSortQuickPick(scenarioName string, sortSpec protocol.InspectParamSpec, currentVal string) (string, bool, error) {
	opts := make([]tui.Option, 0, len(sortSpec.Options))
	for _, o := range sortSpec.Options {
		lbl := o.Label
		if strings.EqualFold(o.Value, currentVal) {
			lbl += " (当前)"
		}
		opts = append(opts, tui.Option{
			ID:     o.Value,
			Label:  lbl,
			Detail: o.Description,
		})
	}
	sel, err := tui.Select(tui.SelectConfig{
		Title:     "切换排序维度 · " + scenarioName,
		Subtitle:  tui.PromptHint("回车选中后立即按新排序重新查询；Esc 取消返回原结果", "输入编号选中后立即按新排序重新查询；0 取消返回原结果"),
		Options:   opts,
		DefaultID: currentVal,
	})
	if err != nil {
		return "", false, err
	}
	if sel == nil {
		return "", false, nil
	}
	return sel.ID, !strings.EqualFold(sel.ID, currentVal), nil
}

func promptSingleInspectParamValue(scenarioName string, p protocol.InspectParamSpec, currentVal string, candidates []inspectParamCandidate) (string, bool, error) {
	effVal := strings.TrimSpace(currentVal)
	if effVal == "" {
		effVal = strings.TrimSpace(p.Default)
	}

	// 1. Strict enum or preset selector
	if len(p.Options) > 0 {
		opts := make([]tui.Option, 0, len(p.Options)+1)
		for _, o := range p.Options {
			lbl := o.Label
			if strings.EqualFold(o.Value, effVal) {
				lbl += " (当前)"
			}
			opts = append(opts, tui.Option{
				ID:     o.Value,
				Label:  lbl,
				Detail: o.Description,
			})
		}
		if p.AllowCustom {
			opts = append(opts, tui.Option{
				ID:       "__custom__",
				Label:    "✎ 手动输入自定义值...",
				Detail:   p.Description,
				IsAction: true,
			})
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:     scenarioName + " · " + p.Label,
			Subtitle:  p.Description,
			Options:   opts,
			DefaultID: effVal,
		})
		if err != nil {
			return "", false, err
		}
		if sel == nil {
			return "", true, nil
		}
		if sel.ID != "__custom__" {
			return sel.ID, false, nil
		}
		// Fall through to manual input below
	} else if !p.Required && p.Type == "string" && (len(candidates) > 0 || p.Name == "db_name" || p.Name == "user_name" || p.Name == "tenant_filter") {
		// 2. Candidate-assisted searchable selector (with clear-all + manual keyword entry)
		opts := make([]tui.Option, 0, len(candidates)+2)
		allLbl := "* 全部（不筛选）"
		if effVal == "" {
			allLbl += " (当前)"
		}
		opts = append(opts, tui.Option{
			ID:       "__all__",
			Label:    allLbl,
			Detail:   "清空当前筛选条件，查看全范围结果",
			IsAction: true,
		})
		for _, c := range candidates {
			lbl := c.Value
			if strings.EqualFold(c.Value, effVal) {
				lbl += " (当前)"
			}
			opts = append(opts, tui.Option{
				ID:         "cand:" + c.Value,
				Label:      lbl,
				Detail:     c.Detail,
				SearchText: c.Value + " " + c.Detail,
			})
		}
		opts = append(opts, tui.Option{
			ID:       "__custom__",
			Label:    "✎ 手动输入关键字...",
			Detail:   "按关键字模糊匹配（适用于未出现在当前榜单中的对象）",
			IsAction: true,
		})
		sub := p.Description
		if len(candidates) > 0 {
			sub = fmt.Sprintf("已从当前结果提取 %d 个候选项（直接输入关键字实时过滤，回车选中）", len(candidates))
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:      scenarioName + " · " + p.Label,
			Subtitle:   sub,
			Options:    opts,
			SearchMode: tui.SearchImmediate,
			Paged:      true,
		})
		if err != nil {
			return "", false, err
		}
		if sel == nil {
			return "", true, nil
		}
		switch {
		case sel.ID == "__all__":
			return "", false, nil
		case strings.HasPrefix(sel.ID, "cand:"):
			return strings.TrimPrefix(sel.ID, "cand:"), false, nil
		}
		// "__custom__" falls through to manual input
	}

	sub := p.Description
	if p.Default != "" {
		if sub != "" {
			sub += " · "
		}
		sub += fmt.Sprintf("直接回车使用默认值 %s", p.Default)
	} else if !p.Required {
		if sub != "" {
			sub += " · "
		}
		sub += "留空并回车表示不筛选"
	}
	spec := p
	val, cancelled, err := askInput(scenarioName+" · "+p.Label, sub, p.Default, effVal, func(raw string) error {
		_, verr := inspect.ValidateAndResolveParams([]protocol.InspectParamSpec{spec}, map[string]string{spec.Name: raw})
		return verr
	})
	if err != nil {
		return "", false, err
	}
	if cancelled {
		return "", true, nil
	}
	return strings.TrimSpace(val), false, nil
}

func promptInspectFiltersPanel(sc protocol.InspectScenarioInfo, current map[string]string, resp *protocol.InspectRunResp) (map[string]string, bool, error) {
	draft := cloneInspectParams(current)
	lastID := "action:apply"
	dirty := false

	for {
		applyDetail := "使用下方条件立即执行查询并刷新结果页"
		if dirty {
			applyDetail = "已修改条件，回车立即按新条件一次性重新查询"
		}
		opts := []tui.Option{
			{ID: "action:apply", Label: "▶ 按当前条件重新查询", Detail: applyDetail, IsAction: true},
		}
		byName := make(map[string]protocol.InspectParamSpec, len(sc.Params))
		for _, p := range sc.Params {
			byName[p.Name] = p
			valDisp := formatInspectParamDisplayValue(p, draft[p.Name])
			valTone := tui.ToneDefault
			if strings.TrimSpace(draft[p.Name]) != "" && !strings.EqualFold(strings.TrimSpace(draft[p.Name]), strings.TrimSpace(p.Default)) {
				valTone = tui.ToneInfo
			}
			opts = append(opts, tui.Option{
				ID:          "param:" + p.Name,
				Label:       p.Label,
				Detail:      fmt.Sprintf("当前: %s · %s", valDisp, p.Description),
				Columns:     []string{p.Label, valDisp, p.Description},
				ColumnTones: []tui.CellTone{tui.ToneDefault, valTone, tui.ToneMuted},
			})
		}
		opts = append(opts, tui.Option{
			ID:       "action:reset",
			Label:    "↺ 重置为默认条件",
			Detail:   "恢复全部可选参数默认值（重置后仍需点「▶ 按当前条件重新查询」生效）",
			IsAction: true,
		})

		sel, err := tui.Select(tui.SelectConfig{
			Title:    "调整查询条件 · " + sc.Name,
			Subtitle: tui.PromptHint("可连续修改多项条件后再选顶部「▶ 按当前条件重新查询」（单次落库查询）；Esc 放弃修改返回原结果", "可连续修改多项条件后再选顶部「▶ 按当前条件重新查询」（单次落库查询）；0 放弃修改返回原结果"),
			Headers:  []string{"条件项", "当前值", "说明"},
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil {
			return nil, false, err
		}
		if sel == nil {
			return nil, false, nil
		}
		switch sel.ID {
		case "action:apply":
			return draft, true, nil
		case "action:reset":
			for _, p := range sc.Params {
				if p.Required && strings.TrimSpace(p.Default) == "" {
					continue
				}
				delete(draft, p.Name)
			}
			dirty = true
			lastID = "action:apply"
			notifyInfo("已重置为默认条件，回车「▶ 按当前条件重新查询」生效")
		default:
			if !strings.HasPrefix(sel.ID, "param:") {
				continue
			}
			pname := strings.TrimPrefix(sel.ID, "param:")
			p, ok := byName[pname]
			if !ok {
				continue
			}
			cands := extractInspectParamCandidates(sc.Key, p.Name, resp)
			val, cancelled, perr := promptSingleInspectParamValue(sc.Name, p, draft[p.Name], cands)
			if perr != nil {
				notifyErr(perr)
				continue
			}
			if cancelled {
				continue
			}
			if strings.TrimSpace(val) == "" || (p.Default != "" && strings.EqualFold(strings.TrimSpace(val), strings.TrimSpace(p.Default))) {
				delete(draft, p.Name)
			} else {
				draft[p.Name] = strings.TrimSpace(val)
			}
			dirty = true
			lastID = "action:apply"
		}
	}
}

func showInspectSQLPreview(ctx context.Context, cli *client.Client, key string) error {
	prev, err := cli.PreviewInspectScenarioSQL(ctx, key)
	if err != nil {
		return err
	}
	var sb strings.Builder
	for i, item := range prev.Items {
		if i > 0 {
			sb.WriteString("\n" + strings.Repeat("─", 60) + "\n\n")
		}
		fmt.Fprintf(&sb, "[%s] 版本:%s · 模式:%s · 通道:%s\n",
			item.Title, item.OBVersionRange, item.CompatMode, formatInspectChannelLabel(item.Channel))
		if item.Notes != "" {
			fmt.Fprintf(&sb, "说明: %s\n", item.Notes)
		}
		sb.WriteString("\n" + strings.TrimSpace(item.SQL) + "\n")
	}
	sub := fmt.Sprintf("标识: %s · 作用域: %s · 来源: %s · 一致性: %s",
		prev.ScenarioKey, prev.Scope, prev.Source, prev.Consistency)
	return tui.ShowDetail("场景底层只读 SQL · "+prev.ScenarioName, sub, sb.String())
}

type inspectRenderOptions struct {
	ContentWidth    int    // <= 0 preserves full untruncated width (for 'p' print and piped output)
	OmitAfterTables bool   // hides after_tables full-SQL appendix in interactive TUI, 'p' print, and CLI TTY stdout
	SQLHintMode     string // "" | "tui" | "cli" — appends a 1-line hint when after_tables is omitted
}

func renderInspectResultText(resp *protocol.InspectRunResp) (title, subtitle, body string) {
	return renderInspectResultTextWithOptions(resp, nil, nil, inspectRenderOptions{})
}

func renderInspectResultTextWithParams(resp *protocol.InspectRunResp, paramSpecs []protocol.InspectParamSpec, activeParams map[string]string) (title, subtitle, body string) {
	return renderInspectResultTextWithOptions(resp, paramSpecs, activeParams, inspectRenderOptions{})
}

// renderInspectResultTextForWidth renders an inspect result adapted to contentWidth terminal cells.
// When contentWidth <= 0, full untruncated width is preserved for piped output and lossless text checks.
func renderInspectResultTextForWidth(resp *protocol.InspectRunResp, paramSpecs []protocol.InspectParamSpec, activeParams map[string]string, contentWidth int) (title, subtitle, body string) {
	return renderInspectResultTextWithOptions(resp, paramSpecs, activeParams, inspectRenderOptions{
		ContentWidth: contentWidth,
	})
}

func renderInspectResultTextWithOptions(resp *protocol.InspectRunResp, paramSpecs []protocol.InspectParamSpec, activeParams map[string]string, opts inspectRenderOptions) (title, subtitle, body string) {
	contentWidth := opts.ContentWidth
	targetDisp := resp.ClusterName
	if resp.TenantName != "" {
		targetDisp = tenantref.Format(resp.ClusterName, resp.TenantName)
	}
	title = fmt.Sprintf("运维快查 · %s (%s)", resp.ScenarioName, targetDisp)
	metaParts := []string{
		"OB v" + resp.OBVersion,
	}
	if resp.CompatMode != "" {
		metaParts = append(metaParts, strings.ToUpper(resp.CompatMode))
	}
	metaParts = append(metaParts,
		"通道:"+formatInspectChannelLabel(resp.ExecutedChannel),
		"一致性:"+resp.ReadConsistency,
		"耗时:"+resp.Duration,
		"快照时间:"+formatLocalTime(resp.ExecutedAt, "2006-01-02 15:04:05"),
	)
	if resp.RefreshCooldownSeconds > 0 {
		metaParts = append(metaParts, fmt.Sprintf("刷新冷却中(复用 %ds 前快照，%ds 后可实时刷新)", resp.CacheAgeSeconds, resp.RefreshCooldownSeconds))
	} else if resp.Cached {
		metaParts = append(metaParts, fmt.Sprintf("缓存快照(%ds前)", resp.CacheAgeSeconds))
	}
	subtitle = strings.Join(metaParts, " · ")
	if condLine := formatActiveInspectConditions(paramSpecs, activeParams); condLine != "" {
		subtitle += "\n" + condLine
	}

	var sb strings.Builder
	if len(resp.Summary) > 0 {
		sb.WriteString("【概览摘要】\n")
		parts := make([]string, 0, len(resp.Summary))
		for _, kv := range resp.Summary {
			parts = append(parts, fmt.Sprintf("%s: %s", kv.Label, kv.Value))
		}
		sb.WriteString(formatInspectSummaryLines(parts, contentWidth))
	}
	if len(resp.Warnings) > 0 {
		sb.WriteString("\n【提示与降级说明】\n")
		for _, w := range resp.Warnings {
			sb.WriteString(formatInspectProseLines(w, contentWidth, "  ! ", "    "))
		}
	}
	writeSection := func(sec protocol.InspectTextSection) {
		sb.WriteString("\n")
		sb.WriteString(fmt.Sprintf("【%s】\n", sec.Title))
		if sec.Subtitle != "" {
			sb.WriteString(formatInspectProseLines(sec.Subtitle, contentWidth, "  ", "  "))
		}
		if sec.Body != "" {
			bodyText := sec.Body
			if sec.Position == "after_tables" && contentWidth > 0 {
				bodyText = formatAfterTablesSectionBodyForDisplay(sec.Body, contentWidth)
			}
			sb.WriteString(bodyText)
			if !strings.HasSuffix(bodyText, "\n") {
				sb.WriteString("\n")
			}
		}
	}
	for _, sec := range resp.Sections {
		if sec.Position == "after_tables" {
			continue
		}
		writeSection(sec)
	}
	for _, tbl := range resp.Tables {
		sb.WriteString("\n")
		header := fmt.Sprintf("【%s】(%d 行", tbl.Title, len(tbl.Rows))
		if tbl.Truncated {
			header += ", 已达上限截断"
		}
		header += ")"
		sb.WriteString(header + "\n")
		if tbl.Subtitle != "" {
			sb.WriteString(formatInspectProseLines(tbl.Subtitle, contentWidth, "  ", "  "))
		}
		if len(tbl.Rows) == 0 {
			sb.WriteString("  (无匹配记录)\n")
			continue
		}
		sb.WriteString(renderAlignedInspectTableForWidth(tbl.Columns, tbl.Rows, tbl.Align, contentWidth))
	}
	omittedAfterTables := false
	for _, sec := range resp.Sections {
		if sec.Position != "after_tables" {
			continue
		}
		if opts.OmitAfterTables {
			omittedAfterTables = true
			continue
		}
		writeSection(sec)
	}
	if opts.OmitAfterTables {
		sqlItems := collectInspectSQLItems(resp)
		if len(sqlItems) > 0 {
			var hint string
			switch opts.SQLHintMode {
			case "cli":
				hint = fmt.Sprintf("提示: 本次共采集 %d 条完整 SQL，可使用 -o <文件> / --json 导出或通过管道输出查看完整 SQL，也可进入交互模式按 v 定位复制", len(sqlItems))
			default:
				hint = fmt.Sprintf("提示: 本次共采集 %d 条完整 SQL，按 v 可即时筛选查看、一键复制或保存单条 .sql 文件（按 e 导出文件保留全部 SQL）", len(sqlItems))
			}
			sb.WriteString("\n")
			sb.WriteString(formatInspectProseLines(hint, contentWidth, "", ""))
		} else if omittedAfterTables {
			var hint string
			switch opts.SQLHintMode {
			case "cli":
				hint = "提示: 完整文本清单已默认折叠，可使用 -o <文件> / --json 导出或通过管道输出查看"
			default:
				hint = "提示: 完整文本清单已默认折叠，可按 e 导出文件查看"
			}
			sb.WriteString("\n")
			sb.WriteString(formatInspectProseLines(hint, contentWidth, "", ""))
		}
	}
	return title, subtitle, sb.String()
}

func formatInspectSummaryLines(parts []string, maxWidth int) string {
	if len(parts) == 0 {
		return ""
	}
	const (
		indent     = "  "
		contIndent = "    "
		sep        = "  |  "
	)
	if maxWidth <= 0 {
		return indent + strings.Join(parts, sep) + "\n"
	}
	if maxWidth < 32 {
		maxWidth = 32
	}
	sepW := tui.DisplayWidth(sep)
	indentW := tui.DisplayWidth(indent)
	var lines []string
	cur := ""
	curW := 0

	flushCur := func() {
		if cur != "" {
			lines = append(lines, cur)
			cur = ""
			curW = 0
		}
	}

	for _, part := range parts {
		pw := tui.DisplayWidth(part)
		if cur != "" && curW+sepW+pw <= maxWidth {
			cur += sep + part
			curW += sepW + pw
			continue
		}
		flushCur()
		if indentW+pw <= maxWidth {
			cur = indent + part
			curW = indentW + pw
			continue
		}
		// Single summary entry wider than viewport (e.g. active user breakdown): wrap cleanly at " · ".
		if strings.Contains(part, " · ") {
			lines = append(lines, wrapInspectTokenizedLine(part, " · ", maxWidth, indent, contIndent)...)
		} else {
			lines = append(lines, indent+part)
		}
	}
	flushCur()
	return strings.Join(lines, "\n") + "\n"
}

func wrapInspectTokenizedLine(text, sep string, maxWidth int, firstPrefix, contPrefix string) []string {
	if maxWidth <= 0 || tui.DisplayWidth(firstPrefix+text) <= maxWidth {
		return []string{firstPrefix + text}
	}
	parts := strings.Split(text, sep)
	if len(parts) <= 1 {
		return strings.Split(wrapInspectDisplayLineWithPrefix(text, maxWidth, firstPrefix, contPrefix), "\n")
	}
	sepW := tui.DisplayWidth(sep)
	var lines []string
	cur := firstPrefix
	hasToken := false
	for _, p := range parts {
		pw := tui.DisplayWidth(p)
		if !hasToken {
			if tui.DisplayWidth(cur)+pw <= maxWidth {
				cur += p
				hasToken = true
			} else {
				wrapped := strings.Split(wrapInspectDisplayLineWithPrefix(p, maxWidth, firstPrefix, contPrefix), "\n")
				lines = append(lines, wrapped[:len(wrapped)-1]...)
				cur = wrapped[len(wrapped)-1]
				hasToken = true
			}
			continue
		}
		if tui.DisplayWidth(cur)+sepW+pw <= maxWidth {
			cur += sep + p
			continue
		}
		lines = append(lines, cur)
		if tui.DisplayWidth(contPrefix)+pw <= maxWidth {
			cur = contPrefix + p
		} else {
			wrapped := strings.Split(wrapInspectDisplayLineWithPrefix(p, maxWidth, contPrefix, contPrefix), "\n")
			lines = append(lines, wrapped[:len(wrapped)-1]...)
			cur = wrapped[len(wrapped)-1]
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func formatInspectProseLines(text string, maxWidth int, firstPrefix, contPrefix string) string {
	if maxWidth <= 0 || tui.DisplayWidth(firstPrefix+text) <= maxWidth {
		return firstPrefix + text + "\n"
	}
	if strings.Contains(text, " · ") {
		return strings.Join(wrapInspectTokenizedLine(text, " · ", maxWidth, firstPrefix, contPrefix), "\n") + "\n"
	}
	return wrapInspectDisplayLineWithPrefix(text, maxWidth, firstPrefix, contPrefix) + "\n"
}

func wrapInspectDisplayLineWithPrefix(text string, maxWidth int, firstPrefix, contPrefix string) string {
	wrapped := wrapInspectDisplayLine(text, maxWidth, contPrefix)
	if firstPrefix == contPrefix {
		return wrapped
	}
	lines := strings.Split(wrapped, "\n")
	if len(lines) == 0 {
		return firstPrefix
	}
	lines[0] = firstPrefix + strings.TrimPrefix(lines[0], contPrefix)
	return strings.Join(lines, "\n")
}

const minShrinkableInspectColWidth = 24

func isShrinkableInspectTextColumn(header string, rightAlign bool) bool {
	if rightAlign {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(header))
	if lower == "" {
		return false
	}
	for _, forbid := range []string{
		"sql_id", "tx_id", "session_id", "task_id", "table_id", "tenant_id",
		"会话id", "事务id", "任务id", "表id", "表 id", "主表id", "索引表id", "sid",
		"节点", "客户端", "ip", "addr", "host", "port", "时间", "time",
	} {
		if strings.Contains(lower, forbid) {
			return false
		}
	}
	for _, kw := range []string{
		"摘要", "说明", "详情", "附加信息", "备注", "描述",
		"summary", "detail", "description", "remark", "note", "comment",
		"message", "sql_text", "query_sql", "extra",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

var reInspectNumericCell = regexp.MustCompile(`^(?:-|\d[\d,]*(?:\.\d+)?(?:\s*(?:%|B|KiB|MiB|GiB|TiB|KB|MB|GB|TB|K|M|G|T|C|s|ms|us))?|\d+h\d+m\d+s|\d+m\d+s)$`)

func isNumericLikeColumn(rows [][]string, colIdx int) bool {
	seenNonDash := false
	for _, r := range rows {
		if colIdx >= len(r) {
			continue
		}
		v := strings.TrimSpace(r[colIdx])
		if v == "" || v == "-" {
			continue
		}
		seenNonDash = true
		if !reInspectNumericCell.MatchString(v) {
			return false
		}
	}
	return seenNonDash
}

func padDisplayCell(s string, width int, rightAlign bool) string {
	s = tui.TruncateWidth(s, width)
	w := tui.DisplayWidth(s)
	if w >= width {
		return s
	}
	pad := strings.Repeat(" ", width-w)
	if rightAlign {
		return pad + s
	}
	return s + pad
}

func sanitizeInspectCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return s
}

// renderAlignedInspectTable formats an inspect table using exact CJK terminal cell widths
// (no text/tabwriter byte/rune drift) without truncating any columns.
func renderAlignedInspectTable(cols []string, rows [][]string, align []string) string {
	return renderAlignedInspectTableForWidth(cols, rows, align, 0)
}

// renderAlignedInspectTableForWidth formats an inspect table using exact CJK terminal cell widths.
// When maxWidth > 0 and the table exceeds maxWidth, only designated long summary/description text columns
// are moderately narrowed (never numeric or core identifier columns) down to minShrinkableInspectColWidth.
func renderAlignedInspectTableForWidth(cols []string, rows [][]string, align []string, maxWidth int) string {
	numCols := len(cols)
	for _, r := range rows {
		if len(r) > numCols {
			numCols = len(r)
		}
	}
	if numCols == 0 {
		return ""
	}

	cleanCols := make([]string, numCols)
	widths := make([]int, numCols)
	for i := 0; i < numCols; i++ {
		if i < len(cols) {
			cleanCols[i] = sanitizeInspectCell(cols[i])
		}
		w := tui.DisplayWidth(cleanCols[i])
		if w < 2 {
			w = 2
		}
		widths[i] = w
	}

	cleanRows := make([][]string, len(rows))
	for ri, r := range rows {
		vals := make([]string, numCols)
		for ci := 0; ci < numCols; ci++ {
			if ci < len(r) {
				vals[ci] = sanitizeInspectCell(r[ci])
			} else {
				vals[ci] = "-"
			}
			if w := tui.DisplayWidth(vals[ci]); w > widths[ci] {
				widths[ci] = w
			}
		}
		cleanRows[ri] = vals
	}

	rightAlign := make([]bool, numCols)
	for ci := 0; ci < numCols; ci++ {
		if ci < len(align) && strings.TrimSpace(align[ci]) != "" {
			rightAlign[ci] = strings.EqualFold(strings.TrimSpace(align[ci]), "right")
		} else {
			rightAlign[ci] = isNumericLikeColumn(cleanRows, ci)
		}
	}

	if maxWidth > 0 {
		totalW := tui.ColumnsTotalWidth(widths, 2)
		if totalW > maxWidth {
			shrinkable := make([]int, 0, numCols)
			for ci := 0; ci < numCols; ci++ {
				if isShrinkableInspectTextColumn(cleanCols[ci], rightAlign[ci]) && widths[ci] > minShrinkableInspectColWidth {
					shrinkable = append(shrinkable, ci)
				}
			}
			for totalW > maxWidth && len(shrinkable) > 0 {
				widestIdx := -1
				widestVal := minShrinkableInspectColWidth
				for _, ci := range shrinkable {
					if widths[ci] > widestVal {
						widestVal = widths[ci]
						widestIdx = ci
					}
				}
				if widestIdx == -1 {
					break
				}
				widths[widestIdx]--
				totalW--
			}
		}
	}

	const gap = "  "
	var sb strings.Builder
	if len(cols) > 0 {
		hdrParts := make([]string, numCols)
		sepParts := make([]string, numCols)
		for ci := 0; ci < numCols; ci++ {
			hdrParts[ci] = padDisplayCell(cleanCols[ci], widths[ci], rightAlign[ci])
			sepParts[ci] = strings.Repeat("-", widths[ci])
		}
		sb.WriteString(strings.TrimRight(strings.Join(hdrParts, gap), " ") + "\n")
		sb.WriteString(strings.TrimRight(strings.Join(sepParts, gap), " ") + "\n")
	}
	for _, vals := range cleanRows {
		parts := make([]string, numCols)
		for ci := 0; ci < numCols; ci++ {
			parts[ci] = padDisplayCell(vals[ci], widths[ci], rightAlign[ci])
		}
		sb.WriteString(strings.TrimRight(strings.Join(parts, gap), " ") + "\n")
	}
	return sb.String()
}

func formatAfterTablesSectionBodyForDisplay(body string, maxWidth int) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return ""
	}
	if maxWidth <= 0 {
		return body
	}
	blocks := strings.Split(trimmed, "\n\n")
	structured := len(blocks) > 0
	for _, b := range blocks {
		lines := strings.Split(strings.TrimSpace(b), "\n")
		if len(lines) < 2 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "#") {
			structured = false
			break
		}
	}
	if !structured {
		return body
	}
	outBlocks := make([]string, 0, len(blocks))
	for _, b := range blocks {
		lines := strings.Split(strings.TrimSpace(b), "\n")
		var rendered []string
		hdr := strings.TrimSpace(lines[0])
		if strings.Contains(hdr, " · ") && tui.DisplayWidth(hdr) > maxWidth {
			rendered = append(rendered, wrapInspectTokenizedLine(hdr, " · ", maxWidth, "", "  ")...)
		} else {
			rendered = append(rendered, hdr)
		}
		for _, line := range lines[1:] {
			rendered = append(rendered, wrapInspectDisplayLine(line, maxWidth, "  "))
		}
		outBlocks = append(outBlocks, strings.Join(rendered, "\n"))
	}
	return strings.Join(outBlocks, "\n\n")
}

// wrapInspectDisplayLine wraps one logical line at maxWidth terminal columns for TUI display only.
func wrapInspectDisplayLine(text string, maxWidth int, indent string) string {
	text = strings.TrimRight(text, " \t")
	if strings.TrimSpace(text) == "" {
		return indent + "-"
	}
	if maxWidth < 20 {
		maxWidth = 20
	}
	limit := maxWidth - tui.DisplayWidth(indent)
	if limit < 16 {
		limit = 16
	}
	runes := []rune(text)
	var lines []string
	start := 0
	for start < len(runes) {
		if start > 0 {
			for start < len(runes) && runes[start] == ' ' {
				start++
			}
			if start >= len(runes) {
				break
			}
		}
		w := 0
		end := start
		lastBreak := -1
		for end < len(runes) {
			rw := tui.DisplayWidth(string(runes[end]))
			if w+rw > limit && end > start {
				break
			}
			w += rw
			if runes[end] == ' ' || runes[end] == ',' {
				lastBreak = end
			}
			end++
		}
		if end < len(runes) && lastBreak > start+(end-start)/3 {
			if runes[lastBreak] == ',' {
				end = lastBreak + 1
			} else {
				end = lastBreak
			}
		}
		lines = append(lines, indent+strings.TrimRight(string(runes[start:end]), " "))
		start = end
	}
	return strings.Join(lines, "\n")
}

func promptAndExportInspectResult(resp *protocol.InspectRunResp) (string, error) {
	fmtSel, err := tui.Select(tui.SelectConfig{
		Title:    "选择导出格式",
		Subtitle: "多区块结果导出 Excel 时自动分 Sheet 保存",
		Options: []tui.Option{
			{ID: "xlsx", Label: "Excel 工作簿 (.xlsx)", Detail: "自动分 Sheet、表头加粗筛选、免中文乱码"},
			{ID: "csv", Label: "CSV 表格 (.csv)", Detail: "UTF-8 BOM，兼容 Excel/WPS"},
			{ID: "md", Label: "Markdown 表格 (.md)", Detail: "适合粘贴进工单与文档"},
			{ID: "txt", Label: "对齐纯文本 (.txt)", Detail: "纯文本对齐报表"},
			{ID: "json", Label: "结构化 JSON (.json)", Detail: "保留完整摘要、告警与多表结构"},
		},
	})
	if err != nil || fmtSel == nil {
		return "", tui.ErrCancelled
	}
	targetSlug := resp.ClusterName
	if resp.TenantName != "" {
		targetSlug = resp.TenantName + "_" + resp.ClusterName
	}
	targetSlug = strings.NewReplacer("/", "_", "#", "_", " ", "_").Replace(targetSlug)
	defaultName := fmt.Sprintf("inspect_%s_%s_%s.%s",
		resp.ScenarioKey, targetSlug, formatLocalTime(resp.ExecutedAt, "20060102_150405"), fmtSel.ID)

	outPath, cancelled, err := askInput("导出文件路径", "输入保存路径或直接回车使用默认文件名", defaultName, defaultName, validateNonEmpty("导出路径"))
	if err != nil {
		return "", err
	}
	if cancelled {
		return "", tui.ErrCancelled
	}
	absPath, err := filepath.Abs(strings.TrimSpace(outPath))
	if err != nil {
		return "", err
	}
	if err := exportInspectResultToFile(resp, absPath, fmtSel.ID); err != nil {
		return "", err
	}
	return absPath, nil
}

func exportInspectResultToFile(resp *protocol.InspectRunResp, outPath, explicitFormat string) error {
	format := strings.ToLower(strings.TrimSpace(explicitFormat))
	if format == "" {
		format = quickexport.FormatFromPath(outPath)
	}
	switch format {
	case "xlsx", "csv", "md", "txt", "json":
	default:
		return fmt.Errorf("不支持的导出格式 %q（支持 xlsx / csv / md / txt / json）", format)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	if format == "json" {
		b, err := json.MarshalIndent(resp, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(outPath, append(b, '\n'), 0o644)
	}

	var tables []quickexport.TableResult
	if len(resp.Summary) > 0 {
		sumRows := make([][]quickexport.CellValue, 0, len(resp.Summary)+len(resp.Warnings)+3)
		sumRows = append(sumRows,
			[]quickexport.CellValue{{Text: "场景"}, {Text: resp.ScenarioName + " (" + resp.ScenarioKey + ")"}},
			[]quickexport.CellValue{{Text: "目标"}, {Text: formatInspectTargetLabel(resp)}},
			[]quickexport.CellValue{{Text: "快照时间"}, {Text: formatLocalTime(resp.ExecutedAt, "2006-01-02 15:04:05")}},
		)
		for _, kv := range resp.Summary {
			sumRows = append(sumRows, []quickexport.CellValue{{Text: kv.Label}, {Text: kv.Value}})
		}
		for _, w := range resp.Warnings {
			sumRows = append(sumRows, []quickexport.CellValue{{Text: "提示"}, {Text: w}})
		}
		tables = append(tables, quickexport.TableResult{
			Name:    "概览摘要",
			Columns: []string{"指标", "值"},
			Rows:    sumRows,
		})
	}
	for _, t := range resp.Tables {
		qRows := make([][]quickexport.CellValue, 0, len(t.Rows))
		for _, r := range t.Rows {
			qr := make([]quickexport.CellValue, len(t.Columns))
			for i := range t.Columns {
				if i < len(r) {
					qr[i] = quickexport.CellValue{Text: r[i]}
				}
			}
			qRows = append(qRows, qr)
		}
		tables = append(tables, quickexport.TableResult{
			Name:       t.Title,
			CompatMode: resp.CompatMode,
			Columns:    t.Columns,
			Rows:       qRows,
		})
	}
	var txtAfterSections []protocol.InspectTextSection
	for _, sec := range resp.Sections {
		if sec.Position != "after_tables" || strings.TrimSpace(sec.Body) == "" {
			continue
		}
		if format == "txt" {
			// For .txt exports, append raw multiline SQL blocks directly after ASCII tables so
			// line breaks and single-line '--' comments are never flattened into single-line cells.
			txtAfterSections = append(txtAfterSections, sec)
			continue
		}
		blocks := strings.Split(strings.TrimSpace(sec.Body), "\n\n")
		structured := len(blocks) > 0
		for _, b := range blocks {
			lines := strings.Split(strings.TrimSpace(b), "\n")
			if len(lines) < 2 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "#") {
				structured = false
				break
			}
		}
		if structured {
			qRows := make([][]quickexport.CellValue, 0, len(blocks))
			for _, b := range blocks {
				lines := strings.Split(strings.TrimSpace(b), "\n")
				hdr := strings.TrimSpace(lines[0])
				// Preserve exact raw SQL lines without injecting spaces at artificial wrap boundaries.
				rawBody := strings.Join(lines[1:], "\n")
				qRows = append(qRows, []quickexport.CellValue{
					{Text: hdr},
					{Text: rawBody},
				})
			}
			tables = append(tables, quickexport.TableResult{
				Name:       sec.Title,
				CompatMode: resp.CompatMode,
				Columns:    []string{"条目摘要", "完整内容"},
				Rows:       qRows,
			})
		} else {
			qRows := make([][]quickexport.CellValue, 0, len(blocks))
			for _, b := range blocks {
				qRows = append(qRows, []quickexport.CellValue{{Text: strings.TrimSpace(b)}})
			}
			tables = append(tables, quickexport.TableResult{
				Name:       sec.Title,
				CompatMode: resp.CompatMode,
				Columns:    []string{"内容"},
				Rows:       qRows,
			})
		}
	}
	if len(tables) == 0 && len(txtAfterSections) == 0 {
		tables = append(tables, quickexport.TableResult{
			Name:    resp.ScenarioName,
			Columns: []string{"状态"},
			Rows:    [][]quickexport.CellValue{{{Text: "无结果"}}},
		})
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	if len(tables) > 0 {
		if err := quickexport.WriteTables(f, format, tables, false); err != nil {
			_ = f.Close()
			return err
		}
	}
	for _, sec := range txtAfterSections {
		if _, err := fmt.Fprintf(f, "\n=== %s ===\n", sec.Title); err != nil {
			_ = f.Close()
			return err
		}
		if sec.Subtitle != "" {
			if _, err := fmt.Fprintf(f, "%s\n", sec.Subtitle); err != nil {
				_ = f.Close()
				return err
			}
		}
		raw := strings.TrimRight(sec.Body, "\n") + "\n"
		if _, err := fmt.Fprint(f, "\n"+raw); err != nil {
			_ = f.Close()
			return err
		}
	}
	return f.Close()
}

func formatInspectTargetLabel(resp *protocol.InspectRunResp) string {
	if resp.TenantName != "" {
		return tenantref.Format(resp.ClusterName, resp.TenantName)
	}
	return resp.ClusterName
}

func formatInspectChannelLabel(ch string) string {
	switch ch {
	case "sys":
		return "sys(优先只读)"
	case "sys_ro":
		return "sys只读"
	case "sys_admin":
		return "sys主账号(只读护栏)"
	case "tenant_admin":
		return "租户管理员(只读护栏)"
	case "tenant_ro":
		return "租户只读"
	default:
		return ch
	}
}

// ============================================================================
// Admin Management Menus (Policy, Role Visibility, Custom Scenario CRUD)
// ============================================================================

func runInspectManageMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) (bool, error) {
	pop := tui.PushBreadcrumb("场景管理与授权")
	defer pop()

	var scenarios []protocol.InspectScenarioInfo
	needFetch := true
	mutated := false
	lastID := ""

	for {
		if needFetch {
			fetched, err := cli.ListInspectScenarios(ctx, true, "")
			if err != nil {
				return mutated, err
			}
			scenarios = fetched
			needFetch = false
		}

		opts := []tui.Option{
			{ID: "action:add", Label: "+ 新增自定义查询场景", Detail: "配置只读 SQL 变体、上下文变量、安全入参与开放角色", IsAction: true},
		}
		byKey := make(map[string]protocol.InspectScenarioInfo, len(scenarios))
		for _, sc := range scenarios {
			byKey[sc.Key] = sc
			stLabel := "已启用"
			stTone := tui.ToneSuccess
			if !sc.Enabled {
				stLabel = "已停用"
				stTone = tui.ToneWarn
			}
			scopeLabel := "租户级"
			if sc.Scope == "cluster" {
				scopeLabel = "集群级"
			}
			srcLabel := "内置"
			if sc.Source == "custom" {
				srcLabel = "自定义"
			}
			opts = append(opts, tui.Option{
				ID:          "sc:" + sc.Key,
				Label:       sc.Name,
				Detail:      fmt.Sprintf("%s · 角色:%s · %s", sc.Key, strings.Join(sc.AllowedRoles, ","), stLabel),
				Columns:     []string{sc.Name, sc.Key, scopeLabel, srcLabel, stLabel, strings.Join(sc.AllowedRoles, ",")},
				ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneMuted, tui.ToneInfo, tui.ToneMuted, stTone, tui.ToneDefault},
			})
		}

		sel, err := tui.Select(tui.SelectConfig{
			Title:        "运维快查 · 场景管理与授权",
			Subtitle:     fmt.Sprintf("共 %d 个场景（生产环境下变更自定义场景与角色授权需验证 Vault 口令）", len(scenarios)),
			Headers:      []string{"场景名称", "标识", "作用域", "来源", "状态", "开放角色"},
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
			needFetch = true
			continue
		}
		lastID = sel.ID

		if sel.ID == "action:add" {
			saved, err := runInspectCustomEditorWizard(ctx, cli, nil)
			if err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
				continue
			}
			if saved != nil {
				notifyOK("已新增自定义场景「%s」", saved.Name)
				mutated = true
				needFetch = true
			}
			continue
		}

		key := strings.TrimPrefix(sel.ID, "sc:")
		sc, ok := byKey[key]
		if !ok {
			continue
		}
		changed, err := runInspectScenarioAdminDetail(ctx, cli, sc)
		if err != nil && !errors.Is(err, tui.ErrCancelled) {
			notifyErr(err)
		}
		if changed {
			mutated = true
			needFetch = true
		}
	}
}

func runInspectScenarioAdminDetail(ctx context.Context, cli *client.Client, sc protocol.InspectScenarioInfo) (bool, error) {
	pop := tui.PushBreadcrumb(sc.Name)
	defer pop()

	mutated := false
	lastID := ""
	for {
		stText := "已启用"
		toggleLabel := "停用该场景"
		if !sc.Enabled {
			stText = "已停用"
			toggleLabel = "启用该场景"
		}
		sub := fmt.Sprintf("标识 %s · 来源 %s · 作用域 %s · 通道 %s · 状态 %s · 开放角色 %s",
			sc.Key, sc.Source, sc.Scope, formatInspectChannelLabel(sc.Channel), stText, strings.Join(sc.AllowedRoles, ","))
		if sc.UpdatedAt != "" {
			sub += " · 更新于 " + formatLocalTimestampStr(sc.UpdatedAt, "2006-01-02 15:04:05")
		}

		opts := []tui.Option{
			{ID: "toggle", Label: toggleLabel, Detail: "控制所有角色是否可运行该场景（持久化保存，重启不复活）"},
			{ID: "roles", Label: "调整开放角色权限", Detail: "勾选允许使用此场景的角色（admin 始终保有权限）"},
			{ID: "sql", Label: "查看底层只读 SQL", Detail: "只读展示各版本/模式对应的 SQL 语句"},
		}
		if sc.Source == "custom" {
			opts = append(opts,
				tui.Option{ID: "edit", Label: "编辑自定义场景配置与 SQL", Detail: "修改名称、通道、超时、安全入参或 SQL 变体"},
				tui.Option{ID: "delete", Label: "删除自定义场景", Detail: "永久删除该自定义场景配置"},
			)
		}

		sel, err := tui.Select(tui.SelectConfig{
			Title:    "场景配置 · " + sc.Name,
			Subtitle: sub,
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return mutated, err
		}
		lastID = sel.ID

		switch sel.ID {
		case "toggle":
			nextEnabled := !sc.Enabled
			updated, err := callWithVaultGuard(ctx, "更新运维快查场景启停状态", func(gctx context.Context) (*protocol.InspectScenarioInfo, error) {
				return cli.UpdateInspectScenarioPolicy(gctx, sc.Key, protocol.InspectPolicyUpdateReq{
					Enabled: &nextEnabled,
				})
			})
			if err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
				continue
			}
			if updated != nil {
				sc = *updated
			} else {
				sc.Enabled = nextEnabled
			}
			mutated = true
			notifyOK("已更新场景状态为 %s", map[bool]string{true: "已启用", false: "已停用"}[sc.Enabled])

		case "roles":
			initSel := map[string]bool{}
			for _, r := range sc.AllowedRoles {
				initSel[r] = true
			}
			picked, cancelled, err := tui.SelectMulti(
				"调整场景开放角色 · "+sc.Name,
				"admin 角色始终可用；勾选额外向 operator / viewer 开放的角色",
				[]tui.Option{
					{ID: "operator", Label: "operator（运维/研发操作角色）", Detail: "允许运维/测试账号使用该只读场景"},
					{ID: "viewer", Label: "viewer（只读查看角色）", Detail: "允许只读账号使用该只读场景"},
				},
				initSel,
			)
			if err != nil {
				notifyErr(err)
				continue
			}
			if cancelled {
				continue
			}
			roles := []string{"admin"}
			for _, o := range picked {
				roles = append(roles, o.ID)
			}
			updated, err := callWithVaultGuard(ctx, "调整运维快查场景角色授权", func(gctx context.Context) (*protocol.InspectScenarioInfo, error) {
				return cli.UpdateInspectScenarioPolicy(gctx, sc.Key, protocol.InspectPolicyUpdateReq{
					AllowedRoles: roles,
				})
			})
			if err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
				continue
			}
			if updated != nil {
				sc = *updated
			} else {
				sc.AllowedRoles = roles
			}
			mutated = true
			notifyOK("已更新开放角色为: %s", strings.Join(sc.AllowedRoles, ", "))

		case "sql":
			if err := showInspectSQLPreview(ctx, cli, sc.Key); err != nil {
				notifyErr(err)
			}

		case "edit":
			saved, err := runInspectCustomEditorWizard(ctx, cli, &sc)
			if err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
				continue
			}
			if saved != nil {
				sc = *saved
				mutated = true
				notifyOK("已更新自定义场景「%s」", sc.Name)
			}

		case "delete":
			ok, err := tui.PromptTypedConfirm(
				"删除自定义场景确认",
				fmt.Sprintf("即将永久删除自定义运维快查场景「%s」(%s)。", sc.Name, sc.Key),
				sc.Key,
			)
			if err != nil || !ok {
				continue
			}
			err = execWithVaultGuard(ctx, "删除自定义运维快查场景", func(gctx context.Context) error {
				return cli.DeleteInspectScenario(gctx, sc.Key)
			})
			if err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					notifyErr(err)
				}
				continue
			}
			notifyOK("已删除自定义场景 %s", sc.Key)
			return true, nil
		}
	}
}

func runInspectCustomEditorWizard(ctx context.Context, cli *client.Client, existing *protocol.InspectScenarioInfo) (*protocol.InspectScenarioInfo, error) {
	pop := tui.PushBreadcrumb("自定义场景编辑")
	defer pop()

	req := protocol.InspectUpsertScenarioReq{
		Category:       "自定义",
		Consistency:    "auto",
		TimeoutSeconds: inspect.DefaultTimeoutSeconds,
		MaxRows:        inspect.DefaultMaxRows,
		AllowedRoles:   []string{"admin"},
	}
	enabledTrue := true
	req.Enabled = &enabledTrue

	if existing != nil {
		req.Key = existing.Key
		req.Name = existing.Name
		req.Scope = existing.Scope
		req.Category = existing.Category
		req.Description = existing.Description
		req.Channel = existing.Channel
		req.Consistency = existing.Consistency
		req.TimeoutSeconds = existing.TimeoutSeconds
		req.MaxRows = existing.MaxRows
		req.AllowedRoles = append([]string(nil), existing.AllowedRoles...)
		e := existing.Enabled
		req.Enabled = &e
		req.Params = append([]protocol.InspectParamSpec(nil), existing.Params...)
		req.Variants = append([]protocol.InspectSQLVariant(nil), existing.Variants...)
	}

	// Step 1: Key (immutable on edit)
	if existing == nil {
		key, cancelled, err := askInput("场景唯一标识 (key)", "小写字母开头，仅含小写字母/数字/下划线/短横线，如 custom_slow_sql", "custom_slow_sql", req.Key, func(raw string) error {
			if err := inspect.ValidateScenarioKey(raw); err != nil {
				return err
			}
			if inspect.IsBuiltinKey(raw) {
				return fmt.Errorf("标识 %q 与内置场景冲突，请换一个名称", raw)
			}
			return nil
		})
		if err != nil || cancelled {
			return nil, tui.ErrCancelled
		}
		req.Key = strings.TrimSpace(key)
	}

	// Step 2: Name & Scope & Description
	name, cancelled, err := askInput("场景显示名称", "在运维快查列表中展示的中文名称", "慢 SQL 汇总排查", req.Name, validateNonEmpty("场景名称"))
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	req.Name = strings.TrimSpace(name)

	if existing == nil {
		scopeSel, err := tui.Select(tui.SelectConfig{
			Title: "选择场景作用域",
			Options: []tui.Option{
				{ID: "tenant", Label: "租户级 (tenant)", Detail: "执行时选择目标业务租户，支持 {{tenant_name}} / {{tenant_id}}"},
				{ID: "cluster", Label: "集群级 (cluster)", Detail: "执行时选择目标集群，固定经集群 sys 通道执行"},
			},
			CursorID: req.Scope,
		})
		if err != nil || scopeSel == nil {
			return nil, tui.ErrCancelled
		}
		req.Scope = scopeSel.ID
		if req.Scope == "tenant" {
			req.AllowedRoles = []string{"admin", "operator", "viewer"}
		}
	}

	cat, cancelled, err := askInput("分类标签（可选）", "留空默认「自定义」", "自定义", req.Category, nil)
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	req.Category = strings.TrimSpace(cat)
	if req.Category == "" {
		req.Category = "自定义"
	}

	desc, cancelled, err := askInput("场景说明（可选）", "简要说明用途与注意事项", "", req.Description, nil)
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	req.Description = strings.TrimSpace(desc)

	// Step 3: Channel & Consistency
	if req.Scope == "cluster" {
		req.Channel = "sys"
	} else {
		chSel, err := tui.Select(tui.SelectConfig{
			Title: "选择默认执行通道",
			Options: []tui.Option{
				{ID: "sys", Label: "集群 sys 通道（优先 sys 只读，未配则安全回退 sys 主账号）", Detail: "适合查 CDB_*/GV$* 等全局系统视图"},
				{ID: "tenant_admin", Label: "租户管理员通道（强制只读会话护栏）", Detail: "适合查租户内 DBA_*/GV$* 视图"},
				{ID: "tenant_ro", Label: "租户只读账号通道", Detail: "仅使用租户已纳管的 readonly 账号"},
			},
			CursorID: req.Channel,
		})
		if err != nil || chSel == nil {
			return nil, tui.ErrCancelled
		}
		req.Channel = chSel.ID
	}

	consSel, err := tui.Select(tui.SelectConfig{
		Title: "选择读写一致性策略",
		Options: []tui.Option{
			{ID: "auto", Label: "自动（生产只读/viewer 弱读，sys 强一致）", Detail: "推荐默认策略"},
			{ID: "strong", Label: "强一致读 (STRONG)", Detail: "适合实时锁/会话/DDL 元数据排查"},
			{ID: "weak", Label: "弱读 (WEAK)", Detail: "适合大表空间/统计类查询降低主副本影响"},
		},
		CursorID: req.Consistency,
	})
	if err != nil || consSel == nil {
		return nil, tui.ErrCancelled
	}
	req.Consistency = consSel.ID

	// Step 4: Guardrails (timeout, maxRows) & Roles
	timeoutStr, cancelled, err := askInput("查询超时（秒）", "允许范围 1~120，默认 30", "30", strconv.Itoa(req.TimeoutSeconds), func(raw string) error {
		v, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || v < inspect.MinTimeoutSeconds || v > inspect.MaxTimeoutSeconds {
			return fmt.Errorf("请输入 %d~%d 之间的整数", inspect.MinTimeoutSeconds, inspect.MaxTimeoutSeconds)
		}
		return nil
	})
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	req.TimeoutSeconds, _ = strconv.Atoi(strings.TrimSpace(timeoutStr))

	maxRowStr, cancelled, err := askInput("最大返回行数", "允许范围 1~2000，默认 500", "500", strconv.Itoa(req.MaxRows), func(raw string) error {
		v, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || v < inspect.MinMaxRows || v > inspect.MaxMaxRows {
			return fmt.Errorf("请输入 %d~%d 之间的整数", inspect.MinMaxRows, inspect.MaxMaxRows)
		}
		return nil
	})
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	req.MaxRows, _ = strconv.Atoi(strings.TrimSpace(maxRowStr))

	initRoles := map[string]bool{}
	for _, r := range req.AllowedRoles {
		initRoles[r] = true
	}
	pickedRoles, cancelled, err := tui.SelectMulti(
		"配置开放角色",
		"admin 始终可用；按需勾选额外向 operator / viewer 开放的角色",
		[]tui.Option{
			{ID: "operator", Label: "operator（运维/研发操作角色）"},
			{ID: "viewer", Label: "viewer（只读查看角色）"},
		},
		initRoles,
	)
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	req.AllowedRoles = []string{"admin"}
	for _, o := range pickedRoles {
		req.AllowedRoles = append(req.AllowedRoles, o.ID)
	}

	// Step 5: Optional typed parameters & SQL variants loop
	for {
		sub := fmt.Sprintf("已配置入参 %d 个 · SQL 变体 %d 条\n可用内置变量: {{cluster_name}} {{tenant_name}} {{tenant_id}} {{compat_mode}} {{ob_version}}",
			len(req.Params), len(req.Variants))
		opts := []tui.Option{
			{ID: "add_variant", Label: "+ 添加 SQL 变体（按 OB 版本 / 模式挂载只读 SQL）", Detail: fmt.Sprintf("当前已有 %d 条变体（至少需要 1 条）", len(req.Variants)), IsAction: true},
			{ID: "add_param", Label: "+ 添加用户输入参数（整数 Top N / 关键字过滤）", Detail: fmt.Sprintf("当前已有 %d 个自定义参数", len(req.Params)), IsAction: true},
		}
		for i, v := range req.Variants {
			title := v.Title
			if title == "" {
				title = fmt.Sprintf("变体 #%d", i+1)
			}
			opts = append(opts, tui.Option{
				ID:     fmt.Sprintf("del_var:%d", i),
				Label:  fmt.Sprintf("SQL 变体: %s [OB %s / %s]", title, v.OBVersionRange, v.CompatMode),
				Detail: "回车可移除该条变体 · " + inspect.TruncateSingleLine(v.SQL, 52),
			})
		}
		for i, p := range req.Params {
			opts = append(opts, tui.Option{
				ID:     fmt.Sprintf("del_param:%d", i),
				Label:  fmt.Sprintf("入参: {{%s}} (%s, 默认:%s)", p.Name, p.Type, p.Default),
				Detail: "回车可移除该入参 · " + p.Label,
			})
		}
		opts = append(opts, tui.Option{
			ID:     "submit",
			Label:  "确认校验并保存自定义场景",
			Detail: "服务端将执行静态只读 SQL 校验并持久化落库",
		})

		sel, err := tui.Select(tui.SelectConfig{
			Title:    "配置入参与 SQL 变体 · " + req.Name,
			Subtitle: sub,
			Options:  opts,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return nil, tui.ErrCancelled
		}

		switch {
		case sel.ID == "add_param":
			p, err := promptCustomInspectParam()
			if err == nil && p != nil {
				req.Params = append(req.Params, *p)
			}
		case sel.ID == "add_variant":
			v, err := promptCustomInspectVariant(req.Scope)
			if err == nil && v != nil {
				req.Variants = append(req.Variants, *v)
			}
		case strings.HasPrefix(sel.ID, "del_var:"):
			idx, _ := strconv.Atoi(strings.TrimPrefix(sel.ID, "del_var:"))
			if idx >= 0 && idx < len(req.Variants) {
				yes, cancelled, _ := askConfirm("移除该 SQL 变体?", inspect.TruncateSingleLine(req.Variants[idx].SQL, 64), false)
				if !cancelled && yes {
					req.Variants = append(req.Variants[:idx], req.Variants[idx+1:]...)
				}
			}
		case strings.HasPrefix(sel.ID, "del_param:"):
			idx, _ := strconv.Atoi(strings.TrimPrefix(sel.ID, "del_param:"))
			if idx >= 0 && idx < len(req.Params) {
				yes, cancelled, _ := askConfirm("移除该参数?", req.Params[idx].Name, false)
				if !cancelled && yes {
					req.Params = append(req.Params[:idx], req.Params[idx+1:]...)
				}
			}
		case sel.ID == "submit":
			if _, verr := inspect.ValidateCustomScenario(req, inspect.IsBuiltinKey); verr != nil {
				notifyErr(verr)
				continue
			}
			saved, serr := callWithVaultGuard(ctx, "保存自定义运维快查场景", func(gctx context.Context) (*protocol.InspectScenarioInfo, error) {
				return cli.UpsertInspectScenario(gctx, req)
			})
			if serr != nil {
				if errors.Is(serr, tui.ErrCancelled) {
					continue
				}
				notifyErr(serr)
				continue
			}
			return saved, nil
		}
	}
}

func promptCustomInspectParam() (*protocol.InspectParamSpec, error) {
	name, cancelled, err := askInput("参数英文名", "在 SQL 中通过 {{参数名}} 引用，如 top_n 或 db_name", "top_n", "", validateNonEmpty("参数名"))
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	label, cancelled, err := askInput("参数中文提示", "交互提问时显示的说明", "返回条数", name, validateNonEmpty("参数提示"))
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	typeSel, err := tui.Select(tui.SelectConfig{
		Title: "选择参数类型",
		Options: []tui.Option{
			{ID: "int", Label: "整数 (int)", Detail: "强整数校验与上下界约束，适合 LIMIT / 阈值"},
			{ID: "string", Label: "安全关键字 (string)", Detail: "严格禁止引号/分号/注释字符，适合库表名过滤"},
		},
	})
	if err != nil || typeSel == nil {
		return nil, tui.ErrCancelled
	}
	spec := protocol.InspectParamSpec{
		Name:  strings.TrimSpace(name),
		Label: strings.TrimSpace(label),
		Type:  typeSel.ID,
	}
	if spec.Type == "int" {
		validateOptInt := func(label string) func(string) error {
			return func(raw string) error {
				s := strings.TrimSpace(raw)
				if s == "" {
					return nil
				}
				if _, err := strconv.Atoi(s); err != nil {
					return fmt.Errorf("%s必须为整数", label)
				}
				return nil
			}
		}
		minVal, cancelled, err := askInput("最小值", "整数下界，如 1", "1", "1", validateOptInt("最小值"))
		if err != nil || cancelled {
			return nil, tui.ErrCancelled
		}
		spec.Min, _ = strconv.Atoi(strings.TrimSpace(minVal))
		maxVal, cancelled, err := askInput("最大值", "整数上界，如 200", "200", "200", func(raw string) error {
			s := strings.TrimSpace(raw)
			if s == "" {
				return nil
			}
			v, err := strconv.Atoi(s)
			if err != nil {
				return fmt.Errorf("最大值必须为整数")
			}
			if v > 0 && v < spec.Min {
				return fmt.Errorf("最大值 %d 不能小于最小值 %d", v, spec.Min)
			}
			return nil
		})
		if err != nil || cancelled {
			return nil, tui.ErrCancelled
		}
		spec.Max, _ = strconv.Atoi(strings.TrimSpace(maxVal))
		defVal, cancelled, err := askInput("默认值", "如 20", "20", "20", func(raw string) error {
			s := strings.TrimSpace(raw)
			if s == "" {
				return nil
			}
			v, err := strconv.Atoi(s)
			if err != nil {
				return fmt.Errorf("默认值必须为整数")
			}
			if spec.Min != 0 && v < spec.Min {
				return fmt.Errorf("默认值 %d 不能小于最小值 %d", v, spec.Min)
			}
			if spec.Max > 0 && v > spec.Max {
				return fmt.Errorf("默认值 %d 不能大于最大值 %d", v, spec.Max)
			}
			return nil
		})
		if err != nil || cancelled {
			return nil, tui.ErrCancelled
		}
		spec.Default = strings.TrimSpace(defVal)
	} else {
		defVal, cancelled, err := askInput("默认值（可选）", "留空表示可选过滤", "", "", nil)
		if err != nil || cancelled {
			return nil, tui.ErrCancelled
		}
		spec.Default = strings.TrimSpace(defVal)
	}
	return &spec, nil
}

func promptCustomInspectVariant(scope string) (*protocol.InspectSQLVariant, error) {
	title, cancelled, err := askInput("结果区块标题（可选）", "多 SQL 变体时用于区分表格标题", "查询结果", "", nil)
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}
	verSel, err := tui.Select(tui.SelectConfig{
		Title: "选择适用 OB 版本区间",
		Options: []tui.Option{
			{ID: "*", Label: "全版本通用 (*)", Detail: "OB 3.x / 4.x 均匹配"},
			{ID: "4.x", Label: "OB 4.x 系列 (4.x)", Detail: "匹配 4.2 / 4.3 / 4.4 等"},
			{ID: "3.x", Label: "OB 3.x 系列 (3.x)", Detail: "匹配 3.2.x 等"},
			{ID: "custom", Label: "自定义版本表达式", Detail: "如 4.2,4.3 或 4.4"},
		},
	})
	if err != nil || verSel == nil {
		return nil, tui.ErrCancelled
	}
	verRange := verSel.ID
	if verRange == "custom" {
		raw, cancelled, err := askInput("输入 OB 版本表达式", "多个前缀用英文逗号分隔，如 4.2,4.3", "4.2,4.3", "", validateNonEmpty("版本表达式"))
		if err != nil || cancelled {
			return nil, tui.ErrCancelled
		}
		verRange = strings.TrimSpace(raw)
	}

	compat := "all"
	if scope == "tenant" {
		modeSel, err := tui.Select(tui.SelectConfig{
			Title: "选择适用租户兼容模式",
			Options: []tui.Option{
				{ID: "all", Label: "双模式通用 (all)", Detail: "MySQL 与 Oracle 租户均适用（如走 sys 通道）"},
				{ID: "mysql", Label: "仅 MySQL 模式 (mysql)", Detail: "仅对 MySQL 兼容模式租户生效"},
				{ID: "oracle", Label: "仅 Oracle 模式 (oracle)", Detail: "仅对 Oracle 兼容模式租户生效"},
			},
		})
		if err != nil || modeSel == nil {
			return nil, tui.ErrCancelled
		}
		compat = modeSel.ID
	}

	sqlText, cancelled, err := tui.PromptMultilineInput(
		"输入单条只读 SQL 语句",
		"仅允许 SELECT / WITH / SHOW / DESC；支持 {{cluster_name}} {{tenant_name}} {{tenant_id}} 及自定义 {{param}}",
		"SELECT ... LIMIT 50",
		validateNonEmpty("SQL 语句"),
	)
	if err != nil || cancelled {
		return nil, tui.ErrCancelled
	}

	return &protocol.InspectSQLVariant{
		Title:          strings.TrimSpace(title),
		OBVersionRange: verRange,
		CompatMode:     compat,
		SQL:            strings.TrimSpace(sqlText),
	}, nil
}

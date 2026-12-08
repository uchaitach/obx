package provision

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

type liveParamValue struct {
	Value     string
	EditLevel string
	Found     bool
}

// ValuesEquivalent performs OceanBase semantic normalization before comparing expected vs actual parameter/variable values.
// Handles: case-insensitivity, booleans (true/on/1 vs false/off/0), byte sizes (1G == 1024M == 1073741824),
// time durations (10s == 10000ms == 10000000us, 1800s == 1800), and numeric equality.
func ValuesEquivalent(expected, actual string) bool {
	e := strings.TrimSpace(expected)
	a := strings.TrimSpace(actual)
	if strings.EqualFold(e, a) {
		return true
	}
	// Boolean equivalence
	if eb, ok1 := parseOBBool(e); ok1 {
		if ab, ok2 := parseOBBool(a); ok2 {
			return eb == ab
		}
	}
	// Byte size equivalence (when at least one side has an explicit byte suffix)
	if eBytes, eHasUnit, ok1 := parseByteSize(e); ok1 {
		if aBytes, aHasUnit, ok2 := parseByteSize(a); ok2 && (eHasUnit || aHasUnit) {
			return eBytes == aBytes
		}
	}
	// Duration equivalence (when both sides have time suffix, or one is seconds and the other plain int seconds)
	if eUS, eUnit, ok1 := parseDurationUS(e); ok1 {
		if aUS, aUnit, ok2 := parseDurationUS(a); ok2 {
			if eUnit != "" && aUnit != "" {
				return eUS == aUS
			}
			// If one is explicit seconds (e.g. "1800s") and the other is plain numeric "1800"
			if (eUnit == "s" && aUnit == "") || (aUnit == "s" && eUnit == "") {
				eSec := eUS / 1_000_000
				if eUnit == "" {
					if f, err := strconv.ParseFloat(e, 64); err == nil {
						eSec = f
					}
				}
				aSec := aUS / 1_000_000
				if aUnit == "" {
					if f, err := strconv.ParseFloat(a, 64); err == nil {
						aSec = f
					}
				}
				if math.Abs(eSec-aSec) < 1e-6 {
					return true
				}
			}
			// Also check microsecond direct match (e.g. "10s" vs "10000000" for ob_query_timeout)
			if eUnit != "" && aUnit == "" {
				if f, err := strconv.ParseFloat(a, 64); err == nil && math.Abs(eUS-f) < 1e-6 {
					return true
				}
			}
			if aUnit != "" && eUnit == "" {
				if f, err := strconv.ParseFloat(e, 64); err == nil && math.Abs(aUS-f) < 1e-6 {
					return true
				}
			}
		}
	}
	// Plain numeric equivalence (e.g. "1.0" == "1")
	if ef, err1 := strconv.ParseFloat(e, 64); err1 == nil {
		if af, err2 := strconv.ParseFloat(a, 64); err2 == nil {
			return math.Abs(ef-af) < 1e-9
		}
	}
	return false
}

func parseOBBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "on", "1", "yes":
		return true, true
	case "false", "off", "0", "no":
		return false, true
	default:
		return false, false
	}
}

func parseByteSize(s string) (int64, bool, bool) {
	u := strings.ToUpper(strings.TrimSpace(s))
	if u == "" {
		return 0, false, false
	}
	suffixes := []struct {
		sfx  string
		mult float64
	}{
		{"TB", 1024 * 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KB", 1024},
		{"T", 1024 * 1024 * 1024 * 1024},
		{"G", 1024 * 1024 * 1024},
		{"M", 1024 * 1024},
		{"K", 1024},
		{"B", 1},
	}
	for _, sf := range suffixes {
		if strings.HasSuffix(u, sf.sfx) {
			numStr := strings.TrimSpace(strings.TrimSuffix(u, sf.sfx))
			if f, err := strconv.ParseFloat(numStr, 64); err == nil {
				return int64(math.Round(f * sf.mult)), true, true
			}
			return 0, false, false
		}
	}
	if n, err := strconv.ParseInt(u, 10, 64); err == nil {
		return n, false, true
	}
	return 0, false, false
}

func parseDurationUS(s string) (float64, string, bool) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return 0, "", false
	}
	units := []struct {
		sfx  string
		mult float64
	}{
		{"us", 1},
		{"ms", 1_000},
		{"s", 1_000_000},
		{"m", 60 * 1_000_000},
		{"h", 3600 * 1_000_000},
		{"d", 86400 * 1_000_000},
	}
	for _, u := range units {
		if strings.HasSuffix(l, u.sfx) {
			numStr := strings.TrimSpace(strings.TrimSuffix(l, u.sfx))
			if f, err := strconv.ParseFloat(numStr, 64); err == nil {
				return f * u.mult, u.sfx, true
			}
			return 0, "", false
		}
	}
	if f, err := strconv.ParseFloat(l, 64); err == nil {
		return f, "", true
	}
	return 0, "", false
}

// DiffBaseline inspects a single tenant or cluster against a matched (or explicitly specified) baseline profile.
func DiffBaseline(ctx context.Context, st *store.Store, v *vault.Vault, req protocol.BaselineDiffReq) (*protocol.BaselineDiffResp, error) {
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "tenant"
	}
	if scope != "tenant" && scope != "cluster" {
		return nil, fmt.Errorf("invalid scope %q (must be tenant or cluster)", scope)
	}

	if scope == "cluster" {
		return diffClusterBaseline(ctx, st, v, req)
	}
	return diffTenantBaseline(ctx, st, v, req)
}

func diffClusterBaseline(ctx context.Context, st *store.Store, v *vault.Vault, req protocol.BaselineDiffReq) (*protocol.BaselineDiffResp, error) {
	c, err := st.GetClusterByName(req.ClusterName)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, fmt.Errorf("集群 %q 不存在", req.ClusterName)
	}

	var bp *protocol.BaselineProfileInfo
	if strings.TrimSpace(req.BaselineName) != "" {
		bp, err = st.GetBaselineProfileByName(req.BaselineName)
	} else {
		bp, err = st.MatchClusterBaseline(c.OBVersion)
	}
	if err != nil {
		return nil, err
	}
	if bp == nil {
		return nil, fmt.Errorf("未找到适用于集群 %s (OB %s) 的集群基线", c.ClusterName, c.OBVersion)
	}

	sysUser, sysPwd, err := decryptSysForBaseline(v, c, false)
	if err != nil {
		return nil, err
	}
	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  "sys",
		CompatMode:  "mysql",
		Username:    sysUser,
		Password:    sysPwd,
	})
	sysPwd = ""
	if err != nil {
		return nil, fmt.Errorf("连接集群 %s sys 租户失败: %w", c.ClusterName, err)
	}
	defer sess.Close()

	obMajor := ob.ParseMajorVersion(c.OBVersion)
	resp := &protocol.BaselineDiffResp{
		Scope:        "cluster",
		ClusterName:  c.ClusterName,
		OBVersion:    c.OBVersion,
		BaselineName: bp.Name,
	}

	var paramNames []string
	for _, it := range bp.Items {
		if it.ItemKind == "cluster_param" {
			paramNames = append(paramNames, it.ParamName)
		}
	}
	batchParams := batchQueryOBParameters(ctx, sess, obMajor, "mysql", paramNames, "CLUSTER")

	var fixLines, rollbackLines []string
	for _, it := range bp.Items {
		if it.ItemKind != "cluster_param" {
			continue
		}
		live, ok := batchParams[strings.ToLower(strings.TrimSpace(it.ParamName))]
		if !ok {
			live = queryOBParameter(ctx, sess, obMajor, "mysql", it.ParamName, "CLUSTER")
		}
		item := evaluateDiffItem("mysql", it, live)
		resp.Items = append(resp.Items, item)
		accumulateDiffCounters(resp, item, &fixLines, &rollbackLines)
	}
	resp.FullFixSQL = formatSQLScript("集群基线修复 SQL", c.ClusterName, "", bp.Name, fixLines)
	resp.FullRollbackSQL = formatSQLScript("集群基线回滚 SQL", c.ClusterName, "", bp.Name, rollbackLines)
	return resp, nil
}

func diffTenantBaseline(ctx context.Context, st *store.Store, v *vault.Vault, req protocol.BaselineDiffReq) (*protocol.BaselineDiffResp, error) {
	t, c, err := st.GetTenantByKey(req.ClusterName, req.TenantName)
	if err != nil {
		return nil, err
	}
	if t == nil || c == nil {
		return nil, fmt.Errorf("租户 %s 不存在", tenantref.Format(req.ClusterName, req.TenantName))
	}

	effectiveWL := strings.ToLower(strings.TrimSpace(req.WorkloadType))
	if effectiveWL == "" {
		effectiveWL = strings.ToLower(strings.TrimSpace(t.WorkloadType))
	}

	resp := &protocol.BaselineDiffResp{
		Scope:        "tenant",
		ClusterName:  c.ClusterName,
		TenantName:   t.TenantName,
		SystemAlias:  t.Alias,
		OBVersion:    c.OBVersion,
		CompatMode:   t.CompatMode,
		WorkloadType: effectiveWL,
	}

	var bp *protocol.BaselineProfileInfo
	if strings.TrimSpace(req.BaselineName) != "" {
		bp, err = st.GetBaselineProfileByName(req.BaselineName)
		if err != nil {
			return nil, err
		}
	} else {
		var needsWL bool
		bp, needsWL, err = st.MatchTenantBaselineForDiff(c.OBVersion, t.CompatMode, effectiveWL)
		if err != nil {
			return nil, err
		}
		if needsWL {
			resp.NeedsWorkloadPrompt = true
			resp.ErrorMessage = fmt.Sprintf("租户 %s 为 OB %s (>= 4.4) 融合版本，尚未标定独立的业务场景 (oltp/htap/olap)，请先为该租户标定 workload_type 或显式指定 --baseline", tenantref.Format(c.ClusterName, t.TenantName), c.OBVersion)
			return resp, nil
		}
	}
	if bp == nil {
		return nil, fmt.Errorf("未找到适用于租户 %s (OB %s / %s) 的基线模板", tenantref.Format(c.ClusterName, t.TenantName), c.OBVersion, t.CompatMode)
	}
	resp.BaselineName = bp.Name

	user, pwd, err := decryptTenantUserForBaseline(st, v, c, t, false)
	if err != nil {
		return nil, err
	}
	sess, err := ob.OpenSession(ctx, ob.ConnConfig{
		Host:        c.OBProxyHost,
		Port:        c.OBProxyPort,
		ClusterName: c.ClusterName,
		TenantName:  t.TenantName,
		CompatMode:  t.CompatMode,
		Username:    user,
		Password:    pwd,
	})
	pwd = ""
	if err != nil {
		return nil, fmt.Errorf("连接租户 %s (%s) 失败: %w", tenantref.Format(c.ClusterName, t.TenantName), user, err)
	}
	defer sess.Close()

	obMajor := ob.ParseMajorVersion(c.OBVersion)
	var tenantParamNames, globalVarNames []string
	for _, it := range bp.Items {
		switch it.ItemKind {
		case "tenant_param":
			tenantParamNames = append(tenantParamNames, it.ParamName)
		case "global_var":
			globalVarNames = append(globalVarNames, it.ParamName)
		}
	}
	batchParams := batchQueryOBParameters(ctx, sess, obMajor, t.CompatMode, tenantParamNames, "TENANT")
	batchVars := batchQueryGlobalVars(ctx, sess, globalVarNames)

	var fixLines, rollbackLines []string
	for _, it := range bp.Items {
		var live liveParamValue
		switch it.ItemKind {
		case "tenant_param":
			var ok bool
			live, ok = batchParams[strings.ToLower(strings.TrimSpace(it.ParamName))]
			if !ok {
				live = queryOBParameter(ctx, sess, obMajor, t.CompatMode, it.ParamName, "TENANT")
			}
		case "global_var":
			var ok bool
			live, ok = batchVars[strings.ToLower(strings.TrimSpace(it.ParamName))]
			if !ok {
				live = queryGlobalVar(ctx, sess, it.ParamName)
			}
		default:
			continue
		}
		item := evaluateDiffItem(t.CompatMode, it, live)
		resp.Items = append(resp.Items, item)
		accumulateDiffCounters(resp, item, &fixLines, &rollbackLines)
	}
	resp.FullFixSQL = formatSQLScript("租户基线修复 SQL", c.ClusterName, t.TenantName, bp.Name, fixLines)
	resp.FullRollbackSQL = formatSQLScript("租户基线回滚 SQL", c.ClusterName, t.TenantName, bp.Name, rollbackLines)
	return resp, nil
}

// BatchDiffBaselines runs concurrent read-only drift inspections across a cluster or all managed clusters/tenants.
func BatchDiffBaselines(ctx context.Context, st *store.Store, v *vault.Vault, req protocol.BaselineBatchDiffReq) (*protocol.BaselineBatchDiffResp, error) {
	var jobs []protocol.BaselineDiffReq

	if req.IncludeCluster {
		clusters, err := st.ListClusters()
		if err != nil {
			return nil, err
		}
		for _, cl := range clusters {
			if req.ClusterName != "" && cl.ClusterName != req.ClusterName {
				continue
			}
			jobs = append(jobs, protocol.BaselineDiffReq{
				Scope:       "cluster",
				ClusterName: cl.ClusterName,
			})
		}
	}

	tenants, err := st.ListTenantsWithAccounts(0)
	if err != nil {
		return nil, err
	}
	for _, t := range tenants {
		if t.IsSystem || t.Status != "active" {
			continue
		}
		if req.ClusterName != "" && t.ClusterName != req.ClusterName {
			continue
		}
		jobs = append(jobs, protocol.BaselineDiffReq{
			Scope:        "tenant",
			ClusterName:  t.ClusterName,
			TenantName:   t.TenantName,
			BaselineName: req.BaselineName,
		})
	}

	results := make([]protocol.BaselineDiffResp, len(jobs))
	const workers = 4
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(1)
		go func(idx int, j protocol.BaselineDiffReq) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, derr := DiffBaseline(ctx, st, v, j)
			if derr != nil {
				results[idx] = protocol.BaselineDiffResp{
					Scope:        j.Scope,
					ClusterName:  j.ClusterName,
					TenantName:   j.TenantName,
					ErrorMessage: derr.Error(),
				}
				return
			}
			results[idx] = *r
		}(i, job)
	}
	wg.Wait()

	out := &protocol.BaselineBatchDiffResp{
		TotalTargets: len(results),
		Results:      results,
	}
	for _, r := range results {
		if r.ErrorMessage != "" || r.NeedsWorkloadPrompt {
			out.ErrorTargets++
		} else if r.DriftCount > 0 || r.MissingCount > 0 {
			out.DriftTargets++
		} else {
			out.CleanTargets++
		}
	}
	return out, nil
}

// ExecuteBaselineFix applies user-selected dynamic parameters/variables for a SINGLE cluster or tenant,
// enforcing strict EDIT_LEVEL safety guards, prod typed-target confirmation, and post-fix verification.
func ExecuteBaselineFix(ctx context.Context, cfg *config.Config, st *store.Store, v *vault.Vault, req protocol.BaselineFixReq) (*protocol.BaselineFixResp, error) {
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "tenant"
	}
	if len(req.Items) == 0 {
		return nil, fmt.Errorf("未选择任何待修复的参数项")
	}

	expectedConfirm := req.ClusterName
	confirmed := strings.TrimSpace(req.ConfirmTarget) == expectedConfirm
	if scope == "tenant" {
		if req.TenantName == "" {
			return nil, fmt.Errorf("租户级修复必须指定 tenant_name")
		}
		expectedConfirm = tenantref.Format(req.ClusterName, req.TenantName)
		confirmed = tenantref.Confirms(req.ConfirmTarget, req.ClusterName, req.TenantName)
	}
	if cfg.Env == config.EnvProd && !confirmed {
		return nil, fmt.Errorf("生产环境安全拦截：执行在线修复必须精确输入确认目标 %q", expectedConfirm)
	}

	var sess ob.Session
	var obMajor int
	compatMode := "mysql"
	if scope == "cluster" {
		c, err := st.GetClusterByName(req.ClusterName)
		if err != nil || c == nil {
			return nil, fmt.Errorf("集群 %q 不存在", req.ClusterName)
		}
		sysUser, sysPwd, err := decryptSysForBaseline(v, c, true)
		if err != nil {
			return nil, err
		}
		sess, err = ob.OpenSession(ctx, ob.ConnConfig{
			Host:        c.OBProxyHost,
			Port:        c.OBProxyPort,
			ClusterName: c.ClusterName,
			TenantName:  "sys",
			CompatMode:  "mysql",
			Username:    sysUser,
			Password:    sysPwd,
		})
		sysPwd = ""
		if err != nil {
			return nil, fmt.Errorf("连接集群 %s sys 管理员失败: %w", c.ClusterName, err)
		}
		obMajor = ob.ParseMajorVersion(c.OBVersion)
	} else {
		t, c, err := st.GetTenantByKey(req.ClusterName, req.TenantName)
		if err != nil || t == nil || c == nil {
			return nil, fmt.Errorf("租户 %s 不存在", tenantref.Format(req.ClusterName, req.TenantName))
		}
		compatMode = t.CompatMode
		adminUser, adminPwd, err := decryptTenantUserForBaseline(st, v, c, t, true)
		if err != nil {
			return nil, err
		}
		sess, err = ob.OpenSession(ctx, ob.ConnConfig{
			Host:        c.OBProxyHost,
			Port:        c.OBProxyPort,
			ClusterName: c.ClusterName,
			TenantName:  t.TenantName,
			CompatMode:  t.CompatMode,
			Username:    adminUser,
			Password:    adminPwd,
		})
		adminPwd = ""
		if err != nil {
			return nil, fmt.Errorf("连接租户 %s 管理员失败: %w", tenantref.Format(c.ClusterName, t.TenantName), err)
		}
		obMajor = ob.ParseMajorVersion(c.OBVersion)
	}
	defer sess.Close()

	return executeBaselineFixItems(ctx, sess, obMajor, compatMode, scope, req), nil
}

func executeBaselineFixItems(ctx context.Context, sess ob.Session, obMajor int, compatMode, scope string, req protocol.BaselineFixReq) *protocol.BaselineFixResp {
	resp := &protocol.BaselineFixResp{
		Scope:        scope,
		ClusterName:  req.ClusterName,
		TenantName:   req.TenantName,
		BaselineName: req.BaselineName,
	}

	var rollbackLines []string
	for _, sel := range req.Items {
		res := protocol.BaselineFixItemResult{
			ItemKind:  sel.ItemKind,
			ParamName: sel.ParamName,
			NewValue:  sel.ExpectedValue,
		}

		// Re-inspect live value & EDIT_LEVEL right before modifying (server-side hard guard)
		var live liveParamValue
		switch sel.ItemKind {
		case "cluster_param":
			if scope != "cluster" {
				res.Status = "blocked"
				res.Message = "租户级修复不允许修改 cluster_param"
				resp.Blocked++
				resp.Results = append(resp.Results, res)
				continue
			}
			live = queryOBParameter(ctx, sess, obMajor, compatMode, sel.ParamName, "CLUSTER")
		case "tenant_param":
			if scope != "tenant" {
				res.Status = "blocked"
				res.Message = "集群级修复不允许修改 tenant_param"
				resp.Blocked++
				resp.Results = append(resp.Results, res)
				continue
			}
			live = queryOBParameter(ctx, sess, obMajor, compatMode, sel.ParamName, "TENANT")
		case "global_var":
			if scope != "tenant" {
				res.Status = "blocked"
				res.Message = "集群级修复不允许修改 global_var"
				resp.Blocked++
				resp.Results = append(resp.Results, res)
				continue
			}
			live = queryGlobalVar(ctx, sess, sel.ParamName)
			resp.HasGlobalVar = true
		default:
			res.Status = "blocked"
			res.Message = "未知参数类型: " + sel.ItemKind
			resp.Blocked++
			resp.Results = append(resp.Results, res)
			continue
		}

		res.OldValue = live.Value
		canFix, blockReason := checkEditLevelFixable(sel.ItemKind, live)
		if !canFix {
			res.Status = "blocked"
			res.Message = blockReason
			resp.Blocked++
			resp.Results = append(resp.Results, res)
			continue
		}

		fixSQL := buildParamFixSQL(compatMode, sel.ItemKind, sel.ParamName, sel.ExpectedValue)
		rbSQL := ""
		if live.Found {
			rbSQL = buildParamFixSQL(compatMode, sel.ItemKind, sel.ParamName, live.Value)
		}
		res.FixSQL = fixSQL
		res.RollbackSQL = rbSQL

		if _, err := sess.Exec(ctx, fixSQL); err != nil {
			res.Status = "failed"
			res.Message = fmt.Sprintf("执行失败: %v", err)
			resp.Failed++
			resp.Results = append(resp.Results, res)
			continue
		}

		res.Status = "success"
		verifyBaselineFixItem(ctx, sess, obMajor, compatMode, &res)
		resp.Succeeded++
		if rbSQL != "" {
			rollbackLines = append(rollbackLines, fmt.Sprintf("-- %s (%s -> %s)\n%s", sel.ParamName, sel.ExpectedValue, live.Value, rbSQL))
		}
		resp.Results = append(resp.Results, res)
	}

	recheckBaselineFixResults(ctx, sess, obMajor, compatMode, resp.Results)
	resp.RollbackScript = formatSQLScript("本次变更回滚 SQL", req.ClusterName, req.TenantName, req.BaselineName, rollbackLines)
	return resp
}

func verifyBaselineFixItem(ctx context.Context, sess ob.Session, obMajor int, compatMode string, result *protocol.BaselineFixItemResult) {
	var after liveParamValue
	switch result.ItemKind {
	case "cluster_param":
		after = queryOBParameter(ctx, sess, obMajor, compatMode, result.ParamName, "CLUSTER")
	case "tenant_param":
		after = queryOBParameter(ctx, sess, obMajor, compatMode, result.ParamName, "TENANT")
	case "global_var":
		after = queryGlobalVar(ctx, sess, result.ParamName)
	}
	if !after.Found {
		// Keep the last observed value if a later read fails.
		if result.Message == "" {
			result.Message = "SQL 执行成功，回查未读取到值（请人工核对）"
		}
		return
	}
	result.ActualAfter = after.Value
	result.Verified = ValuesEquivalent(result.NewValue, after.Value)
	switch {
	case !result.Verified:
		result.Message = fmt.Sprintf("SQL 执行成功但复查值为 %q（请人工核对）", after.Value)
	case result.ItemKind == "global_var":
		result.Message = "已生效（SET GLOBAL 仅对新建连接生效）"
	default:
		result.Message = "已动态生效并复查通过"
	}
}

func recheckBaselineFixResults(ctx context.Context, sess ob.Session, obMajor int, compatMode string, results []protocol.BaselineFixItemResult) {
	var pending []*protocol.BaselineFixItemResult
	for i := range results {
		result := &results[i]
		if result.Status == "success" && !result.Verified {
			pending = append(pending, result)
		}
	}
	if len(pending) == 0 {
		return
	}

	// Share a single verification window across all unsettled items in the batch.
	recheckCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for len(pending) > 0 {
		select {
		case <-recheckCtx.Done():
			return
		case <-ticker.C:
		}
		remaining := pending[:0]
		for _, result := range pending {
			if recheckCtx.Err() != nil {
				return
			}
			verifyBaselineFixItem(recheckCtx, sess, obMajor, compatMode, result)
			if !result.Verified {
				remaining = append(remaining, result)
			}
		}
		pending = remaining
	}
}

func evaluateDiffItem(compatMode string, it protocol.BaselineItemInfo, live liveParamValue) protocol.BaselineDiffItem {
	item := protocol.BaselineDiffItem{
		ItemKind:      it.ItemKind,
		ParamName:     it.ParamName,
		ExpectedValue: it.ParamValue,
		ActualValue:   live.Value,
		EditLevel:     live.EditLevel,
		Comment:       it.Comment,
	}
	if !live.Found {
		item.Status = "MISSING"
		item.CanOnlineFix = false
		item.BlockReason = "目标库未查询到此参数/变量"
		return item
	}
	if ValuesEquivalent(it.ParamValue, live.Value) {
		item.Status = "MATCH"
		item.CanOnlineFix = false
		return item
	}
	item.Status = "DRIFT"
	item.FixSQL = buildParamFixSQL(compatMode, it.ItemKind, it.ParamName, it.ParamValue)
	item.RollbackSQL = buildParamFixSQL(compatMode, it.ItemKind, it.ParamName, live.Value)
	canFix, reason := checkEditLevelFixable(it.ItemKind, live)
	item.CanOnlineFix = canFix
	item.BlockReason = reason
	return item
}

func checkEditLevelFixable(itemKind string, live liveParamValue) (bool, string) {
	if !live.Found {
		return false, "目标库不存在此参数/变量"
	}
	if itemKind == "global_var" {
		return true, ""
	}
	el := strings.ToUpper(strings.TrimSpace(live.EditLevel))
	switch el {
	case "READONLY":
		return false, "READONLY 只读参数，禁止修改"
	case "STATIC_EFFECTIVE":
		return false, "STATIC_EFFECTIVE 静态参数（需重启 OBServer 生效），禁止在线勾选执行，请导出 SQL 走变更窗口"
	default:
		return true, ""
	}
}

func accumulateDiffCounters(resp *protocol.BaselineDiffResp, item protocol.BaselineDiffItem, fixLines, rbLines *[]string) {
	switch item.Status {
	case "MATCH":
		resp.MatchCount++
	case "MISSING":
		resp.MissingCount++
	case "DRIFT":
		resp.DriftCount++
		if item.CanOnlineFix {
			resp.FixableCount++
		}
		if item.FixSQL != "" {
			prefix := fmt.Sprintf("-- [%s] %s: %s -> %s", item.EditLevel, item.ParamName, item.ActualValue, item.ExpectedValue)
			if item.BlockReason != "" {
				prefix += " (" + item.BlockReason + ")"
			}
			*fixLines = append(*fixLines, prefix+"\n"+item.FixSQL)
		}
		if item.RollbackSQL != "" {
			*rbLines = append(*rbLines, fmt.Sprintf("-- 回滚 %s -> %s\n%s", item.ParamName, item.ActualValue, item.RollbackSQL))
		}
	}
}

func buildParamFixSQL(compatMode, itemKind, name, val string) string {
	safeName := formatOBParamIdent(compatMode, name)
	trimmedVal := strings.TrimSpace(val)
	safeVal := strings.ReplaceAll(trimmedVal, "'", "''")
	if itemKind == "global_var" {
		if isUnquotedGlobalVarLiteral(trimmedVal) {
			return fmt.Sprintf("SET GLOBAL %s = %s;", safeName, trimmedVal)
		}
		return fmt.Sprintf("SET GLOBAL %s = '%s';", safeName, safeVal)
	}
	return fmt.Sprintf("ALTER SYSTEM SET %s = '%s';", safeName, safeVal)
}

var bareHiddenParam = regexp.MustCompile(`^_[A-Za-z0-9_]*$`)

func formatOBParamIdent(compatMode, name string) string {
	clean := strings.ReplaceAll(store.StripParamNameQuotes(name), ";", "")
	if !strings.HasPrefix(clean, "_") {
		return clean
	}
	if ob.IsOracleCompat(compatMode) {
		return `"` + strings.ReplaceAll(clean, `"`, `""`) + `"`
	}
	if bareHiddenParam.MatchString(clean) {
		return clean
	}
	return "`" + strings.ReplaceAll(clean, "`", "``") + "`"
}

// isUnquotedGlobalVarLiteral reports whether val should be emitted without quotes in SET GLOBAL.
func isUnquotedGlobalVarLiteral(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || strings.HasPrefix(t, "+") || strings.Contains(t, ":") {
		return false
	}
	switch strings.ToLower(t) {
	case "true", "false", "on", "off":
		return true
	}
	if _, err := strconv.ParseInt(t, 10, 64); err == nil {
		return true
	}
	_, err := strconv.ParseFloat(t, 64)
	return err == nil
}

func formatSQLScript(title, cluster, tenant, baseline string, lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	target := cluster
	if tenant != "" {
		target = tenantref.Format(cluster, tenant)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "-- %s\n-- Target: %s | Baseline: %s\n\n", title, target, baseline)
	for _, l := range lines {
		sb.WriteString(l)
		sb.WriteString("\n\n")
	}
	return sb.String()
}

func batchQueryOBParameters(ctx context.Context, sess ob.Session, obMajor int, compatMode string, names []string, scope string) map[string]liveParamValue {
	out := make(map[string]liveParamValue)
	if obMajor < 4 || len(names) == 0 {
		return out
	}
	seen := make(map[string]bool, len(names))
	var quoted []string
	for _, n := range names {
		clean := strings.TrimSpace(n)
		if clean == "" {
			continue
		}
		key := strings.ToLower(clean)
		if seen[key] {
			continue
		}
		seen[key] = true
		quoted = append(quoted, "'"+strings.ReplaceAll(clean, "'", "''")+"'")
	}
	if len(quoted) == 0 {
		return out
	}

	isOracle := ob.IsOracleCompat(compatMode)
	table := "oceanbase.GV$OB_PARAMETERS"
	if isOracle {
		table = "GV$OB_PARAMETERS"
	}
	q := fmt.Sprintf(`SELECT NAME, VALUE, EDIT_LEVEL FROM %s WHERE NAME IN (%s)`, table, strings.Join(quoted, ", "))
	if scope != "" {
		q += fmt.Sprintf(` AND UPPER(SCOPE) = '%s'`, strings.ToUpper(scope))
	}
	res, err := sess.Query(ctx, q)
	if err != nil {
		return out
	}
	for _, row := range res.Rows {
		if len(row) < 2 || !row[0].Valid || !row[1].Valid {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(row[0].Text))
		if _, exists := out[k]; exists {
			continue
		}
		el := "DYNAMIC_EFFECTIVE"
		if len(row) > 2 && row[2].Valid && strings.TrimSpace(row[2].Text) != "" {
			el = strings.TrimSpace(row[2].Text)
		}
		out[k] = liveParamValue{Value: row[1].Text, EditLevel: el, Found: true}
	}
	return out
}

func batchQueryGlobalVars(ctx context.Context, sess ob.Session, names []string) map[string]liveParamValue {
	out := make(map[string]liveParamValue)
	if len(names) == 0 {
		return out
	}
	wanted := make(map[string]bool, len(names))
	for _, n := range names {
		if k := strings.ToLower(strings.TrimSpace(n)); k != "" {
			wanted[k] = true
		}
	}
	res, err := sess.Query(ctx, `SHOW GLOBAL VARIABLES`)
	if err != nil {
		return out
	}
	for _, row := range res.Rows {
		if len(row) < 2 || !row[0].Valid || !row[1].Valid {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(row[0].Text))
		if wanted[k] {
			out[k] = liveParamValue{Value: row[1].Text, EditLevel: "DYNAMIC_GLOBAL_VAR", Found: true}
		}
	}
	return out
}

func queryOBParameter(ctx context.Context, sess ob.Session, obMajor int, compatMode, name, scope string) liveParamValue {
	safe := strings.ReplaceAll(strings.TrimSpace(name), "'", "''")
	isOracle := ob.IsOracleCompat(compatMode)
	if obMajor >= 4 {
		q := fmt.Sprintf(`SELECT VALUE, EDIT_LEVEL FROM oceanbase.GV$OB_PARAMETERS WHERE NAME = '%s' LIMIT 1`, safe)
		if isOracle {
			q = fmt.Sprintf(`SELECT VALUE, EDIT_LEVEL FROM GV$OB_PARAMETERS WHERE NAME = '%s' AND ROWNUM = 1`, safe)
			if scope != "" {
				q = fmt.Sprintf(`SELECT VALUE, EDIT_LEVEL FROM GV$OB_PARAMETERS WHERE NAME = '%s' AND UPPER(SCOPE) = '%s' AND ROWNUM = 1`, safe, strings.ToUpper(scope))
			}
		} else if scope != "" {
			q = fmt.Sprintf(`SELECT VALUE, EDIT_LEVEL FROM oceanbase.GV$OB_PARAMETERS WHERE NAME = '%s' AND UPPER(SCOPE) = '%s' LIMIT 1`, safe, strings.ToUpper(scope))
		}
		if res, err := sess.Query(ctx, q); err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 && res.Rows[0][0].Valid {
			el := "DYNAMIC_EFFECTIVE"
			if len(res.Rows[0]) > 1 && res.Rows[0][1].Valid && strings.TrimSpace(res.Rows[0][1].Text) != "" {
				el = strings.TrimSpace(res.Rows[0][1].Text)
			}
			return liveParamValue{Value: res.Rows[0][0].Text, EditLevel: el, Found: true}
		}
		// Fallback without SCOPE filter or without EDIT_LEVEL column
		q2 := fmt.Sprintf(`SELECT VALUE FROM oceanbase.GV$OB_PARAMETERS WHERE NAME = '%s' LIMIT 1`, safe)
		if isOracle {
			q2 = fmt.Sprintf(`SELECT VALUE FROM GV$OB_PARAMETERS WHERE NAME = '%s' AND ROWNUM = 1`, safe)
		}
		if res, err := sess.Query(ctx, q2); err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 && res.Rows[0][0].Valid {
			return liveParamValue{Value: res.Rows[0][0].Text, EditLevel: "DYNAMIC_EFFECTIVE", Found: true}
		}
	}

	// OB 2.x / 3.x or fallback: SHOW PARAMETERS LIKE '<name>'
	res, err := sess.Query(ctx, fmt.Sprintf(`SHOW PARAMETERS LIKE '%s'`, safe))
	if err != nil || len(res.Columns) == 0 || len(res.Rows) == 0 {
		return liveParamValue{}
	}
	nameIdx, valIdx, editIdx := -1, -1, -1
	for i, c := range res.Columns {
		lc := strings.ToLower(c)
		if lc == "name" {
			nameIdx = i
		} else if lc == "value" {
			valIdx = i
		} else if lc == "edit_level" {
			editIdx = i
		}
	}
	// _ 开头的隐藏参数在 SQL LIKE 中会被当作单字符通配符，按 name 列做精确匹配过滤。
	targetRow := res.Rows[0]
	if nameIdx >= 0 {
		matched := false
		for _, row := range res.Rows {
			if nameIdx < len(row) && row[nameIdx].Valid && strings.EqualFold(strings.TrimSpace(row[nameIdx].Text), strings.TrimSpace(name)) {
				targetRow = row
				matched = true
				break
			}
		}
		if !matched {
			return liveParamValue{}
		}
	}
	if valIdx < 0 || valIdx >= len(targetRow) || !targetRow[valIdx].Valid {
		return liveParamValue{}
	}
	el := "DYNAMIC_EFFECTIVE"
	if editIdx >= 0 && editIdx < len(targetRow) && targetRow[editIdx].Valid && strings.TrimSpace(targetRow[editIdx].Text) != "" {
		el = strings.TrimSpace(targetRow[editIdx].Text)
	}
	return liveParamValue{Value: targetRow[valIdx].Text, EditLevel: el, Found: true}
}

func queryGlobalVar(ctx context.Context, sess ob.Session, name string) liveParamValue {
	safe := strings.ReplaceAll(strings.TrimSpace(name), "'", "''")
	if res, err := sess.Query(ctx, fmt.Sprintf(`SHOW GLOBAL VARIABLES LIKE '%s'`, safe)); err == nil && len(res.Rows) > 0 && len(res.Rows[0]) >= 2 && res.Rows[0][1].Valid {
		return liveParamValue{Value: res.Rows[0][1].Text, EditLevel: "DYNAMIC_GLOBAL_VAR", Found: true}
	}
	return liveParamValue{}
}

func decryptSysForBaseline(v *vault.Vault, c *store.ClusterRecord, requireAdmin bool) (string, string, error) {
	if !requireAdmin && c.SysROUser != "" && len(c.SysROPwdCiphertext) > 0 {
		pt, err := v.Decrypt(c.SysROPwdCiphertext, c.SysROPwdNonce, vault.ClusterSysAAD(c.ClusterName, c.SysROUser))
		if err == nil {
			p := string(pt)
			vault.ZeroBytes(pt)
			return c.SysROUser, p, nil
		}
	}
	u := c.SysUser
	if u == "" {
		u = "root"
	}
	if len(c.SysPwdCiphertext) == 0 {
		return "", "", fmt.Errorf("集群 %s 未纳管 sys 管理员凭据，请先执行 obx cluster set-sys %s", c.ClusterName, c.ClusterName)
	}
	pt, err := v.Decrypt(c.SysPwdCiphertext, c.SysPwdNonce, vault.ClusterSysAAD(c.ClusterName, u))
	if err != nil {
		return "", "", fmt.Errorf("解密集群 %s sys 凭据失败: %w", c.ClusterName, err)
	}
	p := string(pt)
	vault.ZeroBytes(pt)
	return u, p, nil
}

func decryptTenantUserForBaseline(st *store.Store, v *vault.Vault, c *store.ClusterRecord, t *store.TenantRecord, requireAdmin bool) (string, string, error) {
	acc, err := st.GetAccount(t.ID, "admin")
	if err != nil {
		return "", "", err
	}
	if (acc == nil || acc.CredentialStatus != "managed") && !requireAdmin {
		acc, err = st.GetAccount(t.ID, "readonly")
		if err != nil {
			return "", "", err
		}
	}
	if acc == nil || acc.CredentialStatus != "managed" {
		if requireAdmin {
			return "", "", fmt.Errorf("租户 %s 缺少已纳管的管理员(admin)账号，无法执行在线修复", tenantref.Format(c.ClusterName, t.TenantName))
		}
		return "", "", fmt.Errorf("租户 %s 缺少已纳管的管理员或只读账号，无法巡检", tenantref.Format(c.ClusterName, t.TenantName))
	}
	pt, err := v.Decrypt(acc.PwdCiphertext, acc.PwdNonce, vault.AccountAAD(c.ClusterName, t.TenantName, acc.Username))
	if err != nil {
		return "", "", fmt.Errorf("解密账号 %s 凭据失败: %w", acc.Username, err)
	}
	p := string(pt)
	vault.ZeroBytes(pt)
	return acc.Username, p, nil
}

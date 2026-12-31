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
	"obtool/internal/tenantref"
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
		jobs, err := cli.ListProvisionJobs(ctx, 30)
		jobsDetail := "暂时无法读取部署记录数"
		pendingCnt := 0
		if err == nil {
			jobsDetail = fmt.Sprintf("最近 %d 条记录，支持查看详情、克隆与重打交付单", len(jobs))
			for _, j := range jobs {
				if j.CanResume {
					pendingCnt++
				}
			}
			if pendingCnt > 0 {
				jobsDetail = fmt.Sprintf("可续跑 %d 项 · 最近 %d 条部署记录", pendingCnt, len(jobs))
			}
		}
		createDetail := "经 OCP 创建租户，自动建库、建号、应用基线并生成双交付单"
		if prof.Env == "test" {
			createDetail = "经 OCP 创建租户，自动建库、建号、应用基线并生成交付单"
		}
		opts := []tui.Option{
			{ID: "create", Label: "新建标准化租户 (OCP 向导)", Detail: createDetail},
			{ID: "jobs", Label: "部署任务与历史记录", Detail: jobsDetail, IsAction: pendingCnt > 0},
			{ID: "roles", Label: "角色模板管理", Detail: "管理运维账号命名规则、默认勾选与预存密码"},
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "租户标准化部署中心",
			Subtitle: "通过 OCP 标准化建租户、续跑未完成任务与维护角色模板",
			Options:  opts,
			Paged:    true,
		})
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch sel.ID {
		case "create":
			if err := runProvisionWizard(ctx, cli, prof, ""); err != nil {
				notifyErr(err)
			}
		case "jobs":
			if err := runProvisionJobsHistoryMenu(ctx, cli, prof); err != nil {
				notifyErr(err)
			}
		case "roles":
			if err := runRoleTemplateManagerMenu(ctx, cli); err != nil {
				notifyErr(err)
			}
		}
	}
}

type provWizardStep int

const (
	pwStepCluster provWizardStep = iota
	pwStepMode
	pwStepWorkload
	pwStepUnitSpec
	pwStepPrimaryZone
	pwStepCharset
	pwStepCollation
	pwStepLoadType
	pwStepTenantName
	pwStepSystemAlias
	pwStepBizQuickMode
	pwStepBizDBs
	pwStepBizUsers
	pwStepBizPwdStrategy
	pwStepBizDBMapping
	pwStepBizPwdInput
	pwStepAdminPwdStrategy
	pwStepAdminPwdInput
	pwStepOpsRoles
	pwStepOpsPwdInput
	pwStepBaseline
	pwStepDryRun
)

var provWizardOrder = []provWizardStep{
	pwStepCluster,
	pwStepMode,
	pwStepWorkload,
	pwStepUnitSpec,
	pwStepPrimaryZone,
	pwStepCharset,
	pwStepCollation,
	pwStepLoadType,
	pwStepTenantName,
	pwStepSystemAlias,
	pwStepBizQuickMode,
	pwStepBizDBs,
	pwStepBizUsers,
	pwStepBizPwdStrategy,
	pwStepBizDBMapping,
	pwStepBizPwdInput,
	pwStepAdminPwdStrategy,
	pwStepAdminPwdInput,
	pwStepOpsRoles,
	pwStepOpsPwdInput,
	pwStepBaseline,
	pwStepDryRun,
}

const (
	provIDSkip = "__skip__"
)

type provisionWizardState struct {
	prof              *protocol.SessionProfile
	preCluster        string
	clusters          []protocol.ClusterInfo
	meta              *protocol.ProvisionMetaResp
	existingTenants   map[string]string // lower(name) -> original name
	req               protocol.ProvisionReq
	batchMode         string   // single | batch_env | batch_list
	batchTenantNames  []string // ordered list of 1 or more tenant names
	batchPrefix       string
	batchSuffixes     []string
	aliasFollowTenant bool
	bizConfigMode     string // quick_random | quick_same | custom
	bizDBNames        []string
	bizUsernames      []string
	bizPwdStrategy    string
	adminChoiceID     string
	hasRoleSelection  bool
}

func newProvisionWizardState(prof *protocol.SessionProfile, preCluster string) *provisionWizardState {
	bizMode := "quick_random"
	bizPwd := "random"
	if prof != nil && prof.Env == "test" {
		bizMode = "quick_same"
		bizPwd = "same_as_username"
	}
	return &provisionWizardState{
		prof:              prof,
		preCluster:        strings.TrimSpace(preCluster),
		existingTenants:   make(map[string]string),
		batchMode:         "single",
		batchSuffixes:     []string{"dev", "sit", "uat"},
		aliasFollowTenant: true,
		req: protocol.ProvisionReq{
			ClusterName: strings.TrimSpace(preCluster),
			CompatMode:  "mysql",
			Charset:     "utf8mb4",
			Collation:   provision.DefaultCollation("mysql", "utf8mb4"),
		},
		bizConfigMode:  bizMode,
		bizPwdStrategy: bizPwd,
	}
}

func (s *provisionWizardState) applyClusterMeta(meta *protocol.ProvisionMetaResp) {
	prevCluster := ""
	if s.meta != nil {
		prevCluster = s.meta.ClusterName
	}
	s.meta = meta
	s.req.ClusterName = meta.ClusterName
	s.existingTenants = make(map[string]string, len(meta.ExistingTenants))
	for _, tn := range meta.ExistingTenants {
		trimmed := strings.TrimSpace(tn)
		if trimmed != "" {
			s.existingTenants[strings.ToLower(trimmed)] = trimmed
		}
	}
	if prevCluster != "" && prevCluster != meta.ClusterName {
		// 切换集群后，校验/重置依赖目标集群拓扑与版本的值
		unitValid := false
		for _, u := range meta.UnitSpecs {
			if u.Name == s.req.UnitSpecName {
				unitValid = true
				break
			}
		}
		if !unitValid {
			s.req.UnitSpecName = ""
		}
		pzValid := false
		for _, pz := range meta.PrimaryZoneOptions {
			if pz.PrimaryZone == s.req.PrimaryZone {
				pzValid = true
				break
			}
		}
		if !pzValid {
			s.req.PrimaryZone = ""
		}
		if !meta.SupportsLoadType {
			s.req.OCPLoadType = ""
			s.req.SkipLoadType = false
		}
		if !store.IsVersionAtLeast44(meta.OBVersion) {
			s.req.WorkloadType = ""
		}
		s.req.BaselineName = ""
		s.req.SkipBaseline = false
	}
	if s.req.TenantName != "" {
		if orig, dup := s.existingTenants[strings.ToLower(s.req.TenantName)]; dup {
			fmt.Fprintf(os.Stderr, "[!] 提示: 租户名 %q 在目标集群 %s 已存在 (%s)，后续需修改租户名。\n", s.req.TenantName, meta.ClusterName, orig)
		}
	}
}

func (s *provisionWizardState) switchCompatMode(newMode string) {
	newMode = strings.ToLower(strings.TrimSpace(newMode))
	if newMode == "" {
		newMode = "mysql"
	}
	changed := s.req.CompatMode != newMode
	s.req.CompatMode = newMode
	if newMode == "oracle" {
		s.req.Collation = ""
		s.req.BizDatabases = nil
		s.bizDBNames = nil
		for i, u := range s.bizUsernames {
			s.bizUsernames[i] = strings.ToUpper(u)
		}
	} else {
		if s.req.Collation == "" || !strings.HasPrefix(strings.ToLower(s.req.Collation), strings.ToLower(s.req.Charset)+"_") {
			s.req.Collation = provision.DefaultCollation("mysql", s.req.Charset)
		}
		if len(s.bizDBNames) == 0 && s.req.TenantName != "" {
			s.bizDBNames = []string{s.req.TenantName}
			s.req.BizDatabases = []string{s.req.TenantName}
		}
	}
	if changed {
		s.req.BaselineName = ""
		s.req.SkipBaseline = false
		s.syncBizUsers()
	}
}

func (s *provisionWizardState) switchCharset(newCharset string) {
	newCharset = strings.ToLower(strings.TrimSpace(newCharset))
	if newCharset == "" {
		newCharset = "utf8mb4"
	}
	s.req.Charset = newCharset
	if s.req.CompatMode == "oracle" {
		s.req.Collation = ""
		return
	}
	if !strings.HasPrefix(strings.ToLower(s.req.Collation), newCharset+"_") {
		s.req.Collation = provision.DefaultCollation("mysql", newCharset)
	}
}

func (s *provisionWizardState) syncBizUsers() {
	oldByName := make(map[string]protocol.ProvisionBizUserSpec, len(s.req.BizUsers))
	for _, u := range s.req.BizUsers {
		oldByName[strings.ToLower(u.Username)] = u
	}
	dbSet := make(map[string]bool, len(s.bizDBNames))
	for _, d := range s.bizDBNames {
		dbSet[d] = true
	}

	var specs []protocol.ProvisionBizUserSpec
	for _, rawU := range s.bizUsernames {
		u := strings.TrimSpace(rawU)
		if u == "" {
			continue
		}
		if s.req.CompatMode == "oracle" {
			u = strings.ToUpper(u)
		}
		prev, hasPrev := oldByName[strings.ToLower(u)]
		var bound []string
		if s.req.CompatMode == "mysql" {
			if hasPrev && len(prev.Databases) > 0 {
				for _, d := range prev.Databases {
					if dbSet[d] {
						bound = append(bound, d)
					}
				}
			}
			if len(bound) == 0 {
				bound = append([]string(nil), s.bizDBNames...)
			}
		}
		manualPwd := ""
		if s.bizPwdStrategy == "prompt" && hasPrev {
			manualPwd = prev.ManualPassword
		}
		specs = append(specs, protocol.ProvisionBizUserSpec{
			Username:         u,
			Databases:        bound,
			PasswordStrategy: s.bizPwdStrategy,
			ManualPassword:   manualPwd,
		})
	}
	if s.req.CompatMode == "mysql" {
		s.req.BizDatabases = append([]string(nil), s.bizDBNames...)
	} else {
		s.req.BizDatabases = nil
	}
	s.req.BizUsers = specs
}

func (s *provisionWizardState) applyBizQuickMode(mode string) {
	s.bizConfigMode = mode
	switch mode {
	case "quick_same":
		s.bizPwdStrategy = "same_as_username"
	default:
		s.bizConfigMode = "quick_random"
		s.bizPwdStrategy = "random"
	}
	tname := strings.TrimSpace(s.req.TenantName)
	if tname == "" {
		return
	}
	if s.req.CompatMode == "mysql" {
		s.bizDBNames = []string{tname}
		s.bizUsernames = []string{tname}
	} else {
		s.bizDBNames = nil
		s.bizUsernames = []string{strings.ToUpper(tname)}
	}
	s.syncBizUsers()
}

func (s *provisionWizardState) hasPromptOpsRoles() bool {
	for _, ov := range s.req.RoleOverrides {
		if ov.Enabled && ov.PasswordStrategy == "prompt" {
			return true
		}
	}
	return false
}

func (s *provisionWizardState) isStepApplicable(step provWizardStep) bool {
	switch step {
	case pwStepCluster:
		return s.preCluster == ""
	case pwStepWorkload:
		return s.meta != nil && store.IsVersionAtLeast44(s.meta.OBVersion)
	case pwStepCollation:
		return s.req.CompatMode == "mysql"
	case pwStepLoadType:
		return s.meta != nil && s.meta.SupportsLoadType
	case pwStepBizDBs:
		return s.bizConfigMode == "custom" && s.req.CompatMode == "mysql"
	case pwStepBizUsers, pwStepBizPwdStrategy:
		return s.bizConfigMode == "custom"
	case pwStepBizDBMapping:
		return s.bizConfigMode == "custom" && s.req.CompatMode == "mysql" && len(s.bizDBNames) > 1 && len(s.bizUsernames) > 1
	case pwStepBizPwdInput:
		return s.bizConfigMode == "custom" && s.bizPwdStrategy == "prompt" && len(s.req.BizUsers) > 0
	case pwStepAdminPwdInput:
		return s.adminChoiceID == "prompt"
	case pwStepOpsPwdInput:
		return s.hasPromptOpsRoles()
	default:
		return true
	}
}

func (s *provisionWizardState) firstStep() provWizardStep {
	for _, st := range provWizardOrder {
		if s.isStepApplicable(st) {
			return st
		}
	}
	return pwStepDryRun
}

func (s *provisionWizardState) nextStep(cur provWizardStep) provWizardStep {
	idx := -1
	for i, st := range provWizardOrder {
		if st == cur {
			idx = i
			break
		}
	}
	if idx < 0 {
		return pwStepDryRun
	}
	for i := idx + 1; i < len(provWizardOrder); i++ {
		if s.isStepApplicable(provWizardOrder[i]) {
			return provWizardOrder[i]
		}
	}
	return pwStepDryRun
}

func (s *provisionWizardState) prevStep(cur provWizardStep) (provWizardStep, bool) {
	idx := -1
	for i, st := range provWizardOrder {
		if st == cur {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return cur, false
	}
	for i := idx - 1; i >= 0; i-- {
		if s.isStepApplicable(provWizardOrder[i]) {
			return provWizardOrder[i], true
		}
	}
	return cur, false
}

func (s *provisionWizardState) breadcrumb() string {
	var parts []string
	if s.req.ClusterName != "" {
		if s.meta != nil && s.meta.OBVersion != "" {
			parts = append(parts, fmt.Sprintf("集群:%s(OB %s)", s.req.ClusterName, s.meta.OBVersion))
		} else {
			parts = append(parts, "集群:"+s.req.ClusterName)
		}
	}
	if s.req.CompatMode != "" {
		m := strings.ToUpper(s.req.CompatMode)
		if s.req.WorkloadType != "" {
			m += "/" + strings.ToUpper(s.req.WorkloadType)
		}
		parts = append(parts, "模式:"+m)
	}
	if s.req.UnitSpecName != "" {
		parts = append(parts, "规格:"+s.req.UnitSpecName)
	}
	if s.req.Charset != "" {
		if s.req.CompatMode == "mysql" && s.req.Collation != "" {
			parts = append(parts, fmt.Sprintf("字符集:%s/%s", s.req.Charset, s.req.Collation))
		} else {
			parts = append(parts, "字符集:"+s.req.Charset)
		}
	}
	if len(s.batchTenantNames) > 1 {
		parts = append(parts, fmt.Sprintf("批量租户:%s等%d个", s.batchTenantNames[0], len(s.batchTenantNames)))
	} else if s.req.TenantName != "" {
		parts = append(parts, "租户:"+s.req.TenantName)
	}
	return strings.Join(parts, " · ")
}

func (s *provisionWizardState) validateBatchTenantList(names []string) error {
	for _, n := range names {
		if orig, exists := s.existingTenants[strings.ToLower(n)]; exists {
			return fmt.Errorf("集群 %s 中已存在同名租户 %q，请调整命名避免冲突", s.req.ClusterName, orig)
		}
	}
	return nil
}

func (s *provisionWizardState) validateTenantNameInput(raw string) error {
	name := strings.TrimSpace(raw)
	if name == "" {
		return fmt.Errorf("租户名称不能为空")
	}
	if err := provision.ValidateIdentifier("租户名", name); err != nil {
		return err
	}
	if strings.EqualFold(name, "sys") {
		return fmt.Errorf("租户名不能为保留名称 sys")
	}
	if orig, exists := s.existingTenants[strings.ToLower(name)]; exists {
		return fmt.Errorf("集群 %s 中已存在同名租户 %q，请更换名称", s.req.ClusterName, orig)
	}
	return nil
}

func (s *provisionWizardState) validateBizDBsInput(raw string) error {
	items := splitCSVNonEmpty(raw)
	if len(items) == 0 {
		return fmt.Errorf("业务数据库名不能为空")
	}
	sampleTenant := firstNonEmptyStr(s.req.TenantName, "demo")
	seen := make(map[string]bool, len(items))
	for _, db := range items {
		expanded := db
		if len(s.batchTenantNames) > 1 {
			expanded = strings.ReplaceAll(db, "{tenant}", sampleTenant)
		}
		if err := provision.ValidateIdentifier("业务库名", expanded); err != nil {
			return err
		}
		low := strings.ToLower(db)
		if seen[low] {
			return fmt.Errorf("业务数据库名 %q 重复", db)
		}
		seen[low] = true
	}
	return nil
}

func (s *provisionWizardState) validateBizUsersInput(raw string) error {
	items := splitCSVNonEmpty(raw)
	if len(items) == 0 {
		return fmt.Errorf("业务用户名不能为空")
	}
	sampleTenant := firstNonEmptyStr(s.req.TenantName, "demo")
	seen := make(map[string]bool, len(items))
	for _, u := range items {
		expanded := u
		if len(s.batchTenantNames) > 1 {
			expanded = strings.ReplaceAll(u, "{tenant}", sampleTenant)
		}
		if s.req.CompatMode == "oracle" {
			expanded = strings.ToUpper(expanded)
		}
		if err := provision.ValidateIdentifier("业务用户名", expanded); err != nil {
			return err
		}
		low := strings.ToLower(u)
		if seen[low] {
			return fmt.Errorf("业务用户名 %q 重复", u)
		}
		seen[low] = true
	}
	return nil
}

func formatSub(ctxInfo, tip string) string {
	if ctxInfo == "" {
		return tip
	}
	return ctxInfo + "\n" + tip
}

// filterPresetsForRole 仅返回属于指定角色或通用的预存密码，角色专属预设排在通用预设之前。
func filterPresetsForRole(presets []protocol.SecretPresetInfo, roleKey, currentBound string) []protocol.SecretPresetInfo {
	targetRole := strings.ToLower(strings.TrimSpace(roleKey))
	var roleSpecific, generic, legacyBound []protocol.SecretPresetInfo
	for _, p := range presets {
		pr := strings.ToLower(strings.TrimSpace(p.RoleKey))
		switch {
		case targetRole != "" && pr == targetRole:
			roleSpecific = append(roleSpecific, p)
		case pr == "":
			generic = append(generic, p)
		case currentBound != "" && p.Name == currentBound:
			legacyBound = append(legacyBound, p)
		}
	}
	out := make([]protocol.SecretPresetInfo, 0, len(roleSpecific)+len(generic)+len(legacyBound))
	out = append(out, roleSpecific...)
	out = append(out, generic...)
	out = append(out, legacyBound...)
	return out
}

// computeClusterMinFreeResources 汇总各 Zone 剩余资源，返回单 Zone 最低可用 CPU/内存上限与摘要文本。
func computeClusterMinFreeResources(zones []protocol.OCPZoneInfo) (hasStats bool, minCPU, minMemGB float64, summary string) {
	var parts []string
	for _, z := range zones {
		if z.FreeCPU <= 0 && z.FreeMemGB <= 0 {
			continue
		}
		if !hasStats {
			hasStats = true
			minCPU = z.FreeCPU
			minMemGB = z.FreeMemGB
		} else {
			if z.FreeCPU < minCPU {
				minCPU = z.FreeCPU
			}
			if z.FreeMemGB < minMemGB {
				minMemGB = z.FreeMemGB
			}
		}
		parts = append(parts, fmt.Sprintf("%s:余%.0fC/%.0fG", z.Name, z.FreeCPU, z.FreeMemGB))
	}
	return hasStats, minCPU, minMemGB, strings.Join(parts, " | ")
}

func applyClonedPlanToWizardState(st *provisionWizardState, plan *protocol.ProvisionPlanResp) {
	if st == nil || plan == nil {
		return
	}
	st.req.CompatMode = strings.ToLower(strings.TrimSpace(plan.CompatMode))
	if st.req.CompatMode != "oracle" {
		st.req.CompatMode = "mysql"
	}
	st.req.WorkloadType = strings.ToLower(strings.TrimSpace(plan.WorkloadType))
	st.req.UnitSpecName = plan.UnitSpecName
	st.req.Charset = firstNonEmptyStr(plan.Charset, "utf8mb4")
	if st.req.CompatMode == "mysql" {
		st.req.Collation = firstNonEmptyStr(plan.Collation, provision.DefaultCollation("mysql", st.req.Charset))
	} else {
		st.req.Collation = ""
	}
	if provision.SupportsLoadType(plan.OBVersion) {
		if plan.OCPLoadType != "" {
			st.req.OCPLoadType = plan.OCPLoadType
			st.req.SkipLoadType = false
		} else {
			st.req.OCPLoadType = ""
			st.req.SkipLoadType = true
		}
	}
	if plan.BaselineName != "" {
		st.req.BaselineName = plan.BaselineName
		st.req.SkipBaseline = false
	} else {
		st.req.BaselineName = ""
		st.req.SkipBaseline = true
	}

	// 若目标集群元数据已加载，验证规格与负载类型兼容性，PrimaryZone 采用推荐均衡值
	if st.meta != nil {
		unitValid := false
		for _, u := range st.meta.UnitSpecs {
			if u.Name == st.req.UnitSpecName {
				unitValid = true
				break
			}
		}
		if !unitValid {
			st.req.UnitSpecName = ""
		}
		if !st.meta.SupportsLoadType {
			st.req.OCPLoadType = ""
			st.req.SkipLoadType = false
		}
		if !store.IsVersionAtLeast44(st.meta.OBVersion) {
			st.req.WorkloadType = ""
		}
		for _, pz := range st.meta.PrimaryZoneOptions {
			if pz.Recommended {
				st.req.PrimaryZone = pz.PrimaryZone
				break
			}
		}
		if st.req.PrimaryZone == "" && len(st.meta.PrimaryZoneOptions) > 0 {
			st.req.PrimaryZone = st.meta.PrimaryZoneOptions[0].PrimaryZone
		}
	}

	// 清空租户强绑定标识，强制为新租户命名与设定系统名
	st.req.TenantName = ""
	st.req.SystemAlias = ""
	st.batchMode = "single"
	st.batchTenantNames = nil
	st.aliasFollowTenant = true
	st.bizDBNames = nil
	st.bizUsernames = nil
	st.req.BizDatabases = nil
	st.req.BizUsers = nil

	// 反推业务密码策略、管理员策略与运维角色勾选（绝不继承明文密码）
	bizStrat := "random"
	enabledOps := make(map[string]protocol.ProvisionPlannedAccount)
	for _, acc := range plan.Accounts {
		switch acc.RoleType {
		case "admin":
			st.req.AdminPwdStrategy = firstNonEmptyStr(acc.PasswordStrategy, "random")
			st.req.AdminPwdPreset = acc.PasswordPreset
			st.req.AdminManualPwd = ""
			switch st.req.AdminPwdStrategy {
			case "vault_preset":
				if acc.PasswordPreset != "" {
					st.adminChoiceID = "preset:" + acc.PasswordPreset
				}
			case "prompt":
				st.adminChoiceID = "prompt"
			default:
				st.adminChoiceID = "random"
			}
		case "biz":
			if acc.PasswordStrategy != "" {
				bizStrat = acc.PasswordStrategy
			}
		default:
			enabledOps[acc.RoleType] = acc
		}
	}
	if bizStrat == "same_as_username" && (st.prof == nil || st.prof.Env != "test") {
		bizStrat = "random"
	}
	st.bizPwdStrategy = bizStrat
	switch bizStrat {
	case "same_as_username":
		st.bizConfigMode = "quick_same"
	case "prompt":
		st.bizConfigMode = "custom"
	default:
		st.bizConfigMode = "quick_random"
	}

	if st.meta != nil {
		var overrides []protocol.ProvisionRoleOverride
		for _, rt := range st.meta.RoleTemplates {
			if rt.RoleKey == "admin" {
				continue
			}
			_, on := enabledOps[rt.RoleKey]
			ov := protocol.ProvisionRoleOverride{
				RoleKey:          rt.RoleKey,
				Enabled:          on,
				PasswordStrategy: rt.PasswordStrategy,
				PasswordPreset:   rt.PasswordPreset,
			}
			overrides = append(overrides, ov)
		}
		st.req.RoleOverrides = overrides
		st.hasRoleSelection = true
	}
}

func runWithElapsedSpinner(label string, fn func() error) error {
	return tui.RunWithSpinner(context.Background(), label, func(context.Context) error {
		return fn()
	})
}

// runProvisionWizard implements the fine-grained back-navigable 6-step wizard with Dry-Run field edits.
func runProvisionWizard(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, preCluster string) error {
	st := newProvisionWizardState(prof, preCluster)
	if st.preCluster != "" {
		var meta *protocol.ProvisionMetaResp
		if err := tui.RunWithSpinner(ctx, fmt.Sprintf("正在从 OCP 实时拉取集群 %s 拓扑与 Unit 规格", st.preCluster), func(sctx context.Context) error {
			var merr error
			meta, merr = cli.GetProvisionMeta(sctx, st.preCluster)
			return merr
		}); err != nil {
			return err
		}
		if !meta.OCPAdminConfigured {
			return fmt.Errorf("OCP 数据源 %q 尚未配置独立的管理/建租户凭证，无法发起建租户（请在 OCP 4.x 数据源管理中配置管理凭证）", meta.OCPSourceName)
		}
		st.applyClusterMeta(meta)
	}
	return runProvisionWizardLoop(ctx, cli, st, st.firstStep())
}

func formatCloneResumeNotice(clusterName, compatMode, unitSpecName, charset string) string {
	compat := strings.ToUpper(compatMode)
	if strings.TrimSpace(unitSpecName) == "" {
		return fmt.Sprintf("✓ 已克隆模板配置 [%s | %s | 规格:待重选 | 字符集:%s]，历史规格在当前集群已不可用，请先重新选择 Unit 规格（%s）",
			clusterName, compat, charset, tui.PromptHint("按 Esc 可逐级回退微调前置配置", "输入 0/q 可逐级回退微调前置配置"))
	}
	return fmt.Sprintf("✓ 已克隆模板配置 [%s | %s | 规格:%s | 字符集:%s]，请输入新租户名（%s）",
		clusterName, compat, unitSpecName, charset, tui.PromptHint("按 Esc 可逐级回退微调前置配置", "输入 < 可逐级回退微调前置配置"))
}

func runProvisionWizardWithClone(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, clonePlan *protocol.ProvisionPlanResp) error {
	if clonePlan == nil {
		return fmt.Errorf("所选历史任务缺少计划快照，无法克隆")
	}
	fmt.Fprintf(os.Stderr, "正在从 OCP 实时拉取集群 %s 的最新拓扑与 Unit 规格...\n", clonePlan.ClusterName)
	meta, err := cli.GetProvisionMeta(ctx, clonePlan.ClusterName)
	if err != nil {
		return err
	}
	if !meta.OCPAdminConfigured {
		return fmt.Errorf("OCP 数据源 %q 尚未配置独立的管理/建租户凭证，无法发起建租户（请先执行 obx ocp edit %s 或在 obx ocp 编辑菜单配置管理凭证）", meta.OCPSourceName, meta.OCPSourceName)
	}
	st := newProvisionWizardState(prof, "")
	st.applyClusterMeta(meta)
	applyClonedPlanToWizardState(st, clonePlan)
	fmt.Fprintln(os.Stderr, formatCloneResumeNotice(clonePlan.ClusterName, st.req.CompatMode, st.req.UnitSpecName, st.req.Charset))
	startStep := pwStepTenantName
	if st.req.UnitSpecName == "" {
		startStep = pwStepUnitSpec
	}
	return runProvisionWizardLoop(ctx, cli, st, startStep)
}

func runProvisionWizardLoop(ctx context.Context, cli *client.Client, st *provisionWizardState, startStep provWizardStep) error {
	step := startStep
	for {
		if step == pwStepDryRun {
			backStep, done, err := runProvisionDryRunLoop(ctx, cli, st)
			if err != nil {
				return err
			}
			if done {
				return nil
			}
			step = backStep
			continue
		}

		ok, err := runProvisionWizardStep(ctx, cli, st, step)
		if err != nil {
			return err
		}
		if !ok {
			prev, hasPrev := st.prevStep(step)
			if !hasPrev {
				return nil
			}
			step = prev
			continue
		}
		step = st.nextStep(step)
	}
}

func runProvisionWizardStep(ctx context.Context, cli *client.Client, st *provisionWizardState, step provWizardStep) (bool, error) {
	switch step {
	case pwStepCluster:
		if len(st.clusters) == 0 {
			clusters, err := cli.ListClusters(ctx)
			if err != nil {
				return false, err
			}
			st.clusters = clusters
		}
		var ocpOpts []tui.Option
		for _, c := range st.clusters {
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
			return false, fmt.Errorf("当前没有关联 OCP 的集群；请先执行 obx ocp 同步集群")
		}
		sel, err := tui.SelectTableDefault("[1/6] 选择目标集群", "仅显示已关联 OCP 的集群", []string{"集群名", "OB版本", "OBProxy 接入", "已纳管租户"}, ocpOpts, len(ocpOpts) > 5, st.req.ClusterName)
		if err != nil || sel == nil {
			return false, err
		}
		if st.meta == nil || st.meta.ClusterName != sel.ID {
			var meta *protocol.ProvisionMetaResp
			if err := tui.RunWithSpinner(ctx, fmt.Sprintf("正在从 OCP 拉取集群 %s 拓扑与 Unit 规格", sel.ID), func(sctx context.Context) error {
				var merr error
				meta, merr = cli.GetProvisionMeta(sctx, sel.ID)
				return merr
			}); err != nil {
				return false, err
			}
			if !meta.OCPAdminConfigured {
				return false, fmt.Errorf("OCP 数据源 %q 尚未配置管理凭证，无法建租户（请在 OCP 数据源管理中补充配置）", meta.OCPSourceName)
			}
			st.applyClusterMeta(meta)
		}
		return true, nil

	case pwStepMode:
		modeOpt, err := tui.SelectOneDefault("[2/6] 选择租户兼容模式", st.breadcrumb(), []tui.Option{
			{ID: "mysql", Label: "MySQL 兼容模式", Detail: "默认 utf8mb4 / utf8mb4_general_ci，支持独立业务库与库级授权"},
			{ID: "oracle", Label: "Oracle 兼容模式", Detail: "用户即 Schema（默认大写），字符序跟随 OCP 默认"},
		}, false, st.req.CompatMode)
		if err != nil || modeOpt == nil {
			return false, err
		}
		st.switchCompatMode(modeOpt.ID)
		return true, nil

	case pwStepWorkload:
		defWL := firstNonEmptyStr(st.req.WorkloadType, "oltp")
		wlOpt, err := tui.SelectOneDefault("[2/6] 选择业务负载场景 (OB >= 4.4)", formatSub(st.breadcrumb(), "自动匹配对应基线与默认 OCP loadType"), []tui.Option{
			{ID: "oltp", Label: "OLTP (交易型)", Detail: "低延迟高并发交易，默认联动 EXPRESS_OLTP"},
			{ID: "htap", Label: "HTAP (混合型)", Detail: "交易与分析混合负载，默认联动 HTAP"},
			{ID: "olap", Label: "OLAP (分析型)", Detail: "大查询高并行分析，默认联动 OLAP"},
		}, false, defWL)
		if err != nil || wlOpt == nil {
			return false, err
		}
		if st.req.WorkloadType != wlOpt.ID {
			st.req.WorkloadType = wlOpt.ID
			st.req.BaselineName = ""
		}
		return true, nil

	case pwStepUnitSpec:
		hasStats, minCPU, minMemGB, zoneSummary := computeClusterMinFreeResources(st.meta.Zones)
		headers := []string{"规格名", "CPU", "内存"}
		subTip := tui.PromptHint("直接输入关键字模糊过滤（如 4C16G）", "可输入 /关键词 过滤规格（如 /4C16G）")
		if hasStats {
			headers = []string{"规格名", "CPU", "内存", "余量评估"}
			subTip = fmt.Sprintf("各Zone剩余: %s", zoneSummary)
		}
		specMap := make(map[string]protocol.OCPUnitSpecInfo, len(st.meta.UnitSpecs))
		var specOpts []tui.Option
		for _, sp := range st.meta.UnitSpecs {
			specMap[sp.Name] = sp
			cols := []string{
				sp.Name,
				fmt.Sprintf("%.0f~%.0f C", sp.MinCPU, sp.MaxCPU),
				fmt.Sprintf("%.0f~%.0f GB", sp.MinMemGB, sp.MaxMemGB),
			}
			searchTxt := fmt.Sprintf("%s %.0fC %.0fG", sp.Name, sp.MaxCPU, sp.MaxMemGB)
			if hasStats {
				fitStatus := "✓ 充足"
				if sp.MaxCPU > minCPU || sp.MaxMemGB > minMemGB {
					fitStatus = "⚠ 超出单Zone余量"
				}
				cols = append(cols, fitStatus)
				searchTxt += " " + fitStatus
			}
			specOpts = append(specOpts, tui.Option{
				ID:         sp.Name,
				Label:      sp.Name,
				Columns:    cols,
				SearchText: searchTxt,
			})
		}
		if len(specOpts) == 0 {
			return false, fmt.Errorf("OCP 未返回可用 Unit 规格")
		}
		for {
			specSel, err := tui.SelectTableDefault("[3/6] 选择 OCP Unit 规格 (单 Zone 1 Unit)", formatSub(st.breadcrumb(), subTip), headers, specOpts, true, st.req.UnitSpecName)
			if err != nil || specSel == nil {
				return false, err
			}
			picked := specMap[specSel.ID]
			if hasStats && (picked.MaxCPU > minCPU || picked.MaxMemGB > minMemGB) {
				yes, confCancelled, cerr := askConfirm(
					fmt.Sprintf("规格 %s (%.0fC/%.0fG) 超出当前单 Zone 最低余量 (%.0fC/%.0fG)", picked.Name, picked.MaxCPU, picked.MaxMemGB, minCPU, minMemGB),
					"OCP 建租户可能因资源不足失败；是否仍坚持使用该规格?",
					false,
				)
				if cerr != nil {
					return false, cerr
				}
				if confCancelled || !yes {
					continue
				}
			}
			st.req.UnitSpecName = specSel.ID
			return true, nil
		}

	case pwStepPrimaryZone:
		var pzOpts []tui.Option
		defPZ := st.req.PrimaryZone
		for _, o := range st.meta.PrimaryZoneOptions {
			lbl := o.PrimaryZone
			if o.Recommended {
				lbl += "  [推荐]"
				if defPZ == "" {
					defPZ = o.PrimaryZone
				}
			}
			pzOpts = append(pzOpts, tui.Option{
				ID:     o.PrimaryZone,
				Label:  lbl,
				Detail: o.Reason,
			})
		}
		pzSel, err := tui.SelectOneDefault("[3/6] 选择 Primary Zone", formatSub(st.breadcrumb(), "按业务租户数在主承载 Zone 间均衡推荐，分号分隔（禁用 RANDOM/逗号）"), pzOpts, false, defPZ)
		if err != nil || pzSel == nil {
			return false, err
		}
		st.req.PrimaryZone = pzSel.ID
		return true, nil

	case pwStepCharset:
		csOpts := []tui.Option{
			{ID: "utf8mb4", Label: "utf8mb4 (推荐默认)", Detail: "完整 4 字节 UTF-8 支持"},
			{ID: "gbk", Label: "gbk", Detail: "中文传统系统兼容"},
			{ID: "gb18030", Label: "gb18030", Detail: "国家强制中文编码标准"},
		}
		csSel, err := tui.SelectOneDefault("[3/6] 选择租户字符集", formatSub(st.breadcrumb(), "白名单默认 %，副本形态跟随集群"), csOpts, false, firstNonEmptyStr(st.req.Charset, "utf8mb4"))
		if err != nil || csSel == nil {
			return false, err
		}
		st.switchCharset(csSel.ID)
		return true, nil

	case pwStepCollation:
		for {
			presets := provision.PresetCollations(st.req.Charset)
			var colOpts []tui.Option
			inPreset := false
			for i, col := range presets {
				lbl := col
				detail := fmt.Sprintf("MySQL %s 字符序", st.req.Charset)
				if i == 0 {
					lbl += "  [推荐默认]"
					detail = "推荐默认字符序（大小写不敏感 / 通用校对规则）"
				}
				if col == st.req.Collation {
					inPreset = true
				}
				colOpts = append(colOpts, tui.Option{
					ID:     col,
					Label:  lbl,
					Detail: detail,
				})
			}
			customDetail := "手动输入其他合规字符序（须与当前字符集前缀一致）"
			defCol := st.req.Collation
			if defCol != "" && !inPreset {
				customDetail = fmt.Sprintf("当前自定义值: %s", defCol)
				defCol = "__custom__"
			} else if defCol == "" && len(presets) > 0 {
				defCol = presets[0]
			}
			colOpts = append(colOpts, tui.Option{
				ID:     "__custom__",
				Label:  "✎ 手动输入自定义字符序",
				Detail: customDetail,
			})
			colSel, err := tui.SelectOneDefault(fmt.Sprintf("[3/6] 选择 MySQL 字符序 (%s)", st.req.Charset), formatSub(st.breadcrumb(), "同步应用于 OCP 建租户与 MySQL 业务库建库"), colOpts, false, defCol)
			if err != nil || colSel == nil {
				return false, err
			}
			if colSel.ID != "__custom__" {
				st.req.Collation = colSel.ID
				return true, nil
			}
			initCustom := st.req.Collation
			if initCustom == "" && len(presets) > 0 {
				initCustom = presets[0]
			}
			customVal, cancelled, ierr := askInput(
				fmt.Sprintf("[3/6] 输入自定义字符序 (%s)", st.req.Charset),
				formatSub(st.breadcrumb(), fmt.Sprintf("须以 %s_ 开头且仅含小写字母/数字/下划线", st.req.Charset)),
				presets[0],
				initCustom,
				func(raw string) error {
					if strings.TrimSpace(raw) == "" {
						return fmt.Errorf("字符序不能为空")
					}
					_, _, verr := provision.ValidateCharsetCollation("mysql", st.req.Charset, raw)
					return verr
				},
			)
			if ierr != nil {
				return false, ierr
			}
			if cancelled {
				continue
			}
			_, normCol, _ := provision.ValidateCharsetCollation("mysql", st.req.Charset, customVal)
			st.req.Collation = normCol
			return true, nil
		}

	case pwStepLoadType:
		defLT := store.DefaultOCPLoadType(st.meta.OBVersion, st.req.WorkloadType)
		for _, b := range st.meta.Baselines {
			if b.Scope == "tenant" && b.CompatMode == st.req.CompatMode && b.WorkloadType == st.req.WorkloadType && b.OCPLoadType != "" {
				defLT = b.OCPLoadType
				break
			}
		}
		ltDetail := "OB 4.2.5+ 默认建议值（建完后仍按所选基线生效）"
		if st.req.WorkloadType != "" {
			ltDetail = fmt.Sprintf("由 %s 负载场景联动（建完后仍按所选基线生效）", strings.ToUpper(st.req.WorkloadType))
		}
		ltOpts := []tui.Option{
			{ID: defLT, Label: defLT + "  [推荐默认]", Detail: ltDetail},
			{ID: "EXPRESS_OLTP", Label: "EXPRESS_OLTP", Detail: "高吞吐核心交易型"},
			{ID: "COMPLEX_OLTP", Label: "COMPLEX_OLTP", Detail: "复杂事务 / 联表交易型"},
			{ID: "OLAP", Label: "OLAP", Detail: "纯分析 / 数仓型"},
			{ID: "HTAP", Label: "HTAP", Detail: "混合交易与分析型"},
			{ID: "KV", Label: "KV", Detail: "键值 / 宽列（OBKV）高吞吐低延迟型"},
			{ID: provIDSkip, Label: "(不传 loadType)", Detail: "仅兼容旧版 OCP 时使用（OCP 4.3.5 对 OB >= 4.2.5 必填）"},
		}
		var dedup []tui.Option
		seen := make(map[string]bool)
		for _, o := range ltOpts {
			if seen[o.ID] {
				continue
			}
			seen[o.ID] = true
			dedup = append(dedup, o)
		}
		curLT := defLT
		if st.req.SkipLoadType {
			curLT = provIDSkip
		} else if st.req.OCPLoadType != "" {
			curLT = st.req.OCPLoadType
		}
		ltSel, err := tui.SelectOneDefault("[3/6] 确认 OCP loadType", formatSub(st.breadcrumb(), fmt.Sprintf("OB %s (>= 4.2.5) 建租户场景参数", st.meta.OBVersion)), dedup, false, curLT)
		if err != nil || ltSel == nil {
			return false, err
		}
		if ltSel.ID == provIDSkip {
			st.req.SkipLoadType = true
			st.req.OCPLoadType = ""
		} else {
			st.req.SkipLoadType = false
			st.req.OCPLoadType = ltSel.ID
		}
		return true, nil

	case pwStepTenantName:
		prevName := st.req.TenantName
		isTestEnv := st.prof != nil && st.prof.Env == "test"
		if !isTestEnv {
			tname, cancelled, err := askInput("[4/6] 输入租户名称", formatSub(st.breadcrumb(), "须以字母开头，仅含字母/数字/下划线且不与集群已有租户重名"), "例如: t_pay", st.req.TenantName, st.validateTenantNameInput)
			if err != nil || cancelled {
				return false, err
			}
			st.batchMode = "single"
			st.batchTenantNames = []string{tname}
			st.req.TenantName = tname
		} else {
			modePicked := false
			for !modePicked {
				modeOpts := []tui.Option{
					{ID: "single", Label: "创建单个租户", Detail: "常规单租户标准化部署"},
					{ID: "batch_env", Label: "批量创建 · 多环境模板 (dev / sit / uat)", Detail: "输入前缀并勾选环境后缀，一次确认按序创建"},
					{ID: "batch_list", Label: "批量创建 · 手动输入多个租户名", Detail: "逗号分隔录入多个租户名，一次确认按序创建"},
				}
				mSel, merr := tui.SelectOneDefault("[4/6] 选择租户创建方式 (测试环境)", st.breadcrumb(), modeOpts, false, firstNonEmptyStr(st.batchMode, "single"))
				if merr != nil || mSel == nil {
					return false, merr
				}
				switch mSel.ID {
				case "single":
					tname, cancelled, err := askInput("[4/6] 输入租户名称", formatSub(st.breadcrumb(), "须以字母开头，仅含字母/数字/下划线且不与集群已有租户重名"), "例如: t_pay", st.req.TenantName, st.validateTenantNameInput)
					if err != nil {
						return false, err
					}
					if cancelled {
						continue
					}
					st.batchMode = "single"
					st.batchTenantNames = []string{tname}
					st.req.TenantName = tname
					modePicked = true
				case "batch_env":
					initPrefix := st.batchPrefix
					if initPrefix == "" && st.req.TenantName != "" {
						initPrefix = st.req.TenantName
					}
					prefix, cancelled, err := askInput("[4/6] 输入批量租户前缀名称", formatSub(st.breadcrumb(), "将与所选环境后缀拼接为 <前缀>_<后缀>，如 ifrs -> ifrs_dev"), "例如: ifrs", initPrefix, func(raw string) error {
						p := strings.TrimRight(strings.TrimSpace(raw), "_")
						if p == "" {
							return fmt.Errorf("前缀不能为空")
						}
						return provision.ValidateIdentifier("租户前缀", p)
					})
					if err != nil {
						return false, err
					}
					if cancelled {
						continue
					}
					sfxOpts := []tui.Option{
						{ID: "dev", Label: "dev (开发)", Detail: strings.TrimRight(prefix, "_") + "_dev"},
						{ID: "sit", Label: "sit (集成测试)", Detail: strings.TrimRight(prefix, "_") + "_sit"},
						{ID: "uat", Label: "uat (验收测试)", Detail: strings.TrimRight(prefix, "_") + "_uat"},
						{ID: "perf", Label: "perf (压测)", Detail: strings.TrimRight(prefix, "_") + "_perf"},
						{ID: "pre", Label: "pre (预发)", Detail: strings.TrimRight(prefix, "_") + "_pre"},
					}
					initSel := make(map[string]bool)
					if len(st.batchSuffixes) > 0 {
						for _, sx := range st.batchSuffixes {
							initSel[sx] = true
						}
					} else {
						initSel["dev"], initSel["sit"], initSel["uat"] = true, true, true
					}
					picked, sCancelled, serr := tui.SelectMultiRequired("[4/6] 勾选需要创建的环境后缀", formatSub(st.breadcrumb(), "默认勾选 dev/sit/uat，可增删后确认"), sfxOpts, initSel)
					if serr != nil {
						return false, serr
					}
					if sCancelled {
						continue
					}
					var sfxs []string
					for _, p := range picked {
						sfxs = append(sfxs, p.ID)
					}
					names, nerr := provision.ExpandBatchTenantNames(nil, prefix, sfxs)
					if nerr == nil {
						nerr = st.validateBatchTenantList(names)
					}
					if nerr != nil {
						fmt.Fprintf(os.Stderr, "\n[!] 批量租户校验未通过: %v\n", nerr)
						pauseBeforeMenu()
						continue
					}
					st.batchMode = "batch_env"
					st.batchPrefix = strings.TrimRight(strings.TrimSpace(prefix), "_")
					st.batchSuffixes = sfxs
					st.batchTenantNames = names
					st.req.TenantName = names[0]
					modePicked = true
				case "batch_list":
					initCSV := ""
					if len(st.batchTenantNames) > 1 {
						initCSV = strings.Join(st.batchTenantNames, ",")
					} else if st.req.TenantName != "" {
						initCSV = st.req.TenantName
					}
					rawList, cancelled, err := askInput("[4/6] 输入多个租户名 (逗号分隔)", formatSub(st.breadcrumb(), "例如: ifrs_dev,ifrs_sit,ifrs_uat"), "ifrs_dev,ifrs_sit,ifrs_uat", initCSV, func(raw string) error {
						names, nerr := provision.ExpandBatchTenantNames(splitCSVNonEmpty(raw), "", nil)
						if nerr != nil {
							return nerr
						}
						return st.validateBatchTenantList(names)
					})
					if err != nil {
						return false, err
					}
					if cancelled {
						continue
					}
					names, _ := provision.ExpandBatchTenantNames(splitCSVNonEmpty(rawList), "", nil)
					st.batchMode = "batch_list"
					st.batchTenantNames = names
					st.req.TenantName = names[0]
					modePicked = true
				}
			}
		}
		if prevName != "" && prevName != st.req.TenantName {
			if st.req.SystemAlias == prevName {
				st.req.SystemAlias = st.req.TenantName
			}
		}
		if st.bizConfigMode == "quick_random" || st.bizConfigMode == "quick_same" {
			st.applyBizQuickMode(st.bizConfigMode)
		}
		return true, nil

	case pwStepSystemAlias:
		const (
			aliasSameID   = "__same_as_tenant__"
			aliasCustomID = "__custom__"
		)
		for {
			isTestEnv := st.prof != nil && st.prof.Env == "test"
			sameLabel := fmt.Sprintf("沿用租户名 (%s) [推荐快捷]", st.req.TenantName)
			sameDetail := "免手输，直接作为别名及安全交付单系统名"
			if isTestEnv {
				sameDetail = "免手输，直接作为租户业务系统别名"
			}
			if len(st.batchTenantNames) > 1 {
				sameLabel = fmt.Sprintf("各自沿用对应租户名 (%s / %s ...) [推荐快捷]", st.batchTenantNames[0], st.batchTenantNames[1])
				sameDetail = "每个租户的系统别名各自等于其租户名"
			}
			opts := []tui.Option{
				{
					ID:     aliasSameID,
					Label:  sameLabel,
					Detail: sameDetail,
				},
			}
			customDetail := "手动输入新的中文或英文业务系统名"
			inKnown := false
			for _, a := range st.meta.KnownSystemAliases {
				if a == st.req.SystemAlias {
					inKnown = true
				}
			}
			if !st.aliasFollowTenant && st.req.SystemAlias != "" && st.req.SystemAlias != st.req.TenantName && !inKnown {
				customDetail = fmt.Sprintf("当前自定义值: %s", st.req.SystemAlias)
			}
			opts = append(opts, tui.Option{
				ID:     aliasCustomID,
				Label:  "✎ 手动输入新业务系统名",
				Detail: customDetail,
			})
			for _, a := range st.meta.KnownSystemAliases {
				if a == "" || a == st.req.TenantName {
					continue
				}
				opts = append(opts, tui.Option{
					ID:         a,
					Label:      a,
					Detail:     "历史已登记业务系统名（可直接输入关键字筛选）",
					SearchText: a,
				})
			}

			defAliasID := aliasSameID
			if !st.aliasFollowTenant && st.req.SystemAlias != "" && st.req.SystemAlias != st.req.TenantName {
				if inKnown {
					defAliasID = st.req.SystemAlias
				} else {
					defAliasID = aliasCustomID
				}
			}
			aliasSub := "存入别名并用于安全交付单，支持关键字筛选历史系统"
			aliasInputSub := "存入别名并用于给安全部门的交付单"
			if isTestEnv {
				aliasSub = "存入租户业务系统别名，支持关键字筛选历史系统"
				aliasInputSub = "存入租户业务系统别名，便于后续检索与识别"
			}
			sel, err := tui.SelectOneDefault("[4/6] 选择或输入业务系统名称", formatSub(st.breadcrumb(), aliasSub), opts, len(opts) > 2, defAliasID)
			if err != nil || sel == nil {
				return false, err
			}
			switch sel.ID {
			case aliasSameID:
				st.aliasFollowTenant = true
				st.req.SystemAlias = st.req.TenantName
				return true, nil
			case aliasCustomID:
				initAlias := st.req.SystemAlias
				if initAlias == st.req.TenantName {
					initAlias = ""
				}
				alias, cancelled, ierr := askInput("[4/6] 输入业务系统名称", formatSub(st.breadcrumb(), aliasInputSub), "例如: 支付核心系统", initAlias, validateNonEmpty("业务系统名称"))
				if ierr != nil {
					return false, ierr
				}
				if cancelled {
					continue
				}
				st.aliasFollowTenant = false
				st.req.SystemAlias = alias
				return true, nil
			default:
				st.aliasFollowTenant = false
				st.req.SystemAlias = sel.ID
				return true, nil
			}
		}

	case pwStepBizQuickMode:
		tUser := st.req.TenantName
		if st.req.CompatMode == "oracle" {
			tUser = strings.ToUpper(st.req.TenantName)
		}
		lowerPwd := strings.ToLower(tUser)
		isBatch := len(st.batchTenantNames) > 1
		isTestEnv := st.prof != nil && st.prof.Env == "test"

		var quickOpts []tui.Option
		var sameOpt tui.Option
		if isTestEnv {
			if st.req.CompatMode == "mysql" {
				lbl := "快捷配置 · 同名库/用户 + 小写同名密码 [推荐]"
				det := fmt.Sprintf("库 %s · 用户 %s · 密码 %s（仅 test 环境）", st.req.TenantName, tUser, lowerPwd)
				if isBatch {
					lbl = "快捷配置 · 各自同名库/用户 + 小写同名密码 [推荐]"
					det = fmt.Sprintf("%d 个租户各自同名建库建号，密码为对应小写名（仅 test 环境）", len(st.batchTenantNames))
				}
				sameOpt = tui.Option{ID: "quick_same", Label: lbl, Detail: det}
			} else {
				lbl := "快捷配置 · 同名用户 + 小写密码 [推荐]"
				det := fmt.Sprintf("用户 %s · 密码 %s（仅 test 环境）", tUser, lowerPwd)
				if isBatch {
					lbl = "快捷配置 · 各自同名用户(大写) + 小写密码 [推荐]"
					det = fmt.Sprintf("%d 个租户各自用户大写、密码小写（如 %s -> %s）", len(st.batchTenantNames), tUser, lowerPwd)
				}
				sameOpt = tui.Option{ID: "quick_same", Label: lbl, Detail: det}
			}
			quickOpts = append(quickOpts, sameOpt)
		}

		var randOpt tui.Option
		if st.req.CompatMode == "mysql" {
			lbl := "标准快捷 · 同名库/用户 + 18位强随机密码"
			det := fmt.Sprintf("库 %s · 用户 %s · 自动授读写与全租户只读", st.req.TenantName, tUser)
			if isBatch {
				lbl = "标准快捷 · 各自同名库/用户 + 18位强随机密码"
				det = "各租户同名建库建号，自动授读写与全租户只读"
			}
			randOpt = tui.Option{
				ID:     "quick_random",
				Label:  lbl,
				Detail: det,
			}
		} else {
			lbl := "标准快捷 · 同名用户/Schema + 18位强随机密码"
			det := fmt.Sprintf("用户 %s · 自动授 CONNECT, RESOURCE, CREATE VIEW 与全租户只读", tUser)
			if isBatch {
				lbl = "标准快捷 · 各自同名用户/Schema + 18位强随机密码"
				det = "各租户同名建用户，自动授 CONNECT, RESOURCE, CREATE VIEW 与全租户只读"
			}
			randOpt = tui.Option{
				ID:     "quick_random",
				Label:  lbl,
				Detail: det,
			}
		}
		quickOpts = append(quickOpts, randOpt)
		quickOpts = append(quickOpts, tui.Option{
			ID:     "custom",
			Label:  "✎ 自定义业务库、用户与密码",
			Detail: "支持多库、多用户、{tenant} 占位符或手动设密",
		})
		defMode := st.bizConfigMode
		if defMode == "" {
			if isTestEnv {
				defMode = "quick_same"
			} else {
				defMode = "quick_random"
			}
		}
		if defMode == "quick_same" && !isTestEnv {
			defMode = "quick_random"
		}
		qSel, err := tui.SelectOneDefault("[4/6] 业务库与业务账号配置", formatSub(st.breadcrumb(), "1:1 同名配置可直接回车跳过多步输入"), quickOpts, false, defMode)
		if err != nil || qSel == nil {
			return false, err
		}
		if qSel.ID == "custom" {
			st.bizConfigMode = "custom"
			return true, nil
		}
		st.applyBizQuickMode(qSel.ID)
		return true, nil

	case pwStepBizDBs:
		defDB := st.req.TenantName
		hint := "多个用逗号分隔，默认与租户同名"
		if len(st.batchTenantNames) > 1 {
			defDB = "{tenant}"
			hint = "批量模式下支持 {tenant} 占位符或填固定共享库名，多个用逗号分隔"
		}
		if len(st.bizDBNames) > 0 {
			defDB = strings.Join(st.bizDBNames, ",")
		}
		rawDBs, cancelled, err := askInput("[4/6] 输入业务数据库名", formatSub(st.breadcrumb(), hint), "例如: app_db1,app_db2", defDB, st.validateBizDBsInput)
		if err != nil || cancelled {
			return false, err
		}
		st.bizDBNames = splitCSVNonEmpty(rawDBs)
		st.syncBizUsers()
		return true, nil

	case pwStepBizUsers:
		defUsers := st.req.TenantName
		if len(st.batchTenantNames) > 1 {
			defUsers = "{tenant}"
		} else if st.req.CompatMode == "oracle" {
			defUsers = strings.ToUpper(defUsers)
		}
		if len(st.bizUsernames) > 0 {
			defUsers = strings.Join(st.bizUsernames, ",")
		}
		title := "[4/6] 输入业务用户名"
		hint := "多个用逗号分隔，均默认附带全租户只读 SELECT ON *.*"
		placeholder := "例如: app_rw"
		if len(st.batchTenantNames) > 1 {
			hint = "批量模式下支持 {tenant} 占位符或填固定共享用户名，多个用逗号分隔"
		}
		if st.req.CompatMode == "oracle" {
			title = "[4/6] 输入 Oracle 业务用户/Schema 名"
			hint = "多个用逗号分隔，默认大写并附带全租户只读"
			if len(st.batchTenantNames) > 1 {
				hint = "批量模式下支持 {tenant} 占位符（自动转大写）或固定用户名，多个逗号分隔"
			}
			placeholder = "例如: APP_CORE"
		}
		rawUsers, cancelled, err := askInput(title, formatSub(st.breadcrumb(), hint), placeholder, defUsers, st.validateBizUsersInput)
		if err != nil || cancelled {
			return false, err
		}
		users := splitCSVNonEmpty(rawUsers)
		if st.req.CompatMode == "oracle" {
			for i := range users {
				if !strings.Contains(users[i], "{tenant}") {
					users[i] = strings.ToUpper(users[i])
				}
			}
		}
		st.bizUsernames = users
		st.syncBizUsers()
		return true, nil

	case pwStepBizPwdStrategy:
		var pwdStratOpts []tui.Option
		defStrat := firstNonEmptyStr(st.bizPwdStrategy, "random")
		if st.prof != nil && st.prof.Env == "test" {
			pwdStratOpts = append(pwdStratOpts, tui.Option{
				ID:     "same_as_username",
				Label:  "与用户名同名·小写 [测试推荐]",
				Detail: "仅 test 环境可用，统一小写（如 IFRS_DEV -> ifrs_dev）",
			})
			if st.bizPwdStrategy == "" {
				defStrat = "same_as_username"
			}
		}
		pwdStratOpts = append(pwdStratOpts,
			tui.Option{ID: "random", Label: "自动生成 18 位强随机密码", Detail: "一户一密，加密存入 Vault"},
			tui.Option{ID: "prompt", Label: "手动输入业务用户密码", Detail: "加密存入 Vault"},
		)
		title := "[4/6] 业务用户密码策略"
		if st.req.CompatMode == "oracle" {
			title = "[4/6] Oracle 业务用户密码策略"
		}
		stratSel, err := tui.SelectOneDefault(title, st.breadcrumb(), pwdStratOpts, false, defStrat)
		if err != nil || stratSel == nil {
			return false, err
		}
		st.bizPwdStrategy = stratSel.ID
		st.syncBizUsers()
		return true, nil

	case pwStepBizDBMapping:
		var dbOpts []tui.Option
		for _, d := range st.bizDBNames {
			dbOpts = append(dbOpts, tui.Option{ID: d, Label: d})
		}
		for i := 0; i < len(st.req.BizUsers); {
			u := &st.req.BizUsers[i]
			initSel := make(map[string]bool, len(st.bizDBNames))
			if len(u.Databases) > 0 {
				for _, d := range u.Databases {
					initSel[d] = true
				}
			} else {
				for _, d := range st.bizDBNames {
					initSel[d] = true
				}
			}
			picked, cancelled, err := tui.SelectMultiRequired(
				fmt.Sprintf("[4/6] 为业务用户 %s 勾选拥有读写权限的业务库 (%d/%d)", u.Username, i+1, len(st.req.BizUsers)),
				formatSub(st.breadcrumb(), "至少勾选 1 个业务库；全租户只读权限将默认自动赋予"),
				dbOpts,
				initSel,
			)
			if err != nil {
				return false, err
			}
			if cancelled {
				if i == 0 {
					return false, nil
				}
				i--
				continue
			}
			u.Databases = nil
			for _, p := range picked {
				u.Databases = append(u.Databases, p.ID)
			}
			i++
		}
		return true, nil

	case pwStepBizPwdInput:
		for i := 0; i < len(st.req.BizUsers); {
			u := &st.req.BizUsers[i]
			p, cancelled, err := askPasswordConfirmed(
				fmt.Sprintf("[4/6] 输入业务用户 %s 的密码 (%d/%d)", u.Username, i+1, len(st.req.BizUsers)),
				formatSub(st.breadcrumb(), "必填且需二次确认"),
			)
			if err != nil {
				return false, err
			}
			if cancelled {
				if i == 0 {
					return false, nil
				}
				i--
				continue
			}
			u.ManualPassword = p
			i++
		}
		return true, nil

	case pwStepAdminPwdStrategy:
		var adminTpl protocol.RoleTemplateInfo
		for _, rt := range st.meta.RoleTemplates {
			if rt.RoleKey == "admin" {
				adminTpl = rt
				break
			}
		}
		adminPresets := filterPresetsForRole(st.meta.Presets, "admin", adminTpl.PasswordPreset)
		adminPresetSet := make(map[string]bool, len(adminPresets))
		for _, p := range adminPresets {
			adminPresetSet[p.Name] = true
		}
		var adminOpts []tui.Option
		if adminTpl.PasswordPreset != "" && adminPresetSet[adminTpl.PasswordPreset] {
			adminOpts = append(adminOpts, tui.Option{
				ID:     "preset:" + adminTpl.PasswordPreset,
				Label:  fmt.Sprintf("使用预存密码 (%s) [免手输]", adminTpl.PasswordPreset),
				Detail: "从 Vault 自动读取管理员预存密码",
			})
		}
		for _, p := range adminPresets {
			if p.Name == adminTpl.PasswordPreset {
				continue
			}
			roleTag := "通用"
			if p.RoleKey != "" {
				roleTag = p.RoleKey
			}
			adminOpts = append(adminOpts, tui.Option{
				ID:     "preset:" + p.Name,
				Label:  fmt.Sprintf("使用预存密码: %s", p.Name),
				Detail: firstNonEmptyStr(p.Description, roleTag+" 预存密码"),
			})
		}
		adminOpts = append(adminOpts,
			tui.Option{ID: "random", Label: "自动生成 18 位强随机密码", Detail: "一户一密，加密存入 Vault"},
			tui.Option{ID: "prompt", Label: "手动输入管理员密码", Detail: "加密存入 Vault"},
		)
		defAdm := st.adminChoiceID
		if defAdm == "" {
			switch st.req.AdminPwdStrategy {
			case "vault_preset":
				if st.req.AdminPwdPreset != "" {
					defAdm = "preset:" + st.req.AdminPwdPreset
				}
			case "prompt":
				defAdm = "prompt"
			case "random":
				defAdm = "random"
			}
		}
		admSel, err := tui.SelectOneDefault("[5/6] 租户管理员密码策略 (root / SYS)", st.breadcrumb(), adminOpts, false, defAdm)
		if err != nil || admSel == nil {
			return false, err
		}
		st.adminChoiceID = admSel.ID
		switch {
		case strings.HasPrefix(admSel.ID, "preset:"):
			st.req.AdminPwdStrategy = "vault_preset"
			st.req.AdminPwdPreset = strings.TrimPrefix(admSel.ID, "preset:")
			st.req.AdminManualPwd = ""
		case admSel.ID == "prompt":
			st.req.AdminPwdStrategy = "prompt"
			st.req.AdminPwdPreset = ""
		default:
			st.req.AdminPwdStrategy = "random"
			st.req.AdminPwdPreset = ""
			st.req.AdminManualPwd = ""
		}
		return true, nil

	case pwStepAdminPwdInput:
		p, cancelled, err := askPasswordConfirmed("[5/6] 输入租户管理员密码", formatSub(st.breadcrumb(), "必填且需二次确认"))
		if err != nil || cancelled {
			return false, err
		}
		st.req.AdminManualPwd = p
		return true, nil

	case pwStepOpsRoles:
		presetSet := make(map[string]bool, len(st.meta.Presets))
		for _, p := range st.meta.Presets {
			presetSet[p.Name] = true
		}
		prevOvMap := make(map[string]protocol.ProvisionRoleOverride, len(st.req.RoleOverrides))
		for _, ov := range st.req.RoleOverrides {
			prevOvMap[ov.RoleKey] = ov
		}
		var opsOpts []tui.Option
		initSel := make(map[string]bool)
		for _, rt := range st.meta.RoleTemplates {
			if rt.RoleKey == "admin" {
				continue
			}
			uname := strings.ReplaceAll(rt.UsernamePattern, "{tenant}", st.req.TenantName)
			if st.req.CompatMode == "oracle" {
				uname = strings.ToUpper(uname)
			}
			pDesc := formatProvisionPwdStrategyLabel(rt.PasswordStrategy, rt.PasswordPreset)
			if rt.PasswordStrategy == "vault_preset" {
				stTag := "已录入"
				if !presetSet[rt.PasswordPreset] {
					stTag = "未录入，继续将改用强随机"
				}
				pDesc = fmt.Sprintf("预存密码:%s (%s)", rt.PasswordPreset, stTag)
			}
			opsOpts = append(opsOpts, tui.Option{
				ID:     rt.RoleKey,
				Label:  fmt.Sprintf("%-10s -> %s", rt.RoleKey, uname),
				Detail: fmt.Sprintf("%s | %s", pDesc, rt.DisplayName),
			})
			if st.hasRoleSelection {
				if prevOv, ok := prevOvMap[rt.RoleKey]; ok && prevOv.Enabled {
					initSel[rt.RoleKey] = true
				}
			} else if rt.EnabledDefault {
				initSel[rt.RoleKey] = true
			}
		}
		for {
			picked, cancelled, err := tui.SelectMulti("[5/6] 勾选本次同步创建的标准化运维账号", formatSub(st.breadcrumb(), "默认勾选配置可在「角色模板管理」随时定制"), opsOpts, initSel)
			if err != nil {
				return false, err
			}
			if cancelled {
				return false, nil
			}
			pickedSet := make(map[string]bool, len(picked))
			for _, p := range picked {
				pickedSet[p.ID] = true
			}
			initSel = pickedSet

			var missingNotes []string
			var overrides []protocol.ProvisionRoleOverride
			for _, rt := range st.meta.RoleTemplates {
				if rt.RoleKey == "admin" {
					continue
				}
				prevOv := prevOvMap[rt.RoleKey]
				ov := protocol.ProvisionRoleOverride{
					RoleKey:          rt.RoleKey,
					Enabled:          pickedSet[rt.RoleKey],
					PasswordStrategy: rt.PasswordStrategy,
					PasswordPreset:   rt.PasswordPreset,
					ManualPassword:   prevOv.ManualPassword,
				}
				if ov.Enabled && ov.PasswordStrategy == "vault_preset" && !presetSet[ov.PasswordPreset] {
					missingNotes = append(missingNotes, fmt.Sprintf("%s(预设:%s)", rt.RoleKey, ov.PasswordPreset))
					ov.PasswordStrategy = "random"
				}
				if !ov.Enabled || ov.PasswordStrategy != "prompt" {
					ov.ManualPassword = ""
				}
				overrides = append(overrides, ov)
			}
			if len(missingNotes) > 0 {
				yes, confCancelled, cerr := askConfirm(
					"所选运维角色绑定的预存密码尚未录入 Vault",
					fmt.Sprintf("缺失项: %s\n继续将自动切换为「18位强随机密码」（选择“否”或取消可留在当前步修改勾选）", strings.Join(missingNotes, "、")),
					true,
				)
				if cerr != nil {
					return false, cerr
				}
				if confCancelled || !yes {
					continue
				}
			}
			st.req.RoleOverrides = overrides
			st.hasRoleSelection = true
			return true, nil
		}

	case pwStepOpsPwdInput:
		var promptIndices []int
		for i, ov := range st.req.RoleOverrides {
			if ov.Enabled && ov.PasswordStrategy == "prompt" {
				promptIndices = append(promptIndices, i)
			}
		}
		for pos := 0; pos < len(promptIndices); {
			ov := &st.req.RoleOverrides[promptIndices[pos]]
			p, cancelled, err := askPasswordConfirmed(
				fmt.Sprintf("[5/6] 输入运维账号 (%s) 密码 (%d/%d)", ov.RoleKey, pos+1, len(promptIndices)),
				formatSub(st.breadcrumb(), "必填且需二次确认"),
			)
			if err != nil {
				return false, err
			}
			if cancelled {
				if pos == 0 {
					return false, nil
				}
				pos--
				continue
			}
			ov.ManualPassword = p
			pos++
		}
		return true, nil

	case pwStepBaseline:
		is44 := store.IsVersionAtLeast44(st.meta.OBVersion)
		var opts []tui.Option
		recommendedID := ""
		for _, b := range st.meta.Baselines {
			if b.Scope != "tenant" || b.CompatMode != st.req.CompatMode {
				continue
			}
			tag := ""
			if strings.HasPrefix(st.meta.OBVersion, b.OBVersion) {
				if (!is44 && b.WorkloadType == "") || (is44 && b.WorkloadType == st.req.WorkloadType) {
					tag = "  [推荐匹配]"
					if recommendedID == "" {
						recommendedID = b.Name
					}
				}
			}
			opts = append(opts, tui.Option{
				ID:     b.Name,
				Label:  b.Name + tag,
				Detail: fmt.Sprintf("OB %s | %s | %d项 | %s", b.OBVersion, formatBaselineModeWorkload(b.CompatMode, b.WorkloadType), len(b.Items), b.Description),
			})
		}
		opts = append(opts, tui.Option{ID: provIDSkip, Label: "(暂不套用基线参数)", Detail: "仅建租户与账号，不下发参数与全局变量"})
		sub := "OB < 4.4 按 OB版本 × 兼容模式匹配"
		if is44 {
			sub = "OB >= 4.4 按 OB版本 × 兼容模式 × 场景(OLTP/HTAP/OLAP)匹配"
		}
		defBase := recommendedID
		if st.req.SkipBaseline {
			defBase = provIDSkip
		} else if st.req.BaselineName != "" {
			defBase = st.req.BaselineName
		}
		sel, err := tui.SelectOneDefault("[6/6] 确认要套用的租户参数与全局变量基线", formatSub(st.breadcrumb(), sub), opts, len(opts) > 6, defBase)
		if err != nil || sel == nil {
			return false, err
		}
		if sel.ID == provIDSkip {
			st.req.SkipBaseline = true
			st.req.BaselineName = ""
		} else {
			st.req.SkipBaseline = false
			st.req.BaselineName = sel.ID
		}
		return true, nil
	}
	return true, nil
}

func runProvisionDryRunLoop(ctx context.Context, cli *client.Client, st *provisionWizardState) (provWizardStep, bool, error) {
	for {
		isBatch := len(st.batchTenantNames) > 1
		var (
			plan       *protocol.ProvisionPlanResp
			batchReqs  []protocol.ProvisionReq
			batchPlans []*protocol.ProvisionPlanResp
			planErr    error
		)
		if isBatch {
			if err := st.validateBatchTenantList(st.batchTenantNames); err != nil {
				planErr = err
			} else {
				isQuick := st.bizConfigMode == "quick_same" || st.bizConfigMode == "quick_random"
				manualByTpl := make(map[string]string, len(st.req.BizUsers))
				for _, bu := range st.req.BizUsers {
					if bu.ManualPassword != "" {
						manualByTpl[bu.Username] = bu.ManualPassword
					}
				}
				batchReqs = buildBatchProvisionReqsForNames(
					st.req, st.meta, st.batchTenantNames, st.aliasFollowTenant,
					st.bizDBNames, st.bizUsernames, st.bizPwdStrategy, manualByTpl, isQuick,
				)
				batchPlans, planErr = planBatchProvisionReqs(ctx, cli, batchReqs)
			}
			if planErr != nil {
				fmt.Fprintf(os.Stderr, "\n[!] 批量计划校验未通过: %v\n", planErr)
			} else {
				printBatchProvisionDryRunSummary(st.meta, batchPlans)
			}
		} else {
			plan, planErr = cli.PlanProvision(ctx, st.req)
			if planErr != nil {
				fmt.Fprintf(os.Stderr, "\n[!] 计划校验未通过: %v\n", planErr)
			} else {
				printProvisionDryRunCard(plan)
			}
		}

		var actOpts []tui.Option
		if planErr == nil {
			execLbl := "▶ 确认并开始创建租户"
			execDet := "通过 OCP 创建租户并自动完成建库、建号与基线配置"
			sqlCount := 0
			if isBatch {
				execLbl = fmt.Sprintf("▶ 确认并按序批量创建全部 %d 个租户", len(batchReqs))
				execDet = "逐个创建并初始化，单个失败不影响其余租户"
				for _, bp := range batchPlans {
					sqlCount += len(bp.DryRunSQLPreview)
				}
			} else if plan != nil {
				sqlCount = len(plan.DryRunSQLPreview)
			}
			actOpts = append(actOpts,
				tui.Option{ID: "exec", Label: execLbl, Detail: execDet},
				tui.Option{ID: "exec_verbose", Label: "▶ 确认执行（输出脱敏 SQL 明细）", Detail: "执行同时逐条显示脱敏后的 SQL 语句"},
				tui.Option{ID: "preview_sql", Label: "☰ 预览完整脱敏 SQL", Detail: fmt.Sprintf("共 %d 条语句，执行前逐条核对", sqlCount)},
			)
		}
		baseDetail := firstNonEmptyStr(st.req.BaselineName, "(自动匹配)")
		if st.req.SkipBaseline {
			baseDetail = "(暂不套用)"
		}
		tenantLabel := st.req.TenantName
		if isBatch {
			tenantLabel = fmt.Sprintf("批量%d个(%s...)", len(st.batchTenantNames), st.batchTenantNames[0])
		}
		actOpts = append(actOpts,
			tui.Option{ID: "edit_field", Label: "✎ 修改指定配置项", Detail: fmt.Sprintf("%s | %s | %s | 基线:%s", st.req.ClusterName, tenantLabel, st.req.UnitSpecName, baseDetail)},
			tui.Option{ID: "cancel", Label: "✕ 取消部署并返回", Detail: "不做任何远端变更，退出向导"},
		)

		subtitle := "核对上方 Dry-Run 卡片无误后执行"
		if planErr != nil {
			subtitle = "存在配置校验错误，请先「修改指定配置项」修复"
		}
		act, actErr := tui.SelectOne("Dry-Run 部署确认", subtitle, actOpts, false)
		if actErr != nil {
			return pwStepDryRun, true, actErr
		}
		if act == nil {
			prev, hasPrev := st.prevStep(pwStepDryRun)
			if !hasPrev {
				return pwStepDryRun, true, nil
			}
			return prev, false, nil
		}

		switch act.ID {
		case "cancel":
			return pwStepDryRun, true, nil
		case "preview_sql":
			if isBatch && len(batchPlans) > 0 {
				printBatchDryRunSQLPreview(batchPlans)
				pauseBeforeMenu()
			} else if plan != nil {
				fmt.Println("\n---------------- Dry-Run 完整脱敏 SQL 预览 ----------------")
				if len(plan.DryRunSQLPreview) == 0 {
					fmt.Println("  (无待执行 SQL 语句)")
				} else {
					for i, sqlLine := range plan.DryRunSQLPreview {
						fmt.Printf("  %2d. %s\n", i+1, sqlLine)
					}
				}
				fmt.Println("-----------------------------------------------------------")
				pauseBeforeMenu()
			}
		case "edit_field":
			if err := runProvisionSingleFieldEdit(ctx, cli, st); err != nil {
				return pwStepDryRun, true, err
			}
		case "exec", "exec_verbose":
			if planErr != nil {
				continue
			}
			verbose := act.ID == "exec_verbose"
			if isBatch {
				_ = executeBatchProvision(ctx, cli, batchReqs, verbose)
				pauseBeforeMenu()
				return pwStepDryRun, true, nil
			}
			st.req.Verbose = verbose
			resp, execErr := callWithVaultGuard(ctx, "标准化创建租户 "+tenantref.Format(st.req.ClusterName, st.req.TenantName), func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
				var out *protocol.ProvisionExecResp
				sErr := runWithElapsedSpinner(
					fmt.Sprintf("正在通过 OCP 创建租户 %s 并执行初始化", tenantref.Format(st.req.ClusterName, st.req.TenantName)),
					func() error {
						var callErr error
						out, callErr = cli.ExecuteProvision(gctx, st.req)
						return callErr
					},
				)
				return out, sErr
			})
			if execErr != nil {
				fmt.Fprintf(os.Stderr, "\n✗ 部署未完全成功: %v\n", execErr)
				pauseBeforeMenu()
				return pwStepDryRun, true, nil
			}
			printProvisionExecSummary(ctx, cli, resp, st.req.Verbose, false)
			pauseBeforeMenu()
			return pwStepDryRun, true, nil
		}
	}
}

func runProvisionSingleFieldEdit(ctx context.Context, cli *client.Client, st *provisionWizardState) error {
	for {
		charsetDesc := st.req.Charset
		if st.req.CompatMode == "mysql" && st.req.Collation != "" {
			charsetDesc += " / " + st.req.Collation
		}
		modeDesc := strings.ToUpper(st.req.CompatMode)
		if st.req.WorkloadType != "" {
			modeDesc += " / " + strings.ToUpper(st.req.WorkloadType)
		}
		baseDesc := firstNonEmptyStr(st.req.BaselineName, "(自动匹配)")
		if st.req.SkipBaseline {
			baseDesc = "(暂不套用)"
		}
		ltDesc := firstNonEmptyStr(st.req.OCPLoadType, "(默认)")
		if st.req.SkipLoadType {
			ltDesc = "(不传)"
		}

		editOpts := []tui.Option{
			{ID: "cluster", Label: "目标集群", Detail: st.req.ClusterName},
			{ID: "mode", Label: "兼容模式与负载场景", Detail: modeDesc},
			{ID: "unit_spec", Label: "OCP Unit 规格", Detail: st.req.UnitSpecName},
			{ID: "primary_zone", Label: "Primary Zone", Detail: st.req.PrimaryZone},
			{ID: "charset", Label: "字符集与字符序", Detail: charsetDesc},
		}
		if st.meta != nil && st.meta.SupportsLoadType {
			editOpts = append(editOpts, tui.Option{ID: "load_type", Label: "OCP loadType", Detail: ltDesc})
		}
		tenantDetail := fmt.Sprintf("%s (%s)", st.req.TenantName, st.req.SystemAlias)
		if len(st.batchTenantNames) > 1 {
			tenantDetail = fmt.Sprintf("批量 %d 个: %s", len(st.batchTenantNames), strings.Join(st.batchTenantNames, ", "))
		}
		editOpts = append(editOpts,
			tui.Option{ID: "tenant_identity", Label: "租户名与业务系统名", Detail: tenantDetail},
			tui.Option{ID: "biz_accounts", Label: "业务库、业务用户与密码策略", Detail: fmt.Sprintf("%d 个业务用户 · %s", len(st.req.BizUsers), formatProvisionPwdStrategyLabel(st.bizPwdStrategy, ""))},
			tui.Option{ID: "admin_pwd", Label: "租户管理员密码策略", Detail: formatProvisionPwdStrategyLabel(st.req.AdminPwdStrategy, st.req.AdminPwdPreset)},
			tui.Option{ID: "ops_roles", Label: "运维账号勾选与密码策略", Detail: "调整运维角色启停或手动密码"},
			tui.Option{ID: "baseline", Label: "参数与变量基线模板", Detail: baseDesc},
		)

		sel, err := tui.SelectOne("Dry-Run 单项配置微调", "", editOpts, false)
		if err != nil || sel == nil {
			return err
		}

		var seq []provWizardStep
		switch sel.ID {
		case "cluster":
			prevPre := st.preCluster
			st.preCluster = ""
			ok, stepErr := runProvisionWizardStep(ctx, cli, st, pwStepCluster)
			st.preCluster = prevPre
			if stepErr != nil {
				return stepErr
			}
			if !ok {
				continue
			}
			if st.req.WorkloadType == "" && st.isStepApplicable(pwStepWorkload) {
				seq = append(seq, pwStepWorkload)
			}
			if st.req.UnitSpecName == "" {
				seq = append(seq, pwStepUnitSpec)
			}
			if st.req.PrimaryZone == "" {
				seq = append(seq, pwStepPrimaryZone)
			}
			if st.isStepApplicable(pwStepLoadType) && st.req.OCPLoadType == "" && !st.req.SkipLoadType {
				seq = append(seq, pwStepLoadType)
			}
			if st.validateTenantNameInput(st.req.TenantName) != nil {
				seq = append(seq, pwStepTenantName)
			}
		case "mode":
			seq = []provWizardStep{pwStepMode}
			if st.isStepApplicable(pwStepWorkload) {
				seq = append(seq, pwStepWorkload)
			}
		case "unit_spec":
			seq = []provWizardStep{pwStepUnitSpec}
		case "primary_zone":
			seq = []provWizardStep{pwStepPrimaryZone}
		case "charset":
			seq = []provWizardStep{pwStepCharset}
			if st.req.CompatMode == "mysql" {
				seq = append(seq, pwStepCollation)
			}
		case "load_type":
			seq = []provWizardStep{pwStepLoadType}
		case "tenant_identity":
			seq = []provWizardStep{pwStepTenantName, pwStepSystemAlias}
		case "biz_accounts":
			seq = []provWizardStep{pwStepBizQuickMode}
		case "admin_pwd":
			seq = []provWizardStep{pwStepAdminPwdStrategy}
		case "ops_roles":
			seq = []provWizardStep{pwStepOpsRoles}
		case "baseline":
			seq = []provWizardStep{pwStepBaseline}
		}

		completed, err := runProvisionEditSequence(ctx, cli, st, seq)
		if err != nil {
			return err
		}
		if !completed {
			continue
		}
		// 若切模式或改业务用户/角色后触发条件子步，顺带补齐
		var follow []provWizardStep
		if sel.ID == "biz_accounts" && st.bizConfigMode == "custom" {
			if st.req.CompatMode == "mysql" {
				follow = append(follow, pwStepBizDBs)
			}
			follow = append(follow, pwStepBizUsers, pwStepBizPwdStrategy)
		}
		if st.req.CompatMode == "mysql" && st.bizConfigMode == "custom" && len(st.bizDBNames) == 0 {
			follow = append(follow, pwStepBizDBs)
		}
		if st.req.CompatMode == "mysql" && st.bizConfigMode == "custom" && len(st.bizDBNames) > 1 && len(st.bizUsernames) > 1 && sel.ID == "biz_accounts" {
			follow = append(follow, pwStepBizDBMapping)
		}
		if sel.ID == "biz_accounts" && st.bizConfigMode == "custom" && st.bizPwdStrategy == "prompt" {
			follow = append(follow, pwStepBizPwdInput)
		}
		if sel.ID == "admin_pwd" && st.adminChoiceID == "prompt" {
			follow = append(follow, pwStepAdminPwdInput)
		}
		if sel.ID == "ops_roles" && st.hasPromptOpsRoles() {
			follow = append(follow, pwStepOpsPwdInput)
		}
		if (sel.ID == "mode" || sel.ID == "cluster") && st.req.CompatMode == "mysql" && st.req.Collation == "" {
			follow = append(follow, pwStepCollation)
		}
		if (sel.ID == "mode" || sel.ID == "cluster") && st.req.BaselineName == "" && !st.req.SkipBaseline {
			follow = append(follow, pwStepBaseline)
		}
		if _, err := runProvisionEditSequence(ctx, cli, st, follow); err != nil {
			return err
		}
		return nil
	}
}

func runProvisionEditSequence(ctx context.Context, cli *client.Client, st *provisionWizardState, seq []provWizardStep) (bool, error) {
	for i := 0; i < len(seq); {
		if !st.isStepApplicable(seq[i]) {
			i++
			continue
		}
		ok, err := runProvisionWizardStep(ctx, cli, st, seq[i])
		if err != nil {
			return false, err
		}
		if !ok {
			prevIdx := -1
			for j := i - 1; j >= 0; j-- {
				if st.isStepApplicable(seq[j]) {
					prevIdx = j
					break
				}
			}
			if prevIdx < 0 {
				return false, nil
			}
			i = prevIdx
			continue
		}
		i++
	}
	return true, nil
}

func formatProvisionStageValue(stage string) string {
	switch strings.ToLower(strings.TrimSpace(stage)) {
	case "completed":
		return "已完成"
	case "failed":
		return "已失败"
	case "abandoned":
		return "已关闭"
	case "ocp_creating":
		return "OCP创建中"
	case "ocp_ready":
		return "待初始化"
	case "initializing":
		return "初始化中"
	default:
		return stage
	}
}

func formatProvisionStageLabel(j protocol.ProvisionJobInfo) string {
	base := formatProvisionStageValue(j.Stage)
	if j.Stage == "completed" {
		if n := len(j.WarningSteps()); n > 0 {
			return fmt.Sprintf("%s (⚠%d)", base, n)
		}
	}
	return base
}

func formatProvisionPwdStrategyLabel(strategy, preset string) string {
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "vault_preset":
		if strings.TrimSpace(preset) != "" {
			return "预存密码:" + preset
		}
		return "预存密码"
	case "same_as_username":
		return "同名小写"
	case "random":
		return "强随机"
	case "prompt":
		return "手动输入"
	case "":
		return "默认"
	default:
		return strategy
	}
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
	} else if provision.SupportsLoadType(plan.OBVersion) {
		fmt.Println("OCP loadType : (不传)")
	}
	charsetCol := plan.Charset
	if plan.Collation != "" {
		charsetCol = fmt.Sprintf("%s / %s", plan.Charset, plan.Collation)
	} else if strings.EqualFold(plan.CompatMode, "oracle") {
		charsetCol = fmt.Sprintf("%s (OCP默认)", plan.Charset)
	}
	baseLabel := firstNonEmptyStr(plan.BaselineName, "(暂不套用)")
	fmt.Printf("字符集/序·基线: %s | 基线=%s (参数 %d 项, 变量 %d 项)\n",
		charsetCol, baseLabel, len(plan.TenantParams), len(plan.GlobalVars))
	if len(plan.BizDatabases) > 0 {
		fmt.Printf("业务库 (MySQL): %s\n", strings.Join(plan.BizDatabases, ", "))
	}

	fmt.Println("\n账号与授权矩阵 (密码均已脱敏):")
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  ROLE\tUSER (OB三段式)\tPWD_STRATEGY\tGRANTS")
	for _, a := range plan.Accounts {
		ps := formatProvisionPwdStrategyLabel(a.PasswordStrategy, a.PasswordPreset)
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", a.RoleType, a.OBUserThreePart, ps, a.GrantSummary)
	}
	_ = w.Flush()
	fmt.Println("==============================================================")
}

func printProvisionExecSummary(ctx context.Context, cli *client.Client, resp *protocol.ProvisionExecResp, verbose, showResumeCommand bool) {
	job := resp.Job
	plan := job.Plan

	fmt.Println("\n[阶段 1/2] OCP 创建租户本体")
	if plan != nil {
		ltInfo := ""
		if plan.OCPLoadType != "" {
			ltInfo = ", loadType=" + plan.OCPLoadType
		}
		fmt.Printf("  ✓ OCP 任务 #%d 完成 (%s, %s, PrimaryZone=%s%s, 耗时 %s)\n",
			job.OCPTaskID, tenantref.Format(job.ClusterName, job.TenantName), plan.UnitSpecName, plan.PrimaryZone, ltInfo, resp.OCPDuration)
	} else {
		fmt.Printf("  ✓ OCP 任务 #%d 完成 (%s)\n", job.OCPTaskID, tenantref.Format(job.ClusterName, job.TenantName))
	}
	fmt.Println("  ✓ 租户元数据与管理员凭证已加密落库")

	// Summarize Phase 2 by category (clean non-spammy progress summary)
	fmt.Println("\n[阶段 2/2] 租户内标准化初始化")
	catTotal := make(map[string]int)
	catOK := make(map[string]int)
	catNames := make(map[string][]string)
	var failedSteps []protocol.ProvisionStepStatus
	var warningSteps []protocol.ProvisionStepStatus

	for _, st := range job.Steps {
		if st.Category == "ocp" {
			continue
		}
		catTotal[st.Category]++
		switch st.Status {
		case "success", "skipped":
			catOK[st.Category]++
			catNames[st.Category] = append(catNames[st.Category], st.Target)
		case "warning":
			warningSteps = append(warningSteps, st)
		case "failed":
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
		if catOK["tenant_param"] == catTotal["tenant_param"] && catOK["global_var"] == catTotal["global_var"] {
			fmt.Printf("  ✓ 基线参数下发 (%d/%d) · 全局变量下发 (%d/%d)%s\n",
				catOK["tenant_param"], catTotal["tenant_param"], catOK["global_var"], catTotal["global_var"], bName)
		} else {
			fmt.Printf("  ⚠ 基线参数下发 (%d/%d) · 全局变量下发 (%d/%d)%s（存在未生效项，不影响租户交付）\n",
				catOK["tenant_param"], catTotal["tenant_param"], catOK["global_var"], catTotal["global_var"], bName)
		}
	}

	if verbose && plan != nil && len(plan.DryRunSQLPreview) > 0 {
		fmt.Println("\n[Verbose 脱敏执行语句清单]")
		for _, sqlLine := range plan.DryRunSQLPreview {
			fmt.Println("  " + sqlLine)
		}
	}

	if len(warningSteps) > 0 {
		fmt.Println("\n[!] 以下基线参数/全局变量未生效（不影响租户交付，后续可通过 obx baseline diff / fix 巡检修复）:")
		for _, ws := range warningSteps {
			fmt.Printf("  ⚠ [%s] %s: %s\n", ws.Category, ws.Target, ws.Detail)
		}
	}

	if len(failedSteps) > 0 {
		fmt.Println("\n[!] 以下步骤失败（可执行断点续跑）:")
		for _, fs := range failedSteps {
			fmt.Printf("  ✗ [%s] %s: %s\n", fs.Category, fs.Target, fs.Detail)
		}
		if showResumeCommand {
			fmt.Fprintf(os.Stderr, "\n\033[2m> 等效 CLI: obx tenant resume %s\033[0m\n", job.ID)
		}
	}

	if resp.Handoff != nil {
		if resp.Handoff.SecurityTextRedacted {
			if resp.Handoff.DevText != "" {
				fmt.Println()
				fmt.Println(resp.Handoff.DevText)
			}
			promptConfirmProvisionSecurityHandoff(ctx, cli, resp)
		} else {
			if resp.Handoff.SecurityText != "" {
				fmt.Println()
				fmt.Println(resp.Handoff.SecurityText)
			}
			if resp.Handoff.DevText != "" {
				fmt.Println()
				fmt.Println(resp.Handoff.DevText)
			}
		}
	}
	fmt.Printf("\n任务编号: %s | 状态: %s\n", job.ID, formatProvisionStageLabel(job))
}

type batchExecResult struct {
	TenantName  string
	PrimaryZone string
	Resp        *protocol.ProvisionExecResp
	Err         error
}

func buildBatchProvisionReqsForNames(
	baseReq protocol.ProvisionReq,
	meta *protocol.ProvisionMetaResp,
	tenantNames []string,
	aliasFollowTenant bool,
	bizDBTemplates []string,
	bizUserTemplates []string,
	bizPwdStrategy string,
	bizManualPwdByTpl map[string]string,
	isQuickMode bool,
) []protocol.ProvisionReq {
	var zones []string
	var counts map[string]int
	if meta != nil {
		for _, z := range meta.Zones {
			if strings.TrimSpace(z.Name) != "" {
				zones = append(zones, z.Name)
			}
		}
		counts = meta.ZoneTenantCounts
	}
	pzs := provision.AllocateBatchPrimaryZones(zones, counts, baseReq.PrimaryZone, len(tenantNames))
	isOracle := strings.EqualFold(baseReq.CompatMode, "oracle")
	strat := firstNonEmptyStr(bizPwdStrategy, "random")

	reqs := make([]protocol.ProvisionReq, 0, len(tenantNames))
	for i, tn := range tenantNames {
		req := baseReq
		req.TenantName = tn
		if aliasFollowTenant || strings.TrimSpace(req.SystemAlias) == "" {
			req.SystemAlias = tn
		}
		if i < len(pzs) && pzs[i] != "" {
			req.PrimaryZone = pzs[i]
		}
		if isQuickMode {
			if isOracle {
				req.BizDatabases = nil
				req.BizUsers = []protocol.ProvisionBizUserSpec{{
					Username:         strings.ToUpper(tn),
					PasswordStrategy: strat,
				}}
			} else {
				req.BizDatabases = []string{tn}
				req.BizUsers = []protocol.ProvisionBizUserSpec{{
					Username:         tn,
					Databases:        []string{tn},
					PasswordStrategy: strat,
				}}
			}
		} else {
			if !isOracle {
				if len(bizDBTemplates) > 0 {
					req.BizDatabases = provision.ExpandTenantTemplateNames(bizDBTemplates, tn, false)
				} else {
					req.BizDatabases = []string{tn}
				}
			} else {
				req.BizDatabases = nil
			}
			if len(bizUserTemplates) > 0 {
				var specs []protocol.ProvisionBizUserSpec
				for _, tplU := range bizUserTemplates {
					expanded := provision.ExpandTenantTemplateNames([]string{tplU}, tn, isOracle)
					if len(expanded) == 0 {
						continue
					}
					var bound []string
					if !isOracle {
						// 若在 baseReq.BizUsers 中存在对应模板绑定库，则同步展开
						for _, orig := range baseReq.BizUsers {
							if strings.EqualFold(orig.Username, tplU) && len(orig.Databases) > 0 {
								bound = provision.ExpandTenantTemplateNames(orig.Databases, tn, false)
								break
							}
						}
						if len(bound) == 0 {
							bound = append([]string(nil), req.BizDatabases...)
						}
					}
					manual := ""
					if strat == "prompt" && bizManualPwdByTpl != nil {
						manual = bizManualPwdByTpl[tplU]
					}
					specs = append(specs, protocol.ProvisionBizUserSpec{
						Username:         expanded[0],
						Databases:        bound,
						PasswordStrategy: strat,
						ManualPassword:   manual,
					})
				}
				req.BizUsers = specs
			} else {
				uName := tn
				var dbs []string
				if isOracle {
					uName = strings.ToUpper(tn)
				} else {
					dbs = append([]string(nil), req.BizDatabases...)
				}
				req.BizUsers = []protocol.ProvisionBizUserSpec{{
					Username:         uName,
					Databases:        dbs,
					PasswordStrategy: strat,
				}}
			}
		}
		reqs = append(reqs, req)
	}
	return reqs
}

func planBatchProvisionReqs(ctx context.Context, cli *client.Client, reqs []protocol.ProvisionReq) ([]*protocol.ProvisionPlanResp, error) {
	plans := make([]*protocol.ProvisionPlanResp, 0, len(reqs))
	for _, r := range reqs {
		p, err := cli.PlanProvision(ctx, r)
		if err != nil {
			return nil, fmt.Errorf("租户 %s 校验失败: %w", r.TenantName, err)
		}
		plans = append(plans, p)
	}
	return plans, nil
}

func printBatchProvisionDryRunSummary(meta *protocol.ProvisionMetaResp, plans []*protocol.ProvisionPlanResp) {
	if len(plans) == 0 {
		return
	}
	first := plans[0]
	fmt.Printf("\n================ 批量 Dry-Run 部署汇总卡片 (共 %d 个租户) ================\n", len(plans))
	fmt.Printf("目标集群     : %s (OB %s) | 模式: %s | 场景: %s\n",
		first.ClusterName, first.OBVersion, strings.ToUpper(first.CompatMode), firstNonEmptyStr(strings.ToUpper(first.WorkloadType), "-"))
	charsetCol := first.Charset
	if first.Collation != "" {
		charsetCol = fmt.Sprintf("%s / %s", first.Charset, first.Collation)
	} else if strings.EqualFold(first.CompatMode, "oracle") {
		charsetCol = fmt.Sprintf("%s (OCP默认)", first.Charset)
	}
	fmt.Printf("Unit / 基线  : %s (x%d / 每租户) | 字符集: %s | 基线: %s\n",
		first.UnitSpecName, first.UnitCount, charsetCol, firstNonEmptyStr(first.BaselineName, "(暂不套用)"))
	if first.OCPLoadType != "" {
		fmt.Printf("OCP loadType : %s\n", first.OCPLoadType)
	}
	if meta != nil {
		hasStats, minCPU, minMemGB, zSummary := computeClusterMinFreeResources(meta.Zones)
		var pickedSpec *protocol.OCPUnitSpecInfo
		for i := range meta.UnitSpecs {
			if meta.UnitSpecs[i].Name == first.UnitSpecName {
				pickedSpec = &meta.UnitSpecs[i]
				break
			}
		}
		if hasStats && pickedSpec != nil {
			totalCPU := pickedSpec.MaxCPU * float64(len(plans))
			totalMem := pickedSpec.MaxMemGB * float64(len(plans))
			fitMark := "✓ 资源余量充足"
			if totalCPU > minCPU || totalMem > minMemGB {
				fitMark = "⚠ 批量累计规格超出当前单 Zone 最低余量，请确认余量风险"
			}
			fmt.Printf("批量资源评估 : %d × %.0fC/%.0fG = %.0fC/%.0fG | %s (%s)\n",
				len(plans), pickedSpec.MaxCPU, pickedSpec.MaxMemGB, totalCPU, totalMem, zSummary, fitMark)
		}
	}

	fmt.Println("\n租户逐一分配明细:")
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  #\tTENANT\tSYSTEM\tPRIMARY_ZONE\tBIZ_DB / BIZ_USERS (PWD_STRATEGY)")
	for i, p := range plans {
		var bizParts []string
		for _, a := range p.Accounts {
			if a.RoleType == "biz" {
				bizParts = append(bizParts, fmt.Sprintf("%s(%s)", a.Username, formatProvisionPwdStrategyLabel(a.PasswordStrategy, a.PasswordPreset)))
			}
		}
		dbPart := ""
		if len(p.BizDatabases) > 0 {
			dbPart = "DB[" + strings.Join(p.BizDatabases, ",") + "] "
		}
		fmt.Fprintf(w, "  %d\t%s\t%s\t%s\t%s%s\n", i+1, p.TenantName, p.SystemAlias, p.PrimaryZone, dbPart, strings.Join(bizParts, ","))
	}
	_ = w.Flush()
	fmt.Println("=======================================================================")
}

func printBatchDryRunSQLPreview(plans []*protocol.ProvisionPlanResp) {
	fmt.Println("\n---------------- 批量 Dry-Run 脱敏 SQL 预览 ----------------")
	for i, p := range plans {
		fmt.Printf("\n[%d/%d] 租户 %s (PrimaryZone=%s):\n", i+1, len(plans), tenantref.Format(p.ClusterName, p.TenantName), p.PrimaryZone)
		for j, line := range p.DryRunSQLPreview {
			fmt.Printf("  %2d. %s\n", j+1, line)
		}
	}
	fmt.Println("-------------------------------------------------------------")
}

func executeBatchProvision(ctx context.Context, cli *client.Client, reqs []protocol.ProvisionReq, verbose bool) error {
	total := len(reqs)
	results := make([]batchExecResult, 0, total)
	failedCount := 0

	for i, req := range reqs {
		req.Verbose = verbose
		label := fmt.Sprintf("[%d/%d] 标准化创建租户 %s (PrimaryZone=%s)", i+1, total, tenantref.Format(req.ClusterName, req.TenantName), req.PrimaryZone)
		resp, err := callWithVaultGuard(ctx, label, func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
			var out *protocol.ProvisionExecResp
			sErr := runWithElapsedSpinner(label, func() error {
				var callErr error
				out, callErr = cli.ExecuteProvision(gctx, req)
				return callErr
			})
			return out, sErr
		})
		if err != nil {
			failedCount++
			fmt.Fprintf(os.Stderr, "\n  ✗ [%d/%d] %s 部署失败: %v\n", i+1, total, tenantref.Format(req.ClusterName, req.TenantName), err)
		} else if warnCount := len(resp.Job.WarningSteps()); warnCount > 0 {
			fmt.Fprintf(os.Stderr, "  ⚠ [%d/%d] %s 部署完成，但有 %d 项基线参数/变量未生效 (Job=%s)\n", i+1, total, tenantref.Format(req.ClusterName, req.TenantName), warnCount, resp.Job.ID)
		} else {
			fmt.Fprintf(os.Stderr, "  ✓ [%d/%d] %s 部署完成 (Job=%s)\n", i+1, total, tenantref.Format(req.ClusterName, req.TenantName), resp.Job.ID)
		}
		results = append(results, batchExecResult{
			TenantName:  req.TenantName,
			PrimaryZone: req.PrimaryZone,
			Resp:        resp,
			Err:         err,
		})
	}

	printBatchExecSummaryAndHandoffs(ctx, cli, results, verbose)
	if failedCount > 0 {
		return fmt.Errorf("批量部署完成，共有 %d/%d 个租户未成功（其余成功租户均已独立生效）", failedCount, total)
	}
	return nil
}

func printBatchExecSummaryAndHandoffs(ctx context.Context, cli *client.Client, results []batchExecResult, verbose bool) {
	fmt.Printf("\n==================== 批量部署结果汇总 (共 %d 个) ====================\n", len(results))
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  TENANT\tPRIMARY_ZONE\tSTATUS\tJOB_ID\tNOTE")
	var secBlocks, devBlocks, warnLines []string
	for _, r := range results {
		status := "✓ 已完成"
		jobID := "-"
		note := ""
		if r.Err != nil {
			status = "✗ 失败"
			note = r.Err.Error()
		} else if r.Resp != nil {
			jobID = r.Resp.Job.ID
			warnSteps := r.Resp.Job.WarningSteps()
			if len(warnSteps) > 0 {
				status = fmt.Sprintf("⚠ 已完成 (%d告警)", len(warnSteps))
				targetRef := tenantref.Format(r.Resp.Job.ClusterName, r.Resp.Job.TenantName)
				for _, ws := range warnSteps {
					warnLines = append(warnLines, fmt.Sprintf("  ⚠ %s [%s] %s: %s", targetRef, ws.Category, ws.Target, ws.Detail))
				}
			}
			note = fmt.Sprintf("OCP:%s Init:%s", firstNonEmptyStr(r.Resp.OCPDuration, "-"), firstNonEmptyStr(r.Resp.InitDuration, "-"))
			if verbose && r.Resp.Job.Plan != nil && len(r.Resp.Job.Plan.DryRunSQLPreview) > 0 {
				fmt.Printf("\n[Verbose 脱敏执行语句: %s]\n", r.TenantName)
				for _, line := range r.Resp.Job.Plan.DryRunSQLPreview {
					fmt.Println("  " + line)
				}
			}
			if r.Resp.Handoff != nil {
				if r.Resp.Handoff.SecurityTextRedacted {
					promptConfirmProvisionSecurityHandoff(ctx, cli, r.Resp)
				} else if r.Resp.Handoff.SecurityText != "" {
					secBlocks = append(secBlocks, r.Resp.Handoff.SecurityText)
				}
				if r.Resp.Handoff.DevText != "" {
					devBlocks = append(devBlocks, provision.StripDevHandoffInteractiveTip(r.Resp.Handoff.DevText))
				}
			}
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\n", r.TenantName, r.PrimaryZone, status, jobID, note)
	}
	_ = w.Flush()
	fmt.Println("======================================================================")

	if len(warnLines) > 0 {
		fmt.Println("\n[!] 以下租户存在未生效的基线参数/全局变量（不影响租户交付，后续可通过 obx baseline diff / fix 巡检修复）:")
		for _, line := range warnLines {
			fmt.Println(line)
		}
	}

	if len(secBlocks) > 0 {
		fmt.Println("\n==================== 【批量汇总 · 给安全部门】 ====================")
		for i, blk := range secBlocks {
			if i > 0 {
				fmt.Println()
			}
			fmt.Println(blk)
		}
	}
	if len(devBlocks) > 0 {
		fmt.Println("\n==================== 【批量汇总 · 给研发人员】 ====================")
		for i, blk := range devBlocks {
			if i > 0 {
				fmt.Println()
			}
			fmt.Println(blk)
		}
		tipEnv := "test"
		if len(secBlocks) > 0 {
			tipEnv = "prod"
		}
		fmt.Println()
		fmt.Println(provision.FormatBatchInteractiveUsageTip(tipEnv))
	}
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
			Label:  fmt.Sprintf("%s (%s) [%s]", tenantref.Format(j.ClusterName, j.TenantName), j.CompatMode, formatProvisionStageLabel(j)),
			Detail: fmt.Sprintf("任务 %s · 创建于 %s · %s", j.ID, formatLocalTime(j.CreatedAt, "01-02 15:04"), j.ErrorMessage),
		})
	}
	if len(opts) == 0 {
		fmt.Println("当前没有可续跑的部署任务（阶段 1 失败、超 8 小时或已关闭的任务可在「部署任务与历史记录」查看）。")
		pauseBeforeMenu()
		return nil
	}
	sel, err := tui.SelectOne("选择要断点续跑的部署任务", "先检查远端租户现状防误续跑，再续跑剩余步骤", opts, false)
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
	printProvisionExecSummary(ctx, cli, resp, false, false)
	pauseBeforeMenu()
	return nil
}

func runProvisionJobsHistoryMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	const filterID = "action:filter"
	onlyResumable := false
	for {
		jobs, err := cli.ListProvisionJobs(ctx, 30)
		if err != nil {
			return err
		}
		if len(jobs) == 0 {
			fmt.Println("暂无租户标准化部署记录。")
			pauseBeforeMenu()
			return nil
		}

		filterLabel := "全部任务"
		if onlyResumable {
			filterLabel = "仅可续跑"
		}
		opts := []tui.Option{
			{ID: filterID, Label: "▶ 切换筛选（全部 / 仅可续跑）", Detail: "当前: " + filterLabel, IsAction: true},
		}
		byID := make(map[string]protocol.ProvisionJobInfo, len(jobs))
		for _, j := range jobs {
			if onlyResumable && !j.CanResume {
				continue
			}
			spec, baseline := "-", "-"
			if j.Plan != nil {
				spec = firstNonEmptyStr(j.Plan.UnitSpecName, "-")
				baseline = firstNonEmptyStr(j.Plan.BaselineName, "-")
			}
			stageLabel := formatProvisionStageLabel(j)
			opts = append(opts, tui.Option{
				ID: j.ID,
				Columns: []string{
					j.ID,
					tenantref.Format(j.ClusterName, j.TenantName),
					j.SystemAlias,
					j.CompatMode + "/" + firstNonEmptyStr(strings.ToUpper(j.WorkloadType), "-"),
					spec,
					baseline,
					stageLabel,
					formatLocalTime(j.CreatedAt, "01-02 15:04"),
				},
				SearchText: strings.Join([]string{j.ID, tenantref.Legacy(j.ClusterName, j.TenantName), j.SystemAlias, spec, baseline, j.Stage, j.DisplayStage(), stageLabel}, " "),
			})
			byID[j.ID] = j
		}
		sub := fmt.Sprintf("最近 %d 条 · 筛选 %s（%d 条）", len(jobs), filterLabel, len(byID))
		sel, err := tui.SelectTable("部署任务与历史记录", sub,
			[]string{"任务ID", "租户#集群", "系统名", "模式/场景", "规格", "基线", "状态", "时间"}, opts, true)
		if err != nil || sel == nil {
			return err
		}
		if sel.ID == filterID {
			onlyResumable = !onlyResumable
			continue
		}
		job := byID[sel.ID]
		if err := runProvisionJobDetailMenu(ctx, cli, prof, job); err != nil && !errors.Is(err, tui.ErrCancelled) {
			fmt.Fprintf(os.Stderr, "任务操作失败: %v\n", err)
			pauseBeforeMenu()
		}
	}
}

func runProvisionJobDetailMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, selectedJob protocol.ProvisionJobInfo) error {
	ocpDone := false
	for _, st := range selectedJob.Steps {
		if st.StepKey == "ocp:create" && (st.Status == "success" || st.Status == "skipped") {
			ocpDone = true
			break
		}
	}

	warnSteps := selectedJob.WarningSteps()
	failSteps := selectedJob.FailedSteps()

	var actOpts []tui.Option
	if len(warnSteps) > 0 || len(failSteps) > 0 || strings.TrimSpace(selectedJob.ErrorMessage) != "" {
		actOpts = append(actOpts, tui.Option{
			ID:     "steps",
			Label:  "查看步骤与告警/失败明细",
			Detail: fmt.Sprintf("共 %d 步（告警 %d · 失败 %d）", len(selectedJob.Steps), len(warnSteps), len(failSteps)),
		})
	}
	isTestEnv := prof != nil && prof.Env == "test"
	if ocpDone {
		handoffLbl := "打印双交付单（安全 + 研发）"
		handoffDet := "安全单含业务密码，研发单不含业务密码"
		if isTestEnv {
			handoffLbl = "打印研发交付单"
			handoffDet = "测试环境直出业务与只读账号密码"
		}
		actOpts = append(actOpts, tui.Option{
			ID:     "handoff",
			Label:  handoffLbl,
			Detail: handoffDet,
		})
	}
	if selectedJob.Plan != nil {
		actOpts = append(actOpts, tui.Option{
			ID:     "clone",
			Label:  "以此配置克隆新建租户",
			Detail: "复用模式、规格、字符集、角色与基线（重新命名，不复用密码）",
		})
	}
	if selectedJob.CanResume {
		actOpts = append(actOpts, tui.Option{
			ID:     "resume",
			Label:  "断点续跑该任务",
			Detail: "检查远端现状确认未人工接管后，继续执行剩余步骤",
		})
	}
	if selectedJob.Stage != "completed" && selectedJob.Stage != "abandoned" {
		actOpts = append(actOpts, tui.Option{
			ID:     "close",
			Label:  "标记已人工接管 / 作废",
			Detail: "关闭任务并永久禁止续跑，不影响已有租户台账",
		})
	}
	if len(actOpts) == 0 {
		msg := fmt.Sprintf("任务 %s 当前状态: %s", selectedJob.ID, formatProvisionStageLabel(selectedJob))
		if selectedJob.ResumeBlockReason != "" {
			msg += "（" + selectedJob.ResumeBlockReason + "）"
		}
		fmt.Println(msg)
		pauseBeforeMenu()
		return nil
	}

	sub := fmt.Sprintf("状态 %s · OCP 任务 #%d", formatProvisionStageLabel(selectedJob), selectedJob.OCPTaskID)
	if selectedJob.ResumeBlockReason != "" {
		sub += " · " + selectedJob.ResumeBlockReason
	}
	act, err := tui.SelectOne("任务操作 — "+selectedJob.ID, sub, actOpts, false)
	if err != nil || act == nil {
		return err
	}
	switch act.ID {
	case "steps":
		printProvisionJobStepDetails(selectedJob)
		pauseBeforeMenu()
	case "clone":
		return runProvisionWizardWithClone(ctx, cli, prof, selectedJob.Plan)
	case "handoff":
		guardLabel := "重打任务 " + selectedJob.ID + " 双交付单"
		if isTestEnv {
			guardLabel = "重打任务 " + selectedJob.ID + " 交付单"
		}
		ho, err := callWithVaultGuard(ctx, guardLabel, func(gctx context.Context) (*protocol.ProvisionHandoffResp, error) {
			pass, _ := client.VaultPassphraseFromContext(gctx)
			return cli.RenderProvisionHandoff(gctx, selectedJob.ID, protocol.ProvisionHandoffReq{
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
		if ho.SecurityText != "" {
			fmt.Println()
			fmt.Println(ho.SecurityText)
		}
		if ho.DevText != "" {
			fmt.Println()
			fmt.Println(ho.DevText)
		}
		pauseBeforeMenu()
	case "resume":
		resp, err := callWithVaultGuard(ctx, "断点续跑部署任务 "+selectedJob.ID, func(gctx context.Context) (*protocol.ProvisionExecResp, error) {
			return cli.ResumeProvisionJob(gctx, selectedJob.ID)
		})
		if err != nil {
			return err
		}
		printProvisionExecSummary(ctx, cli, resp, false, false)
		pauseBeforeMenu()
	case "close":
		reason, cancelled, rerr := askInput("输入关闭/作废原因（可选）", "例如：已由 DBA 手工补齐", "可回车留空", "", nil)
		if rerr != nil || cancelled {
			return rerr
		}
		yes, cancelled, cerr := askConfirm("确认永久关闭该部署任务?", "标记为已人工接管/作废后不可再续跑，本地已纳管租户台账不受影响", false)
		if cerr != nil || cancelled || !yes {
			return cerr
		}
		info, err := cli.CloseProvisionJob(ctx, selectedJob.ID, reason)
		if err != nil {
			return err
		}
		fmt.Printf("✓ 任务 %s 已关闭（当前状态: %s）\n", info.ID, formatProvisionStageValue(info.Stage))
		pauseBeforeMenu()
	}
	return nil
}

func printProvisionJobStepDetails(job protocol.ProvisionJobInfo) {
	okCount, warnCount, failCount, pendingCount := 0, 0, 0, 0
	var warnSteps, failSteps, pendingSteps []protocol.ProvisionStepStatus
	for _, st := range job.Steps {
		switch st.Status {
		case "success", "skipped":
			okCount++
		case "warning":
			warnCount++
			warnSteps = append(warnSteps, st)
		case "failed":
			failCount++
			failSteps = append(failSteps, st)
		default:
			pendingCount++
			pendingSteps = append(pendingSteps, st)
		}
	}

	fmt.Printf("\n================ 部署步骤明细 (%s) ================\n", job.ID)
	fmt.Printf("目标租户: %s (%s) | 状态: %s | 步骤统计: 成功 %d · 告警 %d · 失败 %d · 未执行 %d\n",
		tenantref.Format(job.ClusterName, job.TenantName), job.CompatMode, formatProvisionStageLabel(job), okCount, warnCount, failCount, pendingCount)
	if strings.TrimSpace(job.ErrorMessage) != "" {
		fmt.Printf("摘要信息: %s\n", job.ErrorMessage)
	}
	if len(failSteps) > 0 {
		fmt.Println("\n[失败步骤]")
		for _, fs := range failSteps {
			fmt.Printf("  ✗ [%s] %s: %s\n", fs.Category, fs.Target, fs.Detail)
		}
	}
	if len(warnSteps) > 0 {
		fmt.Println("\n[基线告警项（未生效，不影响租户交付）]")
		for _, ws := range warnSteps {
			fmt.Printf("  ⚠ [%s] %s: %s\n", ws.Category, ws.Target, ws.Detail)
		}
		fmt.Println("  提示: 后续可通过「基线与漂移巡检」或 obx baseline diff / fix 复查修复。")
	}
	if len(pendingSteps) > 0 {
		fmt.Println("\n[未执行步骤]")
		for _, ps := range pendingSteps {
			fmt.Printf("  - [%s] %s\n", ps.Category, ps.Target)
		}
	}
	fmt.Println("=========================================================")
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
			ps := formatProvisionPwdStrategyLabel(r.PasswordStrategy, r.PasswordPreset)
			if r.PasswordStrategy == "vault_preset" {
				st := "已录入"
				if !presetNames[r.PasswordPreset] {
					st = "未录入"
				}
				ps = fmt.Sprintf("预存:%s(%s)", r.PasswordPreset, st)
			}
			opts = append(opts, tui.Option{
				ID:      r.RoleKey,
				Label:   r.RoleKey,
				Columns: []string{r.RoleKey, r.DisplayName, r.UsernamePattern, ps, en},
			})
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "角色模板管理",
			Subtitle: "选择角色修改命名规则、默认勾选或预存密码",
			Headers:  []string{"角色键", "显示名", "用户名规则", "密码策略", "默认状态"},
			Options:  opts,
			Paged:    true,
		})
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
			{ID: "pattern", Label: "修改用户名规则", Detail: fmt.Sprintf("当前: %s（支持固定名或 {tenant} 占位符）", cur.UsernamePattern)},
			{ID: "password", Label: "修改密码策略 / 绑定预存密码", Detail: "当前: " + formatProvisionPwdStrategyLabel(cur.PasswordStrategy, cur.PasswordPreset)},
			{ID: "toggle", Label: "切换默认勾选状态", Detail: "当前默认启用: " + onOffLabel(cur.EnabledDefault)},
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
			rolePresets := filterPresetsForRole(presets, cur.RoleKey, cur.PasswordPreset)
			var pOpts []tui.Option
			for _, p := range rolePresets {
				roleTag := "通用"
				if p.RoleKey != "" {
					roleTag = p.RoleKey
				}
				detail := p.Description
				if detail == "" {
					detail = roleTag + " 预存密码"
				} else {
					detail = fmt.Sprintf("[%s] %s", roleTag, detail)
				}
				pOpts = append(pOpts, tui.Option{ID: "preset:" + p.Name, Label: "绑定预存密码: " + p.Name, Detail: detail})
			}
			pOpts = append(pOpts,
				tui.Option{ID: "new_preset", Label: "+ 新建并绑定预存密码", Detail: fmt.Sprintf("加密存入 Vault 并归属为 %s 角色", cur.RoleKey), IsAction: true},
				tui.Option{ID: "random", Label: "自动生成强随机密码", Detail: "一户一密"},
				tui.Option{ID: "prompt", Label: "建租户时手动输入", Detail: "每次创建时单独输入"},
			)
			ps, err := tui.SelectOne("选择角色 "+cur.RoleKey+" 的密码策略", "已按当前角色筛选预存密码", pOpts, false)
			if err != nil || ps == nil {
				continue
			}
			switch {
			case ps.ID == "new_preset":
				pname, cancelled, perr := askInput("输入预存密码名称", "用于角色模板引用的唯一标识", "例如: monitor_default", cur.RoleKey+"_default", validateNonEmpty("预存密码名称"))
				if perr != nil || cancelled {
					continue
				}
				pdesc, cancelled, derr := askInput("输入说明（可选）", "简述用途", "例如: 统一固定密码", cur.DisplayName+"预存密码", nil)
				if derr != nil || cancelled {
					continue
				}
				pwd, cancelled, werr := askPasswordValidated("输入预存密码", "必填", validateNonEmpty("预存密码"))
				if werr != nil || cancelled || pwd == "" {
					continue
				}
				if err := execWithVaultGuard(ctx, "保存预存密码 "+pname, func(gctx context.Context) error {
					return cli.SetPreset(gctx, protocol.SecretPresetReq{
						Name: pname, RoleKey: cur.RoleKey, RoleKeySet: true, Description: pdesc, Password: pwd,
					})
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
			notifyErrPrefix("保存角色模板失败", err)
		} else {
			notifyOK("角色模板 %s 已更新", cur.RoleKey)
		}
	}
}

// --- Database-backed Baseline Manager (Cluster & Tenant) ---

func runBaselineManagerMenu(ctx context.Context, cli *client.Client) error {
	prof, err := cli.SessionProfile(ctx)
	if err != nil {
		return err
	}
	if prof.Role != auth.RoleAdmin {
		return fmt.Errorf("权限不足: 基线与漂移巡检仅限 admin 角色")
	}

	opts := []tui.Option{
		{ID: "diff_tenant", Label: "单租户基线漂移巡检与修复", Detail: "对比租户参数与全局变量，可导出报告与修复/回滚 SQL"},
		{ID: "diff_cluster", Label: "集群级参数漂移巡检与修复", Detail: "经 sys 核对集群参数，勾选可在线修复的漂移项"},
		{ID: "diff_batch", Label: "整集群 / 全量批量巡检与导出", Detail: "并发巡检并导出 Excel 报告，支持进入单目标修复"},
		{ID: "templates", Label: "基线模板维护", Detail: "维护集群与租户基线，支持 Excel/CSV 批量导入导出"},
	}
	pop := tui.PushBreadcrumb("基线与漂移巡检")
	defer pop()
	lastID := ""
	for {
		sel, err := tui.Select(tui.SelectConfig{
			Title:    "基线与漂移巡检",
			Subtitle: "选择巡检范围或维护基线模板",
			Options:  opts,
			CursorID: lastID,
			Paged:    true,
		})
		if err != nil || sel == nil {
			return err
		}
		lastID = sel.ID
		switch sel.ID {
		case "diff_tenant":
			tenants, err := cli.ListTenants(ctx)
			if err != nil {
				return err
			}
			t, err := tui.PickTenantInteractive("选择要巡检的 OceanBase 租户", tenants, "")
			if err != nil || t == nil {
				continue
			}
			if err := runSingleBaselineDiffFlow(ctx, cli, prof, "tenant", t.ClusterName, t.TenantName, ""); err != nil {
				notifyErrPrefix("巡检失败", err)
			}

		case "diff_cluster":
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
				notifyErrPrefix("集群巡检失败", err)
			}

		case "diff_batch":
			clusters, err := cli.ListClusters(ctx)
			if err != nil {
				return err
			}
			cOpts := []tui.Option{{ID: "__all__", Label: "▶ 全部已纳管集群与租户（含集群级参数）", IsAction: true}}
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
				notifyErrPrefix("批量巡检失败", err)
			}
		case "templates":
			if err := runBaselineTemplatesMenu(ctx, cli); err != nil {
				notifyErrPrefix("基线模板操作失败", err)
			}
		}
	}
}

func runBaselineTemplatesMenu(ctx context.Context, cli *client.Client) error {
	pop := tui.PushBreadcrumb("基线模板维护")
	defer pop()

	lastID := ""
	for {
		list, err := cli.ListBaselines(ctx, "", "", "", "")
		if err != nil {
			return err
		}
		opts := []tui.Option{
			{ID: "action:new", Label: "+ 新建基线模板", Detail: "按 OB 版本、作用域、兼容模式和负载场景创建", IsAction: true},
			{ID: "action:table", Label: "▶ Excel/CSV 批量导入导出与空模板", Detail: "批量维护或备份基线，生成带示例的空模板", IsAction: true},
		}
		for _, b := range list {
			modeWL := formatBaselineModeWorkload(b.CompatMode, b.WorkloadType)
			scopeDisp := baselineScopeLabel(b.Scope)
			opts = append(opts, tui.Option{
				ID:    "bp:" + b.Name,
				Label: b.Name,
				Columns: []string{
					b.Name,
					scopeDisp,
					"OB " + b.OBVersion,
					modeWL,
					firstNonEmptyStr(b.OCPLoadType, "-"),
					fmt.Sprintf("%d 项", len(b.Items)),
				},
				ColumnTones: []tui.CellTone{tui.ToneDefault, tui.ToneInfo, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted, tui.ToneMuted},
				SearchText:  b.Name + " " + b.Scope + " " + scopeDisp + " " + b.OBVersion + " " + modeWL,
			})
		}
		sel, err := tui.Select(tui.SelectConfig{
			Title:        "基线模板维护",
			Subtitle:     fmt.Sprintf("共 %d 套基线 · 集群按版本，租户按版本、模式和场景维护", len(list)),
			Headers:      []string{"基线名", "作用域", "OB版本", "模式/场景", "loadType", "条目数"},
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
			notifyInfo("已刷新基线模板列表")
			continue
		}
		lastID = sel.ID

		switch {
		case sel.ID == "action:new":
			created, err := interactiveCreateBaselinePanel(ctx, cli)
			if err != nil {
				fmt.Fprintf(os.Stderr, "创建失败: %v\n", err)
				pauseBeforeMenu()
			} else if created {
				pauseBeforeMenu()
			}

		case sel.ID == "action:table":
			if err := runBaselineTableActionsMenu(ctx, cli, list); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "批量维护失败: %v\n", err)
				pauseBeforeMenu()
			}
		case strings.HasPrefix(sel.ID, "bp:"):
			bname := strings.TrimPrefix(sel.ID, "bp:")
			if err := runBaselineDetailMenu(ctx, cli, bname); err != nil {
				fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

func runBaselineTableActionsMenu(ctx context.Context, cli *client.Client, list []protocol.BaselineProfileInfo) error {
	opts := []tui.Option{
		{ID: "import", Label: "从 Excel/CSV 批量导入", Detail: "预览变更后选择合并或替换基线"},
		{ID: "export", Label: "导出全部基线为 Excel/CSV", Detail: "保存多基线规范表用于评审或迁移"},
		{ID: "template", Label: "生成 Excel/CSV 多基线空模板", Detail: "生成标准表格及填写示例"},
	}
	sel, err := tui.SelectOne("Excel/CSV 批量导入导出与空模板", "", opts, false)
	if err != nil || sel == nil {
		return err
	}
	switch sel.ID {
	case "import":
		if err := runInteractiveBatchTableImport(ctx, cli, nil); err != nil {
			return fmt.Errorf("导入失败: %w", err)
		}
	case "export":
		outPath, cancelled, err := askInput("输入导出文件路径 (.xlsx / .csv)", "导出全部基线为 9 列标准规范表", "例如: obx_baselines.xlsx", "obx_baselines.xlsx", validateNonEmpty("导出文件路径"))
		if err != nil || cancelled {
			return err
		}
		if err := provision.ExportBaselinesTable(outPath, list); err != nil {
			return fmt.Errorf("导出失败: %w", err)
		}
		fmt.Printf("✓ 已导出 %d 套基线至 %s\n", len(list), outPath)
		pauseBeforeMenu()
	case "template":
		outPath, cancelled, err := askInput("输入空模板保存路径 (.xlsx / .csv)", "生成 9 列多基线标准空模板（含示例与填写说明）", "例如: obx_baseline_template.xlsx", "obx_baseline_template.xlsx", validateNonEmpty("模板文件路径"))
		if err != nil || cancelled {
			return err
		}
		if err := provision.WriteBaselineTemplate(outPath, "multi", ""); err != nil {
			return fmt.Errorf("生成模板失败: %w", err)
		}
		fmt.Printf("✓ 已生成多基线空模板: %s\n", outPath)
		pauseBeforeMenu()
	}
	return nil
}

func interactiveCreateBaselinePanel(ctx context.Context, cli *client.Client) (bool, error) {
	scopeSel, err := tui.SelectOne("新建基线模板 — 选择作用域", "", []tui.Option{
		{ID: "tenant", Label: "租户参数与全局变量基线", Detail: "OB < 4.4 按版本×模式；OB >= 4.4 按版本×模式×负载场景"},
		{ID: "cluster", Label: "集群参数基线", Detail: "按 OB 版本维护集群级参数，用于集群漂移巡检与修复"},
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
					Label:  "OCP loadType (OB >= 4.2.5): " + firstNonEmptyStr(bp.OCPLoadType, "(不设置)"),
					Detail: "EXPRESS_OLTP / COMPLEX_OLTP / OLAP / HTAP / KV",
				})
			}
		}
		opts = append(opts,
			tui.Option{ID: "name", Label: "基线唯一名称: " + firstNonEmptyStr(bp.Name, "<必填>"), Detail: "支持自动生成或自定义"},
			tui.Option{ID: "desc", Label: "说明: " + firstNonEmptyStr(bp.Description, "(可选)"), Detail: "补充适用业务或规范来源"},
			tui.Option{ID: "save", Label: "✓ 确认创建基线", Detail: "创建后可进入添加或批量导入参数", IsAction: true},
		)

		sub := fmt.Sprintf("作用域: %s · 选择字段修改", baselineScopeLabel(bp.Scope))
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
			ltSel, err := tui.SelectOne("选择默认 OCP loadType (OB >= 4.2.5)", "", []tui.Option{
				{ID: "EXPRESS_OLTP", Label: "EXPRESS_OLTP", Detail: "高吞吐核心交易型"},
				{ID: "COMPLEX_OLTP", Label: "COMPLEX_OLTP", Detail: "复杂事务 / 联表交易型"},
				{ID: "OLAP", Label: "OLAP", Detail: "纯分析 / 数仓型"},
				{ID: "HTAP", Label: "HTAP", Detail: "混合交易与分析型"},
				{ID: "KV", Label: "KV", Detail: "键值 / 宽列（OBKV）"},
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
			bp.Name, baselineScopeLabel(bp.Scope), bp.OBVersion, formatBaselineModeWorkload(bp.CompatMode, bp.WorkloadType), firstNonEmptyStr(bp.OCPLoadType, "-"))
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "  类别\t名称\t期望值\t说明")
		for _, it := range bp.Items {
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", baselineItemKindLabel(it.ItemKind), it.ParamName, it.ParamValue, it.Comment)
		}
		_ = w.Flush()

		act, err := tui.SelectOne("基线操作 — "+bp.Name, "", []tui.Option{
			{ID: "add_item", Label: "新增 / 更新单条参数或变量"},
			{ID: "import_table", Label: "批量导入：Excel/CSV 明细表 (.xlsx/.csv)", Detail: "4 列明细表，支持增量合并或整套替换"},
			{ID: "import_text", Label: "批量导入：SQL / key=value 文本", Detail: "支持粘贴或读取文件，自动识别 ALTER SYSTEM / SET GLOBAL"},
			{ID: "gen_template", Label: "生成当前基线的 Excel/CSV 明细空模板", Detail: "生成 4 列明细表空模板及填写示例"},
			{ID: "del_item", Label: "删除某个参数或变量条目"},
			{ID: "set_lt", Label: "修改默认 OCP loadType 映射 (OB >= 4.2.5)"},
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
			pn, cancelled, perr := askInput("输入参数/变量名", "例如: ob_query_timeout", "必填", "", validateNonEmpty("参数/变量名"))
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
				iOpts = append(iOpts, tui.Option{ID: fmt.Sprintf("%d", i), Label: fmt.Sprintf("[%s] %s = %s", baselineItemKindLabel(it.ItemKind), it.ParamName, it.ParamValue)})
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
				fmt.Println("提示: 仅 OB >= 4.2.5 租户基线支持默认 OCP loadType 映射。")
				pauseBeforeMenu()
				continue
			}
			ltSel, lerr := tui.SelectOne("选择默认 OCP loadType 映射 (OB >= 4.2.5)", fmt.Sprintf("当前值: %s", firstNonEmptyStr(bp.OCPLoadType, "(未设置)")), []tui.Option{
				{ID: "EXPRESS_OLTP", Label: "EXPRESS_OLTP", Detail: "高吞吐核心交易型"},
				{ID: "COMPLEX_OLTP", Label: "COMPLEX_OLTP", Detail: "复杂事务 / 联表交易型"},
				{ID: "OLAP", Label: "OLAP", Detail: "纯分析 / 数仓型"},
				{ID: "HTAP", Label: "HTAP", Detail: "混合交易与分析型"},
				{ID: "KV", Label: "KV", Detail: "键值 / 宽列（OBKV）"},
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
	sub := "需包含 9 列标准表头，发现格式错误将整批拒绝"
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
		{ID: "merge", Label: "增量合并（推荐）", Detail: "新增并覆盖同名项，保留原有未提及项"},
		{ID: "replace", Label: "整套替换", Detail: "以导入文件为准，清空目标基线原有其余条目"},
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
		{ID: "merge", Label: "增量合并（推荐）", Detail: "新增并覆盖同名项，保留原有未提及项"},
		{ID: "replace", Label: "整套替换", Detail: "以本次文本为准，清空原有其余条目"},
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

	modeLabel := baselineImportModeLabel(mode)
	ok, cancelled, err := tui.PromptConfirm(
		fmt.Sprintf("确认按「%s」写入以上基线变更?", modeLabel),
		fmt.Sprintf("新建 %d 套 / 更新 %d 套 | 新增 %d 项 / 更新 %d 项 / 保留 %d 项 / 删除 %d 项",
			preview.ProfilesCreated, preview.ProfilesUpdated, preview.ItemsAdded, preview.ItemsUpdated, preview.ItemsKept, preview.ItemsRemoved),
		true,
	)
	if err != nil || cancelled || !ok {
		fmt.Println("已取消导入，未做任何修改。")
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
		baselineImportModeLabel(res.Mode), res.ProfilesCreated, res.ProfilesUpdated, res.ItemsAdded, res.ItemsUpdated, res.ItemsKept, res.ItemsRemoved)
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

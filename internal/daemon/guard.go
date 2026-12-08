package daemon

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
)

// GuardManager 负责全守护进程级连接并发闸门、认证失败熔断冷却、导数槽位管控与活跃会话观测。
type GuardManager struct {
	cfg *config.Config
	st  *store.Store

	mu              sync.Mutex
	notifyCh        chan struct{}
	seq             atomic.Uint64
	sysActive       map[string]int
	clusterActive   map[string]int
	tenantActive    map[string]int
	transferTotal   int
	transferTenants map[string]int
	activeItems     map[string]protocol.ActiveSessionItem
}

func NewGuardManager(cfg *config.Config, st *store.Store) *GuardManager {
	return &GuardManager{
		cfg:             cfg,
		st:              st,
		notifyCh:        make(chan struct{}),
		sysActive:       make(map[string]int),
		clusterActive:   make(map[string]int),
		tenantActive:    make(map[string]int),
		transferTenants: make(map[string]int),
		activeItems:     make(map[string]protocol.ActiveSessionItem),
	}
}

func defaultGuardPolicy(env string) protocol.GuardPolicyInfo {
	if env == config.EnvProd {
		return protocol.GuardPolicyInfo{
			Env:                         config.EnvProd,
			SysMaxConcurrency:           1,
			ClusterMaxConcurrency:       4,
			TenantMaxConcurrency:        2,
			QueueWaitSeconds:            5,
			TransferGlobalMax:           2,
			TransferTenantMax:           1,
			AuthFailThresholdSys:        2,
			AuthFailThresholdTenant:     3,
			AuthCooldownMinutes:         10,
			MaxOnboardProbeAttempts:     3,
			InternalQueryTimeoutSeconds: 15,
			ExecMaxRows:                 10000,
			PTYIdleTimeoutMinutes:       30,
		}
	}
	return protocol.GuardPolicyInfo{
		Env:                         config.EnvTest,
		SysMaxConcurrency:           2,
		ClusterMaxConcurrency:       8,
		TenantMaxConcurrency:        4,
		QueueWaitSeconds:            5,
		TransferGlobalMax:           4,
		TransferTenantMax:           2,
		AuthFailThresholdSys:        5,
		AuthFailThresholdTenant:     5,
		AuthCooldownMinutes:         3,
		MaxOnboardProbeAttempts:     3,
		InternalQueryTimeoutSeconds: 15,
		ExecMaxRows:                 10000,
		PTYIdleTimeoutMinutes:       0,
	}
}

// ResolvePolicy 合并环境内置默认护栏参数与 SQLite meta_kv 在线覆写项，实时生效。
func (g *GuardManager) ResolvePolicy() protocol.GuardPolicyInfo {
	env := config.EnvProd
	if g != nil && g.cfg != nil && g.cfg.Env != "" {
		env = g.cfg.Env
	}
	pol := defaultGuardPolicy(env)
	if g == nil || g.st == nil {
		return pol
	}
	ov, updatedAt, err := g.st.GetGuardPolicyOverride()
	if err != nil || ov == nil {
		return pol
	}
	hasAny := false
	applyPos := func(dst *int, src *int) {
		if src != nil && *src > 0 {
			*dst = *src
			hasAny = true
		}
	}
	applyPos(&pol.SysMaxConcurrency, ov.SysMaxConcurrency)
	applyPos(&pol.ClusterMaxConcurrency, ov.ClusterMaxConcurrency)
	applyPos(&pol.TenantMaxConcurrency, ov.TenantMaxConcurrency)
	applyPos(&pol.QueueWaitSeconds, ov.QueueWaitSeconds)
	applyPos(&pol.TransferGlobalMax, ov.TransferGlobalMax)
	applyPos(&pol.TransferTenantMax, ov.TransferTenantMax)
	applyPos(&pol.AuthFailThresholdSys, ov.AuthFailThresholdSys)
	applyPos(&pol.AuthFailThresholdTenant, ov.AuthFailThresholdTenant)
	applyPos(&pol.AuthCooldownMinutes, ov.AuthCooldownMinutes)
	applyPos(&pol.MaxOnboardProbeAttempts, ov.MaxOnboardProbeAttempts)
	applyPos(&pol.InternalQueryTimeoutSeconds, ov.InternalQueryTimeoutSeconds)
	applyPos(&pol.ExecMaxRows, ov.ExecMaxRows)
	if ov.PTYIdleTimeoutMinutes != nil && *ov.PTYIdleTimeoutMinutes >= 0 {
		pol.PTYIdleTimeoutMinutes = *ov.PTYIdleTimeoutMinutes
		hasAny = true
	}
	pol.HasOverrides = hasAny
	pol.UpdatedAt = updatedAt
	return pol
}

// ValidateGuardPolicyUpdate 校验护栏策略更新请求的合法范围。
func ValidateGuardPolicyUpdate(req protocol.GuardPolicyUpdateReq) error {
	checkRange := func(name string, v *int, minVal, maxVal int) error {
		if v == nil {
			return nil
		}
		if *v < minVal || *v > maxVal {
			return fmt.Errorf("%s 超出允许范围 (%d ~ %d)", name, minVal, maxVal)
		}
		return nil
	}
	if err := checkRange("sys_max_concurrency", req.SysMaxConcurrency, 1, 32); err != nil {
		return err
	}
	if err := checkRange("cluster_max_concurrency", req.ClusterMaxConcurrency, 1, 64); err != nil {
		return err
	}
	if err := checkRange("tenant_max_concurrency", req.TenantMaxConcurrency, 1, 64); err != nil {
		return err
	}
	if err := checkRange("queue_wait_seconds", req.QueueWaitSeconds, 1, 60); err != nil {
		return err
	}
	if err := checkRange("transfer_global_max", req.TransferGlobalMax, 1, 32); err != nil {
		return err
	}
	if err := checkRange("transfer_tenant_max", req.TransferTenantMax, 1, 16); err != nil {
		return err
	}
	if err := checkRange("auth_fail_threshold_sys", req.AuthFailThresholdSys, 1, 20); err != nil {
		return err
	}
	if err := checkRange("auth_fail_threshold_tenant", req.AuthFailThresholdTenant, 1, 20); err != nil {
		return err
	}
	if err := checkRange("auth_cooldown_minutes", req.AuthCooldownMinutes, 1, 1440); err != nil {
		return err
	}
	if err := checkRange("max_onboard_probe_attempts", req.MaxOnboardProbeAttempts, 1, 20); err != nil {
		return err
	}
	if err := checkRange("internal_query_timeout_seconds", req.InternalQueryTimeoutSeconds, 3, 300); err != nil {
		return err
	}
	if err := checkRange("exec_max_rows", req.ExecMaxRows, 100, 500000); err != nil {
		return err
	}
	if err := checkRange("pty_idle_timeout_minutes", req.PTYIdleTimeoutMinutes, 0, 1440); err != nil {
		return err
	}
	return nil
}

// InternalQueryTimeout 返回当前生效的内部元数据短查询超时时长。
func (g *GuardManager) InternalQueryTimeout() time.Duration {
	pol := g.ResolvePolicy()
	return time.Duration(pol.InternalQueryTimeoutSeconds) * time.Second
}

func (g *GuardManager) notifyAllLocked() {
	close(g.notifyCh)
	g.notifyCh = make(chan struct{})
}

func tenantKey(cluster, tenant string) string {
	return cluster + "/" + tenant
}

func isSysTenant(tenant string) bool {
	return strings.EqualFold(strings.TrimSpace(tenant), "sys")
}

// BeforeOpen 实现 ob.GuardHook：先校验认证失败冷却熔断，再申请分层并发租约。
func (g *GuardManager) BeforeOpen(ctx context.Context, meta ob.SessionMeta) (func(), error) {
	if g == nil {
		return func() {}, nil
	}
	cluster := strings.TrimSpace(meta.ClusterName)
	tenant := strings.TrimSpace(meta.TenantName)
	user := strings.TrimSpace(meta.Username)

	if !meta.BypassCooldown && g.st != nil && cluster != "" && tenant != "" && user != "" {
		br, err := g.st.GetAuthBreaker(cluster, tenant, user)
		if err == nil && br != nil && br.IsActive {
			return nil, &ob.CooldownError{
				ClusterName:   cluster,
				TenantName:    tenant,
				Username:      user,
				FailCount:     br.FailCount,
				CooldownUntil: br.CooldownUntil,
			}
		}
	}

	if cluster == "" {
		return func() {}, nil
	}

	pol := g.ResolvePolicy()
	waitDur := time.Duration(pol.QueueWaitSeconds) * time.Second
	if waitDur <= 0 {
		waitDur = 5 * time.Second
	}
	deadline := time.NewTimer(waitDur)
	defer deadline.Stop()

	tKey := tenantKey(cluster, tenant)
	isSys := isSysTenant(tenant)

	for {
		pol = g.ResolvePolicy()
		g.mu.Lock()
		canAcquire := true
		var limitScope string
		var limitVal, activeVal int

		if isSys && g.sysActive[cluster] >= pol.SysMaxConcurrency {
			canAcquire = false
			limitScope = fmt.Sprintf("集群 %s sys 租户", cluster)
			limitVal = pol.SysMaxConcurrency
			activeVal = g.sysActive[cluster]
		} else if g.clusterActive[cluster] >= pol.ClusterMaxConcurrency {
			canAcquire = false
			limitScope = fmt.Sprintf("集群 %s", cluster)
			limitVal = pol.ClusterMaxConcurrency
			activeVal = g.clusterActive[cluster]
		} else if tenant != "" && g.tenantActive[tKey] >= pol.TenantMaxConcurrency {
			canAcquire = false
			limitScope = fmt.Sprintf("租户 %s", tenantref.Format(cluster, tenant))
			limitVal = pol.TenantMaxConcurrency
			activeVal = g.tenantActive[tKey]
		}

		if canAcquire {
			if isSys {
				g.sysActive[cluster]++
			}
			g.clusterActive[cluster]++
			if tenant != "" {
				g.tenantActive[tKey]++
			}
			id := fmt.Sprintf("q-%d", g.seq.Add(1))
			g.activeItems[id] = protocol.ActiveSessionItem{
				Kind:        "query",
				ID:          id,
				ClusterName: cluster,
				TenantName:  tenant,
				Username:    user,
				OSUser:      meta.OSUser,
				Op:          meta.Op,
				StartedAt:   time.Now().Format(time.RFC3339),
			}
			g.mu.Unlock()

			var once sync.Once
			return func() {
				once.Do(func() {
					g.mu.Lock()
					if isSys {
						if g.sysActive[cluster] > 1 {
							g.sysActive[cluster]--
						} else {
							delete(g.sysActive, cluster)
						}
					}
					if g.clusterActive[cluster] > 1 {
						g.clusterActive[cluster]--
					} else {
						delete(g.clusterActive, cluster)
					}
					if tenant != "" {
						if g.tenantActive[tKey] > 1 {
							g.tenantActive[tKey]--
						} else {
							delete(g.tenantActive, tKey)
						}
					}
					delete(g.activeItems, id)
					g.notifyAllLocked()
					g.mu.Unlock()
				})
			}, nil
		}

		ch := g.notifyCh
		g.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, &ob.ConcurrencyLimitError{
				Scope:   limitScope,
				Limit:   limitVal,
				Active:  activeVal,
				Message: fmt.Sprintf("并发护栏拦截：%s 当前活跃短连接 %d 已达上限 %d（等待 %s 超时），请稍后重试或通过 obx guard status 查看占用", limitScope, activeVal, limitVal, waitDur),
			}
		case <-ch:
		}
	}
}

// ReportOpenResult 根据建连与 Ping 结果更新 SQLite 认证熔断表。
func (g *GuardManager) ReportOpenResult(meta ob.SessionMeta, err error) {
	if g == nil || g.st == nil {
		return
	}
	cluster := strings.TrimSpace(meta.ClusterName)
	tenant := strings.TrimSpace(meta.TenantName)
	user := strings.TrimSpace(meta.Username)
	if cluster == "" || tenant == "" || user == "" {
		return
	}
	if err == nil {
		_ = g.st.ClearAuthBreaker(cluster, tenant, user)
		return
	}
	if ob.IsCooldownError(err) || ob.IsConcurrencyLimitError(err) {
		return
	}
	kind := ob.ClassifyConnError(err)
	if kind != ob.ErrKindAuth && kind != ob.ErrKindLocked {
		return
	}
	pol := g.ResolvePolicy()
	threshold := pol.AuthFailThresholdTenant
	if isSysTenant(tenant) {
		threshold = pol.AuthFailThresholdSys
	}
	cooldown := time.Duration(pol.AuthCooldownMinutes) * time.Minute
	_, _ = g.st.RecordAuthFailure(cluster, tenant, user, threshold, cooldown, kind == ob.ErrKindLocked, err.Error())
}

// RegisterPTY 登记活跃交互式 PTY 会话供实时观测与统计。
func (g *GuardManager) RegisterPTY(cluster, tenant, user, osUser string) func() {
	if g == nil {
		return func() {}
	}
	id := fmt.Sprintf("pty-%d", g.seq.Add(1))
	g.mu.Lock()
	g.activeItems[id] = protocol.ActiveSessionItem{
		Kind:        "pty",
		ID:          id,
		ClusterName: cluster,
		TenantName:  tenant,
		Username:    user,
		OSUser:      osUser,
		Op:          "conn.pty",
		StartedAt:   time.Now().Format(time.RFC3339),
	}
	g.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			delete(g.activeItems, id)
			g.mu.Unlock()
		})
	}
}

// AcquireTransferSlot 为导数/导入任务申请全局与单租户并发槽位，超限立即拒绝并列出当前占用任务。
func (g *GuardManager) AcquireTransferSlot(taskID, cluster, tenant, user, osUser, taskType string) (func(), error) {
	if g == nil {
		return func() {}, nil
	}
	pol := g.ResolvePolicy()
	tKey := tenantKey(cluster, tenant)

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.transferTotal >= pol.TransferGlobalMax {
		return nil, fmt.Errorf("导数/导入全局并发已达上限 (%d/%d)，请等待以下任务完成后重试: %s",
			g.transferTotal, pol.TransferGlobalMax, g.describeActiveTransfersLocked(""))
	}
	if g.transferTenants[tKey] >= pol.TransferTenantMax {
		return nil, fmt.Errorf("租户 %s 导数/导入并发已达上限 (%d/%d)，请等待当前任务完成后重试: %s",
			tenantref.Format(cluster, tenant), g.transferTenants[tKey], pol.TransferTenantMax, g.describeActiveTransfersLocked(tKey))
	}

	g.transferTotal++
	g.transferTenants[tKey]++
	slotID := "tr-" + taskID
	g.activeItems[slotID] = protocol.ActiveSessionItem{
		Kind:        "transfer",
		ID:          taskID,
		ClusterName: cluster,
		TenantName:  tenant,
		Username:    user,
		OSUser:      osUser,
		Op:          "transfer." + taskType,
		StartedAt:   time.Now().Format(time.RFC3339),
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			if g.transferTotal > 0 {
				g.transferTotal--
			}
			if g.transferTenants[tKey] > 1 {
				g.transferTenants[tKey]--
			} else {
				delete(g.transferTenants, tKey)
			}
			delete(g.activeItems, slotID)
			g.mu.Unlock()
		})
	}, nil
}

func (g *GuardManager) describeActiveTransfersLocked(filterTenantKey string) string {
	var parts []string
	for _, it := range g.activeItems {
		if it.Kind != "transfer" {
			continue
		}
		if filterTenantKey != "" && tenantKey(it.ClusterName, it.TenantName) != filterTenantKey {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s(%s by %s)", it.ID, tenantref.Format(it.ClusterName, it.TenantName), it.OSUser))
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return "无"
	}
	return strings.Join(parts, ", ")
}

// StatusSnapshot 返回当前护栏配置、实时活跃连接/任务与认证熔断清单。
func (g *GuardManager) StatusSnapshot() (*protocol.GuardStatusResp, error) {
	pol := g.ResolvePolicy()
	resp := &protocol.GuardStatusResp{
		Policy: pol,
	}

	g.mu.Lock()
	for _, it := range g.activeItems {
		resp.ActiveItems = append(resp.ActiveItems, it)
		switch it.Kind {
		case "query":
			resp.ActiveQueries++
		case "pty":
			resp.ActivePTYs++
		case "transfer":
			resp.ActiveTransfers++
		}
	}
	g.mu.Unlock()

	sort.Slice(resp.ActiveItems, func(i, j int) bool {
		if resp.ActiveItems[i].Kind != resp.ActiveItems[j].Kind {
			return resp.ActiveItems[i].Kind < resp.ActiveItems[j].Kind
		}
		return resp.ActiveItems[i].ID < resp.ActiveItems[j].ID
	})

	if g.st != nil {
		breakers, err := g.st.ListAuthBreakers(false)
		if err != nil {
			return nil, err
		}
		resp.Breakers = breakers
	}
	return resp, nil
}

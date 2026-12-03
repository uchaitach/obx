package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"obtool/internal/protocol"
)

// MetaKeyGuardPolicyOverride 存储元数据库中的在线护栏策略覆写配置。
const MetaKeyGuardPolicyOverride = "conn_guard_policy_override"

// GetGuardPolicyOverride 读取 SQLite 中持久化的连接护栏策略覆写项（未配置返回 nil）。
func (s *Store) GetGuardPolicyOverride() (*protocol.GuardPolicyUpdateReq, string, error) {
	if s == nil || s.db == nil {
		return nil, "", nil
	}
	var raw, updatedAt string
	err := s.db.QueryRow(`SELECT v, COALESCE(updated_at, '') FROM meta_kv WHERE k = ?`, MetaKeyGuardPolicyOverride).Scan(&raw, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var ov protocol.GuardPolicyUpdateReq
	if err := json.Unmarshal([]byte(raw), &ov); err != nil {
		return nil, "", fmt.Errorf("解析连接护栏策略配置失败: %w", err)
	}
	return &ov, updatedAt, nil
}

// SaveGuardPolicyOverride 合并非 nil 字段并持久化连接护栏策略覆写项到 SQLite。
func (s *Store) SaveGuardPolicyOverride(patch protocol.GuardPolicyUpdateReq) error {
	if s == nil || s.db == nil {
		return errors.New("store 未初始化")
	}
	cur, _, err := s.GetGuardPolicyOverride()
	if err != nil {
		return err
	}
	if cur == nil {
		cur = &protocol.GuardPolicyUpdateReq{}
	}
	mergeIntPtr := func(dst **int, src *int) {
		if src != nil {
			v := *src
			*dst = &v
		}
	}
	mergeIntPtr(&cur.SysMaxConcurrency, patch.SysMaxConcurrency)
	mergeIntPtr(&cur.ClusterMaxConcurrency, patch.ClusterMaxConcurrency)
	mergeIntPtr(&cur.TenantMaxConcurrency, patch.TenantMaxConcurrency)
	mergeIntPtr(&cur.QueueWaitSeconds, patch.QueueWaitSeconds)
	mergeIntPtr(&cur.TransferGlobalMax, patch.TransferGlobalMax)
	mergeIntPtr(&cur.TransferTenantMax, patch.TransferTenantMax)
	mergeIntPtr(&cur.AuthFailThresholdSys, patch.AuthFailThresholdSys)
	mergeIntPtr(&cur.AuthFailThresholdTenant, patch.AuthFailThresholdTenant)
	mergeIntPtr(&cur.AuthCooldownMinutes, patch.AuthCooldownMinutes)
	mergeIntPtr(&cur.MaxOnboardProbeAttempts, patch.MaxOnboardProbeAttempts)
	mergeIntPtr(&cur.InternalQueryTimeoutSeconds, patch.InternalQueryTimeoutSeconds)
	mergeIntPtr(&cur.ExecMaxRows, patch.ExecMaxRows)
	mergeIntPtr(&cur.PTYIdleTimeoutMinutes, patch.PTYIdleTimeoutMinutes)

	data, err := json.Marshal(cur)
	if err != nil {
		return fmt.Errorf("序列化连接护栏策略失败: %w", err)
	}
	return s.SetMeta(MetaKeyGuardPolicyOverride, string(data))
}

// ResetGuardPolicyOverride 清空在线覆写策略，使护栏参数恢复为所属环境内置默认值。
func (s *Store) ResetGuardPolicyOverride() error {
	if s == nil || s.db == nil {
		return errors.New("store 未初始化")
	}
	_, err := s.db.Exec(`DELETE FROM meta_kv WHERE k = ?`, MetaKeyGuardPolicyOverride)
	return err
}

func parseBreakerTime(raw string) (time.Time, bool) {
	tStr := strings.TrimSpace(raw)
	if tStr == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, tStr); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func sanitizeBreakerError(errMsg string) string {
	s := strings.TrimSpace(errMsg)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// GetAuthBreaker 查询指定集群/租户/用户的认证失败熔断状态。
func (s *Store) GetAuthBreaker(cluster, tenant, user string) (*protocol.AuthCircuitBreakerItem, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	var item protocol.AuthCircuitBreakerItem
	err := s.db.QueryRow(`
		SELECT cluster_name, tenant_name, username, fail_count, threshold, last_error, cooldown_until, updated_at
		FROM auth_circuit_breakers
		WHERE cluster_name = ? AND tenant_name = ? AND username = ?`,
		cluster, tenant, user,
	).Scan(&item.ClusterName, &item.TenantName, &item.Username, &item.FailCount, &item.Threshold, &item.LastError, &item.CooldownUntil, &item.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if cu, ok := parseBreakerTime(item.CooldownUntil); ok && cu.After(time.Now().UTC()) {
		item.IsActive = true
	}
	return &item, nil
}

// RecordAuthFailure 累计指定账号连续认证失败次数；达到阈值或确认已锁号时写入冷却截止时间。
func (s *Store) RecordAuthFailure(cluster, tenant, user string, threshold int, cooldown time.Duration, forceLock bool, lastErr string) (*protocol.AuthCircuitBreakerItem, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("store 未初始化")
	}
	if threshold <= 0 {
		threshold = 1
	}
	if cooldown <= 0 {
		cooldown = 10 * time.Minute
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	msg := sanitizeBreakerError(lastErr)

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevCount int
	var prevCooldown string
	qerr := tx.QueryRow(`
		SELECT fail_count, cooldown_until
		FROM auth_circuit_breakers
		WHERE cluster_name = ? AND tenant_name = ? AND username = ?`,
		cluster, tenant, user,
	).Scan(&prevCount, &prevCooldown)
	if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
		return nil, qerr
	}

	// 若上一轮冷却窗口已自然过期，重新从 1 开始计数，避免单次偶发失败直接永久叠加触发冷却。
	if cu, ok := parseBreakerTime(prevCooldown); ok && !cu.After(now) {
		prevCount = 0
	}
	nextCount := prevCount + 1
	cooldownUntil := ""
	isActive := false
	if forceLock || nextCount >= threshold {
		cooldownUntil = now.Add(cooldown).Format(time.RFC3339)
		isActive = true
	}

	if _, err := tx.Exec(`
		INSERT INTO auth_circuit_breakers(cluster_name, tenant_name, username, fail_count, threshold, last_error, cooldown_until, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cluster_name, tenant_name, username) DO UPDATE SET
			fail_count = excluded.fail_count,
			threshold = excluded.threshold,
			last_error = excluded.last_error,
			cooldown_until = excluded.cooldown_until,
			updated_at = excluded.updated_at`,
		cluster, tenant, user, nextCount, threshold, msg, cooldownUntil, nowStr,
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &protocol.AuthCircuitBreakerItem{
		ClusterName:   cluster,
		TenantName:    tenant,
		Username:      user,
		FailCount:     nextCount,
		Threshold:     threshold,
		LastError:     msg,
		CooldownUntil: cooldownUntil,
		UpdatedAt:     nowStr,
		IsActive:      isActive,
	}, nil
}

// ClearAuthBreaker 在认证成功或更新密码成功后清理对应账号的熔断计数。
func (s *Store) ClearAuthBreaker(cluster, tenant, user string) error {
	if s == nil || s.db == nil {
		return nil
	}
	_, err := s.db.Exec(`DELETE FROM auth_circuit_breakers WHERE cluster_name = ? AND tenant_name = ? AND username = ?`, cluster, tenant, user)
	return err
}

// ListAuthBreakers 查询已记录的认证熔断条目，可按仅活跃冷却过滤。
func (s *Store) ListAuthBreakers(activeOnly bool) ([]protocol.AuthCircuitBreakerItem, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.Query(`
		SELECT cluster_name, tenant_name, username, fail_count, threshold, last_error, cooldown_until, updated_at
		FROM auth_circuit_breakers
		ORDER BY updated_at DESC, cluster_name, tenant_name, username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	var out []protocol.AuthCircuitBreakerItem
	for rows.Next() {
		var item protocol.AuthCircuitBreakerItem
		if err := rows.Scan(&item.ClusterName, &item.TenantName, &item.Username, &item.FailCount, &item.Threshold, &item.LastError, &item.CooldownUntil, &item.UpdatedAt); err != nil {
			return nil, err
		}
		if cu, ok := parseBreakerTime(item.CooldownUntil); ok && cu.After(now) {
			item.IsActive = true
		}
		if activeOnly && !item.IsActive {
			continue
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// UnlockAuthBreakers 手动解除全部或指定范围的认证熔断冷却记录。
func (s *Store) UnlockAuthBreakers(cluster, tenant, user string, unlockAll bool) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("store 未初始化")
	}
	if unlockAll {
		res, err := s.db.Exec(`DELETE FROM auth_circuit_breakers`)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
	var conds []string
	var args []any
	if strings.TrimSpace(cluster) != "" {
		conds = append(conds, "cluster_name = ?")
		args = append(args, strings.TrimSpace(cluster))
	}
	if strings.TrimSpace(tenant) != "" {
		conds = append(conds, "tenant_name = ?")
		args = append(args, strings.TrimSpace(tenant))
	}
	if strings.TrimSpace(user) != "" {
		conds = append(conds, "username = ?")
		args = append(args, strings.TrimSpace(user))
	}
	if len(conds) == 0 {
		return 0, errors.New("请指定解锁目标（cluster/tenant/user）或使用 --all")
	}
	query := `DELETE FROM auth_circuit_breakers WHERE ` + strings.Join(conds, " AND ")
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

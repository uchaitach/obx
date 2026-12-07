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

type TransferTaskRecord struct {
	ID            string
	TaskType      string // dump | load
	OSUID         uint32
	OSUser        string
	TenantID      int64
	AccountID     int64
	ClusterName   string
	TenantName    string
	AccountUser   string
	ToolVersion   string
	ParamsSummary string
	OutputOrInput string
	Status        string // running | success | failed | canceled
	LogPath       string
	StartedAt     time.Time
	FinishedAt    *time.Time
}

func (s *Store) CreateTransferTask(rec TransferTaskRecord) error {
	var accID any
	if rec.AccountID > 0 {
		accID = rec.AccountID
	}
	res, err := s.db.Exec(`
		INSERT INTO transfer_tasks (
			id, task_type, os_uid, os_user, tenant_id, account_id,
			tool_version, params_summary, output_or_input, status, log_path, started_at
		)
		SELECT ?, ?, ?, ?, t.id, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP
		FROM tenants t WHERE t.id = ? AND t.status != 'missing' AND (? = '' OR t.tenant_name = ?)
	`, rec.ID, rec.TaskType, rec.OSUID, rec.OSUser, accID, rec.ToolVersion, rec.ParamsSummary,
		rec.OutputOrInput, rec.Status, rec.LogPath, rec.TenantID, rec.TenantName, rec.TenantName)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrTenantReconcileStale
	}
	return err
}

func (s *Store) UpdateTransferTaskStatus(id, status, paramsSummary string) error {
	finished := status == "success" || status == "failed" || status == "canceled"
	if finished {
		if paramsSummary != "" {
			_, err := s.db.Exec(`
				UPDATE transfer_tasks
				SET status = ?, params_summary = ?, finished_at = CURRENT_TIMESTAMP
				WHERE id = ?
			`, status, paramsSummary, id)
			return err
		}
		_, err := s.db.Exec(`
			UPDATE transfer_tasks
			SET status = ?, finished_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, status, id)
		return err
	}
	if paramsSummary != "" {
		_, err := s.db.Exec(`UPDATE transfer_tasks SET status = ?, params_summary = ? WHERE id = ?`, status, paramsSummary, id)
		return err
	}
	_, err := s.db.Exec(`UPDATE transfer_tasks SET status = ? WHERE id = ?`, status, id)
	return err
}

func (s *Store) GetTransferTask(id string) (*TransferTaskRecord, error) {
	var r TransferTaskRecord
	var accID sql.NullInt64
	var accUser sql.NullString
	var fin sql.NullTime
	err := s.db.QueryRow(`
		SELECT tt.id, tt.task_type, tt.os_uid, tt.os_user, tt.tenant_id, tt.account_id,
		       c.cluster_name, t.tenant_name, ta.username,
		       tt.tool_version, tt.params_summary, tt.output_or_input, tt.status, tt.log_path,
		       tt.started_at, tt.finished_at
		FROM transfer_tasks tt
		JOIN tenants t ON tt.tenant_id = t.id
		JOIN clusters c ON t.cluster_id = c.id
		LEFT JOIN tenant_accounts ta ON tt.account_id = ta.id
		WHERE tt.id = ?
	`, id).Scan(
		&r.ID, &r.TaskType, &r.OSUID, &r.OSUser, &r.TenantID, &accID,
		&r.ClusterName, &r.TenantName, &accUser,
		&r.ToolVersion, &r.ParamsSummary, &r.OutputOrInput, &r.Status, &r.LogPath,
		&r.StartedAt, &fin,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if accID.Valid {
		r.AccountID = accID.Int64
	}
	if accUser.Valid {
		r.AccountUser = accUser.String
	}
	if fin.Valid {
		t := fin.Time
		r.FinishedAt = &t
	}
	return &r, nil
}

func (s *Store) ListExpiredTransferTasks(cutoff time.Time) ([]TransferTaskRecord, error) {
	rows, err := s.db.Query(`
		SELECT tt.id, tt.task_type, tt.os_uid, tt.os_user, tt.tenant_id, tt.account_id,
		       c.cluster_name, t.tenant_name, ta.username,
		       tt.tool_version, tt.params_summary, tt.output_or_input, tt.status, tt.log_path,
		       tt.started_at, tt.finished_at
		FROM transfer_tasks tt
		JOIN tenants t ON tt.tenant_id = t.id
		JOIN clusters c ON t.cluster_id = c.id
		LEFT JOIN tenant_accounts ta ON tt.account_id = ta.id
		WHERE tt.status IN ('success', 'failed', 'canceled')
		  AND COALESCE(tt.finished_at, tt.started_at) < ?
	`, cutoff.UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TransferTaskRecord
	for rows.Next() {
		var r TransferTaskRecord
		var accID sql.NullInt64
		var accUser sql.NullString
		var fin sql.NullTime
		if err := rows.Scan(
			&r.ID, &r.TaskType, &r.OSUID, &r.OSUser, &r.TenantID, &accID,
			&r.ClusterName, &r.TenantName, &accUser,
			&r.ToolVersion, &r.ParamsSummary, &r.OutputOrInput, &r.Status, &r.LogPath,
			&r.StartedAt, &fin,
		); err != nil {
			return nil, err
		}
		if accID.Valid {
			r.AccountID = accID.Int64
		}
		if accUser.Valid {
			r.AccountUser = accUser.String
		}
		if fin.Valid {
			t := fin.Time
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListTransferTasks(osUID uint32, isAdmin bool, status string, limit int) ([]TransferTaskRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `
		SELECT tt.id, tt.task_type, tt.os_uid, tt.os_user, tt.tenant_id, tt.account_id,
		       c.cluster_name, t.tenant_name, ta.username,
		       tt.tool_version, tt.params_summary, tt.output_or_input, tt.status, tt.log_path,
		       tt.started_at, tt.finished_at
		FROM transfer_tasks tt
		JOIN tenants t ON tt.tenant_id = t.id
		JOIN clusters c ON t.cluster_id = c.id
		LEFT JOIN tenant_accounts ta ON tt.account_id = ta.id
		WHERE 1=1
	`
	var args []any
	if !isAdmin {
		q += ` AND tt.os_uid = ?`
		args = append(args, osUID)
	}
	if status != "" {
		q += ` AND tt.status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY tt.started_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TransferTaskRecord
	for rows.Next() {
		var r TransferTaskRecord
		var accID sql.NullInt64
		var accUser sql.NullString
		var fin sql.NullTime
		if err := rows.Scan(
			&r.ID, &r.TaskType, &r.OSUID, &r.OSUser, &r.TenantID, &accID,
			&r.ClusterName, &r.TenantName, &accUser,
			&r.ToolVersion, &r.ParamsSummary, &r.OutputOrInput, &r.Status, &r.LogPath,
			&r.StartedAt, &fin,
		); err != nil {
			return nil, err
		}
		if accID.Valid {
			r.AccountID = accID.Int64
		}
		if accUser.Valid {
			r.AccountUser = accUser.String
		}
		if fin.Valid {
			t := fin.Time
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ResolveToolVersion implements 3-tier routing:
// 1. explicitTag (admin override)
// 2. clusterBoundTag (cluster strong binding)
// 3. obVersion range match (e.g. "4.x", "2.x,3.x", "*")
// 4. default enabled tool of the given kind
func (s *Store) ResolveToolVersion(toolKind, explicitTag, clusterBoundTag, obVersion string) (*protocol.ToolVersionInfo, error) {
	all, err := s.ListToolVersions()
	if err != nil {
		return nil, err
	}
	var cands []protocol.ToolVersionInfo
	for _, tv := range all {
		if !tv.Enabled {
			continue
		}
		if tv.ToolKind == toolKind || ((toolKind == "obdumper" || toolKind == "obloader") && tv.ToolKind == "ob-loader-dumper") {
			cands = append(cands, tv)
		}
	}
	if len(cands) == 0 {
		return nil, fmt.Errorf("未注册可用的 %s 工具版本（请先通过 obx tool register 登记）", toolKind)
	}

	// Tier 1: explicit override
	if strings.TrimSpace(explicitTag) != "" {
		for i := range cands {
			if cands[i].VersionTag == strings.TrimSpace(explicitTag) {
				return &cands[i], nil
			}
		}
		return nil, fmt.Errorf("指定的 %s 版本标签 %q 未注册", toolKind, explicitTag)
	}

	// Tier 2: cluster bound version
	if strings.TrimSpace(clusterBoundTag) != "" {
		for i := range cands {
			if cands[i].VersionTag == strings.TrimSpace(clusterBoundTag) {
				return &cands[i], nil
			}
		}
		return nil, fmt.Errorf("集群绑定的 %s 版本标签 %q 未注册", toolKind, clusterBoundTag)
	}

	// Tier 3: OB version range match (specific range takes precedence over "*")
	var wildcardMatch *protocol.ToolVersionInfo
	for i := range cands {
		rng := strings.TrimSpace(cands[i].OBVersionRange)
		if rng == "" || rng == "*" {
			if wildcardMatch == nil || cands[i].IsDefault {
				tv := cands[i]
				wildcardMatch = &tv
			}
			continue
		}
		if matchOBRange(obVersion, rng) {
			return &cands[i], nil
		}
	}

	// Tier 4: default tool
	for i := range cands {
		if cands[i].IsDefault {
			return &cands[i], nil
		}
	}
	if wildcardMatch != nil {
		return wildcardMatch, nil
	}
	return &cands[0], nil
}

func matchOBRange(obVersion, rangeExpr string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(obVersion), "v")
	if v == "" {
		return false
	}
	maj := strings.Split(v, ".")[0]
	for _, part := range strings.Split(rangeExpr, ",") {
		p := strings.TrimSpace(strings.TrimPrefix(part, "v"))
		if p == "*" {
			return true
		}
		if strings.HasSuffix(p, ".x") || strings.HasSuffix(p, ".*") {
			prefix := strings.TrimSuffix(strings.TrimSuffix(p, ".x"), ".*")
			if strings.HasPrefix(v, prefix+".") || maj == prefix {
				return true
			}
		} else if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

const metaKeyTransferPolicy = "transfer_policy_override"

// GetTransferPolicyOverride 读取 SQLite 中持久化的导数与磁盘策略覆写项（若未配置则返回 nil）。
func (s *Store) GetTransferPolicyOverride() (*protocol.TransferPolicyUpdateReq, string, error) {
	if s == nil || s.db == nil {
		return nil, "", nil
	}
	var raw, updatedAt string
	err := s.db.QueryRow(`SELECT v, COALESCE(updated_at, '') FROM meta_kv WHERE k = ?`, metaKeyTransferPolicy).Scan(&raw, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var ov protocol.TransferPolicyUpdateReq
	if err := json.Unmarshal([]byte(raw), &ov); err != nil {
		return nil, "", fmt.Errorf("解析导数策略配置失败: %w", err)
	}
	return &ov, updatedAt, nil
}

// SaveTransferPolicyOverride 合并非 nil 字段并持久化导数与磁盘策略覆写项到 SQLite。
func (s *Store) SaveTransferPolicyOverride(patch protocol.TransferPolicyUpdateReq) error {
	if s == nil || s.db == nil {
		return errors.New("store 未初始化")
	}
	cur, _, err := s.GetTransferPolicyOverride()
	if err != nil {
		return err
	}
	if cur == nil {
		cur = &protocol.TransferPolicyUpdateReq{}
	}
	if patch.DefaultExportDir != nil {
		v := strings.TrimSpace(*patch.DefaultExportDir)
		cur.DefaultExportDir = &v
	}
	if patch.EnforceExportDirNonAdmin != nil {
		v := *patch.EnforceExportDirNonAdmin
		cur.EnforceExportDirNonAdmin = &v
	}
	if patch.MinFreeDiskMB != nil {
		v := *patch.MinFreeDiskMB
		cur.MinFreeDiskMB = &v
	}
	if patch.MaxDiskUsagePercent != nil {
		v := *patch.MaxDiskUsagePercent
		cur.MaxDiskUsagePercent = &v
	}
	if patch.ViewerMaxThread != nil {
		v := *patch.ViewerMaxThread
		cur.ViewerMaxThread = &v
	}
	if patch.OperatorMaxThread != nil {
		v := *patch.OperatorMaxThread
		cur.OperatorMaxThread = &v
	}
	if patch.AdminMaxThread != nil {
		v := *patch.AdminMaxThread
		cur.AdminMaxThread = &v
	}
	if patch.ViewerMaxMem != nil {
		v := strings.TrimSpace(*patch.ViewerMaxMem)
		cur.ViewerMaxMem = &v
	}
	if patch.OperatorMaxMem != nil {
		v := strings.TrimSpace(*patch.OperatorMaxMem)
		cur.OperatorMaxMem = &v
	}
	if patch.AdminMaxMem != nil {
		v := strings.TrimSpace(*patch.AdminMaxMem)
		cur.AdminMaxMem = &v
	}
	if patch.ViewerMaxFileSize != nil {
		v := strings.TrimSpace(*patch.ViewerMaxFileSize)
		cur.ViewerMaxFileSize = &v
	}
	if patch.OperatorMaxFileSize != nil {
		v := strings.TrimSpace(*patch.OperatorMaxFileSize)
		cur.OperatorMaxFileSize = &v
	}
	if patch.AdminMaxFileSize != nil {
		v := strings.TrimSpace(*patch.AdminMaxFileSize)
		cur.AdminMaxFileSize = &v
	}
	if patch.QuickExportMaxRows != nil {
		v := *patch.QuickExportMaxRows
		cur.QuickExportMaxRows = &v
	}
	if patch.TaskRetentionDays != nil {
		v := *patch.TaskRetentionDays
		cur.TaskRetentionDays = &v
	}
	data, err := json.Marshal(cur)
	if err != nil {
		return fmt.Errorf("序列化导数策略失败: %w", err)
	}
	return s.SetMeta(metaKeyTransferPolicy, string(data))
}

// ResetTransferPolicyOverride 清空在线覆写策略，使全部参数恢复为内置默认值。
func (s *Store) ResetTransferPolicyOverride() error {
	if s == nil || s.db == nil {
		return errors.New("store 未初始化")
	}
	_, err := s.db.Exec(`DELETE FROM meta_kv WHERE k = ?`, metaKeyTransferPolicy)
	return err
}

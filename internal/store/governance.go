package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"obtool/internal/ob"
	"obtool/internal/protocol"
)

const metaKeyGovernanceSeedV1 = "seed_governance_rules_v1"

// seedGovernanceDefaults inserts built-in filter and role-classification rules strictly once per database lifecycle.
func (s *Store) seedGovernanceDefaults() error {
	if val, ok, err := s.GetMeta(metaKeyGovernanceSeedV1); err != nil {
		return err
	} else if ok && val != "" {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, fr := range ob.DefaultFilterRules() {
		if _, err := tx.Exec(`
			INSERT INTO global_filter_rules (rule_kind, compat_mode, pattern, enabled, is_builtin, remark)
			VALUES (?, ?, ?, 1, 1, ?)
			ON CONFLICT(rule_kind, compat_mode, pattern) DO NOTHING
		`, fr.RuleKind, fr.CompatMode, strings.ToLower(strings.TrimSpace(fr.Pattern)), fr.Remark); err != nil {
			return fmt.Errorf("seed global_filter_rules %q: %w", fr.Pattern, err)
		}
	}
	for _, rr := range ob.DefaultRoleRules() {
		if _, err := tx.Exec(`
			INSERT INTO account_role_rules (role_type, pattern, priority, enabled, is_builtin, remark)
			VALUES (?, ?, ?, 1, 1, ?)
			ON CONFLICT(role_type, pattern) DO NOTHING
		`, rr.RoleType, strings.ToLower(strings.TrimSpace(rr.Pattern)), rr.Priority, rr.Remark); err != nil {
			return fmt.Errorf("seed account_role_rules %q: %w", rr.Pattern, err)
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO meta_kv (k, v, updated_at) VALUES (?, 'done', CURRENT_TIMESTAMP)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = CURRENT_TIMESTAMP
	`, metaKeyGovernanceSeedV1); err != nil {
		return fmt.Errorf("mark governance seed done: %w", err)
	}
	return tx.Commit()
}

// LoadGovernancePolicy loads active global filter rules and role classification rules from SQLite.
func (s *Store) LoadGovernancePolicy() ob.GovernancePolicy {
	var policy ob.GovernancePolicy

	fRows, err := s.db.Query(`
		SELECT rule_kind, compat_mode, pattern, enabled, remark
		FROM global_filter_rules
		WHERE enabled = 1
		ORDER BY is_builtin DESC, id ASC
	`)
	if err != nil {
		return ob.DefaultGovernancePolicy()
	}
	defer fRows.Close()
	for fRows.Next() {
		var r ob.FilterRule
		var en int
		if err := fRows.Scan(&r.RuleKind, &r.CompatMode, &r.Pattern, &en, &r.Remark); err == nil {
			r.Enabled = en != 0
			policy.Filters = append(policy.Filters, r)
		}
	}

	rRows, err := s.db.Query(`
		SELECT role_type, pattern, priority, enabled, remark
		FROM account_role_rules
		WHERE enabled = 1
		ORDER BY priority ASC, id ASC
	`)
	if err != nil {
		return ob.DefaultGovernancePolicy()
	}
	defer rRows.Close()
	for rRows.Next() {
		var r ob.RoleRule
		var en int
		if err := rRows.Scan(&r.RoleType, &r.Pattern, &r.Priority, &en, &r.Remark); err == nil {
			r.Enabled = en != 0
			policy.RoleRules = append(policy.RoleRules, r)
		}
	}
	return policy
}

func normalizeFilterReq(req protocol.UpsertFilterRuleReq) (kind, mode, pattern, remark string, err error) {
	kind = strings.ToLower(strings.TrimSpace(req.RuleKind))
	if kind != "system_user" && kind != "system_db" {
		return "", "", "", "", fmt.Errorf("invalid rule_kind %q: must be system_user or system_db", req.RuleKind)
	}
	mode = strings.ToLower(strings.TrimSpace(req.CompatMode))
	if mode == "" {
		mode = "all"
	}
	if mode != "all" && mode != "mysql" && mode != "oracle" {
		return "", "", "", "", fmt.Errorf("invalid compat_mode %q: must be all, mysql, or oracle", req.CompatMode)
	}
	pattern = strings.ToLower(strings.TrimSpace(req.Pattern))
	if pattern == "" {
		return "", "", "", "", fmt.Errorf("pattern is required")
	}
	remark = strings.TrimSpace(req.Remark)
	return kind, mode, pattern, remark, nil
}

func (s *Store) ListGlobalFilterRules(ruleKind string) ([]protocol.GlobalFilterRuleInfo, error) {
	q := `SELECT id, rule_kind, compat_mode, pattern, enabled, is_builtin, remark, updated_at FROM global_filter_rules`
	var args []any
	if k := strings.ToLower(strings.TrimSpace(ruleKind)); k != "" {
		q += ` WHERE rule_kind = ?`
		args = append(args, k)
	}
	q += ` ORDER BY rule_kind, enabled DESC, compat_mode, is_builtin DESC, id ASC`

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.GlobalFilterRuleInfo
	for rows.Next() {
		var item protocol.GlobalFilterRuleInfo
		var en, bi int
		if err := rows.Scan(&item.ID, &item.RuleKind, &item.CompatMode, &item.Pattern, &en, &bi, &item.Remark, &item.UpdatedAt); err != nil {
			return nil, err
		}
		item.Enabled = en != 0
		item.IsBuiltin = bi != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) UpsertGlobalFilterRule(req protocol.UpsertFilterRuleReq) (protocol.GlobalFilterRuleInfo, error) {
	kind, mode, pattern, remark, err := normalizeFilterReq(req)
	if err != nil {
		return protocol.GlobalFilterRuleInfo{}, err
	}
	_, err = s.db.Exec(`
		INSERT INTO global_filter_rules (rule_kind, compat_mode, pattern, enabled, is_builtin, remark)
		VALUES (?, ?, ?, 1, 0, ?)
		ON CONFLICT(rule_kind, compat_mode, pattern) DO UPDATE SET
			enabled = 1,
			remark = CASE WHEN excluded.remark != '' THEN excluded.remark ELSE global_filter_rules.remark END,
			updated_at = CURRENT_TIMESTAMP
	`, kind, mode, pattern, remark)
	if err != nil {
		return protocol.GlobalFilterRuleInfo{}, err
	}
	var out protocol.GlobalFilterRuleInfo
	var en, bi int
	err = s.db.QueryRow(`
		SELECT id, rule_kind, compat_mode, pattern, enabled, is_builtin, remark, updated_at
		FROM global_filter_rules
		WHERE rule_kind = ? AND compat_mode = ? AND pattern = ?
	`, kind, mode, pattern).Scan(&out.ID, &out.RuleKind, &out.CompatMode, &out.Pattern, &en, &bi, &out.Remark, &out.UpdatedAt)
	if err != nil {
		return protocol.GlobalFilterRuleInfo{}, err
	}
	out.Enabled = en != 0
	out.IsBuiltin = bi != 0
	return out, nil
}

func (s *Store) SetGlobalFilterRuleEnabled(id int64, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	res, err := s.db.Exec(`UPDATE global_filter_rules SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, en, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("filter rule %d %w", id, ErrNotFound)
	}
	return nil
}

func (s *Store) DeleteGlobalFilterRule(id int64) error {
	var isBuiltin int
	err := s.db.QueryRow(`SELECT is_builtin FROM global_filter_rules WHERE id = ?`, id).Scan(&isBuiltin)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("filter rule %d %w", id, ErrNotFound)
	}
	if err != nil {
		return err
	}
	if isBuiltin != 0 {
		return fmt.Errorf("builtin filter rule #%d cannot be deleted; disable it instead", id)
	}
	_, err = s.db.Exec(`DELETE FROM global_filter_rules WHERE id = ? AND is_builtin = 0`, id)
	return err
}

func (s *Store) ResetGlobalFilterRules() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`UPDATE global_filter_rules SET enabled = 1, updated_at = CURRENT_TIMESTAMP WHERE is_builtin = 1`); err != nil {
		return err
	}
	for _, fr := range ob.DefaultFilterRules() {
		if _, err := tx.Exec(`
			INSERT INTO global_filter_rules (rule_kind, compat_mode, pattern, enabled, is_builtin, remark)
			VALUES (?, ?, ?, 1, 1, ?)
			ON CONFLICT(rule_kind, compat_mode, pattern) DO UPDATE SET
				enabled = 1,
				is_builtin = 1,
				updated_at = CURRENT_TIMESTAMP
		`, fr.RuleKind, fr.CompatMode, strings.ToLower(strings.TrimSpace(fr.Pattern)), fr.Remark); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func normalizeRoleRuleReq(req protocol.UpsertRoleRuleReq) (roleType, pattern string, priority int, remark string, err error) {
	roleType = strings.ToLower(strings.TrimSpace(req.RoleType))
	switch roleType {
	case "sync", "monitor", "archive", "readonly", "biz":
	default:
		return "", "", 0, "", fmt.Errorf("invalid role_type %q: must be sync, monitor, archive, readonly, or biz", req.RoleType)
	}
	pattern = strings.ToLower(strings.TrimSpace(req.Pattern))
	if pattern == "" {
		return "", "", 0, "", fmt.Errorf("pattern is required")
	}
	priority = req.Priority
	if priority <= 0 {
		priority = 50
	}
	remark = strings.TrimSpace(req.Remark)
	return roleType, pattern, priority, remark, nil
}

func (s *Store) ListAccountRoleRules() ([]protocol.AccountRoleRuleInfo, error) {
	rows, err := s.db.Query(`
		SELECT id, role_type, pattern, priority, enabled, is_builtin, remark, updated_at
		FROM account_role_rules
		ORDER BY enabled DESC, priority ASC, is_builtin DESC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.AccountRoleRuleInfo
	for rows.Next() {
		var item protocol.AccountRoleRuleInfo
		var en, bi int
		if err := rows.Scan(&item.ID, &item.RoleType, &item.Pattern, &item.Priority, &en, &bi, &item.Remark, &item.UpdatedAt); err != nil {
			return nil, err
		}
		item.Enabled = en != 0
		item.IsBuiltin = bi != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) UpsertAccountRoleRule(req protocol.UpsertRoleRuleReq) (protocol.AccountRoleRuleInfo, error) {
	roleType, pattern, priority, remark, err := normalizeRoleRuleReq(req)
	if err != nil {
		return protocol.AccountRoleRuleInfo{}, err
	}
	_, err = s.db.Exec(`
		INSERT INTO account_role_rules (role_type, pattern, priority, enabled, is_builtin, remark)
		VALUES (?, ?, ?, 1, 0, ?)
		ON CONFLICT(role_type, pattern) DO UPDATE SET
			priority = excluded.priority,
			enabled = 1,
			remark = CASE WHEN excluded.remark != '' THEN excluded.remark ELSE account_role_rules.remark END,
			updated_at = CURRENT_TIMESTAMP
	`, roleType, pattern, priority, remark)
	if err != nil {
		return protocol.AccountRoleRuleInfo{}, err
	}
	var out protocol.AccountRoleRuleInfo
	var en, bi int
	err = s.db.QueryRow(`
		SELECT id, role_type, pattern, priority, enabled, is_builtin, remark, updated_at
		FROM account_role_rules
		WHERE role_type = ? AND pattern = ?
	`, roleType, pattern).Scan(&out.ID, &out.RoleType, &out.Pattern, &out.Priority, &en, &bi, &out.Remark, &out.UpdatedAt)
	if err != nil {
		return protocol.AccountRoleRuleInfo{}, err
	}
	out.Enabled = en != 0
	out.IsBuiltin = bi != 0
	return out, nil
}

func (s *Store) SetAccountRoleRuleEnabled(id int64, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	res, err := s.db.Exec(`UPDATE account_role_rules SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, en, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("role rule %d %w", id, ErrNotFound)
	}
	return nil
}

func (s *Store) DeleteAccountRoleRule(id int64) error {
	var isBuiltin int
	err := s.db.QueryRow(`SELECT is_builtin FROM account_role_rules WHERE id = ?`, id).Scan(&isBuiltin)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("role rule %d %w", id, ErrNotFound)
	}
	if err != nil {
		return err
	}
	if isBuiltin != 0 {
		return fmt.Errorf("builtin role rule #%d cannot be deleted; disable it instead", id)
	}
	_, err = s.db.Exec(`DELETE FROM account_role_rules WHERE id = ? AND is_builtin = 0`, id)
	return err
}

func (s *Store) ResetAccountRoleRules() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`UPDATE account_role_rules SET enabled = 1, updated_at = CURRENT_TIMESTAMP WHERE is_builtin = 1`); err != nil {
		return err
	}
	for _, rr := range ob.DefaultRoleRules() {
		if _, err := tx.Exec(`
			INSERT INTO account_role_rules (role_type, pattern, priority, enabled, is_builtin, remark)
			VALUES (?, ?, ?, 1, 1, ?)
			ON CONFLICT(role_type, pattern) DO UPDATE SET
				priority = excluded.priority,
				enabled = 1,
				is_builtin = 1,
				updated_at = CURRENT_TIMESTAMP
		`, rr.RoleType, strings.ToLower(strings.TrimSpace(rr.Pattern)), rr.Priority, rr.Remark); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteUnmanagedTenantAccount removes an unmanaged account row during governed reconciliation.
func (s *Store) DeleteUnmanagedTenantAccount(accountID int64) error {
	res, err := s.db.Exec(`DELETE FROM tenant_accounts WHERE id = ? AND credential_status = 'unmanaged'`, accountID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("unmanaged account %d %w", accountID, ErrNotFound)
	}
	return nil
}

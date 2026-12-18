package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"obtool/internal/protocol"
)

// InspectBuiltinOverride persists admin-configured enabled state and allowed roles for a builtin scenario.
type InspectBuiltinOverride struct {
	ScenarioKey  string
	Enabled      bool
	AllowedRoles []string
	UpdatedAt    string
}

// InspectCustomScenarioRecord persists an admin-defined read-only SQL inspect scenario.
type InspectCustomScenarioRecord struct {
	Key            string
	Name           string
	Scope          string
	Category       string
	Description    string
	Channel        string
	Consistency    string
	TimeoutSeconds int
	MaxRows        int
	AllowedRoles   []string
	Enabled        bool
	Params         []protocol.InspectParamSpec
	Variants       []protocol.InspectSQLVariant
	CreatedAt      string
	UpdatedAt      string
}

// ListInspectBuiltinOverrides returns all builtin scenario policy overrides keyed by scenario_key.
func (s *Store) ListInspectBuiltinOverrides() (map[string]InspectBuiltinOverride, error) {
	rows, err := s.db.Query(`SELECT scenario_key, enabled, allowed_roles_json, COALESCE(updated_at, '') FROM inspect_builtin_overrides`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]InspectBuiltinOverride)
	for rows.Next() {
		var rec InspectBuiltinOverride
		var enabledInt int
		var rolesJSON string
		if err := rows.Scan(&rec.ScenarioKey, &enabledInt, &rolesJSON, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		rec.Enabled = enabledInt != 0
		if err := json.Unmarshal([]byte(rolesJSON), &rec.AllowedRoles); err != nil {
			rec.AllowedRoles = nil
		}
		out[rec.ScenarioKey] = rec
	}
	return out, rows.Err()
}

// UpsertInspectBuiltinOverride saves admin visibility and enabled overrides for a builtin scenario.
func (s *Store) UpsertInspectBuiltinOverride(key string, enabled bool, allowedRoles []string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return fmt.Errorf("scenario_key is required")
	}
	rolesBytes, err := json.Marshal(allowedRoles)
	if err != nil {
		return err
	}
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	_, err = s.db.Exec(`
		INSERT INTO inspect_builtin_overrides(scenario_key, enabled, allowed_roles_json, updated_at)
		VALUES(?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(scenario_key) DO UPDATE SET
			enabled = excluded.enabled,
			allowed_roles_json = excluded.allowed_roles_json,
			updated_at = CURRENT_TIMESTAMP
	`, key, enabledInt, string(rolesBytes))
	return err
}

// ListInspectCustomScenarios returns all custom scenarios ordered by scope, category, and key.
func (s *Store) ListInspectCustomScenarios() ([]InspectCustomScenarioRecord, error) {
	rows, err := s.db.Query(`
		SELECT scenario_key, name, scope, category, description, channel, consistency,
		       timeout_seconds, max_rows, allowed_roles_json, enabled, params_json, variants_json,
		       COALESCE(created_at, ''), COALESCE(updated_at, '')
		FROM inspect_custom_scenarios
		ORDER BY scope ASC, category ASC, scenario_key ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []InspectCustomScenarioRecord
	for rows.Next() {
		rec, err := scanCustomScenario(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetInspectCustomScenario returns one custom scenario by key, or nil if not found.
func (s *Store) GetInspectCustomScenario(key string) (*InspectCustomScenarioRecord, error) {
	row := s.db.QueryRow(`
		SELECT scenario_key, name, scope, category, description, channel, consistency,
		       timeout_seconds, max_rows, allowed_roles_json, enabled, params_json, variants_json,
		       COALESCE(created_at, ''), COALESCE(updated_at, '')
		FROM inspect_custom_scenarios
		WHERE scenario_key = ?
	`, strings.TrimSpace(key))
	rec, err := scanCustomScenario(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

type inspectRowScanner interface {
	Scan(dest ...any) error
}

func scanCustomScenario(sc inspectRowScanner) (InspectCustomScenarioRecord, error) {
	var rec InspectCustomScenarioRecord
	var rolesJSON, paramsJSON, variantsJSON string
	var enabledInt int
	if err := sc.Scan(
		&rec.Key, &rec.Name, &rec.Scope, &rec.Category, &rec.Description, &rec.Channel, &rec.Consistency,
		&rec.TimeoutSeconds, &rec.MaxRows, &rolesJSON, &enabledInt, &paramsJSON, &variantsJSON,
		&rec.CreatedAt, &rec.UpdatedAt,
	); err != nil {
		return rec, err
	}
	rec.Enabled = enabledInt != 0
	_ = json.Unmarshal([]byte(rolesJSON), &rec.AllowedRoles)
	_ = json.Unmarshal([]byte(paramsJSON), &rec.Params)
	_ = json.Unmarshal([]byte(variantsJSON), &rec.Variants)
	return rec, nil
}

// UpsertInspectCustomScenario inserts or updates a custom inspect scenario.
func (s *Store) UpsertInspectCustomScenario(rec InspectCustomScenarioRecord) (*InspectCustomScenarioRecord, error) {
	rec.Key = strings.TrimSpace(rec.Key)
	if rec.Key == "" {
		return nil, fmt.Errorf("scenario_key is required")
	}
	rolesBytes, err := json.Marshal(rec.AllowedRoles)
	if err != nil {
		return nil, err
	}
	paramsBytes, err := json.Marshal(rec.Params)
	if err != nil {
		return nil, err
	}
	variantsBytes, err := json.Marshal(rec.Variants)
	if err != nil {
		return nil, err
	}
	enabledInt := 0
	if rec.Enabled {
		enabledInt = 1
	}
	_, err = s.db.Exec(`
		INSERT INTO inspect_custom_scenarios(
			scenario_key, name, scope, category, description, channel, consistency,
			timeout_seconds, max_rows, allowed_roles_json, enabled, params_json, variants_json,
			created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		ON CONFLICT(scenario_key) DO UPDATE SET
			name = excluded.name,
			scope = excluded.scope,
			category = excluded.category,
			description = excluded.description,
			channel = excluded.channel,
			consistency = excluded.consistency,
			timeout_seconds = excluded.timeout_seconds,
			max_rows = excluded.max_rows,
			allowed_roles_json = excluded.allowed_roles_json,
			enabled = excluded.enabled,
			params_json = excluded.params_json,
			variants_json = excluded.variants_json,
			updated_at = CURRENT_TIMESTAMP
	`, rec.Key, rec.Name, rec.Scope, rec.Category, rec.Description, rec.Channel, rec.Consistency,
		rec.TimeoutSeconds, rec.MaxRows, string(rolesBytes), enabledInt, string(paramsBytes), string(variantsBytes))
	if err != nil {
		return nil, err
	}
	return s.GetInspectCustomScenario(rec.Key)
}

// UpdateInspectCustomPolicy updates only enabled and allowed_roles for an existing custom scenario.
func (s *Store) UpdateInspectCustomPolicy(key string, enabled bool, allowedRoles []string) error {
	rolesBytes, err := json.Marshal(allowedRoles)
	if err != nil {
		return err
	}
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	res, err := s.db.Exec(`
		UPDATE inspect_custom_scenarios
		SET enabled = ?, allowed_roles_json = ?, updated_at = CURRENT_TIMESTAMP
		WHERE scenario_key = ?
	`, enabledInt, string(rolesBytes), strings.TrimSpace(key))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteInspectCustomScenario removes a custom inspect scenario by key.
func (s *Store) DeleteInspectCustomScenario(key string) error {
	res, err := s.db.Exec(`DELETE FROM inspect_custom_scenarios WHERE scenario_key = ?`, strings.TrimSpace(key))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

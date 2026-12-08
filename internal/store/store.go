package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

const (
	MetaKeyRevealPassphraseHash             = "vault_reveal_passphrase_hash"
	MetaKeyVaultPolicyOverride              = "vault_guard_policy_override"
	MetaKeyConfigMigrationRuntimePoliciesV1 = "config_migration_runtime_policies_v1"
	metaKeyMigrationProvisionAbandonedV1    = "schema_migration_provision_jobs_abandoned_v1"
	metaKeyMigrationBaselineModelV2         = "schema_migration_baseline_model_v2"
	metaKeyMigrationOCPAdminCredsV1         = "schema_migration_ocp_admin_creds_v1"
	metaKeyMigrationProbePoolsV2            = "schema_migration_probe_pools_v2"
	metaKeyMigrationSecretPresetsRoleKeyV1  = "schema_migration_secret_presets_role_key_v1"
	metaKeyMigrationOracleSQLAuditV1        = "schema_migration_oracle_sql_audit_v1"
	metaKeySeedRoleTemplatesV1              = "seed_role_templates_v1"
	metaKeySeedBaselinesV1                  = "seed_baseline_profiles_v1"
)

type Store struct {
	db *sql.DB
}

func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir for sqlite: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", pragma, err)
		}
	}
	if _, err := db.Exec(schemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if err := migrateSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	_ = os.Chmod(dbPath, 0o600)
	s := &Store{db: db}
	if err := s.seedProvisionDefaults(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("seed provision defaults: %w", err)
	}
	if err := s.seedGovernanceDefaults(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("seed governance defaults: %w", err)
	}
	return s, nil
}

// migrateSchema performs idempotent in-place ALTER TABLE upgrades for existing SQLite databases.
func migrateSchema(db *sql.DB) error {
	cols, err := tableColumns(db, "clusters")
	if err != nil {
		return err
	}
	additions := []struct {
		col string
		ddl string
	}{
		{"sys_ro_user", `ALTER TABLE clusters ADD COLUMN sys_ro_user TEXT NOT NULL DEFAULT ''`},
		{"sys_ro_pwd_ciphertext", `ALTER TABLE clusters ADD COLUMN sys_ro_pwd_ciphertext BLOB`},
		{"sys_ro_pwd_nonce", `ALTER TABLE clusters ADD COLUMN sys_ro_pwd_nonce BLOB`},
	}
	for _, a := range additions {
		if !cols[a.col] {
			if _, err := db.Exec(a.ddl); err != nil {
				return fmt.Errorf("add column clusters.%s: %w", a.col, err)
			}
		}
	}
	tCols, err := tableColumns(db, "tenants")
	if err != nil {
		return err
	}
	if !tCols["workload_type"] {
		if _, err := db.Exec(`ALTER TABLE tenants ADD COLUMN workload_type TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add column tenants.workload_type: %w", err)
		}
	}
	if err := migrateTenantsReconcile(db); err != nil {
		return err
	}
	if err := migrateProvisionJobsAbandonedStage(db); err != nil {
		return err
	}
	if err := migrateBaselineModelV2(db); err != nil {
		return err
	}
	if err := migrateOCPAdminCredsV1(db); err != nil {
		return err
	}
	if err := migrateProbePoolsV2(db); err != nil {
		return err
	}
	if err := migrateSecretPresetsRoleKeyV1(db); err != nil {
		return err
	}
	return nil
}

// migrateSecretPresetsRoleKeyV1 为存量 secret_presets 一次性补齐 role_key 列，并仅在首次迁移时做智能回填。
func migrateSecretPresetsRoleKeyV1(db *sql.DB) error {
	var done string
	err := db.QueryRow(`SELECT v FROM meta_kv WHERE k = ?`, metaKeyMigrationSecretPresetsRoleKeyV1).Scan(&done)
	if err == nil && done != "" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check migration %s: %w", metaKeyMigrationSecretPresetsRoleKeyV1, err)
	}

	cols, err := tableColumns(db, "secret_presets")
	if err != nil {
		return err
	}
	if !cols["role_key"] {
		if _, err := db.Exec(`ALTER TABLE secret_presets ADD COLUMN role_key TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add column secret_presets.role_key: %w", err)
		}
	}

	// 先根据 role_templates 唯一绑定关系回填
	tplBindings := make(map[string]map[string]bool)
	rows, err := db.Query(`SELECT role_key, password_preset FROM role_templates WHERE password_preset != ''`)
	if err == nil {
		for rows.Next() {
			var rk, pname string
			if scanErr := rows.Scan(&rk, &pname); scanErr == nil {
				normRK, normErr := NormalizePresetRoleKey(rk)
				if normErr == nil && normRK != "" {
					if tplBindings[pname] == nil {
						tplBindings[pname] = make(map[string]bool)
					}
					tplBindings[pname][normRK] = true
				}
			}
		}
		_ = rows.Close()
	}

	pRows, err := db.Query(`SELECT name, role_key FROM secret_presets`)
	if err != nil {
		return err
	}
	type presetToBackfill struct {
		name    string
		roleKey string
	}
	var updates []presetToBackfill
	for pRows.Next() {
		var name, rk string
		if scanErr := pRows.Scan(&name, &rk); scanErr == nil && strings.TrimSpace(rk) == "" {
			inferred := ""
			if boundRoles := tplBindings[name]; len(boundRoles) == 1 {
				for onlyRole := range boundRoles {
					inferred = onlyRole
				}
			}
			if inferred == "" {
				inferred = inferPresetRoleKeyFromName(name)
			}
			if inferred != "" {
				updates = append(updates, presetToBackfill{name: name, roleKey: inferred})
			}
		}
	}
	_ = pRows.Close()

	for _, u := range updates {
		if _, err := db.Exec(`UPDATE secret_presets SET role_key = ? WHERE name = ? AND role_key = ''`, u.roleKey, u.name); err != nil {
			return fmt.Errorf("backfill secret_presets.role_key for %s: %w", u.name, err)
		}
	}

	_, err = db.Exec(`
		INSERT INTO meta_kv (k, v, updated_at) VALUES (?, 'done', CURRENT_TIMESTAMP)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = CURRENT_TIMESTAMP
	`, metaKeyMigrationSecretPresetsRoleKeyV1)
	return err
}

func inferPresetRoleKeyFromName(name string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(low, "admin"):
		return "admin"
	case strings.HasPrefix(low, "readonly") || strings.HasPrefix(low, "ro_"):
		return "readonly"
	case strings.HasPrefix(low, "sync"):
		return "sync"
	case strings.HasPrefix(low, "monitor"):
		return "monitor"
	case strings.HasPrefix(low, "archive"):
		return "archive"
	default:
		return ""
	}
}

// migrateProbePoolsV2 为存量数据库一次性升级 probe_pools 约束，支持全部 5 类运维角色池。
func migrateProbePoolsV2(db *sql.DB) error {
	var done string
	err := db.QueryRow(`SELECT v FROM meta_kv WHERE k = ?`, metaKeyMigrationProbePoolsV2).Scan(&done)
	if err == nil && done != "" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check migration %s: %w", metaKeyMigrationProbePoolsV2, err)
	}

	var ddl string
	if err := db.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'probe_pools'`).Scan(&ddl); err != nil {
		return fmt.Errorf("inspect probe_pools schema: %w", err)
	}
	if !strings.Contains(ddl, "'sync'") {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()

		stmts := []string{
			`CREATE TABLE probe_pools_new (
				pool_type      TEXT PRIMARY KEY CHECK (pool_type IN ('admin', 'readonly', 'sync', 'monitor', 'archive')),
				item_count     INTEGER NOT NULL DEFAULT 0,
				pwd_ciphertext BLOB NOT NULL,
				pwd_nonce      BLOB NOT NULL,
				updated_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`INSERT INTO probe_pools_new (pool_type, item_count, pwd_ciphertext, pwd_nonce, updated_at)
			 SELECT pool_type, item_count, pwd_ciphertext, pwd_nonce, updated_at FROM probe_pools`,
			`DROP TABLE probe_pools`,
			`ALTER TABLE probe_pools_new RENAME TO probe_pools`,
		}
		for _, q := range stmts {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("migrate probe_pools schema: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}

	_, err = db.Exec(`
		INSERT INTO meta_kv (k, v, updated_at) VALUES (?, 'done', CURRENT_TIMESTAMP)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = CURRENT_TIMESTAMP
	`, metaKeyMigrationProbePoolsV2)
	return err
}

// migrateOCPAdminCredsV1 为存量数据库一次性向 ocp_sources 补齐独立管理凭证列。
func migrateOCPAdminCredsV1(db *sql.DB) error {
	var done string
	err := db.QueryRow(`SELECT v FROM meta_kv WHERE k = ?`, metaKeyMigrationOCPAdminCredsV1).Scan(&done)
	if err == nil && done != "" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check migration %s: %w", metaKeyMigrationOCPAdminCredsV1, err)
	}

	ocpCols, err := tableColumns(db, "ocp_sources")
	if err != nil {
		return err
	}
	additions := []struct {
		col string
		ddl string
	}{
		{"admin_auth_type", `ALTER TABLE ocp_sources ADD COLUMN admin_auth_type TEXT NOT NULL DEFAULT '' CHECK (admin_auth_type IN ('', 'ak_sk', 'basic'))`},
		{"admin_ak_or_user", `ALTER TABLE ocp_sources ADD COLUMN admin_ak_or_user TEXT NOT NULL DEFAULT ''`},
		{"admin_sk_ciphertext", `ALTER TABLE ocp_sources ADD COLUMN admin_sk_ciphertext BLOB`},
		{"admin_sk_nonce", `ALTER TABLE ocp_sources ADD COLUMN admin_sk_nonce BLOB`},
	}
	for _, a := range additions {
		if !ocpCols[a.col] {
			if _, err := db.Exec(a.ddl); err != nil {
				return fmt.Errorf("add column ocp_sources.%s: %w", a.col, err)
			}
		}
	}

	_, err = db.Exec(`
		INSERT INTO meta_kv (k, v, updated_at) VALUES (?, 'done', CURRENT_TIMESTAMP)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = CURRENT_TIMESTAMP
	`, metaKeyMigrationOCPAdminCredsV1)
	return err
}

// migrateProvisionJobsAbandonedStage 为存量数据库一次性升级 provision_jobs.stage 约束，支持 'abandoned' 终态。
func migrateProvisionJobsAbandonedStage(db *sql.DB) error {
	var done string
	err := db.QueryRow(`SELECT v FROM meta_kv WHERE k = ?`, metaKeyMigrationProvisionAbandonedV1).Scan(&done)
	if err == nil && done != "" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check migration %s: %w", metaKeyMigrationProvisionAbandonedV1, err)
	}

	var ddl string
	err = db.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'provision_jobs'`).Scan(&ddl)
	if err != nil {
		return fmt.Errorf("inspect provision_jobs schema: %w", err)
	}
	if !strings.Contains(ddl, "'abandoned'") {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()

		stmts := []string{
			`CREATE TABLE provision_jobs_new (
				id              TEXT PRIMARY KEY,
				os_uid          INTEGER NOT NULL,
				os_user         TEXT NOT NULL,
				cluster_name    TEXT NOT NULL,
				tenant_name     TEXT NOT NULL,
				system_alias    TEXT NOT NULL DEFAULT '',
				compat_mode     TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
				workload_type   TEXT NOT NULL CHECK (workload_type IN ('tp', 'ap')),
				ocp_task_id     INTEGER NOT NULL DEFAULT 0,
				stage           TEXT NOT NULL CHECK (stage IN ('ocp_creating', 'ocp_ready', 'initializing', 'completed', 'failed', 'abandoned')),
				plan_json       TEXT NOT NULL,
				steps_json      TEXT NOT NULL DEFAULT '[]',
				error_message   TEXT NOT NULL DEFAULT '',
				created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
				updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`INSERT INTO provision_jobs_new (
				id, os_uid, os_user, cluster_name, tenant_name, system_alias,
				compat_mode, workload_type, ocp_task_id, stage, plan_json, steps_json, error_message,
				created_at, updated_at
			) SELECT
				id, os_uid, os_user, cluster_name, tenant_name, system_alias,
				compat_mode, workload_type, ocp_task_id, stage, plan_json, steps_json, error_message,
				created_at, updated_at
			FROM provision_jobs`,
			`DROP TABLE provision_jobs`,
			`ALTER TABLE provision_jobs_new RENAME TO provision_jobs`,
		}
		for _, q := range stmts {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("migrate provision_jobs schema: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}

	_, err = db.Exec(`
		INSERT INTO meta_kv (k, v, updated_at) VALUES (?, 'done', CURRENT_TIMESTAMP)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = CURRENT_TIMESTAMP
	`, metaKeyMigrationProvisionAbandonedV1)
	return err
}

// migrateBaselineModelV2 将存量数据库的 baseline_profiles / provision_jobs / tenants 从旧 common/tp/ap
// 模型一次性迁移至版本化模型（集群与 <4.4 租户置空 workload_type，>=4.4 映射为 oltp/htap/olap）。
func migrateBaselineModelV2(db *sql.DB) error {
	var done string
	err := db.QueryRow(`SELECT v FROM meta_kv WHERE k = ?`, metaKeyMigrationBaselineModelV2).Scan(&done)
	if err == nil && done != "" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check migration %s: %w", metaKeyMigrationBaselineModelV2, err)
	}

	var bpDDL, pjDDL string
	if err := db.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'baseline_profiles'`).Scan(&bpDDL); err != nil {
		return fmt.Errorf("inspect baseline_profiles schema: %w", err)
	}
	if err := db.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'provision_jobs'`).Scan(&pjDDL); err != nil {
		return fmt.Errorf("inspect provision_jobs schema: %w", err)
	}

	needBP := strings.Contains(bpDDL, "'common'") || strings.Contains(bpDDL, "'tp'")
	needPJ := strings.Contains(pjDDL, "'tp'")

	if needBP || needPJ {
		// 关闭外键约束防止重建 baseline_profiles 时触发 baseline_items 的 ON DELETE CASCADE 级联清空。
		if _, err := db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			return fmt.Errorf("disable foreign_keys for migration: %w", err)
		}
		defer func() {
			_, _ = db.Exec(`PRAGMA foreign_keys = ON`)
		}()
	}

	type oldBP struct {
		id           int64
		name         string
		scope        string
		obVersion    string
		compatMode   string
		workloadType string
		ocpLoadType  string
		isDefault    int
		description  string
		updatedAt    string
	}
	var oldRows []oldBP
	if needBP {
		rows, err := db.Query(`
			SELECT id, name, scope, ob_version, compat_mode, workload_type, ocp_load_type, is_default, description, updated_at
			FROM baseline_profiles
		`)
		if err != nil {
			return fmt.Errorf("read legacy baseline_profiles: %w", err)
		}
		for rows.Next() {
			var r oldBP
			if err := rows.Scan(&r.id, &r.name, &r.scope, &r.obVersion, &r.compatMode, &r.workloadType, &r.ocpLoadType, &r.isDefault, &r.description, &r.updatedAt); err != nil {
				_ = rows.Close()
				return err
			}
			oldRows = append(oldRows, r)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if needBP {
		if _, err := tx.Exec(`
			CREATE TABLE baseline_profiles_new (
				id                INTEGER PRIMARY KEY AUTOINCREMENT,
				name              TEXT NOT NULL UNIQUE,
				scope             TEXT NOT NULL CHECK (scope IN ('cluster', 'tenant')),
				ob_version        TEXT NOT NULL,
				compat_mode       TEXT NOT NULL DEFAULT '' CHECK (compat_mode IN ('', 'mysql', 'oracle')),
				workload_type     TEXT NOT NULL DEFAULT '' CHECK (workload_type IN ('', 'oltp', 'htap', 'olap')),
				ocp_load_type     TEXT NOT NULL DEFAULT '',
				is_default        INTEGER NOT NULL DEFAULT 0,
				description       TEXT NOT NULL DEFAULT '',
				updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			)
		`); err != nil {
			return fmt.Errorf("create baseline_profiles_new: %w", err)
		}

		// 若同一 <4.4 (ob_version, compat_mode) 下同时存在无后缀基线与旧 -tp/-ap 基线，优先保留无后缀为默认。
		hasCanonical := make(map[string]bool)
		for _, r := range oldRows {
			if r.scope == "tenant" && !IsVersionAtLeast44(r.obVersion) && r.isDefault == 1 &&
				!strings.HasSuffix(r.name, "-tp") && !strings.HasSuffix(r.name, "-ap") {
				hasCanonical[extractMajorMinor(r.obVersion)+"|"+strings.ToLower(r.compatMode)] = true
			}
		}

		for _, r := range oldRows {
			cm := strings.ToLower(strings.TrimSpace(r.compatMode))
			wl := strings.ToLower(strings.TrimSpace(r.workloadType))
			lt := strings.TrimSpace(r.ocpLoadType)
			isDef := r.isDefault
			if r.scope == "cluster" {
				cm = ""
				wl = ""
				lt = ""
			} else {
				if cm == "common" {
					cm = ""
				}
				if !IsVersionAtLeast44(r.obVersion) {
					wl = ""
					if hasCanonical[extractMajorMinor(r.obVersion)+"|"+cm] &&
						(strings.HasSuffix(r.name, "-tp") || strings.HasSuffix(r.name, "-ap")) {
						isDef = 0
					}
				} else {
					switch wl {
					case "tp":
						wl = "oltp"
					case "ap":
						wl = "olap"
					case "common":
						wl = ""
					}
				}
			}
			if _, err := tx.Exec(`
				INSERT INTO baseline_profiles_new (
					id, name, scope, ob_version, compat_mode, workload_type, ocp_load_type, is_default, description, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, r.id, r.name, r.scope, r.obVersion, cm, wl, lt, isDef, r.description, r.updatedAt); err != nil {
				return fmt.Errorf("migrate baseline_profiles row %s: %w", r.name, err)
			}
		}
		if _, err := tx.Exec(`DROP TABLE baseline_profiles`); err != nil {
			return fmt.Errorf("drop legacy baseline_profiles: %w", err)
		}
		if _, err := tx.Exec(`ALTER TABLE baseline_profiles_new RENAME TO baseline_profiles`); err != nil {
			return fmt.Errorf("rename baseline_profiles_new: %w", err)
		}
	}

	if needPJ {
		stmts := []string{
			`CREATE TABLE provision_jobs_new (
				id              TEXT PRIMARY KEY,
				os_uid          INTEGER NOT NULL,
				os_user         TEXT NOT NULL,
				cluster_name    TEXT NOT NULL,
				tenant_name     TEXT NOT NULL,
				system_alias    TEXT NOT NULL DEFAULT '',
				compat_mode     TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
				workload_type   TEXT NOT NULL DEFAULT '' CHECK (workload_type IN ('', 'oltp', 'htap', 'olap')),
				ocp_task_id     INTEGER NOT NULL DEFAULT 0,
				stage           TEXT NOT NULL CHECK (stage IN ('ocp_creating', 'ocp_ready', 'initializing', 'completed', 'failed', 'abandoned')),
				plan_json       TEXT NOT NULL,
				steps_json      TEXT NOT NULL DEFAULT '[]',
				error_message   TEXT NOT NULL DEFAULT '',
				created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
				updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`INSERT INTO provision_jobs_new (
				id, os_uid, os_user, cluster_name, tenant_name, system_alias,
				compat_mode, workload_type, ocp_task_id, stage, plan_json, steps_json, error_message,
				created_at, updated_at
			) SELECT
				id, os_uid, os_user, cluster_name, tenant_name, system_alias,
				compat_mode,
				CASE LOWER(workload_type)
					WHEN 'tp' THEN 'oltp'
					WHEN 'ap' THEN 'olap'
					WHEN 'common' THEN ''
					ELSE LOWER(workload_type)
				END,
				ocp_task_id, stage, plan_json, steps_json, error_message,
				created_at, updated_at
			FROM provision_jobs`,
			`DROP TABLE provision_jobs`,
			`ALTER TABLE provision_jobs_new RENAME TO provision_jobs`,
		}
		for _, q := range stmts {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("migrate provision_jobs v2: %w", err)
			}
		}
	}

	if _, err := tx.Exec(`
		UPDATE tenants
		SET workload_type = CASE LOWER(workload_type)
			WHEN 'tp' THEN 'oltp'
			WHEN 'ap' THEN 'olap'
			WHEN 'common' THEN ''
			ELSE LOWER(workload_type)
		END
		WHERE LOWER(workload_type) IN ('tp', 'ap', 'common')
	`); err != nil {
		return fmt.Errorf("migrate tenants workload_type: %w", err)
	}

	if _, err := tx.Exec(`
		INSERT INTO meta_kv (k, v, updated_at) VALUES (?, 'done', CURRENT_TIMESTAMP)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = CURRENT_TIMESTAMP
	`, metaKeyMigrationBaselineModelV2); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	if needBP || needPJ {
		if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
			return fmt.Errorf("re-enable foreign_keys: %w", err)
		}
		fkRows, err := db.Query(`PRAGMA foreign_key_check`)
		if err != nil {
			return fmt.Errorf("foreign_key_check: %w", err)
		}
		hasFKViolation := fkRows.Next()
		_ = fkRows.Close()
		if hasFKViolation {
			return fmt.Errorf("foreign_key_check failed after baseline migration")
		}
	}
	return nil
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

func (s *Store) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *Store) GetMeta(key string) (string, bool, error) {
	var val string
	err := s.db.QueryRow(`SELECT v FROM meta_kv WHERE k = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *Store) SetMeta(key, val string) error {
	_, err := s.db.Exec(`
		INSERT INTO meta_kv (k, v, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = CURRENT_TIMESTAMP
	`, key, val)
	return err
}

func (s *Store) DeleteMeta(key string) error {
	_, err := s.db.Exec(`DELETE FROM meta_kv WHERE k = ?`, key)
	return err
}

// VaultPolicyOverride 表示持久化在 meta_kv 中的 Vault 门禁策略热覆写配置。
type VaultPolicyOverride struct {
	Enabled           *bool                 `json:"enabled,omitempty"`
	Guards            *protocol.VaultGuards `json:"guards,omitempty"`
	RevealBurnSeconds *int                  `json:"reveal_burn_seconds,omitempty"`
}

// GetVaultPolicyOverride 读取持久化的 Vault 门禁策略覆写项及更新时间。
func (s *Store) GetVaultPolicyOverride() (*VaultPolicyOverride, string, error) {
	if s == nil || s.db == nil {
		return nil, "", nil
	}
	var raw, updatedAt string
	err := s.db.QueryRow(`SELECT v, COALESCE(updated_at, '') FROM meta_kv WHERE k = ?`, MetaKeyVaultPolicyOverride).Scan(&raw, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var ov VaultPolicyOverride
	if err := json.Unmarshal([]byte(raw), &ov); err != nil {
		return nil, "", fmt.Errorf("解析 Vault 门禁策略配置失败: %w", err)
	}
	return &ov, updatedAt, nil
}

// SaveVaultPolicyOverride 持久化 Vault 门禁策略覆写项到 SQLite。
func (s *Store) SaveVaultPolicyOverride(ov VaultPolicyOverride) error {
	if s == nil || s.db == nil {
		return errors.New("store 未初始化")
	}
	data, err := json.Marshal(ov)
	if err != nil {
		return fmt.Errorf("序列化 Vault 门禁策略失败: %w", err)
	}
	return s.SetMeta(MetaKeyVaultPolicyOverride, string(data))
}

// ResetVaultPolicyOverride 清空在线策略覆写，恢复为当前环境内置默认值。
func (s *Store) ResetVaultPolicyOverride() error {
	if s == nil || s.db == nil {
		return errors.New("store 未初始化")
	}
	return s.DeleteMeta(MetaKeyVaultPolicyOverride)
}

type OCPSourceRecord struct {
	ID                int64
	Name              string
	Endpoint          string
	AuthType          string
	AKOrUser          string
	SKCiphertext      []byte
	SKNonce           []byte
	AdminAuthType     string
	AdminAKOrUser     string
	AdminSKCiphertext []byte
	AdminSKNonce      []byte
	InsecureTLS       bool
	Enabled           bool
	LastSyncAt        *time.Time
}

func (o *OCPSourceRecord) HasAdminCredential() bool {
	return o != nil && o.AdminAKOrUser != "" && len(o.AdminSKCiphertext) > 0 && len(o.AdminSKNonce) > 0
}

func (s *Store) UpsertOCPSource(o OCPSourceRecord) (int64, error) {
	if o.AuthType == "" {
		o.AuthType = "ak_sk"
	}
	insec := 0
	if o.InsecureTLS {
		insec = 1
	}
	en := 1
	if !o.Enabled {
		en = 0
	}
	_, err := s.db.Exec(`
		INSERT INTO ocp_sources (
			name, endpoint, auth_type, ak_or_user, sk_ciphertext, sk_nonce,
			admin_auth_type, admin_ak_or_user, admin_sk_ciphertext, admin_sk_nonce,
			insecure_tls, enabled
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			endpoint = excluded.endpoint,
			auth_type = excluded.auth_type,
			ak_or_user = excluded.ak_or_user,
			sk_ciphertext = CASE WHEN length(excluded.sk_ciphertext) > 0 THEN excluded.sk_ciphertext ELSE ocp_sources.sk_ciphertext END,
			sk_nonce = CASE WHEN length(excluded.sk_nonce) > 0 THEN excluded.sk_nonce ELSE ocp_sources.sk_nonce END,
			admin_auth_type = CASE WHEN excluded.admin_ak_or_user != '' AND length(COALESCE(excluded.admin_sk_ciphertext, X'')) > 0 THEN excluded.admin_auth_type ELSE ocp_sources.admin_auth_type END,
			admin_ak_or_user = CASE WHEN excluded.admin_ak_or_user != '' AND length(COALESCE(excluded.admin_sk_ciphertext, X'')) > 0 THEN excluded.admin_ak_or_user ELSE ocp_sources.admin_ak_or_user END,
			admin_sk_ciphertext = CASE WHEN excluded.admin_ak_or_user != '' AND length(COALESCE(excluded.admin_sk_ciphertext, X'')) > 0 THEN excluded.admin_sk_ciphertext ELSE ocp_sources.admin_sk_ciphertext END,
			admin_sk_nonce = CASE WHEN excluded.admin_ak_or_user != '' AND length(COALESCE(excluded.admin_sk_ciphertext, X'')) > 0 THEN excluded.admin_sk_nonce ELSE ocp_sources.admin_sk_nonce END,
			insecure_tls = excluded.insecure_tls,
			enabled = excluded.enabled
	`, o.Name, o.Endpoint, o.AuthType, o.AKOrUser, o.SKCiphertext, o.SKNonce,
		o.AdminAuthType, o.AdminAKOrUser, o.AdminSKCiphertext, o.AdminSKNonce,
		insec, en)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRow(`SELECT id FROM ocp_sources WHERE name = ?`, o.Name).Scan(&id)
	return id, err
}

func (s *Store) UpdateOCPSource(o OCPSourceRecord) error {
	if o.AuthType == "" {
		o.AuthType = "ak_sk"
	}
	insec := 0
	if o.InsecureTLS {
		insec = 1
	}
	en := 1
	if !o.Enabled {
		en = 0
	}
	res, err := s.db.Exec(`
		UPDATE ocp_sources SET
			endpoint = ?,
			auth_type = ?,
			ak_or_user = ?,
			sk_ciphertext = ?,
			sk_nonce = ?,
			admin_auth_type = ?,
			admin_ak_or_user = ?,
			admin_sk_ciphertext = ?,
			admin_sk_nonce = ?,
			insecure_tls = ?,
			enabled = ?
		WHERE name = ?
	`, o.Endpoint, o.AuthType, o.AKOrUser, o.SKCiphertext, o.SKNonce,
		o.AdminAuthType, o.AdminAKOrUser, o.AdminSKCiphertext, o.AdminSKNonce,
		insec, en, o.Name)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("ocp source %q not found", o.Name)
	}
	return nil
}

func (s *Store) GetOCPSourceByName(name string) (*OCPSourceRecord, error) {
	return s.scanOCPSource(`SELECT id, name, endpoint, auth_type, ak_or_user, sk_ciphertext, sk_nonce, admin_auth_type, admin_ak_or_user, admin_sk_ciphertext, admin_sk_nonce, insecure_tls, enabled, last_sync_at FROM ocp_sources WHERE name = ?`, name)
}

func (s *Store) GetOCPSourceByID(id int64) (*OCPSourceRecord, error) {
	return s.scanOCPSource(`SELECT id, name, endpoint, auth_type, ak_or_user, sk_ciphertext, sk_nonce, admin_auth_type, admin_ak_or_user, admin_sk_ciphertext, admin_sk_nonce, insecure_tls, enabled, last_sync_at FROM ocp_sources WHERE id = ?`, id)
}

func (s *Store) scanOCPSource(query string, arg any) (*OCPSourceRecord, error) {
	var o OCPSourceRecord
	var insec, en int
	var lastSync sql.NullTime
	err := s.db.QueryRow(query, arg).Scan(
		&o.ID, &o.Name, &o.Endpoint, &o.AuthType, &o.AKOrUser, &o.SKCiphertext, &o.SKNonce,
		&o.AdminAuthType, &o.AdminAKOrUser, &o.AdminSKCiphertext, &o.AdminSKNonce,
		&insec, &en, &lastSync,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o.InsecureTLS = insec == 1
	o.Enabled = en == 1
	if lastSync.Valid {
		t := lastSync.Time
		o.LastSyncAt = &t
	}
	return &o, nil
}

func (s *Store) ListOCPSources() ([]protocol.OCPSourceInfo, error) {
	rows, err := s.db.Query(`
		SELECT id, name, endpoint, auth_type, ak_or_user,
		       admin_auth_type, admin_ak_or_user,
		       length(COALESCE(admin_sk_ciphertext, X'')) > 0 AND length(COALESCE(admin_sk_nonce, X'')) > 0,
		       insecure_tls, enabled, last_sync_at
		FROM ocp_sources ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.OCPSourceInfo
	for rows.Next() {
		var item protocol.OCPSourceInfo
		var hasAdminSK bool
		var insec, en int
		var lastSync sql.NullTime
		if err := rows.Scan(
			&item.ID, &item.Name, &item.Endpoint, &item.AuthType, &item.AKOrUser,
			&item.AdminAuthType, &item.AdminAKOrUser, &hasAdminSK,
			&insec, &en, &lastSync,
		); err != nil {
			return nil, err
		}
		item.AdminConfigured = item.AdminAKOrUser != "" && hasAdminSK
		if !item.AdminConfigured {
			item.AdminAuthType = ""
			item.AdminAKOrUser = ""
		}
		item.InsecureTLS = insec == 1
		item.Enabled = en == 1
		if lastSync.Valid {
			t := lastSync.Time
			item.LastSyncAt = &t
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) DeleteOCPSource(name string) error {
	res, err := s.db.Exec(`DELETE FROM ocp_sources WHERE name = ?`, name)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("ocp source %q not found", name)
	}
	return nil
}

func (s *Store) UpdateOCPLastSync(id int64) error {
	_, err := s.db.Exec(`UPDATE ocp_sources SET last_sync_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return err
}

type ClusterRecord struct {
	ID                 int64
	ClusterName        string
	SourceType         string
	OCPSourceID        int64
	OCPClusterID       int64
	OBVersion          string
	OBProxyHost        string
	OBProxyPort        int
	SysUser            string
	SysPwdCiphertext   []byte
	SysPwdNonce        []byte
	SysROUser          string
	SysROPwdCiphertext []byte
	SysROPwdNonce      []byte
	BoundToolVersion   string
}

func (s *Store) UpsertCluster(c ClusterRecord) (int64, error) {
	if c.SourceType == "" {
		c.SourceType = "direct"
	}
	if c.OBProxyPort <= 0 {
		c.OBProxyPort = 2883
	}
	if c.SysUser == "" {
		c.SysUser = "root"
	}
	var ocpSrcID, ocpClID sql.NullInt64
	if c.OCPSourceID > 0 {
		ocpSrcID = sql.NullInt64{Int64: c.OCPSourceID, Valid: true}
	}
	if c.OCPClusterID > 0 {
		ocpClID = sql.NullInt64{Int64: c.OCPClusterID, Valid: true}
	}

	_, err := s.db.Exec(`
		INSERT INTO clusters (
			cluster_name, source_type, ocp_source_id, ocp_cluster_id, ob_version, obproxy_host, obproxy_port,
			sys_user, sys_pwd_ciphertext, sys_pwd_nonce, sys_ro_user, sys_ro_pwd_ciphertext, sys_ro_pwd_nonce,
			bound_tool_version, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(cluster_name) DO UPDATE SET
			source_type = excluded.source_type,
			ocp_source_id = COALESCE(excluded.ocp_source_id, clusters.ocp_source_id),
			ocp_cluster_id = COALESCE(excluded.ocp_cluster_id, clusters.ocp_cluster_id),
			ob_version = excluded.ob_version,
			obproxy_host = CASE WHEN excluded.obproxy_host != '' THEN excluded.obproxy_host ELSE clusters.obproxy_host END,
			obproxy_port = CASE WHEN excluded.obproxy_port > 0 THEN excluded.obproxy_port ELSE clusters.obproxy_port END,
			sys_user = CASE WHEN excluded.sys_user != '' THEN excluded.sys_user ELSE clusters.sys_user END,
			sys_pwd_ciphertext = COALESCE(excluded.sys_pwd_ciphertext, clusters.sys_pwd_ciphertext),
			sys_pwd_nonce = COALESCE(excluded.sys_pwd_nonce, clusters.sys_pwd_nonce),
			sys_ro_user = CASE WHEN excluded.sys_ro_user != '' THEN excluded.sys_ro_user ELSE clusters.sys_ro_user END,
			sys_ro_pwd_ciphertext = COALESCE(excluded.sys_ro_pwd_ciphertext, clusters.sys_ro_pwd_ciphertext),
			sys_ro_pwd_nonce = COALESCE(excluded.sys_ro_pwd_nonce, clusters.sys_ro_pwd_nonce),
			bound_tool_version = CASE WHEN excluded.bound_tool_version != '' THEN excluded.bound_tool_version ELSE clusters.bound_tool_version END,
			updated_at = CURRENT_TIMESTAMP
	`, c.ClusterName, c.SourceType, ocpSrcID, ocpClID, c.OBVersion, c.OBProxyHost, c.OBProxyPort,
		c.SysUser, c.SysPwdCiphertext, c.SysPwdNonce, c.SysROUser, c.SysROPwdCiphertext, c.SysROPwdNonce, c.BoundToolVersion)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRow(`SELECT id FROM clusters WHERE cluster_name = ?`, c.ClusterName).Scan(&id)
	return id, err
}

func (s *Store) UpdateClusterSysCred(clusterName, username string, ciphertext, nonce []byte, isReadOnly bool) error {
	var res sql.Result
	var err error
	if isReadOnly {
		res, err = s.db.Exec(`
			UPDATE clusters
			SET sys_ro_user = ?, sys_ro_pwd_ciphertext = ?, sys_ro_pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP
			WHERE cluster_name = ?
		`, username, ciphertext, nonce, clusterName)
	} else {
		if username == "" {
			username = "root"
		}
		res, err = s.db.Exec(`
			UPDATE clusters
			SET sys_user = ?, sys_pwd_ciphertext = ?, sys_pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP
			WHERE cluster_name = ?
		`, username, ciphertext, nonce, clusterName)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("cluster %q not found", clusterName)
	}
	return nil
}

func (s *Store) UpdateClusterEndpoint(clusterName, host string, port int) error {
	if port <= 0 {
		port = 2883
	}
	res, err := s.db.Exec(`UPDATE clusters SET obproxy_host = ?, obproxy_port = ?, updated_at = CURRENT_TIMESTAMP WHERE cluster_name = ?`, host, port, clusterName)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("cluster %q not found", clusterName)
	}
	return nil
}

func (s *Store) GetClusterByName(name string) (*ClusterRecord, error) {
	var c ClusterRecord
	var ocpSrc, ocpCl sql.NullInt64
	err := s.db.QueryRow(`
		SELECT id, cluster_name, source_type, ocp_source_id, ocp_cluster_id, ob_version, obproxy_host, obproxy_port,
		       sys_user, sys_pwd_ciphertext, sys_pwd_nonce, sys_ro_user, sys_ro_pwd_ciphertext, sys_ro_pwd_nonce, bound_tool_version
		FROM clusters WHERE cluster_name = ?
	`, name).Scan(
		&c.ID, &c.ClusterName, &c.SourceType, &ocpSrc, &ocpCl, &c.OBVersion, &c.OBProxyHost, &c.OBProxyPort,
		&c.SysUser, &c.SysPwdCiphertext, &c.SysPwdNonce, &c.SysROUser, &c.SysROPwdCiphertext, &c.SysROPwdNonce, &c.BoundToolVersion,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if ocpSrc.Valid {
		c.OCPSourceID = ocpSrc.Int64
	}
	if ocpCl.Valid {
		c.OCPClusterID = ocpCl.Int64
	}
	return &c, nil
}

func (s *Store) ListClusters() ([]protocol.ClusterInfo, error) {
	rows, err := s.db.Query(`
		SELECT c.id, c.cluster_name, c.source_type, c.ocp_source_id, c.ocp_cluster_id, c.ob_version, c.obproxy_host, c.obproxy_port,
		       c.sys_user, c.sys_pwd_ciphertext, c.sys_ro_user, c.sys_ro_pwd_ciphertext, c.bound_tool_version,
		       (SELECT COUNT(*) FROM tenants t WHERE t.cluster_id = c.id) AS tenant_count,
		       (SELECT COUNT(*) FROM tenant_accounts a JOIN tenants t ON a.tenant_id = t.id WHERE t.cluster_id = c.id) AS account_count
		FROM clusters c ORDER BY c.cluster_name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.ClusterInfo
	for rows.Next() {
		var item protocol.ClusterInfo
		var ct, roCT []byte
		var ocpSrc, ocpCl sql.NullInt64
		if err := rows.Scan(
			&item.ID, &item.ClusterName, &item.SourceType, &ocpSrc, &ocpCl, &item.OBVersion,
			&item.OBProxyHost, &item.OBProxyPort, &item.SysUser, &ct, &item.SysROUser, &roCT, &item.BoundToolVersion,
			&item.TenantCount, &item.AccountCount,
		); err != nil {
			return nil, err
		}
		if ocpSrc.Valid {
			item.OCPSourceID = ocpSrc.Int64
		}
		if ocpCl.Valid {
			item.OCPClusterID = ocpCl.Int64
		}
		item.HasSysPwd = len(ct) > 0
		item.HasSysROPwd = len(roCT) > 0
		out = append(out, item)
	}
	return out, rows.Err()
}

var (
	ErrNotFound          = errors.New("not found")
	ErrClusterHasTenants = errors.New("cluster has managed tenants")
)

// DeleteCluster removes a cluster from the local SQLite registry (never touches remote OB/OCP).
// When force is false and the cluster still has managed tenants, ErrClusterHasTenants is returned.
func (s *Store) DeleteCluster(clusterName string, force bool) (deletedTenants, deletedAccounts, deletedTasks int, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback()

	var clusterID int64
	err = tx.QueryRow(`SELECT id FROM clusters WHERE cluster_name = ?`, clusterName).Scan(&clusterID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, 0, fmt.Errorf("cluster %q %w", clusterName, ErrNotFound)
	}
	if err != nil {
		return 0, 0, 0, err
	}

	if err := tx.QueryRow(`SELECT COUNT(*) FROM tenants WHERE cluster_id = ?`, clusterID).Scan(&deletedTenants); err != nil {
		return 0, 0, 0, err
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM tenant_accounts WHERE tenant_id IN (SELECT id FROM tenants WHERE cluster_id = ?)`, clusterID).Scan(&deletedAccounts); err != nil {
		return 0, 0, 0, err
	}
	if deletedTenants > 0 && !force {
		return deletedTenants, deletedAccounts, 0, fmt.Errorf("%w: cluster %q still has %d local tenant(s) and %d account(s); pass --force to cascade-delete local records", ErrClusterHasTenants, clusterName, deletedTenants, deletedAccounts)
	}

	// transfer_tasks references tenants(id) without ON DELETE CASCADE, so clear them first inside the tx.
	resTasks, err := tx.Exec(`DELETE FROM transfer_tasks WHERE tenant_id IN (SELECT id FROM tenants WHERE cluster_id = ?)`, clusterID)
	if err != nil {
		return 0, 0, 0, err
	}
	if n, _ := resTasks.RowsAffected(); n > 0 {
		deletedTasks = int(n)
	}

	if _, err := tx.Exec(`DELETE FROM clusters WHERE id = ?`, clusterID); err != nil {
		return 0, 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, err
	}
	return deletedTenants, deletedAccounts, deletedTasks, nil
}

// DeleteTenant removes a single business tenant and its local credentials from SQLite (never touches remote OB).
func (s *Store) DeleteTenant(clusterName, tenantName string) (deletedAccounts, deletedTasks int, err error) {
	if strings.EqualFold(tenantName, "sys") {
		return 0, 0, fmt.Errorf("sys tenant is bound to cluster %q; delete the cluster or update sys credentials instead", clusterName)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	var tenantID int64
	err = tx.QueryRow(`
		SELECT t.id FROM tenants t
		JOIN clusters c ON t.cluster_id = c.id
		WHERE c.cluster_name = ? AND t.tenant_name = ? AND t.status != 'missing'
	`, clusterName, tenantName).Scan(&tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, fmt.Errorf("tenant %s %w", tenantref.Format(clusterName, tenantName), ErrNotFound)
	}
	if err != nil {
		return 0, 0, err
	}

	deletedAccounts, deletedTasks, err = deleteTenantTx(tx, tenantID, clusterName, tenantName, false)
	if err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return deletedAccounts, deletedTasks, nil
}

type TenantRecord struct {
	OBTenantID    int64
	OCPTenantID   int64
	MissingAt     *time.Time
	MissingReason string
	ID            int64
	ClusterID     int64
	ClusterName   string
	TenantName    string
	CompatMode    string
	WorkloadType  string // "" | common | tp | ap (independent per tenant, required for OB >= 4.4)
	Alias         string
	Tags          string
	Status        string
	OnboardSource string
}

func (s *Store) UpsertTenant(t TenantRecord) (int64, error) {
	return s.writeTenant(t, false)
}

func (s *Store) CreateTenant(t TenantRecord) (int64, error) {
	return s.writeTenant(t, true)
}

func (s *Store) writeTenant(t TenantRecord, insertOnly bool) (int64, error) {
	if t.Status == "" {
		t.Status = "active"
	}
	if t.OnboardSource == "" {
		t.OnboardSource = "onboarded"
	}
	if t.Status == "missing" || t.OBTenantID < 0 || t.OCPTenantID < 0 {
		return 0, fmt.Errorf("invalid tenant upsert status or identity")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if t.OBTenantID > 0 || t.OCPTenantID > 0 {
		var conflict bool
		err = tx.QueryRow(`
			SELECT EXISTS (SELECT 1 FROM tenants WHERE cluster_id = ?
				AND ((ob_tenant_id > 0 AND ob_tenant_id = ?)
				     OR (ocp_tenant_id > 0 AND ocp_tenant_id = ? AND (ob_tenant_id = 0 OR ? = 0)))
				AND (tenant_name != ? OR status = 'missing'))
		`, t.ClusterID, t.OBTenantID, t.OCPTenantID, t.OBTenantID, t.TenantName).Scan(&conflict)
		if err != nil {
			return 0, err
		}
		if conflict {
			return 0, fmt.Errorf("tenant identity already registered; run obx tenant reconcile")
		}
	}
	var id int64
	err = tx.QueryRow(`
		INSERT INTO tenants (cluster_id, tenant_name, ob_tenant_id, ocp_tenant_id, compat_mode, workload_type, alias, tags, status, onboard_source, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(cluster_id, tenant_name) WHERE status != 'missing' DO UPDATE SET
			ob_tenant_id = CASE WHEN excluded.ob_tenant_id > 0 THEN excluded.ob_tenant_id ELSE tenants.ob_tenant_id END,
			ocp_tenant_id = CASE WHEN excluded.ocp_tenant_id > 0 THEN excluded.ocp_tenant_id ELSE tenants.ocp_tenant_id END,
			compat_mode = excluded.compat_mode,
			workload_type = CASE WHEN excluded.workload_type != '' THEN excluded.workload_type ELSE tenants.workload_type END,
			alias = CASE WHEN excluded.alias != '' THEN excluded.alias ELSE tenants.alias END,
			tags = CASE WHEN excluded.tags != '' THEN excluded.tags ELSE tenants.tags END,
			status = excluded.status,
			updated_at = CURRENT_TIMESTAMP
		WHERE NOT ? AND (tenants.ob_tenant_id = 0 OR excluded.ob_tenant_id = 0 OR tenants.ob_tenant_id = excluded.ob_tenant_id)
		  AND ((tenants.ob_tenant_id > 0 AND excluded.ob_tenant_id > 0)
		       OR tenants.ocp_tenant_id = 0 OR excluded.ocp_tenant_id = 0 OR tenants.ocp_tenant_id = excluded.ocp_tenant_id)
		RETURNING id
	`, t.ClusterID, t.TenantName, t.OBTenantID, t.OCPTenantID, strings.ToLower(t.CompatMode),
		strings.ToLower(strings.TrimSpace(t.WorkloadType)), t.Alias, t.Tags, t.Status, t.OnboardSource, insertOnly).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("tenant name is already registered; run obx tenant reconcile")
	}
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func (s *Store) UpdateTenantWorkloadType(clusterName, tenantName, workloadType string) error {
	wl := strings.ToLower(strings.TrimSpace(workloadType))
	if wl != "" && wl != "oltp" && wl != "htap" && wl != "olap" {
		return fmt.Errorf("invalid workload_type %q (must be oltp, htap, olap, or empty)", workloadType)
	}
	res, err := s.db.Exec(`
		UPDATE tenants SET workload_type = ?, updated_at = CURRENT_TIMESTAMP
		WHERE tenant_name = ? AND status != 'missing' AND cluster_id = (SELECT id FROM clusters WHERE cluster_name = ?)
	`, wl, tenantName, clusterName)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("tenant %s not found", tenantref.Format(clusterName, tenantName))
	}
	return nil
}

func (s *Store) GetTenantByKey(clusterName, tenantName string) (*TenantRecord, *ClusterRecord, error) {
	return s.getTenant(`c.cluster_name = ? AND t.tenant_name = ? AND t.status != 'missing'`, clusterName, tenantName)
}

func (s *Store) GetTenantByID(tenantID int64) (*TenantRecord, *ClusterRecord, error) {
	return s.getTenant(`t.id = ?`, tenantID)
}

func (s *Store) getTenant(where string, args ...any) (*TenantRecord, *ClusterRecord, error) {
	var t TenantRecord
	var c ClusterRecord
	err := s.db.QueryRow(`
		SELECT t.id, t.cluster_id, c.cluster_name, t.tenant_name, t.compat_mode, t.workload_type, t.alias, t.tags, t.status, t.onboard_source,
		       t.ob_tenant_id, t.ocp_tenant_id, t.missing_at, t.missing_reason,
		       c.id, c.cluster_name, c.source_type, c.ob_version, c.obproxy_host, c.obproxy_port, c.sys_user, c.sys_pwd_ciphertext, c.sys_pwd_nonce,
		       c.sys_ro_user, c.sys_ro_pwd_ciphertext, c.sys_ro_pwd_nonce, c.bound_tool_version
		FROM tenants t
		JOIN clusters c ON t.cluster_id = c.id
		WHERE `+where, args...).Scan(
		&t.ID, &t.ClusterID, &t.ClusterName, &t.TenantName, &t.CompatMode, &t.WorkloadType, &t.Alias, &t.Tags, &t.Status, &t.OnboardSource,
		&t.OBTenantID, &t.OCPTenantID, &t.MissingAt, &t.MissingReason,
		&c.ID, &c.ClusterName, &c.SourceType, &c.OBVersion, &c.OBProxyHost, &c.OBProxyPort, &c.SysUser, &c.SysPwdCiphertext, &c.SysPwdNonce,
		&c.SysROUser, &c.SysROPwdCiphertext, &c.SysROPwdNonce, &c.BoundToolVersion,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return &t, &c, nil
}

type AccountRecord struct {
	ExpectedTenantName string // Name used to bind credential AAD on writes.
	ID                 int64
	TenantID           int64
	RoleType           string
	Username           string
	IsDefault          bool
	CredentialStatus   string
	PwdCiphertext      []byte
	PwdNonce           []byte
	LastVerifiedAt     *time.Time
}

func (s *Store) UpsertTenantAccount(a AccountRecord) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var tenantName, tenantStatus string
	err = tx.QueryRow(`SELECT tenant_name, status FROM tenants WHERE id = ?`, a.TenantID).Scan(&tenantName, &tenantStatus)
	if errors.Is(err, sql.ErrNoRows) || tenantStatus == "missing" || (a.ExpectedTenantName != "" && tenantName != a.ExpectedTenantName) {
		return 0, ErrTenantReconcileStale
	}
	if err != nil {
		return 0, err
	}

	if a.CredentialStatus == "" {
		if len(a.PwdCiphertext) > 0 {
			a.CredentialStatus = "managed"
		} else {
			a.CredentialStatus = "unmanaged"
		}
	}
	isDefInt := 0
	if a.IsDefault {
		isDefInt = 1
		if _, err := tx.Exec(`UPDATE tenant_accounts SET is_default = 0 WHERE tenant_id = ? AND role_type = ?`, a.TenantID, a.RoleType); err != nil {
			return 0, err
		}
	}

	_, err = tx.Exec(`
		INSERT INTO tenant_accounts (
			tenant_id, role_type, username, is_default, credential_status,
			pwd_ciphertext, pwd_nonce, last_verified_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(tenant_id, username) DO UPDATE SET
			role_type = excluded.role_type,
			is_default = CASE WHEN excluded.is_default = 1 THEN 1 ELSE tenant_accounts.is_default END,
			credential_status = excluded.credential_status,
			pwd_ciphertext = COALESCE(excluded.pwd_ciphertext, tenant_accounts.pwd_ciphertext),
			pwd_nonce = COALESCE(excluded.pwd_nonce, tenant_accounts.pwd_nonce),
			last_verified_at = COALESCE(excluded.last_verified_at, tenant_accounts.last_verified_at),
			updated_at = CURRENT_TIMESTAMP
	`, a.TenantID, a.RoleType, a.Username, isDefInt, a.CredentialStatus, a.PwdCiphertext, a.PwdNonce, a.LastVerifiedAt)
	if err != nil {
		return 0, err
	}

	var id int64
	if err := tx.QueryRow(`SELECT id FROM tenant_accounts WHERE tenant_id = ? AND username = ?`, a.TenantID, a.Username).Scan(&id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) ListAccountsByTenant(tenantID int64) ([]AccountRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, tenant_id, role_type, username, is_default, credential_status, pwd_ciphertext, pwd_nonce, last_verified_at
		FROM tenant_accounts
		WHERE tenant_id = ?
		ORDER BY role_type, is_default DESC, username
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AccountRecord
	for rows.Next() {
		var r AccountRecord
		var isDef int
		var verified sql.NullTime
		if err := rows.Scan(&r.ID, &r.TenantID, &r.RoleType, &r.Username, &isDef, &r.CredentialStatus, &r.PwdCiphertext, &r.PwdNonce, &verified); err != nil {
			return nil, err
		}
		r.IsDefault = isDef == 1
		if verified.Valid {
			t := verified.Time
			r.LastVerifiedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetAccount resolves by exact username first, or by role_type (preferring is_default=1 and managed credentials).
func (s *Store) GetAccount(tenantID int64, usernameOrRole string) (*AccountRecord, error) {
	accounts, err := s.ListAccountsByTenant(tenantID)
	if err != nil {
		return nil, err
	}
	for i := range accounts {
		if accounts[i].Username == usernameOrRole {
			return &accounts[i], nil
		}
	}
	// Match by role_type (e.g. "ro" shortcut or "readonly", "biz", "admin")
	targetRole := normalizeRoleShortcut(usernameOrRole)
	var fallback *AccountRecord
	for i := range accounts {
		if accounts[i].RoleType != targetRole {
			continue
		}
		if accounts[i].IsDefault && accounts[i].CredentialStatus == "managed" {
			return &accounts[i], nil
		}
		if accounts[i].CredentialStatus == "managed" && fallback == nil {
			fallback = &accounts[i]
		} else if fallback == nil {
			fallback = &accounts[i]
		}
	}
	return fallback, nil
}

func normalizeRoleShortcut(in string) string {
	switch strings.ToLower(strings.TrimSpace(in)) {
	case "ro", "readonly", "view":
		return "readonly"
	case "rw", "biz":
		return "biz"
	case "dba", "admin":
		return "admin"
	case "mon", "monitor":
		return "monitor"
	case "arch", "archive":
		return "archive"
	default:
		return strings.ToLower(strings.TrimSpace(in))
	}
}

func (s *Store) ListTenantsWithAccounts(osUID uint32) ([]protocol.TenantSummary, error) {
	return s.ListTenantsWithStatus(osUID, "")
}

func (s *Store) ListTenantsWithStatus(osUID uint32, status string) ([]protocol.TenantSummary, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`
		SELECT t.id, t.cluster_id, c.cluster_name, t.tenant_name, c.ob_version, t.compat_mode, t.workload_type,
		       t.alias, t.tags, t.status, t.onboard_source, t.ob_tenant_id, t.ocp_tenant_id, t.missing_at, t.missing_reason,
		       COALESCE(u.use_count, 0), u.last_used
		FROM tenants t
		JOIN clusters c ON t.cluster_id = c.id
		LEFT JOIN usage_history u ON u.tenant_id = t.id AND u.os_uid = ?
		WHERE CASE ? WHEN 'all' THEN true WHEN 'missing' THEN t.status = 'missing'
		             WHEN 'active' THEN t.status = 'active' ELSE t.status != 'missing' END
		ORDER BY c.cluster_name, t.tenant_name, t.id
	`, osUID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []protocol.TenantSummary
	idxMap := make(map[int64]int)
	for rows.Next() {
		var ts protocol.TenantSummary
		var lastUsed sql.NullTime
		if err := rows.Scan(
			&ts.ID, &ts.ClusterID, &ts.ClusterName, &ts.TenantName, &ts.OBVersion, &ts.CompatMode, &ts.WorkloadType,
			&ts.Alias, &ts.Tags, &ts.Status, &ts.OnboardSource, &ts.OBTenantID, &ts.OCPTenantID, &ts.MissingAt, &ts.MissingReason,
			&ts.UseCount, &lastUsed,
		); err != nil {
			return nil, err
		}
		if lastUsed.Valid {
			t := lastUsed.Time
			ts.LastUsed = &t
		}
		idxMap[ts.ID] = len(list)
		list = append(list, ts)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	accRows, err := tx.Query(`
		SELECT id, tenant_id, role_type, username, is_default, credential_status, last_verified_at
		FROM tenant_accounts
		ORDER BY tenant_id, role_type, is_default DESC, username
	`)
	if err != nil {
		return nil, err
	}
	defer accRows.Close()

	for accRows.Next() {
		var a protocol.AccountSummary
		var tenantID int64
		var isDef int
		var verified sql.NullTime
		if err := accRows.Scan(&a.ID, &tenantID, &a.RoleType, &a.Username, &isDef, &a.CredentialStatus, &verified); err != nil {
			return nil, err
		}
		a.IsDefault = isDef == 1
		if verified.Valid {
			t := verified.Time
			a.LastVerifiedAt = &t
		}
		if idx, ok := idxMap[tenantID]; ok {
			list[idx].Accounts = append(list[idx].Accounts, a)
		}
	}
	return list, accRows.Err()
}

func (s *Store) RecordUsage(osUID uint32, tenantID int64) error {
	_, err := s.db.Exec(`
		INSERT INTO usage_history (os_uid, tenant_id, use_count, last_used)
		VALUES (?, ?, 1, CURRENT_TIMESTAMP)
		ON CONFLICT(os_uid, tenant_id) DO UPDATE SET
			use_count = usage_history.use_count + 1,
			last_used = CURRENT_TIMESTAMP
	`, osUID, tenantID)
	return err
}

// NormalizePresetRoleKey 校验并规范化预存密码归属角色（空字符串代表通用，适用于全部角色）。
func NormalizePresetRoleKey(roleKey string) (string, error) {
	rk := strings.ToLower(strings.TrimSpace(roleKey))
	switch rk {
	case "", "all":
		return "", nil
	case "admin", "readonly", "sync", "monitor", "archive":
		return rk, nil
	default:
		return "", fmt.Errorf("不支持的预存密码归属角色 %q（仅支持 admin / readonly / sync / monitor / archive 或留空表示通用）", roleKey)
	}
}

func (s *Store) UpsertSecretPreset(name, description string, ciphertext, nonce []byte) error {
	return s.UpsertSecretPresetWithRole(name, "", description, ciphertext, nonce)
}

func (s *Store) UpsertSecretPresetWithRole(name, roleKey, description string, ciphertext, nonce []byte) error {
	normRole, err := NormalizePresetRoleKey(roleKey)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO secret_presets (name, role_key, description, pwd_ciphertext, pwd_nonce, updated_at)
		VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(name) DO UPDATE SET
			role_key = excluded.role_key,
			description = excluded.description,
			pwd_ciphertext = excluded.pwd_ciphertext,
			pwd_nonce = excluded.pwd_nonce,
			updated_at = CURRENT_TIMESTAMP
	`, name, normRole, description, ciphertext, nonce)
	return err
}

// UpdateSecretPresetMeta 仅修改已有预设密码的归属角色与说明，不改动密文密码。
func (s *Store) UpdateSecretPresetMeta(name, roleKey, description string) error {
	normRole, err := NormalizePresetRoleKey(roleKey)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`
		UPDATE secret_presets
		SET role_key = ?, description = ?, updated_at = CURRENT_TIMESTAMP
		WHERE name = ?
	`, normRole, description, name)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("preset %q not found", name)
	}
	return nil
}

func (s *Store) GetSecretPreset(name string) (ciphertext, nonce []byte, found bool, err error) {
	err = s.db.QueryRow(`SELECT pwd_ciphertext, pwd_nonce FROM secret_presets WHERE name = ?`, name).Scan(&ciphertext, &nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	return ciphertext, nonce, true, nil
}

func (s *Store) GetSecretPresetInfo(name string) (*protocol.SecretPresetInfo, error) {
	var p protocol.SecretPresetInfo
	err := s.db.QueryRow(`SELECT name, role_key, description, updated_at FROM secret_presets WHERE name = ?`, name).
		Scan(&p.Name, &p.RoleKey, &p.Description, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListSecretPresets() ([]protocol.SecretPresetInfo, error) {
	rows, err := s.db.Query(`SELECT name, role_key, description, updated_at FROM secret_presets ORDER BY role_key, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.SecretPresetInfo
	for rows.Next() {
		var p protocol.SecretPresetInfo
		if err := rows.Scan(&p.Name, &p.RoleKey, &p.Description, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSecretPreset(name string) error {
	res, err := s.db.Exec(`DELETE FROM secret_presets WHERE name = ?`, name)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("preset %q not found", name)
	}
	return nil
}

// RotateMasterKey atomically re-encrypts every secret in SQLite from oldVault to newVault.
func (s *Store) RotateMasterKey(oldVault, newVault *vault.Vault) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	rotated := 0

	// 1. clusters.sys_pwd_*
	type sysRow struct {
		id      int64
		cluster string
		user    string
		ct      []byte
		nonce   []byte
	}
	var sysRows []sysRow
	r1, err := tx.Query(`SELECT id, cluster_name, sys_user, sys_pwd_ciphertext, sys_pwd_nonce FROM clusters WHERE sys_pwd_ciphertext IS NOT NULL AND length(sys_pwd_ciphertext) > 0`)
	if err != nil {
		return 0, err
	}
	for r1.Next() {
		var sr sysRow
		if err := r1.Scan(&sr.id, &sr.cluster, &sr.user, &sr.ct, &sr.nonce); err != nil {
			_ = r1.Close()
			return 0, err
		}
		sysRows = append(sysRows, sr)
	}
	_ = r1.Close()
	for _, sr := range sysRows {
		aad := vault.ClusterSysAAD(sr.cluster, sr.user)
		pt, err := oldVault.Decrypt(sr.ct, sr.nonce, aad)
		if err != nil {
			return 0, fmt.Errorf("decrypt cluster %s sys: %w", sr.cluster, err)
		}
		newCT, newNonce, err := newVault.Encrypt(pt, aad)
		vault.ZeroBytes(pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE clusters SET sys_pwd_ciphertext = ?, sys_pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, newCT, newNonce, sr.id); err != nil {
			return 0, err
		}
		rotated++
	}

	// 1b. clusters.sys_ro_pwd_*
	var sysRORows []sysRow
	r1b, err := tx.Query(`SELECT id, cluster_name, sys_ro_user, sys_ro_pwd_ciphertext, sys_ro_pwd_nonce FROM clusters WHERE sys_ro_pwd_ciphertext IS NOT NULL AND length(sys_ro_pwd_ciphertext) > 0`)
	if err != nil {
		return 0, err
	}
	for r1b.Next() {
		var sr sysRow
		if err := r1b.Scan(&sr.id, &sr.cluster, &sr.user, &sr.ct, &sr.nonce); err != nil {
			_ = r1b.Close()
			return 0, err
		}
		sysRORows = append(sysRORows, sr)
	}
	_ = r1b.Close()
	for _, sr := range sysRORows {
		aad := vault.ClusterSysAAD(sr.cluster, sr.user)
		pt, err := oldVault.Decrypt(sr.ct, sr.nonce, aad)
		if err != nil {
			return 0, fmt.Errorf("decrypt cluster %s sys_ro %s: %w", sr.cluster, sr.user, err)
		}
		newCT, newNonce, err := newVault.Encrypt(pt, aad)
		vault.ZeroBytes(pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE clusters SET sys_ro_pwd_ciphertext = ?, sys_ro_pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, newCT, newNonce, sr.id); err != nil {
			return 0, err
		}
		rotated++
	}

	// 2. ocp_sources.sk_* 与 admin_sk_*
	type ocpRow struct {
		id         int64
		name       string
		ct         []byte
		nonce      []byte
		adminCT    []byte
		adminNonce []byte
	}
	var ocpRows []ocpRow
	r2, err := tx.Query(`SELECT id, name, sk_ciphertext, sk_nonce, admin_sk_ciphertext, admin_sk_nonce FROM ocp_sources`)
	if err != nil {
		return 0, err
	}
	for r2.Next() {
		var or ocpRow
		if err := r2.Scan(&or.id, &or.name, &or.ct, &or.nonce, &or.adminCT, &or.adminNonce); err != nil {
			_ = r2.Close()
			return 0, err
		}
		ocpRows = append(ocpRows, or)
	}
	_ = r2.Close()
	for _, or := range ocpRows {
		aad := vault.OCPSourceAAD(or.name)
		pt, err := oldVault.Decrypt(or.ct, or.nonce, aad)
		if err != nil {
			return 0, fmt.Errorf("decrypt ocp %s: %w", or.name, err)
		}
		newCT, newNonce, err := newVault.Encrypt(pt, aad)
		vault.ZeroBytes(pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE ocp_sources SET sk_ciphertext = ?, sk_nonce = ? WHERE id = ?`, newCT, newNonce, or.id); err != nil {
			return 0, err
		}
		rotated++

		if len(or.adminCT) > 0 && len(or.adminNonce) > 0 {
			adminAAD := vault.OCPSourceAdminAAD(or.name)
			apt, err := oldVault.Decrypt(or.adminCT, or.adminNonce, adminAAD)
			if err != nil {
				return 0, fmt.Errorf("decrypt ocp admin %s: %w", or.name, err)
			}
			newAdminCT, newAdminNonce, err := newVault.Encrypt(apt, adminAAD)
			vault.ZeroBytes(apt)
			if err != nil {
				return 0, err
			}
			if _, err := tx.Exec(`UPDATE ocp_sources SET admin_sk_ciphertext = ?, admin_sk_nonce = ? WHERE id = ?`, newAdminCT, newAdminNonce, or.id); err != nil {
				return 0, err
			}
			rotated++
		}
	}

	// 3. tenant_accounts.pwd_*
	type accRow struct {
		id      int64
		cluster string
		tenant  string
		user    string
		ct      []byte
		nonce   []byte
	}
	var accRows []accRow
	r3, err := tx.Query(`
		SELECT a.id, c.cluster_name, t.tenant_name, a.username, a.pwd_ciphertext, a.pwd_nonce
		FROM tenant_accounts a
		JOIN tenants t ON a.tenant_id = t.id
		JOIN clusters c ON t.cluster_id = c.id
		WHERE a.pwd_ciphertext IS NOT NULL AND length(a.pwd_ciphertext) > 0
	`)
	if err != nil {
		return 0, err
	}
	for r3.Next() {
		var ar accRow
		if err := r3.Scan(&ar.id, &ar.cluster, &ar.tenant, &ar.user, &ar.ct, &ar.nonce); err != nil {
			_ = r3.Close()
			return 0, err
		}
		accRows = append(accRows, ar)
	}
	_ = r3.Close()
	for _, ar := range accRows {
		aad := vault.AccountAAD(ar.cluster, ar.tenant, ar.user)
		pt, err := oldVault.Decrypt(ar.ct, ar.nonce, aad)
		if err != nil {
			return 0, fmt.Errorf("decrypt account %s@%s: %w", ar.user, tenantref.Format(ar.cluster, ar.tenant), err)
		}
		newCT, newNonce, err := newVault.Encrypt(pt, aad)
		vault.ZeroBytes(pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE tenant_accounts SET pwd_ciphertext = ?, pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, newCT, newNonce, ar.id); err != nil {
			return 0, err
		}
		rotated++
	}

	// 4. secret_presets.pwd_*
	type presetRow struct {
		name  string
		ct    []byte
		nonce []byte
	}
	var presetRows []presetRow
	r4, err := tx.Query(`SELECT name, pwd_ciphertext, pwd_nonce FROM secret_presets`)
	if err != nil {
		return 0, err
	}
	for r4.Next() {
		var pr presetRow
		if err := r4.Scan(&pr.name, &pr.ct, &pr.nonce); err != nil {
			_ = r4.Close()
			return 0, err
		}
		presetRows = append(presetRows, pr)
	}
	_ = r4.Close()
	for _, pr := range presetRows {
		aad := vault.PresetAAD(pr.name)
		pt, err := oldVault.Decrypt(pr.ct, pr.nonce, aad)
		if err != nil {
			return 0, fmt.Errorf("decrypt preset %s: %w", pr.name, err)
		}
		newCT, newNonce, err := newVault.Encrypt(pt, aad)
		vault.ZeroBytes(pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE secret_presets SET pwd_ciphertext = ?, pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP WHERE name = ?`, newCT, newNonce, pr.name); err != nil {
			return 0, err
		}
		rotated++
	}

	// 5. probe_pools.pwd_*
	type poolRow struct {
		poolType string
		ct       []byte
		nonce    []byte
	}
	var poolRows []poolRow
	r5, err := tx.Query(`SELECT pool_type, pwd_ciphertext, pwd_nonce FROM probe_pools`)
	if err != nil {
		return 0, err
	}
	for r5.Next() {
		var pr poolRow
		if err := r5.Scan(&pr.poolType, &pr.ct, &pr.nonce); err != nil {
			_ = r5.Close()
			return 0, err
		}
		poolRows = append(poolRows, pr)
	}
	_ = r5.Close()
	for _, pr := range poolRows {
		aad := vault.ProbePoolAAD(pr.poolType)
		pt, err := oldVault.Decrypt(pr.ct, pr.nonce, aad)
		if err != nil {
			return 0, fmt.Errorf("decrypt probe_pool %s: %w", pr.poolType, err)
		}
		newCT, newNonce, err := newVault.Encrypt(pt, aad)
		vault.ZeroBytes(pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE probe_pools SET pwd_ciphertext = ?, pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP WHERE pool_type = ?`, newCT, newNonce, pr.poolType); err != nil {
			return 0, err
		}
		rotated++
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rotated, nil
}

type AuditFilter struct {
	Action string
	OSUser string
	Limit  int
}

func (s *Store) InsertAuditLog(e protocol.AuditLogEntry) error {
	if e.DetailJSON == "" {
		e.DetailJSON = "{}"
	}
	_, err := s.db.Exec(`
		INSERT INTO audit_logs (
			os_uid, os_user, role, action, target_cluster, target_tenant,
			target_user, reason, ticket, detail_json, result, error_message
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.OSUID, e.OSUser, e.Role, e.Action, e.TargetCluster, e.TargetTenant,
		e.TargetUser, e.Reason, e.Ticket, e.DetailJSON, e.Result, e.ErrorMessage)
	return err
}

func (s *Store) QueryAuditLogs(f AuditFilter) ([]protocol.AuditLogEntry, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	var conds []string
	var args []any
	if f.Action != "" {
		conds = append(conds, "action = ?")
		args = append(args, f.Action)
	}
	if f.OSUser != "" {
		conds = append(conds, "os_user = ?")
		args = append(args, f.OSUser)
	}
	q := `SELECT id, created_at, os_uid, os_user, role, action, target_cluster, target_tenant, target_user, reason, ticket, detail_json, result, error_message FROM audit_logs`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.AuditLogEntry
	for rows.Next() {
		var e protocol.AuditLogEntry
		if err := rows.Scan(
			&e.ID, &e.CreatedAt, &e.OSUID, &e.OSUser, &e.Role, &e.Action,
			&e.TargetCluster, &e.TargetTenant, &e.TargetUser, &e.Reason, &e.Ticket,
			&e.DetailJSON, &e.Result, &e.ErrorMessage,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UpsertToolVersion(tv protocol.ToolVersionInfo) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if tv.IsDefault {
		if _, err := tx.Exec(`UPDATE tool_versions SET is_default = 0 WHERE tool_kind = ?`, tv.ToolKind); err != nil {
			return err
		}
	}
	isDef := 0
	if tv.IsDefault {
		isDef = 1
	}
	enabled := 1
	if !tv.Enabled {
		enabled = 0
	}
	if tv.OBVersionRange == "" {
		tv.OBVersionRange = "*"
	}
	_, err = tx.Exec(`
		INSERT INTO tool_versions (tool_kind, version_tag, install_dir, java_home, gc_opts, ob_version_range, is_default, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tool_kind, version_tag) DO UPDATE SET
			install_dir = excluded.install_dir,
			java_home = excluded.java_home,
			gc_opts = excluded.gc_opts,
			ob_version_range = excluded.ob_version_range,
			is_default = excluded.is_default,
			enabled = excluded.enabled
	`, tv.ToolKind, tv.VersionTag, tv.InstallDir, tv.JavaHome, tv.GCOpts, tv.OBVersionRange, isDef, enabled)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListToolVersions() ([]protocol.ToolVersionInfo, error) {
	rows, err := s.db.Query(`
		SELECT id, tool_kind, version_tag, install_dir, java_home, gc_opts, ob_version_range, is_default, enabled
		FROM tool_versions ORDER BY tool_kind, is_default DESC, version_tag
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.ToolVersionInfo
	for rows.Next() {
		var t protocol.ToolVersionInfo
		var isDef, enabled int
		if err := rows.Scan(&t.ID, &t.ToolKind, &t.VersionTag, &t.InstallDir, &t.JavaHome, &t.GCOpts, &t.OBVersionRange, &isDef, &enabled); err != nil {
			return nil, err
		}
		t.IsDefault = isDef == 1
		t.Enabled = enabled == 1
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetIgnoredAsset marks a cluster or tenant as ignored in asset gap inspections.
func (s *Store) SetIgnoredAsset(assetType, clusterName, tenantName, reason string) error {
	if assetType != "cluster" && assetType != "tenant" {
		return fmt.Errorf("invalid asset_type %q", assetType)
	}
	if assetType == "cluster" {
		tenantName = ""
	}
	_, err := s.db.Exec(`
		INSERT INTO ignored_assets (asset_type, cluster_name, tenant_name, reason)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(asset_type, cluster_name, tenant_name) DO UPDATE SET
			reason = excluded.reason,
			created_at = CURRENT_TIMESTAMP
	`, assetType, clusterName, tenantName, reason)
	return err
}

func (s *Store) RemoveIgnoredAsset(assetType, clusterName, tenantName string) error {
	if assetType == "cluster" {
		tenantName = ""
	}
	res, err := s.db.Exec(`DELETE FROM ignored_assets WHERE asset_type = ? AND cluster_name = ? AND tenant_name = ?`, assetType, clusterName, tenantName)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("ignored asset %s %s %w", assetType, tenantref.Format(clusterName, tenantName), ErrNotFound)
	}
	return nil
}

func (s *Store) ListIgnoredAssets(assetType string) ([]protocol.IgnoredAssetInfo, error) {
	q := `SELECT asset_type, cluster_name, tenant_name, reason, created_at FROM ignored_assets`
	var args []any
	if assetType != "" {
		q += ` WHERE asset_type = ?`
		args = append(args, assetType)
	}
	q += ` ORDER BY asset_type, cluster_name, tenant_name`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.IgnoredAssetInfo
	for rows.Next() {
		var item protocol.IgnoredAssetInfo
		if err := rows.Scan(&item.AssetType, &item.ClusterName, &item.TenantName, &item.Reason, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

var OpsProbePoolTypes = []string{"readonly", "sync", "monitor", "archive"}

var AllProbePoolTypes = []string{"admin", "readonly", "sync", "monitor", "archive"}

func IsValidProbePoolType(poolType string) bool {
	switch poolType {
	case "admin", "readonly", "sync", "monitor", "archive":
		return true
	default:
		return false
	}
}

func (s *Store) UpsertProbePool(poolType string, itemCount int, ciphertext, nonce []byte) error {
	if !IsValidProbePoolType(poolType) {
		return fmt.Errorf("invalid pool_type %q", poolType)
	}
	_, err := s.db.Exec(`
		INSERT INTO probe_pools (pool_type, item_count, pwd_ciphertext, pwd_nonce, updated_at)
		VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(pool_type) DO UPDATE SET
			item_count = excluded.item_count,
			pwd_ciphertext = excluded.pwd_ciphertext,
			pwd_nonce = excluded.pwd_nonce,
			updated_at = CURRENT_TIMESTAMP
	`, poolType, itemCount, ciphertext, nonce)
	return err
}

func (s *Store) GetProbePool(poolType string) (ciphertext, nonce []byte, itemCount int, found bool, err error) {
	err = s.db.QueryRow(`SELECT pwd_ciphertext, pwd_nonce, item_count FROM probe_pools WHERE pool_type = ?`, poolType).Scan(&ciphertext, &nonce, &itemCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, 0, false, nil
	}
	if err != nil {
		return nil, nil, 0, false, err
	}
	return ciphertext, nonce, itemCount, true, nil
}

func (s *Store) ListProbePools() ([]protocol.ProbePoolInfo, error) {
	rows, err := s.db.Query(`
		SELECT pool_type, item_count, updated_at
		FROM probe_pools
		ORDER BY CASE pool_type
			WHEN 'admin' THEN 1
			WHEN 'readonly' THEN 2
			WHEN 'sync' THEN 3
			WHEN 'monitor' THEN 4
			WHEN 'archive' THEN 5
			ELSE 9
		END, pool_type
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.ProbePoolInfo
	for rows.Next() {
		var p protocol.ProbePoolInfo
		if err := rows.Scan(&p.PoolType, &p.ItemCount, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteProbePool(poolType string) error {
	res, err := s.db.Exec(`DELETE FROM probe_pools WHERE pool_type = ?`, poolType)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("probe pool %q %w", poolType, ErrNotFound)
	}
	return nil
}

// UpdateTenantAccountMeta updates an existing account's role classification and/or default flag without altering credentials.
func (s *Store) UpdateTenantAccountMeta(clusterName, tenantName, username, roleType string, isDefault *bool) error {
	t, _, err := s.GetTenantByKey(clusterName, tenantName)
	if err != nil {
		return err
	}
	if t == nil {
		return fmt.Errorf("tenant %s %w", tenantref.Format(clusterName, tenantName), ErrNotFound)
	}
	acc, err := s.GetAccount(t.ID, username)
	if err != nil {
		return err
	}
	if acc == nil || acc.Username != username {
		return fmt.Errorf("account %s in %s %w", username, tenantref.Format(clusterName, tenantName), ErrNotFound)
	}
	if roleType == "" {
		roleType = acc.RoleType
	}
	defVal := acc.IsDefault
	if isDefault != nil {
		defVal = *isDefault
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	defInt := 0
	if defVal {
		defInt = 1
		if _, err := tx.Exec(`UPDATE tenant_accounts SET is_default = 0 WHERE tenant_id = ? AND role_type = ?`, t.ID, roleType); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`
		UPDATE tenant_accounts
		SET role_type = ?, is_default = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, roleType, defInt, acc.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// GetTenantAccount 按集群名、租户名与精确用户名查询账号记录。
func (s *Store) GetTenantAccount(clusterName, tenantName, username string) (*AccountRecord, error) {
	var r AccountRecord
	var isDef int
	var lv sql.NullTime
	err := s.db.QueryRow(`
		SELECT a.id, a.tenant_id, a.role_type, a.username, a.is_default, a.credential_status,
		       a.pwd_ciphertext, a.pwd_nonce, a.last_verified_at
		FROM tenant_accounts a
		JOIN tenants t ON a.tenant_id = t.id
		JOIN clusters c ON t.cluster_id = c.id
		WHERE c.cluster_name = ? AND t.tenant_name = ? AND t.status != 'missing' AND a.username = ?
	`, clusterName, tenantName, username).Scan(
		&r.ID, &r.TenantID, &r.RoleType, &r.Username, &isDef, &r.CredentialStatus,
		&r.PwdCiphertext, &r.PwdNonce, &lv,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.IsDefault = isDef == 1
	if lv.Valid {
		r.LastVerifiedAt = &lv.Time
	}
	return &r, nil
}

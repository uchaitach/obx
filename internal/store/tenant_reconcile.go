package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"obtool/internal/protocol"
	"obtool/internal/tenantref"
	"obtool/internal/vault"
)

const metaKeyMigrationTenantsReconcileV1 = "schema_migration_tenants_reconcile_v1"

func migrateTenantsReconcile(db *sql.DB) (err error) {
	var done string
	err = db.QueryRow(`SELECT v FROM meta_kv WHERE k = ?`, metaKeyMigrationTenantsReconcileV1).Scan(&done)
	if err == nil && done == "done" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() {
		_, restoreErr := conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
		err = errors.Join(err, restoreErr)
	}()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var ddl string
	if err := tx.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'tenants'`).Scan(&ddl); err != nil {
		return err
	}
	if !strings.Contains(ddl, "'missing'") {
		var seq int64
		if err := tx.QueryRow(`SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'tenants'), 0)`).Scan(&seq); err != nil {
			return err
		}
		for _, query := range []string{
			`CREATE TABLE tenants_new ` + tenantsTableColumns,
			`INSERT INTO tenants_new (id, cluster_id, tenant_name, compat_mode, workload_type, alias, tags, status, onboard_source, created_at, updated_at)
			 SELECT id, cluster_id, tenant_name, compat_mode, workload_type, alias, tags, status, onboard_source, created_at, updated_at FROM tenants`,
			`DROP TABLE tenants`,
			`ALTER TABLE tenants_new RENAME TO tenants`,
		} {
			if _, err := tx.Exec(query); err != nil {
				return fmt.Errorf("rebuild tenants: %w", err)
			}
		}
		if _, err := tx.Exec(`INSERT INTO sqlite_sequence(name, seq) SELECT 'tenants', ? WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'tenants')`, seq); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'tenants'`, seq); err != nil {
			return err
		}
	}
	for _, query := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_live_name ON tenants(cluster_id, tenant_name) WHERE status != 'missing'`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_ob_id ON tenants(cluster_id, ob_tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_ocp_id ON tenants(cluster_id, ocp_tenant_id)`,
	} {
		if _, err := tx.Exec(query); err != nil {
			return err
		}
	}
	var table, parent string
	var rowID sql.NullInt64
	var fk int
	err = tx.QueryRow(`PRAGMA foreign_key_check`).Scan(&table, &rowID, &parent, &fk)
	if err == nil {
		return fmt.Errorf("foreign key check failed: %s row %v references %s (key %d)", table, rowID, parent, fk)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO meta_kv(k, v) VALUES (?, 'done') ON CONFLICT(k) DO UPDATE SET v = excluded.v`, metaKeyMigrationTenantsReconcileV1); err != nil {
		return err
	}
	return tx.Commit()
}

var ErrTenantReconcileStale = errors.New("租户台账已变化，请重新预览对账")

// TenantChange carries the expected local identity and the proposed replacement values.
type TenantChange struct {
	Before        TenantIdentity
	Name          string
	Status        string
	OBTenantID    int64
	OCPTenantID   int64
	MissingReason string
}

type TenantIdentity struct {
	ID          int64
	ClusterID   int64
	ClusterName string
	TenantName  string
	Status      string
	OBTenantID  int64
	OCPTenantID int64
}

func readTenantIdentity(rows interface{ Scan(...any) error }) (TenantIdentity, error) {
	var t TenantIdentity
	err := rows.Scan(&t.ID, &t.ClusterID, &t.ClusterName, &t.TenantName, &t.Status, &t.OBTenantID, &t.OCPTenantID)
	return t, err
}

const tenantIdentityQuery = `SELECT t.id, t.cluster_id, c.cluster_name, t.tenant_name, t.status, t.ob_tenant_id, t.ocp_tenant_id
	FROM tenants t JOIN clusters c ON c.id = t.cluster_id`

func (s *Store) ListTenantIdentities(clusterID int64) ([]TenantIdentity, error) {
	rows, err := s.db.Query(tenantIdentityQuery+` WHERE t.cluster_id = ? ORDER BY t.id`, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []TenantIdentity
	for rows.Next() {
		t, err := readTenantIdentity(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	return list, rows.Err()
}

func (s *Store) ApplyTenantChanges(ctx context.Context, v *vault.Vault, changes []TenantChange) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Clear departing names first. Temporary names preserve cooldowns across swaps.
	staged := make(map[int64]string)
	for _, ch := range changes {
		t := ch.Before
		current, err := readTenantIdentity(tx.QueryRow(tenantIdentityQuery+` WHERE t.id = ?`, t.ID))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if current != t || strings.EqualFold(t.TenantName, "sys") {
			return ErrTenantReconcileStale
		}
		if t.Status == "missing" || (ch.Status != "missing" && t.TenantName == ch.Name) {
			continue
		}
		if ch.Status == "missing" {
			if err := deleteTenantBreakers(tx, t.ClusterName, t.TenantName); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE tenants SET status = 'missing' WHERE id = ?`, t.ID); err != nil {
				return err
			}
			continue
		}
		var temporary string
		if err := tx.QueryRow(`SELECT '~' || hex(randomblob(16))`).Scan(&temporary); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE tenants SET tenant_name = ? WHERE id = ?`, temporary, t.ID); err != nil {
			return err
		}
		if err := renameTenantBreakers(tx, t.ClusterName, t.TenantName, temporary); err != nil {
			return err
		}
		staged[t.ID] = temporary
	}

	for _, ch := range changes {
		t := ch.Before
		if ch.Name != t.TenantName {
			if err := reencryptTenantAccounts(tx, v, t, ch.Name); err != nil {
				return err
			}
			if temporary := staged[t.ID]; temporary != "" {
				if err := deleteTenantBreakers(tx, t.ClusterName, ch.Name); err != nil {
					return err
				}
				if err := renameTenantBreakers(tx, t.ClusterName, temporary, ch.Name); err != nil {
					return err
				}
			}
		}
		_, err := tx.Exec(`
			UPDATE tenants SET tenant_name = ?, status = ?, ob_tenant_id = ?, ocp_tenant_id = ?,
			   missing_at = CASE WHEN ? = 'missing' THEN CURRENT_TIMESTAMP ELSE NULL END,
			   missing_reason = ?, updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, ch.Name, ch.Status, ch.OBTenantID, ch.OCPTenantID, ch.Status, ch.MissingReason, t.ID)
		if err != nil {
			return fmt.Errorf("更新租户 %s: %w", tenantref.Format(t.ClusterName, t.TenantName), err)
		}
	}
	return tx.Commit()
}

func reencryptTenantAccounts(tx *sql.Tx, v *vault.Vault, t TenantIdentity, newName string) error {
	rows, err := tx.Query(`SELECT id, username, pwd_ciphertext, pwd_nonce FROM tenant_accounts WHERE tenant_id = ? AND pwd_ciphertext IS NOT NULL`, t.ID)
	if err != nil {
		return err
	}
	defer rows.Close()

	type encryptedAccount struct {
		id                int64
		ciphertext, nonce []byte
	}
	var accounts []encryptedAccount
	for rows.Next() {
		var a encryptedAccount
		var user string
		if err := rows.Scan(&a.id, &user, &a.ciphertext, &a.nonce); err != nil {
			return err
		}
		if len(a.ciphertext) == 0 {
			continue
		}
		plain, err := v.Decrypt(a.ciphertext, a.nonce, vault.AccountAAD(t.ClusterName, t.TenantName, user))
		if err != nil {
			return fmt.Errorf("解密租户 %s 的账号 %s: %w", tenantref.Format(t.ClusterName, t.TenantName), user, err)
		}
		a.ciphertext, a.nonce, err = v.Encrypt(plain, vault.AccountAAD(t.ClusterName, newName, user))
		vault.ZeroBytes(plain)
		if err != nil {
			return err
		}
		accounts = append(accounts, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range accounts {
		if _, err := tx.Exec(`UPDATE tenant_accounts SET pwd_ciphertext = ?, pwd_nonce = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, a.ciphertext, a.nonce, a.id); err != nil {
			return err
		}
	}
	return nil
}

func deleteTenantBreakers(tx *sql.Tx, cluster, name string) error {
	_, err := tx.Exec(`DELETE FROM auth_circuit_breakers WHERE cluster_name = ? AND tenant_name = ?`, cluster, name)
	return err
}

func renameTenantBreakers(tx *sql.Tx, cluster, oldName, newName string) error {
	_, err := tx.Exec(`UPDATE auth_circuit_breakers SET tenant_name = ? WHERE cluster_name = ? AND tenant_name = ?`, newName, cluster, oldName)
	return err
}

func deleteTenantTx(tx *sql.Tx, id int64, cluster, name string, missing bool) (accounts, tasks int, err error) {
	if err := tx.QueryRow(`SELECT COUNT(*) FROM tenant_accounts WHERE tenant_id = ?`, id).Scan(&accounts); err != nil {
		return 0, 0, err
	}
	res, err := tx.Exec(`DELETE FROM transfer_tasks WHERE tenant_id = ?`, id)
	if err != nil {
		return 0, 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	// A missing row can share its name with a new live tenant whose cooldown must survive.
	_, err = tx.Exec(`DELETE FROM auth_circuit_breakers WHERE cluster_name = ? AND tenant_name = ?
		AND (NOT ? OR NOT EXISTS (SELECT 1 FROM tenants t JOIN clusters c ON c.id = t.cluster_id
			WHERE c.cluster_name = ? AND t.tenant_name = ? AND t.status != 'missing'))`, cluster, name, missing, cluster, name)
	if err != nil {
		return 0, 0, err
	}
	_, err = tx.Exec(`DELETE FROM tenants WHERE id = ?`, id)
	return accounts, int(n), err
}

var ErrTenantPurgeIneligible = errors.New("只能清理已失效的业务租户")
var ErrTenantHasRunningTransfers = errors.New("租户仍有运行中的导数任务，请先结束任务")

func (s *Store) PurgeMissingTenants(ctx context.Context, ids []int64) (protocol.TenantPurgeResp, error) {
	var resp protocol.TenantPurgeResp
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return resp, err
	}
	defer tx.Rollback()
	seen := make(map[int64]bool)
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		t, err := readTenantIdentity(tx.QueryRow(tenantIdentityQuery+` WHERE t.id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.TenantPurgeResp{}, fmt.Errorf("%w: 编号 %d 不存在", ErrTenantPurgeIneligible, id)
		}
		if err != nil {
			return protocol.TenantPurgeResp{}, err
		}
		if t.Status != "missing" || strings.EqualFold(t.TenantName, "sys") {
			return protocol.TenantPurgeResp{}, fmt.Errorf("%w: %s", ErrTenantPurgeIneligible, tenantref.Format(t.ClusterName, t.TenantName))
		}
		var running bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM transfer_tasks WHERE tenant_id = ? AND status = 'running')`, id).Scan(&running); err != nil {
			return protocol.TenantPurgeResp{}, err
		}
		if running {
			return protocol.TenantPurgeResp{}, fmt.Errorf("%w: %s", ErrTenantHasRunningTransfers, tenantref.Format(t.ClusterName, t.TenantName))
		}
		accounts, tasks, err := deleteTenantTx(tx, id, t.ClusterName, t.TenantName, true)
		if err != nil {
			return protocol.TenantPurgeResp{}, err
		}
		resp.DeletedTenants++
		resp.DeletedAccounts += accounts
		resp.DeletedTasks += tasks
	}
	if err := tx.Commit(); err != nil {
		return protocol.TenantPurgeResp{}, err
	}
	return resp, nil
}

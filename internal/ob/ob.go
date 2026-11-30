package ob

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

type DiscoveredTenant struct {
	TenantName string
	CompatMode string
}

type DiscoveredUser struct {
	Username         string
	SuggestedRole    string
	PrivilegeSummary string
}

func ParseMajorVersion(obVersion string) int {
	v := strings.TrimPrefix(strings.TrimSpace(obVersion), "v")
	parts := strings.Split(v, ".")
	if len(parts) == 0 {
		return 4
	}
	m, err := strconv.Atoi(parts[0])
	if err != nil {
		return 4
	}
	return m
}

func BuildOBProxyUser(username, tenantName, clusterName string) string {
	return fmt.Sprintf("%s@%s#%s", username, tenantName, clusterName)
}

func BuildDSN(host string, port int, username, tenantName, clusterName, password, database string) string {
	fullUser := BuildOBProxyUser(username, tenantName, clusterName)
	dbPart := ""
	if database != "" {
		dbPart = database
	}
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?timeout=5s&readTimeout=15s&writeTimeout=15s&parseTime=true",
		fullUser, password, host, port, dbPart)
}

func OpenDB(ctx context.Context, host string, port int, username, tenantName, clusterName, password, database string) (*sql.DB, error) {
	dsn := BuildDSN(host, port, username, tenantName, clusterName, password, database)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetConnMaxLifetime(2 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func PingCredential(ctx context.Context, host string, port int, username, tenantName, clusterName, compatMode, password string) error {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sess, err := OpenSession(cctx, ConnConfig{
		Host:        host,
		Port:        port,
		ClusterName: clusterName,
		TenantName:  tenantName,
		CompatMode:  compatMode,
		Username:    username,
		Password:    password,
	})
	if err != nil {
		return err
	}
	return sess.Close()
}

func DetectOBVersion(ctx context.Context, db *sql.DB) (string, error) {
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT VERSION()`).Scan(&raw); err != nil {
		return "", err
	}
	// OceanBase VERSION() looks like "5.7.25-OceanBase_CE-v4.3.5.0-..." or "OceanBase 4.2.5.0".
	// Skip leading MySQL protocol compat prefix ("5.7.25") by returning the last valid OB version token
	// (preferring tokens after "OceanBase").
	afterOB := raw
	if idx := strings.Index(strings.ToLower(raw), "oceanbase"); idx >= 0 {
		afterOB = raw[idx:]
	}
	for _, segment := range []string{afterOB, raw} {
		for _, tok := range strings.FieldsFunc(segment, func(r rune) bool {
			return r == '-' || r == ' ' || r == '_'
		}) {
			t := strings.TrimPrefix(tok, "v")
			if len(t) >= 3 && t[0] >= '2' && t[0] <= '9' && strings.Contains(t, ".") {
				return t, nil
			}
		}
	}
	return raw, nil
}

func ListTenantsFromSys(ctx context.Context, sysDB *sql.DB, obMajor int) ([]DiscoveredTenant, error) {
	var query string
	if obMajor >= 4 {
		query = `SELECT TENANT_NAME, LOWER(COMPATIBILITY_MODE) FROM oceanbase.DBA_OB_TENANTS WHERE TENANT_TYPE = 'USER' AND STATUS = 'NORMAL'`
	} else {
		query = `SELECT tenant_name, CASE compatibility_mode WHEN 1 THEN 'oracle' ELSE 'mysql' END FROM oceanbase.__all_tenant WHERE tenant_id > 1000`
	}
	rows, err := sysDB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DiscoveredTenant
	for rows.Next() {
		var dt DiscoveredTenant
		if err := rows.Scan(&dt.TenantName, &dt.CompatMode); err != nil {
			return nil, err
		}
		if dt.CompatMode != "oracle" {
			dt.CompatMode = "mysql"
		}
		out = append(out, dt)
	}
	return out, rows.Err()
}

func CheckLockoutThreshold(ctx context.Context, sess Session, compatMode string) int {
	const safeDefault = 5
	if IsOracleCompat(compatMode) {
		res, err := sess.Query(ctx, `SELECT LIMIT FROM DBA_PROFILES WHERE PROFILE = 'DEFAULT' AND RESOURCE_NAME = 'FAILED_LOGIN_ATTEMPTS'`)
		if err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
			val := strings.TrimSpace(res.Rows[0][0].String())
			if strings.EqualFold(val, "UNLIMITED") {
				return 100
			}
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				return n
			}
		}
		return safeDefault
	}

	res, err := sess.Query(ctx, `SHOW VARIABLES LIKE 'connection_control_failed_connections_threshold'`)
	if err == nil && len(res.Rows) > 0 && len(res.Rows[0]) >= 2 {
		val := strings.TrimSpace(res.Rows[0][1].String())
		if n, err := strconv.Atoi(val); err == nil {
			if n == 0 {
				return 100
			}
			return n
		}
	}
	return safeDefault
}

func ListUsersInTenant(ctx context.Context, sess Session, compatMode string) ([]DiscoveredUser, error) {
	if IsOracleCompat(compatMode) {
		res, err := sess.Query(ctx, `SELECT USERNAME FROM ALL_USERS WHERE USERNAME NOT IN ('SYS', 'PUBLIC', 'ORAAUDITOR', 'LBACSYS') ORDER BY USERNAME`)
		if err != nil {
			return nil, err
		}
		var out []DiscoveredUser
		for _, row := range res.Rows {
			if len(row) == 0 {
				continue
			}
			u := row[0].String()
			out = append(out, DiscoveredUser{
				Username:      u,
				SuggestedRole: ClassifyUserRole(u, ""),
			})
		}
		return out, nil
	}

	res, err := sess.Query(ctx, `SELECT DISTINCT User FROM mysql.user WHERE User NOT IN ('root', 'oceanbase', 'OBProxy', '') ORDER BY User`)
	if err != nil {
		return nil, err
	}

	var users []string
	for _, row := range res.Rows {
		if len(row) == 0 {
			continue
		}
		users = append(users, row[0].String())
	}

	var out []DiscoveredUser
	for _, u := range users {
		privSummary := fetchMySQLGrantSummary(ctx, sess, u)
		out = append(out, DiscoveredUser{
			Username:         u,
			SuggestedRole:    ClassifyUserRole(u, privSummary),
			PrivilegeSummary: privSummary,
		})
	}
	return out, nil
}

func fetchMySQLGrantSummary(ctx context.Context, sess Session, username string) string {
	res, err := sess.Query(ctx, fmt.Sprintf("SHOW GRANTS FOR '%s'@'%%'", strings.ReplaceAll(username, "'", "")))
	if err != nil {
		return ""
	}
	var grants []string
	for _, row := range res.Rows {
		if len(row) > 0 {
			grants = append(grants, row[0].String())
		}
	}
	return strings.Join(grants, "; ")
}

// ClassifyUserRole infers a standard role label from grant characteristics and username patterns.
func ClassifyUserRole(username, privSummary string) string {
	upperPriv := strings.ToUpper(privSummary)
	lowerName := strings.ToLower(username)

	if lowerName == "root" || lowerName == "sys" || strings.Contains(upperPriv, "ALL PRIVILEGES") {
		return "admin"
	}
	if strings.Contains(upperPriv, "REPLICATION") || strings.HasPrefix(lowerName, "sync") || strings.Contains(lowerName, "_sync") {
		return "sync"
	}
	if strings.HasPrefix(lowerName, "mon") || strings.Contains(lowerName, "monitor") {
		return "monitor"
	}
	if strings.HasPrefix(lowerName, "arch") || strings.Contains(lowerName, "archive") {
		return "archive"
	}
	hasWrite := strings.Contains(upperPriv, "INSERT") || strings.Contains(upperPriv, "UPDATE") || strings.Contains(upperPriv, "DELETE")
	if hasWrite {
		return "biz"
	}
	if strings.Contains(upperPriv, "SELECT") || strings.HasPrefix(lowerName, "ro") || strings.Contains(lowerName, "view") || strings.Contains(lowerName, "read") {
		return "readonly"
	}
	return "biz"
}

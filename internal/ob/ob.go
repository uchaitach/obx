package ob

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

type DiscoveredTenant struct {
	OBTenantID   int64
	OCPTenantID  int64
	Status       string
	InRecycleBin bool
	Locked       bool
	TenantName   string
	CompatMode   string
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
	return BuildDSNWithAttrs(host, port, username, tenantName, clusterName, password, database, nil)
}

// BuildDSNWithAttrs builds a MySQL DSN with connectionAttributes (always including program_name:obx).
func BuildDSNWithAttrs(host string, port int, username, tenantName, clusterName, password, database string, extraAttrs map[string]string) string {
	return BuildDSNWithOptions(host, port, username, tenantName, clusterName, password, database, extraAttrs, 0)
}

// BuildDSNWithOptions builds a MySQL DSN with connectionAttributes and optional readTimeout override.
func BuildDSNWithOptions(host string, port int, username, tenantName, clusterName, password, database string, extraAttrs map[string]string, readTimeout time.Duration) string {
	fullUser := BuildOBProxyUser(username, tenantName, clusterName)
	dbPart := ""
	if database != "" {
		dbPart = database
	}
	attrs := map[string]string{
		"program_name": "obx",
	}
	for k, v := range extraAttrs {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			attrs[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, k+":"+attrs[k])
	}
	attrVal := url.QueryEscape(strings.Join(pairs, ","))
	rt := "15s"
	if readTimeout > 0 {
		rt = readTimeout.Round(time.Second).String()
		if rt == "0s" {
			rt = "1s"
		}
	}
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?timeout=5s&readTimeout=%s&writeTimeout=15s&parseTime=true&connectionAttributes=%s",
		fullUser, password, host, port, dbPart, rt, attrVal)
}

func OpenDB(ctx context.Context, host string, port int, username, tenantName, clusterName, password, database string) (*sql.DB, error) {
	return OpenDBWithTimeout(ctx, host, port, username, tenantName, clusterName, password, database, 0)
}

func OpenDBWithTimeout(ctx context.Context, host string, port int, username, tenantName, clusterName, password, database string, readTimeout time.Duration) (*sql.DB, error) {
	dsn := BuildDSNWithOptions(host, port, username, tenantName, clusterName, password, database, nil, readTimeout)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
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
	return ListTenantsFromSysSession(ctx, WrapSQLDB(sysDB), obMajor)
}

// ListTenantsFromSysSession discovers user tenants through a guarded ob.Session on sys.
func ListTenantsFromSysSession(ctx context.Context, sess Session, obMajor int) ([]DiscoveredTenant, error) {
	all, err := ListTenantsFromSysAllStates(ctx, sess, obMajor)
	if err != nil {
		return nil, err
	}
	var out []DiscoveredTenant
	for _, t := range all {
		if t.MissingReason() != "" || (obMajor >= 4 && t.Status != "NORMAL") {
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

func (t DiscoveredTenant) ReportStatus() string {
	if t.Locked && (t.Status == "" || t.Status == "NORMAL") {
		return "LOCKED"
	}
	return t.Status
}

func (t DiscoveredTenant) MissingReason() string {
	switch NormalizeTenantStatus(t.Status) {
	case "RECYCLEBIN", "RECYCLE_BIN", "IN_RECYCLEBIN":
		return "recyclebin"
	}
	if t.InRecycleBin {
		return "recyclebin"
	}
	switch NormalizeTenantStatus(t.Status) {
	case "DROPPING", "DELETING":
		return "dropping"
	}
	return ""
}

func NormalizeTenantStatus(status string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(status)), "TENANT_STATUS_")
}

func ListTenantsFromSysAllStates(ctx context.Context, sess Session, obMajor int) ([]DiscoveredTenant, error) {
	const legacy = `SELECT tenant_id, tenant_name, CASE compatibility_mode WHEN 1 THEN 'oracle' ELSE 'mysql' END, status, 'NO' FROM oceanbase.__all_tenant WHERE tenant_id > 1000`
	const query = `SELECT TENANT_ID, TENANT_NAME, LOWER(COMPATIBILITY_MODE), STATUS, %s FROM oceanbase.DBA_OB_TENANTS WHERE TENANT_TYPE = 'USER'`
	statement := legacy
	readRecycleBin := obMajor < 4
	if obMajor >= 4 {
		statement = fmt.Sprintf(query, "IN_RECYCLEBIN")
	}
	res, err := sess.Query(ctx, statement)
	var myErr *mysql.MySQLError
	// Some OB 4.x views omit IN_RECYCLEBIN; query the recycle bin separately.
	if obMajor >= 4 && errors.As(err, &myErr) && myErr.Number == 1054 && strings.Contains(strings.ToUpper(myErr.Message), "IN_RECYCLEBIN") {
		res, err = sess.Query(ctx, fmt.Sprintf(query, "'NO'"))
		readRecycleBin = true
	}
	if err != nil {
		return nil, err
	}
	inRecycleBin := make(map[string]bool)
	if readRecycleBin && len(res.Rows) > 0 {
		recycle, err := sess.Query(ctx, "SHOW RECYCLEBIN")
		if err != nil {
			return nil, fmt.Errorf("list tenant recycle bin: %w", err)
		}
		for _, row := range recycle.Rows {
			if len(row) < 3 {
				return nil, fmt.Errorf("unexpected SHOW RECYCLEBIN result")
			}
			if strings.EqualFold(row[2].String(), "TENANT") {
				inRecycleBin[row[0].String()] = true
			}
		}
	}
	out := make([]DiscoveredTenant, 0, len(res.Rows))
	for _, row := range res.Rows {
		if len(row) != 5 {
			return nil, fmt.Errorf("unexpected tenant metadata: expected 5 columns, got %d", len(row))
		}
		id, err := strconv.ParseInt(row[0].String(), 10, 64)
		name := row[1].String()
		if err != nil || id <= 0 || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("invalid tenant identity returned by sys")
		}
		if strings.EqualFold(name, "sys") {
			continue
		}
		t := DiscoveredTenant{
			OBTenantID: id, TenantName: name, CompatMode: strings.ToLower(row[2].String()),
			Status: NormalizeTenantStatus(row[3].String()), InRecycleBin: strings.EqualFold(row[4].String(), "YES") || inRecycleBin[name],
		}
		if t.CompatMode != "oracle" {
			t.CompatMode = "mysql"
		}
		out = append(out, t)
	}
	return out, nil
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
	policy := GetGovernancePolicy()
	if IsOracleCompat(compatMode) {
		res, err := sess.Query(ctx, `SELECT USERNAME FROM ALL_USERS ORDER BY USERNAME`)
		if err != nil {
			return nil, err
		}
		var out []DiscoveredUser
		for _, row := range res.Rows {
			if len(row) == 0 {
				continue
			}
			u := row[0].String()
			if u == "" {
				continue
			}
			if filtered, _ := policy.ShouldFilterUser("oracle", u); filtered {
				continue
			}
			role, _ := ClassifyUserRoleWithPolicy(u, "", policy)
			out = append(out, DiscoveredUser{
				Username:      u,
				SuggestedRole: role,
			})
		}
		return out, nil
	}

	res, err := sess.Query(ctx, `SELECT User, Host FROM mysql.user WHERE User != '' ORDER BY User, Host`)
	if err != nil {
		return nil, err
	}

	var users []string
	hostsByUser := make(map[string][]string)
	for _, row := range res.Rows {
		if len(row) == 0 {
			continue
		}
		u := row[0].String()
		if u == "" {
			continue
		}
		host := "%"
		if len(row) >= 2 && strings.TrimSpace(row[1].String()) != "" {
			host = strings.TrimSpace(row[1].String())
		}
		if _, seen := hostsByUser[u]; !seen {
			users = append(users, u)
		}
		hostsByUser[u] = append(hostsByUser[u], host)
	}

	var out []DiscoveredUser
	for _, u := range users {
		if filtered, _ := policy.ShouldFilterUser("mysql", u); filtered {
			continue
		}
		privSummary := fetchMySQLGrantSummary(ctx, sess, u, hostsByUser[u])
		role, _ := ClassifyUserRoleWithPolicy(u, privSummary, policy)
		out = append(out, DiscoveredUser{
			Username:         u,
			SuggestedRole:    role,
			PrivilegeSummary: privSummary,
		})
	}
	return out, nil
}

func fetchMySQLGrantSummary(ctx context.Context, sess Session, username string, hosts []string) string {
	if len(hosts) == 0 {
		hosts = []string{"%"}
	}
	safeUser := strings.ReplaceAll(username, "'", "''")
	seen := make(map[string]bool)
	var grants []string
	for _, h := range hosts {
		safeHost := strings.ReplaceAll(h, "'", "''")
		res, err := sess.Query(ctx, fmt.Sprintf("SHOW GRANTS FOR '%s'@'%s'", safeUser, safeHost))
		if err != nil {
			continue
		}
		for _, row := range res.Rows {
			if len(row) > 0 {
				g := row[0].String()
				if g != "" && !seen[g] {
					seen[g] = true
					grants = append(grants, g)
				}
			}
		}
	}
	return strings.Join(grants, "; ")
}

// ClassifyUserRole infers a standard role label from grant characteristics and username patterns.
func ClassifyUserRole(username, privSummary string) string {
	role, _ := ClassifyUserRoleWithPolicy(username, privSummary, GetGovernancePolicy())
	return role
}

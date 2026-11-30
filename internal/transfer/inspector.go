package transfer

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/transfer/quickexport"
)

type DBConnParams struct {
	Host        string
	Port        int
	ClusterName string
	TenantName  string
	CompatMode  string
	Username    string
	Password    string
	Database    string
}

func openInspectSession(ctx context.Context, p DBConnParams) (ob.Session, error) {
	return ob.OpenSession(ctx, ob.ConnConfig{
		Host:        p.Host,
		Port:        p.Port,
		ClusterName: p.ClusterName,
		TenantName:  p.TenantName,
		CompatMode:  p.CompatMode,
		Username:    p.Username,
		Password:    p.Password,
		Database:    p.Database,
	})
}

func InspectDatabases(ctx context.Context, p DBConnParams) ([]string, error) {
	dbs, _, err := InspectDatabasesWithOptions(ctx, p, false)
	return dbs, err
}

// InspectDatabasesWithOptions discovers tenant databases/schemas, applying global filter policy unless includeFiltered is true.
func InspectDatabasesWithOptions(ctx context.Context, p DBConnParams, includeFiltered bool) ([]string, int, error) {
	sess, err := openInspectSession(ctx, p)
	if err != nil {
		return nil, 0, err
	}
	defer sess.Close()

	policy := ob.GetGovernancePolicy()
	filteredCount := 0
	var out []string

	if ob.IsOracleCompat(p.CompatMode) {
		res, err := sess.Query(ctx, `SELECT USERNAME FROM ALL_USERS ORDER BY USERNAME`)
		if err != nil {
			// Fallback to current user schema
			if p.Username != "" {
				return []string{strings.ToUpper(p.Username)}, 0, nil
			}
			return nil, 0, err
		}
		for _, row := range res.Rows {
			if len(row) == 0 {
				continue
			}
			u := row[0].String()
			if u == "" {
				continue
			}
			if !includeFiltered {
				if filtered, _ := policy.ShouldFilterDB("oracle", u); filtered {
					filteredCount++
					continue
				}
			}
			out = append(out, u)
		}
		if len(out) == 0 && p.Username != "" {
			out = append(out, strings.ToUpper(p.Username))
		}
		return out, filteredCount, nil
	}

	res, err := sess.Query(ctx, `SHOW DATABASES`)
	if err != nil {
		return nil, 0, err
	}
	for _, row := range res.Rows {
		if len(row) == 0 {
			continue
		}
		name := row[0].String()
		if name == "" {
			continue
		}
		if !includeFiltered {
			if filtered, _ := policy.ShouldFilterDB("mysql", name); filtered {
				filteredCount++
				continue
			}
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, filteredCount, nil
}

func InspectObjects(ctx context.Context, p DBConnParams, database string, objectTypes []string) ([]protocol.DBObjectInfo, error) {
	sess, err := openInspectSession(ctx, p)
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	wantTypes := make(map[string]bool)
	if len(objectTypes) == 0 {
		wantTypes["TABLE"] = true
	} else {
		for _, t := range objectTypes {
			wantTypes[strings.ToUpper(strings.TrimSpace(t))] = true
		}
	}

	var out []protocol.DBObjectInfo
	if ob.IsOracleCompat(p.CompatMode) {
		schema := strings.ToUpper(strings.TrimSpace(database))
		if schema == "" {
			schema = strings.ToUpper(p.Username)
		}
		if wantTypes["TABLE"] {
			res, err := sess.Query(ctx, fmt.Sprintf(`SELECT TABLE_NAME, COALESCE(NUM_ROWS, 0) FROM ALL_TABLES WHERE OWNER = '%s' ORDER BY TABLE_NAME`, escapeSQLSingle(schema)))
			if err == nil {
				for _, row := range res.Rows {
					if len(row) >= 2 {
						est, _ := strconv.ParseInt(strings.TrimSpace(row[1].String()), 10, 64)
						out = append(out, protocol.DBObjectInfo{ObjectType: "TABLE", ObjectName: row[0].String(), EstRows: est})
					}
				}
			}
		}
		var otherTypes []string
		for typ := range wantTypes {
			if typ != "TABLE" {
				otherTypes = append(otherTypes, "'"+escapeSQLSingle(typ)+"'")
			}
		}
		if len(otherTypes) > 0 {
			res, err := sess.Query(ctx, fmt.Sprintf(`SELECT OBJECT_TYPE, OBJECT_NAME FROM ALL_OBJECTS WHERE OWNER = '%s' AND OBJECT_TYPE IN (%s) ORDER BY OBJECT_TYPE, OBJECT_NAME`,
				escapeSQLSingle(schema), strings.Join(otherTypes, ",")))
			if err == nil {
				for _, row := range res.Rows {
					if len(row) >= 2 {
						out = append(out, protocol.DBObjectInfo{ObjectType: strings.ToUpper(row[0].String()), ObjectName: row[1].String()})
					}
				}
			}
		}
		return out, nil
	}

	// MySQL mode
	dbEsc := escapeSQLSingle(database)
	if wantTypes["TABLE"] || wantTypes["VIEW"] {
		res, err := sess.Query(ctx, fmt.Sprintf(
			`SELECT TABLE_NAME, TABLE_TYPE, COALESCE(TABLE_ROWS, 0) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '%s' ORDER BY TABLE_NAME`, dbEsc))
		if err == nil {
			for _, row := range res.Rows {
				if len(row) < 3 {
					continue
				}
				name, ttype := row[0].String(), row[1].String()
				est, _ := strconv.ParseInt(strings.TrimSpace(row[2].String()), 10, 64)
				objType := "TABLE"
				if strings.Contains(strings.ToUpper(ttype), "VIEW") {
					objType = "VIEW"
				}
				if wantTypes[objType] {
					out = append(out, protocol.DBObjectInfo{ObjectType: objType, ObjectName: name, EstRows: est})
				}
			}
		} else if wantTypes["TABLE"] {
			// Fallback to SHOW TABLES
			res2, err2 := sess.Query(ctx, fmt.Sprintf("SHOW TABLES FROM `%s`", strings.ReplaceAll(database, "`", "``")))
			if err2 == nil {
				for _, row := range res2.Rows {
					if len(row) > 0 {
						out = append(out, protocol.DBObjectInfo{ObjectType: "TABLE", ObjectName: row[0].String()})
					}
				}
			}
		}
	}
	if wantTypes["PROCEDURE"] || wantTypes["FUNCTION"] {
		res, err := sess.Query(ctx, fmt.Sprintf(
			`SELECT ROUTINE_TYPE, ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '%s' ORDER BY ROUTINE_NAME`, dbEsc))
		if err == nil {
			for _, row := range res.Rows {
				if len(row) >= 2 {
					rt := strings.ToUpper(row[0].String())
					if wantTypes[rt] {
						out = append(out, protocol.DBObjectInfo{ObjectType: rt, ObjectName: row[1].String()})
					}
				}
			}
		}
	}
	if wantTypes["TRIGGER"] {
		res, err := sess.Query(ctx, fmt.Sprintf(
			`SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '%s' ORDER BY TRIGGER_NAME`, dbEsc))
		if err == nil {
			for _, row := range res.Rows {
				if len(row) > 0 {
					out = append(out, protocol.DBObjectInfo{ObjectType: "TRIGGER", ObjectName: row[0].String()})
				}
			}
		}
	}
	return out, nil
}

func ValidateObjects(ctx context.Context, p DBConnParams, database, objectType string, names []string) (*protocol.ValidateObjectsResp, error) {
	if strings.TrimSpace(objectType) == "" {
		objectType = "TABLE"
	}
	all, err := InspectObjects(ctx, p, database, []string{objectType})
	if err != nil {
		return nil, err
	}
	index := make(map[string]protocol.DBObjectInfo, len(all))
	for _, o := range all {
		index[strings.ToLower(o.ObjectName)] = o
	}
	resp := &protocol.ValidateObjectsResp{}
	seen := make(map[string]bool)
	for _, raw := range names {
		n := strings.TrimSpace(raw)
		if n == "" {
			continue
		}
		key := strings.ToLower(n)
		if seen[key] {
			continue
		}
		seen[key] = true
		if info, ok := index[key]; ok {
			resp.Valid = append(resp.Valid, info)
		} else {
			resp.Missing = append(resp.Missing, n)
		}
	}
	return resp, nil
}

func ValidateQuerySQL(ctx context.Context, p DBConnParams, querySQL string, isViewer bool) error {
	q := strings.TrimSpace(querySQL)
	if q == "" {
		return fmt.Errorf("自定义 SQL 不能为空")
	}
	if !quickexport.IsReadOnlySQL(q) {
		if isViewer {
			return fmt.Errorf("只读角色(viewer)严禁执行非只读 SQL 导出")
		}
		return fmt.Errorf("--query-sql 仅允许单条只读查询语句（SELECT/WITH）")
	}
	sess, err := openInspectSession(ctx, p)
	if err != nil {
		return fmt.Errorf("连接目标租户失败: %w", err)
	}
	defer sess.Close()

	cleanQ := strings.TrimRight(q, "; ")
	if ob.IsOracleCompat(p.CompatMode) {
		if _, err = sess.Exec(ctx, "EXPLAIN PLAN FOR "+cleanQ); err != nil {
			return fmt.Errorf("SQL 语法或权限预检失败 (EXPLAIN): %w", err)
		}
		return nil
	}
	if _, err = sess.Query(ctx, "EXPLAIN "+cleanQ); err != nil {
		return fmt.Errorf("SQL 语法或权限预检失败 (EXPLAIN): %w", err)
	}
	return nil
}

// InspectOracleLOBColumns detects LOB/RAW columns in target Oracle tables so quickexport can warn users.
func InspectOracleLOBColumns(ctx context.Context, p DBConnParams, database string, tableNames []string) ([]string, error) {
	if !ob.IsOracleCompat(p.CompatMode) {
		return nil, nil
	}
	sess, err := openInspectSession(ctx, p)
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	schema := strings.ToUpper(strings.TrimSpace(database))
	if schema == "" {
		schema = strings.ToUpper(p.Username)
	}
	q := fmt.Sprintf(
		`SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM ALL_TAB_COLUMNS WHERE OWNER = '%s' AND DATA_TYPE IN ('BLOB','CLOB','NCLOB','BFILE','RAW','LONG RAW')`,
		escapeSQLSingle(schema),
	)
	if len(tableNames) > 0 {
		quoted := make([]string, 0, len(tableNames))
		for _, t := range tableNames {
			tn := strings.ToUpper(strings.TrimSpace(t))
			if tn != "" {
				quoted = append(quoted, "'"+escapeSQLSingle(tn)+"'")
			}
		}
		if len(quoted) > 0 {
			q += " AND TABLE_NAME IN (" + strings.Join(quoted, ",") + ")"
		}
	}
	q += " ORDER BY TABLE_NAME, COLUMN_NAME"

	res, err := sess.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, row := range res.Rows {
		if len(row) >= 3 {
			found = append(found, fmt.Sprintf("%s.%s(%s)", row[0].String(), row[1].String(), row[2].String()))
		}
	}
	return found, nil
}

func escapeSQLSingle(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

package transfer

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/transfer/quickexport"
)

var mysqlSystemDBs = map[string]bool{
	"information_schema": true,
	"mysql":              true,
	"oceanbase":          true,
	"performance_schema": true,
	"sys":                true,
	"__recyclebin":       true,
	"__public":           true,
}

var oracleSystemSchemas = map[string]bool{
	"SYS":        true,
	"PUBLIC":     true,
	"ORAAUDITOR": true,
	"LBACSYS":    true,
	"OCEANBASE":  true,
}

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

func openInspectDB(ctx context.Context, p DBConnParams) (*sql.DB, error) {
	return ob.OpenDB(ctx, p.Host, p.Port, p.Username, p.TenantName, p.ClusterName, p.Password, p.Database)
}

func InspectDatabases(ctx context.Context, p DBConnParams) ([]string, error) {
	db, err := openInspectDB(ctx, p)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	var out []string
	if strings.EqualFold(p.CompatMode, "oracle") {
		rows, err := db.QueryContext(ctx, `SELECT USERNAME FROM ALL_USERS ORDER BY USERNAME`)
		if err != nil {
			// Fallback to current user schema
			if p.Username != "" {
				return []string{strings.ToUpper(p.Username)}, nil
			}
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var u string
			if err := rows.Scan(&u); err == nil {
				if !oracleSystemSchemas[strings.ToUpper(u)] {
					out = append(out, u)
				}
			}
		}
		if len(out) == 0 && p.Username != "" {
			out = append(out, strings.ToUpper(p.Username))
		}
		return out, nil
	}

	rows, err := db.QueryContext(ctx, `SHOW DATABASES`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			if !mysqlSystemDBs[strings.ToLower(name)] {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out, rows.Err()
}

func InspectObjects(ctx context.Context, p DBConnParams, database string, objectTypes []string) ([]protocol.DBObjectInfo, error) {
	db, err := openInspectDB(ctx, p)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	wantTypes := make(map[string]bool)
	if len(objectTypes) == 0 {
		wantTypes["TABLE"] = true
	} else {
		for _, t := range objectTypes {
			wantTypes[strings.ToUpper(strings.TrimSpace(t))] = true
		}
	}

	var out []protocol.DBObjectInfo
	if strings.EqualFold(p.CompatMode, "oracle") {
		schema := strings.ToUpper(strings.TrimSpace(database))
		if schema == "" {
			schema = strings.ToUpper(p.Username)
		}
		if wantTypes["TABLE"] {
			rows, err := db.QueryContext(ctx, fmt.Sprintf(`SELECT TABLE_NAME, COALESCE(NUM_ROWS, 0) FROM ALL_TABLES WHERE OWNER = '%s' ORDER BY TABLE_NAME`, escapeSQLSingle(schema)))
			if err == nil {
				for rows.Next() {
					var name string
					var est int64
					if err := rows.Scan(&name, &est); err == nil {
						out = append(out, protocol.DBObjectInfo{ObjectType: "TABLE", ObjectName: name, EstRows: est})
					}
				}
				_ = rows.Close()
			}
		}
		var otherTypes []string
		for typ := range wantTypes {
			if typ != "TABLE" {
				otherTypes = append(otherTypes, "'"+escapeSQLSingle(typ)+"'")
			}
		}
		if len(otherTypes) > 0 {
			rows, err := db.QueryContext(ctx, fmt.Sprintf(`SELECT OBJECT_TYPE, OBJECT_NAME FROM ALL_OBJECTS WHERE OWNER = '%s' AND OBJECT_TYPE IN (%s) ORDER BY OBJECT_TYPE, OBJECT_NAME`,
				escapeSQLSingle(schema), strings.Join(otherTypes, ",")))
			if err == nil {
				for rows.Next() {
					var typ, name string
					if err := rows.Scan(&typ, &name); err == nil {
						out = append(out, protocol.DBObjectInfo{ObjectType: strings.ToUpper(typ), ObjectName: name})
					}
				}
				_ = rows.Close()
			}
		}
		return out, nil
	}

	// MySQL mode
	dbEsc := escapeSQLSingle(database)
	if wantTypes["TABLE"] || wantTypes["VIEW"] {
		rows, err := db.QueryContext(ctx, fmt.Sprintf(
			`SELECT TABLE_NAME, TABLE_TYPE, COALESCE(TABLE_ROWS, 0) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '%s' ORDER BY TABLE_NAME`, dbEsc))
		if err == nil {
			for rows.Next() {
				var name, ttype string
				var est int64
				if err := rows.Scan(&name, &ttype, &est); err == nil {
					objType := "TABLE"
					if strings.Contains(strings.ToUpper(ttype), "VIEW") {
						objType = "VIEW"
					}
					if wantTypes[objType] {
						out = append(out, protocol.DBObjectInfo{ObjectType: objType, ObjectName: name, EstRows: est})
					}
				}
			}
			_ = rows.Close()
		} else if wantTypes["TABLE"] {
			// Fallback to SHOW TABLES
			rows2, err2 := db.QueryContext(ctx, fmt.Sprintf("SHOW TABLES FROM `%s`", strings.ReplaceAll(database, "`", "``")))
			if err2 == nil {
				for rows2.Next() {
					var name string
					if err := rows2.Scan(&name); err == nil {
						out = append(out, protocol.DBObjectInfo{ObjectType: "TABLE", ObjectName: name})
					}
				}
				_ = rows2.Close()
			}
		}
	}
	if wantTypes["PROCEDURE"] || wantTypes["FUNCTION"] {
		rows, err := db.QueryContext(ctx, fmt.Sprintf(
			`SELECT ROUTINE_TYPE, ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '%s' ORDER BY ROUTINE_NAME`, dbEsc))
		if err == nil {
			for rows.Next() {
				var rtype, name string
				if err := rows.Scan(&rtype, &name); err == nil {
					rt := strings.ToUpper(rtype)
					if wantTypes[rt] {
						out = append(out, protocol.DBObjectInfo{ObjectType: rt, ObjectName: name})
					}
				}
			}
			_ = rows.Close()
		}
	}
	if wantTypes["TRIGGER"] {
		rows, err := db.QueryContext(ctx, fmt.Sprintf(
			`SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '%s' ORDER BY TRIGGER_NAME`, dbEsc))
		if err == nil {
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err == nil {
					out = append(out, protocol.DBObjectInfo{ObjectType: "TRIGGER", ObjectName: name})
				}
			}
			_ = rows.Close()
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
	db, err := openInspectDB(ctx, p)
	if err != nil {
		return fmt.Errorf("连接目标租户失败: %w", err)
	}
	defer db.Close()

	cleanQ := strings.TrimRight(q, "; ")
	rows, err := db.QueryContext(ctx, "EXPLAIN "+cleanQ)
	if err != nil {
		return fmt.Errorf("SQL 语法或权限预检失败 (EXPLAIN): %w", err)
	}
	_ = rows.Close()
	return nil
}

func escapeSQLSingle(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

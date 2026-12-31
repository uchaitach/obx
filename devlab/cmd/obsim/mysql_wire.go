package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	capLongPassword           uint32 = 0x00000001
	capFoundRows              uint32 = 0x00000002
	capLongFlag               uint32 = 0x00000004
	capConnectWithDB          uint32 = 0x00000008
	capProtocol41             uint32 = 0x00000200
	capTransactions           uint32 = 0x00002000
	capSecureConnection       uint32 = 0x00008000
	capMultiStatements        uint32 = 0x00010000
	capMultiResults           uint32 = 0x00020000
	capPluginAuth             uint32 = 0x00080000
	capConnectAttrs           uint32 = 0x00100000
	capPluginAuthLenencClient uint32 = 0x00200000

	comQuit   byte = 0x01
	comInitDB byte = 0x02
	comQuery  byte = 0x03
	comPing   byte = 0x0e
)

func (s *SimState) ServeMySQLConn(conn net.Conn, connID uint32) {
	defer conn.Close()

	var salt [20]byte
	_, _ = io.ReadFull(rand.Reader, salt[:])
	// Ensure no NUL bytes in salt so part1/part2 NUL terminators never confuse parsers.
	for i := range salt {
		if salt[i] == 0 {
			salt[i] = 0x2a
		}
	}

	seq := byte(0)
	if err := writeMySQLPacket(conn, seq, buildHandshakeV10(connID, salt)); err != nil {
		return
	}
	seq++

	pktSeq, payload, err := readMySQLPacket(conn)
	if err != nil {
		return
	}
	seq = pktSeq + 1

	fullUser, authResp, isOBClient, err := parseHandshakeResponse(payload)
	if err != nil {
		_ = writeMySQLPacket(conn, seq, buildERRPacket(1043, "HY000", "bad handshake response"))
		return
	}

	clusterName, tenantName, username := parseOBUser(fullUser)
	cluster, tenant, errCode, sqlState, errMsg := s.authenticate(clusterName, tenantName, username, authResp, salt, isOBClient)
	if errMsg != "" {
		_ = writeMySQLPacket(conn, seq, buildERRPacket(errCode, sqlState, errMsg))
		return
	}
	if err := writeMySQLPacket(conn, seq, buildOKPacket(0, 0)); err != nil {
		return
	}

	readOnlySession := false
	for {
		cSeq, req, err := readMySQLPacket(conn)
		if err != nil || len(req) == 0 {
			return
		}
		seq = cSeq + 1
		cmd := req[0]
		switch cmd {
		case comQuit:
			return
		case comPing, comInitDB:
			_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		case comQuery:
			sqlText := strings.TrimSpace(string(req[1:]))
			s.handleQuery(conn, seq, cluster, tenant, username, sqlText, &readOnlySession)
		default:
			_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		}
	}
}

func (s *SimState) authenticate(clusterName, tenantName, username string, authResp []byte, salt [20]byte, isOBClient bool) (*SimCluster, *SimTenant, uint16, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if clusterName == "" && len(s.Clusters) == 1 {
		for _, c := range s.Clusters {
			clusterName = c.ClusterName
		}
	}
	cluster, ok := s.Clusters[clusterName]
	if !ok {
		return nil, nil, 1045, "28000", fmt.Sprintf("Access denied: unknown cluster %q", clusterName)
	}
	if tenantName == "" {
		tenantName = "sys"
	}
	tenant, ok := cluster.Tenants[tenantName]
	if !ok || tenant.InRecycleBin || tenant.Status == "DROPPING" || tenant.Status == "DELETING" {
		return nil, nil, 1045, "28000", fmt.Sprintf("Access denied: unknown tenant %q in cluster %q", tenantName, clusterName)
	}
	if strings.EqualFold(tenant.CompatMode, "oracle") && !isOBClient {
		return nil, nil, 9000, "HY000", "Oracle tenant for current client driver is not supported"
	}
	user, ok := tenant.Users[username]
	if !ok {
		return nil, nil, 1045, "28000", fmt.Sprintf("Access denied for user '%s@%s' (using password: YES)", username, tenantName)
	}
	if user.Locked {
		return nil, nil, 3118, "HY000", fmt.Sprintf("Access denied for user '%s@%s'. Account is locked.", username, tenantName)
	}
	if !verifyNativePassword(user.Password, authResp, salt) {
		user.FailCount++
		if tenant.LockoutThreshold > 0 && user.FailCount >= tenant.LockoutThreshold {
			user.Locked = true
			return nil, nil, 3118, "HY000", fmt.Sprintf("Access denied for user '%s@%s'. Account is locked.", username, tenantName)
		}
		return nil, nil, 1045, "28000", fmt.Sprintf("Access denied for user '%s@%s' (using password: YES)", username, tenantName)
	}
	user.FailCount = 0
	return cluster, tenant, 0, "", ""
}

func verifyNativePassword(password string, clientResp []byte, salt [20]byte) bool {
	if password == "" {
		return len(clientResp) == 0
	}
	h1 := sha1.Sum([]byte(password))
	h2 := sha1.Sum(h1[:])

	h := sha1.New()
	_, _ = h.Write(salt[:])
	_, _ = h.Write(h2[:])
	scramble := h.Sum(nil)

	expected := make([]byte, sha1.Size)
	for i := 0; i < sha1.Size; i++ {
		expected[i] = h1[i] ^ scramble[i]
	}
	return bytes.Equal(expected, clientResp)
}

func parseOBUser(full string) (clusterName, tenantName, username string) {
	// Format: username@tenant#cluster (or username@tenant)
	at := strings.IndexByte(full, '@')
	if at == -1 {
		return "", "", full
	}
	username = full[:at]
	rest := full[at+1:]
	hash := strings.IndexByte(rest, '#')
	if hash == -1 {
		return "", rest, username
	}
	return rest[hash+1:], rest[:hash], username
}

var explainPlanFor = regexp.MustCompile(`^EXPLAIN\s+PLAN\s+FOR\b`)

func (s *SimState) handleQuery(conn net.Conn, seq byte, cluster *SimCluster, tenant *SimTenant, username, sqlText string, readOnly *bool) {
	// Strip trailing /* obx:... */ observability tags before simulator SQL matching
	if idx := strings.LastIndex(sqlText, "/* obx:"); idx >= 0 {
		if endIdx := strings.Index(sqlText[idx:], "*/"); endIdx >= 0 && strings.TrimSpace(strings.TrimRight(sqlText[idx+endIdx+2:], "; \t\r\n")) == "" {
			sqlText = strings.TrimSpace(sqlText[:idx])
		}
	}
	upper := strings.ToUpper(strings.TrimSpace(sqlText))
	upper = strings.TrimRight(upper, "; \t\r\n")

	if strings.Contains(upper, "SET SESSION TRANSACTION_READ_ONLY = 1") ||
		strings.Contains(upper, "SET SESSION TRANSACTION READ ONLY") ||
		upper == "SET TRANSACTION READ ONLY" {
		*readOnly = true
		_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		return
	}
	if strings.HasPrefix(upper, "SET GLOBAL ") {
		if errMsg := s.handleSetGlobalVar(tenant, sqlText); errMsg != "" {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(1232, "42000", errMsg))
		} else {
			_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		}
		return
	}
	if strings.HasPrefix(upper, "SET ") || strings.HasPrefix(upper, "USE ") || strings.HasPrefix(upper, "ALTER SESSION ") {
		_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		return
	}

	if *readOnly && isWriteSQL(upper) {
		_ = writeMySQLPacket(conn, seq, buildERRPacket(1792, "25006", "Cannot execute statement in a READ ONLY transaction."))
		return
	}

	switch {
	case explainPlanFor.MatchString(upper), strings.HasPrefix(upper, "EXPLAIN ") && strings.Contains(upper, "BAD_SYNTAX"):
		if tenant.CompatMode == "oracle" {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(900, "42000", "ORA-00900: invalid SQL statement"))
		} else {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(1064, "42000", "SQL syntax error"))
		}
	case strings.HasPrefix(upper, "EXPLAIN ") && strings.Contains(upper, "NO_SUCH_TABLE"):
		if tenant.CompatMode == "oracle" {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(942, "42S02", "ORA-00942: table or view does not exist"))
		} else {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(1146, "42S02", "Table does not exist"))
		}
	case strings.HasPrefix(upper, "EXPLAIN "):
		_ = writeResultSet(conn, seq, []string{"Query Plan"}, [][]string{{"| 0 | TABLE FULL SCAN | t_orders | 3 |"}})
	case strings.HasPrefix(upper, "CREATE USER "):
		if errMsg := s.handleCreateUserSQL(tenant, sqlText); errMsg != "" {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(1210, "HY000", errMsg))
		} else {
			_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		}
	case strings.HasPrefix(upper, "ALTER SYSTEM SET "):
		if errMsg := s.handleAlterSystemSet(tenant, sqlText); errMsg != "" {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(1210, "HY000", errMsg))
		} else {
			_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		}
	case upper == "SHOW GLOBAL VARIABLES":
		defaults := []struct{ k, v string }{
			{"ob_enable_sql_audit", "ON"},
			{"time_zone", "+08:00"},
			{"ob_query_timeout", "30000000"},
			{"ob_trx_timeout", "86400000000"},
			{"ob_trx_idle_timeout", "86400000000"},
			{"wait_timeout", "28800"},
			{"nls_date_format", "YYYY-MM-DD HH24:MI:SS"},
			{"nls_timestamp_format", "YYYY-MM-DD HH24:MI:SS.FF6"},
		}
		seen := make(map[string]bool)
		var rows [][]string
		s.mu.RLock()
		for k, v := range tenant.GlobalVars {
			seen[strings.ToLower(k)] = true
			rows = append(rows, []string{k, v})
		}
		s.mu.RUnlock()
		for _, d := range defaults {
			if !seen[d.k] {
				rows = append(rows, []string{d.k, d.v})
			}
		}
		_ = writeResultSet(conn, seq, []string{"Variable_name", "Value"}, rows)
	case strings.HasPrefix(upper, "SHOW GLOBAL VARIABLES LIKE"):
		vn := extractFirstSingleQuoted(sqlText)
		s.mu.RLock()
		val := ""
		if tenant.GlobalVars != nil {
			val = tenant.GlobalVars[vn]
		}
		s.mu.RUnlock()
		if val == "" {
			switch strings.ToLower(vn) {
			case "ob_enable_sql_audit":
				val = "ON"
			case "time_zone":
				val = "+08:00"
			case "ob_query_timeout":
				val = "30000000" // deliberate drift vs 10000000 baseline
			case "ob_trx_timeout":
				val = "86400000000"
			case "ob_trx_idle_timeout":
				val = "86400000000"
			case "wait_timeout":
				val = "28800"
			case "nls_date_format":
				val = "YYYY-MM-DD HH24:MI:SS"
			case "nls_timestamp_format":
				val = "YYYY-MM-DD HH24:MI:SS.FF6"
			}
		}
		if val != "" {
			_ = writeResultSet(conn, seq, []string{"Variable_name", "Value"}, [][]string{{vn, val}})
		} else {
			_ = writeResultSet(conn, seq, []string{"Variable_name", "Value"}, nil)
		}
	case strings.Contains(upper, "GV$OB_PARAMETERS"):
		if strings.Contains(upper, "NAME IN (") || strings.Contains(upper, "NAME IN(") {
			names := extractAllSingleQuoted(sqlText)
			var rows [][]string
			for _, pn := range names {
				val, editLevel := s.lookupSimParam(tenant, pn)
				if val != "" {
					rows = append(rows, []string{pn, val, editLevel})
				}
			}
			_ = writeResultSet(conn, seq, []string{"NAME", "VALUE", "EDIT_LEVEL"}, rows)
			return
		}
		pn := extractFirstSingleQuoted(sqlText)
		val, editLevel := s.lookupSimParam(tenant, pn)
		if strings.Contains(upper, "EDIT_LEVEL") {
			if val != "" {
				_ = writeResultSet(conn, seq, []string{"VALUE", "EDIT_LEVEL"}, [][]string{{val, editLevel}})
			} else {
				_ = writeResultSet(conn, seq, []string{"VALUE", "EDIT_LEVEL"}, nil)
			}
		} else if val != "" {
			_ = writeResultSet(conn, seq, []string{"VALUE"}, [][]string{{val}})
		} else {
			_ = writeResultSet(conn, seq, []string{"VALUE"}, nil)
		}
	case strings.HasPrefix(upper, "SHOW PARAMETERS LIKE"):
		pn := extractFirstSingleQuoted(sqlText)
		s.mu.RLock()
		val := ""
		if tenant.Params != nil {
			val = tenant.Params[pn]
		}
		s.mu.RUnlock()
		if val == "" {
			switch strings.ToLower(pn) {
			case "enable_sql_audit":
				val = "true"
			case "undo_retention":
				val = "900"
			case "default_progressive_merge_num":
				val = "0"
			}
		}
		if val != "" {
			_ = writeResultSet(conn, seq, []string{"name", "value", "edit_level"}, [][]string{{pn, val, "DYNAMIC_EFFECTIVE"}})
		} else {
			_ = writeResultSet(conn, seq, []string{"name", "value", "edit_level"}, nil)
		}
	case strings.Contains(upper, "VERSION()"):
		_ = writeResultSet(conn, seq, []string{"VERSION()"}, [][]string{{fmt.Sprintf("5.7.25-OceanBase_CE-v%s", cluster.OBVersion)}})
	case upper == "SELECT 1" || strings.HasPrefix(upper, "SELECT 1 "):
		_ = writeResultSet(conn, seq, []string{"1"}, [][]string{{"1"}})
	case strings.Contains(upper, "SELECT USER()"):
		_ = writeResultSet(conn, seq, []string{"USER()"}, [][]string{{fmt.Sprintf("%s@%s#%s", username, tenant.TenantName, cluster.ClusterName)}})
	case strings.Contains(upper, "DBA_OB_TENANTS"), strings.Contains(upper, "__ALL_TENANT"):
		s.mu.RLock()
		var rows [][]string
		full := strings.Contains(upper, "TENANT_ID,")
		modern := strings.Contains(upper, "DBA_OB_TENANTS")
		for _, tn := range sortedTenantNames(cluster) {
			if tn == "sys" {
				continue
			}
			t := cluster.Tenants[tn]
			if strings.Contains(upper, "STATUS = 'NORMAL'") && t.Status != "NORMAL" {
				continue
			}
			if !full {
				rows = append(rows, []string{t.TenantName, t.CompatMode})
				continue
			}
			recycle := "NO"
			if modern && t.InRecycleBin {
				recycle = "YES"
			}
			rows = append(rows, []string{strconv.FormatInt(t.OBTenantID, 10), t.TenantName, t.CompatMode, t.Status, recycle})
		}
		s.mu.RUnlock()
		columns := []string{"TENANT_NAME", "COMPATIBILITY_MODE"}
		if full {
			columns = []string{"TENANT_ID", "TENANT_NAME", "COMPATIBILITY_MODE", "STATUS", "IN_RECYCLEBIN"}
		}
		_ = writeResultSet(conn, seq, columns, rows)
	case upper == "SHOW RECYCLEBIN":
		s.mu.RLock()
		var rows [][]string
		for _, tn := range sortedTenantNames(cluster) {
			if cluster.Tenants[tn].InRecycleBin {
				rows = append(rows, []string{tn, tn, "TENANT"})
			}
		}
		s.mu.RUnlock()
		_ = writeResultSet(conn, seq, []string{"OBJECT_NAME", "ORIGINAL_NAME", "TYPE"}, rows)
	case strings.Contains(upper, "CONNECTION_CONTROL_FAILED_CONNECTIONS_THRESHOLD"):
		_ = writeResultSet(conn, seq, []string{"Variable_name", "Value"}, [][]string{
			{"connection_control_failed_connections_threshold", strconv.Itoa(tenant.LockoutThreshold)},
		})
	case strings.Contains(upper, "DBA_PROFILES"):
		_ = writeResultSet(conn, seq, []string{"LIMIT"}, [][]string{{strconv.Itoa(tenant.LockoutThreshold)}})
	case strings.Contains(upper, "MYSQL.USER"):
		s.mu.RLock()
		var rows [][]string
		for _, uname := range sortedUserNames(tenant) {
			if uname == "" {
				continue
			}
			rows = append(rows, []string{uname, "%"})
		}
		s.mu.RUnlock()
		_ = writeResultSet(conn, seq, []string{"User", "Host"}, rows)
	case strings.Contains(upper, "ALL_USERS"):
		s.mu.RLock()
		var rows [][]string
		for _, uname := range sortedUserNames(tenant) {
			if uname == "" {
				continue
			}
			rows = append(rows, []string{uname})
		}
		s.mu.RUnlock()
		_ = writeResultSet(conn, seq, []string{"USERNAME"}, rows)
	case strings.HasPrefix(upper, "SHOW GRANTS FOR"):
		targetU := extractQuotedUser(sqlText)
		s.mu.RLock()
		var grants []string
		if u, ok := tenant.Users[targetU]; ok && u.PrivilegeSummary != "" {
			grants = append(grants, u.PrivilegeSummary)
		} else {
			grants = append(grants, fmt.Sprintf("GRANT USAGE ON *.* TO '%s'@'%%'", targetU))
		}
		s.mu.RUnlock()
		rows := make([][]string, 0, len(grants))
		for _, g := range grants {
			rows = append(rows, []string{g})
		}
		_ = writeResultSet(conn, seq, []string{fmt.Sprintf("Grants for %s@%%", targetU)}, rows)
	case strings.HasPrefix(upper, "SHOW DATABASES"):
		_ = writeResultSet(conn, seq, []string{"Database"}, [][]string{
			{"oceanbase"}, {"information_schema"}, {"__recyclebin"}, {"test"}, {"test_app"},
		})
	case strings.Contains(upper, "INFORMATION_SCHEMA.TABLES"):
		_ = writeResultSet(conn, seq, []string{"TABLE_NAME", "TABLE_TYPE", "COALESCE(TABLE_ROWS, 0)"}, [][]string{
			{"t_orders", "BASE TABLE", "3"},
			{"t_items", "BASE TABLE", "2"},
			{"t_orders_new", "BASE TABLE", "0"},
			{"t_overlimit", "BASE TABLE", "250000"},
			{"t_slow_cancel", "BASE TABLE", "10"},
			{"v_order_summary", "VIEW", "3"},
		})
	case strings.Contains(upper, "INFORMATION_SCHEMA.ROUTINES"):
		_ = writeResultSet(conn, seq, []string{"ROUTINE_TYPE", "ROUTINE_NAME"}, [][]string{{"PROCEDURE", "sp_reconcile"}})
	case strings.Contains(upper, "INFORMATION_SCHEMA.TRIGGERS"):
		_ = writeResultSet(conn, seq, []string{"TRIGGER_NAME"}, [][]string{{"trg_orders_audit"}})
	case strings.Contains(upper, "ALL_TABLES"):
		_ = writeResultSet(conn, seq, []string{"TABLE_NAME", "COALESCE(NUM_ROWS, 0)"}, [][]string{
			{"T_ORDERS", "3"},
			{"T_ITEMS", "2"},
			{"T_ATTACHMENTS", "5"},
		})
	case strings.Contains(upper, "ALL_TAB_COLUMNS"):
		if strings.Contains(upper, "TABLE_NAME IN") && !strings.Contains(upper, "T_ATTACHMENTS") {
			_ = writeResultSet(conn, seq, []string{"TABLE_NAME", "COLUMN_NAME", "DATA_TYPE"}, nil)
		} else {
			_ = writeResultSet(conn, seq, []string{"TABLE_NAME", "COLUMN_NAME", "DATA_TYPE"}, [][]string{
				{"T_ATTACHMENTS", "PAYLOAD", "CLOB"},
			})
		}
	case strings.Contains(upper, "ALL_OBJECTS"):
		_ = writeResultSet(conn, seq, []string{"OBJECT_TYPE", "OBJECT_NAME"}, [][]string{
			{"VIEW", "V_ORDERS"},
			{"SEQUENCE", "SEQ_ORDERS"},
		})
	case strings.Contains(upper, "DBMS_METADATA.GET_DDL"):
		_ = writeResultSet(conn, seq, []string{"DDL"}, [][]string{
			{`CREATE TABLE "T_ORDERS" ("ID" NUMBER PRIMARY KEY, "CUSTOMER" VARCHAR2(64))`},
		})
	case strings.HasPrefix(upper, "SHOW CREATE TABLE"):
		tbl := "t_orders"
		if strings.Contains(strings.ToLower(sqlText), "t_items") {
			tbl = "t_items"
		}
		ddl := fmt.Sprintf("CREATE TABLE `%s` (`id` bigint PRIMARY KEY, `customer` varchar(64), `amount` decimal(10,2))", tbl)
		_ = writeResultSet(conn, seq, []string{"Table", "Create Table"}, [][]string{{tbl, ddl}})
	case strings.HasPrefix(upper, "SELECT ") && strings.Contains(strings.ToLower(sqlText), "t_overlimit"):
		rows := make([][]string, 0, 100005)
		for i := 1; i <= 100005; i++ {
			rows = append(rows, []string{strconv.Itoa(i), "bulk_row"})
		}
		_ = writeResultSet(conn, seq, []string{"id", "tag"}, rows)
	case strings.HasPrefix(upper, "SELECT ") && strings.Contains(strings.ToLower(sqlText), "t_orders"):
		_ = writeResultSet(conn, seq, []string{"id", "customer", "amount", "remark"}, [][]string{
			{"1001", "张三", "128.50", "正常订单"},
			{"1002", "李四", "256.00", "大客户"},
			{"1003", "O'Reilly", "0042", "特殊字符 & <测试>"},
		})
	case strings.HasPrefix(upper, "SELECT ") && strings.Contains(strings.ToLower(sqlText), "t_items"):
		_ = writeResultSet(conn, seq, []string{"item_id", "title", "qty"}, [][]string{
			{"1", "笔记本电脑", "2"},
			{"2", "机械键盘", "5"},
		})
	case strings.HasPrefix(upper, "SELECT "):
		_ = writeResultSet(conn, seq, []string{"result"}, [][]string{{"ok"}})
	case strings.HasPrefix(upper, "GRANT "):
		if errMsg := s.handleGrantSQL(tenant, sqlText); errMsg != "" {
			_ = writeMySQLPacket(conn, seq, buildERRPacket(900, "42000", errMsg))
		} else {
			_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
		}
	case isWriteSQL(upper):
		_ = writeMySQLPacket(conn, seq, buildOKPacket(1, 0))
	default:
		_ = writeMySQLPacket(conn, seq, buildOKPacket(0, 0))
	}
}

func isWriteSQL(upper string) bool {
	for _, kw := range []string{"INSERT ", "UPDATE ", "DELETE ", "CREATE ", "DROP ", "ALTER ", "TRUNCATE ", "REPLACE ", "GRANT ", "REVOKE "} {
		if strings.HasPrefix(upper, kw) {
			return true
		}
	}
	return false
}

func (s *SimState) handleCreateUserSQL(tenant *SimTenant, sqlText string) string {
	s.mu.Lock()
	if s.FailNextParamSub != "" && strings.Contains(strings.ToLower(sqlText), strings.ToLower(s.FailNextParamSub)) {
		msg := fmt.Sprintf("injected transient failure on sql %s", s.FailNextParamSub)
		s.FailNextParamSub = ""
		s.mu.Unlock()
		return msg
	}
	s.mu.Unlock()

	// Parse MySQL: CREATE USER [IF NOT EXISTS] 'user'@'%' IDENTIFIED BY 'pwd'
	// Or Oracle:   CREATE USER "USER" IDENTIFIED BY "pwd"
	upper := strings.ToUpper(sqlText)
	idx := strings.Index(upper, "IDENTIFIED BY")
	if idx < 0 {
		return ""
	}
	left := strings.TrimSpace(sqlText[:idx])
	right := strings.TrimSpace(sqlText[idx+len("IDENTIFIED BY"):])
	right = strings.TrimRight(right, "; \t\r\n")

	var uname, pwd string
	if strings.Contains(left, "'") {
		uname = extractFirstSingleQuoted(left)
		pwd = extractFirstSingleQuoted(right)
		pwd = strings.ReplaceAll(pwd, "''", "'")
	} else if strings.Contains(left, `"`) {
		uname = extractFirstDoubleQuoted(left)
		pwd = extractFirstDoubleQuoted(right)
		pwd = strings.ReplaceAll(pwd, `""`, `"`)
	}
	if uname == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := tenant.Users[uname]; !exists {
		tenant.Users[uname] = &SimUser{
			Username: uname,
			Password: pwd,
			Role:     "biz",
		}
	}
	return ""
}

func (s *SimState) handleGrantSQL(tenant *SimTenant, sqlText string) string {
	upper := strings.ToUpper(sqlText)
	if tenant.CompatMode == "oracle" {
		if strings.Contains(upper, "UNLIMITED TABLESPACE") || strings.Contains(upper, `ON "SYS".*`) || strings.Contains(upper, `ON SYS.*`) {
			return "OBE-00900: You have an error in your SQL syntax; check the manual that corresponds to your OceanBase version for the right syntax to use near '" + strings.TrimSpace(sqlText) + "' at line 1"
		}
		hasRole := strings.Contains(upper, "CONNECT") || strings.Contains(upper, "RESOURCE") || strings.Contains(upper, "DBA")
		hasPriv := strings.Contains(upper, "SELECT ") || strings.Contains(upper, "INSERT ") || strings.Contains(upper, "UPDATE ") || strings.Contains(upper, "DELETE ") || strings.Contains(upper, "CREATE ")
		if hasRole && hasPriv {
			return "OBE-00991: cannot grant role together with system privileges"
		}
	}
	idx := strings.LastIndex(upper, " TO ")
	if idx < 0 {
		return ""
	}
	targetPart := strings.TrimSpace(sqlText[idx+4:])
	uname := extractFirstSingleQuoted(targetPart)
	if uname == "" {
		uname = extractFirstDoubleQuoted(targetPart)
	}
	if uname == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := tenant.Users[uname]; ok {
		stmt := strings.TrimRight(strings.TrimSpace(sqlText), "; \t\r\n")
		if u.PrivilegeSummary == "" {
			u.PrivilegeSummary = stmt
		} else {
			u.PrivilegeSummary += "; " + stmt
		}
	}
	return ""
}

func (s *SimState) handleAlterSystemSet(tenant *SimTenant, sqlText string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.FailNextParamSub != "" && strings.Contains(strings.ToLower(sqlText), strings.ToLower(s.FailNextParamSub)) {
		msg := fmt.Sprintf("injected transient failure on parameter %s", s.FailNextParamSub)
		s.FailNextParamSub = ""
		return msg
	}
	rest := strings.TrimSpace(sqlText[len("ALTER SYSTEM SET "):])
	rest = strings.TrimRight(rest, "; \t\r\n")
	parts := strings.SplitN(rest, "=", 2)
	if len(parts) == 2 {
		k := strings.TrimSpace(parts[0])
		cleanK := strings.Trim(k, "\"`")
		if !strings.EqualFold(tenant.TenantName, "sys") && strings.EqualFold(cleanK, "enable_sql_audit") {
			return "OBE-00600: internal error code, arguments: -5044, Unknown system variable 'enable_sql_audit'"
		}
		v := strings.Trim(strings.TrimSpace(parts[1]), "'\"")
		if tenant.Params == nil {
			tenant.Params = make(map[string]string)
		}
		tenant.Params[k] = v
	}
	return ""
}

func (s *SimState) handleSetGlobalVar(tenant *SimTenant, sqlText string) string {
	rest := strings.TrimSpace(sqlText[len("SET GLOBAL "):])
	rest = strings.TrimRight(rest, "; \t\r\n")
	parts := strings.SplitN(rest, "=", 2)
	if len(parts) != 2 {
		return ""
	}
	k := strings.TrimSpace(parts[0])
	rawV := strings.TrimSpace(parts[1])
	if tenant.CompatMode == "oracle" {
		switch strings.ToLower(k) {
		case "ob_query_timeout", "ob_trx_timeout", "ob_trx_idle_timeout", "wait_timeout", "parallel_servers_target", "ob_enable_sql_audit":
			if strings.HasPrefix(rawV, "'") || strings.HasPrefix(rawV, `"`) {
				return fmt.Sprintf("OBE-00600: internal error code, arguments: -5180, Incorrect argument type to variable '%s'", k)
			}
		}
	}
	v := strings.Trim(rawV, "'\"")
	s.mu.Lock()
	defer s.mu.Unlock()
	if tenant.GlobalVars == nil {
		tenant.GlobalVars = make(map[string]string)
	}
	tenant.GlobalVars[k] = v
	return ""
}

func (s *SimState) lookupSimParam(tenant *SimTenant, pn string) (string, string) {
	s.mu.RLock()
	val := ""
	if tenant.Params != nil {
		val = tenant.Params[pn]
	}
	s.mu.RUnlock()
	editLevel := "DYNAMIC_EFFECTIVE"
	switch strings.ToLower(pn) {
	case "enable_sql_audit":
		if val == "" {
			val = "ON"
		}
	case "undo_retention":
		if val == "" {
			val = "900"
		}
	case "default_progressive_merge_num":
		if val == "" {
			val = "2"
		}
		editLevel = "STATIC_EFFECTIVE"
	case "enable_syslog_recycle":
		if val == "" {
			val = "True"
		}
	case "syslog_level":
		if val == "" {
			val = "INFO"
		}
	case "max_syslog_file_count":
		if val == "" {
			val = "50"
		}
		editLevel = "READONLY"
	}
	return val, editLevel
}

func extractAllSingleQuoted(s string) []string {
	var out []string
	for {
		i := strings.IndexByte(s, '\'')
		if i < 0 {
			break
		}
		rest := s[i+1:]
		j := strings.IndexByte(rest, '\'')
		if j < 0 {
			break
		}
		out = append(out, rest[:j])
		s = rest[j+1:]
	}
	return out
}

func extractFirstSingleQuoted(s string) string {
	i := strings.IndexByte(s, '\'')
	if i < 0 {
		return ""
	}
	rest := s[i+1:]
	j := strings.IndexByte(rest, '\'')
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func extractFirstDoubleQuoted(s string) string {
	i := strings.IndexByte(s, '"')
	if i < 0 {
		return ""
	}
	rest := s[i+1:]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func extractQuotedUser(sql string) string {
	i := strings.IndexByte(sql, '\'')
	if i == -1 {
		return ""
	}
	rest := sql[i+1:]
	j := strings.IndexByte(rest, '\'')
	if j == -1 {
		return ""
	}
	return rest[:j]
}

func sortedTenantNames(c *SimCluster) []string {
	out := make([]string, 0, len(c.Tenants))
	for n := range c.Tenants {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func sortedUserNames(t *SimTenant) []string {
	out := make([]string, 0, len(t.Users))
	for n := range t.Users {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func buildHandshakeV10(connID uint32, salt [20]byte) []byte {
	caps := capLongPassword | capFoundRows | capLongFlag | capConnectWithDB |
		capProtocol41 | capTransactions | capSecureConnection | capMultiStatements | capMultiResults | capPluginAuth | capConnectAttrs

	var buf bytes.Buffer
	buf.WriteByte(0x0a)
	buf.WriteString("5.7.25-OceanBase-v4.2.5.3")
	buf.WriteByte(0x00)
	_ = binary.Write(&buf, binary.LittleEndian, connID)
	buf.Write(salt[0:8])
	buf.WriteByte(0x00)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(caps&0xffff))
	buf.WriteByte(0x2d) // utf8mb4
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0002))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(caps>>16))
	buf.WriteByte(21)
	buf.Write(make([]byte, 10))
	buf.Write(salt[8:20])
	buf.WriteByte(0x00)
	buf.WriteString("mysql_native_password")
	buf.WriteByte(0x00)
	return buf.Bytes()
}

func parseHandshakeResponse(payload []byte) (username string, authResp []byte, isOBClient bool, err error) {
	if len(payload) < 34 {
		return "", nil, false, fmt.Errorf("short handshake packet (%d)", len(payload))
	}
	flags := binary.LittleEndian.Uint32(payload[0:4])
	pos := 32

	nul := bytes.IndexByte(payload[pos:], 0x00)
	if nul == -1 {
		return "", nil, false, fmt.Errorf("missing username terminator")
	}
	username = string(payload[pos : pos+nul])
	pos += nul + 1

	if flags&capPluginAuthLenencClient != 0 {
		l, n := readLenEncInt(payload[pos:])
		pos += n
		if n > 0 && pos+int(l) <= len(payload) {
			authResp = payload[pos : pos+int(l)]
			pos += int(l)
		} else {
			pos = len(payload)
		}
	} else if flags&capSecureConnection != 0 {
		if pos < len(payload) {
			l := int(payload[pos])
			pos++
			if pos+l <= len(payload) {
				authResp = payload[pos : pos+l]
				pos += l
			} else {
				pos = len(payload)
			}
		}
	} else if pos < len(payload) {
		if dbNul := bytes.IndexByte(payload[pos:], 0x00); dbNul >= 0 {
			authResp = payload[pos : pos+dbNul]
			pos += dbNul + 1
		} else {
			pos = len(payload)
		}
	}

	if flags&capConnectWithDB != 0 && pos < len(payload) {
		if dbNul := bytes.IndexByte(payload[pos:], 0x00); dbNul >= 0 {
			pos += dbNul + 1
		} else {
			pos = len(payload)
		}
	}
	if flags&capPluginAuth != 0 && pos < len(payload) {
		if pNul := bytes.IndexByte(payload[pos:], 0x00); pNul >= 0 {
			pos += pNul + 1
		} else {
			pos = len(payload)
		}
	}
	if flags&capConnectAttrs != 0 && pos < len(payload) {
		totalLen, n := readLenEncInt(payload[pos:])
		pos += n
		if n > 0 {
			end := pos + int(totalLen)
			if end > len(payload) {
				end = len(payload)
			}
			for pos < end {
				kl, kn := readLenEncInt(payload[pos:])
				pos += kn
				if kn == 0 || pos+int(kl) > end {
					break
				}
				k := string(payload[pos : pos+int(kl)])
				pos += int(kl)

				vl, vn := readLenEncInt(payload[pos:])
				pos += vn
				if vn == 0 || pos+int(vl) > end {
					break
				}
				v := string(payload[pos : pos+int(vl)])
				pos += int(vl)

				if k == "_client_name" && strings.Contains(strings.ToLower(v), "obclient") {
					isOBClient = true
				}
			}
		}
	}
	return username, authResp, isOBClient, nil
}

func buildOKPacket(affected, lastInsert uint64) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x00)
	writeLenEncInt(&buf, affected)
	writeLenEncInt(&buf, lastInsert)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0002))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	return buf.Bytes()
}

func buildEOFPacket() []byte {
	var buf bytes.Buffer
	buf.WriteByte(0xfe)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0002))
	return buf.Bytes()
}

func buildERRPacket(code uint16, sqlState, msg string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0xff)
	_ = binary.Write(&buf, binary.LittleEndian, code)
	buf.WriteByte('#')
	if len(sqlState) != 5 {
		sqlState = "HY000"
	}
	buf.WriteString(sqlState)
	buf.WriteString(msg)
	return buf.Bytes()
}

func writeResultSet(conn net.Conn, seq byte, cols []string, rows [][]string) error {
	var hdr bytes.Buffer
	writeLenEncInt(&hdr, uint64(len(cols)))
	if err := writeMySQLPacket(conn, seq, hdr.Bytes()); err != nil {
		return err
	}
	seq++

	for _, col := range cols {
		if err := writeMySQLPacket(conn, seq, buildColumnDefPacket(col)); err != nil {
			return err
		}
		seq++
	}
	if err := writeMySQLPacket(conn, seq, buildEOFPacket()); err != nil {
		return err
	}
	seq++

	for _, row := range rows {
		var rbuf bytes.Buffer
		for _, cell := range row {
			writeLenEncString(&rbuf, cell)
		}
		if err := writeMySQLPacket(conn, seq, rbuf.Bytes()); err != nil {
			return err
		}
		seq++
	}
	return writeMySQLPacket(conn, seq, buildEOFPacket())
}

func buildColumnDefPacket(name string) []byte {
	var buf bytes.Buffer
	writeLenEncString(&buf, "def")
	writeLenEncString(&buf, "")
	writeLenEncString(&buf, "")
	writeLenEncString(&buf, "")
	writeLenEncString(&buf, name)
	writeLenEncString(&buf, name)
	buf.WriteByte(0x0c)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x21))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1024))
	buf.WriteByte(0xfd) // MYSQL_TYPE_VAR_STRING
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	buf.WriteByte(0x00)
	buf.Write([]byte{0x00, 0x00})
	return buf.Bytes()
}

func writeMySQLPacket(w io.Writer, seq byte, payload []byte) error {
	l := len(payload)
	hdr := [4]byte{byte(l), byte(l >> 8), byte(l >> 16), seq}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readMySQLPacket(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	l := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	payload := make([]byte, l)
	if l > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[3], payload, nil
}

func writeLenEncInt(buf *bytes.Buffer, n uint64) {
	switch {
	case n < 251:
		buf.WriteByte(byte(n))
	case n < 1<<16:
		buf.WriteByte(0xfc)
		_ = binary.Write(buf, binary.LittleEndian, uint16(n))
	case n < 1<<24:
		buf.WriteByte(0xfd)
		buf.WriteByte(byte(n))
		buf.WriteByte(byte(n >> 8))
		buf.WriteByte(byte(n >> 16))
	default:
		buf.WriteByte(0xfe)
		_ = binary.Write(buf, binary.LittleEndian, n)
	}
}

func readLenEncInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, 1
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3
	case 0xfd:
		if len(b) < 4 {
			return 0, 1
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case 0xfe:
		if len(b) < 9 {
			return 0, 1
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9
	default:
		return uint64(b[0]), 1
	}
}

func writeLenEncString(buf *bytes.Buffer, s string) {
	writeLenEncInt(buf, uint64(len(s)))
	buf.WriteString(s)
}

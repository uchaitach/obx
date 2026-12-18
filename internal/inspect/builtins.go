package inspect

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"obtool/internal/protocol"
)

var (
	reLongopsTenantID   = regexp.MustCompile(`(?i)\bTENANT_ID\s*:\s*(\d+)`)
	reLongopsTaskID     = regexp.MustCompile(`(?i)\bTASK_ID\s*:\s*(\d+)`)
	reLongopsStatus     = regexp.MustCompile(`(?i)\bSTATUS\s*:\s*([^,\r\n]+)`)
	reLongopsScanned    = regexp.MustCompile(`(?i)\bROW_SCANNED\s*:\s*(\d+)`)
	reLongopsSorted     = regexp.MustCompile(`(?i)\bROW_SORTED\s*:\s*(\d+)`)
	reLongopsInserted   = regexp.MustCompile(`(?i)\bROW_INSERTED\s*:\s*(\d+)`)
	reLongopsPendingTx  = regexp.MustCompile(`(?i)\bPENDING_TX_ID\s*:\s*(\d+)`)
	reLongopsSSTable    = regexp.MustCompile(`(?i)\bROW_INSERTED_SSTABLE\s*:\s*([^,\r\n]+)`)
	builtinScenarioList []BuiltinScenario
	builtinScenarioMap  map[string]BuiltinScenario
)

func init() {
	builtinScenarioList = []BuiltinScenario{
		newClusterLeaderDistScenario(),
		newTenantTopTablesScenario(),
		newTenantDDLProgressScenario(),
		newTenantActiveSessionsScenario(),
		newTenantLockWaitsScenario(),
	}
	builtinScenarioMap = make(map[string]BuiltinScenario, len(builtinScenarioList))
	for _, sc := range builtinScenarioList {
		builtinScenarioMap[sc.Key] = sc
	}
}

// BuiltinScenarios returns a copy of all registered deep builtin scenarios in display order.
func BuiltinScenarios() []BuiltinScenario {
	out := make([]BuiltinScenario, len(builtinScenarioList))
	copy(out, builtinScenarioList)
	return out
}

// FindBuiltin looks up a builtin scenario by key.
func FindBuiltin(key string) (BuiltinScenario, bool) {
	sc, ok := builtinScenarioMap[strings.TrimSpace(key)]
	return sc, ok
}

// IsBuiltinKey reports whether key is reserved by a builtin scenario.
func IsBuiltinKey(key string) bool {
	_, ok := builtinScenarioMap[strings.TrimSpace(key)]
	return ok
}

func isOB3(target TargetContext) bool {
	if target.OBMajor > 0 {
		return target.OBMajor < 4
	}
	v := strings.TrimPrefix(strings.TrimSpace(target.OBVersion), "v")
	return strings.HasPrefix(v, "3.") || strings.HasPrefix(v, "2.")
}

func isOracle(target TargetContext) bool {
	return strings.EqualFold(strings.TrimSpace(target.CompatMode), "oracle")
}

func ensureTenantIDForSys(ctx context.Context, target *TargetContext, runner Runner) error {
	if target.OBTenantID > 0 {
		return nil
	}
	if runner == nil {
		return fmt.Errorf("无法解析目标租户编号 (ob_tenant_id)")
	}
	tid, err := runner.ResolveTenantID(ctx)
	if err != nil || tid <= 0 {
		if err != nil {
			return fmt.Errorf("无法通过 sys 解析租户 %s 的 tenant_id: %w", target.TenantName, err)
		}
		return fmt.Errorf("未能在远端集群找到租户 %s 的 tenant_id，建议执行 obx tenant reconcile", target.TenantName)
	}
	target.OBTenantID = tid
	return nil
}

func preferredTenantChannel(runner Runner) string {
	if runner != nil && runner.HasTenantAdminCred() {
		return "tenant_admin"
	}
	return "tenant_ro"
}

func parseOBTimestamp(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "NULL") {
		return time.Time{}, false
	}
	// Unix microseconds/seconds (seen in OB 3.x bigint timestamps)
	if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 1_000_000_000 {
		if v > 1_000_000_000_000_000 {
			return time.UnixMicro(v), true
		}
		if v > 1_000_000_000_000 {
			return time.UnixMilli(v), true
		}
		return time.Unix(v, 0), true
	}
	layouts := []string{
		"2006-01-02 15:04:05.999999",
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if ts, err := time.ParseInLocation(layout, raw, time.Local); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

// ============================================================================
// Scenario 1: cluster_leader_dist (集群 · 租户 Leader 副本分布)
// ============================================================================

func newClusterLeaderDistScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "cluster_leader_dist",
		Name:           "租户 Leader 副本分布",
		Scope:          "cluster",
		Category:       "集群拓扑",
		Description:    "按 Zone 与节点汇总业务租户 Leader 分布、Primary Zone 与均衡状态（兼容 OB 3.x / 4.x）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "tenant_filter",
				Label:       "租户名关键字（可选）",
				Type:        "string",
				Required:    false,
				Default:     "",
				Description: "按租户名模糊筛选明细表，留空展示全部业务租户",
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x 节点拓扑",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL:            `SELECT ZONE, SVR_IP, SVR_PORT, STATUS, WITH_ROOTSERVER FROM oceanbase.DBA_OB_SERVERS ORDER BY ZONE, SVR_IP, SVR_PORT`,
				},
				{
					Title:          "OB 4.x 租户日志流 Leader 分布",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT t.TENANT_ID, t.TENANT_NAME, t.COMPATIBILITY_MODE, t.PRIMARY_ZONE, t.STATUS,
       l.ZONE, l.SVR_IP, COUNT(*) AS LEADER_LS_CNT
FROM oceanbase.DBA_OB_TENANTS t
LEFT JOIN oceanbase.CDB_OB_LS_LOCATIONS l
  ON t.TENANT_ID = l.TENANT_ID AND l.ROLE = 'LEADER'
WHERE t.TENANT_TYPE = 'USER' AND t.IN_RECYCLEBIN = 'NO'
GROUP BY t.TENANT_ID, t.TENANT_NAME, t.COMPATIBILITY_MODE, t.PRIMARY_ZONE, t.STATUS, l.ZONE, l.SVR_IP
ORDER BY t.TENANT_NAME, l.ZONE, l.SVR_IP`,
				},
				{
					Title:          "OB 4.x 租户 Tablet Leader 计数",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT t.TENANT_NAME, loc.ZONE, loc.SVR_IP, COUNT(*) AS LEADER_TABLET_CNT
FROM oceanbase.CDB_OB_TABLE_LOCATIONS loc
JOIN oceanbase.DBA_OB_TENANTS t ON loc.TENANT_ID = t.TENANT_ID
WHERE t.TENANT_TYPE = 'USER' AND t.IN_RECYCLEBIN = 'NO'
  AND loc.ROLE = 'LEADER' AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX')
GROUP BY t.TENANT_NAME, loc.ZONE, loc.SVR_IP
ORDER BY LEADER_TABLET_CNT DESC
LIMIT 500`,
				},
				{
					Title:          "OB 3.x 节点与分区 Leader 分布",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT t.tenant_id, t.tenant_name, t.compatibility_mode, t.primary_zone, t.status,
       p.zone, p.svr_ip, COUNT(*) AS leader_part_cnt
FROM oceanbase.__all_tenant t
LEFT JOIN oceanbase.gv$partition p
  ON t.tenant_id = p.tenant_id AND p.role = 1
WHERE t.tenant_id > 1000 AND t.in_recyclebin = 0
GROUP BY t.tenant_id, t.tenant_name, t.compatibility_mode, t.primary_zone, t.status, p.zone, p.svr_ip
ORDER BY t.tenant_name, p.zone, p.svr_ip`,
				},
			}
		},
		Run: runClusterLeaderDist,
	}
}

func runClusterLeaderDist(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if !runner.HasSysCred() {
		return nil, fmt.Errorf("集群级场景「租户 Leader 副本分布」依赖集群 sys 凭证，请管理员先通过 obx cluster set-sys 为集群 %s 配置 sys 只读或主账号", target.ClusterName)
	}
	tenantFilter := strings.ToLower(strings.TrimSpace(params["tenant_filter"]))

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "cluster_leader_dist",
		ScenarioName: "租户 Leader 副本分布",
		Scope:        "cluster",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		OBVersion:    target.OBVersion,
		ExecutedAt:   time.Now().UTC(),
	}

	ob3 := isOB3(target)
	serverSQL := `SELECT ZONE, SVR_IP, SVR_PORT, STATUS, WITH_ROOTSERVER FROM oceanbase.DBA_OB_SERVERS ORDER BY ZONE, SVR_IP, SVR_PORT`
	if ob3 {
		serverSQL = `SELECT zone, svr_ip, svr_port, status, with_rootserver FROM oceanbase.__all_server ORDER BY zone, svr_ip, svr_port`
	}
	srvOut, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_cluster_leader_dist",
	}, serverSQL)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = srvOut.ExecutedChannel
	resp.ReadConsistency = srvOut.ReadConsistency

	type nodeAgg struct {
		zone          string
		ip            string
		port          string
		status        string
		isRS          string
		tenants       map[string]bool
		leaderPrimary int64 // OB4: LS count; OB3: Partition count
		leaderTablet  int64 // OB4: Tablet count
	}
	nodeKey := func(zone, ip string) string { return zone + "|" + ip }
	nodes := make(map[string]*nodeAgg)
	var nodeOrder []string
	activeNodes := 0
	zoneSet := make(map[string]bool)

	for _, r := range srvOut.Rows {
		z, ip, port, st, rs := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3), cellAt(r, 4)
		k := nodeKey(z, ip)
		if _, exists := nodes[k]; !exists {
			rsLabel := rs
			if rs == "1" {
				rsLabel = "YES"
			} else if rs == "0" {
				rsLabel = "NO"
			}
			nodes[k] = &nodeAgg{
				zone: z, ip: ip, port: port, status: st, isRS: rsLabel,
				tenants: make(map[string]bool),
			}
			nodeOrder = append(nodeOrder, k)
		}
		if strings.EqualFold(st, "ACTIVE") {
			activeNodes++
		}
		if z != "" {
			zoneSet[z] = true
		}
	}

	var distSQL string
	if ob3 {
		distSQL = `SELECT t.tenant_id, t.tenant_name, t.compatibility_mode, t.primary_zone, t.status,
       p.zone, p.svr_ip, COUNT(*) AS leader_part_cnt
FROM oceanbase.__all_tenant t
LEFT JOIN oceanbase.gv$partition p
  ON t.tenant_id = p.tenant_id AND p.role = 1
WHERE t.tenant_id > 1000 AND t.in_recyclebin = 0
GROUP BY t.tenant_id, t.tenant_name, t.compatibility_mode, t.primary_zone, t.status, p.zone, p.svr_ip
ORDER BY t.tenant_name, p.zone, p.svr_ip`
	} else {
		distSQL = `SELECT t.TENANT_ID, t.TENANT_NAME, t.COMPATIBILITY_MODE, t.PRIMARY_ZONE, t.STATUS,
       l.ZONE, l.SVR_IP, COUNT(*) AS LEADER_LS_CNT
FROM oceanbase.DBA_OB_TENANTS t
LEFT JOIN oceanbase.CDB_OB_LS_LOCATIONS l
  ON t.TENANT_ID = l.TENANT_ID AND l.ROLE = 'LEADER'
WHERE t.TENANT_TYPE = 'USER' AND t.IN_RECYCLEBIN = 'NO'
GROUP BY t.TENANT_ID, t.TENANT_NAME, t.COMPATIBILITY_MODE, t.PRIMARY_ZONE, t.STATUS, l.ZONE, l.SVR_IP
ORDER BY t.TENANT_NAME, l.ZONE, l.SVR_IP`
	}
	distOut, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_cluster_leader_dist",
	}, distSQL)
	if err != nil {
		return nil, err
	}

	// For OB 4.x, optionally collect Tablet Leader counts (non-blocking if huge cluster times out).
	tabletMap := make(map[string]int64) // tenant|zone|ip -> count
	if !ob3 {
		tabSQL := `SELECT t.TENANT_NAME, loc.ZONE, loc.SVR_IP, COUNT(*) AS LEADER_TABLET_CNT
FROM oceanbase.CDB_OB_TABLE_LOCATIONS loc
JOIN oceanbase.DBA_OB_TENANTS t ON loc.TENANT_ID = t.TENANT_ID
WHERE t.TENANT_TYPE = 'USER' AND t.IN_RECYCLEBIN = 'NO'
  AND loc.ROLE = 'LEADER' AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX')
GROUP BY t.TENANT_NAME, loc.ZONE, loc.SVR_IP
ORDER BY LEADER_TABLET_CNT DESC
LIMIT 500`
		tabOut, terr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: 15, MaxRows: DefaultMaxRows, Op: "inspect_cluster_leader_dist_tablet",
		}, tabSQL)
		if terr != nil {
			resp.Warnings = append(resp.Warnings, "Tablet 级 Leader 聚合查询未完成（已降级仅展示日志流 Leader 分布）: "+terr.Error())
		} else {
			for _, r := range tabOut.Rows {
				tn, z, ip, cnt := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), parseInt64Safe(cellAt(r, 3))
				tabletMap[tn+"|"+z+"|"+ip] = cnt
				if na := nodes[nodeKey(z, ip)]; na != nil {
					na.leaderTablet += cnt
				}
			}
			if tabOut.Truncated {
				resp.Warnings = append(resp.Warnings, "Tablet 级分布超过 500 行，仅统计 Top 500 组合")
			}
		}
	}

	tenantSet := make(map[string]bool)
	zoneTenantCount := make(map[string]map[string]bool)
	randomPZTenants := 0
	var totalPrimaryLeaders int64
	var detailRows [][]string

	for _, r := range distOut.Rows {
		tName := cellAt(r, 1)
		compat := cellAt(r, 2)
		if ob3 {
			switch compat {
			case "0":
				compat = "MYSQL"
			case "1":
				compat = "ORACLE"
			}
		}
		pz := cellAt(r, 3)
		st := cellAt(r, 4)
		z := cellAt(r, 5)
		ip := cellAt(r, 6)
		cnt := parseInt64Safe(cellAt(r, 7))
		if z == "" && ip == "" {
			cnt = 0
		}

		if tName != "" && !tenantSet[tName] {
			tenantSet[tName] = true
			if strings.EqualFold(strings.TrimSpace(pz), "RANDOM") {
				randomPZTenants++
			}
		}
		if z != "" {
			if zoneTenantCount[z] == nil {
				zoneTenantCount[z] = make(map[string]bool)
			}
			if tName != "" {
				zoneTenantCount[z][tName] = true
			}
		}
		if na := nodes[nodeKey(z, ip)]; na != nil && cnt > 0 {
			na.leaderPrimary += cnt
			if tName != "" {
				na.tenants[tName] = true
			}
		}
		totalPrimaryLeaders += cnt

		if tenantFilter != "" && !strings.Contains(strings.ToLower(tName), tenantFilter) {
			continue
		}
		if ob3 {
			detailRows = append(detailRows, []string{
				tName, compat, pz, st, fallbackDash(z), fallbackDash(ip), strconv.FormatInt(cnt, 10),
			})
		} else {
			tCnt := tabletMap[tName+"|"+z+"|"+ip]
			detailRows = append(detailRows, []string{
				tName, compat, pz, st, fallbackDash(z), fallbackDash(ip),
				strconv.FormatInt(cnt, 10), strconv.FormatInt(tCnt, 10),
			})
		}
	}

	var nodeCols []string
	if ob3 {
		nodeCols = []string{"Zone", "节点地址", "状态", "RootServer", "承载租户数", "Leader 分区数", "占比"}
	} else {
		nodeCols = []string{"Zone", "节点地址", "状态", "RootServer", "承载租户数", "Leader 日志流", "Leader Tablet", "LS 占比"}
	}
	var nodeRows [][]string
	for _, k := range nodeOrder {
		na := nodes[k]
		pct := "0.0%"
		if totalPrimaryLeaders > 0 {
			pct = fmt.Sprintf("%.1f%%", float64(na.leaderPrimary)*100.0/float64(totalPrimaryLeaders))
		}
		addr := na.ip
		if na.port != "" {
			addr = na.ip + ":" + na.port
		}
		if ob3 {
			nodeRows = append(nodeRows, []string{
				na.zone, addr, na.status, na.isRS,
				strconv.Itoa(len(na.tenants)),
				strconv.FormatInt(na.leaderPrimary, 10),
				pct,
			})
		} else {
			nodeRows = append(nodeRows, []string{
				na.zone, addr, na.status, na.isRS,
				strconv.Itoa(len(na.tenants)),
				strconv.FormatInt(na.leaderPrimary, 10),
				strconv.FormatInt(na.leaderTablet, 10),
				pct,
			})
		}
	}

	zones := make([]string, 0, len(zoneSet))
	for z := range zoneSet {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	var zoneParts []string
	for _, z := range zones {
		zoneParts = append(zoneParts, fmt.Sprintf("%s:%d租户", z, len(zoneTenantCount[z])))
	}
	if randomPZTenants > 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个业务租户的 PRIMARY_ZONE 为 RANDOM，建议按主承载 Zone 显式分号排序以避免分布式执行计划", randomPZTenants))
	}

	nodeTone := "ok"
	if activeNodes < len(nodes) {
		nodeTone = "warn"
	}
	leaderUnit := "Leader 日志流"
	if ob3 {
		leaderUnit = "Leader 分区"
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "活跃节点", Value: fmt.Sprintf("%d / %d", activeNodes, len(nodes)), Tone: nodeTone},
		{Label: "业务租户", Value: fmt.Sprintf("%d 个", len(tenantSet))},
		{Label: leaderUnit, Value: fmt.Sprintf("%d", totalPrimaryLeaders)},
		{Label: "Zone 承载", Value: fallbackDash(strings.Join(zoneParts, " · "))},
	}

	var detailCols []string
	if ob3 {
		detailCols = []string{"租户名", "模式", "Primary Zone", "状态", "Leader Zone", "Leader 节点", "Leader 分区数"}
	} else {
		detailCols = []string{"租户名", "模式", "Primary Zone", "状态", "Leader Zone", "Leader 节点", "Leader LS", "Leader Tablet"}
	}
	detailSub := ""
	if tenantFilter != "" {
		detailSub = fmt.Sprintf("已按关键字 %q 过滤", params["tenant_filter"])
	}
	resp.Tables = []protocol.InspectTable{
		{Title: "Zone / 节点 Leader 汇总", Columns: nodeCols, Rows: nodeRows, TotalRows: len(nodeRows)},
		{Title: "业务租户 Leader 分布明细", Subtitle: detailSub, Columns: detailCols, Rows: detailRows, Truncated: distOut.Truncated, TotalRows: len(detailRows)},
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

// ============================================================================
// Scenario 2: tenant_top_tables (租户 · TOP 大表统计)
// ============================================================================

func newTenantTopTablesScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "tenant_top_tables",
		Name:           "TOP 大表统计",
		Scope:          "tenant",
		Category:       "存储容量",
		Description:    "按物理占用空间排序统计租户 TOP 大表的数据量、分配空间与分区/Tablet 数（兼容 OB 3.x / 4.x 双模式）",
		Channel:        "sys",
		Consistency:    "weak",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "top_n",
				Label:       "返回前 N 张表",
				Type:        "int",
				Required:    false,
				Default:     "20",
				Min:         1,
				Max:         200,
				Description: "默认 20，最大 200",
			},
			{
				Name:        "db_name",
				Label:       "库名/Schema 关键字（可选）",
				Type:        "string",
				Required:    false,
				Default:     "",
				Description: "按库名或 Oracle Schema 模糊筛选，留空统计全租户",
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x sys 通道（全小版本通用）",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
       COUNT(DISTINCT loc.TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(r.DATA_SIZE), 0) AS DATA_BYTES,
       COALESCE(SUM(r.REQUIRED_SIZE), 0) AS REQUIRED_BYTES
FROM oceanbase.CDB_OB_TABLE_LOCATIONS loc
JOIN oceanbase.CDB_OB_TABLET_REPLICAS r
  ON loc.TENANT_ID = r.TENANT_ID AND loc.TABLET_ID = r.TABLET_ID
 AND loc.SVR_IP = r.SVR_IP AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
WHERE loc.TENANT_ID = <tenant_id> AND loc.ROLE = 'LEADER'
  AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
GROUP BY loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE
ORDER BY REQUIRED_BYTES DESC, DATA_BYTES DESC
LIMIT 20`,
				},
				{
					Title:          "OB 4.x MySQL/Oracle 租户降级通道",
					OBVersionRange: "4.x",
					CompatMode:     "mysql/oracle",
					Channel:        "tenant_admin",
					Notes:          "MySQL 用 oceanbase.DBA_*，Oracle 用 SYS.DBA_* 并以 ROWNUM 限制行数",
					SQL: `SELECT loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
       COUNT(DISTINCT loc.TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(r.DATA_SIZE), 0) AS DATA_BYTES,
       COALESCE(SUM(r.REQUIRED_SIZE), 0) AS REQUIRED_BYTES
FROM oceanbase.DBA_OB_TABLE_LOCATIONS loc
JOIN oceanbase.DBA_OB_TABLET_REPLICAS r
  ON loc.TABLET_ID = r.TABLET_ID AND loc.SVR_IP = r.SVR_IP
 AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
WHERE loc.ROLE = 'LEADER' AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
GROUP BY loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE
ORDER BY REQUIRED_BYTES DESC, DATA_BYTES DESC
LIMIT 20`,
				},
				{
					Title:          "OB 3.x sys 通道（含估算行数）",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT t.database_name, t.table_name,
       COUNT(DISTINCT p.partition_id) AS PART_CNT,
       COALESCE(SUM(p.row_count), 0) AS ROW_CNT,
       COALESCE(SUM(p.data_size), 0) AS DATA_BYTES,
       COALESCE(SUM(p.required_size), 0) AS REQUIRED_BYTES
FROM oceanbase.gv$table t
JOIN oceanbase.gv$partition p ON t.tenant_id = p.tenant_id AND t.table_id = p.table_id
WHERE t.tenant_id = <tenant_id> AND t.table_type = 3 AND p.role = 1
GROUP BY t.database_name, t.table_name
ORDER BY REQUIRED_BYTES DESC, DATA_BYTES DESC
LIMIT 20`,
				},
			}
		},
		Run: runTenantTopTables,
	}
}

func runTenantTopTables(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	topN := int(parseInt64Safe(params["top_n"]))
	if topN <= 0 {
		topN = 20
	}
	dbFilter := strings.TrimSpace(params["db_name"])

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "tenant_top_tables",
		ScenarioName: "TOP 大表统计",
		Scope:        "tenant",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		TenantName:   target.TenantName,
		OBVersion:    target.OBVersion,
		CompatMode:   target.CompatMode,
		ExecutedAt:   time.Now().UTC(),
	}

	ob3 := isOB3(target)
	oracle := isOracle(target)
	useSys := runner.HasSysCred()
	if useSys {
		if err := ensureTenantIDForSys(ctx, &target, runner); err != nil {
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已自动降级走租户内通道")
		}
	}

	var (
		sqlStr string
		ch     string
		mode   string // "ob4_phys" | "ob3_sys" | "ob3_mysql_is" | "ob3_oracle_seg"
	)

	if !ob3 {
		mode = "ob4_phys"
		if useSys {
			ch = "sys"
			dbClause := ""
			if dbFilter != "" {
				dbClause = fmt.Sprintf(" AND UPPER(loc.DATABASE_NAME) LIKE UPPER('%%%s%%')", dbFilter)
			}
			sqlStr = fmt.Sprintf(`SELECT loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
       COUNT(DISTINCT loc.TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(r.DATA_SIZE), 0) AS DATA_BYTES,
       COALESCE(SUM(r.REQUIRED_SIZE), 0) AS REQUIRED_BYTES
FROM oceanbase.CDB_OB_TABLE_LOCATIONS loc
JOIN oceanbase.CDB_OB_TABLET_REPLICAS r
  ON loc.TENANT_ID = r.TENANT_ID AND loc.TABLET_ID = r.TABLET_ID
 AND loc.SVR_IP = r.SVR_IP AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
WHERE loc.TENANT_ID = %d AND loc.ROLE = 'LEADER'
  AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')%s
GROUP BY loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE
ORDER BY REQUIRED_BYTES DESC, DATA_BYTES DESC
LIMIT %d`, target.OBTenantID, dbClause, topN)
		} else {
			ch = preferredTenantChannel(runner)
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内视图查询")
			dbClause := ""
			if dbFilter != "" {
				dbClause = fmt.Sprintf(" AND UPPER(loc.DATABASE_NAME) LIKE UPPER('%%%s%%')", dbFilter)
			}
			if oracle {
				sqlStr = fmt.Sprintf(`SELECT * FROM (
  SELECT loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
         COUNT(DISTINCT loc.TABLET_ID) AS TABLET_CNT,
         COALESCE(SUM(r.DATA_SIZE), 0) AS DATA_BYTES,
         COALESCE(SUM(r.REQUIRED_SIZE), 0) AS REQUIRED_BYTES
  FROM SYS.DBA_OB_TABLE_LOCATIONS loc
  JOIN SYS.DBA_OB_TABLET_REPLICAS r
    ON loc.TABLET_ID = r.TABLET_ID AND loc.SVR_IP = r.SVR_IP
   AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
  WHERE loc.ROLE = 'LEADER'
    AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')%s
  GROUP BY loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE
  ORDER BY REQUIRED_BYTES DESC, DATA_BYTES DESC
) WHERE ROWNUM <= %d`, dbClause, topN)
			} else {
				sqlStr = fmt.Sprintf(`SELECT loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
       COUNT(DISTINCT loc.TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(r.DATA_SIZE), 0) AS DATA_BYTES,
       COALESCE(SUM(r.REQUIRED_SIZE), 0) AS REQUIRED_BYTES
FROM oceanbase.DBA_OB_TABLE_LOCATIONS loc
JOIN oceanbase.DBA_OB_TABLET_REPLICAS r
  ON loc.TABLET_ID = r.TABLET_ID AND loc.SVR_IP = r.SVR_IP
 AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
WHERE loc.ROLE = 'LEADER'
  AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')%s
GROUP BY loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE
ORDER BY REQUIRED_BYTES DESC, DATA_BYTES DESC
LIMIT %d`, dbClause, topN)
			}
		}
	} else if useSys {
		mode = "ob3_sys"
		ch = "sys"
		dbClause := ""
		if dbFilter != "" {
			dbClause = fmt.Sprintf(" AND UPPER(t.database_name) LIKE UPPER('%%%s%%')", dbFilter)
		}
		sqlStr = fmt.Sprintf(`SELECT t.database_name, t.table_name,
       COUNT(DISTINCT p.partition_id) AS PART_CNT,
       COALESCE(SUM(p.row_count), 0) AS ROW_CNT,
       COALESCE(SUM(p.data_size), 0) AS DATA_BYTES,
       COALESCE(SUM(p.required_size), 0) AS REQUIRED_BYTES
FROM oceanbase.gv$table t
JOIN oceanbase.gv$partition p ON t.tenant_id = p.tenant_id AND t.table_id = p.table_id
WHERE t.tenant_id = %d AND t.table_type = 3 AND p.role = 1%s
GROUP BY t.database_name, t.table_name
ORDER BY REQUIRED_BYTES DESC, DATA_BYTES DESC
LIMIT %d`, target.OBTenantID, dbClause, topN)
	} else {
		ch = preferredTenantChannel(runner)
		if oracle {
			mode = "ob3_oracle_seg"
			resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，已降级走租户内 DBA_SEGMENTS（仅展示段空间，无行数指标）")
			dbClause := ""
			if dbFilter != "" {
				dbClause = fmt.Sprintf(" WHERE UPPER(OWNER) LIKE UPPER('%%%s%%')", dbFilter)
			}
			sqlStr = fmt.Sprintf(`SELECT * FROM (
  SELECT OWNER, SEGMENT_NAME, SEGMENT_TYPE, COUNT(*) AS PART_CNT, COALESCE(SUM(BYTES), 0) AS TOTAL_BYTES
  FROM DBA_SEGMENTS%s
  GROUP BY OWNER, SEGMENT_NAME, SEGMENT_TYPE
  ORDER BY TOTAL_BYTES DESC
) WHERE ROWNUM <= %d`, dbClause, topN)
		} else {
			mode = "ob3_mysql_is"
			resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，已降级走 information_schema.TABLES（不含宏块分配空间 REQUIRED_SIZE）")
			dbClause := ""
			if dbFilter != "" {
				dbClause = fmt.Sprintf(" AND UPPER(TABLE_SCHEMA) LIKE UPPER('%%%s%%')", dbFilter)
			}
			sqlStr = fmt.Sprintf(`SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE,
       COALESCE(TABLE_ROWS, 0) AS ROW_CNT,
       COALESCE(DATA_LENGTH, 0) AS DATA_BYTES
FROM information_schema.TABLES
WHERE TABLE_SCHEMA NOT IN ('information_schema', 'oceanbase', 'mysql', 'SYS', 'performance_schema')%s
ORDER BY DATA_BYTES DESC, ROW_CNT DESC
LIMIT %d`, dbClause, topN)
		}
	}

	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_top_tables",
	}, sqlStr)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = out.ExecutedChannel
	resp.ReadConsistency = out.ReadConsistency

	var (
		cols          []string
		rows          [][]string
		totalData     int64
		totalRequired int64
	)

	switch mode {
	case "ob4_phys":
		cols = []string{"排名", "库/Schema", "表/对象名", "类型", "Tablet 数", "数据大小", "占用磁盘(REQUIRED)"}
		for i, r := range out.Rows {
			dbName, tblName, tblType := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2)
			tabletCnt := cellAt(r, 3)
			dataB := parseInt64Safe(cellAt(r, 4))
			reqB := parseInt64Safe(cellAt(r, 5))
			totalData += dataB
			totalRequired += reqB
			rows = append(rows, []string{
				strconv.Itoa(i + 1), dbName, tblName, tblType, tabletCnt,
				FormatBytes(dataB), FormatBytes(reqB),
			})
		}
	case "ob3_sys":
		cols = []string{"排名", "库/Schema", "表名", "分区数", "估算行数", "数据大小", "占用磁盘(REQUIRED)"}
		for i, r := range out.Rows {
			dbName, tblName, partCnt, rowCnt := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3)
			dataB := parseInt64Safe(cellAt(r, 4))
			reqB := parseInt64Safe(cellAt(r, 5))
			totalData += dataB
			totalRequired += reqB
			rows = append(rows, []string{
				strconv.Itoa(i + 1), dbName, tblName, partCnt, rowCnt,
				FormatBytes(dataB), FormatBytes(reqB),
			})
		}
	case "ob3_mysql_is":
		cols = []string{"排名", "库名", "表名", "类型", "估算行数", "数据大小(DATA_LENGTH)"}
		for i, r := range out.Rows {
			dataB := parseInt64Safe(cellAt(r, 4))
			totalData += dataB
			totalRequired += dataB
			rows = append(rows, []string{
				strconv.Itoa(i + 1), cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3),
				FormatBytes(dataB),
			})
		}
	case "ob3_oracle_seg":
		cols = []string{"排名", "Schema", "对象名", "段类型", "段数", "空间占用(BYTES)"}
		for i, r := range out.Rows {
			bytesVal := parseInt64Safe(cellAt(r, 4))
			totalData += bytesVal
			totalRequired += bytesVal
			rows = append(rows, []string{
				strconv.Itoa(i + 1), cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3),
				FormatBytes(bytesVal),
			})
		}
	}

	resp.Summary = []protocol.InspectKV{
		{Label: "返回对象", Value: fmt.Sprintf("Top %d / 实得 %d", topN, len(rows))},
		{Label: "汇总数据量", Value: FormatBytes(totalData)},
		{Label: "汇总占用空间", Value: FormatBytes(totalRequired)},
	}
	sub := ""
	if dbFilter != "" {
		sub = fmt.Sprintf("筛选条件: 库/Schema 含 %q", dbFilter)
	}
	resp.Tables = []protocol.InspectTable{
		{Title: fmt.Sprintf("TOP %d 大表空间排行", topN), Subtitle: sub, Columns: cols, Rows: rows, Truncated: out.Truncated, TotalRows: len(rows)},
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

// ============================================================================
// Scenario 3: tenant_ddl_progress (租户 · 建索引与 DDL 任务进度)
// ============================================================================

func newTenantDDLProgressScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "tenant_ddl_progress",
		Name:           "建索引与 DDL 任务进度",
		Scope:          "tenant",
		Category:       "DDL进度",
		Description:    "查看当前进行中的建索引与 DDL 任务阶段、行数进度与耗时（按 r 可持续刷新，兼容 OB 3.x / 4.x）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x DDL/建索引实时进度 (GV$SESSION_LONGOPS)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "服务端自动按 MESSAGE 中的 TENANT_ID 精确匹配目标租户并解析任务阶段与行数进度",
					SQL: `SELECT SID, TRACE_ID, OPNAME, TARGET, SVR_IP, SVR_PORT,
       START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
FROM oceanbase.GV$SESSION_LONGOPS
ORDER BY START_TIME DESC
LIMIT 500`,
				},
				{
					Title:          "OB 3.x 长操作进度 (gv$session_longops)",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT SID, OPNAME, TARGET, SVR_IP, SVR_PORT,
       START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
FROM oceanbase.gv$session_longops
ORDER BY START_TIME DESC
LIMIT 200`,
				},
				{
					Title:          "OB 3.x 全局索引构建状态 (__all_index_build_stat)",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT gmt_create, gmt_modified, data_table_id, index_table_id, status, snapshot, schema_version
FROM oceanbase.__all_index_build_stat
WHERE tenant_id = <tenant_id>
ORDER BY gmt_modified DESC
LIMIT 200`,
				},
			}
		},
		Run: runTenantDDLProgress,
	}
}

func runTenantDDLProgress(ctx context.Context, target TargetContext, _ map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	resp := &protocol.InspectRunResp{
		ScenarioKey:  "tenant_ddl_progress",
		ScenarioName: "建索引与 DDL 任务进度",
		Scope:        "tenant",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		TenantName:   target.TenantName,
		OBVersion:    target.OBVersion,
		CompatMode:   target.CompatMode,
		ExecutedAt:   time.Now().UTC(),
	}

	ob3 := isOB3(target)
	oracle := isOracle(target)
	useSys := runner.HasSysCred()
	if useSys {
		if err := ensureTenantIDForSys(ctx, &target, runner); err != nil {
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已尝试降级走租户内通道")
		}
	}

	if !ob3 {
		ch := "sys"
		sqlStr := `SELECT SID, TRACE_ID, OPNAME, TARGET, SVR_IP, SVR_PORT,
       START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
FROM oceanbase.GV$SESSION_LONGOPS
ORDER BY START_TIME DESC
LIMIT 500`
		if !useSys {
			ch = preferredTenantChannel(runner)
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内 GV$SESSION_LONGOPS")
			if oracle {
				sqlStr = `SELECT * FROM (
  SELECT SID, TRACE_ID, OPNAME, TARGET, SVR_IP, SVR_PORT,
         START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
  FROM SYS.GV$SESSION_LONGOPS
  ORDER BY START_TIME DESC
) WHERE ROWNUM <= 500`
			}
		}

		out, err := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_progress",
		}, sqlStr)
		if err != nil {
			if !useSys && oracle {
				return nil, fmt.Errorf("Oracle 模式租户内访问 GV$SESSION_LONGOPS 失败（部分 OB 4.3+/4.4 需经 sys 通道查看），请管理员为集群 %s 配置 sys 凭证: %w", target.ClusterName, err)
			}
			return nil, err
		}
		resp.ExecutedChannel = out.ExecutedChannel
		resp.ReadConsistency = out.ReadConsistency

		tidStr := strconv.FormatInt(target.OBTenantID, 10)
		var rows [][]string
		for _, r := range out.Rows {
			msg := cellAt(r, 10)
			if useSys && target.OBTenantID > 0 {
				m := reLongopsTenantID.FindStringSubmatch(msg)
				if len(m) < 2 || m[1] != tidStr {
					continue
				}
			}
			taskID, phase, progress := parseLongopsMessage(msg)
			elapsed := FormatSeconds(parseFloat64Safe(cellAt(r, 7)))
			remainRaw := cellAt(r, 8)
			remain := "-"
			if remainRaw != "" && parseFloat64Safe(remainRaw) >= 0 {
				remain = FormatSeconds(parseFloat64Safe(remainRaw))
			}
			rows = append(rows, []string{
				fallbackDash(taskID),
				cellAt(r, 2), // OPNAME
				cellAt(r, 3), // TARGET
				fallbackDash(phase),
				fallbackDash(progress),
				elapsed,
				remain,
				cellAt(r, 4), // SVR_IP
				cellAt(r, 6), // START_TIME
				TruncateSingleLine(msg, 96),
			})
		}

		tone := "ok"
		if len(rows) > 0 {
			tone = "warn"
		}
		resp.Summary = []protocol.InspectKV{
			{Label: "进行中 DDL/长操作", Value: fmt.Sprintf("%d 项", len(rows)), Tone: tone},
			{Label: "视图来源", Value: "GV$SESSION_LONGOPS"},
		}
		resp.Warnings = append(resp.Warnings, "OB 4.x GV$SESSION_LONGOPS 仅展示当前活跃/进行中的 DDL 与长操作任务，按 r 可刷新观察进度")
		resp.Tables = []protocol.InspectTable{
			{
				Title:     "进行中建索引与 DDL 任务",
				Columns:   []string{"任务ID", "操作类型", "目标对象", "当前阶段", "处理进度", "已耗时", "预计剩余", "节点", "开始时间", "原始详情"},
				Rows:      rows,
				Truncated: out.Truncated,
				TotalRows: len(rows),
			},
		}
		resp.Duration = time.Since(start).Round(time.Millisecond).String()
		return resp, nil
	}

	// OB 3.x path
	if !useSys && oracle {
		return nil, fmt.Errorf("OB 3.x Oracle 租户未开放租户内 DDL 进度视图，请管理员为集群 %s 配置 sys 凭证", target.ClusterName)
	}
	ch := "sys"
	if !useSys {
		ch = preferredTenantChannel(runner)
		resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，仅查询租户内 gv$session_longops（无法查询全局索引构建表与后台任务表）")
	}

	longSQL := `SELECT SID, OPNAME, TARGET, SVR_IP, SVR_PORT,
       START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
FROM oceanbase.gv$session_longops
ORDER BY START_TIME DESC
LIMIT 200`
	longOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_progress",
	}, longSQL)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = longOut.ExecutedChannel
	resp.ReadConsistency = longOut.ReadConsistency

	tidStr := strconv.FormatInt(target.OBTenantID, 10)
	var longRows [][]string
	for _, r := range longOut.Rows {
		msg := cellAt(r, 9)
		if useSys && target.OBTenantID > 0 {
			if m := reLongopsTenantID.FindStringSubmatch(msg); len(m) >= 2 && m[1] != tidStr {
				continue
			}
		}
		_, phase, progress := parseLongopsMessage(msg)
		startDisp := cellAt(r, 5)
		if ts, ok := parseOBTimestamp(startDisp); ok {
			startDisp = ts.Local().Format("2006-01-02 15:04:05")
		}
		longRows = append(longRows, []string{
			cellAt(r, 0), // SID
			cellAt(r, 1), // OPNAME
			cellAt(r, 2), // TARGET
			fallbackDash(phase),
			fallbackDash(progress),
			FormatSeconds(parseFloat64Safe(cellAt(r, 6))),
			cellAt(r, 3), // SVR_IP
			startDisp,
			TruncateSingleLine(msg, 96),
		})
	}

	var idxRows [][]string
	var sysTaskRows [][]string
	if useSys {
		idxSQL := fmt.Sprintf(`SELECT gmt_create, gmt_modified, data_table_id, index_table_id, status, snapshot, schema_version
FROM oceanbase.__all_index_build_stat
WHERE tenant_id = %d
ORDER BY gmt_modified DESC
LIMIT 200`, target.OBTenantID)
		if idxOut, ierr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: 15, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_idx3",
		}, idxSQL); ierr == nil {
			for _, r := range idxOut.Rows {
				idxRows = append(idxRows, []string{
					cellAt(r, 2), cellAt(r, 3), cellAt(r, 4), cellAt(r, 5), cellAt(r, 6), cellAt(r, 0), cellAt(r, 1),
				})
			}
		} else {
			resp.Warnings = append(resp.Warnings, "查询 __all_index_build_stat 失败: "+ierr.Error())
		}

		sysTaskSQL := fmt.Sprintf(`SELECT start_time, task_type, task_id, svr_ip, svr_port, comment, is_cancel
FROM oceanbase.__all_virtual_sys_task_status
WHERE tenant_id = %d
ORDER BY start_time DESC
LIMIT 200`, target.OBTenantID)
		if stOut, serr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: 15, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_systask3",
		}, sysTaskSQL); serr == nil {
			for _, r := range stOut.Rows {
				sysTaskRows = append(sysTaskRows, []string{
					cellAt(r, 2), cellAt(r, 1), cellAt(r, 3), cellAt(r, 0), cellAt(r, 6), TruncateSingleLine(cellAt(r, 5), 80),
				})
			}
		} else {
			resp.Warnings = append(resp.Warnings, "查询 __all_virtual_sys_task_status 失败: "+serr.Error())
		}
	}

	resp.Summary = []protocol.InspectKV{
		{Label: "长操作进度", Value: fmt.Sprintf("%d 项", len(longRows))},
		{Label: "全局索引构建记录", Value: fmt.Sprintf("%d 项", len(idxRows))},
		{Label: "后台系统任务", Value: fmt.Sprintf("%d 项", len(sysTaskRows))},
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "长操作进度 (gv$session_longops)",
		Columns:   []string{"SID", "操作类型", "目标对象", "阶段", "进度", "已耗时", "节点", "开始时间", "详情"},
		Rows:      longRows,
		Truncated: longOut.Truncated,
		TotalRows: len(longRows),
	})
	if useSys {
		resp.Tables = append(resp.Tables,
			protocol.InspectTable{
				Title:     "全局索引构建状态 (__all_index_build_stat)",
				Columns:   []string{"主表ID", "索引表ID", "状态", "快照", "Schema版本", "创建时间", "更新时间"},
				Rows:      idxRows,
				TotalRows: len(idxRows),
			},
			protocol.InspectTable{
				Title:     "租户后台系统任务 (__all_virtual_sys_task_status)",
				Columns:   []string{"任务ID", "任务类型", "节点", "开始时间", "已取消", "说明"},
				Rows:      sysTaskRows,
				TotalRows: len(sysTaskRows),
			},
		)
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func parseLongopsMessage(msg string) (taskID, phase, progress string) {
	if m := reLongopsTaskID.FindStringSubmatch(msg); len(m) >= 2 {
		taskID = strings.TrimSpace(m[1])
	}
	if m := reLongopsStatus.FindStringSubmatch(msg); len(m) >= 2 {
		phase = strings.TrimSpace(m[1])
	}
	var parts []string
	if m := reLongopsScanned.FindStringSubmatch(msg); len(m) >= 2 {
		parts = append(parts, "扫描:"+m[1])
	}
	if m := reLongopsSorted.FindStringSubmatch(msg); len(m) >= 2 {
		parts = append(parts, "排序:"+m[1])
	}
	if m := reLongopsInserted.FindStringSubmatch(msg); len(m) >= 2 {
		parts = append(parts, "写入:"+m[1])
	}
	if m := reLongopsSSTable.FindStringSubmatch(msg); len(m) >= 2 {
		parts = append(parts, "SSTable:"+strings.TrimSpace(m[1]))
	}
	if m := reLongopsPendingTx.FindStringSubmatch(msg); len(m) >= 2 {
		parts = append(parts, "等待事务:"+m[1])
	}
	progress = strings.Join(parts, " ")
	return taskID, phase, progress
}

// ============================================================================
// Scenario 4: tenant_active_sessions (租户 · 活跃会话与长事务速查)
// ============================================================================

func newTenantActiveSessionsScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "tenant_active_sessions",
		Name:           "活跃会话与长事务速查",
		Scope:          "tenant",
		Category:       "会话事务",
		Description:    "过滤空闲会话，按耗时定位慢 SQL、长事务与悬挂事务（兼容 OB 3.x / 4.x 双模式）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "min_seconds",
				Label:       "活跃会话最低耗时（秒）",
				Type:        "int",
				Required:    false,
				Default:     "0",
				Min:         0,
				Max:         86400,
				Description: "默认 0 展示全部非 Sleep 活跃会话",
			},
			{
				Name:        "long_tx_seconds",
				Label:       "长事务判定阈值（秒）",
				Type:        "int",
				Required:    false,
				Default:     "60",
				Min:         1,
				Max:         86400,
				Description: "超过该时长的事务或处于悬挂状态的事务均会被标出",
			},
			{
				Name:        "top_n",
				Label:       "每表最多返回行数",
				Type:        "int",
				Required:    false,
				Default:     "50",
				Min:         1,
				Max:         500,
				Description: "默认 50，最大 500",
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x 活跃会话 (GV$OB_PROCESSLIST)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "Oracle 租户内通道使用 SYS.GV$OB_PROCESSLIST 并对 \"USER\" 列加双引号",
					SQL: `SELECT ID, USER, DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
       TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '<tenant_name>' AND COMMAND <> 'Sleep' AND TIME >= 0
ORDER BY TIME DESC
LIMIT 50`,
				},
				{
					Title:          "OB 4.x 活跃/长事务 (GV$OB_TRANSACTION_PARTICIPANTS)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
       CTX_CREATE_TIME, TX_EXPIRED_TIME, LAST_REQUEST_TIME, PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TENANT_ID = <tenant_id>
ORDER BY CTX_CREATE_TIME ASC
LIMIT 50`,
				},
				{
					Title:          "OB 3.x 活跃会话与事务 (sys 通道)",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT id, user, db, host, user_client_ip, svr_ip, command, state,
       time, total_time, trans_id, trans_state, sql_id, info
FROM oceanbase.__all_virtual_processlist
WHERE tenant = '<tenant_name>' AND command <> 'Sleep' AND time >= 0
ORDER BY time DESC
LIMIT 50`,
				},
			}
		},
		Run: runTenantActiveSessions,
	}
}

func runTenantActiveSessions(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if err := ValidateSafeParamString("tenant_name", target.TenantName); err != nil {
		return nil, err
	}
	minSec := int(parseInt64Safe(params["min_seconds"]))
	longTxSec := int(parseInt64Safe(params["long_tx_seconds"]))
	if longTxSec <= 0 {
		longTxSec = 60
	}
	topN := int(parseInt64Safe(params["top_n"]))
	if topN <= 0 {
		topN = 50
	}

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "tenant_active_sessions",
		ScenarioName: "活跃会话与长事务速查",
		Scope:        "tenant",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		TenantName:   target.TenantName,
		OBVersion:    target.OBVersion,
		CompatMode:   target.CompatMode,
		ExecutedAt:   time.Now().UTC(),
	}

	ob3 := isOB3(target)
	oracle := isOracle(target)
	useSys := runner.HasSysCred()
	if useSys {
		if err := ensureTenantIDForSys(ctx, &target, runner); err != nil {
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已降级走租户内通道")
		}
	}

	var (
		sessSQL string
		txSQL   string
		ch      string
		minimal bool
	)

	if !ob3 {
		if useSys {
			ch = "sys"
			sessSQL = fmt.Sprintf(`SELECT ID, USER, DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
       TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '%s' AND COMMAND <> 'Sleep' AND TIME >= %d
ORDER BY TIME DESC
LIMIT %d`, target.TenantName, minSec, topN)
			txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
       CTX_CREATE_TIME, TX_EXPIRED_TIME, LAST_REQUEST_TIME, PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TENANT_ID = %d
ORDER BY CTX_CREATE_TIME ASC
LIMIT %d`, target.OBTenantID, topN)
		} else {
			ch = preferredTenantChannel(runner)
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内视图查询")
			if oracle {
				sessSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT ID, "USER", DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
         TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
  FROM SYS.GV$OB_PROCESSLIST
  WHERE COMMAND <> 'Sleep' AND TIME >= %d
  ORDER BY TIME DESC
) WHERE ROWNUM <= %d`, minSec, topN)
				txSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
         CTX_CREATE_TIME, TX_EXPIRED_TIME, LAST_REQUEST_TIME, PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
  FROM SYS.GV$OB_TRANSACTION_PARTICIPANTS
  ORDER BY CTX_CREATE_TIME ASC
) WHERE ROWNUM <= %d`, topN)
			} else {
				sessSQL = fmt.Sprintf(`SELECT ID, USER, DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
       TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE COMMAND <> 'Sleep' AND TIME >= %d
ORDER BY TIME DESC
LIMIT %d`, minSec, topN)
				txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
       CTX_CREATE_TIME, TX_EXPIRED_TIME, LAST_REQUEST_TIME, PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
ORDER BY CTX_CREATE_TIME ASC
LIMIT %d`, topN)
			}
		}
	} else if useSys {
		ch = "sys"
		sessSQL = fmt.Sprintf(`SELECT id, user, db, host, user_client_ip, svr_ip, command, state,
       time, total_time, trans_id, trans_state, sql_id, info
FROM oceanbase.__all_virtual_processlist
WHERE tenant = '%s' AND command <> 'Sleep' AND time >= %d
ORDER BY time DESC
LIMIT %d`, target.TenantName, minSec, topN)
		txSQL = fmt.Sprintf(`SELECT trans_id, session_id, svr_ip, state, part_trans_action,
       ctx_create_time, expired_time, pending_log_size, flushed_log_size
FROM oceanbase.__all_virtual_trans_stat
WHERE tenant_id = %d
ORDER BY ctx_create_time ASC
LIMIT %d`, target.OBTenantID, topN)
	} else {
		ch = preferredTenantChannel(runner)
		resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，长事务视图 (__all_virtual_trans_stat) 仅 sys 租户可用，本次仅展示活跃会话")
		if oracle {
			sessSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT ID, "USER", DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
         TIME, TIME AS TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
  FROM GV$OB_SESSION
  WHERE COMMAND <> 'Sleep' AND TIME >= %d
  ORDER BY TIME DESC
) WHERE ROWNUM <= %d`, minSec, topN)
		} else {
			minimal = true
			sessSQL = fmt.Sprintf(`SELECT ID, USER, DB, HOST, COMMAND, STATE, TIME, INFO
FROM information_schema.PROCESSLIST
WHERE COMMAND <> 'Sleep' AND TIME >= %d
ORDER BY TIME DESC
LIMIT %d`, minSec, topN)
		}
	}

	sessOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_active_sessions",
	}, sessSQL)
	if err != nil {
		if ob3 && oracle && !useSys {
			return nil, fmt.Errorf("OB 3.x Oracle 租户内访问 GV$OB_SESSION 失败（需 V3.2.4 BP5+），建议管理员为集群 %s 配置 sys 凭证: %w", target.ClusterName, err)
		}
		return nil, err
	}
	resp.ExecutedChannel = sessOut.ExecutedChannel
	resp.ReadConsistency = sessOut.ReadConsistency

	var sessRows [][]string
	var maxSessSec float64
	for _, r := range sessOut.Rows {
		info := ""
		if minimal {
			info = cellAt(r, 7)
		} else {
			info = cellAt(r, 13)
		}
		if strings.Contains(info, "/* obx:inspect_") {
			continue
		}
		if minimal {
			tSec := parseFloat64Safe(cellAt(r, 6))
			if tSec > maxSessSec {
				maxSessSec = tSec
			}
			sessRows = append(sessRows, []string{
				cellAt(r, 0), cellAt(r, 1), fallbackDash(cellAt(r, 2)), cellAt(r, 3),
				cellAt(r, 4), fallbackDash(cellAt(r, 5)), FormatSeconds(tSec),
				TruncateSingleLine(info, 88),
			})
		} else {
			tSec := parseFloat64Safe(cellAt(r, 8))
			if tSec > maxSessSec {
				maxSessSec = tSec
			}
			clientIP := cellAt(r, 4)
			if clientIP == "" {
				clientIP = cellAt(r, 3)
			}
			sessRows = append(sessRows, []string{
				cellAt(r, 0), cellAt(r, 1), fallbackDash(cellAt(r, 2)), clientIP, cellAt(r, 5),
				cellAt(r, 6), fallbackDash(cellAt(r, 7)), FormatSeconds(tSec),
				fallbackDash(cellAt(r, 10)), fallbackDash(cellAt(r, 11)), fallbackDash(cellAt(r, 12)),
				TruncateSingleLine(info, 88),
			})
		}
	}

	var txRows [][]string
	longTxCount := 0
	hangingTxCount := 0
	now := time.Now()

	if txSQL != "" {
		txOut, terr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_long_tx",
		}, txSQL)
		if terr != nil {
			resp.Warnings = append(resp.Warnings, "查询事务视图失败（已保留活跃会话结果）: "+terr.Error())
		} else {
			for _, r := range txOut.Rows {
				var txID, sid, svrIP, state, action, createRaw, expireRaw string
				var pendLog, flushLog int64
				if !ob3 {
					txID, sid, svrIP, state, action = cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 4), cellAt(r, 5)
					createRaw, expireRaw = cellAt(r, 6), cellAt(r, 7)
					pendLog, flushLog = parseInt64Safe(cellAt(r, 9)), parseInt64Safe(cellAt(r, 10))
				} else {
					txID, sid, svrIP, state, action = cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3), cellAt(r, 4)
					createRaw, expireRaw = cellAt(r, 5), cellAt(r, 6)
					pendLog, flushLog = parseInt64Safe(cellAt(r, 7)), parseInt64Safe(cellAt(r, 8))
				}
				upperSt := strings.ToUpper(state)
				isHanging := upperSt == "PREPARE" || upperSt == "REDO COMPLETE" || upperSt == "PRECOMMIT"
				var durSec float64 = -1
				if ts, ok := parseOBTimestamp(createRaw); ok {
					durSec = now.Sub(ts).Seconds()
					if durSec < 0 {
						durSec = 0
					}
				}
				isLong := durSec >= float64(longTxSec)
				if !isLong && !isHanging {
					continue
				}
				if isLong {
					longTxCount++
				}
				if isHanging {
					hangingTxCount++
				}
				tag := "长事务"
				if isHanging {
					tag = "悬挂事务"
				}
				txRows = append(txRows, []string{
					TruncateSingleLine(txID, 32),
					fallbackDash(sid),
					svrIP,
					tag,
					fallbackDash(state),
					fallbackDash(action),
					FormatSeconds(durSec),
					createRaw,
					fallbackDash(expireRaw),
					FormatBytes(pendLog + flushLog),
				})
			}
		}
	}

	sessTone := "ok"
	if len(sessRows) > 0 && maxSessSec >= 10 {
		sessTone = "warn"
	}
	txTone := "ok"
	if longTxCount > 0 || hangingTxCount > 0 {
		txTone = "warn"
	}
	if hangingTxCount > 0 {
		txTone = "err"
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "活跃会话", Value: fmt.Sprintf("%d 个（最长 %s）", len(sessRows), FormatSeconds(maxSessSec)), Tone: sessTone},
		{Label: fmt.Sprintf("长事务(>=%ds)", longTxSec), Value: fmt.Sprintf("%d 个", longTxCount), Tone: txTone},
		{Label: "悬挂事务", Value: fmt.Sprintf("%d 个", hangingTxCount), Tone: txTone},
	}

	sessCols := []string{"会话ID", "用户", "库/Schema", "客户端IP", "节点", "命令", "状态", "耗时", "事务ID", "事务状态", "SQL_ID", "当前SQL摘要"}
	if minimal {
		sessCols = []string{"会话ID", "用户", "库名", "客户端", "命令", "状态", "耗时", "当前SQL摘要"}
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "活跃会话明细（已排除空闲与本工具自身查询）",
		Columns:   sessCols,
		Rows:      sessRows,
		Truncated: sessOut.Truncated,
		TotalRows: len(sessRows),
	})
	if txSQL != "" {
		resp.Tables = append(resp.Tables, protocol.InspectTable{
			Title:     fmt.Sprintf("长事务与悬挂事务（阈值 >= %ds）", longTxSec),
			Columns:   []string{"事务ID", "会话ID", "节点", "风险类型", "状态", "动作", "持续时长", "创建时间", "过期时间", "日志体积"},
			Rows:      txRows,
			TotalRows: len(txRows),
		})
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

// ============================================================================
// Scenario 5: tenant_lock_waits (租户 · 锁等待与阻塞链排查)
// ============================================================================

func newTenantLockWaitsScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "tenant_lock_waits",
		Name:           "锁等待与阻塞链排查",
		Scope:          "tenant",
		Category:       "锁与阻塞",
		Description:    "识别当前行锁/事务锁冲突、拼装等待者到持锁根阻塞源的完整链路（兼容 OB 3.x / 4.x 双模式）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "top_n",
				Label:       "最多返回条数",
				Type:        "int",
				Required:    false,
				Default:     "50",
				Min:         1,
				Max:         500,
				Description: "默认 50，最大 500",
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x 锁等待 (GV$OB_LOCKS, V4.2.0+ 通用基线列)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "OB 中 BLOCK=1 表示被阻塞；TYPE='TX' 时 ID1 为持锁事务 ID，服务端自动关联事务与会话拼装阻塞链",
					SQL: `SELECT SVR_IP, SVR_PORT, TRANS_ID, TYPE, ID1, LMODE, REQUEST, CTIME, BLOCK
FROM oceanbase.GV$OB_LOCKS
WHERE TENANT_ID = <tenant_id> AND BLOCK = 1
ORDER BY CTIME DESC
LIMIT 50`,
				},
				{
					Title:          "OB 3.x 行锁等待与持锁关联 (sys 通道)",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT w.svr_ip, w.table_id, w.session_id AS waiter_sid, w.block_session_id,
       w.try_lock_times, w.time_after_recv,
       h.session_id AS holder_sid, h.trans_id AS holder_tx_id, h.ctx_create_time
FROM oceanbase.__all_virtual_lock_wait_stat w
JOIN oceanbase.__all_virtual_trans_lock_stat h
  ON w.table_id = h.table_id AND w.rowkey = h.rowkey
WHERE h.tenant_id = <tenant_id> AND w.need_wait = 1
ORDER BY w.time_after_recv DESC
LIMIT 50`,
				},
			}
		},
		Run: runTenantLockWaits,
	}
}

func runTenantLockWaits(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if err := ValidateSafeParamString("tenant_name", target.TenantName); err != nil {
		return nil, err
	}
	topN := int(parseInt64Safe(params["top_n"]))
	if topN <= 0 {
		topN = 50
	}

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "tenant_lock_waits",
		ScenarioName: "锁等待与阻塞链排查",
		Scope:        "tenant",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		TenantName:   target.TenantName,
		OBVersion:    target.OBVersion,
		CompatMode:   target.CompatMode,
		ExecutedAt:   time.Now().UTC(),
	}

	ob3 := isOB3(target)
	oracle := isOracle(target)
	useSys := runner.HasSysCred()
	if useSys {
		if err := ensureTenantIDForSys(ctx, &target, runner); err != nil {
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已降级走租户内通道")
		}
	}

	if !ob3 {
		return runOB4LockWaits(ctx, target, topN, useSys, oracle, runner, resp, start)
	}
	return runOB3LockWaits(ctx, target, topN, useSys, oracle, runner, resp, start)
}

type sessBrief struct {
	user  string
	host  string
	state string
	time  string
	sql   string
}

type txBrief struct {
	sessionID string
	state     string
	createdAt string
}

func runOB4LockWaits(
	ctx context.Context,
	target TargetContext,
	topN int,
	useSys, oracle bool,
	runner Runner,
	resp *protocol.InspectRunResp,
	start time.Time,
) (*protocol.InspectRunResp, error) {
	ch := "sys"
	var lockSQL, txSQL, sessSQL string
	if useSys {
		lockSQL = fmt.Sprintf(`SELECT SVR_IP, SVR_PORT, TRANS_ID, TYPE, ID1, LMODE, REQUEST, CTIME, BLOCK
FROM oceanbase.GV$OB_LOCKS
WHERE TENANT_ID = %d AND BLOCK = 1
ORDER BY CTIME DESC
LIMIT %d`, target.OBTenantID, topN)
		txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, STATE, CTX_CREATE_TIME
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TENANT_ID = %d
LIMIT 500`, target.OBTenantID)
		sessSQL = fmt.Sprintf(`SELECT ID, USER, HOST, STATE, TIME, TRANS_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '%s'
LIMIT 500`, target.TenantName)
	} else {
		ch = preferredTenantChannel(runner)
		resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内视图查询")
		if oracle {
			lockSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT SVR_IP, SVR_PORT, TRANS_ID, TYPE, ID1, LMODE, REQUEST, CTIME, BLOCK
  FROM SYS.GV$OB_LOCKS
  WHERE BLOCK = 1
  ORDER BY CTIME DESC
) WHERE ROWNUM <= %d`, topN)
			txSQL = `SELECT * FROM (SELECT TX_ID, SESSION_ID, STATE, CTX_CREATE_TIME FROM SYS.GV$OB_TRANSACTION_PARTICIPANTS) WHERE ROWNUM <= 500`
			sessSQL = `SELECT * FROM (SELECT ID, "USER", HOST, STATE, TIME, TRANS_ID, INFO FROM SYS.GV$OB_PROCESSLIST) WHERE ROWNUM <= 500`
		} else {
			lockSQL = fmt.Sprintf(`SELECT SVR_IP, SVR_PORT, TRANS_ID, TYPE, ID1, LMODE, REQUEST, CTIME, BLOCK
FROM oceanbase.GV$OB_LOCKS
WHERE BLOCK = 1
ORDER BY CTIME DESC
LIMIT %d`, topN)
			txSQL = `SELECT TX_ID, SESSION_ID, STATE, CTX_CREATE_TIME FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS LIMIT 500`
			sessSQL = `SELECT ID, USER, HOST, STATE, TIME, TRANS_ID, INFO FROM oceanbase.GV$OB_PROCESSLIST LIMIT 500`
		}
	}

	lockOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits",
	}, lockSQL)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = lockOut.ExecutedChannel
	resp.ReadConsistency = lockOut.ReadConsistency

	if len(lockOut.Rows) == 0 {
		resp.Summary = []protocol.InspectKV{
			{Label: "当前锁等待", Value: "0 条（无阻塞）", Tone: "ok"},
			{Label: "根阻塞源", Value: "0 个", Tone: "ok"},
		}
		resp.Tables = []protocol.InspectTable{
			{
				Title:   "阻塞链分析",
				Columns: []string{"等待事务", "等待会话", "等待用户", "等待时长", "锁类型/请求", "阻塞源事务", "阻塞源会话", "阻塞源用户", "阻塞源状态", "等待SQL摘要", "阻塞源SQL摘要"},
				Rows:    nil,
			},
		}
		resp.Duration = time.Since(start).Round(time.Millisecond).String()
		return resp, nil
	}

	txMap := make(map[string]txBrief)
	if txOut, terr := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: 15, MaxRows: DefaultMaxRows, Op: "inspect_lock_tx",
	}, txSQL); terr == nil {
		for _, r := range txOut.Rows {
			txID := cellAt(r, 0)
			if txID != "" {
				txMap[txID] = txBrief{sessionID: cellAt(r, 1), state: cellAt(r, 2), createdAt: cellAt(r, 3)}
			}
		}
	} else {
		resp.Warnings = append(resp.Warnings, "关联事务参与者视图失败，仅展示原始锁信息: "+terr.Error())
	}

	sessByID := make(map[string]sessBrief)
	sessByTx := make(map[string]sessBrief)
	if sessOut, serr := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: 15, MaxRows: DefaultMaxRows, Op: "inspect_lock_sess",
	}, sessSQL); serr == nil {
		for _, r := range sessOut.Rows {
			b := sessBrief{
				user: cellAt(r, 1), host: cellAt(r, 2), state: cellAt(r, 3),
				time: cellAt(r, 4), sql: TruncateSingleLine(cellAt(r, 6), 64),
			}
			if sid := cellAt(r, 0); sid != "" {
				sessByID[sid] = b
			}
			if txID := cellAt(r, 5); txID != "" && txID != "0" {
				sessByTx[txID] = b
			}
		}
	} else {
		resp.Warnings = append(resp.Warnings, "关联会话视图失败，仅展示事务级阻塞关系: "+serr.Error())
	}

	lookupSess := func(txID string) (string, sessBrief, string) {
		tb := txMap[txID]
		sid := tb.sessionID
		if sb, ok := sessByID[sid]; ok && sid != "" {
			return sid, sb, tb.state
		}
		if sb, ok := sessByTx[txID]; ok {
			return sid, sb, tb.state
		}
		return sid, sessBrief{}, tb.state
	}

	waiterTxSet := make(map[string]bool)
	holderTxSet := make(map[string]bool)
	var maxWaitSec float64
	var chainRows [][]string
	var rawRows [][]string

	for _, r := range lockOut.Rows {
		svrIP := cellAt(r, 0)
		waiterTx := cellAt(r, 2)
		lockType := strings.ToUpper(cellAt(r, 3))
		id1 := cellAt(r, 4)
		lmode := cellAt(r, 5)
		reqMode := cellAt(r, 6)
		waitSec := parseFloat64Safe(cellAt(r, 7)) / 1_000_000.0
		if waitSec > maxWaitSec {
			maxWaitSec = waitSec
		}
		if waiterTx != "" {
			waiterTxSet[waiterTx] = true
		}

		rawRows = append(rawRows, []string{
			svrIP, waiterTx, lockType, id1, fallbackDash(lmode), fallbackDash(reqMode), FormatSeconds(waitSec),
		})

		if lockType == "TX" {
			holderTx := id1
			if holderTx != "" {
				holderTxSet[holderTx] = true
			}
			wSID, wSess, _ := lookupSess(waiterTx)
			hSID, hSess, hTxState := lookupSess(holderTx)
			hState := hSess.state
			if hTxState != "" {
				if hState != "" {
					hState += "/" + hTxState
				} else {
					hState = hTxState
				}
			}
			chainRows = append(chainRows, []string{
				waiterTx, fallbackDash(wSID), fallbackDash(wSess.user), FormatSeconds(waitSec),
				fmt.Sprintf("%s(%s)", lockType, fallbackDash(reqMode)),
				fallbackDash(holderTx), fallbackDash(hSID), fallbackDash(hSess.user), fallbackDash(hState),
				fallbackDash(wSess.sql), fallbackDash(hSess.sql),
			})
		}
	}

	rootBlockers := 0
	for h := range holderTxSet {
		if !waiterTxSet[h] {
			rootBlockers++
		}
	}

	resp.Summary = []protocol.InspectKV{
		{Label: "锁等待条目", Value: fmt.Sprintf("%d 条", len(rawRows)), Tone: "warn"},
		{Label: "受阻事务", Value: fmt.Sprintf("%d 个", len(waiterTxSet)), Tone: "warn"},
		{Label: "根阻塞源", Value: fmt.Sprintf("%d 个", rootBlockers), Tone: "err"},
		{Label: "最长等待", Value: FormatSeconds(maxWaitSec), Tone: "err"},
	}
	if len(chainRows) > 0 {
		resp.Tables = append(resp.Tables, protocol.InspectTable{
			Title:     "事务锁阻塞链分析 (TYPE=TX)",
			Columns:   []string{"等待事务", "等待会话", "等待用户", "等待时长", "锁请求", "阻塞源事务", "阻塞源会话", "阻塞源用户", "阻塞源状态", "等待SQL摘要", "阻塞源SQL摘要"},
			Rows:      chainRows,
			TotalRows: len(chainRows),
		})
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "原始锁等待明细 (GV$OB_LOCKS)",
		Columns:   []string{"节点", "等待事务", "锁类型", "ID1(持锁事务/Tablet)", "持锁模式", "请求模式", "等待时长"},
		Rows:      rawRows,
		Truncated: lockOut.Truncated,
		TotalRows: len(rawRows),
	})
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func runOB3LockWaits(
	ctx context.Context,
	target TargetContext,
	topN int,
	useSys, oracle bool,
	runner Runner,
	resp *protocol.InspectRunResp,
	start time.Time,
) (*protocol.InspectRunResp, error) {
	if useSys {
		waitSQL := fmt.Sprintf(`SELECT w.svr_ip, w.table_id, w.session_id AS waiter_sid, w.block_session_id,
       w.try_lock_times, w.time_after_recv,
       h.session_id AS holder_sid, h.trans_id AS holder_tx_id, h.ctx_create_time
FROM oceanbase.__all_virtual_lock_wait_stat w
JOIN oceanbase.__all_virtual_trans_lock_stat h
  ON w.table_id = h.table_id AND w.rowkey = h.rowkey
WHERE h.tenant_id = %d AND w.need_wait = 1
ORDER BY w.time_after_recv DESC
LIMIT %d`, target.OBTenantID, topN)
		out, err := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits3",
		}, waitSQL)
		if err != nil {
			return nil, err
		}
		resp.ExecutedChannel = out.ExecutedChannel
		resp.ReadConsistency = out.ReadConsistency

		if len(out.Rows) == 0 {
			resp.Summary = []protocol.InspectKV{
				{Label: "当前锁等待", Value: "0 条（无阻塞）", Tone: "ok"},
				{Label: "根阻塞源", Value: "0 个", Tone: "ok"},
			}
			resp.Tables = []protocol.InspectTable{
				{
					Title:   "OB 3.x 行锁阻塞链",
					Columns: []string{"节点", "表ID", "等待会话", "等待用户", "等待时长", "重试次数", "阻塞源会话", "阻塞源用户", "阻塞源事务", "等待SQL摘要", "阻塞源SQL摘要"},
					Rows:    nil,
				},
			}
			resp.Duration = time.Since(start).Round(time.Millisecond).String()
			return resp, nil
		}

		sessMap := make(map[string]sessBrief)
		sessSQL := fmt.Sprintf(`SELECT id, user, host, state, time, info FROM oceanbase.__all_virtual_processlist WHERE tenant = '%s' LIMIT 500`, target.TenantName)
		if sOut, serr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: 15, MaxRows: DefaultMaxRows, Op: "inspect_lock_sess3",
		}, sessSQL); serr == nil {
			for _, r := range sOut.Rows {
				if sid := cellAt(r, 0); sid != "" {
					sessMap[sid] = sessBrief{
						user: cellAt(r, 1), host: cellAt(r, 2), state: cellAt(r, 3),
						time: cellAt(r, 4), sql: TruncateSingleLine(cellAt(r, 5), 64),
					}
				}
			}
		}

		waiters := make(map[string]bool)
		holders := make(map[string]bool)
		var maxWaitSec float64
		var rows [][]string
		for _, r := range out.Rows {
			svrIP, tblID, wSID := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2)
			tryCnt := cellAt(r, 4)
			waitSec := parseFloat64Safe(cellAt(r, 5)) / 1_000_000.0
			if waitSec > maxWaitSec {
				maxWaitSec = waitSec
			}
			hSID, hTx := cellAt(r, 6), cellAt(r, 7)
			if wSID != "" {
				waiters[wSID] = true
			}
			if hSID != "" {
				holders[hSID] = true
			}
			wS := sessMap[wSID]
			hS := sessMap[hSID]
			rows = append(rows, []string{
				svrIP, tblID, wSID, fallbackDash(wS.user), FormatSeconds(waitSec), tryCnt,
				hSID, fallbackDash(hS.user), TruncateSingleLine(hTx, 32),
				fallbackDash(wS.sql), fallbackDash(hS.sql),
			})
		}
		roots := 0
		for h := range holders {
			if !waiters[h] {
				roots++
			}
		}
		resp.Summary = []protocol.InspectKV{
			{Label: "锁等待条目", Value: fmt.Sprintf("%d 条", len(rows)), Tone: "warn"},
			{Label: "受阻会话", Value: fmt.Sprintf("%d 个", len(waiters)), Tone: "warn"},
			{Label: "根阻塞源", Value: fmt.Sprintf("%d 个", roots), Tone: "err"},
			{Label: "最长等待", Value: FormatSeconds(maxWaitSec), Tone: "err"},
		}
		resp.Tables = []protocol.InspectTable{
			{
				Title:     "OB 3.x 行锁阻塞链",
				Columns:   []string{"节点", "表ID", "等待会话", "等待用户", "等待时长", "重试次数", "阻塞源会话", "阻塞源用户", "阻塞源事务", "等待SQL摘要", "阻塞源SQL摘要"},
				Rows:      rows,
				Truncated: out.Truncated,
				TotalRows: len(rows),
			},
		}
		resp.Duration = time.Since(start).Round(time.Millisecond).String()
		return resp, nil
	}

	// OB 3.x fallback without sys credentials
	ch := preferredTenantChannel(runner)
	resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，已降级走租户内锁视图（配置 sys 凭证可查看完整阻塞链与 SQL 详情）")
	if oracle {
		sqlStr := fmt.Sprintf(`SELECT * FROM (
  SELECT SVR_IP, TABLE_ID, SID, TYPE, LMODE, CTIME, BLOCK
  FROM GV$LOCK
  WHERE BLOCK IS NOT NULL AND BLOCK <> 0
  ORDER BY CTIME DESC
) WHERE ROWNUM <= %d`, topN)
		out, err := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits3_ora",
		}, sqlStr)
		if err != nil {
			return nil, err
		}
		resp.ExecutedChannel = out.ExecutedChannel
		resp.ReadConsistency = out.ReadConsistency
		tone := "ok"
		if len(out.Rows) > 0 {
			tone = "warn"
		}
		resp.Summary = []protocol.InspectKV{
			{Label: "阻塞锁记录", Value: fmt.Sprintf("%d 条", len(out.Rows)), Tone: tone},
		}
		resp.Tables = []protocol.InspectTable{
			{
				Title:     "锁冲突明细 (GV$LOCK)",
				Columns:   []string{"节点", "表ID", "持锁会话(SID)", "锁类型", "锁模式", "持锁耗时", "首个被阻塞会话(BLOCK)"},
				Rows:      out.Rows,
				Truncated: out.Truncated,
				TotalRows: len(out.Rows),
			},
		}
		resp.Duration = time.Since(start).Round(time.Millisecond).String()
		return resp, nil
	}

	sqlStr := fmt.Sprintf(`SELECT SVR_IP, TABLE_ID, TABLE_NAME, SESSION_ID, TRY_LOCK_TIMES, TIME_AFTER_RECV
FROM oceanbase.gv$lock_wait_stat
WHERE NEED_WAIT = 1
ORDER BY TIME_AFTER_RECV DESC
LIMIT %d`, topN)
	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: DefaultTimeoutSeconds, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits3_my",
	}, sqlStr)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = out.ExecutedChannel
	resp.ReadConsistency = out.ReadConsistency

	var rows [][]string
	for _, r := range out.Rows {
		waitSec := parseFloat64Safe(cellAt(r, 5)) / 1_000_000.0
		rows = append(rows, []string{
			cellAt(r, 0), cellAt(r, 1), fallbackDash(cellAt(r, 2)), cellAt(r, 3), cellAt(r, 4), FormatSeconds(waitSec),
		})
	}
	tone := "ok"
	if len(rows) > 0 {
		tone = "warn"
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "行锁等待条目", Value: fmt.Sprintf("%d 条", len(rows)), Tone: tone},
	}
	resp.Tables = []protocol.InspectTable{
		{
			Title:     "行锁等待明细 (gv$lock_wait_stat)",
			Columns:   []string{"节点", "表ID", "表名", "等待会话", "重试次数", "等待时长"},
			Rows:      rows,
			Truncated: out.Truncated,
			TotalRows: len(rows),
		},
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

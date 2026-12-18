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
	reDigitsOnly        = regexp.MustCompile(`^\d+$`)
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

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// sqlInNumericList preserves first-seen priority order (e.g. longest lock wait first),
// deduplicates valid positive integer IDs, and reports whether the list was truncated at limit.
func sqlInNumericList(raw []string, limit int) (string, bool) {
	seen := make(map[string]bool)
	var clean []string
	truncated := false
	for _, s := range raw {
		v := strings.TrimSpace(s)
		if v == "" || v == "0" || !reDigitsOnly.MatchString(v) {
			continue
		}
		if !seen[v] {
			seen[v] = true
			if limit > 0 && len(clean) >= limit {
				truncated = true
				continue
			}
			clean = append(clean, v)
		}
	}
	if len(clean) == 0 {
		return "", false
	}
	return strings.Join(clean, ", "), truncated
}

func isSafeSQLIdentifierLiteral(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\'' || r == '"' || r == '\\' || r == ';' || r == '`' {
			return false
		}
	}
	return true
}

func sqlInSafeStringList(raw []string, limit int) string {
	seen := make(map[string]bool)
	var clean []string
	for _, s := range raw {
		v := strings.TrimSpace(s)
		if !isSafeSQLIdentifierLiteral(v) {
			continue
		}
		if !seen[v] {
			seen[v] = true
			clean = append(clean, "'"+v+"'")
		}
	}
	if len(clean) == 0 {
		return ""
	}
	sort.Strings(clean)
	if limit > 0 && len(clean) > limit {
		clean = clean[:limit]
	}
	return strings.Join(clean, ", ")
}

// ============================================================================
// Scenario 1: cluster_leader_dist (集群 · 拓扑容量与副本分布)
// ============================================================================

func newClusterLeaderDistScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "cluster_leader_dist",
		Name:           "集群拓扑与副本分布",
		Scope:          "cluster",
		Category:       "集群拓扑",
		Description:    "以 Region/Zone × OBServer 全局视角展示节点容量、租户 Leader/Follower 副本分布与 Unit 规格（兼容 OB 3.x / 4.x）",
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
				Description: "按租户名模糊筛选拓扑网格与明细表，留空展示全部业务租户",
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x Region 与 Zone 拓扑",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL:            `SELECT ZONE, REGION, STATUS FROM oceanbase.DBA_OB_ZONES ORDER BY REGION, ZONE`,
				},
				{
					Title:          "OB 4.x OBServer 状态与容量分配",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT s.ZONE, s.SVR_IP, s.SVR_PORT, s.STATUS, s.WITH_ROOTSERVER,
       COALESCE(g.CPU_CAPACITY, 0), COALESCE(g.CPU_ASSIGNED_MAX, 0),
       COALESCE(g.MEM_CAPACITY, 0), COALESCE(g.MEM_ASSIGNED, 0),
       COALESCE(g.DATA_DISK_CAPACITY, 0), COALESCE(g.DATA_DISK_IN_USE, 0),
       COALESCE(g.LOG_DISK_CAPACITY, 0), COALESCE(g.LOG_DISK_IN_USE, 0)
FROM oceanbase.DBA_OB_SERVERS s
LEFT JOIN oceanbase.GV$OB_SERVERS g
  ON s.SVR_IP = g.SVR_IP AND s.SVR_PORT = g.SVR_PORT
ORDER BY s.ZONE, s.SVR_IP, s.SVR_PORT`,
				},
				{
					Title:          "OB 4.x 租户 Unit 规格分布",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TENANT_ID, ZONE, SVR_IP, SVR_PORT, COUNT(*) AS UNIT_CNT,
       COALESCE(SUM(MAX_CPU), 0) AS MAX_CPU, COALESCE(SUM(MIN_CPU), 0) AS MIN_CPU,
       COALESCE(SUM(MEMORY_SIZE), 0) AS MEMORY_SIZE
FROM oceanbase.GV$OB_UNITS
WHERE TENANT_ID > 1000
GROUP BY TENANT_ID, ZONE, SVR_IP, SVR_PORT
ORDER BY ZONE, SVR_IP, TENANT_ID`,
				},
				{
					Title:          "OB 4.x 租户日志流 Leader/Follower 分布",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TENANT_ID, ZONE, SVR_IP, SVR_PORT, ROLE, COUNT(*) AS LS_CNT
FROM oceanbase.CDB_OB_LS_LOCATIONS
WHERE TENANT_ID > 1000
GROUP BY TENANT_ID, ZONE, SVR_IP, SVR_PORT, ROLE`,
				},
				{
					Title:          "OB 3.x Zone/Server/Unit/分区副本分布",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "依次查询 __all_zone、__all_server + __all_virtual_server_stat、__all_tenant、gv$unit 与 gv$partition (role 1=Leader, 2=Follower)",
					SQL: `SELECT tenant_id, zone, svr_ip, svr_port, role, COUNT(*) AS part_cnt
FROM oceanbase.gv$partition
WHERE tenant_id > 1000 AND role IN (1, 2)
GROUP BY tenant_id, zone, svr_ip, svr_port, role`,
				},
			}
		},
		Run: runClusterLeaderDist,
	}
}

func runClusterLeaderDist(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if !runner.HasSysCred() {
		return nil, fmt.Errorf("集群级场景「集群拓扑与副本分布」依赖集群 sys 凭证，请管理员先通过 obx cluster set-sys 为集群 %s 配置 sys 只读或主账号", target.ClusterName)
	}
	tenantFilter := strings.ToLower(strings.TrimSpace(params["tenant_filter"]))
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "cluster_leader_dist",
		ScenarioName: "集群拓扑与副本分布",
		Scope:        "cluster",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		OBVersion:    target.OBVersion,
		ExecutedAt:   time.Now().UTC(),
	}

	ob3 := isOB3(target)

	// 1. Query Zone -> Region mapping (non-fatal if unavailable).
	zoneRegion := make(map[string]string)
	if ob3 {
		zSQL := `SELECT zone, name, info FROM oceanbase.__all_zone WHERE zone <> '' AND name IN ('region', 'status')`
		if zOut, zerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_zones3",
		}, zSQL); zerr == nil {
			for _, r := range zOut.Rows {
				z, name, info := cellAt(r, 0), strings.ToLower(cellAt(r, 1)), cellAt(r, 2)
				if z != "" && name == "region" && info != "" {
					zoneRegion[z] = info
				}
			}
		} else {
			resp.Warnings = append(resp.Warnings, "查询 __all_zone Region 信息失败（将仅按 Zone 展示）: "+zerr.Error())
		}
	} else {
		zSQL := `SELECT ZONE, REGION, STATUS FROM oceanbase.DBA_OB_ZONES ORDER BY REGION, ZONE`
		if zOut, zerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_zones",
		}, zSQL); zerr == nil {
			for _, r := range zOut.Rows {
				z, reg := cellAt(r, 0), cellAt(r, 1)
				if z != "" && reg != "" {
					zoneRegion[z] = reg
				}
			}
		} else {
			resp.Warnings = append(resp.Warnings, "查询 DBA_OB_ZONES Region 信息失败（将仅按 Zone 展示）: "+zerr.Error())
		}
	}

	// 2. Query OBServer nodes + resource capacity (with graceful fallback if capacity view fails).
	hasServerCap := true
	var srvOut *QueryOutcome
	var err error
	if ob3 {
		srvSQL := `SELECT b.zone, b.svr_ip, b.svr_port, b.status, b.with_rootserver,
       COALESCE(a.cpu_total, 0), COALESCE(a.cpu_assigned, 0),
       COALESCE(a.mem_total, 0), COALESCE(a.mem_assigned, 0)
FROM oceanbase.__all_server b
LEFT JOIN oceanbase.__all_virtual_server_stat a
  ON b.svr_ip = a.svr_ip AND b.svr_port = a.svr_port
ORDER BY b.zone, b.svr_ip, b.svr_port`
		srvOut, err = runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_servers3",
		}, srvSQL)
		if err != nil {
			hasServerCap = false
			resp.Warnings = append(resp.Warnings, "查询 __all_virtual_server_stat 容量失败（已降级仅展示节点状态，容量显示为 -）: "+err.Error())
			srvOut, err = runner.Query(ctx, QueryOptions{
				Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_servers3_basic",
			}, `SELECT zone, svr_ip, svr_port, status, with_rootserver FROM oceanbase.__all_server ORDER BY zone, svr_ip, svr_port`)
			if err != nil {
				return nil, err
			}
		}
	} else {
		srvSQL := `SELECT s.ZONE, s.SVR_IP, s.SVR_PORT, s.STATUS, s.WITH_ROOTSERVER,
       COALESCE(g.CPU_CAPACITY, 0), COALESCE(g.CPU_ASSIGNED_MAX, 0),
       COALESCE(g.MEM_CAPACITY, 0), COALESCE(g.MEM_ASSIGNED, 0),
       COALESCE(g.DATA_DISK_CAPACITY, 0), COALESCE(g.DATA_DISK_IN_USE, 0),
       COALESCE(g.LOG_DISK_CAPACITY, 0), COALESCE(g.LOG_DISK_IN_USE, 0)
FROM oceanbase.DBA_OB_SERVERS s
LEFT JOIN oceanbase.GV$OB_SERVERS g
  ON s.SVR_IP = g.SVR_IP AND s.SVR_PORT = g.SVR_PORT
ORDER BY s.ZONE, s.SVR_IP, s.SVR_PORT`
		srvOut, err = runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_servers",
		}, srvSQL)
		if err != nil {
			hasServerCap = false
			resp.Warnings = append(resp.Warnings, "查询 GV$OB_SERVERS 容量失败（已降级仅展示节点状态，容量显示为 -）: "+err.Error())
			srvOut, err = runner.Query(ctx, QueryOptions{
				Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_servers_basic",
			}, `SELECT ZONE, SVR_IP, SVR_PORT, STATUS, WITH_ROOTSERVER FROM oceanbase.DBA_OB_SERVERS ORDER BY ZONE, SVR_IP, SVR_PORT`)
			if err != nil {
				return nil, err
			}
		}
	}
	resp.ExecutedChannel = srvOut.ExecutedChannel
	resp.ReadConsistency = srvOut.ReadConsistency

	type nodeAgg struct {
		region        string
		zone          string
		ip            string
		port          string
		status        string
		isRS          bool
		hasCap        bool
		cpuCap        float64
		cpuAssigned   float64
		memCap        int64
		memAssigned   int64
		hasDataDisk   bool
		dataDiskCap   int64
		dataDiskInUse int64
		tenants       map[int64]bool
		leaderCnt     int64
		followerCnt   int64
	}
	nodeKey := func(zone, ip, port string) string { return zone + "|" + ip + "|" + port }
	nodeFallbackKey := func(zone, ip string) string { return zone + "|" + ip }

	nodes := make(map[string]*nodeAgg)
	nodesByIP := make(map[string]*nodeAgg)
	var nodeOrder []string
	activeNodes := 0
	zoneSet := make(map[string]bool)
	regionSet := make(map[string]bool)
	var totalCPUCap, totalCPUAssigned float64
	var totalMemCap, totalMemAssigned int64

	for _, r := range srvOut.Rows {
		z, ip, port, st, rs := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3), cellAt(r, 4)
		k := nodeKey(z, ip, port)
		if _, exists := nodes[k]; !exists {
			isRS := rs == "1" || strings.EqualFold(rs, "YES") || strings.EqualFold(rs, "TRUE")
			reg := zoneRegion[z]
			na := &nodeAgg{
				region:  reg,
				zone:    z,
				ip:      ip,
				port:    port,
				status:  st,
				isRS:    isRS,
				hasCap:  hasServerCap && len(r) >= 9,
				tenants: make(map[int64]bool),
			}
			if na.hasCap {
				na.cpuCap = parseFloat64Safe(cellAt(r, 5))
				na.cpuAssigned = parseFloat64Safe(cellAt(r, 6))
				na.memCap = parseInt64Safe(cellAt(r, 7))
				na.memAssigned = parseInt64Safe(cellAt(r, 8))
				if !ob3 && len(r) >= 11 {
					na.hasDataDisk = true
					na.dataDiskCap = parseInt64Safe(cellAt(r, 9))
					na.dataDiskInUse = parseInt64Safe(cellAt(r, 10))
				}
				if na.cpuCap == 0 && na.memCap == 0 {
					na.hasCap = false
				} else {
					totalCPUCap += na.cpuCap
					totalCPUAssigned += na.cpuAssigned
					totalMemCap += na.memCap
					totalMemAssigned += na.memAssigned
				}
			}
			nodes[k] = na
			nodesByIP[nodeFallbackKey(z, ip)] = na
			nodeOrder = append(nodeOrder, k)
			if strings.EqualFold(st, "ACTIVE") {
				activeNodes++
			}
		}
		if z != "" {
			zoneSet[z] = true
		}
		if reg := zoneRegion[z]; reg != "" {
			regionSet[reg] = true
		}
	}
	resolveNode := func(zone, ip, port string) *nodeAgg {
		if na := nodes[nodeKey(zone, ip, port)]; na != nil {
			return na
		}
		return nodesByIP[nodeFallbackKey(zone, ip)]
	}

	// 3. Query all active user tenants.
	type tenantMeta struct {
		id          int64
		name        string
		compat      string
		primaryZone string
		status      string
	}
	tenantSQL := `SELECT TENANT_ID, TENANT_NAME, COMPATIBILITY_MODE, PRIMARY_ZONE, STATUS
FROM oceanbase.DBA_OB_TENANTS
WHERE TENANT_TYPE = 'USER' AND IN_RECYCLEBIN = 'NO'
ORDER BY TENANT_NAME`
	if ob3 {
		tenantSQL = `SELECT tenant_id, tenant_name, compatibility_mode, primary_zone, status
FROM oceanbase.__all_tenant
WHERE tenant_id > 1000 AND in_recyclebin = 0
ORDER BY tenant_name`
	}
	tenantOut, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_tenants",
	}, tenantSQL)
	if err != nil {
		return nil, err
	}

	tenantsByID := make(map[int64]tenantMeta)
	var tenantOrder []int64
	randomPZTenants := 0
	for _, r := range tenantOut.Rows {
		tid := parseInt64Safe(cellAt(r, 0))
		tName := cellAt(r, 1)
		if tid <= 0 || tName == "" {
			continue
		}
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
		tenantsByID[tid] = tenantMeta{id: tid, name: tName, compat: compat, primaryZone: pz, status: st}
		tenantOrder = append(tenantOrder, tid)
		if strings.EqualFold(strings.TrimSpace(pz), "RANDOM") {
			randomPZTenants++
		}
	}

	// 4. Query Unit specs per (tenant, node).
	type placementAgg struct {
		tenantID    int64
		nodeKey     string
		zone        string
		ip          string
		port        string
		unitCnt     int
		maxCPU      float64
		minCPU      float64
		memBytes    int64
		hasUnit     bool
		leaderCnt   int64
		followerCnt int64
	}
	placements := make(map[string]*placementAgg) // tid|nodeKey
	getPlacement := func(tid int64, zone, ip, port string) *placementAgg {
		na := resolveNode(zone, ip, port)
		nk := nodeKey(zone, ip, port)
		if na != nil {
			nk = nodeKey(na.zone, na.ip, na.port)
			zone, ip, port = na.zone, na.ip, na.port
		}
		pk := fmt.Sprintf("%d|%s", tid, nk)
		p := placements[pk]
		if p == nil {
			p = &placementAgg{tenantID: tid, nodeKey: nk, zone: zone, ip: ip, port: port}
			placements[pk] = p
		}
		return p
	}

	hasUnits := true
	unitSQL := `SELECT TENANT_ID, ZONE, SVR_IP, SVR_PORT, COUNT(*) AS UNIT_CNT,
       COALESCE(SUM(MAX_CPU), 0) AS MAX_CPU, COALESCE(SUM(MIN_CPU), 0) AS MIN_CPU,
       COALESCE(SUM(MEMORY_SIZE), 0) AS MEMORY_SIZE
FROM oceanbase.GV$OB_UNITS
WHERE TENANT_ID > 1000
GROUP BY TENANT_ID, ZONE, SVR_IP, SVR_PORT
ORDER BY ZONE, SVR_IP, TENANT_ID`
	if ob3 {
		unitSQL = `SELECT tenant_id, zone, svr_ip, svr_port, COUNT(*) AS unit_cnt,
       COALESCE(SUM(max_cpu), 0) AS max_cpu, COALESCE(SUM(min_cpu), 0) AS min_cpu,
       COALESCE(SUM(max_memory), 0) AS max_memory
FROM oceanbase.gv$unit
WHERE tenant_id > 1000
GROUP BY tenant_id, zone, svr_ip, svr_port
ORDER BY zone, svr_ip, tenant_id`
	}
	if uOut, uerr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_units",
	}, unitSQL); uerr == nil {
		for _, r := range uOut.Rows {
			tid := parseInt64Safe(cellAt(r, 0))
			if _, ok := tenantsByID[tid]; !ok {
				continue
			}
			z, ip, port := cellAt(r, 1), cellAt(r, 2), cellAt(r, 3)
			p := getPlacement(tid, z, ip, port)
			p.unitCnt += int(parseInt64Safe(cellAt(r, 4)))
			if p.unitCnt <= 0 {
				p.unitCnt = 1
			}
			p.maxCPU += parseFloat64Safe(cellAt(r, 5))
			p.minCPU += parseFloat64Safe(cellAt(r, 6))
			p.memBytes += parseInt64Safe(cellAt(r, 7))
			p.hasUnit = true
			if na := resolveNode(z, ip, port); na != nil {
				na.tenants[tid] = true
			}
		}
	} else {
		hasUnits = false
		resp.Warnings = append(resp.Warnings, "查询租户 Unit 规格失败（规格列已降级显示为 -）: "+uerr.Error())
	}

	// 5. Query Leader & Follower counts per (tenant, node).
	hasReplicas := true
	repSQL := `SELECT TENANT_ID, ZONE, SVR_IP, SVR_PORT, ROLE, COUNT(*) AS LS_CNT
FROM oceanbase.CDB_OB_LS_LOCATIONS
WHERE TENANT_ID > 1000
GROUP BY TENANT_ID, ZONE, SVR_IP, SVR_PORT, ROLE`
	if ob3 {
		repSQL = `SELECT tenant_id, zone, svr_ip, svr_port, role, COUNT(*) AS part_cnt
FROM oceanbase.gv$partition
WHERE tenant_id > 1000 AND role IN (1, 2)
GROUP BY tenant_id, zone, svr_ip, svr_port, role`
	}
	var totalLeaders, totalFollowers int64
	if rOut, rerr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_replicas",
	}, repSQL); rerr == nil {
		for _, r := range rOut.Rows {
			tid := parseInt64Safe(cellAt(r, 0))
			if _, ok := tenantsByID[tid]; !ok {
				continue
			}
			z, ip, port := cellAt(r, 1), cellAt(r, 2), cellAt(r, 3)
			roleRaw := strings.ToUpper(cellAt(r, 4))
			cnt := parseInt64Safe(cellAt(r, 5))
			p := getPlacement(tid, z, ip, port)
			na := resolveNode(z, ip, port)
			if na != nil {
				na.tenants[tid] = true
			}
			isLeader := roleRaw == "LEADER" || roleRaw == "1"
			isFollower := roleRaw == "FOLLOWER" || roleRaw == "2"
			if isLeader {
				p.leaderCnt += cnt
				totalLeaders += cnt
				if na != nil {
					na.leaderCnt += cnt
				}
			} else if isFollower {
				p.followerCnt += cnt
				totalFollowers += cnt
				if na != nil {
					na.followerCnt += cnt
				}
			}
		}
	} else {
		hasReplicas = false
		resp.Warnings = append(resp.Warnings, "查询副本 Leader/Follower 分布失败（L/F 计数已降级显示为 -）: "+rerr.Error())
	}

	// Build ASCII global topology grid grouped by (Region, Zone) -> OBServer cards.
	serverReplicas := make(map[string][]topoTenantReplica)
	for _, p := range placements {
		tm, ok := tenantsByID[p.tenantID]
		if !ok {
			continue
		}
		if tenantFilter != "" && !strings.Contains(strings.ToLower(tm.name), tenantFilter) {
			continue
		}
		serverReplicas[p.nodeKey] = append(serverReplicas[p.nodeKey], topoTenantReplica{
			tenantName:  tm.name,
			unitCount:   p.unitCnt,
			maxCPU:      p.maxCPU,
			memBytes:    p.memBytes,
			hasUnit:     hasUnits && p.hasUnit,
			leaderCnt:   p.leaderCnt,
			followerCnt: p.followerCnt,
			hasReplicas: hasReplicas,
		})
	}

	zoneColsMap := make(map[string]*topoZoneColumn)
	for _, nk := range nodeOrder {
		na := nodes[nk]
		addr := na.ip
		if na.port != "" {
			addr = na.ip + ":" + na.port
		}
		col := zoneColsMap[na.zone]
		if col == nil {
			col = &topoZoneColumn{region: na.region, zone: na.zone}
			zoneColsMap[na.zone] = col
		}
		col.servers = append(col.servers, topoServerCard{
			region:        na.region,
			zone:          na.zone,
			addr:          addr,
			status:        na.status,
			isRS:          na.isRS,
			hasCap:        na.hasCap,
			cpuCap:        na.cpuCap,
			cpuAssigned:   na.cpuAssigned,
			memCap:        na.memCap,
			memAssigned:   na.memAssigned,
			hasDataDisk:   na.hasDataDisk,
			dataDiskCap:   na.dataDiskCap,
			dataDiskInUse: na.dataDiskInUse,
			replicas:      serverReplicas[nk],
		})
	}
	var zoneCols []topoZoneColumn
	for _, c := range zoneColsMap {
		zoneCols = append(zoneCols, *c)
	}
	replicaUnit := "日志流 LS"
	if ob3 {
		replicaUnit = "分区"
	}
	gridSubtitle := "横向按 Region / Zone 排布，纵向为各 Zone 内 OBServer 及其承载的租户副本与 Unit 规格"
	if tenantFilter != "" {
		gridSubtitle += fmt.Sprintf("（已按关键字 %q 过滤租户）", params["tenant_filter"])
	}
	resp.Sections = []protocol.InspectTextSection{
		{
			Title:    "集群全局拓扑与副本分布视图",
			Subtitle: gridSubtitle,
			Body:     buildClusterTopologyGrid(zoneCols, replicaUnit, tenantFilter),
		},
	}

	// Build Table 1: Zone / OBServer capacity & replica summary.
	leaderCol := "Leader LS"
	followerCol := "Follower LS"
	if ob3 {
		leaderCol = "Leader 分区"
		followerCol = "Follower 分区"
	}
	nodeCols := []string{"Region", "Zone", "节点地址", "状态", "RS", "CPU 分配", "内存分配", "数据盘使用", "承载租户", leaderCol, followerCol, "Leader 占比"}
	nodeAlign := []string{"left", "left", "left", "left", "left", "right", "right", "right", "right", "right", "right", "right"}
	var nodeRows [][]string
	for _, nk := range nodeOrder {
		na := nodes[nk]
		addr := na.ip
		if na.port != "" {
			addr = na.ip + ":" + na.port
		}
		rsLabel := "NO"
		if na.isRS {
			rsLabel = "YES"
		}
		cpuText, memText, diskText := "-", "-", "-"
		if na.hasCap {
			cpuText = fmt.Sprintf("%s/%sC", formatCPUShort(na.cpuAssigned), formatCPUShort(na.cpuCap))
			memText = fmt.Sprintf("%s/%s", FormatCompactBytes(na.memAssigned), FormatCompactBytes(na.memCap))
			if na.hasDataDisk && na.dataDiskCap > 0 {
				diskText = fmt.Sprintf("%s/%s (%.0f%%)",
					FormatCompactBytes(na.dataDiskInUse), FormatCompactBytes(na.dataDiskCap),
					float64(na.dataDiskInUse)*100.0/float64(na.dataDiskCap))
			}
		}
		lText, fText, pctText := "-", "-", "-"
		if hasReplicas {
			lText = strconv.FormatInt(na.leaderCnt, 10)
			fText = strconv.FormatInt(na.followerCnt, 10)
			if totalLeaders > 0 {
				pctText = fmt.Sprintf("%.1f%%", float64(na.leaderCnt)*100.0/float64(totalLeaders))
			} else {
				pctText = "0.0%"
			}
		}
		tenantCntText := "-"
		if hasUnits || hasReplicas {
			tenantCntText = strconv.Itoa(len(na.tenants))
		}
		nodeRows = append(nodeRows, []string{
			fallbackDash(na.region), na.zone, addr, na.status, rsLabel,
			cpuText, memText, diskText,
			tenantCntText, lText, fText, pctText,
		})
	}

	// Build Table 2: Tenant replica placements across nodes.
	var detailList []*placementAgg
	for _, p := range placements {
		tm, ok := tenantsByID[p.tenantID]
		if !ok {
			continue
		}
		if tenantFilter != "" && !strings.Contains(strings.ToLower(tm.name), tenantFilter) {
			continue
		}
		detailList = append(detailList, p)
	}
	sort.Slice(detailList, func(i, j int) bool {
		ti, tj := tenantsByID[detailList[i].tenantID].name, tenantsByID[detailList[j].tenantID].name
		if ti != tj {
			return ti < tj
		}
		if detailList[i].zone != detailList[j].zone {
			return detailList[i].zone < detailList[j].zone
		}
		return detailList[i].ip < detailList[j].ip
	})

	detailCols := []string{"租户名", "模式", "Primary Zone", "状态", "Region/Zone", "节点地址", "副本角色", "Unit 规格", leaderCol, followerCol}
	detailAlign := []string{"left", "left", "left", "left", "left", "left", "left", "right", "right", "right"}
	var detailRows [][]string
	placedTenants := make(map[int64]bool)
	for _, p := range detailList {
		tm := tenantsByID[p.tenantID]
		placedTenants[tm.id] = true
		rep := topoTenantReplica{
			tenantName:  tm.name,
			unitCount:   p.unitCnt,
			maxCPU:      p.maxCPU,
			memBytes:    p.memBytes,
			hasUnit:     hasUnits && p.hasUnit,
			leaderCnt:   p.leaderCnt,
			followerCnt: p.followerCnt,
			hasReplicas: hasReplicas,
		}
		rz := p.zone
		if reg := zoneRegion[p.zone]; reg != "" {
			rz = reg + "/" + p.zone
		}
		addr := p.ip
		if p.port != "" {
			addr = p.ip + ":" + p.port
		}
		lText, fText := "-", "-"
		if hasReplicas {
			lText = strconv.FormatInt(p.leaderCnt, 10)
			fText = strconv.FormatInt(p.followerCnt, 10)
		}
		detailRows = append(detailRows, []string{
			tm.name, tm.compat, fallbackDash(tm.primaryZone), tm.status,
			fallbackDash(rz), fallbackDash(addr),
			rep.roleBadge(), rep.specText(), lText, fText,
		})
	}
	// Include tenants with no detected unit/replica placements so none disappear silently.
	for _, tid := range tenantOrder {
		if placedTenants[tid] {
			continue
		}
		tm := tenantsByID[tid]
		if tenantFilter != "" && !strings.Contains(strings.ToLower(tm.name), tenantFilter) {
			continue
		}
		detailRows = append(detailRows, []string{
			tm.name, tm.compat, fallbackDash(tm.primaryZone), tm.status,
			"-", "-", "-", "-", "-", "-",
		})
	}

	// Only warn about PRIMARY_ZONE = RANDOM in multi-Zone clusters (single-Zone RANDOM is benign).
	if len(zoneSet) > 1 && randomPZTenants > 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个业务租户的 PRIMARY_ZONE 为 RANDOM，多 Zone 集群建议按主承载 Zone 显式分号排序以避免分布式执行计划", randomPZTenants))
	}

	nodeTone := "ok"
	if activeNodes < len(nodes) {
		nodeTone = "warn"
	}
	topoSummary := fmt.Sprintf("%d Zone", len(zoneSet))
	if len(regionSet) > 0 {
		topoSummary = fmt.Sprintf("%d Region / %d Zone", len(regionSet), len(zoneSet))
	}
	leaderVal := "-"
	if hasReplicas {
		leaderVal = fmt.Sprintf("L:%d / F:%d (%s)", totalLeaders, totalFollowers, replicaUnit)
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "活跃节点", Value: fmt.Sprintf("%d / %d", activeNodes, len(nodes)), Tone: nodeTone},
		{Label: "拓扑规模", Value: topoSummary},
		{Label: "业务租户", Value: fmt.Sprintf("%d 个", len(tenantsByID))},
		{Label: "副本分布", Value: leaderVal},
	}
	if totalCPUCap > 0 && totalMemCap > 0 {
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "集群资源分配",
			Value: fmt.Sprintf("CPU %s/%sC · MEM %s/%s",
				formatCPUShort(totalCPUAssigned), formatCPUShort(totalCPUCap),
				FormatCompactBytes(totalMemAssigned), FormatCompactBytes(totalMemCap)),
		})
	}

	detailSub := ""
	if tenantFilter != "" {
		detailSub = fmt.Sprintf("已按关键字 %q 过滤", params["tenant_filter"])
	}
	resp.Tables = []protocol.InspectTable{
		{Title: "Zone / 节点容量与副本汇总", Columns: nodeCols, Align: nodeAlign, Rows: nodeRows, TotalRows: len(nodeRows)},
		{Title: "业务租户跨节点副本分布明细", Subtitle: detailSub, Columns: detailCols, Align: detailAlign, Rows: detailRows, TotalRows: len(detailRows)},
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
		Description:    "按业务主表粒度归并数据、索引与 LOB 物理占用及估算行数，附全范围汇总与按库分布（兼容 OB 3.x / 4.x 双模式）",
		Channel:        "sys",
		Consistency:    "weak",
		TimeoutSeconds: StorageTimeoutSeconds,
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
				Description: "按库名或 Oracle Schema 模糊筛选，留空统计全租户并附按库汇总",
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x sys 通道（主表粒度归并数据/索引/LOB）",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "以 COALESCE(DATA_TABLE_ID, TABLE_ID) 将索引与 LOB 归并至主表；LOB 计入数据占用；另查 CDB_TABLES 补齐 Top N 估算行数",
					SQL: `SELECT main_table_id,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) AS TBL_NAME,
       COUNT(DISTINCT TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
       COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
       COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES
FROM (
  SELECT COALESCE(loc.DATA_TABLE_ID, loc.TABLE_ID) AS main_table_id,
         loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
         loc.TABLET_ID, r.DATA_SIZE, r.REQUIRED_SIZE
  FROM oceanbase.CDB_OB_TABLE_LOCATIONS loc
  JOIN oceanbase.CDB_OB_TABLET_REPLICAS r
    ON loc.TENANT_ID = r.TENANT_ID AND loc.TABLET_ID = r.TABLET_ID
   AND loc.SVR_IP = r.SVR_IP AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
  WHERE loc.TENANT_ID = <tenant_id> AND loc.ROLE = 'LEADER'
    AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL
ORDER BY TOTAL_REQ_BYTES DESC, TOTAL_DATA_BYTES DESC
LIMIT 2000`,
				},
				{
					Title:          "OB 4.x Top N 表估算行数补充 (CDB_TABLES / DBA_TAB_STATISTICS)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "仅对 Top N 张表查询统计信息行数 NUM_ROWS；无 sys 凭证时 MySQL 租户走 oceanbase.DBA_TAB_STATISTICS(OBJECT_TYPE='TABLE')、Oracle 租户走 SYS.DBA_TABLES，失败或未收集统计信息时显示为 -",
					SQL: `SELECT OWNER, TABLE_NAME, NUM_ROWS
FROM oceanbase.CDB_TABLES
WHERE CON_ID = <tenant_id> AND OWNER IN (...) AND TABLE_NAME IN (...)`,
				},
				{
					Title:          "OB 3.x sys 通道（主表+索引归并及估算行数）",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "通过索引表名 __idx_<table_id>_* 将索引空间归并至对应主表",
					SQL: `SELECT main_table_id,
       MAX(CASE WHEN table_type = 3 THEN database_name END) AS db_name,
       MAX(CASE WHEN table_type = 3 THEN table_name END) AS tbl_name,
       COUNT(DISTINCT CASE WHEN table_type = 3 THEN partition_id END) AS part_cnt,
       COALESCE(SUM(CASE WHEN table_type = 3 THEN row_count ELSE 0 END), 0) AS row_cnt,
       COALESCE(SUM(CASE WHEN table_type = 3 THEN required_size ELSE 0 END), 0) AS data_req_bytes,
       COALESCE(SUM(CASE WHEN table_type = 5 THEN required_size ELSE 0 END), 0) AS idx_req_bytes,
       COALESCE(SUM(required_size), 0) AS total_req_bytes,
       COALESCE(SUM(data_size), 0) AS total_data_bytes
FROM (
  SELECT CASE
           WHEN t.table_type = 5 AND LEFT(t.table_name, 6) = '__idx_'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(t.table_name, 7), '_', 1) AS UNSIGNED)
           ELSE t.table_id
         END AS main_table_id,
         t.table_type, t.database_name, t.table_name,
         p.partition_id, p.row_count, p.data_size, p.required_size
  FROM oceanbase.gv$table t
  JOIN oceanbase.gv$partition p ON t.tenant_id = p.tenant_id AND t.table_id = p.table_id
  WHERE t.tenant_id = <tenant_id> AND t.table_type IN (3, 5) AND p.role = 1
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN table_type = 3 THEN table_name END) IS NOT NULL
ORDER BY total_req_bytes DESC, total_data_bytes DESC
LIMIT 2000`,
				},
			}
		},
		Run: runTenantTopTables,
	}
}

type tableSpaceItem struct {
	dbName         string
	tblName        string
	unitCnt        int64
	rowCount       int64
	hasRowCount    bool
	dataReqBytes   int64
	idxReqBytes    int64
	totalReqBytes  int64
	totalDataBytes int64
	extraType      string // used only in OB3 oracle DBA_SEGMENTS fallback
}

type dbSpaceSummary struct {
	dbName         string
	tableCount     int64
	dataReqBytes   int64
	idxReqBytes    int64
	totalReqBytes  int64
	totalDataBytes int64
}

func runTenantTopTables(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	topN := int(parseInt64Safe(params["top_n"]))
	if topN <= 0 {
		topN = 20
	}
	dbFilter := strings.TrimSpace(params["db_name"])
	if dbFilter != "" {
		if err := ValidateSafeParamString("db_name", dbFilter); err != nil {
			return nil, err
		}
	}
	timeoutSec := ResolveQueryTimeout(target, StorageTimeoutSeconds)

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
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		if useSys {
			ch = "sys"
			sqlStr = fmt.Sprintf(`SELECT main_table_id,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) AS TBL_NAME,
       COUNT(DISTINCT TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
       COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
       COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES
FROM (
  SELECT COALESCE(loc.DATA_TABLE_ID, loc.TABLE_ID) AS main_table_id,
         loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
         loc.TABLET_ID, r.DATA_SIZE, r.REQUIRED_SIZE
  FROM oceanbase.CDB_OB_TABLE_LOCATIONS loc
  JOIN oceanbase.CDB_OB_TABLET_REPLICAS r
    ON loc.TENANT_ID = r.TENANT_ID AND loc.TABLET_ID = r.TABLET_ID
   AND loc.SVR_IP = r.SVR_IP AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
  WHERE loc.TENANT_ID = %d AND loc.ROLE = 'LEADER'
    AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
ORDER BY TOTAL_REQ_BYTES DESC, TOTAL_DATA_BYTES DESC
LIMIT %d`, target.OBTenantID, havingDB, MaxMaxRows)
		} else {
			ch = preferredTenantChannel(runner)
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内视图查询")
			if oracle {
				sqlStr = fmt.Sprintf(`SELECT * FROM (
  SELECT main_table_id,
         MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
         MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) AS TBL_NAME,
         COUNT(DISTINCT TABLET_ID) AS TABLET_CNT,
         COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
         COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
         COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
         COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES
  FROM (
    SELECT COALESCE(loc.DATA_TABLE_ID, loc.TABLE_ID) AS main_table_id,
           loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
           loc.TABLET_ID, r.DATA_SIZE, r.REQUIRED_SIZE
    FROM SYS.DBA_OB_TABLE_LOCATIONS loc
    JOIN SYS.DBA_OB_TABLET_REPLICAS r
      ON loc.TABLET_ID = r.TABLET_ID AND loc.SVR_IP = r.SVR_IP
     AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
    WHERE loc.ROLE = 'LEADER'
      AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
  ORDER BY TOTAL_REQ_BYTES DESC, TOTAL_DATA_BYTES DESC
) WHERE ROWNUM <= %d`, havingDB, MaxMaxRows)
			} else {
				sqlStr = fmt.Sprintf(`SELECT main_table_id,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) AS TBL_NAME,
       COUNT(DISTINCT TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
       COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
       COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES
FROM (
  SELECT COALESCE(loc.DATA_TABLE_ID, loc.TABLE_ID) AS main_table_id,
         loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE,
         loc.TABLET_ID, r.DATA_SIZE, r.REQUIRED_SIZE
  FROM oceanbase.DBA_OB_TABLE_LOCATIONS loc
  JOIN oceanbase.DBA_OB_TABLET_REPLICAS r
    ON loc.TABLET_ID = r.TABLET_ID AND loc.SVR_IP = r.SVR_IP
   AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
  WHERE loc.ROLE = 'LEADER'
    AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
ORDER BY TOTAL_REQ_BYTES DESC, TOTAL_DATA_BYTES DESC
LIMIT %d`, havingDB, MaxMaxRows)
			}
		}
	} else if useSys {
		mode = "ob3_sys"
		ch = "sys"
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN table_type = 3 THEN database_name END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		sqlStr = fmt.Sprintf(`SELECT main_table_id,
       MAX(CASE WHEN table_type = 3 THEN database_name END) AS db_name,
       MAX(CASE WHEN table_type = 3 THEN table_name END) AS tbl_name,
       COUNT(DISTINCT CASE WHEN table_type = 3 THEN partition_id END) AS part_cnt,
       COALESCE(SUM(CASE WHEN table_type = 3 THEN row_count ELSE 0 END), 0) AS row_cnt,
       COALESCE(SUM(CASE WHEN table_type = 3 THEN required_size ELSE 0 END), 0) AS data_req_bytes,
       COALESCE(SUM(CASE WHEN table_type = 5 THEN required_size ELSE 0 END), 0) AS idx_req_bytes,
       COALESCE(SUM(required_size), 0) AS total_req_bytes,
       COALESCE(SUM(data_size), 0) AS total_data_bytes
FROM (
  SELECT CASE
           WHEN t.table_type = 5 AND LEFT(t.table_name, 6) = '__idx_'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(t.table_name, 7), '_', 1) AS UNSIGNED)
           ELSE t.table_id
         END AS main_table_id,
         t.table_type, t.database_name, t.table_name,
         p.partition_id, p.row_count, p.data_size, p.required_size
  FROM oceanbase.gv$table t
  JOIN oceanbase.gv$partition p ON t.tenant_id = p.tenant_id AND t.table_id = p.table_id
  WHERE t.tenant_id = %d AND t.table_type IN (3, 5) AND p.role = 1
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN table_type = 3 THEN table_name END) IS NOT NULL%s
ORDER BY total_req_bytes DESC, total_data_bytes DESC
LIMIT %d`, target.OBTenantID, havingDB, MaxMaxRows)
	} else {
		ch = preferredTenantChannel(runner)
		if oracle {
			mode = "ob3_oracle_seg"
			resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，已降级走租户内 DBA_SEGMENTS（按段对象展示，无法拆主表/索引或取行数）")
			dbClause := ""
			if dbFilter != "" {
				dbClause = fmt.Sprintf(" WHERE UPPER(OWNER) LIKE UPPER('%%%s%%')", dbFilter)
			}
			sqlStr = fmt.Sprintf(`SELECT * FROM (
  SELECT OWNER, SEGMENT_NAME, SEGMENT_TYPE, COUNT(*) AS PART_CNT, COALESCE(SUM(BYTES), 0) AS TOTAL_BYTES
  FROM DBA_SEGMENTS%s
  GROUP BY OWNER, SEGMENT_NAME, SEGMENT_TYPE
  ORDER BY TOTAL_BYTES DESC
) WHERE ROWNUM <= %d`, dbClause, MaxMaxRows)
		} else {
			mode = "ob3_mysql_is"
			resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，已降级走 information_schema.TABLES（不含宏块分配空间 REQUIRED_SIZE）")
			dbClause := ""
			if dbFilter != "" {
				dbClause = fmt.Sprintf(" AND UPPER(TABLE_SCHEMA) LIKE UPPER('%%%s%%')", dbFilter)
			}
			sqlStr = fmt.Sprintf(`SELECT TABLE_SCHEMA, TABLE_NAME,
       COALESCE(TABLE_ROWS, 0) AS ROW_CNT,
       COALESCE(DATA_LENGTH, 0) AS DATA_BYTES,
       COALESCE(INDEX_LENGTH, 0) AS IDX_BYTES,
       COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS TOTAL_BYTES
FROM information_schema.TABLES
WHERE TABLE_SCHEMA NOT IN ('information_schema', 'oceanbase', 'mysql', 'SYS', 'performance_schema')%s
ORDER BY TOTAL_BYTES DESC, ROW_CNT DESC
LIMIT %d`, dbClause, MaxMaxRows)
		}
	}

	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_tenant_top_tables",
	}, sqlStr)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = out.ExecutedChannel
	resp.ReadConsistency = out.ReadConsistency

	items := make([]tableSpaceItem, 0, len(out.Rows))
	for _, r := range out.Rows {
		switch mode {
		case "ob4_phys":
			items = append(items, tableSpaceItem{
				dbName:         cellAt(r, 1),
				tblName:        cellAt(r, 2),
				unitCnt:        parseInt64Safe(cellAt(r, 3)),
				dataReqBytes:   parseInt64Safe(cellAt(r, 4)),
				idxReqBytes:    parseInt64Safe(cellAt(r, 5)),
				totalReqBytes:  parseInt64Safe(cellAt(r, 6)),
				totalDataBytes: parseInt64Safe(cellAt(r, 7)),
			})
		case "ob3_sys":
			items = append(items, tableSpaceItem{
				dbName:         cellAt(r, 1),
				tblName:        cellAt(r, 2),
				unitCnt:        parseInt64Safe(cellAt(r, 3)),
				rowCount:       parseInt64Safe(cellAt(r, 4)),
				hasRowCount:    true,
				dataReqBytes:   parseInt64Safe(cellAt(r, 5)),
				idxReqBytes:    parseInt64Safe(cellAt(r, 6)),
				totalReqBytes:  parseInt64Safe(cellAt(r, 7)),
				totalDataBytes: parseInt64Safe(cellAt(r, 8)),
			})
		case "ob3_mysql_is":
			dataB := parseInt64Safe(cellAt(r, 3))
			idxB := parseInt64Safe(cellAt(r, 4))
			totB := parseInt64Safe(cellAt(r, 5))
			items = append(items, tableSpaceItem{
				dbName:         cellAt(r, 0),
				tblName:        cellAt(r, 1),
				rowCount:       parseInt64Safe(cellAt(r, 2)),
				hasRowCount:    true,
				dataReqBytes:   dataB,
				idxReqBytes:    idxB,
				totalReqBytes:  totB,
				totalDataBytes: totB,
			})
		case "ob3_oracle_seg":
			b := parseInt64Safe(cellAt(r, 4))
			items = append(items, tableSpaceItem{
				dbName:         cellAt(r, 0),
				tblName:        cellAt(r, 1),
				extraType:      cellAt(r, 2),
				unitCnt:        parseInt64Safe(cellAt(r, 3)),
				dataReqBytes:   b,
				totalReqBytes:  b,
				totalDataBytes: b,
			})
		}
	}

	// Scope-level summary & per-DB rollup computed across all returned tables (and exact DB rollup query if truncated at MaxMaxRows).
	scopeTruncated := out.Truncated || len(items) >= MaxMaxRows
	var (
		scopeTableCount  int64
		scopeDataReq     int64
		scopeIdxReq      int64
		scopeTotalReq    int64
		scopeTotalData   int64
		dbSummaryMap     = make(map[string]*dbSpaceSummary)
		exactScopeTotals = !scopeTruncated
	)
	for _, it := range items {
		scopeTableCount++
		scopeDataReq += it.dataReqBytes
		scopeIdxReq += it.idxReqBytes
		scopeTotalReq += it.totalReqBytes
		scopeTotalData += it.totalDataBytes
		ds := dbSummaryMap[it.dbName]
		if ds == nil {
			ds = &dbSpaceSummary{dbName: it.dbName}
			dbSummaryMap[it.dbName] = ds
		}
		ds.tableCount++
		ds.dataReqBytes += it.dataReqBytes
		ds.idxReqBytes += it.idxReqBytes
		ds.totalReqBytes += it.totalReqBytes
		ds.totalDataBytes += it.totalDataBytes
	}

	if scopeTruncated {
		if exactDBs, rollupTruncated, derr := fetchExactDBRollup(ctx, mode, useSys, oracle, target, dbFilter, ch, timeoutSec, runner); derr == nil && len(exactDBs) > 0 {
			exactScopeTotals = !rollupTruncated
			scopeTableCount, scopeDataReq, scopeIdxReq, scopeTotalReq, scopeTotalData = 0, 0, 0, 0, 0
			dbSummaryMap = make(map[string]*dbSpaceSummary, len(exactDBs))
			for _, d := range exactDBs {
				cp := d
				dbSummaryMap[d.dbName] = &cp
				scopeTableCount += d.tableCount
				scopeDataReq += d.dataReqBytes
				scopeIdxReq += d.idxReqBytes
				scopeTotalReq += d.totalReqBytes
				scopeTotalData += d.totalDataBytes
			}
			if rollupTruncated {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("该范围内库/Schema 数量超过 %d 个，摘要汇总仅统计前 %d 个大库", DefaultMaxRows, DefaultMaxRows))
			}
		} else {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("该范围内业务表数量超过 %d 张，摘要汇总与库分布基于前 %d 张大表统计", MaxMaxRows, len(items)))
		}
	}

	topItems := items
	if len(topItems) > topN {
		topItems = topItems[:topN]
	}

	// For OB 4.x, fetch optimizer NUM_ROWS only for the Top N tables (fast, non-blocking).
	if mode == "ob4_phys" && len(topItems) > 0 {
		if rowMap, rerr := fetchOB4TopTableRowCounts(ctx, useSys, oracle, target, topItems, ch, timeoutSec, runner); rerr != nil {
			resp.Warnings = append(resp.Warnings, "补充估算行数 (CDB_TABLES/DBA_TAB_STATISTICS/DBA_TABLES) 失败（估算行数已降级显示为 -）: "+rerr.Error())
		} else {
			missingStats := 0
			for i := range topItems {
				exactKey := topItems[i].dbName + "|" + topItems[i].tblName
				lowerKey := strings.ToLower(exactKey)
				if rc, ok := rowMap[exactKey]; ok {
					topItems[i].rowCount = rc
					topItems[i].hasRowCount = true
				} else if rc, ok := rowMap[lowerKey]; ok {
					topItems[i].rowCount = rc
					topItems[i].hasRowCount = true
				} else {
					missingStats++
				}
			}
			if missingStats > 0 {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("Top %d 中有 %d 张表暂无优化器统计信息行数，对应估算行数显示为 -", len(topItems), missingStats))
			}
		}
	}

	// Build Top N table rows & top-N share.
	var (
		cols          []string
		align         []string
		rows          [][]string
		topTotalBytes int64
	)
	for _, it := range topItems {
		topTotalBytes += it.totalReqBytes
	}

	switch mode {
	case "ob4_phys":
		cols = []string{"排名", "库/Schema", "表名", "估算行数", "数据占用(磁盘)", "索引占用(磁盘)", "总占用(磁盘)", "压缩数据量", "Tablet 数"}
		align = []string{"right", "left", "left", "right", "right", "right", "right", "right", "right"}
		for i, it := range topItems {
			rowDisp := "-"
			if it.hasRowCount {
				rowDisp = FormatCount(it.rowCount)
			}
			rows = append(rows, []string{
				strconv.Itoa(i + 1), it.dbName, it.tblName, rowDisp,
				FormatBytes(it.dataReqBytes), FormatBytes(it.idxReqBytes),
				FormatBytes(it.totalReqBytes), FormatBytes(it.totalDataBytes),
				strconv.FormatInt(it.unitCnt, 10),
			})
		}
	case "ob3_sys":
		cols = []string{"排名", "库/Schema", "表名", "估算行数", "数据占用(磁盘)", "索引占用(磁盘)", "总占用(磁盘)", "压缩数据量", "分区数"}
		align = []string{"right", "left", "left", "right", "right", "right", "right", "right", "right"}
		for i, it := range topItems {
			rows = append(rows, []string{
				strconv.Itoa(i + 1), it.dbName, it.tblName, FormatCount(it.rowCount),
				FormatBytes(it.dataReqBytes), FormatBytes(it.idxReqBytes),
				FormatBytes(it.totalReqBytes), FormatBytes(it.totalDataBytes),
				strconv.FormatInt(it.unitCnt, 10),
			})
		}
	case "ob3_mysql_is":
		cols = []string{"排名", "库名", "表名", "估算行数", "数据大小", "索引大小", "总大小"}
		align = []string{"right", "left", "left", "right", "right", "right", "right"}
		for i, it := range topItems {
			rows = append(rows, []string{
				strconv.Itoa(i + 1), it.dbName, it.tblName, FormatCount(it.rowCount),
				FormatBytes(it.dataReqBytes), FormatBytes(it.idxReqBytes), FormatBytes(it.totalReqBytes),
			})
		}
	case "ob3_oracle_seg":
		cols = []string{"排名", "Schema", "对象名", "段类型", "段数", "空间占用(BYTES)"}
		align = []string{"right", "left", "left", "left", "right", "right"}
		for i, it := range topItems {
			rows = append(rows, []string{
				strconv.Itoa(i + 1), it.dbName, it.tblName, it.extraType,
				strconv.FormatInt(it.unitCnt, 10), FormatBytes(it.totalReqBytes),
			})
		}
	}

	scopeLabel := "全租户"
	if dbFilter != "" {
		scopeLabel = fmt.Sprintf("库匹配 %q", dbFilter)
	}
	tableCountText := fmt.Sprintf("%d 张（展示 Top %d）", scopeTableCount, len(topItems))
	if !exactScopeTotals {
		tableCountText = fmt.Sprintf(">= %d 张（展示 Top %d）", scopeTableCount, len(topItems))
	}
	topPct := "-"
	if scopeTotalReq > 0 {
		topPct = fmt.Sprintf("%.1f%%", float64(topTotalBytes)*100.0/float64(scopeTotalReq))
	} else if len(topItems) == 0 {
		topPct = "0.0%"
	}

	if mode == "ob3_oracle_seg" {
		resp.Summary = []protocol.InspectKV{
			{Label: "统计范围", Value: scopeLabel},
			{Label: "范围对象数", Value: tableCountText},
			{Label: "范围总占用", Value: FormatBytes(scopeTotalReq)},
			{Label: fmt.Sprintf("Top %d 占比", len(topItems)), Value: topPct},
		}
	} else {
		resp.Summary = []protocol.InspectKV{
			{Label: "统计范围", Value: scopeLabel},
			{Label: "范围总表数", Value: tableCountText},
			{Label: "总磁盘占用", Value: fmt.Sprintf("%s（数据 %s / 索引 %s）", FormatBytes(scopeTotalReq), FormatBytes(scopeDataReq), FormatBytes(scopeIdxReq))},
			{Label: "总压缩数据量", Value: FormatBytes(scopeTotalData)},
			{Label: fmt.Sprintf("Top %d 占比", len(topItems)), Value: topPct},
		}
	}

	sub := "按总磁盘占用(REQUIRED_SIZE)倒序，LOB 辅助表已归并至数据占用"
	if mode == "ob3_mysql_is" {
		sub = "按 DATA_LENGTH + INDEX_LENGTH 倒序"
	} else if mode == "ob3_oracle_seg" {
		sub = "按 DBA_SEGMENTS.BYTES 倒序"
	}
	if dbFilter != "" {
		sub += fmt.Sprintf(" · 筛选条件: 库/Schema 含 %q", dbFilter)
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     fmt.Sprintf("TOP %d 大表空间排行", topN),
		Subtitle:  sub,
		Columns:   cols,
		Align:     align,
		Rows:      rows,
		TotalRows: len(rows),
	})

	// When querying the whole tenant (no db_name filter), append a per-DB/Schema space distribution table.
	if dbFilter == "" && len(dbSummaryMap) > 0 {
		var dbList []dbSpaceSummary
		for _, v := range dbSummaryMap {
			dbList = append(dbList, *v)
		}
		sort.Slice(dbList, func(i, j int) bool {
			if dbList[i].totalReqBytes != dbList[j].totalReqBytes {
				return dbList[i].totalReqBytes > dbList[j].totalReqBytes
			}
			return dbList[i].dbName < dbList[j].dbName
		})
		if len(dbList) > 50 {
			dbList = dbList[:50]
		}
		var dbCols, dbAlign []string
		var dbRows [][]string
		if mode == "ob3_oracle_seg" {
			dbCols = []string{"Schema", "段对象数", "总占用(BYTES)", "占比"}
			dbAlign = []string{"left", "right", "right", "right"}
			for _, d := range dbList {
				pct := "0.0%"
				if scopeTotalReq > 0 {
					pct = fmt.Sprintf("%.1f%%", float64(d.totalReqBytes)*100.0/float64(scopeTotalReq))
				}
				dbRows = append(dbRows, []string{
					fallbackDash(d.dbName), strconv.FormatInt(d.tableCount, 10),
					FormatBytes(d.totalReqBytes), pct,
				})
			}
		} else {
			dbCols = []string{"库/Schema", "表数", "数据占用(磁盘)", "索引占用(磁盘)", "总占用(磁盘)", "压缩数据量", "空间占比"}
			dbAlign = []string{"left", "right", "right", "right", "right", "right", "right"}
			if mode == "ob3_mysql_is" {
				dbCols = []string{"库名", "表数", "数据大小", "索引大小", "总大小", "空间占比"}
				dbAlign = []string{"left", "right", "right", "right", "right", "right"}
			}
			for _, d := range dbList {
				pct := "0.0%"
				if scopeTotalReq > 0 {
					pct = fmt.Sprintf("%.1f%%", float64(d.totalReqBytes)*100.0/float64(scopeTotalReq))
				}
				if mode == "ob3_mysql_is" {
					dbRows = append(dbRows, []string{
						fallbackDash(d.dbName), strconv.FormatInt(d.tableCount, 10),
						FormatBytes(d.dataReqBytes), FormatBytes(d.idxReqBytes),
						FormatBytes(d.totalReqBytes), pct,
					})
				} else {
					dbRows = append(dbRows, []string{
						fallbackDash(d.dbName), strconv.FormatInt(d.tableCount, 10),
						FormatBytes(d.dataReqBytes), FormatBytes(d.idxReqBytes),
						FormatBytes(d.totalReqBytes), FormatBytes(d.totalDataBytes), pct,
					})
				}
			}
		}
		resp.Tables = append(resp.Tables, protocol.InspectTable{
			Title:     "库 / Schema 空间分布汇总",
			Columns:   dbCols,
			Align:     dbAlign,
			Rows:      dbRows,
			TotalRows: len(dbRows),
		})
	}

	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func fetchOB4TopTableRowCounts(
	ctx context.Context,
	useSys, oracle bool,
	target TargetContext,
	topItems []tableSpaceItem,
	ch string,
	timeoutSec int,
	runner Runner,
) (map[string]int64, error) {
	owners := make([]string, 0, len(topItems))
	tables := make([]string, 0, len(topItems))
	for _, it := range topItems {
		if it.dbName != "" {
			owners = append(owners, it.dbName)
		}
		if it.tblName != "" {
			tables = append(tables, it.tblName)
		}
	}
	ownerIn := sqlInSafeStringList(owners, 200)
	tableIn := sqlInSafeStringList(tables, 200)
	if ownerIn == "" || tableIn == "" {
		return map[string]int64{}, nil
	}

	var rowSQL string
	if useSys {
		rowSQL = fmt.Sprintf(`SELECT OWNER, TABLE_NAME, NUM_ROWS
FROM oceanbase.CDB_TABLES
WHERE CON_ID = %d AND OWNER IN (%s) AND TABLE_NAME IN (%s)`, target.OBTenantID, ownerIn, tableIn)
	} else if oracle {
		rowSQL = fmt.Sprintf(`SELECT OWNER, TABLE_NAME, NUM_ROWS
FROM SYS.DBA_TABLES
WHERE OWNER IN (%s) AND TABLE_NAME IN (%s)`, ownerIn, tableIn)
	} else {
		// oceanbase.DBA_TABLES was only introduced in OB 4.4.2; DBA_TAB_STATISTICS exists from OB 4.0.0+.
		rowSQL = fmt.Sprintf(`SELECT OWNER, TABLE_NAME, NUM_ROWS
FROM oceanbase.DBA_TAB_STATISTICS
WHERE OBJECT_TYPE = 'TABLE' AND OWNER IN (%s) AND TABLE_NAME IN (%s)`, ownerIn, tableIn)
	}

	qTimeout := timeoutSec
	if qTimeout > 20 {
		qTimeout = 20
	}
	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: qTimeout, MaxRows: MaxMaxRows, Op: "inspect_top_tables_rows",
	}, rowSQL)
	if err != nil {
		return nil, err
	}
	res := make(map[string]int64, len(out.Rows)*2)
	for _, r := range out.Rows {
		owner, tbl, rawRows := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2)
		if owner == "" || tbl == "" || rawRows == "" {
			continue
		}
		if v, perr := strconv.ParseInt(rawRows, 10, 64); perr == nil && v >= 0 {
			res[owner+"|"+tbl] = v
			res[strings.ToLower(owner+"|"+tbl)] = v
		}
	}
	return res, nil
}

func fetchExactDBRollup(
	ctx context.Context,
	mode string,
	useSys, oracle bool,
	target TargetContext,
	dbFilter, ch string,
	timeoutSec int,
	runner Runner,
) ([]dbSpaceSummary, bool, error) {
	var rollupSQL string
	switch mode {
	case "ob4_phys":
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		locView, repView, tenantCond := "oceanbase.CDB_OB_TABLE_LOCATIONS", "oceanbase.CDB_OB_TABLET_REPLICAS", fmt.Sprintf("loc.TENANT_ID = %d AND ", target.OBTenantID)
		joinTenant := "loc.TENANT_ID = r.TENANT_ID AND "
		if !useSys {
			tenantCond = ""
			joinTenant = ""
			if oracle {
				locView, repView = "SYS.DBA_OB_TABLE_LOCATIONS", "SYS.DBA_OB_TABLET_REPLICAS"
			} else {
				locView, repView = "oceanbase.DBA_OB_TABLE_LOCATIONS", "oceanbase.DBA_OB_TABLET_REPLICAS"
			}
		}
		rollupSQL = fmt.Sprintf(`SELECT DB_NAME, COUNT(*) AS TBL_CNT,
       COALESCE(SUM(DATA_REQ_BYTES), 0) AS DATA_REQ,
       COALESCE(SUM(IDX_REQ_BYTES), 0) AS IDX_REQ,
       COALESCE(SUM(TOTAL_REQ_BYTES), 0) AS TOTAL_REQ,
       COALESCE(SUM(TOTAL_DATA_BYTES), 0) AS TOTAL_DATA
FROM (
  SELECT main_table_id,
         MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
         COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
         COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
         COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
         COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES
  FROM (
    SELECT COALESCE(loc.DATA_TABLE_ID, loc.TABLE_ID) AS main_table_id,
           loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE, r.DATA_SIZE, r.REQUIRED_SIZE
    FROM %s loc
    JOIN %s r
      ON %sloc.TABLET_ID = r.TABLET_ID AND loc.SVR_IP = r.SVR_IP
     AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
    WHERE %sloc.ROLE = 'LEADER' AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
) agg
GROUP BY DB_NAME
ORDER BY TOTAL_REQ DESC`, locView, repView, joinTenant, tenantCond, havingDB)
	case "ob3_sys":
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN table_type = 3 THEN database_name END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		rollupSQL = fmt.Sprintf(`SELECT db_name, COUNT(*) AS tbl_cnt,
       COALESCE(SUM(data_req_bytes), 0), COALESCE(SUM(idx_req_bytes), 0),
       COALESCE(SUM(total_req_bytes), 0), COALESCE(SUM(total_data_bytes), 0)
FROM (
  SELECT main_table_id,
         MAX(CASE WHEN table_type = 3 THEN database_name END) AS db_name,
         COALESCE(SUM(CASE WHEN table_type = 3 THEN required_size ELSE 0 END), 0) AS data_req_bytes,
         COALESCE(SUM(CASE WHEN table_type = 5 THEN required_size ELSE 0 END), 0) AS idx_req_bytes,
         COALESCE(SUM(required_size), 0) AS total_req_bytes,
         COALESCE(SUM(data_size), 0) AS total_data_bytes
  FROM (
    SELECT CASE
             WHEN t.table_type = 5 AND LEFT(t.table_name, 6) = '__idx_'
               THEN CAST(SUBSTRING_INDEX(SUBSTRING(t.table_name, 7), '_', 1) AS UNSIGNED)
             ELSE t.table_id
           END AS main_table_id,
           t.table_type, t.database_name, t.table_name, p.data_size, p.required_size
    FROM oceanbase.gv$table t
    JOIN oceanbase.gv$partition p ON t.tenant_id = p.tenant_id AND t.table_id = p.table_id
    WHERE t.tenant_id = %d AND t.table_type IN (3, 5) AND p.role = 1
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN table_type = 3 THEN table_name END) IS NOT NULL%s
) agg
GROUP BY db_name
ORDER BY 5 DESC`, target.OBTenantID, havingDB)
	default:
		return nil, false, fmt.Errorf("skip exact rollup for fallback mode")
	}

	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_top_tables_db_rollup",
	}, rollupSQL)
	if err != nil {
		return nil, false, err
	}
	res := make([]dbSpaceSummary, 0, len(out.Rows))
	for _, r := range out.Rows {
		res = append(res, dbSpaceSummary{
			dbName:         cellAt(r, 0),
			tableCount:     parseInt64Safe(cellAt(r, 1)),
			dataReqBytes:   parseInt64Safe(cellAt(r, 2)),
			idxReqBytes:    parseInt64Safe(cellAt(r, 3)),
			totalReqBytes:  parseInt64Safe(cellAt(r, 4)),
			totalDataBytes: parseInt64Safe(cellAt(r, 5)),
		})
	}
	return res, out.Truncated, nil
}

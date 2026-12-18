package inspect

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"obtool/internal/protocol"
)

type clusterTenantMeta struct {
	id          int64
	name        string
	compat      string
	primaryZone string
	locality    string
	status      string
}

type clusterUnitRow struct {
	tenantID int64
	zone     string
	ip       string
	port     string
	unitCnt  int
	maxCPU   float64
	minCPU   float64
	memBytes int64
}

type clusterReplicaRow struct {
	tenantID   int64
	zone       string
	ip         string
	port       string
	isLeader   bool
	isFollower bool
	count      int64
}

func queryClusterZones(ctx context.Context, ob3 bool, timeoutSec int, runner Runner) (map[string]string, map[string]string, string) {
	zoneRegion := make(map[string]string)
	zoneStatus := make(map[string]string)
	if ob3 {
		zSQL := `SELECT zone, name, info FROM oceanbase.__all_zone WHERE zone <> '' AND name IN ('region', 'status')`
		zOut, zerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_zones3",
		}, zSQL)
		if zerr != nil {
			return zoneRegion, zoneStatus, "查询 __all_zone 拓扑信息失败（将仅按 Zone 展示）: " + zerr.Error()
		}
		for _, r := range zOut.Rows {
			z, name, info := cellAt(r, 0), strings.ToLower(cellAt(r, 1)), cellAt(r, 2)
			if z == "" || info == "" {
				continue
			}
			switch name {
			case "region":
				zoneRegion[z] = info
			case "status":
				zoneStatus[z] = strings.ToUpper(info)
			}
		}
		return zoneRegion, zoneStatus, ""
	}

	zSQL := `SELECT ZONE, REGION, STATUS FROM oceanbase.DBA_OB_ZONES ORDER BY REGION, ZONE`
	zOut, zerr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_zones",
	}, zSQL)
	if zerr != nil {
		return zoneRegion, zoneStatus, "查询 DBA_OB_ZONES 拓扑信息失败（将仅按 Zone 展示）: " + zerr.Error()
	}
	for _, r := range zOut.Rows {
		z, reg, st := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2)
		if z == "" {
			continue
		}
		if reg != "" {
			zoneRegion[z] = reg
		}
		if st != "" {
			zoneStatus[z] = strings.ToUpper(st)
		}
	}
	return zoneRegion, zoneStatus, ""
}

func queryClusterTenants(ctx context.Context, ob3 bool, timeoutSec int, runner Runner) ([]clusterTenantMeta, map[int64]clusterTenantMeta, error) {
	tenantSQL := `SELECT TENANT_ID, TENANT_NAME, COMPATIBILITY_MODE, PRIMARY_ZONE, LOCALITY, STATUS
FROM oceanbase.DBA_OB_TENANTS
WHERE TENANT_TYPE = 'USER' AND IN_RECYCLEBIN = 'NO'
ORDER BY TENANT_NAME`
	if ob3 {
		tenantSQL = `SELECT tenant_id, tenant_name, compatibility_mode, primary_zone, locality, status
FROM oceanbase.__all_tenant
WHERE tenant_id > 1000 AND in_recyclebin = 0
ORDER BY tenant_name`
	}
	tenantOut, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_tenants",
	}, tenantSQL)
	if err != nil {
		return nil, nil, err
	}
	var list []clusterTenantMeta
	byID := make(map[int64]clusterTenantMeta, len(tenantOut.Rows))
	for _, r := range tenantOut.Rows {
		tid := parseInt64Safe(cellAt(r, 0))
		tName := cellAt(r, 1)
		if tid <= 0 || tName == "" {
			continue
		}
		compat := strings.ToUpper(cellAt(r, 2))
		if ob3 {
			switch compat {
			case "0":
				compat = "MYSQL"
			case "1":
				compat = "ORACLE"
			}
		}
		tm := clusterTenantMeta{
			id:          tid,
			name:        tName,
			compat:      compat,
			primaryZone: cellAt(r, 3),
			locality:    cellAt(r, 4),
			status:      cellAt(r, 5),
		}
		byID[tid] = tm
		list = append(list, tm)
	}
	return list, byID, nil
}

func queryClusterUnits(ctx context.Context, ob3 bool, timeoutSec int, runner Runner) ([]clusterUnitRow, bool, string) {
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
	uOut, uerr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_units",
	}, unitSQL)
	if uerr != nil {
		return nil, false, "查询租户 Unit 分布失败（Unit 信息已降级显示为 -）: " + uerr.Error()
	}
	rows := make([]clusterUnitRow, 0, len(uOut.Rows))
	for _, r := range uOut.Rows {
		tid := parseInt64Safe(cellAt(r, 0))
		if tid <= 0 {
			continue
		}
		cnt := int(parseInt64Safe(cellAt(r, 4)))
		if cnt <= 0 {
			cnt = 1
		}
		rows = append(rows, clusterUnitRow{
			tenantID: tid,
			zone:     cellAt(r, 1),
			ip:       cellAt(r, 2),
			port:     cellAt(r, 3),
			unitCnt:  cnt,
			maxCPU:   parseFloat64Safe(cellAt(r, 5)),
			minCPU:   parseFloat64Safe(cellAt(r, 6)),
			memBytes: parseInt64Safe(cellAt(r, 7)),
		})
	}
	return rows, true, ""
}

func queryClusterReplicas(ctx context.Context, ob3 bool, timeoutSec int, runner Runner) ([]clusterReplicaRow, bool, string) {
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
	rOut, rerr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_cluster_replicas",
	}, repSQL)
	if rerr != nil {
		return nil, false, "查询副本 Leader/Follower 分布失败（L/F 计数已降级显示为 -）: " + rerr.Error()
	}
	rows := make([]clusterReplicaRow, 0, len(rOut.Rows))
	for _, r := range rOut.Rows {
		tid := parseInt64Safe(cellAt(r, 0))
		if tid <= 0 {
			continue
		}
		roleRaw := strings.ToUpper(cellAt(r, 4))
		isLeader := roleRaw == "LEADER" || roleRaw == "1"
		isFollower := roleRaw == "FOLLOWER" || roleRaw == "2"
		if !isLeader && !isFollower {
			continue
		}
		rows = append(rows, clusterReplicaRow{
			tenantID:   tid,
			zone:       cellAt(r, 1),
			ip:         cellAt(r, 2),
			port:       cellAt(r, 3),
			isLeader:   isLeader,
			isFollower: isFollower,
			count:      parseInt64Safe(cellAt(r, 5)),
		})
	}
	return rows, true, ""
}

func formatRegionZoneLabel(region, zone string) string {
	if region != "" && zone != "" {
		return region + "/" + zone
	}
	if zone != "" {
		return zone
	}
	return fallbackDash(region)
}

func formatFreeCPU(capV, assignedV float64) float64 {
	if capV <= assignedV {
		return 0
	}
	return capV - assignedV
}

func formatFreeBytes(capB, assignedB int64) int64 {
	if capB <= assignedB {
		return 0
	}
	return capB - assignedB
}

// ============================================================================
// Scenario 1: cluster_topology (集群 · 集群拓扑与资源容量)
// ============================================================================

func newClusterTopologyScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "cluster_topology",
		Name:           "集群拓扑与资源容量",
		Scope:          "cluster",
		Category:       "集群拓扑",
		Description:    "以机房/可用区 × OBServer 紧凑水位卡片展示集群拓扑、节点健康与 CPU/内存/磁盘余量（兼容 OB 3.x / 4.x）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin"},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x Region 与 Zone 状态",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL:            `SELECT ZONE, REGION, STATUS FROM oceanbase.DBA_OB_ZONES ORDER BY REGION, ZONE`,
				},
				{
					Title:          "OB 4.x OBServer 状态、版本与容量水位",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT s.ZONE, s.SVR_IP, s.SVR_PORT, s.STATUS, s.WITH_ROOTSERVER, s.BUILD_VERSION,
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
					Title:          "OB 4.x 节点承载 Unit 与主备日志流计数",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "聚合活跃业务租户（DBA_OB_TENANTS）在各节点上的 GV$OB_UNITS、CDB_OB_LS_LOCATIONS 承载统计与 GV$OB_PROCESSLIST 实时连接数",
					SQL: `SELECT TENANT_ID, ZONE, SVR_IP, SVR_PORT, ROLE, COUNT(*) AS LS_CNT
FROM oceanbase.CDB_OB_LS_LOCATIONS
WHERE TENANT_ID > 1000
GROUP BY TENANT_ID, ZONE, SVR_IP, SVR_PORT, ROLE`,
				},
				{
					Title:          "OB 3.x 节点状态、版本与容量水位",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "依次查询 __all_zone、__all_server + __all_virtual_server_stat、可选 __all_virtual_disk_stat、__all_tenant、gv$unit 与 gv$partition",
					SQL: `SELECT b.zone, b.svr_ip, b.svr_port, b.status, b.with_rootserver, b.build_version,
       COALESCE(a.cpu_total, 0), COALESCE(a.cpu_assigned, 0),
       COALESCE(a.mem_total, 0), COALESCE(a.mem_assigned, 0)
FROM oceanbase.__all_server b
LEFT JOIN oceanbase.__all_virtual_server_stat a
  ON b.svr_ip = a.svr_ip AND b.svr_port = a.svr_port
ORDER BY b.zone, b.svr_ip, b.svr_port`,
				},
			}
		},
		Run: runClusterTopology,
	}
}

func runClusterTopology(ctx context.Context, target TargetContext, _ map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if !runner.HasSysCred() {
		return nil, fmt.Errorf("集群级场景「集群拓扑与资源容量」依赖集群 sys 凭证，请管理员先通过 obx cluster set-sys 为集群 %s 配置 sys 只读或主账号", target.ClusterName)
	}
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)
	ob3 := isOB3(target)

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "cluster_topology",
		ScenarioName: "集群拓扑与资源容量",
		Scope:        "cluster",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		OBVersion:    target.OBVersion,
		ExecutedAt:   time.Now().UTC(),
	}

	// 1. Zones (region & status)
	zoneRegion, zoneStatus, zWarn := queryClusterZones(ctx, ob3, timeoutSec, runner)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if zWarn != "" {
		resp.Warnings = append(resp.Warnings, zWarn)
	}

	// 2. OBServers + capacity + build version
	hasServerCap := true
	var srvOut *QueryOutcome
	var err error
	if ob3 {
		srvSQL := `SELECT b.zone, b.svr_ip, b.svr_port, b.status, b.with_rootserver, b.build_version,
       COALESCE(a.cpu_total, 0), COALESCE(a.cpu_assigned, 0),
       COALESCE(a.mem_total, 0), COALESCE(a.mem_assigned, 0)
FROM oceanbase.__all_server b
LEFT JOIN oceanbase.__all_virtual_server_stat a
  ON b.svr_ip = a.svr_ip AND b.svr_port = a.svr_port
ORDER BY b.zone, b.svr_ip, b.svr_port`
		srvOut, err = runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_topo_servers3",
		}, srvSQL)
		if err != nil {
			hasServerCap = false
			resp.Warnings = append(resp.Warnings, "查询 __all_virtual_server_stat 容量失败（已降级仅展示节点状态，容量显示为 -）: "+err.Error())
			srvOut, err = runner.Query(ctx, QueryOptions{
				Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_topo_servers3_basic",
			}, `SELECT zone, svr_ip, svr_port, status, with_rootserver, build_version FROM oceanbase.__all_server ORDER BY zone, svr_ip, svr_port`)
			if err != nil {
				return nil, err
			}
		}
	} else {
		srvSQL := `SELECT s.ZONE, s.SVR_IP, s.SVR_PORT, s.STATUS, s.WITH_ROOTSERVER, s.BUILD_VERSION,
       COALESCE(g.CPU_CAPACITY, 0), COALESCE(g.CPU_ASSIGNED_MAX, 0),
       COALESCE(g.MEM_CAPACITY, 0), COALESCE(g.MEM_ASSIGNED, 0),
       COALESCE(g.DATA_DISK_CAPACITY, 0), COALESCE(g.DATA_DISK_IN_USE, 0),
       COALESCE(g.LOG_DISK_CAPACITY, 0), COALESCE(g.LOG_DISK_IN_USE, 0)
FROM oceanbase.DBA_OB_SERVERS s
LEFT JOIN oceanbase.GV$OB_SERVERS g
  ON s.SVR_IP = g.SVR_IP AND s.SVR_PORT = g.SVR_PORT
ORDER BY s.ZONE, s.SVR_IP, s.SVR_PORT`
		srvOut, err = runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_topo_servers",
		}, srvSQL)
		if err != nil {
			hasServerCap = false
			resp.Warnings = append(resp.Warnings, "查询 GV$OB_SERVERS 容量失败（已降级仅展示节点状态，容量显示为 -）: "+err.Error())
			srvOut, err = runner.Query(ctx, QueryOptions{
				Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_topo_servers_basic",
			}, `SELECT ZONE, SVR_IP, SVR_PORT, STATUS, WITH_ROOTSERVER, BUILD_VERSION FROM oceanbase.DBA_OB_SERVERS ORDER BY ZONE, SVR_IP, SVR_PORT`)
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
		buildVer      string
		hasCap        bool
		cpuCap        float64
		cpuAssigned   float64
		memCap        int64
		memAssigned   int64
		hasDataDisk   bool
		dataDiskCap   int64
		dataDiskInUse int64
		hasLogDisk    bool
		logDiskCap    int64
		logDiskInUse  int64
		tenants       map[int64]bool
		unitCount     int
		leaderCnt     int64
		followerCnt   int64
		totalConns    int64
		activeConns   int64
	}
	nodeKey := func(zone, ip, port string) string { return zone + "|" + ip + "|" + port }
	nodeFallbackKey := func(zone, ip string) string { return zone + "|" + ip }
	ipPortKey := func(ip, port string) string { return ip + "|" + port }

	nodes := make(map[string]*nodeAgg)
	nodesByIP := make(map[string]*nodeAgg)
	nodesByIPPort := make(map[string]*nodeAgg)
	var nodeOrder []string
	activeNodes := 0
	var inactiveNodeAddrs []string
	zoneSet := make(map[string]bool)
	regionSet := make(map[string]bool)
	distinctVersions := make(map[string]bool)
	var totalCPUCap, totalCPUAssigned float64
	var totalMemCap, totalMemAssigned int64
	var totalDataCap, totalDataInUse int64
	var totalLogCap, totalLogInUse int64

	for _, r := range srvOut.Rows {
		z, ip, port, st, rs, bver := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3), cellAt(r, 4), cellAt(r, 5)
		k := nodeKey(z, ip, port)
		if _, exists := nodes[k]; !exists {
			isRS := rs == "1" || strings.EqualFold(rs, "YES") || strings.EqualFold(rs, "TRUE")
			reg := zoneRegion[z]
			normVer := normalizeBuildVersion(bver)
			if normVer != "" {
				distinctVersions[normVer] = true
			}
			na := &nodeAgg{
				region:   reg,
				zone:     z,
				ip:       ip,
				port:     port,
				status:   st,
				isRS:     isRS,
				buildVer: normVer,
				hasCap:   hasServerCap && len(r) >= 10,
				tenants:  make(map[int64]bool),
			}
			if na.hasCap {
				na.cpuCap = parseFloat64Safe(cellAt(r, 6))
				na.cpuAssigned = parseFloat64Safe(cellAt(r, 7))
				na.memCap = parseInt64Safe(cellAt(r, 8))
				na.memAssigned = parseInt64Safe(cellAt(r, 9))
				if !ob3 && len(r) >= 12 {
					dc := parseInt64Safe(cellAt(r, 10))
					du := parseInt64Safe(cellAt(r, 11))
					if dc > 0 {
						na.hasDataDisk = true
						na.dataDiskCap = dc
						na.dataDiskInUse = du
						totalDataCap += dc
						totalDataInUse += du
					}
				}
				if !ob3 && len(r) >= 14 {
					lc := parseInt64Safe(cellAt(r, 12))
					lu := parseInt64Safe(cellAt(r, 13))
					if lc > 0 {
						na.hasLogDisk = true
						na.logDiskCap = lc
						na.logDiskInUse = lu
						totalLogCap += lc
						totalLogInUse += lu
					}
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
			nodesByIPPort[ipPortKey(ip, port)] = na
			nodeOrder = append(nodeOrder, k)
			if strings.EqualFold(st, "ACTIVE") {
				activeNodes++
			} else {
				addr := ip
				if port != "" {
					addr = ip + ":" + port
				}
				inactiveNodeAddrs = append(inactiveNodeAddrs, fmt.Sprintf("%s(%s)", addr, strings.ToUpper(fallbackDash(st))))
			}
		}
		if z != "" {
			zoneSet[z] = true
		}
		if reg := zoneRegion[z]; reg != "" {
			regionSet[reg] = true
		}
	}
	for z := range zoneRegion {
		zoneSet[z] = true
		if zoneRegion[z] != "" {
			regionSet[zoneRegion[z]] = true
		}
	}
	for z := range zoneStatus {
		zoneSet[z] = true
	}

	// Optional OB 3.x data disk stat query (non-fatal)
	if ob3 {
		diskSQL := `SELECT svr_ip, svr_port, COALESCE(total_size, 0), COALESCE(used_size, 0) FROM oceanbase.__all_virtual_disk_stat`
		if dOut, derr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_topo_disk3",
		}, diskSQL); derr == nil {
			for _, r := range dOut.Rows {
				ip, port := cellAt(r, 0), cellAt(r, 1)
				dc, du := parseInt64Safe(cellAt(r, 2)), parseInt64Safe(cellAt(r, 3))
				if na := nodesByIPPort[ipPortKey(ip, port)]; na != nil && dc > 0 {
					na.hasDataDisk = true
					na.dataDiskCap = dc
					na.dataDiskInUse = du
					totalDataCap += dc
					totalDataInUse += du
				}
			}
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	resolveNode := func(zone, ip, port string) *nodeAgg {
		if na := nodes[nodeKey(zone, ip, port)]; na != nil {
			return na
		}
		return nodesByIP[nodeFallbackKey(zone, ip)]
	}

	// 3. Active user tenants (non-fatal so topology & node capacity remain available even if tenant view fails)
	hasTenantsMeta := true
	tenantList, tenantsByID, terr := queryClusterTenants(ctx, ob3, timeoutSec, runner)
	if terr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		hasTenantsMeta = false
		tenantsByID = make(map[int64]clusterTenantMeta)
		resp.Warnings = append(resp.Warnings, "查询业务租户列表失败（承载租户统计已降级显示为 -）: "+terr.Error())
	}

	// 4. Units per node (filtered to active user tenants when tenant list is available)
	unitRows, hasUnits, uWarn := queryClusterUnits(ctx, ob3, timeoutSec, runner)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if uWarn != "" {
		resp.Warnings = append(resp.Warnings, uWarn)
	}
	totalUnits := 0
	if hasUnits {
		for _, ur := range unitRows {
			if hasTenantsMeta {
				if _, ok := tenantsByID[ur.tenantID]; !ok {
					continue
				}
			}
			totalUnits += ur.unitCnt
			if na := resolveNode(ur.zone, ur.ip, ur.port); na != nil {
				na.unitCount += ur.unitCnt
				if hasTenantsMeta {
					na.tenants[ur.tenantID] = true
				}
			}
		}
	}

	// 5. Replicas (Leader/Follower counts) per node
	repRows, hasReplicas, rWarn := queryClusterReplicas(ctx, ob3, timeoutSec, runner)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if rWarn != "" {
		resp.Warnings = append(resp.Warnings, rWarn)
	}
	var totalLeaders, totalFollowers int64
	if hasReplicas {
		for _, rr := range repRows {
			if hasTenantsMeta {
				if _, ok := tenantsByID[rr.tenantID]; !ok {
					continue
				}
			}
			na := resolveNode(rr.zone, rr.ip, rr.port)
			if na != nil && hasTenantsMeta {
				na.tenants[rr.tenantID] = true
			}
			if rr.isLeader {
				totalLeaders += rr.count
				if na != nil {
					na.leaderCnt += rr.count
				}
			} else if rr.isFollower {
				totalFollowers += rr.count
				if na != nil {
					na.followerCnt += rr.count
				}
			}
		}
	}

	// 6. Per-node real-time connections (strictly serial, non-fatal)
	hasConns := true
	var totalClusterConns, totalActiveConns int64
	connSQL := `SELECT SVR_IP, SVR_PORT, COUNT(*) AS TOTAL_CONN,
       SUM(CASE WHEN COMMAND <> 'Sleep' AND (INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%') THEN 1 ELSE 0 END) AS ACTIVE_CONN
FROM oceanbase.GV$OB_PROCESSLIST
GROUP BY SVR_IP, SVR_PORT`
	if ob3 {
		connSQL = `SELECT svr_ip, svr_port, COUNT(*) AS total_conn,
       SUM(CASE WHEN command <> 'Sleep' AND (info IS NULL OR info NOT LIKE '%/* obx:inspect_%') THEN 1 ELSE 0 END) AS active_conn
FROM oceanbase.__all_virtual_processlist
GROUP BY svr_ip, svr_port`
	}
	if cOut, cerr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_topo_conns",
	}, connSQL); cerr == nil {
		for _, r := range cOut.Rows {
			ip, port := cellAt(r, 0), cellAt(r, 1)
			tc, ac := parseInt64Safe(cellAt(r, 2)), parseInt64Safe(cellAt(r, 3))
			totalClusterConns += tc
			totalActiveConns += ac
			if na := nodesByIPPort[ipPortKey(ip, port)]; na != nil {
				na.totalConns += tc
				na.activeConns += ac
			} else {
				for _, nk := range nodeOrder {
					cand := nodes[nk]
					if cand != nil && cand.ip == ip {
						cand.totalConns += tc
						cand.activeConns += ac
						break
					}
				}
			}
		}
	} else {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		hasConns = false
		resp.Warnings = append(resp.Warnings, "查询节点实时连接数失败（连接列已降级显示为 -）: "+cerr.Error())
	}

	nodeHasTenantCnt := hasTenantsMeta && (hasUnits || hasReplicas)

	// Build Zone columns & aggregate Zone-level stats
	type zoneAgg struct {
		region         string
		zone           string
		status         string
		totalNodes     int
		activeNodes    int
		hasCap         bool
		cpuCap         float64
		cpuAssigned    float64
		memCap         int64
		memAssigned    int64
		hasMaxFree     bool
		bestFreeCPU    float64
		bestFreeMem    int64
		hasDataDisk    bool
		dataDiskCap    int64
		dataDiskInUse  int64
		hasLogDisk     bool
		logDiskCap     int64
		logDiskInUse   int64
		leaderCnt      int64
		followerCnt    int64
		activeCPUPcts  []float64
		activeMemPcts  []float64
		servers        []topoServerCard
	}
	zoneAggMap := make(map[string]*zoneAgg)
	getZoneAgg := func(z string) *zoneAgg {
		za := zoneAggMap[z]
		if za == nil {
			za = &zoneAgg{
				region: zoneRegion[z],
				zone:   z,
				status: zoneStatus[z],
			}
			zoneAggMap[z] = za
		}
		return za
	}
	for z := range zoneSet {
		getZoneAgg(z)
	}

	var highWaterAlerts []string
	maxResourcePct := 0.0
	for _, nk := range nodeOrder {
		na := nodes[nk]
		addr := na.ip
		if na.port != "" {
			addr = na.ip + ":" + na.port
		}
		za := getZoneAgg(na.zone)
		za.totalNodes++
		isActive := strings.EqualFold(na.status, "ACTIVE")
		if isActive {
			za.activeNodes++
		}
		za.leaderCnt += na.leaderCnt
		za.followerCnt += na.followerCnt

		var hotItems []string
		if na.hasCap {
			za.hasCap = true
			za.cpuCap += na.cpuCap
			za.cpuAssigned += na.cpuAssigned
			za.memCap += na.memCap
			za.memAssigned += na.memAssigned

			if na.cpuCap > 0 {
				p := na.cpuAssigned * 100.0 / na.cpuCap
				if p > maxResourcePct {
					maxResourcePct = p
				}
				if p >= resourceWarnPct {
					hotItems = append(hotItems, fmt.Sprintf("CPU %.0f%%", p))
				}
				if isActive {
					za.activeCPUPcts = append(za.activeCPUPcts, p)
				}
			}
			if na.memCap > 0 {
				p := float64(na.memAssigned) * 100.0 / float64(na.memCap)
				if p > maxResourcePct {
					maxResourcePct = p
				}
				if p >= resourceWarnPct {
					hotItems = append(hotItems, fmt.Sprintf("内存 %.0f%%", p))
				}
				if isActive {
					za.activeMemPcts = append(za.activeMemPcts, p)
				}
			}
			if isActive {
				freeCPU := formatFreeCPU(na.cpuCap, na.cpuAssigned)
				freeMem := formatFreeBytes(na.memCap, na.memAssigned)
				if !za.hasMaxFree || freeMem > za.bestFreeMem || (freeMem == za.bestFreeMem && freeCPU > za.bestFreeCPU) {
					za.hasMaxFree = true
					za.bestFreeCPU = freeCPU
					za.bestFreeMem = freeMem
				}
			}
		}
		if na.hasDataDisk && na.dataDiskCap > 0 {
			za.hasDataDisk = true
			za.dataDiskCap += na.dataDiskCap
			za.dataDiskInUse += na.dataDiskInUse
			if p := float64(na.dataDiskInUse) * 100.0 / float64(na.dataDiskCap); p >= resourceWarnPct {
				if p > maxResourcePct {
					maxResourcePct = p
				}
				hotItems = append(hotItems, fmt.Sprintf("数据盘 %.0f%%", p))
			} else if p > maxResourcePct {
				maxResourcePct = p
			}
		}
		if na.hasLogDisk && na.logDiskCap > 0 {
			za.hasLogDisk = true
			za.logDiskCap += na.logDiskCap
			za.logDiskInUse += na.logDiskInUse
			if p := float64(na.logDiskInUse) * 100.0 / float64(na.logDiskCap); p >= resourceWarnPct {
				if p > maxResourcePct {
					maxResourcePct = p
				}
				hotItems = append(hotItems, fmt.Sprintf("日志盘 %.0f%%", p))
			} else if p > maxResourcePct {
				maxResourcePct = p
			}
		}
		if len(hotItems) > 0 {
			highWaterAlerts = append(highWaterAlerts, fmt.Sprintf("%s(%s: %s)", addr, na.zone, strings.Join(hotItems, "/")))
		}

		za.servers = append(za.servers, topoServerCard{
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
			hasLogDisk:    na.hasLogDisk,
			logDiskCap:    na.logDiskCap,
			logDiskInUse:  na.logDiskInUse,
			hasTenants:    nodeHasTenantCnt,
			tenantCount:   len(na.tenants),
			hasUnits:      hasUnits,
			unitCount:     na.unitCount,
			hasReplicas:   hasReplicas,
			leaderCnt:     na.leaderCnt,
			followerCnt:   na.followerCnt,
		})
	}

	var zoneList []*zoneAgg
	for _, za := range zoneAggMap {
		zoneList = append(zoneList, za)
	}
	sort.Slice(zoneList, func(i, j int) bool {
		if zoneList[i].region != zoneList[j].region {
			return zoneList[i].region < zoneList[j].region
		}
		return zoneList[i].zone < zoneList[j].zone
	})

	// Diagnostics
	var inactiveZones []string
	for _, za := range zoneList {
		if za.status != "" && !strings.EqualFold(za.status, "ACTIVE") {
			inactiveZones = append(inactiveZones, fmt.Sprintf("%s(%s)", za.zone, za.status))
		}
	}
	if len(inactiveZones) > 0 {
		resp.Warnings = append(resp.Warnings, "检测到非活跃可用区: "+strings.Join(inactiveZones, ", "))
	}
	if len(inactiveNodeAddrs) > 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 台非活跃 OBServer 节点: %s", len(inactiveNodeAddrs), strings.Join(inactiveNodeAddrs, ", ")))
	}
	if len(highWaterAlerts) > 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 台节点资源水位 ≥80%%: %s", len(highWaterAlerts), strings.Join(highWaterAlerts, "; ")))
	}
	for _, za := range zoneList {
		var diffs []string
		if len(za.activeCPUPcts) >= 2 {
			minP, maxP := za.activeCPUPcts[0], za.activeCPUPcts[0]
			for _, p := range za.activeCPUPcts[1:] {
				if p < minP {
					minP = p
				}
				if p > maxP {
					maxP = p
				}
			}
			if maxP-minP >= 20.0 {
				diffs = append(diffs, fmt.Sprintf("CPU %.0f%%～%.0f%%", minP, maxP))
			}
		}
		if len(za.activeMemPcts) >= 2 {
			minP, maxP := za.activeMemPcts[0], za.activeMemPcts[0]
			for _, p := range za.activeMemPcts[1:] {
				if p < minP {
					minP = p
				}
				if p > maxP {
					maxP = p
				}
			}
			if maxP-minP >= 20.0 {
				diffs = append(diffs, fmt.Sprintf("内存 %.0f%%～%.0f%%", minP, maxP))
			}
		}
		if len(diffs) > 0 {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("可用区 %s 内活跃节点资源分配差异 ≥20%%（%s），建议关注 Unit 均衡", za.zone, strings.Join(diffs, "、")))
		}
	}
	if len(distinctVersions) > 1 {
		var vers []string
		for v := range distinctVersions {
			vers = append(vers, shortBuildVersion(v))
		}
		sort.Strings(vers)
		resp.Warnings = append(resp.Warnings, "检测到集群节点构建版本不一致（可能处于灰度升级中）: "+strings.Join(vers, " vs "))
	}

	// Build ASCII topology grid
	zoneCols := make([]topoZoneColumn, 0, len(zoneList))
	for _, za := range zoneList {
		zoneCols = append(zoneCols, topoZoneColumn{
			region:     za.region,
			zone:       za.zone,
			zoneStatus: za.status,
			servers:    za.servers,
		})
	}
	replicaUnit := "日志流 LS"
	if ob3 {
		replicaUnit = "分区"
	}
	resp.Sections = []protocol.InspectTextSection{
		{
			Title:    "集群拓扑与节点水位",
			Subtitle: "横向按机房 / 可用区排布（每行最多 3 列），每台 OBServer 固定 6 行展示健康状态、四项资源水位与承载摘要",
			Body:     buildClusterTopologyGrid(zoneCols, replicaUnit),
		},
	}

	// Build Table 1: 可用区资源余量汇总
	zoneColsHeader := []string{"Region/Zone", "状态", "节点", "CPU 已分配/总量", "CPU 剩余", "内存 已分配/总量", "内存剩余", "单节点最大可建", "数据盘使用", "日志盘使用", "主副本占比"}
	zoneAlign := []string{"left", "left", "right", "right", "right", "right", "right", "right", "right", "right", "right"}
	zoneRows := make([][]string, 0, len(zoneList))
	for _, za := range zoneList {
		cpuUsedStr, cpuFreeStr, memUsedStr, memFreeStr, maxBuildStr := "-", "-", "-", "-", "-"
		if za.hasCap {
			cpuUsedStr = fmt.Sprintf("%s/%sC", formatCPUShort(za.cpuAssigned), formatCPUShort(za.cpuCap))
			cpuFreeStr = fmt.Sprintf("%sC", formatCPUShort(formatFreeCPU(za.cpuCap, za.cpuAssigned)))
			memUsedStr = fmt.Sprintf("%s/%s", FormatCompactBytes(za.memAssigned), FormatCompactBytes(za.memCap))
			memFreeStr = FormatCompactBytes(formatFreeBytes(za.memCap, za.memAssigned))
			if za.hasMaxFree {
				maxBuildStr = fmt.Sprintf("%sC/%s", formatCPUShort(za.bestFreeCPU), FormatCompactBytes(za.bestFreeMem))
			}
		}
		dataStr := "-"
		if za.hasDataDisk && za.dataDiskCap > 0 {
			dataStr = fmt.Sprintf("%s/%s (%.0f%%)",
				FormatCompactBytes(za.dataDiskInUse), FormatCompactBytes(za.dataDiskCap),
				float64(za.dataDiskInUse)*100.0/float64(za.dataDiskCap))
		}
		logStr := "-"
		if za.hasLogDisk && za.logDiskCap > 0 {
			logStr = fmt.Sprintf("%s/%s (%.0f%%)",
				FormatCompactBytes(za.logDiskInUse), FormatCompactBytes(za.logDiskCap),
				float64(za.logDiskInUse)*100.0/float64(za.logDiskCap))
		}
		pctStr := "-"
		if hasReplicas {
			if totalLeaders > 0 {
				pctStr = fmt.Sprintf("%.1f%%", float64(za.leaderCnt)*100.0/float64(totalLeaders))
			} else {
				pctStr = "0.0%"
			}
		}
		nodeCountStr := fmt.Sprintf("%d/%d", za.activeNodes, za.totalNodes)
		zoneRows = append(zoneRows, []string{
			formatRegionZoneLabel(za.region, za.zone),
			fallbackDash(za.status),
			nodeCountStr,
			cpuUsedStr, cpuFreeStr,
			memUsedStr, memFreeStr,
			maxBuildStr,
			dataStr, logStr, pctStr,
		})
	}

	// Build Table 2: 节点容量与负载明细
	leaderCol := "Leader LS"
	followerCol := "Follower LS"
	if ob3 {
		leaderCol = "Leader 分区"
		followerCol = "Follower 分区"
	}
	nodeCols := []string{"Region/Zone", "节点地址", "状态", "RS", "CPU 已分配/总量", "CPU 剩余", "内存 已分配/总量", "内存剩余", "数据盘使用", "日志盘使用", "连接(总/活)", "承载租户", "Unit", leaderCol, followerCol, "主副本占比"}
	nodeAlign := []string{"left", "left", "left", "left", "right", "right", "right", "right", "right", "right", "right", "right", "right", "right", "right", "right"}
	nodeRows := make([][]string, 0, len(nodeOrder))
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
		cpuText, cpuFreeText, memText, memFreeText, dataText, logText := "-", "-", "-", "-", "-", "-"
		if na.hasCap {
			cpuText = fmt.Sprintf("%s/%sC", formatCPUShort(na.cpuAssigned), formatCPUShort(na.cpuCap))
			cpuFreeText = fmt.Sprintf("%sC", formatCPUShort(formatFreeCPU(na.cpuCap, na.cpuAssigned)))
			memText = fmt.Sprintf("%s/%s", FormatCompactBytes(na.memAssigned), FormatCompactBytes(na.memCap))
			memFreeText = FormatCompactBytes(formatFreeBytes(na.memCap, na.memAssigned))
		}
		if na.hasDataDisk && na.dataDiskCap > 0 {
			dataText = fmt.Sprintf("%s/%s (%.0f%%)",
				FormatCompactBytes(na.dataDiskInUse), FormatCompactBytes(na.dataDiskCap),
				float64(na.dataDiskInUse)*100.0/float64(na.dataDiskCap))
		}
		if na.hasLogDisk && na.logDiskCap > 0 {
			logText = fmt.Sprintf("%s/%s (%.0f%%)",
				FormatCompactBytes(na.logDiskInUse), FormatCompactBytes(na.logDiskCap),
				float64(na.logDiskInUse)*100.0/float64(na.logDiskCap))
		}
		connText := "-"
		if hasConns {
			connText = fmt.Sprintf("%d/%d", na.totalConns, na.activeConns)
		}
		tCntText := "-"
		if nodeHasTenantCnt {
			tCntText = strconv.Itoa(len(na.tenants))
		}
		uCntText := "-"
		if hasUnits {
			uCntText = strconv.Itoa(na.unitCount)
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
		nodeRows = append(nodeRows, []string{
			formatRegionZoneLabel(na.region, na.zone),
			addr, na.status, rsLabel,
			cpuText, cpuFreeText, memText, memFreeText,
			dataText, logText, connText,
			tCntText, uCntText, lText, fText, pctText,
		})
	}

	// Summary
	topoScale := fmt.Sprintf("%d 可用区 / %d 节点 (活跃 %d/%d)", len(zoneSet), len(nodes), activeNodes, len(nodes))
	if len(regionSet) > 0 {
		topoScale = fmt.Sprintf("%d 机房 / %s", len(regionSet), topoScale)
	}
	nodeTone := "ok"
	if activeNodes < len(nodes) || len(inactiveZones) > 0 {
		nodeTone = "warn"
	}
	tenantVal := "-"
	if hasTenantsMeta {
		if hasUnits {
			tenantVal = fmt.Sprintf("%d 个 (%d Unit)", len(tenantList), totalUnits)
		} else {
			tenantVal = fmt.Sprintf("%d 个", len(tenantList))
		}
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "拓扑规模", Value: topoScale, Tone: nodeTone},
		{Label: "业务租户", Value: tenantVal},
	}
	if totalCPUCap > 0 {
		pct := totalCPUAssigned * 100.0 / totalCPUCap
		tone := ""
		if pct >= resourceWarnPct {
			tone = "warn"
		}
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "CPU 分配",
			Value: fmt.Sprintf("%s/%sC (%.0f%%, 剩余 %sC)",
				formatCPUShort(totalCPUAssigned), formatCPUShort(totalCPUCap), pct,
				formatCPUShort(formatFreeCPU(totalCPUCap, totalCPUAssigned))),
			Tone: tone,
		})
	}
	if totalMemCap > 0 {
		pct := float64(totalMemAssigned) * 100.0 / float64(totalMemCap)
		tone := ""
		if pct >= resourceWarnPct {
			tone = "warn"
		}
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "内存分配",
			Value: fmt.Sprintf("%s/%s (%.0f%%, 剩余 %s)",
				FormatCompactBytes(totalMemAssigned), FormatCompactBytes(totalMemCap), pct,
				FormatCompactBytes(formatFreeBytes(totalMemCap, totalMemAssigned))),
			Tone: tone,
		})
	}
	if totalDataCap > 0 {
		pct := float64(totalDataInUse) * 100.0 / float64(totalDataCap)
		tone := ""
		if pct >= resourceWarnPct {
			tone = "warn"
		}
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "数据盘",
			Value: fmt.Sprintf("%s/%s (%.0f%%)", FormatCompactBytes(totalDataInUse), FormatCompactBytes(totalDataCap), pct),
			Tone:  tone,
		})
	}
	if totalLogCap > 0 {
		pct := float64(totalLogInUse) * 100.0 / float64(totalLogCap)
		tone := ""
		if pct >= resourceWarnPct {
			tone = "warn"
		}
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "日志盘",
			Value: fmt.Sprintf("%s/%s (%.0f%%)", FormatCompactBytes(totalLogInUse), FormatCompactBytes(totalLogCap), pct),
			Tone:  tone,
		})
	}
	connSumVal := "-"
	if hasConns {
		connSumVal = fmt.Sprintf("总 %d / 活跃 %d", totalClusterConns, totalActiveConns)
	}
	resp.Summary = append(resp.Summary, protocol.InspectKV{
		Label: "集群连接数",
		Value: connSumVal,
	})

	// Structured health-check anchors for future quick emergency health check reuse
	nodeCheckStatus := "ok"
	nodeCheckSummary := "全部节点活跃"
	if activeNodes < len(nodes) {
		nodeCheckStatus = "err"
		nodeCheckSummary = fmt.Sprintf("%d 台节点非活跃", len(nodes)-activeNodes)
	}
	zoneCheckStatus := "ok"
	zoneCheckSummary := "全部可用区活跃"
	if len(inactiveZones) > 0 {
		zoneCheckStatus = "err"
		zoneCheckSummary = fmt.Sprintf("%d 个可用区非活跃", len(inactiveZones))
	}
	waterStatus := "ok"
	waterVal := fmt.Sprintf("最高 %.0f%%", maxResourcePct)
	waterSummary := "各节点资源水位正常"
	if !hasServerCap {
		waterStatus = "warn"
		waterVal = "-"
		waterSummary = "节点容量视图降级未采集"
	} else if maxResourcePct >= 95.0 {
		waterStatus = "err"
		waterSummary = fmt.Sprintf("%d 台节点存在极高资源水位", len(highWaterAlerts))
	} else if len(highWaterAlerts) > 0 {
		waterStatus = "warn"
		waterSummary = fmt.Sprintf("%d 台节点资源水位 ≥80%%", len(highWaterAlerts))
	}
	verStatus := "ok"
	verVal := fmt.Sprintf("%d 个版本", len(distinctVersions))
	verSummary := "各节点构建版本一致"
	if len(distinctVersions) > 1 {
		verStatus = "warn"
		verSummary = "检测到节点版本不一致（可能处于灰度升级）"
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{Key: "cluster_nodes_active", Label: "OBServer 活跃节点", Status: nodeCheckStatus, Value: fmt.Sprintf("%d/%d", activeNodes, len(nodes)), Summary: nodeCheckSummary},
		{Key: "cluster_zones_active", Label: "可用区在线状态", Status: zoneCheckStatus, Value: fmt.Sprintf("%d/%d", len(zoneList)-len(inactiveZones), len(zoneList)), Summary: zoneCheckSummary},
		{Key: "cluster_resource_watermark", Label: "节点资源水位", Status: waterStatus, Value: waterVal, Summary: waterSummary},
		{Key: "cluster_version_consistency", Label: "节点版本一致性", Status: verStatus, Value: verVal, Summary: verSummary},
	}

	resp.Tables = []protocol.InspectTable{
		{
			Title:     "可用区资源余量汇总",
			Subtitle:  "单节点最大可建按同可用区活跃节点中剩余内存最大的单机余量估算",
			Columns:   zoneColsHeader,
			Align:     zoneAlign,
			Rows:      zoneRows,
			TotalRows: len(zoneRows),
		},
		{
			Title:     "节点容量与负载明细",
			Columns:   nodeCols,
			Align:     nodeAlign,
			Rows:      nodeRows,
			TotalRows: len(nodeRows),
		},
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

// ============================================================================
// Scenario 2: cluster_leader_dist (集群 · 租户副本与 Leader 分布)
// ============================================================================

func newClusterLeaderDistScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "cluster_leader_dist",
		Name:           "租户副本与 Leader 分布",
		Scope:          "cluster",
		Category:       "集群拓扑",
		Description:    "以「一租户一行」跨可用区矩阵展示全部业务租户副本形态、规格与主备分布，按租户筛选自动展开节点级落点（兼容 OB 3.x / 4.x）",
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
				Description: "按租户名模糊筛选矩阵，并在下方自动展开匹配租户的节点级落点明细",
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
					Title:          "OB 4.x 业务租户元数据与 Locality",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TENANT_ID, TENANT_NAME, COMPATIBILITY_MODE, PRIMARY_ZONE, LOCALITY, STATUS
FROM oceanbase.DBA_OB_TENANTS
WHERE TENANT_TYPE = 'USER' AND IN_RECYCLEBIN = 'NO'
ORDER BY TENANT_NAME`,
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
					Title:          "OB 3.x Zone/租户/Unit/分区副本分布",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "依次查询 __all_zone、__all_server、__all_tenant、gv$unit 与 gv$partition (role 1=Leader, 2=Follower)",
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
		return nil, fmt.Errorf("集群级场景「租户副本与 Leader 分布」依赖集群 sys 凭证，请管理员先通过 obx cluster set-sys 为集群 %s 配置 sys 只读或主账号", target.ClusterName)
	}
	tenantFilter := strings.ToLower(strings.TrimSpace(params["tenant_filter"]))
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)
	ob3 := isOB3(target)

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "cluster_leader_dist",
		ScenarioName: "租户副本与 Leader 分布",
		Scope:        "cluster",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		OBVersion:    target.OBVersion,
		ExecutedAt:   time.Now().UTC(),
	}

	// 1. Zones (region & status)
	zoneRegion, zoneStatus, zWarn := queryClusterZones(ctx, ob3, timeoutSec, runner)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if zWarn != "" {
		resp.Warnings = append(resp.Warnings, zWarn)
	}

	// 2. Basic server list (lightweight — no GV$OB_SERVERS capacity scan needed)
	srvSQL := `SELECT ZONE, SVR_IP, SVR_PORT, STATUS FROM oceanbase.DBA_OB_SERVERS ORDER BY ZONE, SVR_IP, SVR_PORT`
	if ob3 {
		srvSQL = `SELECT zone, svr_ip, svr_port, status FROM oceanbase.__all_server ORDER BY zone, svr_ip, svr_port`
	}
	srvOut, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_leader_servers",
	}, srvSQL)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = srvOut.ExecutedChannel
	resp.ReadConsistency = srvOut.ReadConsistency

	zoneSet := make(map[string]bool)
	for z := range zoneRegion {
		zoneSet[z] = true
	}
	for z := range zoneStatus {
		zoneSet[z] = true
	}
	type basicNode struct {
		zone string
		ip   string
		port string
	}
	nodeKey := func(zone, ip, port string) string { return zone + "|" + ip + "|" + port }
	nodeFallbackKey := func(zone, ip string) string { return zone + "|" + ip }
	nodes := make(map[string]basicNode)
	nodesByIP := make(map[string]basicNode)
	for _, r := range srvOut.Rows {
		z, ip, port := cellAt(r, 0), cellAt(r, 1), cellAt(r, 2)
		if z != "" {
			zoneSet[z] = true
		}
		bn := basicNode{zone: z, ip: ip, port: port}
		nodes[nodeKey(z, ip, port)] = bn
		nodesByIP[nodeFallbackKey(z, ip)] = bn
	}
	resolveBasicNode := func(zone, ip, port string) (string, string, string) {
		if bn, ok := nodes[nodeKey(zone, ip, port)]; ok {
			return bn.zone, bn.ip, bn.port
		}
		if bn, ok := nodesByIP[nodeFallbackKey(zone, ip)]; ok {
			return bn.zone, bn.ip, bn.port
		}
		return zone, ip, port
	}

	// 3. Active user tenants (including LOCALITY)
	tenantList, tenantsByID, err := queryClusterTenants(ctx, ob3, timeoutSec, runner)
	if err != nil {
		return nil, err
	}

	mysqlCnt, oracleCnt := 0, 0
	randomPZTenants := 0
	var abnormalTenants []string
	for _, tm := range tenantList {
		switch strings.ToUpper(tm.compat) {
		case "MYSQL":
			mysqlCnt++
		case "ORACLE":
			oracleCnt++
		}
		if strings.EqualFold(strings.TrimSpace(tm.primaryZone), "RANDOM") {
			randomPZTenants++
		}
		if !isTenantStatusNormal(tm.status) {
			abnormalTenants = append(abnormalTenants, fmt.Sprintf("%s(%s)", tm.name, normalizeTenantStatusDisplay(tm.status)))
		}
	}

	// 4. Units & Replicas aggregated both by (tenant, zone) and by (tenant, node)
	type nodePlacement struct {
		tenantID    int64
		zone        string
		ip          string
		port        string
		unitCnt     int
		maxCPU      float64
		memBytes    int64
		hasUnit     bool
		leaderCnt   int64
		followerCnt int64
	}
	type zonePlacement struct {
		unitCnt     int
		maxCPU      float64
		memBytes    int64
		hasUnit     bool
		leaderCnt   int64
		followerCnt int64
	}
	nodePlacements := make(map[string]*nodePlacement) // tid|zone|ip|port
	tenantZones := make(map[int64]map[string]*zonePlacement)
	getNodePlace := func(tid int64, zone, ip, port string) *nodePlacement {
		z, rip, rport := resolveBasicNode(zone, ip, port)
		if z != "" {
			zoneSet[z] = true
		}
		pk := fmt.Sprintf("%d|%s|%s|%s", tid, z, rip, rport)
		p := nodePlacements[pk]
		if p == nil {
			p = &nodePlacement{tenantID: tid, zone: z, ip: rip, port: rport}
			nodePlacements[pk] = p
		}
		return p
	}
	getZonePlace := func(tid int64, zone string) *zonePlacement {
		if zone != "" {
			zoneSet[zone] = true
		}
		zm := tenantZones[tid]
		if zm == nil {
			zm = make(map[string]*zonePlacement)
			tenantZones[tid] = zm
		}
		zp := zm[zone]
		if zp == nil {
			zp = &zonePlacement{}
			zm[zone] = zp
		}
		return zp
	}

	unitRows, hasUnits, uWarn := queryClusterUnits(ctx, ob3, timeoutSec, runner)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if uWarn != "" {
		resp.Warnings = append(resp.Warnings, uWarn)
	}
	if hasUnits {
		for _, ur := range unitRows {
			if _, ok := tenantsByID[ur.tenantID]; !ok {
				continue
			}
			np := getNodePlace(ur.tenantID, ur.zone, ur.ip, ur.port)
			np.unitCnt += ur.unitCnt
			np.maxCPU += ur.maxCPU
			np.memBytes += ur.memBytes
			np.hasUnit = true

			zp := getZonePlace(ur.tenantID, np.zone)
			zp.unitCnt += ur.unitCnt
			zp.maxCPU += ur.maxCPU
			zp.memBytes += ur.memBytes
			zp.hasUnit = true
		}
	}

	repRows, hasReplicas, rWarn := queryClusterReplicas(ctx, ob3, timeoutSec, runner)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if rWarn != "" {
		resp.Warnings = append(resp.Warnings, rWarn)
	}
	var totalLeaders, totalFollowers int64
	zoneLeaderTotals := make(map[string]int64)
	if hasReplicas {
		for _, rr := range repRows {
			if _, ok := tenantsByID[rr.tenantID]; !ok {
				continue
			}
			np := getNodePlace(rr.tenantID, rr.zone, rr.ip, rr.port)
			zp := getZonePlace(rr.tenantID, np.zone)
			if rr.isLeader {
				np.leaderCnt += rr.count
				zp.leaderCnt += rr.count
				totalLeaders += rr.count
				zoneLeaderTotals[np.zone] += rr.count
			} else if rr.isFollower {
				np.followerCnt += rr.count
				zp.followerCnt += rr.count
				totalFollowers += rr.count
			}
		}
	}

	// Sort all zones deterministically by (region, zone)
	allZones := make([]string, 0, len(zoneSet))
	for z := range zoneSet {
		allZones = append(allZones, z)
	}
	sort.Slice(allZones, func(i, j int) bool {
		ri, rj := zoneRegion[allZones[i]], zoneRegion[allZones[j]]
		if ri != rj {
			return ri < rj
		}
		return allZones[i] < allZones[j]
	})

	// Sort tenants: abnormal status first, then tenantName ascending
	sortedTenants := append([]clusterTenantMeta(nil), tenantList...)
	sort.Slice(sortedTenants, func(i, j int) bool {
		ni, nj := isTenantStatusNormal(sortedTenants[i].status), isTenantStatusNormal(sortedTenants[j].status)
		if ni != nj {
			return !ni
		}
		return sortedTenants[i].name < sortedTenants[j].name
	})
	var matchedTenants []clusterTenantMeta
	matchedSet := make(map[int64]bool)
	for _, tm := range sortedTenants {
		if tenantFilter != "" && !strings.Contains(strings.ToLower(tm.name), tenantFilter) {
			continue
		}
		matchedTenants = append(matchedTenants, tm)
		matchedSet[tm.id] = true
	}

	formatTenantSpecCol := func(tm clusterTenantMeta) string {
		locTag := summarizeLocality(tm.locality)
		specStr := ""
		if hasUnits {
			zm := tenantZones[tm.id]
			var distinctSpecs []string
			seenSpec := make(map[string]bool)
			var bestSpec string
			var bestMem int64
			for _, z := range allZones {
				zp := zm[z]
				if zp == nil || !zp.hasUnit {
					continue
				}
				cnt := zp.unitCnt
				if cnt <= 0 {
					cnt = 1
				}
				perCPU := zp.maxCPU / float64(cnt)
				perMem := zp.memBytes / int64(cnt)
				s := fmt.Sprintf("%sC/%s x%d", formatCPUShort(perCPU), FormatCompactBytes(perMem), cnt)
				if !seenSpec[s] {
					seenSpec[s] = true
					distinctSpecs = append(distinctSpecs, s)
				}
				if bestSpec == "" || zp.memBytes > bestMem {
					bestSpec = s
					bestMem = zp.memBytes
				}
			}
			if bestSpec != "" {
				specStr = bestSpec
				if len(distinctSpecs) > 1 {
					specStr += "*"
				}
			}
		}
		switch {
		case locTag != "" && specStr != "":
			return locTag + " · " + specStr
		case locTag != "":
			return locTag
		case specStr != "":
			return specStr
		default:
			return "-"
		}
	}

	formatZoneCell := func(zp *zonePlacement) string {
		if zp == nil || (!zp.hasUnit && zp.leaderCnt == 0 && zp.followerCnt == 0) {
			return "-"
		}
		if !hasReplicas {
			return "[U]"
		}
		rep := topoTenantReplica{
			hasUnit:     zp.hasUnit,
			leaderCnt:   zp.leaderCnt,
			followerCnt: zp.followerCnt,
			hasReplicas: true,
		}
		return fmt.Sprintf("%s L:%d F:%d", rep.roleBadge(), zp.leaderCnt, zp.followerCnt)
	}

	// Build Table 1: 业务租户跨可用区副本矩阵 (1 row per tenant)
	var matrixCols []string
	var matrixAlign []string
	var matrixRows [][]string
	wideMatrix := len(allZones) >= 1 && len(allZones) <= 5
	if wideMatrix {
		matrixCols = []string{"租户名", "模式", "状态", "Primary Zone", "副本/单区规格"}
		matrixAlign = []string{"left", "left", "left", "left", "left"}
		for _, z := range allZones {
			hdr := z
			if len(allZones) <= 3 && zoneRegion[z] != "" {
				hdr = fmt.Sprintf("%s(%s)", z, zoneRegion[z])
			}
			matrixCols = append(matrixCols, hdr)
			matrixAlign = append(matrixAlign, "left")
		}
		for _, tm := range matchedTenants {
			row := []string{
				tm.name,
				fallbackDash(tm.compat),
				normalizeTenantStatusDisplay(tm.status),
				fallbackDash(tm.primaryZone),
				formatTenantSpecCol(tm),
			}
			zm := tenantZones[tm.id]
			for _, z := range allZones {
				row = append(row, formatZoneCell(zm[z]))
			}
			matrixRows = append(matrixRows, row)
		}
	} else {
		matrixCols = []string{"租户名", "模式", "状态", "Primary Zone", "副本/单区规格", "主副本可用区", "备副本可用区", "总主/备"}
		matrixAlign = []string{"left", "left", "left", "left", "left", "left", "left", "right"}
		for _, tm := range matchedTenants {
			zm := tenantZones[tm.id]
			var lZones, fZones []string
			var tl, tf int64
			for _, z := range allZones {
				zp := zm[z]
				if zp == nil {
					continue
				}
				if zp.leaderCnt > 0 {
					lZones = append(lZones, fmt.Sprintf("%s(%d)", z, zp.leaderCnt))
					tl += zp.leaderCnt
				}
				if zp.followerCnt > 0 {
					fZones = append(fZones, fmt.Sprintf("%s(%d)", z, zp.followerCnt))
					tf += zp.followerCnt
				}
			}
			lZoneStr, fZoneStr, totalStr := "-", "-", "-"
			if hasReplicas {
				if len(lZones) > 0 {
					lZoneStr = strings.Join(lZones, ",")
				}
				if len(fZones) > 0 {
					fZoneStr = strings.Join(fZones, ",")
				}
				totalStr = fmt.Sprintf("L:%d F:%d", tl, tf)
			}
			matrixRows = append(matrixRows, []string{
				tm.name,
				fallbackDash(tm.compat),
				normalizeTenantStatusDisplay(tm.status),
				fallbackDash(tm.primaryZone),
				formatTenantSpecCol(tm),
				lZoneStr,
				fZoneStr,
				totalStr,
			})
		}
	}

	// Decide whether to include node-level drilldown table:
	// ONLY when tenant_filter is specified OR total business tenants <= 5.
	showNodeDetail := tenantFilter != "" || len(tenantList) <= 5

	replicaUnit := "日志流 LS"
	leaderCol := "Leader LS"
	followerCol := "Follower LS"
	if ob3 {
		replicaUnit = "分区"
		leaderCol = "Leader 分区"
		followerCol = "Follower 分区"
	}

	matrixSub := "每租户占 1 行（异常状态置顶，其余按字母序）"
	if tenantFilter != "" {
		matrixSub = fmt.Sprintf("已按关键字 %q 过滤，并在下方展开节点级落点明细", params["tenant_filter"])
	} else if !showNodeDetail {
		matrixSub += "；输入「租户关键字」筛选可自动展开 OBServer 节点级落点明细"
	}
	tables := []protocol.InspectTable{
		{
			Title:     "业务租户跨可用区副本矩阵",
			Subtitle:  matrixSub,
			Columns:   matrixCols,
			Align:     matrixAlign,
			Rows:      matrixRows,
			TotalRows: len(matrixRows),
		},
	}

	if showNodeDetail {
		var detailList []*nodePlacement
		for _, np := range nodePlacements {
			if !matchedSet[np.tenantID] {
				continue
			}
			detailList = append(detailList, np)
		}
		sort.Slice(detailList, func(i, j int) bool {
			ti, tj := tenantsByID[detailList[i].tenantID], tenantsByID[detailList[j].tenantID]
			ni, nj := isTenantStatusNormal(ti.status), isTenantStatusNormal(tj.status)
			if ni != nj {
				return !ni
			}
			if ti.name != tj.name {
				return ti.name < tj.name
			}
			if detailList[i].zone != detailList[j].zone {
				return detailList[i].zone < detailList[j].zone
			}
			return detailList[i].ip < detailList[j].ip
		})

		detailCols := []string{"租户名", "模式", "Region/Zone", "节点地址", "副本角色", "单机 Unit 规格", leaderCol, followerCol}
		detailAlign := []string{"left", "left", "left", "left", "left", "right", "right", "right"}
		var detailRows [][]string
		placedTenants := make(map[int64]bool)
		for _, np := range detailList {
			tm := tenantsByID[np.tenantID]
			placedTenants[tm.id] = true
			rep := topoTenantReplica{
				tenantName:  tm.name,
				unitCount:   np.unitCnt,
				maxCPU:      np.maxCPU,
				memBytes:    np.memBytes,
				hasUnit:     hasUnits && np.hasUnit,
				leaderCnt:   np.leaderCnt,
				followerCnt: np.followerCnt,
				hasReplicas: hasReplicas,
			}
			addr := np.ip
			if np.port != "" {
				addr = np.ip + ":" + np.port
			}
			lText, fText := "-", "-"
			if hasReplicas {
				lText = strconv.FormatInt(np.leaderCnt, 10)
				fText = strconv.FormatInt(np.followerCnt, 10)
			}
			detailRows = append(detailRows, []string{
				tm.name,
				fallbackDash(tm.compat),
				formatRegionZoneLabel(zoneRegion[np.zone], np.zone),
				fallbackDash(addr),
				rep.roleBadge(),
				rep.specText(),
				lText,
				fText,
			})
		}
		for _, tm := range matchedTenants {
			if placedTenants[tm.id] {
				continue
			}
			detailRows = append(detailRows, []string{
				tm.name, fallbackDash(tm.compat), "-", "-", "-", "-", "-", "-",
			})
		}

		detailTitle := "租户节点级落点明细"
		if tenantFilter != "" {
			detailTitle = "匹配租户节点级落点明细"
		}
		tables = append(tables, protocol.InspectTable{
			Title:     detailTitle,
			Columns:   detailCols,
			Align:     detailAlign,
			Rows:      detailRows,
			TotalRows: len(detailRows),
		})
	}

	// Diagnostics
	leaderSkewed := false
	skewZone, skewShare := "", 0.0
	if len(abnormalTenants) > 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个非正常状态业务租户: %s", len(abnormalTenants), strings.Join(abnormalTenants, ", ")))
	}
	if len(allZones) > 1 && randomPZTenants > 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个业务租户的 PRIMARY_ZONE 为 RANDOM，多可用区集群建议按主承载可用区显式分号排序以避免分布式执行计划", randomPZTenants))
	}
	if len(allZones) > 1 && hasReplicas && totalLeaders >= 3 {
		for _, z := range allZones {
			cnt := zoneLeaderTotals[z]
			share := float64(cnt) * 100.0 / float64(totalLeaders)
			if share >= 70.0 {
				leaderSkewed = true
				skewZone, skewShare = z, share
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("可用区 %s 承载了 %.1f%% 的主副本（%d/%d），如非刻意单主区部署建议按业务优先级评估均衡", z, share, cnt, totalLeaders))
				break
			}
		}
	}

	// Structured health-check anchors for cluster_leader_dist
	tCheckStatus, tCheckSum := "ok", "全部业务租户状态正常"
	if len(abnormalTenants) > 0 {
		tCheckStatus = "err"
		tCheckSum = fmt.Sprintf("%d 个业务租户非正常状态", len(abnormalTenants))
	}
	pzCheckStatus, pzCheckSum := "ok", "主可用区策略正常"
	if len(allZones) > 1 && randomPZTenants > 0 {
		pzCheckStatus = "warn"
		pzCheckSum = fmt.Sprintf("%d 个租户配置为 RANDOM", randomPZTenants)
	}
	lbCheckStatus, lbCheckVal, lbCheckSum := "ok", "均衡", "多可用区主副本分布正常"
	if !hasReplicas {
		lbCheckStatus, lbCheckVal, lbCheckSum = "warn", "-", "副本分布视图降级未采集"
	} else if leaderSkewed {
		lbCheckStatus = "warn"
		lbCheckVal = fmt.Sprintf("%s %.1f%%", skewZone, skewShare)
		lbCheckSum = fmt.Sprintf("可用区 %s 主副本占比 ≥70%%", skewZone)
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{Key: "cluster_tenants_status", Label: "业务租户状态", Status: tCheckStatus, Value: fmt.Sprintf("%d/%d 正常", len(tenantList)-len(abnormalTenants), len(tenantList)), Summary: tCheckSum},
		{Key: "cluster_primary_zone_random", Label: "Primary Zone 策略", Status: pzCheckStatus, Value: fmt.Sprintf("%d RANDOM", randomPZTenants), Summary: pzCheckSum},
		{Key: "cluster_leader_balance", Label: "主副本均衡度", Status: lbCheckStatus, Value: lbCheckVal, Summary: lbCheckSum},
	}

	// Summary
	tenantSummary := fmt.Sprintf("%d 个 (MySQL %d / Oracle %d)", len(tenantList), mysqlCnt, oracleCnt)
	if tenantFilter != "" {
		tenantSummary += fmt.Sprintf(" · 匹配 %d 个", len(matchedTenants))
	}
	zoneDistVal := "-"
	if hasReplicas && len(allZones) > 0 {
		parts := make([]string, 0, len(allZones))
		for _, z := range allZones {
			pct := 0.0
			if totalLeaders > 0 {
				pct = float64(zoneLeaderTotals[z]) * 100.0 / float64(totalLeaders)
			}
			parts = append(parts, fmt.Sprintf("%s %.1f%%", z, pct))
		}
		zoneDistVal = strings.Join(parts, " · ")
	}
	replicaTotalVal := "-"
	if hasReplicas {
		replicaTotalVal = fmt.Sprintf("L:%d / F:%d (%s)", totalLeaders, totalFollowers, replicaUnit)
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "业务租户", Value: tenantSummary},
		{Label: "主副本分布", Value: zoneDistVal},
		{Label: "副本总量", Value: replicaTotalVal},
	}
	if len(allZones) > 1 {
		pzTone := ""
		if randomPZTenants > 0 {
			pzTone = "warn"
		}
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "RANDOM 主区",
			Value: fmt.Sprintf("%d 个", randomPZTenants),
			Tone:  pzTone,
		})
	}

	// Region -> Zone mapping in Summary when regions are configured
	regionZones := make(map[string][]string)
	for _, z := range allZones {
		if reg := zoneRegion[z]; reg != "" {
			regionZones[reg] = append(regionZones[reg], z)
		}
	}
	if len(regionZones) > 0 {
		regs := make([]string, 0, len(regionZones))
		for reg := range regionZones {
			regs = append(regs, reg)
		}
		sort.Strings(regs)
		parts := make([]string, 0, len(regs))
		for _, reg := range regs {
			parts = append(parts, fmt.Sprintf("%s:%s", reg, strings.Join(regionZones[reg], ",")))
		}
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "机房映射",
			Value: strings.Join(parts, " · "),
		})
	}

	resp.Tables = tables
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

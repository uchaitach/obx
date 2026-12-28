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

const (
	slowSQLMaxTextLen    = 4000
	slowSQLSummaryRunes  = 64
	queueThresholdMicros = 10_000 // >= 10ms counts as significant request queueing
)

// ============================================================================
// Scenario 9: tenant_resource_load (租户 · 租户资源负载与排队水位 - 三合一)
// ============================================================================

func newTenantResourceLoadScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "tenant_resource_load",
		Name:           "租户资源负载与排队水位",
		Scope:          "tenant",
		Category:       "资源负载",
		Description:    "三合一诊断：租户内存配额与 MemStore 冻结/写限流水位 + 连接数分布 + 请求队列实时与近15m排队统计（兼容 OB 3.x / 4.x 双模式）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x MemStore 水位与内存配额 (GV$OB_MEMSTORE / GV$OB_UNITS / GV$OB_PARAMETERS)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "依次串行查询 GV$OB_MEMSTORE、GV$OB_UNITS、writing_throttling_trigger_percentage 及 GV$OB_MEMORY Top 15 模块（Oracle 租户无 sys 凭证时跳过 GV$OB_MEMORY）",
					SQL: `SELECT SVR_IP, SVR_PORT, ACTIVE_SPAN, FREEZE_TRIGGER, FREEZE_CNT, MEMSTORE_USED, MEMSTORE_LIMIT
FROM oceanbase.GV$OB_MEMSTORE
WHERE TENANT_ID = <tenant_id>
ORDER BY MEMSTORE_USED DESC`,
				},
				{
					Title:          "OB 4.x 租户连接数按节点与用户分布 (GV$OB_PROCESSLIST)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT SVR_IP, USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       SUM(CASE WHEN COMMAND = 'Sleep' THEN 1 ELSE 0 END) AS IDLE_CNT
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '<tenant_name>'
  AND (INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%')
GROUP BY SVR_IP, USER
ORDER BY TOTAL_CNT DESC
LIMIT 200`,
				},
				{
					Title:          "OB 4.x 请求队列排队实时与近 15 分钟统计 (GV$SESSION_WAIT / GV$OB_SQL_AUDIT)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "实时查 GV$SESSION_WAIT(EVENT='wait in request queue')，近期统计严格限定 15 分钟窗口 + 精确 TENANT_ID + IS_INNER_SQL=0 + IS_EXECUTOR_RPC=0",
					SQL: `SELECT SVR_IP, COUNT(*) AS TOTAL_REQ,
       SUM(CASE WHEN QUEUE_TIME >= 10000 THEN 1 ELSE 0 END) AS QUEUED_REQ,
       COALESCE(AVG(QUEUE_TIME), 0) AS AVG_Q_US,
       COALESCE(MAX(QUEUE_TIME), 0) AS MAX_Q_US
FROM oceanbase.GV$OB_SQL_AUDIT
WHERE TENANT_ID = <tenant_id> AND IS_INNER_SQL = 0 AND IS_EXECUTOR_RPC = 0
  AND REQUEST_TIME >= UNIX_TIMESTAMP(DATE_SUB(NOW(), INTERVAL 15 MINUTE)) * 1000000
GROUP BY SVR_IP
ORDER BY MAX_Q_US DESC`,
				},
				{
					Title:          "OB 3.x MemStore、内存模块、连接与排队 (sys 通道)",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "串行查询 gv$memstore、gv$unit、__all_virtual_tenant_parameter_info、gv$memory、__all_virtual_processlist、gv$session_wait 与 gv$sql_audit（近 15 分钟）",
					SQL: `SELECT IP, PORT, ACTIVE, FREEZE_TRIGGER, FREEZE_CNT, TOTAL, MEM_LIMIT
FROM oceanbase.gv$memstore
WHERE TENANT_ID = <tenant_id>
ORDER BY TOTAL DESC`,
				},
			}
		},
		Run: runTenantResourceLoad,
	}
}

type memstoreNodeRow struct {
	svrIP         string
	svrPort       string
	activeBytes   int64
	freezeTrigger int64
	freezeCnt     int64
	usedBytes     int64
	limitBytes    int64
}

type unitQuotaInfo struct {
	zone       string
	minCPU     float64
	maxCPU     float64
	memorySize int64
}

type queueNodeStat struct {
	svrIP       string
	liveWaitCnt int64
	liveMaxUS   float64
	totalReq    int64
	queuedReq   int64
	avgQueueUS  float64
	maxQueueUS  float64
}

func runTenantResourceLoad(ctx context.Context, target TargetContext, _ map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if err := ValidateSafeParamString("tenant_name", target.TenantName); err != nil {
		return nil, err
	}
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)
	ob3 := isOB3(target)
	oracle := isOracle(target)

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "tenant_resource_load",
		ScenarioName: "租户资源负载与排队水位",
		Scope:        "tenant",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		TenantName:   target.TenantName,
		OBVersion:    target.OBVersion,
		CompatMode:   target.CompatMode,
		ExecutedAt:   time.Now().UTC(),
	}

	hasSysCred := runner.HasSysCred()
	useSys := hasSysCred
	if useSys {
		if err := ensureTenantIDForSys(ctx, &target, runner); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已自动降级走租户内通道")
		}
	}
	ch := "sys"
	if !useSys {
		ch = preferredTenantChannel(runner)
		if !hasSysCred {
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内视图查询")
		}
	}

	// ========================================================================
	// 1. MemStore watermark (primary query)
	// ========================================================================
	var memSQL string
	if !ob3 {
		if useSys {
			memSQL = fmt.Sprintf(`SELECT SVR_IP, SVR_PORT, ACTIVE_SPAN, FREEZE_TRIGGER, FREEZE_CNT, MEMSTORE_USED, MEMSTORE_LIMIT
FROM oceanbase.GV$OB_MEMSTORE
WHERE TENANT_ID = %d
ORDER BY MEMSTORE_USED DESC`, target.OBTenantID)
		} else if oracle {
			memSQL = `SELECT SVR_IP, SVR_PORT, ACTIVE_SPAN, FREEZE_TRIGGER, FREEZE_CNT, MEMSTORE_USED, MEMSTORE_LIMIT
FROM SYS.GV$OB_MEMSTORE
ORDER BY MEMSTORE_USED DESC`
		} else {
			memSQL = `SELECT SVR_IP, SVR_PORT, ACTIVE_SPAN, FREEZE_TRIGGER, FREEZE_CNT, MEMSTORE_USED, MEMSTORE_LIMIT
FROM oceanbase.GV$OB_MEMSTORE
ORDER BY MEMSTORE_USED DESC`
		}
	} else {
		if useSys {
			memSQL = fmt.Sprintf(`SELECT IP, PORT, ACTIVE, FREEZE_TRIGGER, FREEZE_CNT, TOTAL, MEM_LIMIT
FROM oceanbase.gv$memstore
WHERE TENANT_ID = %d
ORDER BY TOTAL DESC`, target.OBTenantID)
		} else if oracle {
			// OB 3.2.4 Oracle mode SYS.GV$MEMSTORE exposes SVR_IP/SVR_PORT (unlike MySQL mode gv$memstore IP/PORT).
			memSQL = `SELECT SVR_IP, SVR_PORT, ACTIVE, FREEZE_TRIGGER, FREEZE_CNT, TOTAL, MEM_LIMIT
FROM SYS.GV$MEMSTORE
ORDER BY TOTAL DESC`
		} else {
			memSQL = `SELECT IP, PORT, ACTIVE, FREEZE_TRIGGER, FREEZE_CNT, TOTAL, MEM_LIMIT
FROM oceanbase.gv$memstore
ORDER BY TOTAL DESC`
		}
	}

	memOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_memstore",
	}, memSQL)
	if err != nil {
		if ob3 && oracle && !useSys {
			return nil, fmt.Errorf("OB 3.x Oracle 租户内查询 gv$memstore 失败，请管理员为集群 %s 配置 sys 凭证: %w", target.ClusterName, err)
		}
		return nil, err
	}
	resp.ExecutedChannel = memOut.ExecutedChannel
	resp.ReadConsistency = memOut.ReadConsistency

	var memNodes []memstoreNodeRow
	for _, r := range memOut.Rows {
		memNodes = append(memNodes, memstoreNodeRow{
			svrIP:         cellAt(r, 0),
			svrPort:       cellAt(r, 1),
			activeBytes:   parseInt64Safe(cellAt(r, 2)),
			freezeTrigger: parseInt64Safe(cellAt(r, 3)),
			freezeCnt:     parseInt64Safe(cellAt(r, 4)),
			usedBytes:     parseInt64Safe(cellAt(r, 5)),
			limitBytes:    parseInt64Safe(cellAt(r, 6)),
		})
	}

	// ========================================================================
	// 2. Unit quota (CPU & memory size per node, auxiliary)
	// ========================================================================
	unitMap := make(map[string]unitQuotaInfo)
	unitOK := false
	var unitSQL string
	if !ob3 {
		if useSys {
			unitSQL = fmt.Sprintf(`SELECT SVR_IP, SVR_PORT, ZONE, MIN_CPU, MAX_CPU, MEMORY_SIZE
FROM oceanbase.GV$OB_UNITS
WHERE TENANT_ID = %d`, target.OBTenantID)
		} else if oracle {
			unitSQL = `SELECT SVR_IP, SVR_PORT, ZONE, MIN_CPU, MAX_CPU, MEMORY_SIZE
FROM SYS.GV$OB_UNITS`
		} else {
			unitSQL = `SELECT SVR_IP, SVR_PORT, ZONE, MIN_CPU, MAX_CPU, MEMORY_SIZE
FROM oceanbase.GV$OB_UNITS`
		}
	} else if useSys {
		unitSQL = fmt.Sprintf(`SELECT svr_ip, svr_port, zone, min_cpu, max_cpu, max_memory
FROM oceanbase.gv$unit
WHERE tenant_id = %d`, target.OBTenantID)
	}
	if unitSQL != "" {
		if uOut, uerr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_units",
		}, unitSQL); uerr == nil {
			unitOK = true
			for _, r := range uOut.Rows {
				ip, port := cellAt(r, 0), cellAt(r, 1)
				info := unitQuotaInfo{
					zone:       cellAt(r, 2),
					minCPU:     parseFloat64Safe(cellAt(r, 3)),
					maxCPU:     parseFloat64Safe(cellAt(r, 4)),
					memorySize: parseInt64Safe(cellAt(r, 5)),
				}
				if ip != "" && port != "" {
					unitMap[ip+":"+port] = info
				}
				if ip != "" {
					if _, exists := unitMap[ip]; !exists {
						unitMap[ip] = info
					}
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			resp.Warnings = append(resp.Warnings, "查询租户 Unit 资源配额失败（CPU/内存配额显示为 -）: "+uerr.Error())
		}
	}

	// ========================================================================
	// 3. writing_throttling_trigger_percentage (auxiliary)
	// ========================================================================
	throttlePct := 60 // OB 4.x default
	if ob3 {
		throttlePct = 100 // OB 3.x default (disabled)
	}
	throttleFromDB := false
	var paramSQL string
	if !ob3 {
		if useSys {
			paramSQL = fmt.Sprintf(`SELECT VALUE FROM oceanbase.GV$OB_PARAMETERS
WHERE NAME = 'writing_throttling_trigger_percentage' AND TENANT_ID = %d
LIMIT 1`, target.OBTenantID)
		} else if oracle {
			paramSQL = `SELECT VALUE FROM SYS.GV$OB_PARAMETERS
WHERE NAME = 'writing_throttling_trigger_percentage' AND ROWNUM <= 1`
		} else {
			paramSQL = `SELECT VALUE FROM oceanbase.GV$OB_PARAMETERS
WHERE NAME = 'writing_throttling_trigger_percentage'
LIMIT 1`
		}
	} else if useSys {
		paramSQL = fmt.Sprintf(`SELECT value FROM oceanbase.__all_virtual_tenant_parameter_info
WHERE tenant_id = %d AND name = 'writing_throttling_trigger_percentage'
LIMIT 1`, target.OBTenantID)
	}
	if paramSQL != "" {
		if pOut, perr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 10, Op: "inspect_tenant_throttle_param",
		}, paramSQL); perr == nil {
			for _, r := range pOut.Rows {
				if v := int(parseInt64Safe(cellAt(r, 0))); v >= 1 && v <= 100 {
					throttlePct = v
					throttleFromDB = true
					break
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("读取 writing_throttling_trigger_percentage 失败，写限流参考按版本默认值(%d%%)计算: %s", throttlePct, perr.Error()))
		}
	}

	// ========================================================================
	// 4. Major memory modules Top 15 (GV$OB_MEMORY / gv$memory, auxiliary)
	// ========================================================================
	var memModRows [][]string
	memModOK := false
	var memModSQL string
	if !useSys && oracle {
		resp.Warnings = append(resp.Warnings, "无 sys 凭证降级走 Oracle 租户通道时，GV$OB_MEMORY 在 Oracle 模式下不可见，已跳过内存模块分布（配置集群 sys 凭证可查看）")
	} else if !ob3 {
		if useSys {
			memModSQL = fmt.Sprintf(`SELECT CTX_NAME, COALESCE(SUM(HOLD), 0) AS HOLD_BYTES, COALESCE(SUM(USED), 0) AS USED_BYTES
FROM oceanbase.GV$OB_MEMORY
WHERE TENANT_ID = %d
GROUP BY CTX_NAME
ORDER BY HOLD_BYTES DESC
LIMIT 15`, target.OBTenantID)
		} else {
			memModSQL = `SELECT CTX_NAME, COALESCE(SUM(HOLD), 0) AS HOLD_BYTES, COALESCE(SUM(USED), 0) AS USED_BYTES
FROM oceanbase.GV$OB_MEMORY
GROUP BY CTX_NAME
ORDER BY HOLD_BYTES DESC
LIMIT 15`
		}
	} else {
		if useSys {
			memModSQL = fmt.Sprintf(`SELECT CONTEXT, COALESCE(SUM(USED), 0) AS USED_BYTES, COALESCE(SUM(USED), 0) AS USED_BYTES2
FROM oceanbase.gv$memory
WHERE TENANT_ID = %d
GROUP BY CONTEXT
ORDER BY USED_BYTES DESC
LIMIT 15`, target.OBTenantID)
		} else {
			memModSQL = `SELECT CONTEXT, COALESCE(SUM(USED), 0) AS USED_BYTES, COALESCE(SUM(USED), 0) AS USED_BYTES2
FROM oceanbase.gv$memory
GROUP BY CONTEXT
ORDER BY USED_BYTES DESC
LIMIT 15`
		}
	}
	if memModSQL != "" {
		if mmOut, merr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 50, Op: "inspect_tenant_mem_modules",
		}, memModSQL); merr == nil {
			memModOK = true
			var totalHold int64
			for _, r := range mmOut.Rows {
				totalHold += parseInt64Safe(cellAt(r, 1))
			}
			for _, r := range mmOut.Rows {
				ctxName := fallbackDash(cellAt(r, 0))
				holdB := parseInt64Safe(cellAt(r, 1))
				usedB := parseInt64Safe(cellAt(r, 2))
				pct := "-"
				if totalHold > 0 {
					pct = fmt.Sprintf("%.1f%%", float64(holdB)*100.0/float64(totalHold))
				}
				if ob3 {
					memModRows = append(memModRows, []string{ctxName, FormatBytes(usedB), pct})
				} else {
					memModRows = append(memModRows, []string{ctxName, FormatBytes(holdB), FormatBytes(usedB), pct})
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			resp.Warnings = append(resp.Warnings, "查询主要内存模块分布 (GV$OB_MEMORY/gv$memory) 失败（已跳过）: "+merr.Error())
		}
	}

	// ========================================================================
	// 5. Connection distribution by node & user (auxiliary)
	// ========================================================================
	var connSQL string
	connHasNode := true
	if !ob3 {
		if useSys {
			connSQL = fmt.Sprintf(`SELECT SVR_IP, USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       SUM(CASE WHEN COMMAND = 'Sleep' THEN 1 ELSE 0 END) AS IDLE_CNT
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '%s'
  AND (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')
GROUP BY SVR_IP, USER
ORDER BY TOTAL_CNT DESC
LIMIT 200`, target.TenantName)
		} else if oracle {
			connSQL = `SELECT * FROM (
  SELECT SVR_IP, "USER", COUNT(*) AS TOTAL_CNT,
         SUM(CASE WHEN COMMAND <> 'Sleep' THEN 1 ELSE 0 END) AS ACTIVE_CNT,
         SUM(CASE WHEN COMMAND = 'Sleep' THEN 1 ELSE 0 END) AS IDLE_CNT
  FROM SYS.GV$OB_PROCESSLIST
  WHERE INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%'
  GROUP BY SVR_IP, "USER"
  ORDER BY TOTAL_CNT DESC
) WHERE ROWNUM <= 200`
		} else {
			connSQL = `SELECT SVR_IP, USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       SUM(CASE WHEN COMMAND = 'Sleep' THEN 1 ELSE 0 END) AS IDLE_CNT
FROM oceanbase.GV$OB_PROCESSLIST
WHERE INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%'
GROUP BY SVR_IP, USER
ORDER BY TOTAL_CNT DESC
LIMIT 200`
		}
	} else if useSys {
		connSQL = fmt.Sprintf(`SELECT svr_ip, user, COUNT(*) AS total_cnt,
       SUM(CASE WHEN command <> 'Sleep' THEN 1 ELSE 0 END) AS active_cnt,
       SUM(CASE WHEN command = 'Sleep' THEN 1 ELSE 0 END) AS idle_cnt
FROM oceanbase.__all_virtual_processlist
WHERE tenant = '%s'
  AND (info IS NULL OR info NOT LIKE '%%/* obx:inspect_%%')
GROUP BY svr_ip, user
ORDER BY total_cnt DESC
LIMIT 200`, target.TenantName)
	} else if oracle {
		connSQL = `SELECT * FROM (
  SELECT SVR_IP, "USER", COUNT(*) AS TOTAL_CNT,
         SUM(CASE WHEN COMMAND <> 'Sleep' THEN 1 ELSE 0 END) AS ACTIVE_CNT,
         SUM(CASE WHEN COMMAND = 'Sleep' THEN 1 ELSE 0 END) AS IDLE_CNT
  FROM GV$OB_SESSION
  WHERE INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%'
  GROUP BY SVR_IP, "USER"
  ORDER BY TOTAL_CNT DESC
) WHERE ROWNUM <= 200`
	} else {
		connHasNode = false
		connSQL = `SELECT '-' AS SVR_IP, USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       SUM(CASE WHEN COMMAND = 'Sleep' THEN 1 ELSE 0 END) AS IDLE_CNT
FROM information_schema.PROCESSLIST
WHERE INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%'
GROUP BY USER
ORDER BY TOTAL_CNT DESC
LIMIT 200`
	}

	connOK := false
	var totalConns, activeConns, idleConns int64
	var connRows [][]string
	connTruncated := false
	if cOut, cerr := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_conn_dist",
	}, connSQL); cerr == nil {
		connOK = true
		connTruncated = cOut.Truncated
		for _, r := range cOut.Rows {
			node := fallbackDash(cellAt(r, 0))
			user := fallbackDash(cellAt(r, 1))
			tot := parseInt64Safe(cellAt(r, 2))
			act := parseInt64Safe(cellAt(r, 3))
			idl := parseInt64Safe(cellAt(r, 4))
			totalConns += tot
			activeConns += act
			idleConns += idl
			actPct := "0.0%"
			if tot > 0 {
				actPct = fmt.Sprintf("%.1f%%", float64(act)*100.0/float64(tot))
			}
			if connHasNode {
				connRows = append(connRows, []string{
					node, user, strconv.FormatInt(tot, 10), strconv.FormatInt(act, 10), strconv.FormatInt(idl, 10), actPct,
				})
			} else {
				connRows = append(connRows, []string{
					user, strconv.FormatInt(tot, 10), strconv.FormatInt(act, 10), strconv.FormatInt(idl, 10), actPct,
				})
			}
		}
	} else {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp.Warnings = append(resp.Warnings, "查询租户连接数分布失败（连接指标显示为 -）: "+cerr.Error())
	}

	// ========================================================================
	// 6. Request queue diagnostics: live GV$SESSION_WAIT + recent 15m SQL_AUDIT
	// ========================================================================
	queueByNode := make(map[string]*queueNodeStat)
	getQNode := func(ip string) *queueNodeStat {
		if ip == "" {
			ip = "-"
		}
		st := queueByNode[ip]
		if st == nil {
			st = &queueNodeStat{svrIP: ip}
			queueByNode[ip] = st
		}
		return st
	}
	for _, n := range memNodes {
		if n.svrIP != "" {
			getQNode(n.svrIP)
		}
	}

	liveQueueOK := false
	var liveQueueTotal int64
	var liveQueueMaxUS float64
	var waitSQL string
	if !ob3 {
		if useSys {
			waitSQL = fmt.Sprintf(`SELECT SVR_IP, COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.GV$SESSION_WAIT
WHERE CON_ID = %d AND EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)
GROUP BY SVR_IP`, target.OBTenantID)
		} else if oracle {
			waitSQL = `SELECT SVR_IP, COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM SYS.GV$SESSION_WAIT
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)
GROUP BY SVR_IP`
		} else {
			waitSQL = `SELECT SVR_IP, COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.GV$SESSION_WAIT
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)
GROUP BY SVR_IP`
		}
	} else {
		if useSys {
			waitSQL = fmt.Sprintf(`SELECT SVR_IP, COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.gv$session_wait
WHERE CON_ID = %d AND EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)
GROUP BY SVR_IP`, target.OBTenantID)
		} else if oracle {
			waitSQL = `SELECT SVR_IP, COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM SYS.gv$session_wait
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)
GROUP BY SVR_IP`
		} else {
			waitSQL = `SELECT SVR_IP, COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.gv$session_wait
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)
GROUP BY SVR_IP`
		}
	}
	if wOut, werr := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_live_queue",
	}, waitSQL); werr == nil {
		liveQueueOK = true
		for _, r := range wOut.Rows {
			ip := cellAt(r, 0)
			cnt := parseInt64Safe(cellAt(r, 1))
			maxUS := parseFloat64Safe(cellAt(r, 2))
			liveQueueTotal += cnt
			if maxUS > liveQueueMaxUS {
				liveQueueMaxUS = maxUS
			}
			st := getQNode(ip)
			st.liveWaitCnt += cnt
			if maxUS > st.liveMaxUS {
				st.liveMaxUS = maxUS
			}
		}
	} else {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp.Warnings = append(resp.Warnings, "查询实时请求队列等待 (GV$SESSION_WAIT) 失败（实时排队显示为 -）: "+werr.Error())
	}

	auditQueueOK := false
	var auditTotalReq, auditQueuedReq int64
	var auditSumQueueUS, auditMaxQueueUS float64
	auditView := sqlAuditViewName(ob3, useSys, oracle)
	auditTimeCond := sqlAuditWindowCond(useSys, oracle, 15)
	auditTenantCond := ""
	if useSys {
		auditTenantCond = fmt.Sprintf("TENANT_ID = %d AND ", target.OBTenantID)
	}
	auditQueueSQL := fmt.Sprintf(`SELECT SVR_IP, COUNT(*) AS TOTAL_REQ,
       SUM(CASE WHEN QUEUE_TIME >= %d THEN 1 ELSE 0 END) AS QUEUED_REQ,
       COALESCE(AVG(QUEUE_TIME), 0) AS AVG_Q_US,
       COALESCE(MAX(QUEUE_TIME), 0) AS MAX_Q_US,
       COALESCE(SUM(QUEUE_TIME), 0) AS SUM_Q_US
FROM %s
WHERE %sIS_INNER_SQL = 0 AND IS_EXECUTOR_RPC = 0 AND %s
GROUP BY SVR_IP
ORDER BY MAX_Q_US DESC`, queueThresholdMicros, auditView, auditTenantCond, auditTimeCond)

	if aqOut, aqerr := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_audit_queue",
	}, auditQueueSQL); aqerr == nil {
		auditQueueOK = true
		for _, r := range aqOut.Rows {
			ip := cellAt(r, 0)
			tot := parseInt64Safe(cellAt(r, 1))
			qd := parseInt64Safe(cellAt(r, 2))
			avgUS := parseFloat64Safe(cellAt(r, 3))
			maxUS := parseFloat64Safe(cellAt(r, 4))
			sumUS := parseFloat64Safe(cellAt(r, 5))
			auditTotalReq += tot
			auditQueuedReq += qd
			auditSumQueueUS += sumUS
			if maxUS > auditMaxQueueUS {
				auditMaxQueueUS = maxUS
			}
			st := getQNode(ip)
			st.totalReq += tot
			st.queuedReq += qd
			st.avgQueueUS = avgUS
			if maxUS > st.maxQueueUS {
				st.maxQueueUS = maxUS
			}
		}
	} else {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp.Warnings = append(resp.Warnings, "查询近 15 分钟 SQL Audit 排队统计失败（可能未开启 enable_sql_audit 或权限受限，统计显示为 -）: "+aqerr.Error())
	}

	// ========================================================================
	// Assemble MemStore table & health evaluation
	// ========================================================================
	var (
		memRows          [][]string
		totalUnitMem     int64
		totalMemUsed     int64
		totalMemLimit    int64
		maxMemUsedPct    float64
		hitThrottle      bool
		nearThrottle     bool
		hitFreezeTrigger bool
	)
	for _, n := range memNodes {
		totalMemUsed += n.usedBytes
		totalMemLimit += n.limitBytes
		usedPct := 0.0
		if n.limitBytes > 0 {
			usedPct = float64(n.usedBytes) * 100.0 / float64(n.limitBytes)
			if usedPct > maxMemUsedPct {
				maxMemUsedPct = usedPct
			}
		}
		if n.freezeTrigger > 0 && n.usedBytes >= n.freezeTrigger {
			hitFreezeTrigger = true
		}

		zoneDisp, cpuDisp, memQuotaDisp := "-", "-", "-"
		if unitOK {
			u, ok := unitMap[n.svrIP+":"+n.svrPort]
			if !ok {
				u, ok = unitMap[n.svrIP]
			}
			if ok {
				zoneDisp = fallbackDash(u.zone)
				cpuDisp = formatCPUQuota(u.minCPU, u.maxCPU)
				memQuotaDisp = FormatBytes(u.memorySize)
				totalUnitMem += u.memorySize
			}
		}

		throttleDisp := "未开启(100%)"
		if throttlePct < 100 {
			if n.limitBytes <= 0 {
				throttleDisp = "-"
			} else {
				throttleBytes := int64(float64(n.limitBytes) * float64(throttlePct) / 100.0)
				gap := throttleBytes - n.usedBytes
				if gap <= 0 {
					hitThrottle = true
					throttleDisp = fmt.Sprintf("已触发限流(超 %s)", FormatBytes(-gap))
				} else {
					if usedPct >= float64(throttlePct)-10 {
						nearThrottle = true
					}
					throttleDisp = fmt.Sprintf("余 %s (阈%d%%)", FormatBytes(gap), throttlePct)
				}
			}
		}

		freezeDisp := fmt.Sprintf("%s / %d次", FormatBytes(n.freezeTrigger), n.freezeCnt)
		if n.freezeTrigger <= 0 {
			freezeDisp = fmt.Sprintf("- / %d次", n.freezeCnt)
		}
		memRows = append(memRows, []string{
			fmt.Sprintf("%s:%s", n.svrIP, n.svrPort),
			zoneDisp,
			cpuDisp,
			memQuotaDisp,
			FormatBytes(n.activeBytes),
			FormatBytes(n.usedBytes),
			FormatBytes(n.limitBytes),
			fmt.Sprintf("%.1f%%", usedPct),
			freezeDisp,
			throttleDisp,
		})
	}

	memTone := "ok"
	memNote := fmt.Sprintf("峰值 MemStore %.1f%%，距写限流安全", maxMemUsedPct)
	if len(memNodes) == 0 {
		memTone = "warn"
		memNote = "未查到租户 MemStore 节点记录"
	} else if hitThrottle || maxMemUsedPct >= 85 {
		memTone = "err"
		if hitThrottle {
			memNote = fmt.Sprintf("已触及写限流阈值(%d%%)，存在写入受阻风险", throttlePct)
		} else {
			memNote = fmt.Sprintf("峰值 MemStore 使用率达 %.1f%%（>=85%%），高危接近上限", maxMemUsedPct)
		}
		resp.Warnings = append(resp.Warnings, "MemStore 水位告急："+memNote)
	} else if maxMemUsedPct >= 70 || nearThrottle || hitFreezeTrigger {
		memTone = "warn"
		memNote = fmt.Sprintf("峰值 MemStore %.1f%%，接近冻结或写限流阈值(%d%%)", maxMemUsedPct, throttlePct)
		resp.Warnings = append(resp.Warnings, "MemStore 水位偏高："+memNote)
	}

	// Queue table & health evaluation
	qNodeIPs := make([]string, 0, len(queueByNode))
	for ip := range queueByNode {
		qNodeIPs = append(qNodeIPs, ip)
	}
	sort.Strings(qNodeIPs)
	var queueRows [][]string
	for _, ip := range qNodeIPs {
		st := queueByNode[ip]
		liveCntDisp, liveMaxDisp := "-", "-"
		if liveQueueOK {
			liveCntDisp = strconv.FormatInt(st.liveWaitCnt, 10)
			if st.liveWaitCnt > 0 {
				liveMaxDisp = FormatMicros(st.liveMaxUS)
			} else {
				liveMaxDisp = "0us"
			}
		}
		totReqDisp, qReqDisp, qPctDisp, avgQDisp, maxQDisp := "-", "-", "-", "-", "-"
		if auditQueueOK {
			totReqDisp = FormatCount(st.totalReq)
			qReqDisp = FormatCount(st.queuedReq)
			if st.totalReq > 0 {
				qPctDisp = fmt.Sprintf("%.2f%%", float64(st.queuedReq)*100.0/float64(st.totalReq))
				avgQDisp = FormatMicros(st.avgQueueUS)
				maxQDisp = FormatMicros(st.maxQueueUS)
			} else {
				qPctDisp = "0.00%"
				avgQDisp = "0us"
				maxQDisp = "0us"
			}
		}
		queueRows = append(queueRows, []string{
			ip, liveCntDisp, liveMaxDisp, totReqDisp, qReqDisp, qPctDisp, avgQDisp, maxQDisp,
		})
	}

	auditQueuePct := 0.0
	auditAvgQueueUS := 0.0
	if auditQueueOK && auditTotalReq > 0 {
		auditQueuePct = float64(auditQueuedReq) * 100.0 / float64(auditTotalReq)
		auditAvgQueueUS = auditSumQueueUS / float64(auditTotalReq)
	}

	queueTone := "ok"
	queueNote := "无实时排队，近15m排队平稳"
	if !liveQueueOK && !auditQueueOK {
		queueTone = "warn"
		queueNote = "实时与历史排队视图均降级"
	} else if (liveQueueOK && liveQueueTotal >= 10) || (auditQueueOK && (auditMaxQueueUS >= 5_000_000 || auditQueuePct >= 15)) {
		queueTone = "err"
		queueNote = "存在严重请求排队，建议核查 CPU/工作线程饱和度或慢 SQL 堆积"
		resp.Warnings = append(resp.Warnings, "请求队列积压告急："+queueNote)
	} else if (liveQueueOK && liveQueueTotal > 0) || (auditQueueOK && (auditMaxQueueUS >= 1_000_000 || auditQueuePct >= 5)) {
		queueTone = "warn"
		queueNote = "检测到请求队列等待，建议关注并发突增或租户 CPU 水位"
	} else if !liveQueueOK || !auditQueueOK {
		queueTone = "warn"
		queueNote = "部分排队视图降级，已展示可用维度"
	}

	connTone := "ok"
	connVal := "-"
	connNote := "连接视图降级"
	if connOK {
		connVal = fmt.Sprintf("总 %d / 活 %d / 闲 %d", totalConns, activeConns, idleConns)
		connNote = fmt.Sprintf("活跃连接 %d / 总连接 %d", activeConns, totalConns)
		if activeConns >= 100 || (totalConns >= 500 && float64(activeConns)/float64(totalConns) >= 0.5) {
			connTone = "warn"
			connNote = fmt.Sprintf("活跃连接偏高 (%d/%d)", activeConns, totalConns)
		}
	} else {
		connTone = "warn"
	}

	quotaSummaryVal := "-"
	if unitOK && totalUnitMem > 0 {
		quotaSummaryVal = fmt.Sprintf("%s（%d 节点）", FormatBytes(totalUnitMem), len(memNodes))
	} else if len(memNodes) > 0 {
		quotaSummaryVal = fmt.Sprintf("MemStore 上限 %s（%d 节点）", FormatBytes(totalMemLimit), len(memNodes))
	}
	memSummaryVal := "-"
	if len(memNodes) > 0 {
		suffix := fmt.Sprintf("写限流 %d%%", throttlePct)
		if throttlePct >= 100 {
			suffix = "写限流关闭"
		} else if !throttleFromDB {
			suffix += "参考"
		}
		memSummaryVal = fmt.Sprintf("峰值 %.1f%% (%s / %s · %s)", maxMemUsedPct, FormatBytes(totalMemUsed), FormatBytes(totalMemLimit), suffix)
	}
	liveQueueVal := "-"
	if liveQueueOK {
		liveQueueVal = fmt.Sprintf("%d 个", liveQueueTotal)
		if liveQueueTotal > 0 {
			liveQueueVal += fmt.Sprintf("（最长 %s）", FormatMicros(liveQueueMaxUS))
		}
	}
	auditQueueVal := "-"
	if auditQueueOK {
		if auditTotalReq == 0 {
			auditQueueVal = "0 请求"
		} else {
			auditQueueVal = fmt.Sprintf("占比 %.2f%%（均 %s / 最大 %s）", auditQueuePct, FormatMicros(auditAvgQueueUS), FormatMicros(auditMaxQueueUS))
		}
	}

	resp.Summary = []protocol.InspectKV{
		{Label: "租户内存配额", Value: quotaSummaryVal},
		{Label: "MemStore 水位", Value: memSummaryVal, Tone: memTone},
		{Label: "租户连接", Value: connVal, Tone: connTone},
		{Label: "实时排队会话", Value: liveQueueVal, Tone: queueTone},
		{Label: "近15m请求排队", Value: auditQueueVal, Tone: queueTone},
	}

	memHCVal := "-"
	if len(memNodes) > 0 {
		memHCVal = fmt.Sprintf("%.1f%%", maxMemUsedPct)
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{Key: "tenant_memstore", Label: "MemStore 水位", Status: memTone, Value: memHCVal, Summary: memNote},
		{Key: "tenant_connections", Label: "租户连接负载", Status: connTone, Value: connVal, Summary: connNote},
		{Key: "tenant_request_queue", Label: "请求队列排队", Status: queueTone, Value: fmt.Sprintf("实时 %s / 近15m %s", liveQueueVal, auditQueueVal), Summary: queueNote},
	}

	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "各节点 MemStore 与内存配额",
		Subtitle:  fmt.Sprintf("写限流阈值 writing_throttling_trigger_percentage = %d%%", throttlePct),
		Columns:   []string{"节点地址", "Zone", "CPU规格", "内存配额", "活跃MemStore", "已用MemStore", "MemStore上限", "使用率", "冻结阈值/次数", "距写限流"},
		Align:     []string{"left", "left", "left", "right", "right", "right", "right", "right", "right", "left"},
		Rows:      memRows,
		TotalRows: len(memRows),
	})

	connCols := []string{"节点", "用户", "总连接", "活跃连接", "空闲连接", "活跃占比"}
	connAlign := []string{"left", "left", "right", "right", "right", "right"}
	if !connHasNode {
		connCols = []string{"用户", "总连接", "活跃连接", "空闲连接", "活跃占比"}
		connAlign = []string{"left", "right", "right", "right", "right"}
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "租户连接分布（按节点与用户）",
		Columns:   connCols,
		Align:     connAlign,
		Rows:      connRows,
		Truncated: connTruncated,
		TotalRows: len(connRows),
	})

	if memModOK {
		modCols := []string{"内存模块(CTX)", "占有内存(HOLD)", "已用内存(USED)", "模块占比"}
		modAlign := []string{"left", "right", "right", "right"}
		if ob3 {
			modCols = []string{"内存模块(CONTEXT)", "已用内存(USED)", "模块占比"}
			modAlign = []string{"left", "right", "right"}
		}
		resp.Tables = append(resp.Tables, protocol.InspectTable{
			Title:     "主要内存模块占用 Top 15",
			Subtitle:  "按内存占有量倒序汇总（含 MemStore / Plan Cache / KV Cache / SQL 等）",
			Columns:   modCols,
			Align:     modAlign,
			Rows:      memModRows,
			TotalRows: len(memModRows),
		})
	}

	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "请求队列排队诊断（实时与近15分钟）",
		Subtitle:  "实时来源 GV$SESSION_WAIT(wait in request queue)；历史来源 SQL Audit(QUEUE_TIME >= 10ms 计为显著排队)",
		Columns:   []string{"节点", "实时排队会话", "实时最长等待", "近15m总请求", "排队>=10ms", "排队占比", "平均排队", "最大排队"},
		Align:     []string{"left", "right", "right", "right", "right", "right", "right", "right"},
		Rows:      queueRows,
		TotalRows: len(queueRows),
	})

	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

// ============================================================================
// Scenario 10: tenant_slow_sql (租户 · 慢 SQL 与高频报错 SQL TOP 榜)
// ============================================================================

func newTenantSlowSQLScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "tenant_slow_sql",
		Name:           "慢 SQL 与高频报错 SQL TOP 榜",
		Scope:          "tenant",
		Category:       "SQL性能",
		Description:    "强制短时间窗按 SQL_ID 聚合排行（支持总耗时/均耗/频次/报错/排队排序），文末附完整 SQL 文本清单（兼容 OB 3.x / 4.x 双模式）",
		Channel:        "sys",
		Consistency:    "weak",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "minutes",
				Label:       "回溯时间窗（分钟）",
				Type:        "int",
				Required:    false,
				Default:     "15",
				Min:         1,
				Max:         60,
				Description: "强制短窗口防扫全量审计内存，默认 15 分钟，最大 60 分钟",
				AllowCustom: true,
				Options: []protocol.InspectParamOption{
					{Value: "5", Label: "近 5 分钟", Description: "聚焦当前突发慢查或报错"},
					{Value: "15", Label: "近 15 分钟", Description: "默认窗口，兼顾覆盖面与性能"},
					{Value: "30", Label: "近 30 分钟", Description: "排查半小时内波动"},
					{Value: "60", Label: "近 60 分钟", Description: "最大安全窗口上限"},
				},
			},
			{
				Name:        "sort_by",
				Label:       "排序维度",
				Type:        "string",
				Required:    false,
				Default:     "total_time",
				Description: "total_time(总耗时) / avg_time(平均耗时) / max_time(最大单次耗时) / executions(执行次数) / errors(报错次数) / queue_time(排队耗时)",
				Options: []protocol.InspectParamOption{
					{Value: "total_time", Label: "总耗时", Description: "按窗口内累计执行耗时倒序，优先定位最耗资源 SQL"},
					{Value: "avg_time", Label: "平均耗时", Description: "按单次平均耗时倒序，定位单次慢 SQL"},
					{Value: "max_time", Label: "最大单次耗时", Description: "按单次峰值耗时倒序，定位偶发长尾毛刺"},
					{Value: "executions", Label: "执行次数", Description: "按执行频次倒序，定位热点高频 SQL"},
					{Value: "errors", Label: "报错次数", Description: "仅看出现报错的 SQL，按报错次数倒序"},
					{Value: "queue_time", Label: "排队耗时", Description: "仅看出现排队的 SQL，按累计排队耗时倒序"},
				},
			},
			{
				Name:        "db_name",
				Label:       "库名/Schema 关键字（可选）",
				Type:        "string",
				Required:    false,
				Default:     "",
				Description: "按库名或 Oracle Schema 模糊筛选，留空统计全租户",
			},
			{
				Name:        "user_name",
				Label:       "数据库用户关键字（可选）",
				Type:        "string",
				Required:    false,
				Default:     "",
				Description: "按执行 SQL 的数据库用户名模糊筛选，留空统计全部用户",
			},
			{
				Name:        "top_n",
				Label:       "返回前 N 条 SQL",
				Type:        "int",
				Required:    false,
				Default:     "20",
				Min:         1,
				Max:         50,
				Description: "默认 20，最大 50",
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x SQL Audit 聚合 TOP 榜 (GV$OB_SQL_AUDIT)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "强制 1..60 分钟时间窗 + 精确 TENANT_ID + IS_INNER_SQL=0 + IS_EXECUTOR_RPC=0（排除分布式子 RPC 重复计入）；DB 侧截断 4000 字符（Oracle 租户内通道使用 DBMS_LOB.SUBSTR 与 ROWNUM）",
					SQL: `SELECT SQL_ID, MAX(DB_NAME) AS DB_NAME, MAX(USER_NAME) AS USER_NAME,
       COUNT(*) AS EXEC_CNT,
       SUM(CASE WHEN RET_CODE <> 0 THEN 1 ELSE 0 END) AS ERR_CNT,
       MIN(CASE WHEN RET_CODE <> 0 THEN RET_CODE ELSE NULL END) AS SAMPLE_ERR,
       COALESCE(SUM(ELAPSED_TIME), 0) AS TOTAL_ELAPSED_US,
       COALESCE(AVG(ELAPSED_TIME), 0) AS AVG_ELAPSED_US,
       COALESCE(MAX(ELAPSED_TIME), 0) AS MAX_ELAPSED_US,
       COALESCE(SUM(QUEUE_TIME), 0) AS TOTAL_QUEUE_US,
       SUM(CASE WHEN TABLE_SCAN <> 0 THEN 1 ELSE 0 END) AS FULL_SCAN_CNT,
       SUM(CASE WHEN PLAN_TYPE = 3 THEN 1 ELSE 0 END) AS DIST_CNT,
       MAX(LEFT(COALESCE(QUERY_SQL, ''), 4000)) AS SAMPLE_SQL
FROM oceanbase.GV$OB_SQL_AUDIT
WHERE TENANT_ID = <tenant_id> AND IS_INNER_SQL = 0 AND IS_EXECUTOR_RPC = 0
  AND SQL_ID IS NOT NULL AND SQL_ID <> ''
  AND REQUEST_TIME >= UNIX_TIMESTAMP(DATE_SUB(NOW(), INTERVAL 15 MINUTE)) * 1000000
  AND (QUERY_SQL IS NULL OR QUERY_SQL NOT LIKE '%/* obx:inspect_%')
GROUP BY SQL_ID
ORDER BY TOTAL_ELAPSED_US DESC
LIMIT 20`,
				},
				{
					Title:          "OB 3.x SQL Audit 聚合 TOP 榜 (gv$sql_audit)",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "与 OB 4.x 口径一致，仅视图名为 oceanbase.gv$sql_audit，另附一条同窗口总览聚合查询",
					SQL: `SELECT SQL_ID, MAX(DB_NAME) AS DB_NAME, MAX(USER_NAME) AS USER_NAME,
       COUNT(*) AS EXEC_CNT,
       SUM(CASE WHEN RET_CODE <> 0 THEN 1 ELSE 0 END) AS ERR_CNT,
       MIN(CASE WHEN RET_CODE <> 0 THEN RET_CODE ELSE NULL END) AS SAMPLE_ERR,
       COALESCE(SUM(ELAPSED_TIME), 0) AS TOTAL_ELAPSED_US,
       COALESCE(AVG(ELAPSED_TIME), 0) AS AVG_ELAPSED_US,
       COALESCE(MAX(ELAPSED_TIME), 0) AS MAX_ELAPSED_US,
       COALESCE(SUM(QUEUE_TIME), 0) AS TOTAL_QUEUE_US,
       SUM(CASE WHEN TABLE_SCAN <> 0 THEN 1 ELSE 0 END) AS FULL_SCAN_CNT,
       SUM(CASE WHEN PLAN_TYPE = 3 THEN 1 ELSE 0 END) AS DIST_CNT,
       MAX(LEFT(COALESCE(QUERY_SQL, ''), 4000)) AS SAMPLE_SQL
FROM oceanbase.gv$sql_audit
WHERE TENANT_ID = <tenant_id> AND IS_INNER_SQL = 0 AND IS_EXECUTOR_RPC = 0
  AND SQL_ID IS NOT NULL AND SQL_ID <> ''
  AND REQUEST_TIME >= UNIX_TIMESTAMP(DATE_SUB(NOW(), INTERVAL 15 MINUTE)) * 1000000
  AND (QUERY_SQL IS NULL OR QUERY_SQL NOT LIKE '%/* obx:inspect_%')
GROUP BY SQL_ID
ORDER BY TOTAL_ELAPSED_US DESC
LIMIT 20`,
				},
			}
		},
		Run: runTenantSlowSQL,
	}
}

type slowSQLSortSpec struct {
	key        string
	label      string
	orderBy    string
	havingCond string
}

func resolveSlowSQLSort(raw string) (slowSQLSortSpec, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		v = "total_time"
	}
	switch v {
	case "total_time":
		return slowSQLSortSpec{key: "total_time", label: "总耗时", orderBy: "TOTAL_ELAPSED_US DESC, EXEC_CNT DESC"}, nil
	case "avg_time":
		return slowSQLSortSpec{key: "avg_time", label: "平均耗时", orderBy: "AVG_ELAPSED_US DESC, TOTAL_ELAPSED_US DESC"}, nil
	case "max_time":
		return slowSQLSortSpec{key: "max_time", label: "最大单次耗时", orderBy: "MAX_ELAPSED_US DESC, TOTAL_ELAPSED_US DESC"}, nil
	case "executions":
		return slowSQLSortSpec{key: "executions", label: "执行次数", orderBy: "EXEC_CNT DESC, TOTAL_ELAPSED_US DESC"}, nil
	case "errors":
		return slowSQLSortSpec{
			key:        "errors",
			label:      "报错次数",
			orderBy:    "ERR_CNT DESC, TOTAL_ELAPSED_US DESC",
			havingCond: "HAVING SUM(CASE WHEN RET_CODE <> 0 THEN 1 ELSE 0 END) > 0",
		}, nil
	case "queue_time":
		return slowSQLSortSpec{
			key:        "queue_time",
			label:      "排队耗时",
			orderBy:    "TOTAL_QUEUE_US DESC, TOTAL_ELAPSED_US DESC",
			havingCond: "HAVING COALESCE(SUM(QUEUE_TIME), 0) > 0",
		}, nil
	default:
		return slowSQLSortSpec{}, fmt.Errorf("参数 sort_by 值 %q 非法，仅支持 total_time / avg_time / max_time / executions / errors / queue_time", raw)
	}
}

func runTenantSlowSQL(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	minutes := 15
	if raw := strings.TrimSpace(params["minutes"]); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 60 {
			return nil, fmt.Errorf("参数 minutes 必须为 1..60 之间的整数（强制短窗口防扫全量审计内存）")
		}
		minutes = v
	}
	topN := 20
	if raw := strings.TrimSpace(params["top_n"]); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 50 {
			return nil, fmt.Errorf("参数 top_n 必须为 1..50 之间的整数")
		}
		topN = v
	}
	sortSpec, err := resolveSlowSQLSort(params["sort_by"])
	if err != nil {
		return nil, err
	}
	dbFilter := strings.TrimSpace(params["db_name"])
	if dbFilter != "" {
		if err := ValidateSafeParamString("db_name", dbFilter); err != nil {
			return nil, err
		}
	}
	userFilter := strings.TrimSpace(params["user_name"])
	if userFilter != "" {
		if err := ValidateSafeParamString("user_name", userFilter); err != nil {
			return nil, err
		}
	}
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)
	ob3 := isOB3(target)
	oracle := isOracle(target)

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "tenant_slow_sql",
		ScenarioName: "慢 SQL 与高频报错 SQL TOP 榜",
		Scope:        "tenant",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		TenantName:   target.TenantName,
		OBVersion:    target.OBVersion,
		CompatMode:   target.CompatMode,
		ExecutedAt:   time.Now().UTC(),
	}

	hasSysCred := runner.HasSysCred()
	useSys := hasSysCred
	if useSys {
		if err := ensureTenantIDForSys(ctx, &target, runner); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已自动降级走租户内通道")
		}
	}
	ch := "sys"
	if !useSys {
		ch = preferredTenantChannel(runner)
		if !hasSysCred {
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内 SQL Audit 视图")
		}
	}

	viewName := sqlAuditViewName(ob3, useSys, oracle)
	whereParts := []string{
		"IS_INNER_SQL = 0",
		"IS_EXECUTOR_RPC = 0",
		"SQL_ID IS NOT NULL",
	}
	// In OceanBase Oracle mode, '' is equivalent to NULL, so SQL_ID <> '' always evaluates to UNKNOWN.
	if useSys || !oracle {
		whereParts = append(whereParts, "SQL_ID <> ''")
	}
	whereParts = append(whereParts,
		sqlAuditWindowCond(useSys, oracle, minutes),
		"(QUERY_SQL IS NULL OR QUERY_SQL NOT LIKE '%/* obx:inspect_%')",
	)
	if useSys {
		whereParts = append([]string{fmt.Sprintf("TENANT_ID = %d", target.OBTenantID)}, whereParts...)
	}
	if dbFilter != "" {
		whereParts = append(whereParts, fmt.Sprintf("UPPER(DB_NAME) LIKE UPPER('%%%s%%')", dbFilter))
	}
	if userFilter != "" {
		whereParts = append(whereParts, fmt.Sprintf("UPPER(USER_NAME) LIKE UPPER('%%%s%%')", userFilter))
	}
	whereClause := strings.Join(whereParts, " AND ")

	sampleSQLExpr := fmt.Sprintf("MAX(LEFT(COALESCE(QUERY_SQL, ''), %d)) AS SAMPLE_SQL", slowSQLMaxTextLen)
	if !useSys && oracle {
		sampleSQLExpr = fmt.Sprintf("MAX(DBMS_LOB.SUBSTR(QUERY_SQL, %d, 1)) AS SAMPLE_SQL", slowSQLMaxTextLen)
	}

	havingLine := ""
	if sortSpec.havingCond != "" {
		havingLine = "\n" + sortSpec.havingCond
	}

	var topSQL string
	if !useSys && oracle {
		topSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT SQL_ID, MAX(DB_NAME) AS DB_NAME, MAX(USER_NAME) AS USER_NAME,
         COUNT(*) AS EXEC_CNT,
         SUM(CASE WHEN RET_CODE <> 0 THEN 1 ELSE 0 END) AS ERR_CNT,
         MIN(CASE WHEN RET_CODE <> 0 THEN RET_CODE ELSE NULL END) AS SAMPLE_ERR,
         COALESCE(SUM(ELAPSED_TIME), 0) AS TOTAL_ELAPSED_US,
         COALESCE(AVG(ELAPSED_TIME), 0) AS AVG_ELAPSED_US,
         COALESCE(MAX(ELAPSED_TIME), 0) AS MAX_ELAPSED_US,
         COALESCE(SUM(QUEUE_TIME), 0) AS TOTAL_QUEUE_US,
         SUM(CASE WHEN TABLE_SCAN <> 0 THEN 1 ELSE 0 END) AS FULL_SCAN_CNT,
         SUM(CASE WHEN PLAN_TYPE = 3 THEN 1 ELSE 0 END) AS DIST_CNT,
         %s
  FROM %s
  WHERE %s
  GROUP BY SQL_ID%s
  ORDER BY %s
) WHERE ROWNUM <= %d`, sampleSQLExpr, viewName, whereClause, havingLine, sortSpec.orderBy, topN)
	} else {
		topSQL = fmt.Sprintf(`SELECT SQL_ID, MAX(DB_NAME) AS DB_NAME, MAX(USER_NAME) AS USER_NAME,
       COUNT(*) AS EXEC_CNT,
       SUM(CASE WHEN RET_CODE <> 0 THEN 1 ELSE 0 END) AS ERR_CNT,
       MIN(CASE WHEN RET_CODE <> 0 THEN RET_CODE ELSE NULL END) AS SAMPLE_ERR,
       COALESCE(SUM(ELAPSED_TIME), 0) AS TOTAL_ELAPSED_US,
       COALESCE(AVG(ELAPSED_TIME), 0) AS AVG_ELAPSED_US,
       COALESCE(MAX(ELAPSED_TIME), 0) AS MAX_ELAPSED_US,
       COALESCE(SUM(QUEUE_TIME), 0) AS TOTAL_QUEUE_US,
       SUM(CASE WHEN TABLE_SCAN <> 0 THEN 1 ELSE 0 END) AS FULL_SCAN_CNT,
       SUM(CASE WHEN PLAN_TYPE = 3 THEN 1 ELSE 0 END) AS DIST_CNT,
       %s
FROM %s
WHERE %s
GROUP BY SQL_ID%s
ORDER BY %s
LIMIT %d`, sampleSQLExpr, viewName, whereClause, havingLine, sortSpec.orderBy, topN)
	}

	topOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_slow_sql",
	}, topSQL)
	if err != nil {
		return nil, err
	}
	resp.ExecutedChannel = topOut.ExecutedChannel
	resp.ReadConsistency = topOut.ReadConsistency

	// Second serial query: window-wide aggregate totals for share & error-rate context.
	overviewSQL := fmt.Sprintf(`SELECT COUNT(*) AS TOTAL_EXEC,
       SUM(CASE WHEN RET_CODE <> 0 THEN 1 ELSE 0 END) AS TOTAL_ERR,
       COALESCE(SUM(ELAPSED_TIME), 0) AS TOTAL_ELAPSED_US,
       COALESCE(SUM(QUEUE_TIME), 0) AS TOTAL_QUEUE_US,
       COALESCE(MAX(ELAPSED_TIME), 0) AS MAX_ELAPSED_US
FROM %s
WHERE %s`, viewName, whereClause)

	overviewOK := false
	var winExecCnt, winErrCnt int64
	var winElapsedUS, winQueueUS, winMaxElapsedUS float64
	if ovOut, oerr := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: 5, Op: "inspect_tenant_slow_sql_overview",
	}, overviewSQL); oerr == nil {
		overviewOK = true
		if len(ovOut.Rows) > 0 {
			r := ovOut.Rows[0]
			winExecCnt = parseInt64Safe(cellAt(r, 0))
			winErrCnt = parseInt64Safe(cellAt(r, 1))
			winElapsedUS = parseFloat64Safe(cellAt(r, 2))
			winQueueUS = parseFloat64Safe(cellAt(r, 3))
			winMaxElapsedUS = parseFloat64Safe(cellAt(r, 4))
		}
	} else {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp.Warnings = append(resp.Warnings, "查询时间窗总览聚合失败（全局占比与窗口总计显示为 -）: "+oerr.Error())
	}

	type slowSQLRow struct {
		rank           int
		sqlID          string
		dbName         string
		userName       string
		execCnt        int64
		errCnt         int64
		sampleErr      string
		totalElapsedUS float64
		avgElapsedUS   float64
		maxElapsedUS   float64
		totalQueueUS   float64
		fullScanCnt    int64
		distCnt        int64
		sampleSQL      string
	}

	var items []slowSQLRow
	var topElapsedUS float64
	var topMaxAvgUS float64
	var topMaxSingleUS float64
	var topErrTotal int64

	for _, r := range topOut.Rows {
		rawSQL := cellAt(r, 12)
		if strings.Contains(rawSQL, "/* obx:inspect_") {
			continue
		}
		it := slowSQLRow{
			rank:           len(items) + 1,
			sqlID:          fallbackDash(cellAt(r, 0)),
			dbName:         fallbackDash(cellAt(r, 1)),
			userName:       fallbackDash(cellAt(r, 2)),
			execCnt:        parseInt64Safe(cellAt(r, 3)),
			errCnt:         parseInt64Safe(cellAt(r, 4)),
			sampleErr:      cellAt(r, 5),
			totalElapsedUS: parseFloat64Safe(cellAt(r, 6)),
			avgElapsedUS:   parseFloat64Safe(cellAt(r, 7)),
			maxElapsedUS:   parseFloat64Safe(cellAt(r, 8)),
			totalQueueUS:   parseFloat64Safe(cellAt(r, 9)),
			fullScanCnt:    parseInt64Safe(cellAt(r, 10)),
			distCnt:        parseInt64Safe(cellAt(r, 11)),
			sampleSQL:      rawSQL,
		}
		items = append(items, it)
		topElapsedUS += it.totalElapsedUS
		topErrTotal += it.errCnt
		if it.avgElapsedUS > topMaxAvgUS {
			topMaxAvgUS = it.avgElapsedUS
		}
		if it.maxElapsedUS > topMaxSingleUS {
			topMaxSingleUS = it.maxElapsedUS
		}
	}

	var tableRows [][]string
	var appendixBlocks []string
	var sqlItems []protocol.InspectSQLItem
	emptySQLCount := 0
	for _, it := range items {
		errDisp := "0"
		if it.errCnt > 0 {
			if it.sampleErr != "" && it.sampleErr != "0" {
				errDisp = fmt.Sprintf("%s(%s)", FormatCount(it.errCnt), it.sampleErr)
			} else {
				errDisp = FormatCount(it.errCnt)
			}
		}
		planFlags := fmt.Sprintf("%d/%d", it.fullScanCnt, it.distCnt)
		summarySQL := TruncateSingleLine(it.sampleSQL, slowSQLSummaryRunes)
		if summarySQL == "" {
			summarySQL = "-"
		}
		tableRows = append(tableRows, []string{
			fmt.Sprintf("#%d", it.rank),
			it.sqlID,
			fmt.Sprintf("%s/%s", it.dbName, it.userName),
			FormatCount(it.execCnt),
			errDisp,
			FormatMicros(it.totalElapsedUS),
			FormatMicros(it.avgElapsedUS),
			FormatMicros(it.maxElapsedUS),
			FormatMicros(it.totalQueueUS),
			planFlags,
			summarySQL,
		})

		rawPreserved := normalizeFullSQLText(it.sampleSQL)
		fullSQL := preserveSQLAppendixText(it.sampleSQL)
		if fullSQL == "" {
			emptySQLCount++
			fullSQL = "(SQL Audit 未记录文本)"
		}
		isTruncated := len([]rune(it.sampleSQL)) >= slowSQLMaxTextLen
		truncTag := ""
		if isTruncated {
			truncTag = " · [已达4000字符上限截断]"
		}
		header := fmt.Sprintf("#%d [%s] · 库:%s · 用户:%s · 执行:%s · 总耗:%s · 均耗:%s · 报错:%s%s",
			it.rank, it.sqlID, it.dbName, it.userName,
			FormatCount(it.execCnt), FormatMicros(it.totalElapsedUS), FormatMicros(it.avgElapsedUS), errDisp, truncTag)
		appendixBlocks = append(appendixBlocks, header+"\n"+fullSQL)

		if rawPreserved != "" {
			sqlIDVal := it.sqlID
			if sqlIDVal == "-" {
				sqlIDVal = ""
			}
			dbVal := it.dbName
			if dbVal == "-" {
				dbVal = ""
			}
			userVal := it.userName
			if userVal == "-" {
				userVal = ""
			}
			sqlItems = append(sqlItems, protocol.InspectSQLItem{
				ID:        fmt.Sprintf("#%d:%s", it.rank, it.sqlID),
				Label:     fmt.Sprintf("#%d", it.rank),
				SQLID:     sqlIDVal,
				DB:        dbVal,
				User:      userVal,
				Metrics:   fmt.Sprintf("执行:%s · 总耗:%s · 均耗:%s · 最大:%s · 报错:%s", FormatCount(it.execCnt), FormatMicros(it.totalElapsedUS), FormatMicros(it.avgElapsedUS), FormatMicros(it.maxElapsedUS), errDisp),
				Summary:   summarySQL,
				SQL:       rawPreserved,
				Truncated: isTruncated,
			})
		}
	}
	if !useSys && !ob3 && len(items) > 0 && emptySQLCount == len(items) {
		resp.Warnings = append(resp.Warnings, "非 sys 通道下未获取到 SQL 文本：OB 4.2.5 BP2+ 默认关闭普通租户 QUERY_SQL 展示（_enable_sql_audit_query_sql=False），建议配置集群 sys 凭证或为租户开启该参数")
	}

	// Health checks & summary
	effectiveMaxUS := topMaxSingleUS
	if overviewOK && winMaxElapsedUS > effectiveMaxUS {
		effectiveMaxUS = winMaxElapsedUS
	}
	slowTone := "ok"
	slowNote := fmt.Sprintf("近 %d 分钟内无显著慢 SQL", minutes)
	if len(items) > 0 {
		slowNote = fmt.Sprintf("最高均耗 %s / 最长单次 %s", FormatMicros(topMaxAvgUS), FormatMicros(effectiveMaxUS))
	}
	if topMaxAvgUS >= 5_000_000 || effectiveMaxUS >= 30_000_000 {
		slowTone = "err"
		slowNote = fmt.Sprintf("存在高延迟 SQL（最高均耗 %s / 最长单次 %s）", FormatMicros(topMaxAvgUS), FormatMicros(effectiveMaxUS))
	} else if topMaxAvgUS >= 1_000_000 || effectiveMaxUS >= 5_000_000 {
		slowTone = "warn"
		slowNote = fmt.Sprintf("存在较慢 SQL（最高均耗 %s / 最长单次 %s）", FormatMicros(topMaxAvgUS), FormatMicros(effectiveMaxUS))
	} else if !overviewOK && (sortSpec.havingCond != "" || sortSpec.key == "executions") {
		slowTone = "warn"
		slowNote = "窗口总览降级，无法确认全窗口慢 SQL 延迟"
	}

	errTone := "ok"
	errVal := "-"
	errNote := "时间窗内无 SQL 报错"
	if overviewOK {
		errRate := 0.0
		if winExecCnt > 0 {
			errRate = float64(winErrCnt) * 100.0 / float64(winExecCnt)
		}
		errVal = fmt.Sprintf("%s 次 (%.2f%%)", FormatCount(winErrCnt), errRate)
		if winErrCnt >= 100 || (winExecCnt >= 20 && errRate >= 5.0) {
			errTone = "err"
			errNote = fmt.Sprintf("高频 SQL 报错：%s", errVal)
		} else if winErrCnt > 0 {
			errTone = "warn"
			errNote = fmt.Sprintf("窗口内出现 SQL 报错：%s", errVal)
		}
	} else {
		errTone = "warn"
		if topErrTotal > 0 {
			errVal = fmt.Sprintf("Top榜 %s 次（总览降级）", FormatCount(topErrTotal))
			errNote = errVal
		} else {
			errNote = "总览统计降级，无法确认全窗口报错数"
		}
	}

	winExecDisp, winElapsedDisp, topShareDisp := "-", "-", "-"
	if overviewOK {
		winExecDisp = FormatCount(winExecCnt)
		winElapsedDisp = FormatMicros(winElapsedUS)
		if winElapsedUS > 0 {
			share := topElapsedUS * 100.0 / winElapsedUS
			if share > 100 {
				share = 100
			}
			topShareDisp = fmt.Sprintf("%.1f%%", share)
		} else if len(items) == 0 {
			topShareDisp = "0.0%"
		}
		if winQueueUS > 0 && winElapsedUS > 0 {
			qRatio := winQueueUS * 100.0 / winElapsedUS
			if qRatio >= 10 {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("窗口内 SQL 累计排队时间占总耗时 %.1f%%（%s），建议结合「租户资源负载与排队水位」排查", qRatio, FormatMicros(winQueueUS)))
			}
		}
	}

	scopeText := fmt.Sprintf("近 %d 分钟 · 按%s", minutes, sortSpec.label)
	if dbFilter != "" {
		scopeText += fmt.Sprintf(" · 库含 %q", dbFilter)
	}
	if userFilter != "" {
		scopeText += fmt.Sprintf(" · 用户含 %q", userFilter)
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "统计范围", Value: scopeText},
		{Label: "窗口总执行", Value: winExecDisp},
		{Label: "窗口总耗时", Value: winElapsedDisp},
		{Label: fmt.Sprintf("Top %d 耗时占比", len(items)), Value: topShareDisp},
		{Label: "窗口报错", Value: errVal, Tone: errTone},
	}

	resp.HealthChecks = []protocol.InspectHealthCheck{
		{Key: "tenant_slow_sql", Label: "慢 SQL 延迟", Status: slowTone, Value: FormatMicros(effectiveMaxUS), Summary: slowNote},
		{Key: "tenant_sql_errors", Label: "SQL 报错频次", Status: errTone, Value: errVal, Summary: errNote},
	}

	resp.Tables = []protocol.InspectTable{
		{
			Title:     fmt.Sprintf("SQL TOP %d 排行（按%s）", topN, sortSpec.label),
			Subtitle:  "已排除内部 SQL 与本工具自身查询；「全表/分布」列为 全表扫描次数/分布式计划次数；完整 SQL 可按需查看、复制或导出获取",
			Columns:   []string{"#", "SQL_ID", "库/用户", "执行次数", "报错(码)", "总耗时", "平均耗时", "最大耗时", "累计排队", "全表/分布", "SQL 摘要"},
			Align:     []string{"right", "left", "left", "right", "right", "right", "right", "right", "right", "right", "left"},
			Rows:      tableRows,
			TotalRows: len(tableRows),
		},
	}
	resp.SQLItems = sqlItems

	if len(sqlItems) > 0 {
		resp.Sections = append(resp.Sections, protocol.InspectTextSection{
			Title:    "Top SQL 完整文本清单",
			Subtitle: "按榜单 #序号 与 SQL_ID 对应，保留原始 SQL（DB 侧上限 4000 字符，未做字面量脱敏）",
			Body:     strings.Join(appendixBlocks, "\n\n"),
			Position: "after_tables",
		})
	} else if len(items) == 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("近 %d 分钟内未查到匹配条件的 SQL Audit 记录（若长期为空请检查租户 enable_sql_audit 参数是否开启）", minutes))
	}

	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func sqlAuditViewName(ob3, useSys, oracle bool) string {
	if ob3 {
		if !useSys && oracle {
			return "SYS.gv$sql_audit"
		}
		return "oceanbase.gv$sql_audit"
	}
	if !useSys && oracle {
		return "SYS.GV$OB_SQL_AUDIT"
	}
	return "oceanbase.GV$OB_SQL_AUDIT"
}

func sqlAuditWindowCond(useSys, oracle bool, minutes int) string {
	if !useSys && oracle {
		deltaUS := int64(minutes) * 60 * 1_000_000
		return fmt.Sprintf("REQUEST_TIME >= ROUND((CAST(SYS_EXTRACT_UTC(SYSTIMESTAMP) AS DATE) - DATE '1970-01-01') * 86400000000) - %d", deltaUS)
	}
	return fmt.Sprintf("REQUEST_TIME >= UNIX_TIMESTAMP(DATE_SUB(NOW(), INTERVAL %d MINUTE)) * 1000000", minutes)
}

func formatCPUQuota(minCPU, maxCPU float64) string {
	if minCPU <= 0 && maxCPU <= 0 {
		return "-"
	}
	f := func(v float64) string {
		s := fmt.Sprintf("%.1f", v)
		return strings.TrimSuffix(s, ".0")
	}
	if minCPU == maxCPU || minCPU <= 0 {
		return f(maxCPU) + "C"
	}
	return fmt.Sprintf("%s~%sC", f(minCPU), f(maxCPU))
}

// normalizeFullSQLText normalizes CRLF/CR line endings and trims trailing line spaces
// while keeping the original SQL tokens, blank lines, and formatting intact for viewing, copying, and .sql export.
func normalizeFullSQLText(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " \t")
	}
	return strings.Join(lines, "\n")
}

// preserveSQLAppendixText normalizes CRLF and strips blank lines (so "\n\n" cleanly separates appendix entries)
// while preserving original SQL tokens, literals, spacing, and meaningful single-line comment line breaks.
func preserveSQLAppendixText(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	rawLines := strings.Split(s, "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmedRight := strings.TrimRight(line, " \t")
		if strings.TrimSpace(trimmedRight) == "" {
			continue
		}
		out = append(out, trimmedRight)
	}
	return strings.Join(out, "\n")
}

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

// ============================================================================
// Scenario 3: cluster_health_ops (集群 · 集群核心健康与运维状态 - 三合一)
// ============================================================================

func newClusterHealthOpsScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "cluster_health_ops",
		Name:           "集群核心健康与运维状态",
		Scope:          "cluster",
		Category:       "集群健康",
		Description:    "三合一巡检：副本与日志同步异常（无主/缺副本/同步延迟/容灾任务）+ 每日合并进度 + 备份与日志归档状态（兼容 OB 3.x / 4.x）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin"},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x 日志流副本健康与同步状态 (GV$OB_LOG_STAT)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TENANT_ID, LS_ID, SVR_IP, SVR_PORT, ROLE, PAXOS_REPLICA_NUM, IN_SYNC, COALESCE(END_SCN, 0) AS END_SCN
FROM oceanbase.GV$OB_LOG_STAT
ORDER BY TENANT_ID, LS_ID`,
				},
				{
					Title:          "OB 4.x 进行中副本容灾/迁移任务 (CDB_OB_LS_REPLICA_TASKS)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TENANT_ID, LS_ID, TASK_TYPE, TASK_STATUS, PRIORITY, TARGET_REPLICA_SVR_IP, TARGET_REPLICA_SVR_PORT
FROM oceanbase.CDB_OB_LS_REPLICA_TASKS
LIMIT 200`,
				},
				{
					Title:          "OB 4.x 每日合并全局状态 (CDB_OB_MAJOR_COMPACTION)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TENANT_ID, FROZEN_SCN, FROZEN_TIME, LAST_SCN, START_TIME, LAST_FINISH_TIME, STATUS, IS_ERROR, IS_SUSPENDED, COALESCE(INFO, '') AS INFO
FROM oceanbase.CDB_OB_MAJOR_COMPACTION
ORDER BY TENANT_ID`,
				},
				{
					Title:          "OB 4.x 日志归档与备份状态 (CDB_OB_ARCHIVELOG / CDB_OB_BACKUP_JOB*)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "依次串行查询 CDB_OB_ARCHIVELOG、CDB_OB_BACKUP_JOBS 与 CDB_OB_BACKUP_JOB_HISTORY(LIMIT 100)",
					SQL: `SELECT TENANT_ID, STATUS, CHECKPOINT_SCN_DISPLAY,
       TIMESTAMPDIFF(SECOND, CHECKPOINT_SCN_DISPLAY, NOW()) AS DELAY_SEC, ROUND_ID
FROM oceanbase.CDB_OB_ARCHIVELOG
ORDER BY TENANT_ID, DEST_NO`,
				},
				{
					Title:          "OB 3.x 副本同步异常、每日合并与归档备份",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "依次串行查询 __all_virtual_clog_stat（仅拉取异常副本 LIMIT 200）、__all_virtual_rebalance_task_stat、__all_zone 合并状态行、CDB_OB_BACKUP_ARCHIVELOG、CDB_OB_BACKUP_PROGRESS 与 CDB_OB_BACKUP_SET_FILES",
					SQL: `SELECT svr_ip, svr_port, table_id, partition_idx, role, status, is_offline, is_in_sync
FROM oceanbase.__all_virtual_clog_stat
WHERE is_in_sync = 0 OR is_offline = 1 OR UPPER(status) NOT IN ('ACTIVE', 'REPLAY')
LIMIT 200`,
				},
			}
		},
		Run: runClusterHealthOps,
	}
}

func runClusterHealthOps(ctx context.Context, target TargetContext, _ map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if !runner.HasSysCred() {
		return nil, fmt.Errorf("集群级场景「集群核心健康与运维状态」依赖集群 sys 凭证，请管理员先通过 obx cluster set-sys 为集群 %s 配置 sys 只读或主账号", target.ClusterName)
	}
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)
	ob3 := isOB3(target)

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "cluster_health_ops",
		ScenarioName: "集群核心健康与运维状态",
		Scope:        "cluster",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		OBVersion:    target.OBVersion,
		ExecutedAt:   time.Now().UTC(),
	}

	// 0. Resolve tenant ID -> name/type map (also validates cluster sys connectivity early so unreachable clusters fail fast)
	tenantNames := map[int64]string{1: "sys"}
	tenantTypes := map[int64]string{1: "SYS"}
	tMetaSQL := `SELECT TENANT_ID, TENANT_NAME, TENANT_TYPE FROM oceanbase.DBA_OB_TENANTS WHERE IN_RECYCLEBIN = 'NO'`
	if ob3 {
		tMetaSQL = `SELECT tenant_id, tenant_name, 'USER' FROM oceanbase.__all_tenant WHERE in_recyclebin = 0`
	}
	tOut, terr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_health_tenants",
	}, tMetaSQL)
	if terr != nil {
		return nil, terr
	}
	resp.ExecutedChannel = tOut.ExecutedChannel
	resp.ReadConsistency = tOut.ReadConsistency
	for _, r := range tOut.Rows {
		tid := parseInt64Safe(cellAt(r, 0))
		name := cellAt(r, 1)
		ttype := strings.ToUpper(cellAt(r, 2))
		if tid == 1 {
			ttype = "SYS"
		}
		if tid > 0 && name != "" {
			tenantNames[tid] = name
			tenantTypes[tid] = ttype
		}
	}
	formatTenantLabel := func(tid int64) string {
		if n, ok := tenantNames[tid]; ok && n != "" {
			return n
		}
		if tid == 1 {
			return "sys"
		}
		return fmt.Sprintf("tenant#%d", tid)
	}

	var tables []protocol.InspectTable

	// ========================================================================
	// Block 1: Replica Health & Log Sync (+ ongoing disaster recovery tasks)
	// ========================================================================
	repCheckStatus := "ok"
	repSummaryVal := "-"
	repCheckNote := "副本与日志同步正常"
	hasReplicaHealth := true
	abnormalReplicaCount := 0
	leaderlessCount := 0
	missingReplicaCount := 0
	outOfSyncCount := 0
	laggingCount := 0
	ongoingTaskCount := 0

	if !ob3 {
		logSQL := `SELECT TENANT_ID, LS_ID, SVR_IP, SVR_PORT, ROLE, PAXOS_REPLICA_NUM, IN_SYNC, COALESCE(END_SCN, 0) AS END_SCN
FROM oceanbase.GV$OB_LOG_STAT
ORDER BY TENANT_ID, LS_ID`
		logOut, lerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_health_logstat",
		}, logSQL)
		if lerr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hasReplicaHealth = false
			repCheckStatus = "warn"
			repCheckNote = "GV$OB_LOG_STAT 查询降级"
			resp.Warnings = append(resp.Warnings, "查询日志流同步状态 (GV$OB_LOG_STAT) 失败（已降级显示为 -）: "+lerr.Error())
		} else {
			if resp.ExecutedChannel == "" {
				resp.ExecutedChannel = logOut.ExecutedChannel
				resp.ReadConsistency = logOut.ReadConsistency
			}
			type lsReplica struct {
				addr     string
				role     string
				paxosNum int64
				inSync   bool
				endSCN   int64
			}
			type lsKey struct {
				tid  int64
				lsID int64
			}
			lsMap := make(map[lsKey][]lsReplica)
			var lsOrder []lsKey
			for _, r := range logOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				lsID := parseInt64Safe(cellAt(r, 1))
				ip, port := cellAt(r, 2), cellAt(r, 3)
				addr := ip
				if port != "" {
					addr = ip + ":" + port
				}
				role := strings.ToUpper(cellAt(r, 4))
				paxosNum := parseInt64Safe(cellAt(r, 5))
				inSync := strings.EqualFold(cellAt(r, 6), "YES") || cellAt(r, 6) == "1"
				endSCN := parseInt64Safe(cellAt(r, 7))
				k := lsKey{tid: tid, lsID: lsID}
				if _, exists := lsMap[k]; !exists {
					lsOrder = append(lsOrder, k)
				}
				lsMap[k] = append(lsMap[k], lsReplica{
					addr: addr, role: role, paxosNum: paxosNum, inSync: inSync, endSCN: endSCN,
				})
			}

			// If truncated at MaxMaxRows (2000), drop the trailing (TENANT_ID, LS_ID) group whose replica rows
			// may be split across the truncation boundary to prevent false leaderless / missing-replica alerts.
			logTruncated := logOut.Truncated
			if logTruncated {
				if len(lsOrder) > 0 {
					lsOrder = lsOrder[:len(lsOrder)-1]
				}
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("GV$OB_LOG_STAT 超过单次返回上限 (%d 行) 已截断，已跳过末尾不完整日志流以防误报（尾部租户副本可能未覆盖）", MaxMaxRows))
			}

			var repAbnRows [][]string
			for _, k := range lsOrder {
				reps := lsMap[k]
				hasLeader := false
				var leaderSCN int64
				var targetPaxos int64
				for _, rp := range reps {
					if rp.paxosNum > targetPaxos {
						targetPaxos = rp.paxosNum
					}
					if rp.role == "LEADER" {
						hasLeader = true
						if rp.endSCN > leaderSCN {
							leaderSCN = rp.endSCN
						}
					}
				}
				if !hasLeader {
					leaderlessCount++
					abnormalReplicaCount++
					repAbnRows = append(repAbnRows, []string{
						formatTenantLabel(k.tid), strconv.FormatInt(k.lsID, 10), "-", "无主日志流",
						fmt.Sprintf("副本数 %d/%d", len(reps), targetPaxos), "高危：当前无 LEADER 副本",
					})
				}
				if targetPaxos > 0 && int64(len(reps)) < targetPaxos {
					missingReplicaCount++
					abnormalReplicaCount++
					repAbnRows = append(repAbnRows, []string{
						formatTenantLabel(k.tid), strconv.FormatInt(k.lsID, 10), "-", "缺失副本",
						fmt.Sprintf("副本数 %d/%d", len(reps), targetPaxos), "实际副本数低于法定 Paxos 副本数",
					})
				}
				for _, rp := range reps {
					var lagSec int64
					if hasLeader && rp.role != "LEADER" && leaderSCN > rp.endSCN && rp.endSCN > 0 {
						lagSec = (leaderSCN - rp.endSCN) / 1_000_000_000
					}
					if !rp.inSync {
						outOfSyncCount++
						abnormalReplicaCount++
						detail := "IN_SYNC=NO"
						if lagSec > 0 {
							detail += fmt.Sprintf("，日志落后 %s", FormatSeconds(float64(lagSec)))
						}
						repAbnRows = append(repAbnRows, []string{
							formatTenantLabel(k.tid), strconv.FormatInt(k.lsID, 10), rp.addr, "不同步",
							rp.role, detail,
						})
					} else if lagSec >= 10 {
						laggingCount++
						abnormalReplicaCount++
						repAbnRows = append(repAbnRows, []string{
							formatTenantLabel(k.tid), strconv.FormatInt(k.lsID, 10), rp.addr, "同步延迟",
							rp.role, fmt.Sprintf("日志落后 Leader %s", FormatSeconds(float64(lagSec))),
						})
					}
				}
			}

			// Optional ongoing disaster recovery tasks
			taskSQL := `SELECT TENANT_ID, LS_ID, TASK_TYPE, TASK_STATUS, PRIORITY, TARGET_REPLICA_SVR_IP, TARGET_REPLICA_SVR_PORT
FROM oceanbase.CDB_OB_LS_REPLICA_TASKS
LIMIT 200`
			var taskRows [][]string
			if taskOut, terr := runner.Query(ctx, QueryOptions{
				Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 200, Op: "inspect_health_tasks",
			}, taskSQL); terr == nil {
				ongoingTaskCount = len(taskOut.Rows)
				for _, r := range taskOut.Rows {
					tid := parseInt64Safe(cellAt(r, 0))
					ip, port := cellAt(r, 5), cellAt(r, 6)
					dst := ip
					if port != "" {
						dst = ip + ":" + port
					}
					taskRows = append(taskRows, []string{
						formatTenantLabel(tid), cellAt(r, 1), cellAt(r, 2), cellAt(r, 3), cellAt(r, 4), fallbackDash(dst),
					})
				}
			} else {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				resp.Warnings = append(resp.Warnings, "查询进行中副本容灾任务 (CDB_OB_LS_REPLICA_TASKS) 失败: "+terr.Error())
			}

			if abnormalReplicaCount == 0 {
				repSummaryVal = fmt.Sprintf("正常 (%d 日志流 · 0 异常)", len(lsOrder))
				if logTruncated {
					repCheckStatus = "warn"
					repSummaryVal = fmt.Sprintf("已截断 (%d+ 日志流 · 已检 0 异常)", len(lsOrder))
					repCheckNote = "GV$OB_LOG_STAT 超过上限已截断，尾部日志流未完全覆盖"
				}
				if ongoingTaskCount > 0 {
					repCheckStatus = "warn"
					repSummaryVal += fmt.Sprintf(" · %d 容灾任务", ongoingTaskCount)
					repCheckNote = fmt.Sprintf("存在 %d 个进行中的副本容灾/迁移任务", ongoingTaskCount)
				}
			} else {
				repCheckStatus = "err"
				if leaderlessCount == 0 && missingReplicaCount == 0 && outOfSyncCount == 0 {
					repCheckStatus = "warn"
				}
				repSummaryVal = fmt.Sprintf("异常 %d 项 (无主:%d 缺副本:%d 不同步:%d 延迟:%d)",
					abnormalReplicaCount, leaderlessCount, missingReplicaCount, outOfSyncCount, laggingCount)
				repCheckNote = repSummaryVal
				resp.Warnings = append(resp.Warnings, "检测到副本与日志同步异常: "+repSummaryVal)
				tables = append(tables, protocol.InspectTable{
					Title:     "副本与日志同步异常明细",
					Columns:   []string{"租户", "日志流", "节点地址", "异常类型", "状态/角色", "说明"},
					Align:     []string{"left", "right", "left", "left", "left", "left"},
					Rows:      repAbnRows,
					TotalRows: len(repAbnRows),
					Truncated: logTruncated,
				})
			}
			if len(taskRows) > 0 {
				tables = append(tables, protocol.InspectTable{
					Title:     "进行中副本容灾与迁移任务",
					Columns:   []string{"租户", "日志流", "任务类型", "状态", "优先级", "目标节点"},
					Align:     []string{"left", "right", "left", "left", "left", "left"},
					Rows:      taskRows,
					TotalRows: len(taskRows),
				})
			}
		}
	} else {
		// OB 3.x: filter ONLY abnormal partitions in SQL to avoid full scan of healthy partitions
		clogSQL := `SELECT svr_ip, svr_port, table_id, partition_idx, role, status, is_offline, is_in_sync
FROM oceanbase.__all_virtual_clog_stat
WHERE is_in_sync = 0 OR is_offline = 1 OR UPPER(status) NOT IN ('ACTIVE', 'REPLAY')
LIMIT 200`
		clogOut, cerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 200, Op: "inspect_health_clog3",
		}, clogSQL)
		if cerr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hasReplicaHealth = false
			repCheckStatus = "warn"
			repCheckNote = "__all_virtual_clog_stat 查询降级"
			resp.Warnings = append(resp.Warnings, "查询 OB 3.x 分区日志同步状态 (__all_virtual_clog_stat) 失败（已降级显示为 -）: "+cerr.Error())
		} else {
			if resp.ExecutedChannel == "" {
				resp.ExecutedChannel = clogOut.ExecutedChannel
				resp.ReadConsistency = clogOut.ReadConsistency
			}
			var repAbnRows [][]string
			for _, r := range clogOut.Rows {
				ip, port := cellAt(r, 0), cellAt(r, 1)
				addr := ip
				if port != "" {
					addr = ip + ":" + port
				}
				offline := cellAt(r, 6) == "1"
				inSync := cellAt(r, 7) == "1"
				st := cellAt(r, 5)
				abnType := "状态异常"
				if offline {
					abnType = "副本下线"
					missingReplicaCount++
				} else if !inSync {
					abnType = "不同步"
					outOfSyncCount++
				}
				abnormalReplicaCount++
				repAbnRows = append(repAbnRows, []string{
					addr, cellAt(r, 2), cellAt(r, 3), abnType, cellAt(r, 4), fmt.Sprintf("status=%s, in_sync=%s, offline=%s", st, cellAt(r, 7), cellAt(r, 6)),
				})
			}

			rebalSQL := `SELECT tenant_id, table_id, partition_id, task_type, destination, is_scheduled, waiting_time, executing_time
FROM oceanbase.__all_virtual_rebalance_task_stat
LIMIT 200`
			var taskRows [][]string
			if rebalOut, rerr := runner.Query(ctx, QueryOptions{
				Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 200, Op: "inspect_health_rebal3",
			}, rebalSQL); rerr == nil {
				ongoingTaskCount = len(rebalOut.Rows)
				for _, r := range rebalOut.Rows {
					tid := parseInt64Safe(cellAt(r, 0))
					taskRows = append(taskRows, []string{
						formatTenantLabel(tid), cellAt(r, 1) + "/" + cellAt(r, 2), cellAt(r, 3), cellAt(r, 5), fallbackDash(cellAt(r, 4)),
						fmt.Sprintf("等待:%ss / 执行:%ss", cellAt(r, 6), cellAt(r, 7)),
					})
				}
			} else {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				resp.Warnings = append(resp.Warnings, "查询 OB 3.x 负载均衡任务 (__all_virtual_rebalance_task_stat) 失败: "+rerr.Error())
			}

			if abnormalReplicaCount == 0 {
				repSummaryVal = "正常 (0 异常分区)"
				if ongoingTaskCount > 0 {
					repCheckStatus = "warn"
					repSummaryVal += fmt.Sprintf(" · %d 迁移任务", ongoingTaskCount)
					repCheckNote = fmt.Sprintf("存在 %d 个进行中负载均衡/迁移任务", ongoingTaskCount)
				}
			} else {
				repCheckStatus = "err"
				repSummaryVal = fmt.Sprintf("异常分区 %d 个 (下线:%d 不同步:%d)", abnormalReplicaCount, missingReplicaCount, outOfSyncCount)
				repCheckNote = repSummaryVal
				resp.Warnings = append(resp.Warnings, "检测到 OB 3.x 分区同步异常: "+repSummaryVal)
				tables = append(tables, protocol.InspectTable{
					Title:     "分区日志同步异常明细",
					Columns:   []string{"节点地址", "表 ID", "分区号", "异常类型", "角色", "详情"},
					Align:     []string{"left", "right", "right", "left", "left", "left"},
					Rows:      repAbnRows,
					TotalRows: len(repAbnRows),
					Truncated: clogOut.Truncated,
				})
			}
			if len(taskRows) > 0 {
				tables = append(tables, protocol.InspectTable{
					Title:     "进行中负载均衡与迁移任务",
					Columns:   []string{"租户", "表/分区", "任务类型", "已调度", "目标节点", "耗时"},
					Align:     []string{"left", "right", "left", "left", "left", "right"},
					Rows:      taskRows,
					TotalRows: len(taskRows),
				})
			}
		}
	}

	// ========================================================================
	// Block 2: Major Compaction Progress & Errors
	// ========================================================================
	compStatus := "ok"
	compSummaryVal := "-"
	compCheckNote := "每日合并状态正常"
	if !ob3 {
		compSQL := `SELECT TENANT_ID, FROZEN_SCN, FROZEN_TIME, LAST_SCN, START_TIME, LAST_FINISH_TIME, STATUS, IS_ERROR, IS_SUSPENDED, COALESCE(INFO, '') AS INFO
FROM oceanbase.CDB_OB_MAJOR_COMPACTION
ORDER BY TENANT_ID`
		compOut, cerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_health_compaction",
		}, compSQL)
		if cerr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			compStatus = "warn"
			compCheckNote = "CDB_OB_MAJOR_COMPACTION 查询降级"
			resp.Warnings = append(resp.Warnings, "查询每日合并状态 (CDB_OB_MAJOR_COMPACTION) 失败（已降级显示为 -）: "+cerr.Error())
		} else {
			if resp.ExecutedChannel == "" {
				resp.ExecutedChannel = compOut.ExecutedChannel
				resp.ReadConsistency = compOut.ReadConsistency
			}
			type compRow struct {
				rank      int
				tenant    string
				status    string
				isErr     bool
				isSusp    bool
				frozenStr string
				startStr  string
				finishStr string
				info      string
			}
			var list []compRow
			errCnt, suspCnt, mergingCnt, idleCnt := 0, 0, 0, 0
			for _, r := range compOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				st := strings.ToUpper(cellAt(r, 6))
				isErr := strings.EqualFold(cellAt(r, 7), "YES")
				isSusp := strings.EqualFold(cellAt(r, 8), "YES")
				// Skip healthy IDLE META tenants to avoid doubling table noise, while never hiding abnormal META tenants.
				if tenantTypes[tid] == "META" && !isErr && !isSusp && st == "IDLE" {
					continue
				}
				tLabel := formatTenantLabel(tid)
				if tenantTypes[tid] == "META" {
					tLabel = fmt.Sprintf("META#%d", tid)
				}
				rank := 3
				if isErr {
					rank = 0
					errCnt++
				} else if isSusp {
					rank = 1
					suspCnt++
				} else if st != "IDLE" && st != "" {
					rank = 2
					mergingCnt++
				} else {
					idleCnt++
				}
				list = append(list, compRow{
					rank:      rank,
					tenant:    tLabel,
					status:    fallbackDash(st),
					isErr:     isErr,
					isSusp:    isSusp,
					frozenStr: fallbackDash(trimOBTimestamp(cellAt(r, 2))),
					startStr:  fallbackDash(trimOBTimestamp(cellAt(r, 4))),
					finishStr: fallbackDash(trimOBTimestamp(cellAt(r, 5))),
					info:      fallbackDash(cellAt(r, 9)),
				})
			}
			sort.Slice(list, func(i, j int) bool {
				if list[i].rank != list[j].rank {
					return list[i].rank < list[j].rank
				}
				return list[i].tenant < list[j].tenant
			})
			compRows := make([][]string, 0, len(list))
			for _, it := range list {
				errFlag := "NO"
				if it.isErr {
					errFlag = "YES"
				}
				suspFlag := "NO"
				if it.isSusp {
					suspFlag = "YES"
				}
				compRows = append(compRows, []string{
					it.tenant, it.status, errFlag, suspFlag, it.frozenStr, it.startStr, it.finishStr, it.info,
				})
			}
			if errCnt > 0 {
				compStatus = "err"
				compSummaryVal = fmt.Sprintf("报错 %d / 暂停 %d / 合并中 %d / 空闲 %d", errCnt, suspCnt, mergingCnt, idleCnt)
				compCheckNote = fmt.Sprintf("%d 个租户合并报错", errCnt)
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个租户每日合并报错（IS_ERROR=YES），请优先排查合并异常原因", errCnt))
			} else if suspCnt > 0 {
				compStatus = "warn"
				compSummaryVal = fmt.Sprintf("暂停 %d / 合并中 %d / 空闲 %d", suspCnt, mergingCnt, idleCnt)
				compCheckNote = fmt.Sprintf("%d 个租户合并处于暂停态", suspCnt)
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个租户每日合并处于暂停状态（IS_SUSPENDED=YES）", suspCnt))
			} else if mergingCnt > 0 {
				compStatus = "ok"
				compSummaryVal = fmt.Sprintf("合并中 %d / 空闲 %d", mergingCnt, idleCnt)
				compCheckNote = fmt.Sprintf("%d 个租户正在执行每日合并", mergingCnt)
			} else {
				compStatus = "ok"
				compSummaryVal = fmt.Sprintf("全部空闲 (%d 租户)", idleCnt)
			}
			tables = append(tables, protocol.InspectTable{
				Title:     "每日合并状态",
				Subtitle:  "异常报错与暂停租户置顶，其余按合并中/空闲排序",
				Columns:   []string{"租户", "合并状态", "报错", "暂停", "最近冻结时间", "开始时间", "完成时间", "附加信息"},
				Align:     []string{"left", "left", "left", "left", "left", "left", "left", "left"},
				Rows:      compRows,
				TotalRows: len(compRows),
			})
		}
	} else {
		// OB 3.x: __all_zone merge rows
		mergeSQL := `SELECT zone, name, value, info
FROM oceanbase.__all_zone
WHERE name IN ('merge_status', 'frozen_version', 'last_merged_version', 'is_merge_error', 'merge_start_time', 'last_merged_time')`
		mOut, merr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_health_merge3",
		}, mergeSQL)
		if merr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			compStatus = "warn"
			compCheckNote = "__all_zone 合并状态查询降级"
			resp.Warnings = append(resp.Warnings, "查询 OB 3.x 合并状态 (__all_zone) 失败（已降级显示为 -）: "+merr.Error())
		} else {
			if resp.ExecutedChannel == "" {
				resp.ExecutedChannel = mOut.ExecutedChannel
				resp.ReadConsistency = mOut.ReadConsistency
			}
			type zoneMerge struct {
				zone       string
				status     string
				frozenVer  string
				lastMerged string
				isErr      bool
				startTime  string
				finishTime string
			}
			zmMap := make(map[string]*zoneMerge)
			getZM := func(z string) *zoneMerge {
				if z == "" {
					z = "(集群全局)"
				}
				zm := zmMap[z]
				if zm == nil {
					zm = &zoneMerge{zone: z}
					zmMap[z] = zm
				}
				return zm
			}
			for _, r := range mOut.Rows {
				z, name, val, info := cellAt(r, 0), strings.ToLower(cellAt(r, 1)), cellAt(r, 2), cellAt(r, 3)
				zm := getZM(z)
				switch name {
				case "merge_status":
					zm.status = strings.ToUpper(fallbackDash(info))
				case "frozen_version":
					zm.frozenVer = val
				case "last_merged_version":
					zm.lastMerged = val
				case "is_merge_error":
					zm.isErr = val == "1" || strings.EqualFold(info, "YES")
				case "merge_start_time":
					if val != "" && val != "0" {
						if ts, ok := parseOBTimestamp(val); ok {
							zm.startTime = ts.Format("2006-01-02 15:04:05")
						} else {
							zm.startTime = val
						}
					}
				case "last_merged_time":
					if val != "" && val != "0" {
						if ts, ok := parseOBTimestamp(val); ok {
							zm.finishTime = ts.Format("2006-01-02 15:04:05")
						} else {
							zm.finishTime = val
						}
					}
				}
			}
			var zList []*zoneMerge
			errCnt, mergingCnt := 0, 0
			for _, zm := range zmMap {
				zList = append(zList, zm)
				if zm.isErr {
					errCnt++
				} else if zm.status != "" && zm.status != "-" && zm.status != "IDLE" {
					mergingCnt++
				}
			}
			sort.Slice(zList, func(i, j int) bool {
				if zList[i].isErr != zList[j].isErr {
					return zList[i].isErr
				}
				return zList[i].zone < zList[j].zone
			})
			var compRows [][]string
			for _, zm := range zList {
				errFlag := "NO"
				if zm.isErr {
					errFlag = "YES"
				}
				compRows = append(compRows, []string{
					zm.zone, fallbackDash(zm.status), errFlag, fallbackDash(zm.frozenVer), fallbackDash(zm.lastMerged),
					fallbackDash(zm.startTime), fallbackDash(zm.finishTime),
				})
			}
			if errCnt > 0 {
				compStatus = "err"
				compSummaryVal = fmt.Sprintf("合并报错 (%d 项)", errCnt)
				compCheckNote = compSummaryVal
				resp.Warnings = append(resp.Warnings, "检测到 OB 3.x 每日合并报错（is_merge_error=1）")
			} else if mergingCnt > 0 {
				compSummaryVal = fmt.Sprintf("合并中 (%d 可用区)", mergingCnt)
				compCheckNote = compSummaryVal
			} else {
				compSummaryVal = "全部空闲"
			}
			tables = append(tables, protocol.InspectTable{
				Title:     "每日合并状态 (OB 3.x)",
				Columns:   []string{"范围/可用区", "合并状态", "报错", "冻结版本", "已合并版本", "开始时间", "完成时间"},
				Align:     []string{"left", "left", "left", "right", "right", "left", "left"},
				Rows:      compRows,
				TotalRows: len(compRows),
			})
		}
	}

	// ========================================================================
	// Block 3: Log Archive & Data Backup Status
	// ========================================================================
	archStatus := "ok"
	archCheckVal := "未启用"
	archCheckNote := "集群未开启日志归档"
	bkpStatus := "ok"
	bkpCheckVal := "无记录"
	bkpCheckNote := "暂无数据备份任务记录"

	type backupTenantRow struct {
		rank          int
		tenant        string
		archiveStatus string
		archiveDelay  string
		archiveCkpt   string
		backupType    string
		backupStatus  string
		backupTime    string
		backupNote    string
	}
	bkpMap := make(map[int64]*backupTenantRow)
	getBkpRow := func(tid int64) *backupTenantRow {
		br := bkpMap[tid]
		if br == nil {
			br = &backupTenantRow{
				rank:          2,
				tenant:        formatTenantLabel(tid),
				archiveStatus: "-",
				archiveDelay:  "-",
				archiveCkpt:   "-",
				backupType:    "-",
				backupStatus:  "-",
				backupTime:    "-",
				backupNote:    "-",
			}
			bkpMap[tid] = br
		}
		return br
	}

	archActiveCnt, archStoppedCnt, archErrCnt, archWarnCnt := 0, 0, 0, 0
	bkpTotalCnt, bkpRunningCnt, bkpFailCnt := 0, 0, 0
	hasArchiveView, hasBackupView := true, true

	if !ob3 {
		archSQL := `SELECT TENANT_ID, STATUS, CHECKPOINT_SCN_DISPLAY,
       TIMESTAMPDIFF(SECOND, CHECKPOINT_SCN_DISPLAY, NOW()) AS DELAY_SEC, ROUND_ID
FROM oceanbase.CDB_OB_ARCHIVELOG
ORDER BY TENANT_ID, DEST_NO`
		if aOut, aerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_health_archivelog",
		}, archSQL); aerr == nil {
			for _, r := range aOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				st := strings.ToUpper(cellAt(r, 1))
				ckpt := trimOBTimestamp(cellAt(r, 2))
				delaySec := parseInt64Safe(cellAt(r, 3))
				br := getBkpRow(tid)
				br.archiveStatus = fallbackDash(st)
				br.archiveCkpt = fallbackDash(ckpt)
				if delaySec < 0 {
					delaySec = 0
				}
				if ckpt != "" {
					br.archiveDelay = FormatSeconds(float64(delaySec))
				}
				if st == "STOP" {
					archStoppedCnt++
					continue
				}
				archActiveCnt++
				switch st {
				case "INTERRUPTED":
					archErrCnt++
					br.rank = 0
				case "SUSPEND", "SUSPENDING", "STOPPING":
					archWarnCnt++
					if br.rank > 1 {
						br.rank = 1
					}
				case "DOING":
					if ckpt != "" {
						if delaySec >= 1800 {
							archErrCnt++
							br.rank = 0
						} else if delaySec >= 300 {
							archWarnCnt++
							if br.rank > 1 {
								br.rank = 1
							}
						}
					}
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hasArchiveView = false
			archStatus = "warn"
			archCheckVal = "-"
			archCheckNote = "CDB_OB_ARCHIVELOG 查询降级"
			resp.Warnings = append(resp.Warnings, "查询日志归档状态 (CDB_OB_ARCHIVELOG) 失败（已降级显示为 -）: "+aerr.Error())
		}

		// Active backup jobs
		activeBkpSeen := make(map[int64]bool)
		bkpActiveSQL := `SELECT TENANT_ID, JOB_ID, BACKUP_TYPE, STATUS, START_TIMESTAMP
FROM oceanbase.CDB_OB_BACKUP_JOBS
ORDER BY START_TIMESTAMP DESC
LIMIT 50`
		if baOut, baErr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 50, Op: "inspect_health_bkp_jobs",
		}, bkpActiveSQL); baErr == nil {
			for _, r := range baOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				if activeBkpSeen[tid] {
					continue
				}
				activeBkpSeen[tid] = true
				br := getBkpRow(tid)
				br.backupType = fallbackDash(cellAt(r, 2))
				br.backupStatus = strings.ToUpper(fallbackDash(cellAt(r, 3)))
				br.backupTime = fallbackDash(trimOBTimestamp(cellAt(r, 4)))
				br.backupNote = "备份进行中 (JOB#" + cellAt(r, 1) + ")"
				bkpTotalCnt++
				bkpRunningCnt++
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hasBackupView = false
			resp.Warnings = append(resp.Warnings, "查询进行中备份任务 (CDB_OB_BACKUP_JOBS) 失败: "+baErr.Error())
		}

		// Recent backup job history (latest per tenant)
		bkpHistSQL := `SELECT TENANT_ID, JOB_ID, BACKUP_TYPE, STATUS, START_TIMESTAMP, END_TIMESTAMP, RESULT, COALESCE(COMMENT, '') AS COMMENT
FROM oceanbase.CDB_OB_BACKUP_JOB_HISTORY
ORDER BY START_TIMESTAMP DESC
LIMIT 100`
		if bhOut, bhErr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 100, Op: "inspect_health_bkp_hist",
		}, bkpHistSQL); bhErr == nil {
			histSeen := make(map[int64]bool)
			for _, r := range bhOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				if activeBkpSeen[tid] || histSeen[tid] {
					continue
				}
				histSeen[tid] = true
				br := getBkpRow(tid)
				st := strings.ToUpper(cellAt(r, 3))
				resCode := parseInt64Safe(cellAt(r, 6))
				comment := strings.TrimSpace(cellAt(r, 7))
				endT := trimOBTimestamp(cellAt(r, 5))
				if endT == "" {
					endT = trimOBTimestamp(cellAt(r, 4))
				}
				br.backupType = fallbackDash(cellAt(r, 2))
				br.backupStatus = fallbackDash(st)
				br.backupTime = fallbackDash(endT)
				if st == "FAILED" || resCode != 0 {
					bkpFailCnt++
					br.rank = 0
					if comment != "" {
						br.backupNote = truncateCells(comment, 48)
					} else {
						br.backupNote = fmt.Sprintf("错误码 %d", resCode)
					}
				} else if comment != "" {
					br.backupNote = truncateCells(comment, 48)
				}
				bkpTotalCnt++
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if hasBackupView {
				hasBackupView = false
				resp.Warnings = append(resp.Warnings, "查询历史备份任务 (CDB_OB_BACKUP_JOB_HISTORY) 失败: "+bhErr.Error())
			}
		}
	} else {
		// OB 3.x archivelog + backup
		archSQL := `SELECT TENANT_ID, STATUS, MAX_NEXT_TIME, LOG_ARCHIVE_ROUND FROM oceanbase.CDB_OB_BACKUP_ARCHIVELOG`
		if aOut, aerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_health_archivelog3",
		}, archSQL); aerr == nil {
			for _, r := range aOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				st := strings.ToUpper(cellAt(r, 1))
				maxNext := trimOBTimestamp(cellAt(r, 2))
				br := getBkpRow(tid)
				br.archiveStatus = fallbackDash(st)
				br.archiveCkpt = fallbackDash(maxNext)
				if st == "STOP" {
					archStoppedCnt++
					continue
				}
				archActiveCnt++
				if st == "INTERRUPTED" {
					archErrCnt++
					br.rank = 0
				} else if st == "STOPPING" {
					archWarnCnt++
					if br.rank > 1 {
						br.rank = 1
					}
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hasArchiveView = false
			archStatus = "warn"
			archCheckVal = "-"
			archCheckNote = "CDB_OB_BACKUP_ARCHIVELOG 查询降级"
			resp.Warnings = append(resp.Warnings, "查询 OB 3.x 日志归档状态 (CDB_OB_BACKUP_ARCHIVELOG) 失败: "+aerr.Error())
		}

		activeSeen := make(map[int64]bool)
		if baOut, baErr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 50, Op: "inspect_health_bkp_prog3",
		}, `SELECT TENANT_ID, BS_KEY, BACKUP_TYPE, STATUS, START_TIME FROM oceanbase.CDB_OB_BACKUP_PROGRESS LIMIT 50`); baErr == nil {
			for _, r := range baOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				if activeSeen[tid] {
					continue
				}
				activeSeen[tid] = true
				br := getBkpRow(tid)
				br.backupType = formatOB3BackupType(cellAt(r, 2))
				br.backupStatus = strings.ToUpper(fallbackDash(cellAt(r, 3)))
				br.backupTime = fallbackDash(trimOBTimestamp(cellAt(r, 4)))
				br.backupNote = "备份进行中 (BS#" + cellAt(r, 1) + ")"
				bkpTotalCnt++
				bkpRunningCnt++
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hasBackupView = false
			resp.Warnings = append(resp.Warnings, "查询 OB 3.x 进行中备份任务 (CDB_OB_BACKUP_PROGRESS) 失败: "+baErr.Error())
		}
		if bhOut, bhErr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 100, Op: "inspect_health_bkp_set3",
		}, `SELECT TENANT_ID, BS_KEY, BACKUP_TYPE, STATUS, START_TIME, COMPLETION_TIME FROM oceanbase.CDB_OB_BACKUP_SET_FILES ORDER BY START_TIME DESC LIMIT 100`); bhErr == nil {
			histSeen := make(map[int64]bool)
			for _, r := range bhOut.Rows {
				tid := parseInt64Safe(cellAt(r, 0))
				if activeSeen[tid] || histSeen[tid] {
					continue
				}
				histSeen[tid] = true
				br := getBkpRow(tid)
				st := strings.ToUpper(cellAt(r, 3))
				br.backupType = formatOB3BackupType(cellAt(r, 2))
				br.backupStatus = fallbackDash(st)
				endT := trimOBTimestamp(cellAt(r, 5))
				if endT == "" {
					endT = trimOBTimestamp(cellAt(r, 4))
				}
				br.backupTime = fallbackDash(endT)
				if st == "FAILED" {
					bkpFailCnt++
					br.rank = 0
					br.backupNote = "最近备份失败 (BS#" + cellAt(r, 1) + ")"
				}
				bkpTotalCnt++
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hasBackupView = false
			resp.Warnings = append(resp.Warnings, "查询 OB 3.x 历史备份集 (CDB_OB_BACKUP_SET_FILES) 失败: "+bhErr.Error())
		}
	}

	if hasArchiveView && (archActiveCnt > 0 || archStoppedCnt > 0) {
		if archErrCnt > 0 {
			archStatus = "err"
			archCheckVal = fmt.Sprintf("异常 %d / 活跃 %d", archErrCnt, archActiveCnt)
			archCheckNote = fmt.Sprintf("%d 个租户日志归档中断或严重延迟", archErrCnt)
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个租户日志归档异常（中断或延迟 ≥30 分钟），需及时处理防日志盘写满", archErrCnt))
		} else if archWarnCnt > 0 {
			archStatus = "warn"
			archCheckVal = fmt.Sprintf("关注 %d / 活跃 %d", archWarnCnt, archActiveCnt)
			archCheckNote = fmt.Sprintf("%d 个租户日志归档暂停或延迟 ≥5 分钟", archWarnCnt)
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个租户日志归档暂停或存在延迟（≥5 分钟）", archWarnCnt))
		} else if archActiveCnt > 0 {
			archStatus = "ok"
			archCheckVal = fmt.Sprintf("正常 (%d 租户)", archActiveCnt)
			archCheckNote = "已启用日志归档状态正常"
		} else {
			archStatus = "ok"
			archCheckVal = fmt.Sprintf("已停止 (%d 租户)", archStoppedCnt)
			archCheckNote = "日志归档均处于停止状态"
		}
	}
	if !hasBackupView && bkpTotalCnt == 0 {
		bkpStatus = "warn"
		bkpCheckVal = "-"
		bkpCheckNote = "备份任务视图查询降级"
	} else if bkpTotalCnt > 0 {
		if bkpFailCnt > 0 {
			bkpStatus = "err"
			bkpCheckVal = fmt.Sprintf("失败 %d / 共 %d", bkpFailCnt, bkpTotalCnt)
			bkpCheckNote = fmt.Sprintf("%d 个租户最近一次备份失败", bkpFailCnt)
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("检测到 %d 个租户最近一次数据备份失败，请检查备份介质与日志", bkpFailCnt))
		} else if bkpRunningCnt > 0 {
			bkpStatus = "ok"
			bkpCheckVal = fmt.Sprintf("进行中 %d / 共 %d", bkpRunningCnt, bkpTotalCnt)
			bkpCheckNote = fmt.Sprintf("%d 个租户正在备份", bkpRunningCnt)
		} else {
			bkpStatus = "ok"
			bkpCheckVal = fmt.Sprintf("正常 (%d 租户)", bkpTotalCnt)
			bkpCheckNote = "最近数据备份均成功"
		}
	}

	if len(bkpMap) > 0 {
		var bList []*backupTenantRow
		for _, br := range bkpMap {
			bList = append(bList, br)
		}
		sort.Slice(bList, func(i, j int) bool {
			if bList[i].rank != bList[j].rank {
				return bList[i].rank < bList[j].rank
			}
			return bList[i].tenant < bList[j].tenant
		})
		bkpRows := make([][]string, 0, len(bList))
		for _, br := range bList {
			bkpRows = append(bkpRows, []string{
				br.tenant, br.archiveStatus, br.archiveDelay, br.archiveCkpt,
				br.backupType, br.backupStatus, br.backupTime, br.backupNote,
			})
		}
		tables = append(tables, protocol.InspectTable{
			Title:     "日志归档与最近备份状态",
			Subtitle:  "异常与失败租户置顶；未开启归档或无备份记录的租户不占行",
			Columns:   []string{"租户", "归档状态", "归档延迟", "归档位点", "备份类型", "最近备份状态", "备份时间", "说明"},
			Align:     []string{"left", "left", "right", "left", "left", "left", "left", "left"},
			Rows:      bkpRows,
			TotalRows: len(bkpRows),
		})
	}

	// Summary & structured HealthChecks
	bkpSummaryVal := archCheckVal + " / 备份: " + bkpCheckVal
	bkpTone := "ok"
	if archStatus == "err" || bkpStatus == "err" {
		bkpTone = "err"
	} else if archStatus == "warn" || bkpStatus == "warn" {
		bkpTone = "warn"
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "副本与同步", Value: repSummaryVal, Tone: repCheckStatus},
		{Label: "每日合并", Value: compSummaryVal, Tone: compStatus},
		{Label: "归档与备份", Value: bkpSummaryVal, Tone: bkpTone},
	}
	if !hasReplicaHealth {
		resp.Summary[0].Value = "-"
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{Key: "cluster_replica_sync", Label: "副本与日志同步", Status: repCheckStatus, Value: resp.Summary[0].Value, Summary: repCheckNote},
		{Key: "cluster_major_compaction", Label: "每日合并状态", Status: compStatus, Value: compSummaryVal, Summary: compCheckNote},
		{Key: "cluster_archivelog", Label: "日志归档状态", Status: archStatus, Value: archCheckVal, Summary: archCheckNote},
		{Key: "cluster_backup", Label: "数据备份状态", Status: bkpStatus, Value: bkpCheckVal, Summary: bkpCheckNote},
	}
	resp.Tables = tables
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func trimOBTimestamp(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "NULL") || strings.HasPrefix(s, "1970-01-01") {
		return ""
	}
	if dot := strings.IndexByte(s, '.'); dot > 0 {
		return s[:dot]
	}
	return s
}

func formatOB3BackupType(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "D", "FULL":
		return "FULL"
	case "I", "INC":
		return "INC"
	default:
		return fallbackDash(raw)
	}
}

// ============================================================================
// Scenario 4: cluster_recent_events (集群 · 集群近期关键事件时间线)
// ============================================================================

func newClusterRecentEventsScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "cluster_recent_events",
		Name:           "集群近期关键事件时间线",
		Scope:          "cluster",
		Category:       "集群健康",
		Description:    "按时间窗拉取并降噪聚合 Root Service 与节点关键事件（故障探测切主、节点上下线、容灾迁移、配置变更等，兼容 OB 3.x / 4.x）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "hours",
				Label:       "回溯时间窗（小时）",
				Type:        "int",
				Required:    false,
				Default:     "24",
				Min:         1,
				Max:         72,
				Description: "默认 24 小时，上限 72 小时（强制时间窗与倒序限流，避免扫描 7 天全表）",
				AllowCustom: true,
				Options: []protocol.InspectParamOption{
					{Value: "1", Label: "近 1 小时", Description: "聚焦刚发生的故障/切主事件"},
					{Value: "6", Label: "近 6 小时", Description: "排查半天内集群异常与变更"},
					{Value: "24", Label: "近 24 小时", Description: "默认窗口，覆盖完整一日变更"},
					{Value: "72", Label: "近 72 小时", Description: "最大安全窗口上限（3 天）"},
				},
			},
			{
				Name:        "only_critical",
				Label:       "事件筛选级别",
				Type:        "string",
				Required:    false,
				Default:     "all",
				Description: "all=高危与关键变更（已排除噪声）；critical=仅展示高危异常事件",
				Options: []protocol.InspectParamOption{
					{Value: "all", Label: "全部关键事件", Description: "高危异常 + 关键运维变更（已自动降噪）"},
					{Value: "critical", Label: "仅高危异常", Description: "只看切主、离线、磁盘/日志告警及失败事件"},
				},
			},
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.x Root Service 近期事件 (DBA_OB_ROOTSERVICE_EVENT_HISTORY)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TIMESTAMP, MODULE, EVENT, NAME1, VALUE1, NAME2, VALUE2, NAME3, VALUE3, COALESCE(EXTRA_INFO, '') AS EXTRA_INFO, RS_SVR_IP, RS_SVR_PORT
FROM oceanbase.DBA_OB_ROOTSERVICE_EVENT_HISTORY
WHERE TIMESTAMP >= NOW() - INTERVAL 24 HOUR
ORDER BY TIMESTAMP DESC
LIMIT 200`,
				},
				{
					Title:          "OB 4.x OBServer 近期事件 (DBA_OB_SERVER_EVENT_HISTORY)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					SQL: `SELECT TIMESTAMP, SVR_IP, SVR_PORT, MODULE, EVENT, NAME1, VALUE1, NAME2, VALUE2, NAME3, VALUE3, COALESCE(EXTRA_INFO, '') AS EXTRA_INFO
FROM oceanbase.DBA_OB_SERVER_EVENT_HISTORY
WHERE TIMESTAMP >= NOW() - INTERVAL 24 HOUR
ORDER BY TIMESTAMP DESC
LIMIT 200`,
				},
				{
					Title:          "OB 3.x RootService / OBServer / 选举事件历史",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "依次串行查询 __all_rootservice_event_history、__all_server_event_history 与可选 __all_virtual_election_event_history（按 gmt_create 限窗倒序 LIMIT 200）",
					SQL: `SELECT gmt_create, module, event, name1, value1, name2, value2, name3, value3, COALESCE(extra_info, '') AS extra_info, rs_svr_ip, rs_svr_port
FROM oceanbase.__all_rootservice_event_history
WHERE gmt_create >= NOW() - INTERVAL 24 HOUR
ORDER BY gmt_create DESC
LIMIT 200`,
				},
			}
		},
		Run: runClusterRecentEvents,
	}
}

type clusterEventEntry struct {
	timestamp string
	severity  string // 高危 | 变更 | 常规
	sevRank   int    // 0=高危, 1=变更, 2=常规
	source    string // RS | OBServer | 集群升级 | 选举
	node      string
	module    string
	event     string
	detail    string
}

func foldEventKVDetail(pairs [][2]string, extra string) string {
	var parts []string
	for _, kv := range pairs {
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if k == "" && v == "" {
			continue
		}
		if k != "" && v != "" {
			parts = append(parts, k+"="+v)
		} else if v != "" {
			parts = append(parts, v)
		}
	}
	if ex := strings.TrimSpace(extra); ex != "" {
		parts = append(parts, ex)
	}
	if len(parts) == 0 {
		return "-"
	}
	joined := strings.Join(strings.Fields(strings.Join(parts, ", ")), " ")
	return truncateCells(joined, 96)
}

func isClusterEventNoise(module, event, detail string) bool {
	m := strings.ToLower(strings.TrimSpace(module))
	e := strings.ToLower(strings.TrimSpace(event))
	d := strings.ToLower(detail)
	// Never suppress anything that indicates an error/failure/non-zero ret.
	if hasNonZeroRetOrError(e, d) {
		return false
	}
	noiseTokens := []string{"heartbeat", "refresh_schema", "schema_refresh", "stat_collect", "check_timer", "report_stat"}
	for _, tok := range noiseTokens {
		if strings.Contains(m, tok) || strings.Contains(e, tok) {
			return true
		}
	}
	return false
}

func hasNonZeroRetOrError(eventLower, detailLower string) bool {
	if strings.Contains(eventLower, "fail") || strings.Contains(eventLower, "error") || strings.Contains(eventLower, "abort") {
		return true
	}
	if strings.Contains(detailLower, "ret=-") || strings.Contains(detailLower, "err=-") || strings.Contains(detailLower, "error=-") {
		return true
	}
	return false
}

func classifyClusterEvent(module, event, detail string) (string, int) {
	m := strings.ToLower(strings.TrimSpace(module))
	e := strings.ToLower(strings.TrimSpace(event))
	d := strings.ToLower(detail)

	// High-severity triggers: failure detector, election/switchover, offline/stop, disk/clog full, errors
	if strings.Contains(m, "failure_detector") || strings.Contains(m, "election") ||
		strings.Contains(e, "offline") || strings.Contains(e, "stop_server") || strings.Contains(e, "stop_zone") ||
		strings.Contains(e, "leader_revoke") || strings.Contains(e, "switch_leader") || strings.Contains(e, "no_leader") ||
		strings.Contains(e, "disk_error") || strings.Contains(d, "clog_disk_full") ||
		strings.Contains(e, "merge_error") || hasNonZeroRetOrError(e, d) {
		return "高危", 0
	}

	// Operational changes: disaster_recovery, unit/tenant/zone/server lifecycle, config, upgrade, compaction
	changeModules := []string{"disaster_recovery", "unit", "tenant", "zone", "server", "root_service", "upgrade", "daily_merge", "compaction", "config", "backup", "archive"}
	for _, cm := range changeModules {
		if strings.Contains(m, cm) {
			return "变更", 1
		}
	}
	changeEvents := []string{"create_", "drop_", "delete_", "alter_", "add_", "remove_", "start_", "migrate", "upgrade", "merge", "switch"}
	for _, ce := range changeEvents {
		if strings.Contains(e, ce) {
			return "变更", 1
		}
	}
	return "常规", 2
}

func runClusterRecentEvents(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	if !runner.HasSysCred() {
		return nil, fmt.Errorf("集群级场景「集群近期关键事件时间线」依赖集群 sys 凭证，请管理员先通过 obx cluster set-sys 为集群 %s 配置 sys 只读或主账号", target.ClusterName)
	}
	hours := int(parseInt64Safe(params["hours"]))
	if hours <= 0 {
		hours = 24
	}
	if hours > 72 {
		hours = 72
	}
	filterMode := strings.ToLower(strings.TrimSpace(params["only_critical"]))
	if filterMode == "" {
		filterMode = "all"
	}
	if filterMode != "all" && filterMode != "critical" {
		return nil, fmt.Errorf("参数 only_critical 仅支持 all 或 critical，收到 %q", params["only_critical"])
	}

	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)
	ob3 := isOB3(target)

	resp := &protocol.InspectRunResp{
		ScenarioKey:  "cluster_recent_events",
		ScenarioName: "集群近期关键事件时间线",
		Scope:        "cluster",
		Source:       "builtin",
		ClusterName:  target.ClusterName,
		OBVersion:    target.OBVersion,
		ExecutedAt:   time.Now().UTC(),
	}

	var events []clusterEventEntry
	noiseFiltered := 0
	rsOK, srvOK := true, true

	addEvent := func(ts, source, node, module, event string, pairs [][2]string, extra string) {
		detail := foldEventKVDetail(pairs, extra)
		if isClusterEventNoise(module, event, detail) {
			noiseFiltered++
			return
		}
		sev, rank := classifyClusterEvent(module, event, detail)
		events = append(events, clusterEventEntry{
			timestamp: fallbackDash(trimOBTimestamp(ts)),
			severity:  sev,
			sevRank:   rank,
			source:    source,
			node:      fallbackDash(node),
			module:    fallbackDash(module),
			event:     fallbackDash(event),
			detail:    detail,
		})
	}

	// 1. Root Service events
	rsSQL := fmt.Sprintf(`SELECT TIMESTAMP, MODULE, EVENT, NAME1, VALUE1, NAME2, VALUE2, NAME3, VALUE3, COALESCE(EXTRA_INFO, '') AS EXTRA_INFO, RS_SVR_IP, RS_SVR_PORT
FROM oceanbase.DBA_OB_ROOTSERVICE_EVENT_HISTORY
WHERE TIMESTAMP >= NOW() - INTERVAL %d HOUR
ORDER BY TIMESTAMP DESC
LIMIT 200`, hours)
	if ob3 {
		rsSQL = fmt.Sprintf(`SELECT gmt_create, module, event, name1, value1, name2, value2, name3, value3, COALESCE(extra_info, '') AS extra_info, rs_svr_ip, rs_svr_port
FROM oceanbase.__all_rootservice_event_history
WHERE gmt_create >= NOW() - INTERVAL %d HOUR
ORDER BY gmt_create DESC
LIMIT 200`, hours)
	}
	if rsOut, rerr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 200, Op: "inspect_events_rs",
	}, rsSQL); rerr == nil {
		resp.ExecutedChannel = rsOut.ExecutedChannel
		resp.ReadConsistency = rsOut.ReadConsistency
		for _, r := range rsOut.Rows {
			node := cellAt(r, 10)
			if p := cellAt(r, 11); node != "" && p != "" && p != "0" {
				node += ":" + p
			}
			addEvent(cellAt(r, 0), "RS", node, cellAt(r, 1), cellAt(r, 2), [][2]string{
				{cellAt(r, 3), cellAt(r, 4)},
				{cellAt(r, 5), cellAt(r, 6)},
				{cellAt(r, 7), cellAt(r, 8)},
			}, cellAt(r, 9))
		}
	} else {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rsOK = false
		resp.Warnings = append(resp.Warnings, "查询 Root Service 事件历史失败: "+rerr.Error())
	}

	// 2. OBServer events
	srvSQL := fmt.Sprintf(`SELECT TIMESTAMP, SVR_IP, SVR_PORT, MODULE, EVENT, NAME1, VALUE1, NAME2, VALUE2, NAME3, VALUE3, COALESCE(EXTRA_INFO, '') AS EXTRA_INFO
FROM oceanbase.DBA_OB_SERVER_EVENT_HISTORY
WHERE TIMESTAMP >= NOW() - INTERVAL %d HOUR
ORDER BY TIMESTAMP DESC
LIMIT 200`, hours)
	if ob3 {
		srvSQL = fmt.Sprintf(`SELECT gmt_create, svr_ip, svr_port, module, event, name1, value1, name2, value2, name3, value3, COALESCE(extra_info, '') AS extra_info
FROM oceanbase.__all_server_event_history
WHERE gmt_create >= NOW() - INTERVAL %d HOUR
ORDER BY gmt_create DESC
LIMIT 200`, hours)
	}
	if sOut, serr := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 200, Op: "inspect_events_srv",
	}, srvSQL); serr == nil {
		if resp.ExecutedChannel == "" {
			resp.ExecutedChannel = sOut.ExecutedChannel
			resp.ReadConsistency = sOut.ReadConsistency
		}
		for _, r := range sOut.Rows {
			node := cellAt(r, 1)
			if p := cellAt(r, 2); node != "" && p != "" && p != "0" {
				node += ":" + p
			}
			addEvent(cellAt(r, 0), "OBServer", node, cellAt(r, 3), cellAt(r, 4), [][2]string{
				{cellAt(r, 5), cellAt(r, 6)},
				{cellAt(r, 7), cellAt(r, 8)},
				{cellAt(r, 9), cellAt(r, 10)},
			}, cellAt(r, 11))
		}
	} else {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		srvOK = false
		resp.Warnings = append(resp.Warnings, "查询 OBServer 节点事件历史失败: "+serr.Error())
	}

	if !rsOK && !srvOK {
		return nil, fmt.Errorf("Root Service 与 OBServer 事件历史视图均查询失败，无法生成集群事件时间线")
	}

	// 3. Optional cluster upgrade / OB 3.x election events (best-effort, non-fatal)
	if !ob3 {
		cluSQL := fmt.Sprintf(`SELECT TIMESTAMP, MODULE, EVENT, NAME1, VALUE1, NAME2, VALUE2, COALESCE(EXTRA_INFO, '') AS EXTRA_INFO
FROM oceanbase.DBA_OB_CLUSTER_EVENT_HISTORY
WHERE TIMESTAMP >= NOW() - INTERVAL %d HOUR
ORDER BY TIMESTAMP DESC
LIMIT 50`, hours)
		if cOut, cerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 50, Op: "inspect_events_cluster",
		}, cluSQL); cerr == nil {
			for _, r := range cOut.Rows {
				addEvent(cellAt(r, 0), "集群升级", "-", cellAt(r, 1), cellAt(r, 2), [][2]string{
					{cellAt(r, 3), cellAt(r, 4)},
					{cellAt(r, 5), cellAt(r, 6)},
				}, cellAt(r, 7))
			}
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	} else {
		elecSQL := fmt.Sprintf(`SELECT gmt_create, svr_ip, svr_port, event, leader, info
FROM oceanbase.__all_virtual_election_event_history
WHERE gmt_create >= NOW() - INTERVAL %d HOUR
ORDER BY gmt_create DESC
LIMIT 100`, hours)
		if eOut, eerr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 100, Op: "inspect_events_elec3",
		}, elecSQL); eerr == nil {
			for _, r := range eOut.Rows {
				node := cellAt(r, 1)
				if p := cellAt(r, 2); node != "" && p != "" && p != "0" {
					node += ":" + p
				}
				addEvent(cellAt(r, 0), "选举", node, "ELECTION", cellAt(r, 3), [][2]string{
					{"leader", cellAt(r, 4)},
				}, cellAt(r, 5))
			}
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	// Sort newest first; break ties by higher severity first
	sort.Slice(events, func(i, j int) bool {
		if events[i].timestamp != events[j].timestamp {
			return events[i].timestamp > events[j].timestamp
		}
		return events[i].sevRank < events[j].sevRank
	})

	// Module frequency rollup + counts
	type modStat struct {
		source   string
		module   string
		total    int
		critical int
		latestTS string
	}
	modMap := make(map[string]*modStat)
	criticalCnt, changeCnt := 0, 0
	var timelineRows [][]string
	for _, ev := range events {
		if ev.sevRank == 0 {
			criticalCnt++
		} else if ev.sevRank == 1 {
			changeCnt++
		}
		mk := ev.source + "|" + ev.module
		ms := modMap[mk]
		if ms == nil {
			ms = &modStat{source: ev.source, module: ev.module, latestTS: ev.timestamp}
			modMap[mk] = ms
		}
		ms.total++
		if ev.sevRank == 0 {
			ms.critical++
		}
		if filterMode == "critical" && ev.sevRank != 0 {
			continue
		}
		if len(timelineRows) < 200 {
			timelineRows = append(timelineRows, []string{
				ev.timestamp, ev.severity, ev.source, ev.node, ev.module, ev.event, ev.detail,
			})
		}
	}

	var modList []*modStat
	for _, ms := range modMap {
		modList = append(modList, ms)
	}
	sort.Slice(modList, func(i, j int) bool {
		if modList[i].critical != modList[j].critical {
			return modList[i].critical > modList[j].critical
		}
		if modList[i].total != modList[j].total {
			return modList[i].total > modList[j].total
		}
		return modList[i].module < modList[j].module
	})
	modRows := make([][]string, 0, len(modList))
	for _, ms := range modList {
		modRows = append(modRows, []string{
			ms.source, ms.module, strconv.Itoa(ms.total), strconv.Itoa(ms.critical), ms.latestTS,
		})
	}

	critTone := "ok"
	critVal := fmt.Sprintf("%d 条", criticalCnt)
	critNote := fmt.Sprintf("近 %d 小时无高危异常事件", hours)
	if criticalCnt > 0 {
		critTone = "err"
		critNote = fmt.Sprintf("近 %d 小时捕获 %d 条高危事件（故障探测/切主/下线/报错）", hours, criticalCnt)
		resp.Warnings = append(resp.Warnings, critNote)
	} else if !rsOK || !srvOK {
		critTone = "warn"
		critVal = "部分降级"
		critNote = fmt.Sprintf("部分事件视图查询失败（已采集 %d 条，0 条高危，结果可能不完整）", len(events))
	}

	resp.Summary = []protocol.InspectKV{
		{Label: "时间窗口", Value: fmt.Sprintf("近 %d 小时", hours)},
		{Label: "捕获事件", Value: fmt.Sprintf("%d 条 (已滤噪 %d 条)", len(events), noiseFiltered)},
		{Label: "高危事件", Value: critVal, Tone: critTone},
		{Label: "关键变更", Value: fmt.Sprintf("%d 条", changeCnt)},
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{
			Key:     "cluster_recent_critical_events",
			Label:   fmt.Sprintf("近 %dh 高危事件", hours),
			Status:  critTone,
			Value:   critVal,
			Summary: critNote,
		},
	}

	timelineSub := "按时间倒序展示（单表上限 200 条）"
	if filterMode == "critical" {
		timelineSub = "仅展示高危异常事件（按时间倒序）"
	}
	resp.Tables = []protocol.InspectTable{
		{
			Title:     "事件模块频次汇总",
			Columns:   []string{"来源", "模块", "事件总数", "高危事件", "最近发生时间"},
			Align:     []string{"left", "left", "right", "right", "left"},
			Rows:      modRows,
			TotalRows: len(modRows),
		},
		{
			Title:     "关键事件时间线",
			Subtitle:  timelineSub,
			Columns:   []string{"时间", "级别", "来源", "节点/RS", "模块", "事件", "关键属性摘要"},
			Align:     []string{"left", "left", "left", "left", "left", "left", "left"},
			Rows:      timelineRows,
			TotalRows: len(timelineRows),
		},
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

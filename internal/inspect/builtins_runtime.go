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
					Notes:          "SQL 侧按 MESSAGE 中的 TENANT_ID 下推过滤（防多租户集群被挤出上限），并在服务端精确二次校验与解析进度",
					SQL: `SELECT SID, TRACE_ID, OPNAME, TARGET, SVR_IP, SVR_PORT,
       START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
FROM oceanbase.GV$SESSION_LONGOPS
WHERE MESSAGE LIKE '%TENANT_ID: <tenant_id>%' OR MESSAGE LIKE '%TENANT_ID:<tenant_id>%'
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
WHERE MESSAGE LIKE '%TENANT_ID: <tenant_id>%' OR MESSAGE LIKE '%TENANT_ID:<tenant_id>%' OR UPPER(MESSAGE) NOT LIKE '%TENANT_ID%'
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
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)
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
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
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
		if useSys && target.OBTenantID > 0 {
			sqlStr = fmt.Sprintf(`SELECT SID, TRACE_ID, OPNAME, TARGET, SVR_IP, SVR_PORT,
       START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
FROM oceanbase.GV$SESSION_LONGOPS
WHERE MESSAGE LIKE '%%TENANT_ID: %d%%' OR MESSAGE LIKE '%%TENANT_ID:%d%%'
ORDER BY START_TIME DESC
LIMIT 500`, target.OBTenantID, target.OBTenantID)
		} else if !useSys {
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
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_progress",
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
		ddlNote := "当前无进行中 DDL 任务"
		if len(rows) > 0 {
			ddlNote = fmt.Sprintf("当前有 %d 项进行中 DDL/长操作", len(rows))
		}
		resp.HealthChecks = []protocol.InspectHealthCheck{
			{Key: "tenant_ddl_active", Label: "进行中 DDL 任务", Status: "ok", Value: fmt.Sprintf("%d 项", len(rows)), Summary: ddlNote},
		}
		resp.Warnings = append(resp.Warnings, "OB 4.x GV$SESSION_LONGOPS 仅展示当前活跃/进行中的 DDL 与长操作任务，按 r 可刷新观察进度")
		resp.Tables = []protocol.InspectTable{
			{
				Title:     "进行中建索引与 DDL 任务",
				Columns:   []string{"任务ID", "操作类型", "目标对象", "当前阶段", "处理进度", "已耗时", "预计剩余", "节点", "开始时间", "原始详情"},
				Align:     []string{"right", "left", "left", "left", "left", "right", "right", "left", "left", "left"},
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
	if useSys && target.OBTenantID > 0 {
		longSQL = fmt.Sprintf(`SELECT SID, OPNAME, TARGET, SVR_IP, SVR_PORT,
       START_TIME, ELAPSED_SECONDS, TIME_REMAINING, LAST_UPDATE_TIME, MESSAGE
FROM oceanbase.gv$session_longops
WHERE MESSAGE LIKE '%%TENANT_ID: %d%%' OR MESSAGE LIKE '%%TENANT_ID:%d%%' OR UPPER(MESSAGE) NOT LIKE '%%TENANT_ID%%'
ORDER BY START_TIME DESC
LIMIT 200`, target.OBTenantID, target.OBTenantID)
	}
	longOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_progress",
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
	idxOK, sysTaskOK := true, true
	if useSys {
		idxSQL := fmt.Sprintf(`SELECT gmt_create, gmt_modified, data_table_id, index_table_id, status, snapshot, schema_version
FROM oceanbase.__all_index_build_stat
WHERE tenant_id = %d
ORDER BY gmt_modified DESC
LIMIT 200`, target.OBTenantID)
		if idxOut, ierr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_idx3",
		}, idxSQL); ierr == nil {
			for _, r := range idxOut.Rows {
				idxRows = append(idxRows, []string{
					cellAt(r, 2), cellAt(r, 3), cellAt(r, 4), cellAt(r, 5), cellAt(r, 6), cellAt(r, 0), cellAt(r, 1),
				})
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			idxOK = false
			resp.Warnings = append(resp.Warnings, "查询 __all_index_build_stat 失败（对应计数显示为 -）: "+ierr.Error())
		}

		sysTaskSQL := fmt.Sprintf(`SELECT start_time, task_type, task_id, svr_ip, svr_port, comment, is_cancel
FROM oceanbase.__all_virtual_sys_task_status
WHERE tenant_id = %d
ORDER BY start_time DESC
LIMIT 200`, target.OBTenantID)
		if stOut, serr := runner.Query(ctx, QueryOptions{
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_ddl_systask3",
		}, sysTaskSQL); serr == nil {
			for _, r := range stOut.Rows {
				sysTaskRows = append(sysTaskRows, []string{
					cellAt(r, 2), cellAt(r, 1), cellAt(r, 3), cellAt(r, 0), cellAt(r, 6), TruncateSingleLine(cellAt(r, 5), 80),
				})
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			sysTaskOK = false
			resp.Warnings = append(resp.Warnings, "查询 __all_virtual_sys_task_status 失败（对应计数显示为 -）: "+serr.Error())
		}
	}

	idxVal, sysTaskVal := "-", "-"
	if useSys && idxOK {
		idxVal = fmt.Sprintf("%d 项", len(idxRows))
	}
	if useSys && sysTaskOK {
		sysTaskVal = fmt.Sprintf("%d 项", len(sysTaskRows))
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "长操作进度", Value: fmt.Sprintf("%d 项", len(longRows))},
		{Label: "全局索引构建记录", Value: idxVal},
		{Label: "后台系统任务", Value: sysTaskVal},
	}
	ddl3Status := "ok"
	ddl3Note := fmt.Sprintf("长操作 %d 项 / 索引构建 %s / 后台任务 %s", len(longRows), idxVal, sysTaskVal)
	if useSys && (!idxOK || !sysTaskOK) {
		ddl3Status = "warn"
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{Key: "tenant_ddl_active", Label: "进行中 DDL 任务", Status: ddl3Status, Value: fmt.Sprintf("%d 项", len(longRows)), Summary: ddl3Note},
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "长操作进度 (gv$session_longops)",
		Columns:   []string{"SID", "操作类型", "目标对象", "阶段", "进度", "已耗时", "节点", "开始时间", "详情"},
		Align:     []string{"right", "left", "left", "left", "left", "right", "left", "left", "left"},
		Rows:      longRows,
		Truncated: longOut.Truncated,
		TotalRows: len(longRows),
	})
	if useSys {
		resp.Tables = append(resp.Tables,
			protocol.InspectTable{
				Title:     "全局索引构建状态 (__all_index_build_stat)",
				Columns:   []string{"主表ID", "索引表ID", "状态", "快照", "Schema版本", "创建时间", "更新时间"},
				Align:     []string{"right", "right", "left", "right", "right", "left", "left"},
				Rows:      idxRows,
				TotalRows: len(idxRows),
			},
			protocol.InspectTable{
				Title:     "租户后台系统任务 (__all_virtual_sys_task_status)",
				Columns:   []string{"任务ID", "任务类型", "节点", "开始时间", "已取消", "说明"},
				Align:     []string{"left", "left", "left", "left", "left", "left"},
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
		Description:    "过滤空闲会话，按耗时定位慢 SQL、长事务与悬挂事务，顶部附总连接数、实时请求队列等待与用户分布（兼容 OB 3.x / 4.x 双模式）",
		Channel:        "sys",
		Consistency:    "strong",
		TimeoutSeconds: DefaultTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "db_name",
				Label:       "库名/Schema 关键字（可选）",
				Type:        "string",
				Required:    false,
				Default:     "",
				Description: "按会话当前库/Schema 模糊筛选，留空统计全租户",
			},
			{
				Name:        "user_name",
				Label:       "数据库用户关键字（可选）",
				Type:        "string",
				Required:    false,
				Default:     "",
				Description: "按数据库用户名模糊筛选，留空统计全部用户",
			},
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
				Description: "超过该时长的事务或处于悬挂状态的事务均会被优先标出",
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
					Title:          "OB 4.x 总连接与活跃会话用户汇总 (GV$OB_PROCESSLIST)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "单次条件聚合同时统计总连接数、活跃会话数与用户分布；另查 GV$SESSION_WAIT(wait in request queue) 统计实时排队会话数",
					SQL: `SELECT USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' AND TIME >= 0 THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       COALESCE(MAX(CASE WHEN COMMAND <> 'Sleep' AND TIME >= 0 THEN TIME ELSE 0 END), 0) AS MAX_TIME
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '<tenant_name>'
  AND (INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%')
GROUP BY USER
ORDER BY ACTIVE_CNT DESC, TOTAL_CNT DESC`,
				},
				{
					Title:          "OB 4.x 活跃会话明细 (GV$OB_PROCESSLIST)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "Oracle 租户内通道使用 SYS.GV$OB_PROCESSLIST 并对 \"USER\" 列加双引号",
					SQL: `SELECT ID, USER, DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
       TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '<tenant_name>' AND COMMAND <> 'Sleep' AND TIME >= 0
  AND (INFO IS NULL OR INFO NOT LIKE '%/* obx:inspect_%')
ORDER BY TIME DESC
LIMIT 50`,
				},
				{
					Title:          "OB 4.x 长事务与悬挂事务 (GV$OB_TRANSACTION_PARTICIPANTS)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "SQL 侧直接筛选悬挂状态或超阈值事务并置顶悬挂事务；Oracle 租户内通道对时间列使用 TO_CHAR 统一格式化",
					SQL: `SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
       CTX_CREATE_TIME, TX_EXPIRED_TIME, LAST_REQUEST_TIME, PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TENANT_ID = <tenant_id>
  AND (UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT')
       OR CTX_CREATE_TIME <= DATE_SUB(NOW(), INTERVAL 60 SECOND))
ORDER BY CASE WHEN UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT') THEN 0 ELSE 1 END,
         CTX_CREATE_TIME ASC
LIMIT 50`,
				},
				{
					Title:          "OB 3.x 活跃会话与长/悬挂事务 (sys 通道)",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "OB 3.x __all_virtual_trans_stat 中 state 与 part_trans_action 为整数枚举（state <> 0 或 part_trans_action = 3 表示处于两阶段提交/疑似悬挂阶段）",
					SQL: `SELECT trans_id, session_id, svr_ip, state, part_trans_action,
       ctx_create_time, expired_time, pending_log_size, flushed_log_size
FROM oceanbase.__all_virtual_trans_stat
WHERE tenant_id = <tenant_id>
  AND (state <> 0 OR part_trans_action = 3
       OR ctx_create_time <= DATE_SUB(NOW(), INTERVAL 60 SECOND))
ORDER BY CASE WHEN (state <> 0 OR part_trans_action = 3) THEN 0 ELSE 1 END,
         ctx_create_time ASC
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
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已降级走租户内通道")
		}
	}

	var (
		sessAggSQL string
		sessSQL    string
		txSQL      string
		ch         string
		minimal    bool
	)

	extraSessFilter := func(userCol, dbCol string) string {
		var parts []string
		if dbFilter != "" {
			parts = append(parts, fmt.Sprintf("UPPER(%s) LIKE UPPER('%%%s%%')", dbCol, dbFilter))
		}
		if userFilter != "" {
			parts = append(parts, fmt.Sprintf("UPPER(%s) LIKE UPPER('%%%s%%')", userCol, userFilter))
		}
		if len(parts) == 0 {
			return ""
		}
		return " AND " + strings.Join(parts, " AND ")
	}

	if !ob3 {
		if useSys {
			ch = "sys"
			fClause := extraSessFilter("USER", "DB")
			sessAggSQL = fmt.Sprintf(`SELECT USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       COALESCE(MAX(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN TIME ELSE 0 END), 0) AS MAX_TIME
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '%s'
  AND (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
GROUP BY USER
ORDER BY ACTIVE_CNT DESC, TOTAL_CNT DESC`, minSec, minSec, target.TenantName, fClause)
			sessSQL = fmt.Sprintf(`SELECT ID, USER, DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
       TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '%s' AND COMMAND <> 'Sleep' AND TIME >= %d
  AND (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
ORDER BY TIME DESC
LIMIT %d`, target.TenantName, minSec, fClause, topN)
			txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
       CTX_CREATE_TIME, TX_EXPIRED_TIME, LAST_REQUEST_TIME, PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TENANT_ID = %d
  AND (UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT')
       OR CTX_CREATE_TIME <= DATE_SUB(NOW(), INTERVAL %d SECOND))
ORDER BY CASE WHEN UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT') THEN 0 ELSE 1 END,
         CTX_CREATE_TIME ASC
LIMIT %d`, target.OBTenantID, longTxSec, topN)
		} else {
			ch = preferredTenantChannel(runner)
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内视图查询")
			if oracle {
				fClause := extraSessFilter(`"USER"`, "DB")
				sessAggSQL = fmt.Sprintf(`SELECT "USER", COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       COALESCE(MAX(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN TIME ELSE 0 END), 0) AS MAX_TIME
FROM SYS.GV$OB_PROCESSLIST
WHERE (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
GROUP BY "USER"
ORDER BY ACTIVE_CNT DESC, TOTAL_CNT DESC`, minSec, minSec, fClause)
				sessSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT ID, "USER", DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
         TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
  FROM SYS.GV$OB_PROCESSLIST
  WHERE COMMAND <> 'Sleep' AND TIME >= %d
    AND (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
  ORDER BY TIME DESC
) WHERE ROWNUM <= %d`, minSec, fClause, topN)
				txSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
         TO_CHAR(CTX_CREATE_TIME, 'YYYY-MM-DD HH24:MI:SS') AS CTX_CREATE_TIME,
         TO_CHAR(TX_EXPIRED_TIME, 'YYYY-MM-DD HH24:MI:SS') AS TX_EXPIRED_TIME,
         TO_CHAR(LAST_REQUEST_TIME, 'YYYY-MM-DD HH24:MI:SS') AS LAST_REQUEST_TIME,
         PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
  FROM SYS.GV$OB_TRANSACTION_PARTICIPANTS
  WHERE UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT')
     OR CTX_CREATE_TIME <= SYSDATE - (%d / 86400)
  ORDER BY CASE WHEN UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT') THEN 0 ELSE 1 END,
           CTX_CREATE_TIME ASC
) WHERE ROWNUM <= %d`, longTxSec, topN)
			} else {
				fClause := extraSessFilter("USER", "DB")
				sessAggSQL = fmt.Sprintf(`SELECT USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       COALESCE(MAX(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN TIME ELSE 0 END), 0) AS MAX_TIME
FROM oceanbase.GV$OB_PROCESSLIST
WHERE (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
GROUP BY USER
ORDER BY ACTIVE_CNT DESC, TOTAL_CNT DESC`, minSec, minSec, fClause)
				sessSQL = fmt.Sprintf(`SELECT ID, USER, DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
       TIME, TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE COMMAND <> 'Sleep' AND TIME >= %d
  AND (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
ORDER BY TIME DESC
LIMIT %d`, minSec, fClause, topN)
				txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, SVR_IP, LS_ID, STATE, ACTION,
       CTX_CREATE_TIME, TX_EXPIRED_TIME, LAST_REQUEST_TIME, PENDING_LOG_SIZE, FLUSHED_LOG_SIZE
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT')
   OR CTX_CREATE_TIME <= DATE_SUB(NOW(), INTERVAL %d SECOND)
ORDER BY CASE WHEN UPPER(STATE) IN ('PREPARE', 'REDO COMPLETE', 'PRECOMMIT') THEN 0 ELSE 1 END,
         CTX_CREATE_TIME ASC
LIMIT %d`, longTxSec, topN)
			}
		}
	} else if useSys {
		ch = "sys"
		fClause := extraSessFilter("user", "db")
		sessAggSQL = fmt.Sprintf(`SELECT user, COUNT(*) AS total_cnt,
       SUM(CASE WHEN command <> 'Sleep' AND time >= %d THEN 1 ELSE 0 END) AS active_cnt,
       COALESCE(MAX(CASE WHEN command <> 'Sleep' AND time >= %d THEN time ELSE 0 END), 0) AS max_time
FROM oceanbase.__all_virtual_processlist
WHERE tenant = '%s'
  AND (info IS NULL OR info NOT LIKE '%%/* obx:inspect_%%')%s
GROUP BY user
ORDER BY active_cnt DESC, total_cnt DESC`, minSec, minSec, target.TenantName, fClause)
		sessSQL = fmt.Sprintf(`SELECT id, user, db, host, user_client_ip, svr_ip, command, state,
       time, total_time, trans_id, trans_state, sql_id, info
FROM oceanbase.__all_virtual_processlist
WHERE tenant = '%s' AND command <> 'Sleep' AND time >= %d
  AND (info IS NULL OR info NOT LIKE '%%/* obx:inspect_%%')%s
ORDER BY time DESC
LIMIT %d`, target.TenantName, minSec, fClause, topN)
		txSQL = fmt.Sprintf(`SELECT trans_id, session_id, svr_ip, state, part_trans_action,
       ctx_create_time, expired_time, pending_log_size, flushed_log_size
FROM oceanbase.__all_virtual_trans_stat
WHERE tenant_id = %d
  AND (state <> 0 OR part_trans_action = 3
       OR ctx_create_time <= DATE_SUB(NOW(), INTERVAL %d SECOND))
ORDER BY CASE WHEN (state <> 0 OR part_trans_action = 3) THEN 0 ELSE 1 END,
         ctx_create_time ASC
LIMIT %d`, target.OBTenantID, longTxSec, topN)
	} else {
		ch = preferredTenantChannel(runner)
		resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，长事务视图 (__all_virtual_trans_stat) 仅 sys 租户可用，本次仅展示活跃会话")
		if oracle {
			fClause := extraSessFilter(`"USER"`, "DB")
			sessAggSQL = fmt.Sprintf(`SELECT "USER", COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       COALESCE(MAX(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN TIME ELSE 0 END), 0) AS MAX_TIME
FROM GV$OB_SESSION
WHERE (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
GROUP BY "USER"
ORDER BY ACTIVE_CNT DESC, TOTAL_CNT DESC`, minSec, minSec, fClause)
			sessSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT ID, "USER", DB, HOST, USER_CLIENT_IP, SVR_IP, COMMAND, STATE,
         TIME, TIME AS TOTAL_TIME, TRANS_ID, TRANS_STATE, SQL_ID, INFO
  FROM GV$OB_SESSION
  WHERE COMMAND <> 'Sleep' AND TIME >= %d
    AND (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
  ORDER BY TIME DESC
) WHERE ROWNUM <= %d`, minSec, fClause, topN)
		} else {
			minimal = true
			fClause := extraSessFilter("USER", "DB")
			sessAggSQL = fmt.Sprintf(`SELECT USER, COUNT(*) AS TOTAL_CNT,
       SUM(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN 1 ELSE 0 END) AS ACTIVE_CNT,
       COALESCE(MAX(CASE WHEN COMMAND <> 'Sleep' AND TIME >= %d THEN TIME ELSE 0 END), 0) AS MAX_TIME
FROM information_schema.PROCESSLIST
WHERE (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
GROUP BY USER
ORDER BY ACTIVE_CNT DESC, TOTAL_CNT DESC`, minSec, minSec, fClause)
			sessSQL = fmt.Sprintf(`SELECT ID, USER, DB, HOST, COMMAND, STATE, TIME, INFO
FROM information_schema.PROCESSLIST
WHERE COMMAND <> 'Sleep' AND TIME >= %d
  AND (INFO IS NULL OR INFO NOT LIKE '%%/* obx:inspect_%%')%s
ORDER BY TIME DESC
LIMIT %d`, minSec, fClause, topN)
		}
	}

	sessOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_active_sessions",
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
	var sessSQLItems []protocol.InspectSQLItem
	var sessAppendixBlocks []string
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
		rawSQL := normalizeFullSQLText(info)
		summarySQL := TruncateSingleLine(info, 88)
		if minimal {
			sid := cellAt(r, 0)
			user := cellAt(r, 1)
			db := cellAt(r, 2)
			cmd := cellAt(r, 4)
			state := cellAt(r, 5)
			tSec := parseFloat64Safe(cellAt(r, 6))
			if tSec > maxSessSec {
				maxSessSec = tSec
			}
			sessRows = append(sessRows, []string{
				sid, user, fallbackDash(db), cellAt(r, 3),
				cmd, fallbackDash(state), FormatSeconds(tSec),
				summarySQL,
			})
			if rawSQL != "" {
				idx := len(sessSQLItems) + 1
				label := fmt.Sprintf("会话 %s", sid)
				if sid == "" {
					label = fmt.Sprintf("#%d", idx)
				}
				metrics := fmt.Sprintf("耗时:%s · 状态:%s · 命令:%s", FormatSeconds(tSec), fallbackDash(state), fallbackDash(cmd))
				sessSQLItems = append(sessSQLItems, protocol.InspectSQLItem{
					ID:      fmt.Sprintf("sess:%s:%d", sid, idx),
					Label:   label,
					DB:      db,
					User:    user,
					Metrics: metrics,
					Summary: summarySQL,
					SQL:     rawSQL,
				})
				hdr := fmt.Sprintf("#%d [%s] · 库:%s · 用户:%s · %s", idx, label, fallbackDash(db), fallbackDash(user), metrics)
				sessAppendixBlocks = append(sessAppendixBlocks, hdr+"\n"+preserveSQLAppendixText(info))
			}
		} else {
			sid := cellAt(r, 0)
			user := cellAt(r, 1)
			db := cellAt(r, 2)
			cmd := cellAt(r, 6)
			state := cellAt(r, 7)
			tSec := parseFloat64Safe(cellAt(r, 8))
			if tSec > maxSessSec {
				maxSessSec = tSec
			}
			clientIP := cellAt(r, 4)
			if clientIP == "" {
				clientIP = cellAt(r, 3)
			}
			txID := cellAt(r, 10)
			txState := cellAt(r, 11)
			sqlID := cellAt(r, 12)
			sessRows = append(sessRows, []string{
				sid, user, fallbackDash(db), clientIP, cellAt(r, 5),
				cmd, fallbackDash(state), FormatSeconds(tSec),
				fallbackDash(txID), fallbackDash(txState), fallbackDash(sqlID),
				summarySQL,
			})
			if rawSQL != "" {
				idx := len(sessSQLItems) + 1
				label := fmt.Sprintf("会话 %s", sid)
				if sid == "" {
					label = fmt.Sprintf("#%d", idx)
				}
				metrics := fmt.Sprintf("耗时:%s · 状态:%s · 命令:%s", FormatSeconds(tSec), fallbackDash(state), fallbackDash(cmd))
				if txID != "" && txID != "0" {
					metrics += " · 事务:" + txID
				}
				sqlIDVal := sqlID
				if sqlIDVal == "-" {
					sqlIDVal = ""
				}
				sessSQLItems = append(sessSQLItems, protocol.InspectSQLItem{
					ID:      fmt.Sprintf("sess:%s:%d", sid, idx),
					Label:   label,
					SQLID:   sqlIDVal,
					DB:      db,
					User:    user,
					Metrics: metrics,
					Summary: summarySQL,
					SQL:     rawSQL,
				})
				tag := label
				if sqlIDVal != "" {
					tag += " / " + sqlIDVal
				}
				hdr := fmt.Sprintf("#%d [%s] · 库:%s · 用户:%s · %s", idx, tag, fallbackDash(db), fallbackDash(user), metrics)
				sessAppendixBlocks = append(sessAppendixBlocks, hdr+"\n"+preserveSQLAppendixText(info))
			}
		}
	}

	// Fetch exact total connections, total active session count, and per-user breakdown (non-blocking).
	totalActiveCount := int64(len(sessRows))
	exactActiveTotal := false
	totalConnCount := int64(0)
	hasTotalConn := false
	sessAggDegraded := false
	var userBreakdown []string
	if sessAggSQL != "" {
		if aggOut, aerr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_active_sessions_agg",
		}, sessAggSQL); aerr == nil {
			var sumActive, sumTotal int64
			for _, r := range aggOut.Rows {
				u := fallbackDash(cellAt(r, 0))
				var tot, act int64
				var mt float64
				if len(r) >= 4 {
					tot = parseInt64Safe(cellAt(r, 1))
					act = parseInt64Safe(cellAt(r, 2))
					mt = parseFloat64Safe(cellAt(r, 3))
					hasTotalConn = true
				} else {
					act = parseInt64Safe(cellAt(r, 1))
					tot = act
					mt = parseFloat64Safe(cellAt(r, 2))
				}
				if mt > maxSessSec {
					maxSessSec = mt
				}
				sumTotal += tot
				sumActive += act
				if len(userBreakdown) < 5 && act > 0 {
					userBreakdown = append(userBreakdown, fmt.Sprintf("%s:%d", u, act))
				}
			}
			if len(aggOut.Rows) == 0 {
				hasTotalConn = true
			}
			if hasTotalConn {
				totalConnCount = sumTotal
			}
			if sumActive > 0 || len(sessRows) == 0 {
				totalActiveCount = sumActive
				exactActiveTotal = !aggOut.Truncated
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			sessAggDegraded = true
			resp.Warnings = append(resp.Warnings, "查询租户总连接与用户汇总失败（总连接数显示为 -）: "+aerr.Error())
		}
	}

	// Fetch live request queue waiting count from GV$SESSION_WAIT (non-blocking).
	queueWaitCnt, queueWaitMaxUS, queueWaitOK, qerr := fetchLiveRequestQueueCount(ctx, ob3, useSys, oracle, target, ch, timeoutSec, runner)
	if qerr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp.Warnings = append(resp.Warnings, "查询实时请求队列等待 (GV$SESSION_WAIT) 失败（排队数显示为 -）: "+qerr.Error())
	}

	var txRows [][]string
	longTxCount := 0
	hangingTxCount := 0
	txQueryOK := txSQL != ""
	now := time.Now()

	if txSQL != "" {
		txOut, terr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_long_tx",
		}, txSQL)
		if terr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			txQueryOK = false
			resp.Warnings = append(resp.Warnings, "查询事务视图失败（已保留活跃会话结果，事务统计显示为 -）: "+terr.Error())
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
				if ob3 && !isHanging {
					// OB 3.x __all_virtual_trans_stat uses integer enums: state != 0 or part_trans_action == 3 indicates 2PC/commit phase.
					if (state != "" && state != "0") || action == "3" {
						isHanging = true
					}
				}
				var durSec float64 = -1
				ts, tsOK := parseOBTimestamp(createRaw)
				if tsOK {
					rawDur := now.Sub(ts).Seconds()
					switch {
					case rawDur < -5:
						// Jumpbox timezone/clock skew against OB server: keep durSec = -1 ("-") instead of misleading "0s".
						durSec = -1
					case rawDur < 0:
						durSec = 0
					default:
						durSec = rawDur
					}
				}
				// All txSQL branches already filter at DB side for hanging OR CTX_CREATE_TIME <= DB_NOW - longTxSec;
				// do not silently drop SQL-matched non-hanging rows due to jumpbox/DB timezone mismatch.
				isLong := !isHanging || (tsOK && durSec >= float64(longTxSec))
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
	if totalActiveCount > 0 && maxSessSec >= 10 {
		sessTone = "warn"
	}
	txTone := "ok"
	if longTxCount > 0 || hangingTxCount > 0 {
		txTone = "warn"
	}
	if hangingTxCount > 0 {
		txTone = "err"
	}
	activeVal := fmt.Sprintf("%d 个（最长 %s）", totalActiveCount, FormatSeconds(maxSessSec))
	if exactActiveTotal && totalActiveCount > int64(len(sessRows)) {
		activeVal = fmt.Sprintf("共 %d 个（展示 Top %d · 最长 %s）", totalActiveCount, len(sessRows), FormatSeconds(maxSessSec))
	}
	longTxVal, hangTxVal := "-", "-"
	if txQueryOK {
		longTxVal = fmt.Sprintf("%d 个", longTxCount)
		hangTxVal = fmt.Sprintf("%d 个", hangingTxCount)
	} else {
		txTone = "warn"
	}
	totalConnVal := "-"
	if hasTotalConn {
		totalConnVal = fmt.Sprintf("%d 个", totalConnCount)
	}
	queueTone := "ok"
	queueVal := "-"
	queueNote := "实时排队视图降级"
	if queueWaitOK {
		queueVal = fmt.Sprintf("%d 个", queueWaitCnt)
		queueNote = "当前无请求队列排队会话"
		if queueWaitCnt > 0 {
			queueVal = fmt.Sprintf("%d 个（最长 %s）", queueWaitCnt, FormatMicros(queueWaitMaxUS))
			queueTone = "warn"
			queueNote = fmt.Sprintf("检测到 %d 个会话处于 wait in request queue", queueWaitCnt)
			if queueWaitCnt >= 10 {
				queueTone = "err"
			}
		}
	} else {
		queueTone = "warn"
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "总连接数", Value: totalConnVal},
		{Label: "活跃会话", Value: activeVal, Tone: sessTone},
		{Label: "实时排队会话", Value: queueVal, Tone: queueTone},
		{Label: fmt.Sprintf("长事务(>=%ds)", longTxSec), Value: longTxVal, Tone: txTone},
		{Label: "悬挂事务", Value: hangTxVal, Tone: txTone},
	}
	if len(userBreakdown) > 0 {
		resp.Summary = append(resp.Summary, protocol.InspectKV{
			Label: "活跃用户分布",
			Value: strings.Join(userBreakdown, " · "),
		})
	}
	sessCheckStatus := sessTone
	sessCheckSummary := activeVal
	if sessAggDegraded {
		if sessCheckStatus == "ok" {
			sessCheckStatus = "warn"
		}
		sessCheckSummary += "（总连接汇总降级）"
	}
	txCheckNote := fmt.Sprintf("长事务 %s / 悬挂事务 %s", longTxVal, hangTxVal)
	if !txQueryOK {
		txCheckNote = "事务视图降级或不可用"
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{Key: "tenant_active_sessions", Label: "活跃会话负载", Status: sessCheckStatus, Value: fmt.Sprintf("%d / 总 %s", totalActiveCount, totalConnVal), Summary: sessCheckSummary},
		{Key: "tenant_queue_wait", Label: "请求队列排队", Status: queueTone, Value: queueVal, Summary: queueNote},
		{Key: "tenant_long_tx", Label: "长事务与悬挂事务", Status: txTone, Value: fmt.Sprintf("长%s/挂%s", longTxVal, hangTxVal), Summary: txCheckNote},
	}

	sessCols := []string{"会话ID", "用户", "库/Schema", "客户端IP", "节点", "命令", "状态", "耗时", "事务ID", "事务状态", "SQL_ID", "当前SQL摘要"}
	sessAlign := []string{"right", "left", "left", "left", "left", "left", "left", "right", "right", "left", "left", "left"}
	if minimal {
		sessCols = []string{"会话ID", "用户", "库名", "客户端", "命令", "状态", "耗时", "当前SQL摘要"}
		sessAlign = []string{"right", "left", "left", "left", "left", "left", "right", "left"}
	}
	var sessSubParts []string
	if dbFilter != "" {
		sessSubParts = append(sessSubParts, fmt.Sprintf("库/Schema 含 %q", dbFilter))
	}
	if userFilter != "" {
		sessSubParts = append(sessSubParts, fmt.Sprintf("用户含 %q", userFilter))
	}
	if minSec > 0 {
		sessSubParts = append(sessSubParts, fmt.Sprintf("耗时 >= %ds", minSec))
	}
	sessSubtitle := ""
	if len(sessSubParts) > 0 {
		sessSubtitle = "筛选条件: " + strings.Join(sessSubParts, " · ")
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "活跃会话明细（已排除空闲与本工具自身查询）",
		Subtitle:  sessSubtitle,
		Columns:   sessCols,
		Align:     sessAlign,
		Rows:      sessRows,
		Truncated: sessOut.Truncated || (exactActiveTotal && totalActiveCount > int64(len(sessRows))),
		TotalRows: len(sessRows),
	})
	if txSQL != "" {
		resp.Tables = append(resp.Tables, protocol.InspectTable{
			Title:     fmt.Sprintf("长事务与悬挂事务（阈值 >= %ds，悬挂事务置顶）", longTxSec),
			Columns:   []string{"事务ID", "会话ID", "节点", "风险类型", "状态", "动作", "持续时长", "创建时间", "过期时间", "日志体积"},
			Align:     []string{"left", "right", "left", "left", "left", "left", "right", "left", "left", "right"},
			Rows:      txRows,
			TotalRows: len(txRows),
		})
	}
	resp.SQLItems = sessSQLItems
	if len(sessAppendixBlocks) > 0 {
		resp.Sections = append(resp.Sections, protocol.InspectTextSection{
			Title:    "活跃会话完整 SQL 清单",
			Subtitle: "按会话 ID 对应当前正在执行的完整 SQL 原文（未做字面量脱敏）",
			Body:     strings.Join(sessAppendixBlocks, "\n\n"),
			Position: "after_tables",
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
		Description:    "识别当前行锁/事务锁冲突、精准关联等待者与持锁根阻塞源的完整链路，并附近 24 小时死锁历史诊断（兼容 OB 3.x / 4.x 双模式）",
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
					Notes:          "OB 中 BLOCK=1 表示被阻塞；TYPE='TX' 时 ID1 为持锁事务 ID，随后按实际涉及的 TX_ID/SESSION_ID 精准 IN 关联事务与会话（避免 LIMIT 500 遗漏持锁空闲会话）",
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
					Notes:          "随后按涉及的 waiter_sid / holder_sid 精准 IN 查询 __all_virtual_processlist",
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
				{
					Title:          "OB 4.x 近 24 小时死锁历史 (CDB_OB_DEADLOCK_EVENT_HISTORY)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "无死锁时仅在摘要展示 0 次，有死锁时展开冲突环与对象明细（无 sys 时降级查 DBA_OB_DEADLOCK_EVENT_HISTORY；OB 3.x sys 查 __all_virtual_deadlock_event_history）",
					SQL: `SELECT EVENT_ID, REPORT_TIME, SVR_IP, CYCLE_IDX, CYCLE_SIZE, ROLE, MODULE, VISITOR, OBJECT, EXTRA_VALUE1
FROM oceanbase.CDB_OB_DEADLOCK_EVENT_HISTORY
WHERE TENANT_ID = <tenant_id>
  AND REPORT_TIME >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
ORDER BY REPORT_TIME DESC, EVENT_ID DESC, CYCLE_IDX ASC
LIMIT 100`,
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
	timeoutSec := ResolveQueryTimeout(target, DefaultTimeoutSeconds)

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
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已降级走租户内通道")
		}
	}

	if !ob3 {
		return runOB4LockWaits(ctx, target, topN, timeoutSec, useSys, oracle, runner, resp, start)
	}
	return runOB3LockWaits(ctx, target, topN, timeoutSec, useSys, oracle, runner, resp, start)
}

type sessBrief struct {
	id      string
	user    string
	host    string
	state   string
	time    string
	sql     string
	fullSQL string
}

type lockSQLCandidate struct {
	key        string
	label      string
	user       string
	state      string
	txID       string
	summary    string
	fullSQL    string
	isWaiter   bool
	isBlocker  bool
	blockCount int
	maxWaitSec float64
	firstOrder int
}

func appendLockWaitSQLDetails(resp *protocol.InspectRunResp, cands map[string]*lockSQLCandidate) {
	if len(cands) == 0 {
		return
	}
	ordered := make([]*lockSQLCandidate, 0, len(cands))
	for _, c := range cands {
		if strings.TrimSpace(c.fullSQL) == "" {
			continue
		}
		ordered = append(ordered, c)
	}
	if len(ordered) == 0 {
		return
	}
	roleRank := func(c *lockSQLCandidate) int {
		switch {
		case c.isBlocker && !c.isWaiter:
			return 0 // 根阻塞源
		case c.isBlocker && c.isWaiter:
			return 1 // 阻塞源(亦在等待)
		default:
			return 2 // 等待方
		}
	}
	sort.Slice(ordered, func(i, j int) bool {
		ri, rj := roleRank(ordered[i]), roleRank(ordered[j])
		if ri != rj {
			return ri < rj
		}
		if ordered[i].blockCount != ordered[j].blockCount {
			return ordered[i].blockCount > ordered[j].blockCount
		}
		if ordered[i].maxWaitSec != ordered[j].maxWaitSec {
			return ordered[i].maxWaitSec > ordered[j].maxWaitSec
		}
		return ordered[i].firstOrder < ordered[j].firstOrder
	})

	items := make([]protocol.InspectSQLItem, 0, len(ordered))
	blocks := make([]string, 0, len(ordered))
	for i, c := range ordered {
		role := "等待方"
		switch roleRank(c) {
		case 0:
			role = "根阻塞源"
		case 1:
			role = "阻塞源(亦在等待)"
		}
		var mParts []string
		if c.isBlocker {
			mParts = append(mParts, fmt.Sprintf("阻塞:%d条", c.blockCount))
		}
		if c.isWaiter {
			mParts = append(mParts, fmt.Sprintf("等待:%s", FormatSeconds(c.maxWaitSec)))
		}
		if c.txID != "" {
			mParts = append(mParts, "事务:"+c.txID)
		}
		if c.state != "" {
			mParts = append(mParts, "状态:"+c.state)
		}
		metrics := strings.Join(mParts, " · ")
		summary := c.summary
		if summary == "" {
			summary = TruncateSingleLine(c.fullSQL, 64)
		}
		items = append(items, protocol.InspectSQLItem{
			ID:      fmt.Sprintf("lock:%s", c.key),
			Label:   c.label,
			Role:    role,
			User:    c.user,
			Metrics: metrics,
			Summary: summary,
			SQL:     c.fullSQL,
		})
		hdr := fmt.Sprintf("#%d [%s · %s] · 用户:%s", i+1, role, c.label, fallbackDash(c.user))
		if metrics != "" {
			hdr += " · " + metrics
		}
		blocks = append(blocks, hdr+"\n"+preserveSQLAppendixText(c.fullSQL))
	}
	resp.SQLItems = items
	resp.Sections = append(resp.Sections, protocol.InspectTextSection{
		Title:    "锁等待与阻塞源完整 SQL 清单",
		Subtitle: "按根阻塞源优先并按会话去重，保留完整 SQL 原文（未做字面量脱敏）",
		Body:     strings.Join(blocks, "\n\n"),
		Position: "after_tables",
	})
}

type txBrief struct {
	sessionID string
	state     string
	createdAt string
}

func runOB4LockWaits(
	ctx context.Context,
	target TargetContext,
	topN, timeoutSec int,
	useSys, oracle bool,
	runner Runner,
	resp *protocol.InspectRunResp,
	start time.Time,
) (*protocol.InspectRunResp, error) {
	ch := "sys"
	var lockSQL string
	if useSys {
		lockSQL = fmt.Sprintf(`SELECT SVR_IP, SVR_PORT, TRANS_ID, TYPE, ID1, LMODE, REQUEST, CTIME, BLOCK
FROM oceanbase.GV$OB_LOCKS
WHERE TENANT_ID = %d AND BLOCK = 1
ORDER BY CTIME DESC
LIMIT %d`, target.OBTenantID, topN)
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
		} else {
			lockSQL = fmt.Sprintf(`SELECT SVR_IP, SVR_PORT, TRANS_ID, TYPE, ID1, LMODE, REQUEST, CTIME, BLOCK
FROM oceanbase.GV$OB_LOCKS
WHERE BLOCK = 1
ORDER BY CTIME DESC
LIMIT %d`, topN)
		}
	}

	lockOut, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits",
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
		resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
			Key:     "tenant_lock_waits",
			Label:   "当前锁等待",
			Status:  "ok",
			Value:   "0 条",
			Summary: "当前无锁等待阻塞",
		})
		resp.Tables = []protocol.InspectTable{
			{
				Title:   "阻塞链分析",
				Columns: []string{"等待事务", "等待会话", "等待用户", "等待时长", "锁类型/请求", "阻塞源事务", "阻塞源会话", "阻塞源用户", "阻塞源状态", "等待SQL摘要", "阻塞源SQL摘要"},
				Rows:    nil,
			},
		}
		if derr := appendRecentDeadlocks24h(ctx, false, useSys, oracle, target, ch, timeoutSec, runner, resp); derr != nil {
			return nil, derr
		}
		resp.Duration = time.Since(start).Round(time.Millisecond).String()
		return resp, nil
	}

	// Collect exact TX IDs involved in the wait graph for targeted IN lookups.
	var involvedTxIDs []string
	for _, r := range lockOut.Rows {
		if wt := cellAt(r, 2); wt != "" {
			involvedTxIDs = append(involvedTxIDs, wt)
		}
		if strings.EqualFold(cellAt(r, 3), "TX") {
			if ht := cellAt(r, 4); ht != "" {
				involvedTxIDs = append(involvedTxIDs, ht)
			}
		}
	}
	txInList, txTrunc := sqlInNumericList(involvedTxIDs, 200)
	if txTrunc {
		resp.Warnings = append(resp.Warnings, "阻塞链涉及的事务数量超过 200 个，仅对等待最久的前 200 个事务关联会话明细")
	}

	txMap := make(map[string]txBrief)
	var involvedSIDs []string
	if txInList != "" {
		var txSQL string
		if useSys {
			txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, STATE, CTX_CREATE_TIME
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TENANT_ID = %d AND TX_ID IN (%s)`, target.OBTenantID, txInList)
		} else if oracle {
			txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, STATE, CTX_CREATE_TIME
FROM SYS.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TX_ID IN (%s)`, txInList)
		} else {
			txSQL = fmt.Sprintf(`SELECT TX_ID, SESSION_ID, STATE, CTX_CREATE_TIME
FROM oceanbase.GV$OB_TRANSACTION_PARTICIPANTS
WHERE TX_ID IN (%s)`, txInList)
		}
		if txOut, terr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_lock_tx",
		}, txSQL); terr == nil {
			for _, r := range txOut.Rows {
				txID, sid := cellAt(r, 0), cellAt(r, 1)
				if txID != "" {
					txMap[txID] = txBrief{sessionID: sid, state: cellAt(r, 2), createdAt: cellAt(r, 3)}
				}
				if sid != "" {
					involvedSIDs = append(involvedSIDs, sid)
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			resp.Warnings = append(resp.Warnings, "关联事务参与者视图失败，仅展示原始锁信息: "+terr.Error())
		}
	}

	sidInList, sidTrunc := sqlInNumericList(involvedSIDs, 200)
	if sidTrunc {
		resp.Warnings = append(resp.Warnings, "阻塞链涉及的会话数量超过 200 个，仅对优先前 200 个会话关联详情")
	}
	sessByID := make(map[string]sessBrief)
	sessByTx := make(map[string]sessBrief)
	if sidInList != "" || txInList != "" {
		var matchParts []string
		if sidInList != "" {
			matchParts = append(matchParts, fmt.Sprintf("ID IN (%s)", sidInList))
		}
		if txInList != "" {
			matchParts = append(matchParts, fmt.Sprintf("TRANS_ID IN (%s)", txInList))
		}
		matchCond := strings.Join(matchParts, " OR ")
		var sessSQL string
		if useSys {
			sessSQL = fmt.Sprintf(`SELECT ID, USER, HOST, STATE, TIME, TRANS_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE TENANT = '%s' AND (%s)`, target.TenantName, matchCond)
		} else if oracle {
			sessSQL = fmt.Sprintf(`SELECT ID, "USER", HOST, STATE, TIME, TRANS_ID, INFO
FROM SYS.GV$OB_PROCESSLIST
WHERE %s`, matchCond)
		} else {
			sessSQL = fmt.Sprintf(`SELECT ID, USER, HOST, STATE, TIME, TRANS_ID, INFO
FROM oceanbase.GV$OB_PROCESSLIST
WHERE %s`, matchCond)
		}
		if sessOut, serr := runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_lock_sess",
		}, sessSQL); serr == nil {
			for _, r := range sessOut.Rows {
				sid := cellAt(r, 0)
				rawInfo := cellAt(r, 6)
				b := sessBrief{
					id: sid, user: cellAt(r, 1), host: cellAt(r, 2), state: cellAt(r, 3),
					time: cellAt(r, 4), sql: TruncateSingleLine(rawInfo, 64), fullSQL: normalizeFullSQLText(rawInfo),
				}
				if sid != "" {
					sessByID[sid] = b
				}
				if txID := cellAt(r, 5); txID != "" && txID != "0" {
					sessByTx[txID] = b
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			resp.Warnings = append(resp.Warnings, "关联会话视图失败，仅展示事务级阻塞关系: "+serr.Error())
		}
	}

	lookupSess := func(txID string) (string, sessBrief, string) {
		tb := txMap[txID]
		sid := tb.sessionID
		if sb, ok := sessByID[sid]; ok && sid != "" {
			return sid, sb, tb.state
		}
		if sb, ok := sessByTx[txID]; ok {
			if sid == "" {
				sid = sb.id
			}
			return sid, sb, tb.state
		}
		return sid, sessBrief{}, tb.state
	}

	waiterTxSet := make(map[string]bool)
	holderTxSet := make(map[string]bool)
	lockSQLCands := make(map[string]*lockSQLCandidate)
	lockSQLOrder := 0
	recordLockSQL := func(sid, txID, state string, sess sessBrief, isBlocker bool, waitSec float64) {
		if sess.fullSQL == "" {
			return
		}
		key := sid
		label := fmt.Sprintf("会话 %s", sid)
		if key == "" {
			if txID == "" {
				return
			}
			key = "tx:" + txID
			label = fmt.Sprintf("事务 %s", TruncateSingleLine(txID, 20))
		}
		c, ok := lockSQLCands[key]
		if !ok {
			lockSQLOrder++
			c = &lockSQLCandidate{
				key:        key,
				label:      label,
				user:       sess.user,
				state:      state,
				txID:       txID,
				summary:    sess.sql,
				fullSQL:    sess.fullSQL,
				firstOrder: lockSQLOrder,
			}
			lockSQLCands[key] = c
		}
		if isBlocker {
			c.isBlocker = true
			c.blockCount++
		} else {
			c.isWaiter = true
			if waitSec > c.maxWaitSec {
				c.maxWaitSec = waitSec
			}
		}
	}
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
			wSID, wSess, wTxState := lookupSess(waiterTx)
			hSID, hSess, hTxState := lookupSess(holderTx)
			wState := wSess.state
			if wTxState != "" {
				if wState != "" {
					wState += "/" + wTxState
				} else {
					wState = wTxState
				}
			}
			hState := hSess.state
			if hTxState != "" {
				if hState != "" {
					hState += "/" + hTxState
				} else {
					hState = hTxState
				}
			}
			recordLockSQL(wSID, waiterTx, wState, wSess, false, waitSec)
			recordLockSQL(hSID, holderTx, hState, hSess, true, 0)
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

	lockStatus := "warn"
	if maxWaitSec >= 10 || rootBlockers > 0 {
		lockStatus = "err"
	}
	resp.Summary = []protocol.InspectKV{
		{Label: "锁等待条目", Value: fmt.Sprintf("%d 条", len(rawRows)), Tone: "warn"},
		{Label: "受阻事务", Value: fmt.Sprintf("%d 个", len(waiterTxSet)), Tone: "warn"},
		{Label: "根阻塞源", Value: fmt.Sprintf("%d 个", rootBlockers), Tone: "err"},
		{Label: "最长等待", Value: FormatSeconds(maxWaitSec), Tone: "err"},
	}
	resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
		Key:     "tenant_lock_waits",
		Label:   "当前锁等待",
		Status:  lockStatus,
		Value:   fmt.Sprintf("%d 条 / 根阻塞 %d 个", len(rawRows), rootBlockers),
		Summary: fmt.Sprintf("受阻事务 %d 个，最长等待 %s", len(waiterTxSet), FormatSeconds(maxWaitSec)),
	})
	if len(chainRows) > 0 {
		resp.Tables = append(resp.Tables, protocol.InspectTable{
			Title:     "事务锁阻塞链分析 (TYPE=TX)",
			Columns:   []string{"等待事务", "等待会话", "等待用户", "等待时长", "锁请求", "阻塞源事务", "阻塞源会话", "阻塞源用户", "阻塞源状态", "等待SQL摘要", "阻塞源SQL摘要"},
			Align:     []string{"right", "right", "left", "right", "left", "right", "right", "left", "left", "left", "left"},
			Rows:      chainRows,
			TotalRows: len(chainRows),
		})
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "原始锁等待明细 (GV$OB_LOCKS)",
		Columns:   []string{"节点", "等待事务", "锁类型", "ID1(持锁事务/Tablet)", "持锁模式", "请求模式", "等待时长"},
		Align:     []string{"left", "right", "left", "right", "left", "left", "right"},
		Rows:      rawRows,
		Truncated: lockOut.Truncated,
		TotalRows: len(rawRows),
	})
	if derr := appendRecentDeadlocks24h(ctx, false, useSys, oracle, target, ch, timeoutSec, runner, resp); derr != nil {
		return nil, derr
	}
	appendLockWaitSQLDetails(resp, lockSQLCands)
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func runOB3LockWaits(
	ctx context.Context,
	target TargetContext,
	topN, timeoutSec int,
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
			Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits3",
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
			resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
				Key:     "tenant_lock_waits",
				Label:   "当前锁等待",
				Status:  "ok",
				Value:   "0 条",
				Summary: "当前无锁等待阻塞",
			})
			resp.Tables = []protocol.InspectTable{
				{
					Title:   "OB 3.x 行锁阻塞链",
					Columns: []string{"节点", "表ID", "等待会话", "等待用户", "等待时长", "重试次数", "阻塞源会话", "阻塞源用户", "阻塞源事务", "等待SQL摘要", "阻塞源SQL摘要"},
					Rows:    nil,
				},
			}
			if derr := appendRecentDeadlocks24h(ctx, true, true, oracle, target, "sys", timeoutSec, runner, resp); derr != nil {
				return nil, derr
			}
			resp.Duration = time.Since(start).Round(time.Millisecond).String()
			return resp, nil
		}

		// Extract exact waiter & holder session IDs for targeted IN lookup.
		var involvedSIDs []string
		for _, r := range out.Rows {
			if wSID := cellAt(r, 2); wSID != "" {
				involvedSIDs = append(involvedSIDs, wSID)
			}
			if hSID := cellAt(r, 6); hSID != "" {
				involvedSIDs = append(involvedSIDs, hSID)
			}
		}
		sessMap := make(map[string]sessBrief)
		if sidIn, sidTrunc := sqlInNumericList(involvedSIDs, 200); sidIn != "" {
			if sidTrunc {
				resp.Warnings = append(resp.Warnings, "OB 3.x 阻塞链涉及的会话数量超过 200 个，仅对优先前 200 个会话关联详情")
			}
			sessSQL := fmt.Sprintf(`SELECT id, user, host, state, time, info
FROM oceanbase.__all_virtual_processlist
WHERE tenant = '%s' AND id IN (%s)`, target.TenantName, sidIn)
			if sOut, serr := runner.Query(ctx, QueryOptions{
				Channel: "sys", Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_lock_sess3",
			}, sessSQL); serr == nil {
				for _, r := range sOut.Rows {
					if sid := cellAt(r, 0); sid != "" {
						rawInfo := cellAt(r, 5)
						sessMap[sid] = sessBrief{
							id: sid, user: cellAt(r, 1), host: cellAt(r, 2), state: cellAt(r, 3),
							time: cellAt(r, 4), sql: TruncateSingleLine(rawInfo, 64), fullSQL: normalizeFullSQLText(rawInfo),
						}
					}
				}
			} else {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				resp.Warnings = append(resp.Warnings, "关联 __all_virtual_processlist 失败，仅展示会话 ID: "+serr.Error())
			}
		}

		waiters := make(map[string]bool)
		holders := make(map[string]bool)
		lockSQLCands := make(map[string]*lockSQLCandidate)
		lockSQLOrder := 0
		recordLock3SQL := func(sid, txID string, sess sessBrief, isBlocker bool, waitSec float64) {
			if sess.fullSQL == "" || sid == "" {
				return
			}
			c, ok := lockSQLCands[sid]
			if !ok {
				lockSQLOrder++
				c = &lockSQLCandidate{
					key:        sid,
					label:      fmt.Sprintf("会话 %s", sid),
					user:       sess.user,
					state:      sess.state,
					txID:       txID,
					summary:    sess.sql,
					fullSQL:    sess.fullSQL,
					firstOrder: lockSQLOrder,
				}
				lockSQLCands[sid] = c
			}
			if isBlocker {
				c.isBlocker = true
				c.blockCount++
				if c.txID == "" && txID != "" {
					c.txID = txID
				}
			} else {
				c.isWaiter = true
				if waitSec > c.maxWaitSec {
					c.maxWaitSec = waitSec
				}
			}
		}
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
			recordLock3SQL(wSID, "", wS, false, waitSec)
			recordLock3SQL(hSID, hTx, hS, true, 0)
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
		lock3Status := "warn"
		if maxWaitSec >= 10 || roots > 0 {
			lock3Status = "err"
		}
		resp.Summary = []protocol.InspectKV{
			{Label: "锁等待条目", Value: fmt.Sprintf("%d 条", len(rows)), Tone: "warn"},
			{Label: "受阻会话", Value: fmt.Sprintf("%d 个", len(waiters)), Tone: "warn"},
			{Label: "根阻塞源", Value: fmt.Sprintf("%d 个", roots), Tone: "err"},
			{Label: "最长等待", Value: FormatSeconds(maxWaitSec), Tone: "err"},
		}
		resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
			Key:     "tenant_lock_waits",
			Label:   "当前锁等待",
			Status:  lock3Status,
			Value:   fmt.Sprintf("%d 条 / 根阻塞 %d 个", len(rows), roots),
			Summary: fmt.Sprintf("受阻会话 %d 个，最长等待 %s", len(waiters), FormatSeconds(maxWaitSec)),
		})
		resp.Tables = []protocol.InspectTable{
			{
				Title:     "OB 3.x 行锁阻塞链",
				Columns:   []string{"节点", "表ID", "等待会话", "等待用户", "等待时长", "重试次数", "阻塞源会话", "阻塞源用户", "阻塞源事务", "等待SQL摘要", "阻塞源SQL摘要"},
				Align:     []string{"left", "right", "right", "left", "right", "right", "right", "left", "left", "left", "left"},
				Rows:      rows,
				Truncated: out.Truncated,
				TotalRows: len(rows),
			},
		}
		if derr := appendRecentDeadlocks24h(ctx, true, true, oracle, target, "sys", timeoutSec, runner, resp); derr != nil {
			return nil, derr
		}
		appendLockWaitSQLDetails(resp, lockSQLCands)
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
			Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits3_ora",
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
		resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
			Key:     "tenant_lock_waits",
			Label:   "当前锁等待",
			Status:  tone,
			Value:   fmt.Sprintf("%d 条", len(out.Rows)),
			Summary: "OB 3.x Oracle 租户内降级视图 (GV$LOCK)",
		})
		resp.Tables = []protocol.InspectTable{
			{
				Title:     "锁冲突明细 (GV$LOCK)",
				Columns:   []string{"节点", "表ID", "持锁会话(SID)", "锁类型", "锁模式", "持锁耗时", "首个被阻塞会话(BLOCK)"},
				Align:     []string{"left", "right", "right", "left", "left", "right", "right"},
				Rows:      out.Rows,
				Truncated: out.Truncated,
				TotalRows: len(out.Rows),
			},
		}
		if derr := appendRecentDeadlocks24h(ctx, true, false, oracle, target, ch, timeoutSec, runner, resp); derr != nil {
			return nil, derr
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
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_lock_waits3_my",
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
	resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
		Key:     "tenant_lock_waits",
		Label:   "当前锁等待",
		Status:  tone,
		Value:   fmt.Sprintf("%d 条", len(rows)),
		Summary: "OB 3.x MySQL 租户内降级视图 (gv$lock_wait_stat)",
	})
	resp.Tables = []protocol.InspectTable{
		{
			Title:     "行锁等待明细 (gv$lock_wait_stat)",
			Columns:   []string{"节点", "表ID", "表名", "等待会话", "重试次数", "等待时长"},
			Align:     []string{"left", "right", "left", "right", "right", "right"},
			Rows:      rows,
			Truncated: out.Truncated,
			TotalRows: len(rows),
		},
	}
	if derr := appendRecentDeadlocks24h(ctx, true, false, oracle, target, ch, timeoutSec, runner, resp); derr != nil {
		return nil, derr
	}
	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func fetchLiveRequestQueueCount(
	ctx context.Context,
	ob3, useSys, oracle bool,
	target TargetContext,
	ch string,
	timeoutSec int,
	runner Runner,
) (int64, float64, bool, error) {
	var sqlStr string
	if !ob3 {
		if useSys {
			sqlStr = fmt.Sprintf(`SELECT COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.GV$SESSION_WAIT
WHERE CON_ID = %d AND EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)`, target.OBTenantID)
		} else if oracle {
			sqlStr = `SELECT COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM SYS.GV$SESSION_WAIT
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)`
		} else {
			sqlStr = `SELECT COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.GV$SESSION_WAIT
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)`
		}
	} else {
		if useSys {
			sqlStr = fmt.Sprintf(`SELECT COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.gv$session_wait
WHERE CON_ID = %d AND EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)`, target.OBTenantID)
		} else if oracle {
			sqlStr = `SELECT COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM SYS.gv$session_wait
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)`
		} else {
			sqlStr = `SELECT COUNT(*) AS WAITING_CNT, COALESCE(MAX(WAIT_TIME_MICRO), 0) AS MAX_WAIT_US
FROM oceanbase.gv$session_wait
WHERE EVENT = 'wait in request queue'
  AND (UPPER(STATE) = 'WAITING' OR TIME_REMAINING_MICRO = 0)`
		}
	}
	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "strong", TimeoutSec: timeoutSec, MaxRows: 10, Op: "inspect_tenant_live_queue_cnt",
	}, sqlStr)
	if err != nil {
		return 0, 0, false, err
	}
	if len(out.Rows) == 0 {
		return 0, 0, true, nil
	}
	return parseInt64Safe(cellAt(out.Rows[0], 0)), parseFloat64Safe(cellAt(out.Rows[0], 1)), true, nil
}

func appendRecentDeadlocks24h(
	ctx context.Context,
	ob3, useSys, oracle bool,
	target TargetContext,
	ch string,
	timeoutSec int,
	runner Runner,
	resp *protocol.InspectRunResp,
) error {
	if ob3 && !useSys {
		resp.Summary = append(resp.Summary, protocol.InspectKV{Label: "近24h死锁", Value: "-"})
		resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
			Key:     "tenant_deadlocks_24h",
			Label:   "近24h死锁",
			Status:  "warn",
			Value:   "-",
			Summary: "OB 3.x 死锁历史视图 (__all_virtual_deadlock_event_history) 仅 sys 租户可查",
		})
		resp.Warnings = append(resp.Warnings, "OB 3.x 无 sys 凭证时无法查询近 24 小时死锁历史（配置集群 sys 凭证后可查看）")
		return nil
	}

	var dlSQL string
	if !ob3 {
		if useSys {
			dlSQL = fmt.Sprintf(`SELECT EVENT_ID, REPORT_TIME, SVR_IP, CYCLE_IDX, CYCLE_SIZE, ROLE, MODULE, VISITOR, OBJECT, EXTRA_VALUE1
FROM oceanbase.CDB_OB_DEADLOCK_EVENT_HISTORY
WHERE TENANT_ID = %d
  AND REPORT_TIME >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
ORDER BY REPORT_TIME DESC, EVENT_ID DESC, CYCLE_IDX ASC
LIMIT 100`, target.OBTenantID)
		} else if oracle {
			dlSQL = `SELECT * FROM (
  SELECT EVENT_ID, TO_CHAR(REPORT_TIME, 'YYYY-MM-DD HH24:MI:SS') AS REPORT_TIME, SVR_IP,
         CYCLE_IDX, CYCLE_SIZE,
         DBMS_LOB.SUBSTR(ROLE, 64, 1) AS ROLE,
         DBMS_LOB.SUBSTR(MODULE, 128, 1) AS MODULE,
         DBMS_LOB.SUBSTR(VISITOR, 256, 1) AS VISITOR,
         DBMS_LOB.SUBSTR(OBJECT, 256, 1) AS OBJECT,
         DBMS_LOB.SUBSTR(EXTRA_VALUE1, 256, 1) AS EXTRA_VALUE1
  FROM SYS.DBA_OB_DEADLOCK_EVENT_HISTORY
  WHERE REPORT_TIME >= SYSDATE - 1
  ORDER BY REPORT_TIME DESC, EVENT_ID DESC, CYCLE_IDX ASC
) WHERE ROWNUM <= 100`
		} else {
			dlSQL = `SELECT EVENT_ID, REPORT_TIME, SVR_IP, CYCLE_IDX, CYCLE_SIZE, ROLE, MODULE, VISITOR, OBJECT, EXTRA_VALUE1
FROM oceanbase.DBA_OB_DEADLOCK_EVENT_HISTORY
WHERE REPORT_TIME >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
ORDER BY REPORT_TIME DESC, EVENT_ID DESC, CYCLE_IDX ASC
LIMIT 100`
		}
	} else {
		dlSQL = fmt.Sprintf(`SELECT event_id, report_time, svr_ip, cycle_idx, cycle_size, role, module, visitor, resource, extra_value1
FROM oceanbase.__all_virtual_deadlock_event_history
WHERE tenant_id = %d
  AND report_time >= UNIX_TIMESTAMP(DATE_SUB(NOW(), INTERVAL 24 HOUR)) * 1000000
ORDER BY report_time DESC, event_id DESC, cycle_idx ASC
LIMIT 100`, target.OBTenantID)
	}

	dlOut, derr := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_tenant_deadlocks_24h",
	}, dlSQL)
	if derr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		resp.Summary = append(resp.Summary, protocol.InspectKV{Label: "近24h死锁", Value: "-", Tone: "warn"})
		resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
			Key:     "tenant_deadlocks_24h",
			Label:   "近24h死锁",
			Status:  "warn",
			Value:   "-",
			Summary: "查询近 24 小时死锁历史失败（已降级）",
		})
		resp.Warnings = append(resp.Warnings, "查询近 24 小时死锁历史失败（对应统计显示为 -）: "+derr.Error())
		return nil
	}

	if len(dlOut.Rows) == 0 {
		resp.Summary = append(resp.Summary, protocol.InspectKV{Label: "近24h死锁", Value: "0 次", Tone: "ok"})
		resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
			Key:     "tenant_deadlocks_24h",
			Label:   "近24h死锁",
			Status:  "ok",
			Value:   "0 次",
			Summary: "近 24 小时无死锁事件",
		})
		return nil
	}

	eventSet := make(map[string]bool)
	var dlRows [][]string
	for _, r := range dlOut.Rows {
		evID := fallbackDash(cellAt(r, 0))
		if evID != "-" {
			eventSet[evID] = true
		}
		repTime := cellAt(r, 1)
		if ts, ok := parseOBTimestamp(repTime); ok {
			repTime = ts.Local().Format("2006-01-02 15:04:05")
		}
		cycleDisp := fmt.Sprintf("%s/%s", fallbackDash(cellAt(r, 3)), fallbackDash(cellAt(r, 4)))
		dlRows = append(dlRows, []string{
			evID,
			fallbackDash(repTime),
			fallbackDash(cellAt(r, 2)),
			cycleDisp,
			fallbackDash(cellAt(r, 5)),
			fallbackDash(cellAt(r, 6)),
			TruncateSingleLine(fallbackDash(cellAt(r, 7)), 48),
			TruncateSingleLine(fallbackDash(cellAt(r, 8)), 48),
			TruncateSingleLine(fallbackDash(cellAt(r, 9)), 64),
		})
	}
	evCnt := len(eventSet)
	if evCnt == 0 {
		evCnt = len(dlRows)
	}
	dlTone := "warn"
	if evCnt >= 5 {
		dlTone = "err"
	}
	dlSummaryVal := fmt.Sprintf("%d 次（%d 条节点记录）", evCnt, len(dlRows))
	resp.Summary = append(resp.Summary, protocol.InspectKV{Label: "近24h死锁", Value: dlSummaryVal, Tone: dlTone})
	resp.HealthChecks = append(resp.HealthChecks, protocol.InspectHealthCheck{
		Key:     "tenant_deadlocks_24h",
		Label:   "近24h死锁",
		Status:  dlTone,
		Value:   fmt.Sprintf("%d 次", evCnt),
		Summary: fmt.Sprintf("近 24 小时检测到 %s，请核查死锁环明细", dlSummaryVal),
	})
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     "近 24 小时死锁冲突明细",
		Subtitle:  "按上报时间倒序、环内序号升序排列（展示最近 100 条环节点记录）",
		Columns:   []string{"死锁事件ID", "上报时间", "节点", "环位/规模", "角色", "模块", "访问者/事务", "争用对象", "附加详情"},
		Align:     []string{"right", "left", "left", "right", "left", "left", "left", "left", "left"},
		Rows:      dlRows,
		Truncated: dlOut.Truncated,
		TotalRows: len(dlRows),
	})
	return nil
}

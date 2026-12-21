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
		newClusterTopologyScenario(),
		newClusterLeaderDistScenario(),
		newClusterHealthOpsScenario(),
		newClusterRecentEventsScenario(),
		newTenantTopTablesScenario(),
		newTenantDDLProgressScenario(),
		newTenantActiveSessionsScenario(),
		newTenantLockWaitsScenario(),
		newTenantResourceLoadScenario(),
		newTenantSlowSQLScenario(),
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

// isOBAtLeast checks whether obVersion is semantically >= major.minor.patch (e.g. 4.3.4).
func isOBAtLeast(obVersion string, wantMaj, wantMin, wantPatch int) bool {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(obVersion)), "v")
	if v == "" {
		return false
	}
	// Strip any suffix like "-CE" or "_BP1"
	if idx := strings.IndexAny(v, "-_ "); idx > 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	nums := [3]int{}
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return false
		}
		nums[i] = n
	}
	if nums[0] != wantMaj {
		return nums[0] > wantMaj
	}
	if nums[1] != wantMin {
		return nums[1] > wantMin
	}
	return nums[2] >= wantPatch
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
// Scenario 3: tenant_top_tables (租户 · TOP 大表统计)
// ============================================================================

type topTablesSortSpec struct {
	key        string
	label      string
	sqlOrderBy string
}

func resolveTopTablesSort(raw string) (topTablesSortSpec, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		v = "total_size"
	}
	switch v {
	case "total_size":
		return topTablesSortSpec{key: "total_size", label: "总磁盘占用", sqlOrderBy: "TOTAL_REQ_BYTES DESC, TOTAL_DATA_BYTES DESC"}, nil
	case "data_size":
		return topTablesSortSpec{key: "data_size", label: "数据占用", sqlOrderBy: "DATA_REQ_BYTES DESC, TOTAL_REQ_BYTES DESC"}, nil
	case "index_size":
		return topTablesSortSpec{key: "index_size", label: "索引占用", sqlOrderBy: "IDX_REQ_BYTES DESC, TOTAL_REQ_BYTES DESC"}, nil
	case "row_count":
		return topTablesSortSpec{key: "row_count", label: "估算行数", sqlOrderBy: "TOTAL_REQ_BYTES DESC, TOTAL_DATA_BYTES DESC"}, nil
	default:
		return topTablesSortSpec{}, fmt.Errorf("参数 sort_by 值 %q 非法，仅支持 total_size / data_size / index_size / row_count", raw)
	}
}

func recyclebinExcludeCond(dbCol, tblCol string, oracle bool) string {
	if oracle {
		// In OceanBase Oracle mode '' equals NULL; coalesce to a single space so <> never yields UNKNOWN.
		// Check both dbCol (dropped databases renamed to __recycle_$_<ts>_<id> / __RECYCLEBIN) and tblCol (dropped tables/indexes).
		return fmt.Sprintf(
			"UPPER(COALESCE(%s, ' ')) <> '__RECYCLEBIN' AND UPPER(SUBSTR(COALESCE(%s, ' '), 1, 12)) <> '__RECYCLE_$_' AND UPPER(SUBSTR(COALESCE(%s, ' '), 1, 10)) <> 'RECYCLE_$_' AND UPPER(SUBSTR(COALESCE(%s, ' '), 1, 4)) <> 'BIN$' AND UPPER(SUBSTR(COALESCE(%s, ' '), 1, 12)) <> '__RECYCLE_$_' AND UPPER(SUBSTR(COALESCE(%s, ' '), 1, 10)) <> 'RECYCLE_$_' AND UPPER(SUBSTR(COALESCE(%s, ' '), 1, 4)) <> 'BIN$'",
			dbCol, dbCol, dbCol, dbCol, tblCol, tblCol, tblCol,
		)
	}
	return fmt.Sprintf(
		"UPPER(COALESCE(%s, '')) <> '__RECYCLEBIN' AND UPPER(LEFT(COALESCE(%s, ''), 12)) <> '__RECYCLE_$_' AND UPPER(LEFT(COALESCE(%s, ''), 10)) <> 'RECYCLE_$_' AND UPPER(LEFT(COALESCE(%s, ''), 4)) <> 'BIN$' AND UPPER(LEFT(COALESCE(%s, ''), 12)) <> '__RECYCLE_$_' AND UPPER(LEFT(COALESCE(%s, ''), 10)) <> 'RECYCLE_$_' AND UPPER(LEFT(COALESCE(%s, ''), 4)) <> 'BIN$'",
		dbCol, dbCol, dbCol, dbCol, tblCol, tblCol, tblCol,
	)
}

func newTenantTopTablesScenario() BuiltinScenario {
	return BuiltinScenario{
		Key:            "tenant_top_tables",
		Name:           "TOP 大表统计",
		Scope:          "tenant",
		Category:       "存储容量",
		Description:    "按业务主表粒度归并数据、本地/全局索引与 LOB 物理占用及估算行数（自动排除回收站），附按库分布与多维排序（兼容 OB 3.x / 4.x）",
		Channel:        "sys",
		Consistency:    "weak",
		TimeoutSeconds: StorageTimeoutSeconds,
		MaxRows:        DefaultMaxRows,
		DefaultRoles:   []string{"admin", "operator", "viewer"},
		Params: []protocol.InspectParamSpec{
			{
				Name:        "sort_by",
				Label:       "排序维度",
				Type:        "string",
				Required:    false,
				Default:     "total_size",
				Description: "total_size(总磁盘占用) / data_size(数据占用) / index_size(索引占用) / row_count(估算行数)",
				Options: []protocol.InspectParamOption{
					{Value: "total_size", Label: "总磁盘占用", Description: "按数据+索引+LOB 实际磁盘分配空间倒序"},
					{Value: "data_size", Label: "数据占用", Description: "按主表及 LOB 数据磁盘占用倒序"},
					{Value: "index_size", Label: "索引占用", Description: "按二级索引（含本地/全局索引）磁盘占用倒序"},
					{Value: "row_count", Label: "估算行数", Description: "按优化器统计信息或分区估算行数倒序"},
				},
			},
			{
				Name:        "db_name",
				Label:       "库名/Schema 关键字（可选）",
				Type:        "string",
				Required:    false,
				Default:     "",
				Description: "按库名或 Oracle Schema 模糊筛选，留空统计全租户并附按库汇总",
			},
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
		},
		PreviewSQL: func(target TargetContext) []protocol.InspectSQLPreviewItem {
			return []protocol.InspectSQLPreviewItem{
				{
					Title:          "OB 4.3.4+ / 4.2.5 BP3+ 表空间视图主表+全量索引归并 (CDB/DBA_OB_TABLE_SPACE_USAGE)",
					OBVersionRange: "4.3.4+ (租户内 4.2.5 BP3+)",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "OB 4.3.4+ sys 通道优先查 CDB_OB_TABLE_SPACE_USAGE；无 sys 时 OB 4.2.5 BP3+ 优先查 DBA_OB_TABLE_SPACE_USAGE，自动排除回收站对象并将全部本地/全局索引 (__idx_<主表ID>_*) 归并回所属主表",
					SQL: `SELECT main_table_id,
       MAX(CASE WHEN obj_kind = 0 THEN DATABASE_NAME END) AS DB_NAME,
       MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) AS TBL_NAME,
       COALESCE(SUM(CASE WHEN obj_kind IN (0, 2) THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
       COALESCE(SUM(CASE WHEN obj_kind = 1 THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
       COALESCE(SUM(OCCUPY_SIZE), 0) AS TOTAL_DATA_BYTES
FROM (
  SELECT CASE
           WHEN LEFT(TABLE_NAME, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) REGEXP '^[0-9]+$'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) AS UNSIGNED)
           WHEN LEFT(TABLE_NAME, 15) = '__aux_lob_meta_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) REGEXP '^[0-9]+$'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) AS UNSIGNED)
           WHEN LEFT(TABLE_NAME, 16) = '__aux_lob_piece_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) REGEXP '^[0-9]+$'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) AS UNSIGNED)
           ELSE TABLE_ID
         END AS main_table_id,
         CASE
           WHEN LEFT(TABLE_NAME, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) REGEXP '^[0-9]+$' THEN 1
           WHEN LEFT(TABLE_NAME, 15) = '__aux_lob_meta_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) REGEXP '^[0-9]+$' THEN 2
           WHEN LEFT(TABLE_NAME, 16) = '__aux_lob_piece_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) REGEXP '^[0-9]+$' THEN 2
           ELSE 0
         END AS obj_kind,
         DATABASE_NAME, TABLE_NAME, OCCUPY_SIZE, REQUIRED_SIZE
  FROM oceanbase.CDB_OB_TABLE_SPACE_USAGE
  WHERE TENANT_ID = <tenant_id>
    AND UPPER(COALESCE(DATABASE_NAME, '')) <> '__RECYCLEBIN'
    AND UPPER(LEFT(COALESCE(DATABASE_NAME, ''), 12)) <> '__RECYCLE_$_'
    AND UPPER(LEFT(COALESCE(DATABASE_NAME, ''), 10)) <> 'RECYCLE_$_'
    AND UPPER(LEFT(COALESCE(DATABASE_NAME, ''), 4)) <> 'BIN$'
    AND UPPER(LEFT(COALESCE(TABLE_NAME, ''), 12)) <> '__RECYCLE_$_'
    AND UPPER(LEFT(COALESCE(TABLE_NAME, ''), 10)) <> 'RECYCLE_$_'
    AND UPPER(LEFT(COALESCE(TABLE_NAME, ''), 4)) <> 'BIN$'
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) IS NOT NULL
ORDER BY TOTAL_REQ_BYTES DESC, TOTAL_DATA_BYTES DESC
LIMIT 2000`,
				},
				{
					Title:          "OB 4.0~4.3.3 主表+LOB 与全量索引补充 (TABLE_LOCATIONS + __all_virtual_table)",
					OBVersionRange: "4.0~4.3.3",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "排除回收站库与表对象；因 CDB_OB_TABLE_LOCATIONS 仅稳定含全局索引，sys 通道另查 __all_virtual_table(table_type=5)+__all_virtual_tablet_to_ls+CDB_OB_TABLET_REPLICAS 补齐全部本地/全局索引物理空间",
					SQL: `SELECT t.data_table_id AS main_table_id,
       COALESCE(SUM(r.REQUIRED_SIZE), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(r.DATA_SIZE), 0) AS IDX_DATA_BYTES
FROM oceanbase.__all_virtual_table t
JOIN oceanbase.__all_virtual_table base
  ON t.tenant_id = base.tenant_id AND t.data_table_id = base.table_id
JOIN oceanbase.__all_virtual_database db
  ON base.tenant_id = db.tenant_id AND base.database_id = db.database_id
JOIN oceanbase.__all_virtual_tablet_to_ls tl
  ON t.tenant_id = tl.tenant_id AND t.table_id = tl.table_id
JOIN oceanbase.CDB_OB_TABLET_REPLICAS r
  ON tl.tenant_id = r.TENANT_ID AND tl.tablet_id = r.TABLET_ID AND tl.ls_id = r.LS_ID
JOIN oceanbase.CDB_OB_LS_LOCATIONS ls
  ON r.TENANT_ID = ls.TENANT_ID AND r.LS_ID = ls.LS_ID
 AND r.SVR_IP = ls.SVR_IP AND r.SVR_PORT = ls.SVR_PORT
WHERE t.tenant_id = <tenant_id> AND t.table_type = 5 AND base.table_type = 3 AND ls.ROLE = 'LEADER'
  AND UPPER(COALESCE(db.database_name, '')) <> '__RECYCLEBIN'
  AND UPPER(LEFT(COALESCE(db.database_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(db.database_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(db.database_name, ''), 4)) <> 'BIN$'
  AND UPPER(LEFT(COALESCE(base.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(base.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(base.table_name, ''), 4)) <> 'BIN$'
  AND UPPER(LEFT(COALESCE(t.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(t.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(t.table_name, ''), 4)) <> 'BIN$'
GROUP BY t.data_table_id
ORDER BY IDX_REQ_BYTES DESC
LIMIT 2000`,
				},
				{
					Title:          "OB 4.x Top N 表估算行数补充 (CDB_TABLES / DBA_TAB_STATISTICS)",
					OBVersionRange: "4.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "仅对 Top N 张表（按行数排序时拉取 Top 2000）查询统计信息行数 NUM_ROWS；无 sys 凭证时 MySQL 租户走 oceanbase.DBA_TAB_STATISTICS(OBJECT_TYPE='TABLE')、Oracle 租户走 SYS.DBA_TABLES",
					SQL: `SELECT OWNER, TABLE_NAME, NUM_ROWS
FROM oceanbase.CDB_TABLES
WHERE CON_ID = <tenant_id> AND OWNER IN (...) AND TABLE_NAME IN (...)`,
				},
				{
					Title:          "OB 3.x sys 通道（主表排回收站 + __all_virtual_storage_stat 补齐索引空间）",
					OBVersionRange: "3.x",
					CompatMode:     "all",
					Channel:        "sys",
					Notes:          "主表与行数取自 gv$table(table_type=3)+gv$partition(role=1) 并排除回收站库与表；另查 __all_virtual_table(table_type=5)+__all_virtual_storage_stat(role=1, store_type=1, 最新 major_version) 补齐全部索引 MAJOR SSTable 占用",
					SQL: `SELECT idx.data_table_id AS main_table_id,
       COALESCE(SUM(st.used_size), 0) AS idx_req_bytes,
       COALESCE(SUM(st.occupy_size), 0) AS idx_data_bytes
FROM oceanbase.__all_virtual_table idx
JOIN oceanbase.gv$table base
  ON idx.tenant_id = base.tenant_id AND idx.data_table_id = base.table_id
JOIN oceanbase.__all_virtual_storage_stat st
  ON idx.tenant_id = st.tenant_id AND st.table_id IN (idx.data_table_id, idx.table_id) AND idx.table_id = st.sstable_id
JOIN (
  SELECT table_id, sstable_id, partition_id, MAX(major_version) AS max_mv
  FROM oceanbase.__all_virtual_storage_stat
  WHERE tenant_id = <tenant_id> AND role = 1 AND store_type = 1
  GROUP BY table_id, sstable_id, partition_id
) mv
  ON st.table_id = mv.table_id AND st.sstable_id = mv.sstable_id
 AND st.partition_id = mv.partition_id AND st.major_version = mv.max_mv
WHERE idx.tenant_id = <tenant_id> AND idx.table_type = 5 AND base.table_type = 3 AND st.role = 1 AND st.store_type = 1
  AND UPPER(COALESCE(base.database_name, '')) <> '__RECYCLEBIN'
  AND UPPER(LEFT(COALESCE(base.database_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(base.database_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(base.database_name, ''), 4)) <> 'BIN$'
  AND UPPER(LEFT(COALESCE(base.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(base.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(base.table_name, ''), 4)) <> 'BIN$'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 4)) <> 'BIN$'
GROUP BY idx.data_table_id
ORDER BY idx_req_bytes DESC
LIMIT 2000`,
				},
			}
		},
		Run: runTenantTopTables,
	}
}

type tableSpaceItem struct {
	mainTableID    int64
	dbName         string
	tblName        string
	unitCnt        int64
	rowCount       int64
	hasRowCount    bool
	dataReqBytes   int64
	dataOccBytes   int64 // base+LOB DATA_SIZE/OCCUPY_SIZE (used to recompute totalDataBytes cleanly when index sizes are supplemented)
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

type indexSpaceEntry struct {
	reqBytes  int64
	dataBytes int64
}

func buildOB4SpaceUsageSQL(useSys, oracle bool, tenantID int64, dbFilter, orderBy string, limit int) string {
	havingDB := ""
	if dbFilter != "" {
		havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN obj_kind = 0 THEN DATABASE_NAME END)) LIKE UPPER('%%%s%%')", dbFilter)
	}
	if !useSys && oracle {
		recCond := recyclebinExcludeCond("DATABASE_NAME", "TABLE_NAME", true)
		return fmt.Sprintf(`SELECT * FROM (
  SELECT main_table_id,
         MAX(CASE WHEN obj_kind = 0 THEN DATABASE_NAME END) AS DB_NAME,
         MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) AS TBL_NAME,
         COALESCE(SUM(CASE WHEN obj_kind IN (0, 2) THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
         COALESCE(SUM(CASE WHEN obj_kind = 1 THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
         COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
         COALESCE(SUM(OCCUPY_SIZE), 0) AS TOTAL_DATA_BYTES
  FROM (
    SELECT CASE
             WHEN SUBSTR(TABLE_NAME, 1, 6) = '__idx_' AND INSTR(TABLE_NAME, '_', 7) > 7 AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 7, INSTR(TABLE_NAME, '_', 7) - 7), '^[0-9]+$')
               THEN TO_NUMBER(SUBSTR(TABLE_NAME, 7, INSTR(TABLE_NAME, '_', 7) - 7))
             WHEN SUBSTR(TABLE_NAME, 1, 15) = '__aux_lob_meta_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 16, CASE WHEN INSTR(TABLE_NAME, '_', 16) > 16 THEN INSTR(TABLE_NAME, '_', 16) - 16 ELSE LENGTH(TABLE_NAME) - 15 END), '^[0-9]+$')
               THEN TO_NUMBER(SUBSTR(TABLE_NAME, 16, CASE WHEN INSTR(TABLE_NAME, '_', 16) > 16 THEN INSTR(TABLE_NAME, '_', 16) - 16 ELSE LENGTH(TABLE_NAME) - 15 END))
             WHEN SUBSTR(TABLE_NAME, 1, 16) = '__aux_lob_piece_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 17, CASE WHEN INSTR(TABLE_NAME, '_', 17) > 17 THEN INSTR(TABLE_NAME, '_', 17) - 17 ELSE LENGTH(TABLE_NAME) - 16 END), '^[0-9]+$')
               THEN TO_NUMBER(SUBSTR(TABLE_NAME, 17, CASE WHEN INSTR(TABLE_NAME, '_', 17) > 17 THEN INSTR(TABLE_NAME, '_', 17) - 17 ELSE LENGTH(TABLE_NAME) - 16 END))
             ELSE TABLE_ID
           END AS main_table_id,
           CASE
             WHEN SUBSTR(TABLE_NAME, 1, 6) = '__idx_' AND INSTR(TABLE_NAME, '_', 7) > 7 AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 7, INSTR(TABLE_NAME, '_', 7) - 7), '^[0-9]+$') THEN 1
             WHEN SUBSTR(TABLE_NAME, 1, 15) = '__aux_lob_meta_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 16, CASE WHEN INSTR(TABLE_NAME, '_', 16) > 16 THEN INSTR(TABLE_NAME, '_', 16) - 16 ELSE LENGTH(TABLE_NAME) - 15 END), '^[0-9]+$') THEN 2
             WHEN SUBSTR(TABLE_NAME, 1, 16) = '__aux_lob_piece_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 17, CASE WHEN INSTR(TABLE_NAME, '_', 17) > 17 THEN INSTR(TABLE_NAME, '_', 17) - 17 ELSE LENGTH(TABLE_NAME) - 16 END), '^[0-9]+$') THEN 2
             ELSE 0
           END AS obj_kind,
           DATABASE_NAME, TABLE_NAME, OCCUPY_SIZE, REQUIRED_SIZE
    FROM SYS.DBA_OB_TABLE_SPACE_USAGE
    WHERE %s
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) IS NOT NULL%s
  ORDER BY %s
) WHERE ROWNUM <= %d`, recCond, havingDB, orderBy, limit)
	}
	viewName := "oceanbase.DBA_OB_TABLE_SPACE_USAGE"
	tenantCond := ""
	if useSys {
		viewName = "oceanbase.CDB_OB_TABLE_SPACE_USAGE"
		tenantCond = fmt.Sprintf("TENANT_ID = %d AND ", tenantID)
	}
	recCond := recyclebinExcludeCond("DATABASE_NAME", "TABLE_NAME", false)
	return fmt.Sprintf(`SELECT main_table_id,
       MAX(CASE WHEN obj_kind = 0 THEN DATABASE_NAME END) AS DB_NAME,
       MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) AS TBL_NAME,
       COALESCE(SUM(CASE WHEN obj_kind IN (0, 2) THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
       COALESCE(SUM(CASE WHEN obj_kind = 1 THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
       COALESCE(SUM(OCCUPY_SIZE), 0) AS TOTAL_DATA_BYTES
FROM (
  SELECT CASE
           WHEN LEFT(TABLE_NAME, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) REGEXP '^[0-9]+$'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) AS UNSIGNED)
           WHEN LEFT(TABLE_NAME, 15) = '__aux_lob_meta_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) REGEXP '^[0-9]+$'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) AS UNSIGNED)
           WHEN LEFT(TABLE_NAME, 16) = '__aux_lob_piece_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) REGEXP '^[0-9]+$'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) AS UNSIGNED)
           ELSE TABLE_ID
         END AS main_table_id,
         CASE
           WHEN LEFT(TABLE_NAME, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) REGEXP '^[0-9]+$' THEN 1
           WHEN LEFT(TABLE_NAME, 15) = '__aux_lob_meta_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) REGEXP '^[0-9]+$' THEN 2
           WHEN LEFT(TABLE_NAME, 16) = '__aux_lob_piece_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) REGEXP '^[0-9]+$' THEN 2
           ELSE 0
         END AS obj_kind,
         DATABASE_NAME, TABLE_NAME, OCCUPY_SIZE, REQUIRED_SIZE
  FROM %s
  WHERE %s%s
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) IS NOT NULL%s
ORDER BY %s
LIMIT %d`, viewName, tenantCond, recCond, havingDB, orderBy, limit)
}

func buildOB4LocationsSQL(useSys, oracle bool, tenantID int64, dbFilter, orderBy string, limit int) string {
	havingDB := ""
	if dbFilter != "" {
		havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END)) LIKE UPPER('%%%s%%')", dbFilter)
	}
	if useSys {
		recCond := recyclebinExcludeCond("loc.DATABASE_NAME", "loc.TABLE_NAME", false)
		return fmt.Sprintf(`SELECT main_table_id,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) AS TBL_NAME,
       COUNT(DISTINCT TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
       COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
       COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES,
       COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN DATA_SIZE ELSE 0 END), 0) AS DATA_OCC_BYTES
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
    AND %s
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
ORDER BY %s
LIMIT %d`, tenantID, recCond, havingDB, orderBy, limit)
	}
	if oracle {
		recCond := recyclebinExcludeCond("loc.DATABASE_NAME", "loc.TABLE_NAME", true)
		return fmt.Sprintf(`SELECT * FROM (
  SELECT main_table_id,
         MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
         MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) AS TBL_NAME,
         COUNT(DISTINCT TABLET_ID) AS TABLET_CNT,
         COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
         COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
         COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
         COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES,
         COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN DATA_SIZE ELSE 0 END), 0) AS DATA_OCC_BYTES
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
      AND %s
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
  ORDER BY %s
) WHERE ROWNUM <= %d`, recCond, havingDB, orderBy, limit)
	}
	recCond := recyclebinExcludeCond("loc.DATABASE_NAME", "loc.TABLE_NAME", false)
	return fmt.Sprintf(`SELECT main_table_id,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
       MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) AS TBL_NAME,
       COUNT(DISTINCT TABLET_ID) AS TABLET_CNT,
       COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
       COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
       COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES,
       COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN DATA_SIZE ELSE 0 END), 0) AS DATA_OCC_BYTES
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
    AND %s
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
ORDER BY %s
LIMIT %d`, recCond, havingDB, orderBy, limit)
}

func fetchOB4SysIndexSpaces(ctx context.Context, tenantID int64, timeoutSec int, runner Runner) (map[int64]indexSpaceEntry, bool, error) {
	idxSQL := fmt.Sprintf(`SELECT t.data_table_id AS main_table_id,
       COALESCE(SUM(r.REQUIRED_SIZE), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(r.DATA_SIZE), 0) AS IDX_DATA_BYTES
FROM oceanbase.__all_virtual_table t
JOIN oceanbase.__all_virtual_table base
  ON t.tenant_id = base.tenant_id AND t.data_table_id = base.table_id
JOIN oceanbase.__all_virtual_database db
  ON base.tenant_id = db.tenant_id AND base.database_id = db.database_id
JOIN oceanbase.__all_virtual_tablet_to_ls tl
  ON t.tenant_id = tl.tenant_id AND t.table_id = tl.table_id
JOIN oceanbase.CDB_OB_TABLET_REPLICAS r
  ON tl.tenant_id = r.TENANT_ID AND tl.tablet_id = r.TABLET_ID AND tl.ls_id = r.LS_ID
JOIN oceanbase.CDB_OB_LS_LOCATIONS ls
  ON r.TENANT_ID = ls.TENANT_ID AND r.LS_ID = ls.LS_ID
 AND r.SVR_IP = ls.SVR_IP AND r.SVR_PORT = ls.SVR_PORT
WHERE t.tenant_id = %d AND t.table_type = 5 AND base.table_type = 3 AND ls.ROLE = 'LEADER'
  AND %s
  AND UPPER(LEFT(COALESCE(t.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(t.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(t.table_name, ''), 4)) <> 'BIN$'
GROUP BY t.data_table_id
ORDER BY IDX_REQ_BYTES DESC
LIMIT %d`, tenantID, recyclebinExcludeCond("db.database_name", "base.table_name", false), MaxMaxRows)
	out, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_top_tables_ob4_idx",
	}, idxSQL)
	if err != nil {
		return nil, false, err
	}
	res := make(map[int64]indexSpaceEntry, len(out.Rows))
	for _, r := range out.Rows {
		tid := parseInt64Safe(cellAt(r, 0))
		if tid <= 0 {
			continue
		}
		res[tid] = indexSpaceEntry{
			reqBytes:  parseInt64Safe(cellAt(r, 1)),
			dataBytes: parseInt64Safe(cellAt(r, 2)),
		}
	}
	return res, out.Truncated || len(out.Rows) >= MaxMaxRows, nil
}

func fetchOB3SysIndexSpaces(ctx context.Context, tenantID int64, timeoutSec int, runner Runner) (map[int64]indexSpaceEntry, bool, error) {
	idxSQL := fmt.Sprintf(`SELECT idx.data_table_id AS main_table_id,
       COALESCE(SUM(st.used_size), 0) AS idx_req_bytes,
       COALESCE(SUM(st.occupy_size), 0) AS idx_data_bytes
FROM oceanbase.__all_virtual_table idx
JOIN oceanbase.gv$table base
  ON idx.tenant_id = base.tenant_id AND idx.data_table_id = base.table_id
JOIN oceanbase.__all_virtual_storage_stat st
  ON idx.tenant_id = st.tenant_id AND st.table_id IN (idx.data_table_id, idx.table_id) AND idx.table_id = st.sstable_id
JOIN (
  SELECT table_id, sstable_id, partition_id, MAX(major_version) AS max_mv
  FROM oceanbase.__all_virtual_storage_stat
  WHERE tenant_id = %d AND role = 1 AND store_type = 1
  GROUP BY table_id, sstable_id, partition_id
) mv
  ON st.table_id = mv.table_id AND st.sstable_id = mv.sstable_id
 AND st.partition_id = mv.partition_id AND st.major_version = mv.max_mv
WHERE idx.tenant_id = %d AND idx.table_type = 5 AND base.table_type = 3 AND st.role = 1 AND st.store_type = 1
  AND %s
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 4)) <> 'BIN$'
GROUP BY idx.data_table_id
ORDER BY idx_req_bytes DESC
LIMIT %d`, tenantID, tenantID, recyclebinExcludeCond("base.database_name", "base.table_name", false), MaxMaxRows)
	out, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_top_tables_ob3_idx",
	}, idxSQL)
	if err != nil {
		return nil, false, err
	}
	res := make(map[int64]indexSpaceEntry, len(out.Rows))
	for _, r := range out.Rows {
		tid := parseInt64Safe(cellAt(r, 0))
		if tid <= 0 {
			continue
		}
		res[tid] = indexSpaceEntry{
			reqBytes:  parseInt64Safe(cellAt(r, 1)),
			dataBytes: parseInt64Safe(cellAt(r, 2)),
		}
	}
	return res, out.Truncated || len(out.Rows) >= MaxMaxRows, nil
}

func sortTableSpaceItems(items []tableSpaceItem, sortKey string) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		switch sortKey {
		case "data_size":
			if a.dataReqBytes != b.dataReqBytes {
				return a.dataReqBytes > b.dataReqBytes
			}
		case "index_size":
			if a.idxReqBytes != b.idxReqBytes {
				return a.idxReqBytes > b.idxReqBytes
			}
		case "row_count":
			if a.hasRowCount != b.hasRowCount {
				return a.hasRowCount
			}
			if a.rowCount != b.rowCount {
				return a.rowCount > b.rowCount
			}
		}
		if a.totalReqBytes != b.totalReqBytes {
			return a.totalReqBytes > b.totalReqBytes
		}
		if a.totalDataBytes != b.totalDataBytes {
			return a.totalDataBytes > b.totalDataBytes
		}
		if a.dbName != b.dbName {
			return a.dbName < b.dbName
		}
		return a.tblName < b.tblName
	})
}

func runTenantTopTables(ctx context.Context, target TargetContext, params map[string]string, runner Runner) (*protocol.InspectRunResp, error) {
	start := time.Now()
	topN := int(parseInt64Safe(params["top_n"]))
	if topN <= 0 {
		topN = 20
	}
	sortSpec, err := resolveTopTablesSort(params["sort_by"])
	if err != nil {
		return nil, err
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
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			useSys = false
			resp.Warnings = append(resp.Warnings, err.Error()+"，已自动降级走租户内通道")
		}
	}

	var (
		out             *QueryOutcome
		ch              string
		mode            string // "ob4_space_usage" | "ob4_phys" | "ob3_sys" | "ob3_mysql_is" | "ob3_oracle_seg"
		indexDegraded   bool
		rollupDegraded  bool
		rowCountDegrade bool
	)

	if !ob3 {
		if useSys {
			ch = "sys"
		} else {
			ch = preferredTenantChannel(runner)
			resp.Warnings = append(resp.Warnings, "当前集群未配置 sys 凭证，已降级走租户内视图查询")
		}
		// CDB_OB_TABLE_SPACE_USAGE was introduced in OB 4.3.4; DBA_OB_TABLE_SPACE_USAGE was introduced
		// in OB 4.2.5 BP3 (4.2.5 GA~BP2 smoothly falls back to TABLE_LOCATIONS if the view is absent).
		trySpaceUsage := isOBAtLeast(target.OBVersion, 4, 3, 4) || (!useSys && isOBAtLeast(target.OBVersion, 4, 2, 5))
		if trySpaceUsage {
			suSQL := buildOB4SpaceUsageSQL(useSys, oracle, target.OBTenantID, dbFilter, sortSpec.sqlOrderBy, MaxMaxRows)
			suOut, suErr := runner.Query(ctx, QueryOptions{
				Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_tenant_top_tables",
			}, suSQL)
			if suErr == nil {
				out = suOut
				mode = "ob4_space_usage"
			} else {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				resp.Warnings = append(resp.Warnings, "表空间视图 (TABLE_SPACE_USAGE) 不可用，已自动回退 TABLE_LOCATIONS 路径: "+suErr.Error())
			}
		}
		if out == nil {
			mode = "ob4_phys"
			locSQL := buildOB4LocationsSQL(useSys, oracle, target.OBTenantID, dbFilter, sortSpec.sqlOrderBy, MaxMaxRows)
			var qerr error
			out, qerr = runner.Query(ctx, QueryOptions{
				Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_tenant_top_tables",
			}, locSQL)
			if qerr != nil {
				return nil, qerr
			}
		}
	} else if useSys {
		mode = "ob3_sys"
		ch = "sys"
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN table_type = 3 THEN database_name END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		recCond := recyclebinExcludeCond("t.database_name", "t.table_name", false)
		ob3Order := "total_req_bytes DESC, total_data_bytes DESC"
		switch sortSpec.key {
		case "data_size":
			ob3Order = "data_req_bytes DESC, total_req_bytes DESC"
		case "index_size":
			ob3Order = "idx_req_bytes DESC, total_req_bytes DESC"
		case "row_count":
			ob3Order = "row_cnt DESC, total_req_bytes DESC"
		}
		sqlStr := fmt.Sprintf(`SELECT main_table_id,
       MAX(CASE WHEN table_type = 3 THEN database_name END) AS db_name,
       MAX(CASE WHEN table_type = 3 THEN table_name END) AS tbl_name,
       COUNT(DISTINCT CASE WHEN table_type = 3 THEN partition_id END) AS part_cnt,
       COALESCE(SUM(CASE WHEN table_type = 3 THEN row_count ELSE 0 END), 0) AS row_cnt,
       COALESCE(SUM(CASE WHEN table_type = 3 THEN required_size ELSE 0 END), 0) AS data_req_bytes,
       COALESCE(SUM(CASE WHEN table_type = 5 THEN required_size ELSE 0 END), 0) AS idx_req_bytes,
       COALESCE(SUM(required_size), 0) AS total_req_bytes,
       COALESCE(SUM(data_size), 0) AS total_data_bytes,
       COALESCE(SUM(CASE WHEN table_type = 3 THEN data_size ELSE 0 END), 0) AS data_occ_bytes
FROM (
  SELECT CASE
           WHEN t.table_type = 5 AND LEFT(t.table_name, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(t.table_name, 7), '_', 1) REGEXP '^[0-9]+$'
             THEN CAST(SUBSTRING_INDEX(SUBSTRING(t.table_name, 7), '_', 1) AS UNSIGNED)
           ELSE t.table_id
         END AS main_table_id,
         t.table_type, t.database_name, t.table_name,
         p.partition_id, p.row_count, p.data_size, p.required_size
  FROM oceanbase.gv$table t
  JOIN oceanbase.gv$partition p ON t.tenant_id = p.tenant_id AND t.table_id = p.table_id
  WHERE t.tenant_id = %d AND t.table_type IN (3, 5) AND p.role = 1
    AND %s
) obj
GROUP BY main_table_id
HAVING MAX(CASE WHEN table_type = 3 THEN table_name END) IS NOT NULL%s
ORDER BY %s
LIMIT %d`, target.OBTenantID, recCond, havingDB, ob3Order, MaxMaxRows)
		var qerr error
		out, qerr = runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_tenant_top_tables",
		}, sqlStr)
		if qerr != nil {
			return nil, qerr
		}
	} else {
		ch = preferredTenantChannel(runner)
		var sqlStr string
		if oracle {
			mode = "ob3_oracle_seg"
			resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，已降级走租户内 DBA_SEGMENTS（按段对象展示，无法拆主表/索引或取行数）")
			whereParts := []string{
				recyclebinExcludeCond("OWNER", "SEGMENT_NAME", true),
			}
			if dbFilter != "" {
				whereParts = append(whereParts, fmt.Sprintf("UPPER(OWNER) LIKE UPPER('%%%s%%')", dbFilter))
			}
			sqlStr = fmt.Sprintf(`SELECT * FROM (
  SELECT OWNER, SEGMENT_NAME, SEGMENT_TYPE, COUNT(*) AS PART_CNT, COALESCE(SUM(BYTES), 0) AS TOTAL_BYTES
  FROM DBA_SEGMENTS
  WHERE %s
  GROUP BY OWNER, SEGMENT_NAME, SEGMENT_TYPE
  ORDER BY TOTAL_BYTES DESC
) WHERE ROWNUM <= %d`, strings.Join(whereParts, " AND "), MaxMaxRows)
		} else {
			mode = "ob3_mysql_is"
			resp.Warnings = append(resp.Warnings, "当前 OB 3.x 集群未配置 sys 凭证，已降级走 information_schema.TABLES（不含宏块分配空间，且 OB 该视图 INDEX_LENGTH 通常为 0）")
			recCond := recyclebinExcludeCond("TABLE_SCHEMA", "TABLE_NAME", false)
			dbClause := ""
			if dbFilter != "" {
				dbClause = fmt.Sprintf(" AND UPPER(TABLE_SCHEMA) LIKE UPPER('%%%s%%')", dbFilter)
			}
			isOrder := "TOTAL_BYTES DESC, ROW_CNT DESC"
			switch sortSpec.key {
			case "data_size":
				isOrder = "DATA_BYTES DESC, TOTAL_BYTES DESC"
			case "index_size":
				isOrder = "IDX_BYTES DESC, TOTAL_BYTES DESC"
			case "row_count":
				isOrder = "ROW_CNT DESC, TOTAL_BYTES DESC"
			}
			sqlStr = fmt.Sprintf(`SELECT TABLE_SCHEMA, TABLE_NAME,
       COALESCE(TABLE_ROWS, 0) AS ROW_CNT,
       COALESCE(DATA_LENGTH, 0) AS DATA_BYTES,
       COALESCE(INDEX_LENGTH, 0) AS IDX_BYTES,
       COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS TOTAL_BYTES
FROM information_schema.TABLES
WHERE TABLE_SCHEMA NOT IN ('information_schema', 'oceanbase', 'mysql', 'SYS', 'performance_schema')
  AND %s%s
ORDER BY %s
LIMIT %d`, recCond, dbClause, isOrder, MaxMaxRows)
		}
		var qerr error
		out, qerr = runner.Query(ctx, QueryOptions{
			Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: MaxMaxRows, Op: "inspect_tenant_top_tables",
		}, sqlStr)
		if qerr != nil {
			return nil, qerr
		}
	}

	resp.ExecutedChannel = out.ExecutedChannel
	resp.ReadConsistency = out.ReadConsistency

	items := make([]tableSpaceItem, 0, len(out.Rows))
	for _, r := range out.Rows {
		switch mode {
		case "ob4_space_usage":
			items = append(items, tableSpaceItem{
				mainTableID:    parseInt64Safe(cellAt(r, 0)),
				dbName:         cellAt(r, 1),
				tblName:        cellAt(r, 2),
				dataReqBytes:   parseInt64Safe(cellAt(r, 3)),
				idxReqBytes:    parseInt64Safe(cellAt(r, 4)),
				totalReqBytes:  parseInt64Safe(cellAt(r, 5)),
				totalDataBytes: parseInt64Safe(cellAt(r, 6)),
			})
		case "ob4_phys":
			dataOcc := parseInt64Safe(cellAt(r, 8))
			totData := parseInt64Safe(cellAt(r, 7))
			if len(r) < 9 {
				dataOcc = totData
			}
			items = append(items, tableSpaceItem{
				mainTableID:    parseInt64Safe(cellAt(r, 0)),
				dbName:         cellAt(r, 1),
				tblName:        cellAt(r, 2),
				unitCnt:        parseInt64Safe(cellAt(r, 3)),
				dataReqBytes:   parseInt64Safe(cellAt(r, 4)),
				idxReqBytes:    parseInt64Safe(cellAt(r, 5)),
				totalReqBytes:  parseInt64Safe(cellAt(r, 6)),
				totalDataBytes: totData,
				dataOccBytes:   dataOcc,
			})
		case "ob3_sys":
			dataOcc := parseInt64Safe(cellAt(r, 9))
			totData := parseInt64Safe(cellAt(r, 8))
			if len(r) < 10 {
				dataOcc = totData
			}
			items = append(items, tableSpaceItem{
				mainTableID:    parseInt64Safe(cellAt(r, 0)),
				dbName:         cellAt(r, 1),
				tblName:        cellAt(r, 2),
				unitCnt:        parseInt64Safe(cellAt(r, 3)),
				rowCount:       parseInt64Safe(cellAt(r, 4)),
				hasRowCount:    true,
				dataReqBytes:   parseInt64Safe(cellAt(r, 5)),
				idxReqBytes:    parseInt64Safe(cellAt(r, 6)),
				totalReqBytes:  parseInt64Safe(cellAt(r, 7)),
				totalDataBytes: totData,
				dataOccBytes:   dataOcc,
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

	// Supplement complete local+global index physical sizes when using TABLE_LOCATIONS (OB 4.0~4.3.3) or OB 3.x gv$partition.
	if mode == "ob4_phys" && len(items) > 0 {
		if useSys {
			idxMap, idxTrunc, ierr := fetchOB4SysIndexSpaces(ctx, target.OBTenantID, timeoutSec, runner)
			if ierr != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				indexDegraded = true
				resp.Warnings = append(resp.Warnings, "补充 OB 4.x 本地索引空间 (__all_virtual_table) 失败，当前索引列可能仅含全局索引: "+ierr.Error())
			} else {
				for i := range items {
					if ent, ok := idxMap[items[i].mainTableID]; ok {
						items[i].idxReqBytes = ent.reqBytes
						items[i].totalReqBytes = items[i].dataReqBytes + ent.reqBytes
						items[i].totalDataBytes = items[i].dataOccBytes + ent.dataBytes
					}
				}
				if idxTrunc {
					indexDegraded = true
					resp.Warnings = append(resp.Warnings, fmt.Sprintf("该租户带索引的表超过 %d 张，本地索引补查已按索引占用倒序截断，部分小索引表可能未计入", MaxMaxRows))
				}
			}
		} else {
			resp.Warnings = append(resp.Warnings, "当前未配置 sys 凭证且 TABLE_SPACE_USAGE 不可用，DBA_OB_TABLE_LOCATIONS 可能仅覆盖全局索引，局部索引空间需 OB 4.2.5 BP3+/4.3.4+ 或 sys 通道")
		}
	} else if mode == "ob3_sys" && len(items) > 0 {
		idxMap, idxTrunc, ierr := fetchOB3SysIndexSpaces(ctx, target.OBTenantID, timeoutSec, runner)
		if ierr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			indexDegraded = true
			resp.Warnings = append(resp.Warnings, "补充 OB 3.x 索引 SSTable 占用 (__all_virtual_storage_stat) 失败，索引占用可能偏低或为 0: "+ierr.Error())
		} else {
			for i := range items {
				if ent, ok := idxMap[items[i].mainTableID]; ok && (ent.reqBytes > 0 || ent.dataBytes > 0) {
					items[i].idxReqBytes = ent.reqBytes
					items[i].totalReqBytes = items[i].dataReqBytes + ent.reqBytes
					items[i].totalDataBytes = items[i].dataOccBytes + ent.dataBytes
				}
			}
			if idxTrunc {
				indexDegraded = true
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("该租户带索引的表超过 %d 张，OB 3.x 索引补查已按索引占用倒序截断，部分小索引表可能未计入", MaxMaxRows))
			}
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
		if exactDBs, rollupTruncated, rollupIdxDegraded, derr := fetchExactDBRollup(ctx, mode, useSys, oracle, target, dbFilter, ch, timeoutSec, runner); derr == nil && len(exactDBs) > 0 {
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
			if rollupIdxDegraded {
				indexDegraded = true
				resp.Warnings = append(resp.Warnings, "按库空间汇总补充本地索引占用失败，顶部汇总与按库分布中的索引占用可能偏低")
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			rollupDegraded = true
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("该范围内业务表数量超过 %d 张，摘要汇总与库分布基于前 %d 张大表统计", MaxMaxRows, len(items)))
		}
		if sortSpec.key == "row_count" || (mode == "ob4_phys" && sortSpec.key == "index_size") {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("该范围内业务表数量超过 %d 张，当前按%s排序仅在前 %d 张大表子集内计算", MaxMaxRows, sortSpec.label, len(items)))
		}
	}

	isOB4Mode := mode == "ob4_space_usage" || mode == "ob4_phys"
	if isOB4Mode && sortSpec.key == "row_count" && len(items) > 0 {
		// Fetch tenant-wide top row counts before sorting & slicing Top N so row_count sorting is accurate.
		if rowMap, rerr := fetchOB4TopRowCountsByOrder(ctx, useSys, oracle, target, dbFilter, ch, timeoutSec, runner); rerr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			rowCountDegrade = true
			resp.Warnings = append(resp.Warnings, "按估算行数查询优化器统计信息失败（已按总磁盘占用排序，行数显示为 -）: "+rerr.Error())
		} else {
			for i := range items {
				exactKey := items[i].dbName + "|" + items[i].tblName
				lowerKey := strings.ToLower(exactKey)
				if rc, ok := rowMap[exactKey]; ok {
					items[i].rowCount = rc
					items[i].hasRowCount = true
				} else if rc, ok := rowMap[lowerKey]; ok {
					items[i].rowCount = rc
					items[i].hasRowCount = true
				}
			}
		}
	}

	sortTableSpaceItems(items, sortSpec.key)

	topItems := items
	if len(topItems) > topN {
		topItems = topItems[:topN]
	}

	// For OB 4.x non-row_count sorts, fetch optimizer NUM_ROWS only for the Top N tables (fast, non-blocking).
	if isOB4Mode && sortSpec.key != "row_count" && len(topItems) > 0 {
		if rowMap, rerr := fetchOB4TopTableRowCounts(ctx, useSys, oracle, target, topItems, ch, timeoutSec, runner); rerr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			rowCountDegrade = true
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
	} else if isOB4Mode && sortSpec.key == "row_count" && !rowCountDegrade && len(topItems) > 0 {
		missingStats := 0
		for _, it := range topItems {
			if !it.hasRowCount {
				missingStats++
			}
		}
		if missingStats > 0 {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("Top %d 中有 %d 张表暂无优化器统计信息行数（按估算行数排序时排在末尾显示为 -）", len(topItems), missingStats))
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
	case "ob4_space_usage":
		cols = []string{"排名", "库/Schema", "表名", "估算行数", "数据占用(磁盘)", "索引占用(磁盘)", "总占用(磁盘)", "压缩数据量"}
		align = []string{"right", "left", "left", "right", "right", "right", "right", "right"}
		for i, it := range topItems {
			rowDisp := "-"
			if it.hasRowCount {
				rowDisp = FormatCount(it.rowCount)
			}
			rows = append(rows, []string{
				strconv.Itoa(i + 1), it.dbName, it.tblName, rowDisp,
				FormatBytes(it.dataReqBytes), FormatBytes(it.idxReqBytes),
				FormatBytes(it.totalReqBytes), FormatBytes(it.totalDataBytes),
			})
		}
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

	scopeLabel := "全租户（已排除回收站）"
	if dbFilter != "" {
		scopeLabel = fmt.Sprintf("库匹配 %q（已排除回收站）", dbFilter)
	}
	tableCountText := fmt.Sprintf("%d 张（展示 Top %d）", scopeTableCount, len(topItems))
	if !exactScopeTotals {
		tableCountText = fmt.Sprintf(">= %d 张（展示 Top %d）", scopeTableCount, len(topItems))
	}
	topPct := "-"
	if scopeTotalReq > 0 {
		pct := float64(topTotalBytes) * 100.0 / float64(scopeTotalReq)
		if pct > 100.0 {
			pct = 100.0
		}
		topPct = fmt.Sprintf("%.1f%%", pct)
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

	sub := fmt.Sprintf("按%s倒序 · 已排除回收站对象，本地/全局索引与 LOB 已归并至所属主表", sortSpec.label)
	if mode == "ob4_space_usage" {
		hasOccupyLarger := scopeTotalData > scopeTotalReq
		if !hasOccupyLarger {
			for _, it := range topItems {
				if it.totalDataBytes > it.totalReqBytes {
					hasOccupyLarger = true
					break
				}
			}
		}
		if hasOccupyLarger {
			sub += " · 多版本基线下压缩数据量(OCCUPY_SIZE)可能大于磁盘占用(REQUIRED_SIZE)，空间口径以磁盘占用为准"
		}
	} else if mode == "ob3_mysql_is" {
		sub = fmt.Sprintf("按%s倒序 · 来源 information_schema.TABLES（已排除回收站）", sortSpec.label)
	} else if mode == "ob3_oracle_seg" {
		sub = "按 DBA_SEGMENTS.BYTES 倒序（已排除回收站）"
	}
	if dbFilter != "" {
		sub += fmt.Sprintf(" · 筛选条件: 库/Schema 含 %q", dbFilter)
	}
	resp.Tables = append(resp.Tables, protocol.InspectTable{
		Title:     fmt.Sprintf("TOP %d 大表空间排行（按%s）", topN, sortSpec.label),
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

	topTableNote := "无业务表"
	if len(topItems) > 0 {
		topTableNote = fmt.Sprintf("最大表 %s.%s (%s)", fallbackDash(topItems[0].dbName), topItems[0].tblName, FormatBytes(topItems[0].totalReqBytes))
	}
	storageStatus := "ok"
	storageSummary := fmt.Sprintf("%s · %s · %s", scopeLabel, tableCountText, topTableNote)
	if rollupDegraded || rowCountDegrade || indexDegraded {
		storageStatus = "warn"
		storageSummary += "（部分辅助汇总/索引或估算行数降级）"
	}
	resp.HealthChecks = []protocol.InspectHealthCheck{
		{
			Key:     "tenant_storage_top",
			Label:   "租户空间容量",
			Status:  storageStatus,
			Value:   FormatBytes(scopeTotalReq),
			Summary: storageSummary,
		},
	}

	resp.Duration = time.Since(start).Round(time.Millisecond).String()
	return resp, nil
}

func fetchOB4TopRowCountsByOrder(
	ctx context.Context,
	useSys, oracle bool,
	target TargetContext,
	dbFilter, ch string,
	timeoutSec int,
	runner Runner,
) (map[string]int64, error) {
	dbClause := ""
	if dbFilter != "" {
		dbClause = fmt.Sprintf(" AND UPPER(OWNER) LIKE UPPER('%%%s%%')", dbFilter)
	}
	var rowSQL string
	if useSys {
		recCond := recyclebinExcludeCond("OWNER", "TABLE_NAME", false)
		rowSQL = fmt.Sprintf(`SELECT OWNER, TABLE_NAME, NUM_ROWS
FROM oceanbase.CDB_TABLES
WHERE CON_ID = %d AND NUM_ROWS IS NOT NULL AND %s%s
ORDER BY NUM_ROWS DESC
LIMIT %d`, target.OBTenantID, recCond, dbClause, MaxMaxRows)
	} else if oracle {
		recCond := recyclebinExcludeCond("OWNER", "TABLE_NAME", true)
		rowSQL = fmt.Sprintf(`SELECT * FROM (
  SELECT OWNER, TABLE_NAME, NUM_ROWS
  FROM SYS.DBA_TABLES
  WHERE NUM_ROWS IS NOT NULL AND %s%s
  ORDER BY NUM_ROWS DESC
) WHERE ROWNUM <= %d`, recCond, dbClause, MaxMaxRows)
	} else {
		recCond := recyclebinExcludeCond("OWNER", "TABLE_NAME", false)
		rowSQL = fmt.Sprintf(`SELECT OWNER, TABLE_NAME, NUM_ROWS
FROM oceanbase.DBA_TAB_STATISTICS
WHERE OBJECT_TYPE = 'TABLE' AND NUM_ROWS IS NOT NULL AND %s%s
ORDER BY NUM_ROWS DESC
LIMIT %d`, recCond, dbClause, MaxMaxRows)
	}
	qTimeout := timeoutSec
	if qTimeout > 25 {
		qTimeout = 25
	}
	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: qTimeout, MaxRows: MaxMaxRows, Op: "inspect_top_tables_rows_order",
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
) ([]dbSpaceSummary, bool, bool, error) {
	var rollupSQL string
	switch mode {
	case "ob4_space_usage":
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN obj_kind = 0 THEN DATABASE_NAME END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		if !useSys && oracle {
			recCond := recyclebinExcludeCond("DATABASE_NAME", "TABLE_NAME", true)
			rollupSQL = fmt.Sprintf(`SELECT DB_NAME, COUNT(*) AS TBL_CNT,
       COALESCE(SUM(DATA_REQ_BYTES), 0) AS DATA_REQ,
       COALESCE(SUM(IDX_REQ_BYTES), 0) AS IDX_REQ,
       COALESCE(SUM(TOTAL_REQ_BYTES), 0) AS TOTAL_REQ,
       COALESCE(SUM(TOTAL_DATA_BYTES), 0) AS TOTAL_DATA
FROM (
  SELECT main_table_id,
         MAX(CASE WHEN obj_kind = 0 THEN DATABASE_NAME END) AS DB_NAME,
         COALESCE(SUM(CASE WHEN obj_kind IN (0, 2) THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
         COALESCE(SUM(CASE WHEN obj_kind = 1 THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
         COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
         COALESCE(SUM(OCCUPY_SIZE), 0) AS TOTAL_DATA_BYTES
  FROM (
    SELECT CASE
             WHEN SUBSTR(TABLE_NAME, 1, 6) = '__idx_' AND INSTR(TABLE_NAME, '_', 7) > 7 AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 7, INSTR(TABLE_NAME, '_', 7) - 7), '^[0-9]+$')
               THEN TO_NUMBER(SUBSTR(TABLE_NAME, 7, INSTR(TABLE_NAME, '_', 7) - 7))
             WHEN SUBSTR(TABLE_NAME, 1, 15) = '__aux_lob_meta_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 16, CASE WHEN INSTR(TABLE_NAME, '_', 16) > 16 THEN INSTR(TABLE_NAME, '_', 16) - 16 ELSE LENGTH(TABLE_NAME) - 15 END), '^[0-9]+$')
               THEN TO_NUMBER(SUBSTR(TABLE_NAME, 16, CASE WHEN INSTR(TABLE_NAME, '_', 16) > 16 THEN INSTR(TABLE_NAME, '_', 16) - 16 ELSE LENGTH(TABLE_NAME) - 15 END))
             WHEN SUBSTR(TABLE_NAME, 1, 16) = '__aux_lob_piece_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 17, CASE WHEN INSTR(TABLE_NAME, '_', 17) > 17 THEN INSTR(TABLE_NAME, '_', 17) - 17 ELSE LENGTH(TABLE_NAME) - 16 END), '^[0-9]+$')
               THEN TO_NUMBER(SUBSTR(TABLE_NAME, 17, CASE WHEN INSTR(TABLE_NAME, '_', 17) > 17 THEN INSTR(TABLE_NAME, '_', 17) - 17 ELSE LENGTH(TABLE_NAME) - 16 END))
             ELSE TABLE_ID
           END AS main_table_id,
           CASE
             WHEN SUBSTR(TABLE_NAME, 1, 6) = '__idx_' AND INSTR(TABLE_NAME, '_', 7) > 7 AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 7, INSTR(TABLE_NAME, '_', 7) - 7), '^[0-9]+$') THEN 1
             WHEN SUBSTR(TABLE_NAME, 1, 15) = '__aux_lob_meta_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 16, CASE WHEN INSTR(TABLE_NAME, '_', 16) > 16 THEN INSTR(TABLE_NAME, '_', 16) - 16 ELSE LENGTH(TABLE_NAME) - 15 END), '^[0-9]+$') THEN 2
             WHEN SUBSTR(TABLE_NAME, 1, 16) = '__aux_lob_piece_' AND REGEXP_LIKE(SUBSTR(TABLE_NAME, 17, CASE WHEN INSTR(TABLE_NAME, '_', 17) > 17 THEN INSTR(TABLE_NAME, '_', 17) - 17 ELSE LENGTH(TABLE_NAME) - 16 END), '^[0-9]+$') THEN 2
             ELSE 0
           END AS obj_kind,
           DATABASE_NAME, TABLE_NAME, OCCUPY_SIZE, REQUIRED_SIZE
    FROM SYS.DBA_OB_TABLE_SPACE_USAGE
    WHERE %s
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) IS NOT NULL%s
) agg
GROUP BY DB_NAME
ORDER BY TOTAL_REQ DESC`, recCond, havingDB)
		} else {
			viewName := "oceanbase.DBA_OB_TABLE_SPACE_USAGE"
			tenantCond := ""
			if useSys {
				viewName = "oceanbase.CDB_OB_TABLE_SPACE_USAGE"
				tenantCond = fmt.Sprintf("TENANT_ID = %d AND ", target.OBTenantID)
			}
			recCond := recyclebinExcludeCond("DATABASE_NAME", "TABLE_NAME", false)
			rollupSQL = fmt.Sprintf(`SELECT DB_NAME, COUNT(*) AS TBL_CNT,
       COALESCE(SUM(DATA_REQ_BYTES), 0) AS DATA_REQ,
       COALESCE(SUM(IDX_REQ_BYTES), 0) AS IDX_REQ,
       COALESCE(SUM(TOTAL_REQ_BYTES), 0) AS TOTAL_REQ,
       COALESCE(SUM(TOTAL_DATA_BYTES), 0) AS TOTAL_DATA
FROM (
  SELECT main_table_id,
         MAX(CASE WHEN obj_kind = 0 THEN DATABASE_NAME END) AS DB_NAME,
         COALESCE(SUM(CASE WHEN obj_kind IN (0, 2) THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
         COALESCE(SUM(CASE WHEN obj_kind = 1 THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
         COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
         COALESCE(SUM(OCCUPY_SIZE), 0) AS TOTAL_DATA_BYTES
  FROM (
    SELECT CASE
             WHEN LEFT(TABLE_NAME, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) REGEXP '^[0-9]+$'
               THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) AS UNSIGNED)
             WHEN LEFT(TABLE_NAME, 15) = '__aux_lob_meta_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) REGEXP '^[0-9]+$'
               THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) AS UNSIGNED)
             WHEN LEFT(TABLE_NAME, 16) = '__aux_lob_piece_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) REGEXP '^[0-9]+$'
               THEN CAST(SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) AS UNSIGNED)
             ELSE TABLE_ID
           END AS main_table_id,
           CASE
             WHEN LEFT(TABLE_NAME, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 7), '_', 1) REGEXP '^[0-9]+$' THEN 1
             WHEN LEFT(TABLE_NAME, 15) = '__aux_lob_meta_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 16), '_', 1) REGEXP '^[0-9]+$' THEN 2
             WHEN LEFT(TABLE_NAME, 16) = '__aux_lob_piece_' AND SUBSTRING_INDEX(SUBSTRING(TABLE_NAME, 17), '_', 1) REGEXP '^[0-9]+$' THEN 2
             ELSE 0
           END AS obj_kind,
           DATABASE_NAME, TABLE_NAME, OCCUPY_SIZE, REQUIRED_SIZE
    FROM %s
    WHERE %s%s
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN obj_kind = 0 THEN TABLE_NAME END) IS NOT NULL%s
) agg
GROUP BY DB_NAME
ORDER BY TOTAL_REQ DESC`, viewName, tenantCond, recCond, havingDB)
		}
	case "ob4_phys":
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		locView, repView, tenantCond := "oceanbase.CDB_OB_TABLE_LOCATIONS", "oceanbase.CDB_OB_TABLET_REPLICAS", fmt.Sprintf("loc.TENANT_ID = %d AND ", target.OBTenantID)
		joinTenant := "loc.TENANT_ID = r.TENANT_ID AND "
		useOracleSyntax := false
		if !useSys {
			tenantCond = ""
			joinTenant = ""
			if oracle {
				locView, repView = "SYS.DBA_OB_TABLE_LOCATIONS", "SYS.DBA_OB_TABLET_REPLICAS"
				useOracleSyntax = true
			} else {
				locView, repView = "oceanbase.DBA_OB_TABLE_LOCATIONS", "oceanbase.DBA_OB_TABLET_REPLICAS"
			}
		}
		recCond := recyclebinExcludeCond("loc.DATABASE_NAME", "loc.TABLE_NAME", useOracleSyntax)
		rollupSQL = fmt.Sprintf(`SELECT DB_NAME, COUNT(*) AS TBL_CNT,
       COALESCE(SUM(DATA_REQ_BYTES), 0) AS DATA_REQ,
       COALESCE(SUM(IDX_REQ_BYTES), 0) AS IDX_REQ,
       COALESCE(SUM(TOTAL_REQ_BYTES), 0) AS TOTAL_REQ,
       COALESCE(SUM(TOTAL_DATA_BYTES), 0) AS TOTAL_DATA,
       COALESCE(SUM(DATA_OCC_BYTES), 0) AS DATA_OCC
FROM (
  SELECT main_table_id,
         MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN DATABASE_NAME END) AS DB_NAME,
         COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN REQUIRED_SIZE ELSE 0 END), 0) AS DATA_REQ_BYTES,
         COALESCE(SUM(CASE WHEN TABLE_TYPE = 'INDEX' THEN REQUIRED_SIZE ELSE 0 END), 0) AS IDX_REQ_BYTES,
         COALESCE(SUM(REQUIRED_SIZE), 0) AS TOTAL_REQ_BYTES,
         COALESCE(SUM(DATA_SIZE), 0) AS TOTAL_DATA_BYTES,
         COALESCE(SUM(CASE WHEN TABLE_TYPE IN ('USER TABLE', 'LOB AUX TABLE') THEN DATA_SIZE ELSE 0 END), 0) AS DATA_OCC_BYTES
  FROM (
    SELECT COALESCE(loc.DATA_TABLE_ID, loc.TABLE_ID) AS main_table_id,
           loc.DATABASE_NAME, loc.TABLE_NAME, loc.TABLE_TYPE, r.DATA_SIZE, r.REQUIRED_SIZE
    FROM %s loc
    JOIN %s r
      ON %sloc.TABLET_ID = r.TABLET_ID AND loc.SVR_IP = r.SVR_IP
     AND loc.SVR_PORT = r.SVR_PORT AND loc.LS_ID = r.LS_ID
    WHERE %sloc.ROLE = 'LEADER' AND loc.TABLE_TYPE IN ('USER TABLE', 'INDEX', 'LOB AUX TABLE')
      AND %s
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN TABLE_TYPE = 'USER TABLE' THEN TABLE_NAME END) IS NOT NULL%s
) agg
GROUP BY DB_NAME
ORDER BY TOTAL_REQ DESC`, locView, repView, joinTenant, tenantCond, recCond, havingDB)
	case "ob3_sys":
		havingDB := ""
		if dbFilter != "" {
			havingDB = fmt.Sprintf(" AND UPPER(MAX(CASE WHEN table_type = 3 THEN database_name END)) LIKE UPPER('%%%s%%')", dbFilter)
		}
		recCond := recyclebinExcludeCond("t.database_name", "t.table_name", false)
		rollupSQL = fmt.Sprintf(`SELECT db_name, COUNT(*) AS tbl_cnt,
       COALESCE(SUM(data_req_bytes), 0), COALESCE(SUM(idx_req_bytes), 0),
       COALESCE(SUM(total_req_bytes), 0), COALESCE(SUM(total_data_bytes), 0),
       COALESCE(SUM(data_occ_bytes), 0)
FROM (
  SELECT main_table_id,
         MAX(CASE WHEN table_type = 3 THEN database_name END) AS db_name,
         COALESCE(SUM(CASE WHEN table_type = 3 THEN required_size ELSE 0 END), 0) AS data_req_bytes,
         COALESCE(SUM(CASE WHEN table_type = 5 THEN required_size ELSE 0 END), 0) AS idx_req_bytes,
         COALESCE(SUM(required_size), 0) AS total_req_bytes,
         COALESCE(SUM(data_size), 0) AS total_data_bytes,
         COALESCE(SUM(CASE WHEN table_type = 3 THEN data_size ELSE 0 END), 0) AS data_occ_bytes
  FROM (
    SELECT CASE
             WHEN t.table_type = 5 AND LEFT(t.table_name, 6) = '__idx_' AND SUBSTRING_INDEX(SUBSTRING(t.table_name, 7), '_', 1) REGEXP '^[0-9]+$'
               THEN CAST(SUBSTRING_INDEX(SUBSTRING(t.table_name, 7), '_', 1) AS UNSIGNED)
             ELSE t.table_id
           END AS main_table_id,
           t.table_type, t.database_name, t.table_name, p.data_size, p.required_size
    FROM oceanbase.gv$table t
    JOIN oceanbase.gv$partition p ON t.tenant_id = p.tenant_id AND t.table_id = p.table_id
    WHERE t.tenant_id = %d AND t.table_type IN (3, 5) AND p.role = 1
      AND %s
  ) obj
  GROUP BY main_table_id
  HAVING MAX(CASE WHEN table_type = 3 THEN table_name END) IS NOT NULL%s
) agg
GROUP BY db_name
ORDER BY 5 DESC`, target.OBTenantID, recCond, havingDB)
	default:
		return nil, false, false, fmt.Errorf("skip exact rollup for fallback mode")
	}

	out, err := runner.Query(ctx, QueryOptions{
		Channel: ch, Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_top_tables_db_rollup",
	}, rollupSQL)
	if err != nil {
		return nil, false, false, err
	}
	res := make([]dbSpaceSummary, 0, len(out.Rows))
	dataOccByDB := make(map[string]int64, len(out.Rows))
	for _, r := range out.Rows {
		dbName := cellAt(r, 0)
		totData := parseInt64Safe(cellAt(r, 5))
		dataOcc := totData
		if len(r) >= 7 {
			dataOcc = parseInt64Safe(cellAt(r, 6))
		}
		dataOccByDB[dbName] = dataOcc
		res = append(res, dbSpaceSummary{
			dbName:         dbName,
			tableCount:     parseInt64Safe(cellAt(r, 1)),
			dataReqBytes:   parseInt64Safe(cellAt(r, 2)),
			idxReqBytes:    parseInt64Safe(cellAt(r, 3)),
			totalReqBytes:  parseInt64Safe(cellAt(r, 4)),
			totalDataBytes: totData,
		})
	}

	// Merge complete per-DB index sizes when exact rollup came from OB 4.0~4.3.3 TABLE_LOCATIONS or OB 3.x gv$partition.
	idxDegraded := false
	if useSys && (mode == "ob4_phys" || mode == "ob3_sys") && len(res) > 0 {
		dbIdxMap, idxTrunc, idxErr := fetchExactDBIndexRollup(ctx, mode, target.OBTenantID, dbFilter, timeoutSec, runner)
		if idxErr != nil {
			if ctx.Err() != nil {
				return nil, false, false, ctx.Err()
			}
			idxDegraded = true
		} else {
			if idxTrunc {
				idxDegraded = true
			}
			for i := range res {
				if ent, ok := dbIdxMap[res[i].dbName]; ok {
					res[i].idxReqBytes = ent.reqBytes
					res[i].totalReqBytes = res[i].dataReqBytes + ent.reqBytes
					res[i].totalDataBytes = dataOccByDB[res[i].dbName] + ent.dataBytes
				}
			}
			sort.Slice(res, func(i, j int) bool {
				if res[i].totalReqBytes != res[j].totalReqBytes {
					return res[i].totalReqBytes > res[j].totalReqBytes
				}
				return res[i].dbName < res[j].dbName
			})
		}
	}
	return res, out.Truncated, idxDegraded, nil
}

func fetchExactDBIndexRollup(
	ctx context.Context,
	mode string,
	tenantID int64,
	dbFilter string,
	timeoutSec int,
	runner Runner,
) (map[string]indexSpaceEntry, bool, error) {
	dbClause := ""
	var sqlStr string
	switch mode {
	case "ob4_phys":
		if dbFilter != "" {
			dbClause = fmt.Sprintf(" AND UPPER(db.database_name) LIKE UPPER('%%%s%%')", dbFilter)
		}
		sqlStr = fmt.Sprintf(`SELECT db.database_name AS DB_NAME,
       COALESCE(SUM(r.REQUIRED_SIZE), 0) AS IDX_REQ_BYTES,
       COALESCE(SUM(r.DATA_SIZE), 0) AS IDX_DATA_BYTES
FROM oceanbase.__all_virtual_table idx
JOIN oceanbase.__all_virtual_table base
  ON idx.tenant_id = base.tenant_id AND idx.data_table_id = base.table_id
JOIN oceanbase.__all_virtual_database db
  ON base.tenant_id = db.tenant_id AND base.database_id = db.database_id
JOIN oceanbase.__all_virtual_tablet_to_ls tl
  ON idx.tenant_id = tl.tenant_id AND idx.table_id = tl.table_id
JOIN oceanbase.CDB_OB_TABLET_REPLICAS r
  ON tl.tenant_id = r.TENANT_ID AND tl.tablet_id = r.TABLET_ID AND tl.ls_id = r.LS_ID
JOIN oceanbase.CDB_OB_LS_LOCATIONS ls
  ON r.TENANT_ID = ls.TENANT_ID AND r.LS_ID = ls.LS_ID
 AND r.SVR_IP = ls.SVR_IP AND r.SVR_PORT = ls.SVR_PORT
WHERE idx.tenant_id = %d AND idx.table_type = 5 AND base.table_type = 3 AND ls.ROLE = 'LEADER'
  AND %s
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 4)) <> 'BIN$'%s
GROUP BY db.database_name
ORDER BY IDX_REQ_BYTES DESC`, tenantID, recyclebinExcludeCond("db.database_name", "base.table_name", false), dbClause)
	case "ob3_sys":
		if dbFilter != "" {
			dbClause = fmt.Sprintf(" AND UPPER(base.database_name) LIKE UPPER('%%%s%%')", dbFilter)
		}
		sqlStr = fmt.Sprintf(`SELECT base.database_name AS db_name,
       COALESCE(SUM(st.used_size), 0) AS idx_req_bytes,
       COALESCE(SUM(st.occupy_size), 0) AS idx_data_bytes
FROM oceanbase.__all_virtual_table idx
JOIN oceanbase.gv$table base
  ON idx.tenant_id = base.tenant_id AND idx.data_table_id = base.table_id
JOIN oceanbase.__all_virtual_storage_stat st
  ON idx.tenant_id = st.tenant_id AND st.table_id IN (idx.data_table_id, idx.table_id) AND idx.table_id = st.sstable_id
JOIN (
  SELECT table_id, sstable_id, partition_id, MAX(major_version) AS max_mv
  FROM oceanbase.__all_virtual_storage_stat
  WHERE tenant_id = %d AND role = 1 AND store_type = 1
  GROUP BY table_id, sstable_id, partition_id
) mv
  ON st.table_id = mv.table_id AND st.sstable_id = mv.sstable_id
 AND st.partition_id = mv.partition_id AND st.major_version = mv.max_mv
WHERE idx.tenant_id = %d AND idx.table_type = 5 AND base.table_type = 3 AND st.role = 1 AND st.store_type = 1
  AND %s
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 12)) <> '__RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 10)) <> 'RECYCLE_$_'
  AND UPPER(LEFT(COALESCE(idx.table_name, ''), 4)) <> 'BIN$'%s
GROUP BY base.database_name
ORDER BY idx_req_bytes DESC`, tenantID, tenantID, recyclebinExcludeCond("base.database_name", "base.table_name", false), dbClause)
	default:
		return nil, false, fmt.Errorf("unsupported exact DB index rollup mode %q", mode)
	}
	out, err := runner.Query(ctx, QueryOptions{
		Channel: "sys", Consistency: "weak", TimeoutSec: timeoutSec, MaxRows: DefaultMaxRows, Op: "inspect_top_tables_db_idx_rollup",
	}, sqlStr)
	if err != nil {
		return nil, false, err
	}
	res := make(map[string]indexSpaceEntry, len(out.Rows))
	for _, r := range out.Rows {
		dbName := cellAt(r, 0)
		if dbName == "" {
			continue
		}
		res[dbName] = indexSpaceEntry{
			reqBytes:  parseInt64Safe(cellAt(r, 1)),
			dataBytes: parseInt64Safe(cellAt(r, 2)),
		}
	}
	return res, out.Truncated, nil
}

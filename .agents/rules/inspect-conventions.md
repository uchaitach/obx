---
trigger: glob
globs: "internal/inspect/**/*.go, internal/daemon/inspect_*.go, cmd/obx/inspect_*.go"
---

# obx inspect 运维快查开发规范

1. **只读与生产防冲击硬约束**：
   - 内置与自定义场景均严禁使用并行执行 Hint（`PARALLEL`/`USE_PX`/`PQ_DISTRIBUTE`/`ENABLE_PARALLEL_DML`）；内置场景内部多条子查询必须严格串行执行，禁止并发扇出。
   - 查询统一走 `ob.OpenSession` 并双向同步 `ob_query_timeout`；辅助子查询降级缺失值统一展示 `-`，禁止误报为 `0`。
   - 新增或改动内置/自定义场景配置与权限接口时，写操作须接入 `vaultGuardLocalAdmin`，并在落库后调用 `inspectGuard.InvalidateScenario`（参见 `internal/daemon/inspect_handlers.go`）。
2. **OceanBase 跨版本与双模式视图口径雷区**：
   - 查 `GV$OB_SQL_AUDIT` 统计慢 SQL 或排队时，必须同时过滤 `IS_INNER_SQL = 0` 与 `IS_EXECUTOR_RPC = 0`，避免分布式执行子 RPC 重复计入（样例：`internal/inspect/builtins_tenant_perf.go`）。
   - Oracle 模式空字符串 `''` 等价于 `NULL`（`col <> ''` 恒为 UNKNOWN），须用 `IS NOT NULL`；长文本截断与行数限制须用 `DBMS_LOB.SUBSTR` 与 `ROWNUM`，避免 MySQL `LEFT()`/`LIMIT` 语法。
   - 空间/大表统计必须同时排除回收站库与表（`__recyclebin`、`__recycle_$_%`、`RECYCLE_$_%`、`BIN$%`）；OB 3.x `__all_virtual_storage_stat` 索引占用须限定 `role = 1`、`store_type = 1` 及最新 `major_version`（样例：`internal/inspect/builtins.go`）。

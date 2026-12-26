# obtool (`obx` / `obxd`) 项目规则

## 1. 项目定位与按需路由
- 定位：OceanBase 跳板机轻量租户运维工作台，采用非特权客户端 `obx` 与特权守护进程 `obxd`（Unix Socket + `SO_PEERCRED` 内核鉴权）双进程隔离架构，单跳板机独占本地 SQLite（WAL），测试与生产物理隔离。
- 按需文档与专项规则路由：
  - 功能边界、Schema、CLI 与配置规范 -> 读 `docs/DESIGN.md`
  - OceanBase 具体版本视图/SQL/参数口径拿不准时 -> 优先查 `ob-kb`
  - 改动 `cmd/obx/` 或 `internal/tui/` 交互代码 -> 读 `.agents/rules/tui-conventions.md`
  - 改动 `obx inspect` 运维快查场景或护栏 -> 读 `.agents/rules/inspect-conventions.md`

## 2. 开发与验证命令
- 运行环境：Go 版本见 `go.mod`，保持纯 Go 零 CGO 静态编译（`CGO_ENABLED=0`），禁止引入 CGO 或 Oracle Instant Client 依赖。
- 日常轻量验证：提交前运行 `CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...`（纯文档与非构建资源豁免；发版前或排查抖动加 `-count=1`；单测未全过禁止提交）。
- 重量级容器 E2E：新功能默认用 `go test` 覆盖；仅 Linux 隔离/RBAC、PTY 传密、导数外部进程、Vault 门禁、Schema 迁移/密钥轮换、`devlab/` 改动或正式发版前，对最终交付候选跑一次 `make lab-e2e`（开发与评审复用结果；仅改版本号只需核验 `version`、`VERSION` 与 `.sha256`；清理用 `make lab-down`）。环境受限未跑完必跑项时标注待验并暂缓推送/发版。
- 构建与打包时序：`make build` 构建本机二进制；`make package-linux` 交叉编译并产出 Linux 离线包、`VERSION` 与 `.sha256`。离线打包须在本地 `git commit` 之后执行，确保产物携带最新短哈希。
- 发版流水线：正式发包或里程碑节点按语义化版本打 tag（必要时同步更新 `Makefile` 中 `BASE_VERSION`），执行 `git tag -a vX.Y.Z -m "..." && git push origin vX.Y.Z`，由 `.github/workflows/release.yml` 自动完成零 CGO 全量单测、容器 E2E、静态打包与 GitHub Release 发布。

## 3. 强隔离边界
- `cmd/obx/`：严禁直接访问 `/etc/obx/master.key` 或 `/var/lib/obx/obx.db`（停服离线特例仅限 `obx init` 与 `obx secret reset-passphrase`）。
- `internal/ob/`：所有数据库建连统一走 `ob.OpenSession`（MySQL 走 `go-sql-driver/mysql`，Oracle 透明路由本机 `obclient -B --quick`）并受 `GuardManager` 并发与认证冷却护栏管控，禁止绕过方言适配层直连或无视 `CooldownError`。

## 4. 项目专属约定与安全红线
- 架构范围红线：不迁移外部元库，不做多跳板机共享、主备切换/联动、远端数据库账号批量改密或官方导数 `security.properties` RSA 通道。
- 配置单源边界：`config.yaml` 仅保留引导参数、信任根（`env`、`os_role_mapping`）、模板路径与 OS 层安全放宽开关；禁止新增运维阈值或双源基线至文件，运行时策略统一走「内置按环境默认值 + SQLite `meta_kv` 覆写」（`transfer-policy` / `secret policy` / `guard policy`）。
- 全链路零明文：日志、SQLite 台账、审计、YAML 模板、导数等价 CLI 及 `/proc/*/cmdline` 严禁出现明文密码；Oracle `obclient` 批处理须经 `stdin` 传 SQL，严禁 `-e` 传含密语句。
- 分级 Vault 门禁联动：新增或改造 `admin` 级查密、凭据变更、远端变更、本地删除/策略变更接口时，按 `internal/daemon/vault_policy.go` 分组接入 `requireVaultPassphrase`。
- 主密钥轮换联动：新增任何以 `master.key` 加密落库的密文字段或表时，同步在 `internal/store/store.go` 的 `RotateMasterKey` 事务中加入重加密逻辑。
- 导数与建租户边界：专业导数永久不集成破坏性覆写/直写/跳过确认类高危参数（见 `docs/DESIGN.md`），始终注入受角色配额封顶的 `--thread` 与 `--mem`，不提供导数续跑；建租户仅允许续跑本机自建的未完成阶段 2 任务，严禁接管外部手工建好的租户。
- 生产弱读原则：`prod` 下 `viewer` 强制只读与弱读，`admin`/`operator` 选用 `readonly` 账号默认开启弱读且允许显式切回强一致；`test` 默认强一致读（各入口覆盖方式见 `docs/DESIGN.md`）。
- 时间存储与展示口径：SQLite 持久化时间统一保持 UTC；`cmd/obx/` 及报错文案面向用户展示时须经 `cmd/obx/time_format.go` 转为 `time.Local`，禁止对库中 UTC 时间裸调 `.Format(...)`。

## 5. 已知雷区与禁止事项
- `obclient` PTY 匿名凭据与 ECHO 竞态：Linux 下 `ptyrunner` 通过已 `unlink` 的常规文件 fd（`/dev/fd/3`）传密以满足 `S_ISREG` 校验；擦除时机严禁监听任意首字节（会被 PTY 回显抢跑清零导致 `1045`），须匹配 `obclient` 真实输出或定时兜底。
- `obclient` 客户端兼容：始终注入 `--local-infile=0`；`--sandbox` 须探测缓存后按需开启；`--prompt` 保持纯文本避免老版 readline 光标错位。
- `_obxrunner` 降权目录与日志隔离：`_obxrunner` 无法穿越 `0700` 用户家目录，且不得依赖输入目录 `-f` 或守护进程工作目录 `/` 写 `logs/`；导数/导入读写须复用 `internal/transfer/staging_unix.go` 暂存移交，工具日志须隔离至任务目录 `tool_logs` 并注入 `--log-path`。
- 导出路径隔离校验：`ValidateExportPathPolicy` 须向上定位最深已存在祖先目录做 `EvalSymlinks` 再拼回相对后缀，避免未创建子目录报错及 macOS `/tmp -> /private/tmp` 误判。
- OceanBase `_` 隐藏参数与 `LIKE` 匹配：`_` 开头隐藏参数入库须剥离引号存裸名；生成 `ALTER SYSTEM SET`/`SET GLOBAL` SQL 时 Oracle 模式加双引号，MySQL 模式（含 `sys`）输出裸名（防默认 `sql_mode` 触发 `1064`）；`SHOW PARAMETERS LIKE` 中 `_` 为单字符通配符，须按 `name` 列精确过滤。
- `devlab/e2e.sh` 管道 `SIGPIPE`：脚本启用 `set -o pipefail`，管道下游 `awk` 严禁写 `{print $1; exit}`（会触发上游退出码 141），须消费完标准输入（如 `!found && ... {print $1; found=1}`）。

## 6. 对全局规则的局部覆盖
- Git 远端推送（`origin`：`git@github.com:uchaitach/obx.git`）：使用 Antigravity / Gemini 时，已授权在完成独立交付单元验收并执行本地 `git commit` 后同步 `git push origin main`（仅推分支触发 CI，不自动打 tag）；使用 Codex 时维持全局规则，仅在用户明确要求时执行 `git push`。

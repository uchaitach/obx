# obtool (`obx` / `obxd`) 项目规则

## 1. 项目定位与文档索引
- 定位：OceanBase 跳板机轻量租户运维工作台，采用非特权 CLI/TUI 客户端 `obx` 与特权守护进程 `obxd`（Unix Socket + `SO_PEERCRED` 内核鉴权）双进程隔离架构；单跳板机独占本地 SQLite（WAL 模式），测试与生产物理隔离。
- 核心真相源文档：`docs/DESIGN.md`（功能边界、Schema、CLI 速查与配置规范）。

## 2. 开发与验收命令
- 运行环境：Go 版本见 `go.mod`，必须保持纯 Go 零 CGO 静态编译（`CGO_ENABLED=0`），禁止引入 CGO 或 Oracle Instant Client 依赖。
- 轻量验证（日常修改）：优先运行 `go test -count=1 ./...`（或定向包测试）。
- 重量级验收（容器 E2E）：涉及 UDS 协议、RBAC 鉴权、Vault 门禁、CLI 参数、PTY 连库、导数引擎或 `devlab/` 改动时，提交前必跑 `make lab-e2e` 执行 `devlab/e2e.sh` 全量回归（清理环境用 `make lab-down`）。
- 构建与打包时序：`make build` 构建本地二进制；`make build package-linux` 产出 Linux 离线包与 `.sha256` 校验文件。离线打包须在本地 `git commit` 之后执行，确保产物与 `VERSION` 携带最新 commit 短哈希。

## 3. 目录边界与产物规范
- `cmd/obx/`：非特权 CLI/TUI 客户端；严禁直接访问 `/etc/obx/master.key` 或 `/var/lib/obx/obx.db`（停服离线特例仅限 `obx init` 与 `obx secret reset-passphrase`）。
- `cmd/obxd/` & `internal/daemon/`：特权守护进程、RBAC 鉴权、分级 Vault 门禁与 UDS HTTP/PTY 服务。
- `internal/ob/`：OceanBase 版本与方言适配层；所有建连统一走 `ob.OpenSession`（MySQL 走 `go-sql-driver/mysql`，Oracle 透明路由本机 `obclient -B --quick`）。
- `internal/transfer/`：双引擎导数（`quickexport/` 纯 Go 快导 + 专业 `obdumper`/`obloader` 编译、预检、磁盘防爆 Watchdog 与任务托管）。
- `devlab/`：3 容器离线仿真实验室；新增核心 CLI/协议能力时须同步补充 `devlab/e2e.sh` 回归。
- 生成与敏感产物：`bin/`、`devlab/bin/`、`*.db*`、`*.key` 严禁纳入 Git 提交。

## 4. 项目专属架构与安全红线
- 架构范围边界：坚持单跳板机本地 SQLite（WAL），不迁移外部元库，不做多跳板机共享、主备切换/联动、远端数据库账号批量改密或官方导数 `security.properties` RSA 通道。
- 全链路零明文：日志、SQLite 台账、审计、YAML 模板、等价 CLI 及 `/proc/*/cmdline` 严禁出现明文密码；Oracle `obclient` 批处理须经 `stdin` 传 SQL，严禁 `-e` 传含密语句。
- 分级 Vault 门禁联动：新增或改造 `admin` 级查密、凭据变更、远端变更、本地删除/策略变更接口时，须按 `internal/daemon/vault_policy.go` 分组接入 `requireVaultPassphrase`。
- 主密钥轮换联动：新增任何以 `master.key` 加密落库的密文字段或表时，须在 `obx key rotate` 事务中同步加入重加密逻辑。
- 导数与建租户边界：专业导数永久不集成破坏性覆写/直写/跳过确认类高危参数（清单见 `docs/DESIGN.md`），始终显式注入受角色配额封顶的 `--thread` 与 `--mem`，不提供导数续跑；建租户仅允许续跑本机自建的未完成阶段 2 任务，严禁接管外部手工建好的租户。
- 生产弱读原则：`prod` 下 `viewer` 强制只读与弱读，`admin`/`operator` 选用 `readonly` 账号默认开启弱读且允许显式切回强一致；`test` 环境默认强一致读（各入口覆盖方式见 `docs/DESIGN.md`）。

## 5. 已知历史雷区与避坑事项
- `obclient` PTY 匿名凭据与 ECHO 竞态：Linux 下 `ptyrunner` 通过已 `unlink` 的常规文件 fd（`/dev/fd/3`）传密以满足 `S_ISREG` 校验；擦除时机严禁监听任意首字节（会被 PTY 回显抢跑清零导致 `1045`），须匹配 `obclient` 真实输出或定时兜底。
- `obclient` 客户端兼容：始终注入 `--local-infile=0`；`--sandbox` 须探测缓存后按需开启；`--prompt` 保持纯文本避免老版 readline 光标错位。
- `0700` 家目录降权访问：`_obxrunner` 无法穿越 `0700` 用户家目录，导数/导入读写须复用 `internal/transfer/staging_unix.go` 的自适应暂存与移交机制。
- 导出路径隔离校验：`ValidateExportPathPolicy` 须向上定位最深已存在祖先目录做 `EvalSymlinks` 再拼回相对后缀，避免未创建子目录报错及 macOS `/tmp -> /private/tmp` 误判。
- `devlab/e2e.sh` 管道 `SIGPIPE`：脚本启用 `set -o pipefail`，管道下游 `awk` 严禁写 `{print $1; exit}`（会触发上游退出码 141），须消费完标准输入（如 `!found && ... {print $1; found=1}`）。

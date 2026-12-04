# obx

**OceanBase 跳板机轻量租户运维工作台** — 采用非特权客户端 `obx` 与本地特权守护进程 `obxd` 双进程隔离架构，基于纯 Go 零 CGO 静态编译，为 OceanBase 多租户集群提供安全、可控的标准化交付、分级免密连库、基线巡检与通用导数能力。

![obx / obxd 系统分层技术架构图](docs/assets/architecture-layered.svg)

## 核心特性

- **双进程隔离与零明文链路**：`obx` 与 `obxd` 通过 Unix Domain Socket + `SO_PEERCRED` 内核凭据鉴权隔离；支持三级 OS 角色映射（`admin` / `operator` / `viewer`）、`prod` / `test` 物理隔离、AES-256-GCM 凭证 Vault 与 `obx key rotate` 主密钥轮换、`_obxrunner` 降权 PTY 连库与匿名凭据文件瞬时擦除，以及连接并发/认证冷却护栏（`obx guard`）。
- **跨版本与双模式适配**：兼容 OceanBase 2.x / 3.x / 4.x（MySQL 模式与 Oracle 模式）。MySQL 模式由纯 Go `go-sql-driver/mysql` 原生直连，Oracle 模式透明路由本机 `obclient -B --quick` 批处理管道，全程 `CGO_ENABLED=0`，跳板机无需安装 Oracle Instant Client 或系统级依赖。
- **标准化交付与资产治理**：支持 OCP OpenAPI 集群发现与勾选同步、三层无中间文件老租户批量渐进纳管（`obx onboard`）、标准化新建租户与断点续跑（`obx tenant create` / `resume`），以及集群/租户参数基线巡检与受控动态项对齐修复（`obx baseline`）。
- **双引擎安全导数与导入**：支持纯 Go 所见即所得轻量快导与多版本 `obdumper` / `obloader` 三级路由，执行权限/路径/双分区水位两道前置预检与 1.5s Watchdog 熔断保护，永久屏蔽高危覆写参数。
- **CLI 与交互式 TUI 双栖**：交互终端默认采用 Inline 原地刷新 TUI（保留正常终端滚屏便于划词复制），支持 `--ui shell` 纯 Shell 分页问答模式与 `--non-interactive` 脚本自动化模式。

## 快速开始

### 1. 使用预编译离线包部署（Linux x86_64）

从 GitHub Releases 下载对应版本的 `obx-<version>-linux-amd64.tar.gz` 与 `.sha256` 校验文件：

```bash
sha256sum -c obx-<version>-linux-amd64.tar.gz.sha256
tar -xzf obx-<version>-linux-amd64.tar.gz
```

在目标跳板机上以 `root` 身份执行一站式引导初始化（自动部署二进制、创建 `_obxrunner` 低权账号、初始化主密钥与配置并启动 `systemd` 服务）：

```bash
./obx init --env prod   # 生产跳板机
# 或
./obx init --env test   # 测试跳板机
```

### 2. 从源码构建

需要 Go 1.25+：

```bash
git clone git@github.com:uchaitach/obx.git
cd obx

# 构建当前平台本机二进制 (bin/obx, bin/obxd)
make build

# 交叉静态编译 linux/amd64 二进制 (CGO_ENABLED=0)
make build-linux

# 生成 linux/amd64 离线发布包及 SHA256 校验文件
make package-linux
```

## 常用命令速览

| 命令 | 说明 |
| :--- | :--- |
| `obx [--ui auto\|tui\|shell]` | 启动角色专属交互式主工作台 |
| `obx conn [cluster/tenant] [-u role_or_user]` | 免密交互连库（支持模糊搜索与 Frecency 排序） |
| `obx exec <cluster/tenant> (-e sql \| -f file) [-o out]` | 免密执行单条 SQL 或脚本文件，支持导出表格/JSON/SQL 等格式 |
| `obx dump [cluster/tenant] [flags]` | 数据与结构安全导出（轻量快导 / `obdumper` 双引擎） |
| `obx load [cluster/tenant] [flags]` | 数据与结构安全导入（支持表重映射与目标强确认） |
| `obx task [list \| logs \| cancel]` | 查看导数/导入任务进度、日志及中止运行中任务 |
| `obx tenant [list \| create \| resume \| delete \| ...]` | 租户清单查看、标准化建租户、断点续跑与本地安全下线 |
| `obx onboard [pool \| rescan \| coverage \| run \| ...]` | 三层老租户资产发现、运维候选池探测与渐进纳管 |
| `obx baseline [list \| diff \| import \| export \| ...]` | 集群与租户参数基线管理、Excel/CSV/SQL 导入导出与漂移巡检 |
| `obx ocp [add \| edit \| test \| sync \| list \| delete]` | OCP 数据源配置、连通性测试与集群同步 |
| `obx cluster [add \| list \| set-endpoint \| set-sys \| ...]` | 集群管理、接入点覆盖与 `sys` 凭证纳管 |
| `obx secret [reveal \| preset \| policy \| reset-passphrase]` | 管理员阅后即焚查密、运维预设密码与 Vault 门禁策略管理 |
| `obx guard [status \| policy \| unlock]` | 连接并发/导数占用查看、护栏参数调整与认证冷却解锁 |
| `obx transfer-policy [show \| set \| reset]` | 在线查看与热更新导出路径限制、水位红线与角色配额 |
| `obx audit [list]` | 按动作筛选查询操作审计日志 |
| `obx init [--env prod\|test]` | 一站式交互引导初始化跳板机环境 |
| `obx upgrade \| update [--from dir]` | 无损升级 `obx`/`obxd`（自动备份元库并支持失败回滚） |

完整命令参数、安全矩阵与权限边界请参见 [架构与详细设计文档](docs/DESIGN.md)。

## 开发与验证

```bash
# 运行纯 Go 单元测试
CGO_ENABLED=0 go test ./...

# 运行 Docker 3 容器离线仿真实验室 E2E 回归测试
make lab-e2e

# 清理仿真实验室容器与网络
make lab-down
```

## 相关文档与配置

- [架构与详细设计文档](docs/DESIGN.md)
- [跳板机主配置样例](configs/config.example.yaml)
- [systemd 服务单元配置](deploy/obxd.service)

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

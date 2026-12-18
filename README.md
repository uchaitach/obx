<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-light.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-dark.svg" />
  <img src="docs/assets/logo-dark.svg" alt="obx logo" width="88" />
</picture>

# obx

**OceanBase 跳板机轻量租户运维工作台**

[![Release](https://img.shields.io/github/v/tag/uchaitach/obx?label=version&sort=semver&style=flat-square&color=38BDF8&labelColor=0F172A)](https://github.com/uchaitach/obx/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/uchaitach/obx/ci.yml?branch=main&label=CI&style=flat-square&labelColor=0F172A)](https://github.com/uchaitach/obx/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=flat-square&logo=go&logoColor=white&labelColor=0F172A)](go.mod)
[![Zero CGO](https://img.shields.io/badge/CGO-0%20(Static)-22C55E?style=flat-square&labelColor=0F172A)](#快速开始)
[![OceanBase](https://img.shields.io/badge/OceanBase-2.x%20%7C%203.x%20%7C%204.x-64748B?style=flat-square&labelColor=0F172A)](#核心能力)
[![MIT License](https://img.shields.io/badge/license-MIT-22C55E?style=flat-square&labelColor=0F172A)](LICENSE)

简体中文 · [English](README.en.md) · [快速开始](#快速开始) · [核心能力](#核心能力) · [系统架构](#系统架构) · [常用命令](#常用命令) · [详细设计](docs/DESIGN.md)

</div>

<br />

**`obx` / `obxd`** 采用非特权客户端与本地特权守护进程双进程隔离架构，纯 Go 零 CGO 静态编译，为 OceanBase 多租户跳板机场景补齐**标准化交付、分级免密连库、基线巡检与安全通用导数**最后一公里体验，并作为唯一安全入口隔离高权限凭据与高危操作。

| 外部运行依赖 | 凭据安全 | 支持版本与模式 | 交互优先 |
| :---: | :---: | :---: | :---: |
| **0**<br><sub>`CGO_ENABLED=0` 静态编译 · 无 OCI 依赖</sub> | **全链路零明文**<br><sub>`SO_PEERCRED` · AES-256-GCM · 匿名 fd 擦除</sub> | **OB 2.x ~ 4.x**<br><sub>MySQL + Oracle 双模式透明适配</sub> | **裸敲 `obx`**<br><sub>角色动态菜单 · 以选代填</sub> |

<p align="center">
  <img src="docs/assets/terminal-preview.svg" alt="obx 角色专属交互式工作台、模糊免密连库与 30s 阅后即焚弹窗预览" width="100%" />
</p>

## 快速开始

### 预编译离线包部署（Linux x86_64）

从 [GitHub Releases](https://github.com/uchaitach/obx/releases) 下载对应版本的 `obx-<version>-linux-amd64.tar.gz` 与 `.sha256` 校验文件：

```bash
sha256sum -c obx-<version>-linux-amd64.tar.gz.sha256
tar -xzf obx-<version>-linux-amd64.tar.gz
```

在目标跳板机上以 `root` 身份执行一站式引导初始化（自动安装 `obx`/`obxd`、创建 `_obxrunner` 低权账号、生成主密钥与配置并启动 `systemd` 服务）：

```bash
./obx init --env prod   # 生产跳板机
# 或
./obx init --env test   # 测试跳板机
```

### 日常使用：直接运行 `obx`（推荐）

日常运维无需记忆 `obclient`/`obdumper` 参数或长子命令，在终端直接运行即可进入角色专属交互工作台：

```bash
obx           # 启动角色专属主工作台（按 1-9 或方向键“以选代填”，Esc 逐级返回）
obx tenant    # 同样支持直接进入指定模块的交互菜单（如 onboard / baseline / dump）
```

> [!TIP]
> 在老旧 SSH 客户端或网页堡垒机环境下，可通过 `obx --ui shell` 或 `OBX_UI=shell` 一键降级为纯 Shell 编号分页菜单；生产跳板机建议配合 `/proc` 挂载 `hidepid=2`，屏蔽普通用户对子进程参数的跨用户可见性。

<details>
<summary>更多部署方式（源码构建、交叉打包与无损升级）</summary>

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

已有跳板机环境升级时，可执行无损升级命令（自动备份 SQLite 元库、原子替换二进制、重启健康检查并支持失败自动回滚）：

```bash
obx upgrade --from /path/to/unpacked-dir
```

</details>

## 核心能力

| 维度 | 传统跳板机运维痛点 | `obx` 解决方案 |
| :--- | :--- | :--- |
| **安全隔离与凭据治理** | 明文脚本、`my.cnf` 残留或环境变量暴露密码，权限难分级 | `UDS + SO_PEERCRED` 内核鉴权与三级 RBAC（`admin` / `operator` / `viewer`）；AES-256-GCM Vault + `obx key rotate` 轮换；`_obxrunner` 降权 + 匿名 `/dev/fd/3` 首包擦除 |
| **双模式零依赖直连** | Oracle 租户常依赖 Oracle Instant Client 或重型客户端 | 兼容 OceanBase 2.x / 3.x / 4.x；MySQL 模式走纯 Go `go-sql-driver/mysql`，Oracle 模式透明路由本机 `obclient -B --quick`，全程 `CGO_ENABLED=0` |
| **资产纳管与租户交付** | 老租户账号分散在文档中，建租户与初始化参数不统一 | OCP OpenAPI 读写双槽位集群发现；三层无文件渐进纳管（`obx onboard`）；标准化建租户与防误续跑四护栏；集群/租户基线巡检与受控动态修复 |
| **双引擎安全导数** | `obdumper`/`obloader` 参数繁杂，易打满磁盘或误用覆写参数 | 纯 Go 轻量快导 + 多版本 `obdumper`/`obloader` 三级路由；两道前置预检 + 1.5s Watchdog 熔断；永久屏蔽高危覆写参数 |
| **环境物理隔离** | 测试与生产共用脚本易误操作，缺乏只读/弱读保护 | `prod` / `test` 独立部署不共享元库与密钥；红色 `[PROD]` 防呆标识；`prod` 下 `viewer` 强制只读弱读、`readonly` 账号默认弱读 |

> [!IMPORTANT]
> `obx` 聚焦跳板机终端下的**标准化交付、免密连库、基线巡检与通用导数**最后一公里，不替代 OCP（集群部署/扩缩容/备份恢复/监控）、ODC（图形 SQL 研发）与 OMS（实时增量链路）。

## 系统架构

系统采用横向六层架构与双侧纵贯治理支柱：`obx`（`0755` 非特权客户端）与 `obxd`（`root` 特权守护进程）通过 Unix Domain Socket 通信并由内核 `SO_PEERCRED` 鉴权，所有数据库访问收口至 `ob.OpenSession` 双适配层与 `_obxrunner` 低权沙箱。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-layered-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-layered.svg" />
    <img src="docs/assets/architecture-layered.svg" alt="obx / obxd 系统分层技术架构图" width="100%" />
  </picture>
</p>

| 组件 | 权限身份 | 核心职责 |
| :--- | :--- | :--- |
| **`obx`** | 普通 OS 用户（`0755`） | Cobra CLI 入口、Bubble Tea Inline TUI、`fzf` + Frecency 模糊选租户、全屏 30s 阅后即焚弹窗与 PTY 终端桥接 |
| **`obxd`** | `root` systemd 常驻（`0700`） | `SO_PEERCRED` 鉴权、Vault 分级门禁、并发闸门与冷却熔断（`obx guard`）、OCP 同步、基线引擎、导数调度与 `audit_logs` 落盘 |
| **`_obxrunner`** | `nologin` 低权隔离账号 | 承接交互式 `obclient`、Oracle 批处理管道与 `obdumper`/`obloader` 子进程，配合 `0700` 家目录自适应暂存移交 |
| **`obx.db` + `master.key`** | `root` 独占（`0750` / `0400`） | 本地 SQLite WAL 单源台账（21 张表）与分离存放的主密钥，运行时策略通过 `meta_kv` 热更新 |

## 常用命令

交互终端下**推荐直接运行 `obx` 或子命令组**（如 `obx tenant`、`obx dump`）以选代填完成操作；以下命令行形式适用于快捷直达与非交互脚本（`--non-interactive`）：

租户显示为 `租户#集群`，例如 `obx conn 't_pay#ob_test_02'`。租户目标参数与二次确认也兼容旧写法 `ob_test_02/t_pay`。

| 高频命令 | 说明 | 允许角色 |
| :--- | :--- | :--- |
| `obx [--ui auto\|tui\|shell]` | 启动角色专属交互式工作台（支持 Inline TUI 与纯 Shell 切换） | 全角色 |
| `obx conn [tenant#cluster] [-u role_or_user]` | 免密交互连库（重名租户自动弹窗确认，支持模糊搜索） | 全角色 |
| `obx inspect [list \| run \| sql \| policy \| delete]` | 运维快查：集群/租户只读场景快查、结果导出与自定义场景管理（OB 3.x/4.x 双模式） | 全角色（按场景授权裁剪；管理仅 `admin`） |
| `obx exec <tenant#cluster> (-e sql \| -f file) [-o out]` | 免密执行单条 SQL 或脚本，支持导出 `.xlsx`/`.csv`/`.sql`/`.md`/`.json` | 全角色（受账号读写范围约束） |
| `obx dump [tenant#cluster] [flags]` | 数据/结构导出（轻量所见即所得快导与专业 `obdumper` 双引擎） | 全角色（受配额与弱读约束） |
| `obx load [tenant#cluster] [flags]` | 安全数据/结构导入（支持 `--remap-table` 与手打目标强确认） | `prod` 默认 `admin`；`test` `admin`/`operator` |
| `obx task [list \| logs \| cancel]` | 导数任务中心：查看导数/导入进度、日志及中止运行中任务 | 全角色 |

<details>
<summary>展开完整 DBA 与平台管理命令（租户、纳管、基线、OCP、凭据、护栏与审计）</summary>

| 命令 | 说明 | 允许角色 |
| :--- | :--- | :--- |
| `obx tenant [list \| reconcile \| create \| resume \| close-job \| delete \| set-workload]` | 租户列表查看（含失效筛选）、删除/改名一致性对账与清理、OCP 标准化建租户、断点续跑、关单、负载设置与本地下线 | 默认列表全角色；失效视图、对账及变更仅 `admin` |
| `obx onboard [pool \| rescan \| coverage \| run \| add-account \| scan \| apply]` | 三层零文件老租户发现、5 类运维候选池管理与渐进纳管 | `admin` |
| `obx filter [list \| add \| enable \| disable \| delete \| reset \| role \| reconcile]` | 在线管理全局过滤、角色识别规则与存量台账重算 | `admin` |
| `obx baseline [list \| diff \| import \| export \| template \| delete]` | 集群/租户基线管理、Excel/CSV/SQL 导入导出与漂移巡检修复 | `admin` |
| `obx template [roles \| validate]` | 管理数据库化运维角色模板（含按类预存密码绑定）与零明文校验 | `admin` |
| `obx ocp [add \| edit \| test \| sync \| list \| delete]` | OCP 数据源配置、读写双凭证测试与集群勾选同步 | `admin` |
| `obx cluster [add \| list \| set-endpoint \| set-sys \| probe-sys \| delete]` | 集群管理、接入点覆盖、`sys` 凭证探测纳管与本地安全下线 | `admin` |
| `obx tool [register \| list \| check]` | 注册与体检多版本 `ob-loader-dumper` 与 `obclient` | `admin` |
| `obx secret [reveal \| preset \| policy \| reset-passphrase]` | 30s 阅后即焚查密、预设密码池、Vault 门禁策略与离线应急重置 | `admin` |
| `obx key rotate` | 主密钥 `master.key` 在线原子重加密轮换 | `admin` |
| `obx guard [status \| policy \| unlock]` | 查看活跃连接与认证冷却熔断、热调护栏参数与手动解锁 | `admin` |
| `obx transfer-policy [show \| set \| reset]` | 在线查看与热更新默认导出目录、磁盘水位红线与角色配额 | `show` 全角色；`set`/`reset` 仅 `admin` |
| `obx audit [list]` | 按动作筛选查询不可篡改操作审计日志 | `admin` |
| `obx init [--env prod\|test]` | 一站式交互引导初始化跳板机环境 | `admin` |
| `obx upgrade \| update [--from dir]` | 无损升级 `obx`/`obxd`（自动备份元库并支持失败回滚） | `admin` |

</details>

## 开发与验证

```bash
# 运行纯 Go 单元测试（零 CGO）
CGO_ENABLED=0 go test ./...

# 运行 Docker 3 容器离线仿真实验室 E2E 回归测试
make lab-e2e

# 清理仿真实验室容器与网络
make lab-down
```

如需在本地用 Charm `vhs` 录制终端交互演示 GIF，仓库已内置录制模板 [docs/assets/demo.tape](docs/assets/demo.tape)。

## 相关文档与配置

- [架构与详细设计文档](docs/DESIGN.md)
- [跳板机主配置样例](configs/config.example.yaml)
- [systemd 服务单元配置](deploy/obxd.service)

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

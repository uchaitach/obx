# `obx` / `obxd` — OceanBase 跳板机轻量租户运维工作台架构与详细设计文档

> **版本**：v1.0（设计定稿）  
> **适用环境**：OceanBase 2.x / 3.x / 4.x（兼容 MySQL 模式与 Oracle 模式）  
> **生态联动**：OCP OpenAPI（混合模式）+ 官方 `obclient` + 多版本 `obdumper` / `obloader`（最高适配 V5.0.0）

---

## 1. 项目定位与设计边界

### 1.1 工具命名
- **`obx`**（CLI / TUI 客户端）：OceanBase eXpress，跳板机交互式工作台与命令行入口，仅 3 个字母，高频命令极简顺手（如 `obx`、`obx conn`、`obx dump`、`obx load`），且完全避开 OceanBase 官方工具命名（`obd`、`obclient`、`obdiag`、`obshell`、`okctl`）。
- **`obxd`**（本地特权守护进程）：随跳板机开机常驻后台的轻量服务，独占加密凭证库与主密钥，负责权限裁决、PTY 会话托管、OCP 同步、导数任务调度与审计落盘。

### 1.2 核心定位
**OceanBase 跳板机轻量租户运维工作台**：针对传统单实例数据库（DB2 / Oracle）转向 OceanBase 多租户架构后“无法直接 SSH 到独立实例环境执行连库与导数”的痛点，在跳板机终端补齐**标准化交付、分级免密连接、安全通用导数**最后一公里体验，并作为**唯一安全入口**隔离高权限凭证与高危操作。

### 1.3 能力边界（做什么 vs 不做什么）

| 定位维度 | 明确纳入（`obx` 核心职责） | 明确排除（不重造轮子 / 安全硬边界） |
| :--- | :--- | :--- |
| **集群与运维** | 租户标准化部署、老租户批量渐进纳管、零侵入运维账号补齐、版本基线 Diff 巡检 | **不做**集群安装、节点扩缩容、物理备份恢复、主备容灾切换、性能监控大盘与告警（交给 OCP） |
| **交互与研发** | 跳板机终端分级免密连库、命令行直跑 SQL/SQL 文件、TUI/CLI 双模式 | **不做**图形化 SQL 编辑器、SQL 审核工单流、Schema 设计对比（交给 ODC） |
| **数据迁移** | 基于官方 `obdumper`/`obloader` 的日常通用导出导入（DDL/CSV/SQL/CUT） | **不做**实时增量同步与迁移链路（交给 OMS）；**不集成**任何高危/毁灭性导数参数及云存储/大数据生态 |
| **安全治理** | 三级 OS 角色隔离、零明文凭证运行、DBA 单账号密码阅后即焚解密、全操作审计 | **不做**跨租户批量明文导出；测试与生产两套物理隔离部署，不跨环境共享凭证库 |

### 1.4 物理隔离与环境模型（`prod` / `test`）
测试与生产跳板机物理隔离、各自独立部署一套 `obx` / `obxd`。在首次初始化时通过 `obx init --env prod|test` 固化环境标识至 `/etc/obx/config.yaml`（`0600` 归 `root` 独占），并自动联动全链路行为：

| 联动维度 | `env: prod`（生产跳板机） | `env: test`（测试跳板机） |
| :--- | :--- | :--- |
| **默认 OS 角色映射** | `root` → `admin`；`obuser` → `operator`；`view` → `viewer` | `root` → `admin`；`obtest` → `operator` |
| **终端防误操作强提醒** | TUI 顶栏与 `obclient` 首行 Banner 显示**红色 `[PROD]`** 警示标签；`obclient` 提示符保持纯文本防止宽字符错位，弱读会话标注 `[WEAK]>` | TUI 顶栏与 `obclient` 首行 Banner 显示**青绿色 `[TEST]`** 标签；`obclient` 提示符保持纯文本 `[TEST][tenant#cluster][user]>` |
| **老租户未纳管业务账号** | **禁止手输密码绕过**，提示联系 DBA 纳管或零侵入补建运维读写账号 | 允许 `obtest` **本次临时手输密码**（不落盘、记审计） |
| **导数与连库弱读策略** | `viewer` 强制 `--weak-read` 与只读事务；`admin`/`operator` 选用 `readonly` 账号时默认开启 `ob_read_consistency = 'WEAK'` / `--weak-read`（支持显式切换强一致），收紧并发、内存与体积上限 | 默认强一致读（可显式开启弱读）；配额更宽松，优先保障开发测试迭代效率 |
| **YAML 参数基线继承** | 自动匹配 `版本 × 兼容模式 × prod` 基线 | 自动匹配 `版本 × 兼容模式 × test` 基线 |

---

## 2. 总体架构与技术栈

### 2.1 技术栈选型
- **核心语言**：**Go**（单一静态编译二进制，零外部运行时依赖，直接拷贝至内网 CentOS / 麒麟 / 统信等 Linux 跳板机即可运行）。
- **CLI 与 TUI 框架**：
  - `spf13/cobra`：多级子命令与动态 `--help` 裁剪；
  - `charmbracelet/bubbletea` + `bubbles` + `lipgloss`：交互式 TUI 工作台、实时模糊搜索列表、多选对象器、阅后即焚 Alternate Screen 弹窗与进度看板。
- **数据与驱动**：
  - `SQLite`（纯 Go `modernc.org/sqlite` 或 CGO `go-sqlite3`，WAL 模式）：单文件元数据、加密凭证库、任务历史与审计日志；
  - `go-sql-driver/mysql`：直连 OceanBase（OBProxy / OBServer）。OceanBase MySQL 模式与 Oracle 模式在网络传输层均兼容 MySQL 协议握手机制，仅在 SQL 方言与系统视图层面区分处理，无需在跳板机安装重型 Oracle Instant Client。

### 2.2 总体分层架构

#### 2.2.1 总体分层与核心引擎架构

系统采用标准横向六层架构配合双侧纵贯治理支柱：`obx` 客户端与 `obxd` 守护进程通过 `UDS + SO_PEERCRED` 物理隔离，所有业务引擎经由统一的 `ob.OpenSession` 双适配层和 `_obxrunner` 低权沙箱访问 OceanBase 与 OCP 平台，安全治理与连接护栏纵贯全链路。

![obx / obxd 系统分层技术架构图](assets/architecture-layered.svg)

#### 2.2.2 零明文连库与安全导数链路时序

```mermaid
sequenceDiagram
    participant User as obx 客户端
    participant Daemon as obxd 守护进程
    participant Vault as Vault 与 SQLite
    participant Runner as _obxrunner 子进程
    participant OB as OBProxy / OBServer

    User->>Daemon: 经 UDS 发起连库或导数请求
    Daemon->>Daemon: SO_PEERCRED 提取内核 UID/GID 并校验 RBAC / Vault 门禁 / obx guard 闸门与冷却状态
    Daemon->>Vault: 按需瞬时解密单条目标凭据

    alt 交互式免密连库 (obx conn)
        Daemon->>Runner: 创建一次性 my.cnf 并立即 unlink，通过 /dev/fd/3 降权拉起 obclient (prod 只读注入只读与弱读设置)
        Runner->>OB: 建立会话连接并返回首包输出
        Runner-->>Daemon: 返回真实首包输出 (或触发短定时兜底)
        Daemon->>Daemon: 立即全 0 覆写并 Truncate(0) 擦除凭据 fd，同时清零内存明文
        User<-->Daemon: 全双工 PTY 交互与 SIGWINCH 同步 (支持空闲超时与断连强杀进程组)
        Daemon<-->Runner: 伪终端流量桥接
        Daemon->>Vault: 会话结束记录耗时与 audit_logs
    else 安全导数与导入 (obx dump / load)
        Daemon->>Daemon: 执行两道预检 (对象权限 + 路径隔离 + 双分区水位 + 角色配额)
        alt 轻量快导
            Daemon->>OB: 经 ob.OpenSession 只读/弱读流式查询并写字节/水位保护文件
        else 专业导数 (obdumper / obloader)
            Daemon->>Runner: 在私有隔离工作目录降权拉起工具 (0700 家目录自动启用暂存区)
            Runner->>OB: 执行受控并发与内存封顶的导出或导入
            Daemon->>Daemon: 1.5s Watchdog 持续巡检体积与磁盘水位 (超限中止并清理半成品)
        end
        Daemon->>Daemon: 任务完成后移交输出并 chown 给发起 OS 用户
        Daemon->>Vault: 更新任务状态并写入脱敏 audit_logs
    end
```

#### 2.2.3 生产与测试物理隔离部署拓扑

```mermaid
flowchart LR
    subgraph PROD_ZONE["生产隔离域 (env: prod)"]
        subgraph PROD_BOX["生产跳板机 (独立部署)"]
            P_USERS["OS 角色: root(admin) / obuser(operator) / view(viewer)"]
            P_BIN["obx (0755) + obxd (0700, systemd)"]
            P_FS["隔离目录: /etc/obx (0700) | /var/lib/obx (0750 root:_obxrunner) | /proc hidepid=2"]
            P_POLICY["强管控: Vault 4 组默认全开 / viewer 强制弱读 / 禁止未纳管手输密码 / 默认禁 operator 导入"]
        end
        P_TARGET["生产 OCP + 生产 OB 集群"]
        PROD_BOX <-->|"生产网段受控接入"| P_TARGET
    end

    subgraph TEST_ZONE["测试隔离域 (env: test)"]
        subgraph TEST_BOX["测试跳板机 (独立部署)"]
            T_USERS["OS 角色: root(admin) / obtest(operator)"]
            T_BIN["obx (0755) + obxd (0700, systemd)"]
            T_FS["独立元库与主密钥: /etc/obx/master.key + /var/lib/obx/obx.db"]
            T_POLICY["开发友好: 默认强一致读 / 允许未纳管临时输密 / 开放 obtest 导入 / 宽松并发配额"]
        end
        T_TARGET["测试 OCP + 测试 OB 集群"]
        TEST_BOX <-->|"测试网段受控接入"| T_TARGET
    end

    PROD_ZONE x--x|"物理隔离: 不共享元库/主密钥/凭证 (仅支持脱敏 YAML/Excel 基线与角色模板离线迁移)"| TEST_ZONE
```

### 2.3 双适配层设计（跨版本 & 双模式）

#### 2.3.1 OB 版本适配层（OB 2.x/3.x vs OB 4.x）
| 适配维度 | OB 2.x / 3.x | OB 4.x（4.2 / 4.3 / 4.4） |
| :--- | :--- | :--- |
| **Resource Unit DDL** | `CREATE RESOURCE UNIT ... MAX_CPU=..., MIN_CPU=..., MAX_MEMORY='...', MIN_MEMORY='...', MAX_DISK_SIZE='...'` | `CREATE RESOURCE UNIT ... MAX_CPU=..., MEMORY_SIZE='...', LOG_DISK_SIZE='...'`（不再使用 `MAX_DISK_SIZE` 等旧属性） |
| **租户与 Unit 视图** | `oceanbase.__all_tenant`、`__all_unit_config`、`__all_resource_pool` | `oceanbase.DBA_OB_TENANTS`、`oceanbase.DBA_OB_UNIT_CONFIGS`、`oceanbase.DBA_OB_RESOURCE_POOLS` |
| **参数与变量查询** | `oceanbase.__all_virtual_sys_parameter_stat` / `SHOW PARAMETERS` | `oceanbase.GV$OB_PARAMETERS` / `CDB_OB_SYS_VARIABLES` |
| **导数 `sys` 凭据注入** | **必须**在后台静默注入 `--sys-user` 与 `--sys-password`（走加密凭据通道，不露命令行） | **无需**提供 sys 租户凭据，自动省略 `--sys-user`/`--sys-password` |
| **用户密码锁定检查** | Oracle：`DBA_PROFILES`（`FAILED_LOGIN_ATTEMPTS`）；MySQL：检查 `connection_control` 相关变量 | 同左，并兼容 OB 4.x 密码策略系统变量 |

#### 2.3.2 兼容模式方言适配层（MySQL vs Oracle）
| 适配维度 | MySQL 兼容模式 | Oracle 兼容模式 |
| :--- | :--- | :--- |
| **内置超级管理员** | `root` | `SYS` |
| **底层连接通道（零 CGO）** | 纯 Go `go-sql-driver/mysql` 原生直连 | 透明路由至本机 `obclient -B --quick` 批处理管道（保持 `CGO_ENABLED=0` 零 OCI/RPM 依赖） |
| **库与用户结构** | 先 `CREATE DATABASE`，再 `CREATE USER 'u'@'%'` 并逐库 `GRANT` | **用户即 Schema**（无独立 `CREATE DATABASE`），`CREATE USER "U" IDENTIFIED BY "..."` + `GRANT CONNECT, RESOURCE` 等 |
| **独立运维读写账号** | 直接授予目标业务库 `SELECT, INSERT, UPDATE, DELETE` 等 | 新建独立运维读写账号后，连接时通过初始化 SQL 自动执行 `ALTER SESSION SET CURRENT_SCHEMA = <业务Schema>` |
| **只读会话保护** | 执行 `SET SESSION transaction_read_only = 1` | 执行 `SET TRANSACTION READ ONLY` |
| **导数所需系统视图权限** | 自动补齐 `GRANT SELECT ON oceanbase.* TO ...` | 通过 `SELECT ANY DICTIONARY` 授予系统数据字典查询权限（导出表定义/对象定义时使用管理或具备对应权限账号） |
| **标识符与日期处理** | 反引号 `` ` `` 转义；`DATE` / `DATETIME` / `TIMESTAMP` | 双引号 `"` 转义（默认大写）；导数按需自动透传 `--nls-date-format` / `--nls-timestamp-format`；轻量快导预检发现 `BLOB`/`CLOB`/`RAW` 等大字段列时输出告警并建议切换 `obdumper` |

**OB-Oracle `obclient` 透明路由安全机制（`internal/ob/session.go`、`obclient.go`）**：
- **统一会话接口 (`ob.Session`)**：`onboard` 探测与扫描、`obx exec`、`provision` 租户初始化、基线漂移巡检、`transfer` 对象/SQL 预检与轻量快导流式读取（`QueryStream` + `--batch` TSV 解码保留 SQL `NULL` 语义）统一通过 `ob.OpenSession` 按租户 `compat_mode` 分流。
- **零明文泄漏执行**：密码以双引号 INI 转义格式写入 `/tmp/obx-obcli-*` (`0700`) 下一次性 `0600` `my.cnf` 并通过 `--defaults-extra-file` 传递（防止 `#`/`;` 截断）；SQL 文本（含 `CREATE USER ... IDENTIFIED BY ...` 等建号语句）全部经由 `stdin` 管道传入，严禁通过 `-e`/`--execute` 命令行参数传递；当守护进程以 `root` 运行时，子进程统一降权为 `_obxrunner`（`SysProcAttr.Credential`）。
- **工具路径发现优先级**：优先解析工具中心（`obx tool`）已启用的默认 `obclient` 版本目录，其次依次回退至 `PATH` 与 `/u01/obclient/bin/obclient`、`/usr/bin/obclient`、`/usr/local/bin/obclient`。

### 2.4 推荐 Go 工程目录结构

```text
obtool/
├── cmd/
│   ├── obx/                    # CLI / TUI 客户端入口（非特权运行）
│   └── obxd/                   # 跳板机本地特权守护进程入口（root 运行）
├── internal/
│   ├── auth/                   # SO_PEERCRED 内核取证、三级 RBAC、菜单/命令权限矩阵
│   ├── vault/                  # AES-256-GCM 加解密、master.key 管理、Argon2id 查看口令、密钥轮换
│   ├── protocol/               # obx <-> obxd UDS JSON-RPC 协议与 PTY 流控消息定义
│   ├── store/                  # SQLite Schema、迁移器、凭证/资产/任务/Frecency/审计 DAO
│   ├── config/                 # /etc/obx/config.yaml 与版本/权限 YAML 模板加载与校验
│   ├── client/                 # UDS HTTP 客户端与 PTY 终端桥接封装
│   ├── daemon/                 # obxd 服务端路由、权限校验、任务托管与审计拦截
│   ├── ocp/                    # OCP OpenAPI 客户端（HMACSHA1 AK/SK、Basic、429 退避、任务轮询）
│   ├── ob/                     # OB 版本适配器（2.x/3.x vs 4.x）与方言适配器（MySQL vs Oracle）
│   ├── provision/              # 新租户标准化部署、Dry-Run SQL 生成器、Excel/CSV/SQL 基线导入与漂移巡检修复
│   ├── onboard/                # 老租户批量发现、非标准账号扫描预分类、候选密码池并发探测
│   ├── transfer/               # 双引擎导数（quickexport 纯 Go 快导 + 多版本 obdumper/obloader 路由/预检/调度）
│   ├── ptyrunner/              # _obxrunner 低权子进程、PTY 桥接、obclient 防逃逸配置
│   ├── search/                 # fzf 风格多字段模糊匹配 + Frecency 排序算法
│   ├── tui/                    # Bubble Tea 交互组件（主面板、模糊选租户、多选列表、阅后即焚弹窗）
│   └── version/                # 构建版本号与 Git 提交元数据注入
├── configs/
│   ├── config.example.yaml     # 跳板机主配置样例
│   └── templates/
│       ├── roles/              # 4 类运维账号（ro/sync/monitor/archive）权限模板
│       └── baselines/          # base / 3.x / 4.2 / 4.3 / 4.4 × mysql/oracle × prod/test 基线
├── deploy/
│   └── obxd.service            # systemd 单元文件与目录初始化脚本
├── devlab/                     # 3 容器 Docker 离线仿真实验室（obsim + test/prod 跳板机与 E2E 矩阵）
└── docs/
    ├── assets/
    │   └── architecture-layered.svg  # 系统分层技术架构图（矢量 SVG）
    └── DESIGN.md                     # 本文档
```

---

## 3. 安全模型、三级 RBAC 与密钥体系

### 3.1 三级 OS 账号映射 RBAC
在 `config.yaml` 中维护 `os_role_mapping`，支持自定义追加系统账号或系统组：
- **`admin`**：默认映射生产/测试 `root`（核心 DBA）。
- **`operator`**：默认映射生产 `obuser`、测试 `obtest`（业务研发/运维操作员）。
- **`viewer`**：默认映射生产 `view`（仅查询与安全导出人员）。
- 未命中任何映射表的 Linux 系统用户**默认拒绝访问**（`Deny by Default`）。

### 3.2 前后端双重裁剪矩阵
`obx` 启动时向 `obxd` 握手获取当前身份角色与功能权限位，**客户端动态裁剪菜单和 `obx --help` 子命令列表**；同时 **`obxd` 服务端在每次 RPC 调用入口做强制二次鉴权**，越权请求直接拦截并记录审计事件。

| 功能菜单 / 操作域 | `viewer`（`view`） | `operator`（`obuser` / `obtest`） | `admin`（`root`） | 可见数据库账号范围 |
| :--- | :---: | :---: | :---: | :--- |
| **1. 免密连库 / SQL 执行** | 可见（`prod` 强制只读与弱读） | 可见（`prod` 选 `readonly` 默认弱读，可切强读） | 可见（`prod` 选 `readonly` 默认弱读，可切强读） | `viewer`: 仅 `readonly`<br>`operator`: `biz` + `readonly`<br>`admin`: 全部（含管理员与4类运维） |
| **2. 数据导出（轻量快导 + `obdumper`）** | 可见（安全子集 + 配额） | 可见（安全子集 + 配额） | 可见（安全子集） | 同上 |
| **3. 数据导入（`obloader`）** | **隐藏 & 拦截** | 生产默认隐藏&拦截 / 测试可见（安全子集 + 配额） | 可见（安全子集） | `operator`: `biz`<br>`admin`: `biz` + `admin` |
| **4. 导数任务中心（非 `admin` 为「我的导数任务」）** | 仅看本人发起任务 | 仅看本人发起任务 | 查看与管控全部用户导数任务 | — |
| **5. 租户标准化部署** | **隐藏 & 拦截** | **隐藏 & 拦截** | 可见（新建标准化租户、部署任务与历史记录、角色模板管理） | — |
| **6. 资产与纳管中心** | **隐藏 & 拦截** | **隐藏 & 拦截** | 可见（租户台账、集群管理、OCP 4.x 数据源、老租户纳管、一致性对账、失效租户清理） | — |
| **7. 基线与漂移巡检** | **隐藏 & 拦截** | **隐藏 & 拦截** | 可见（单租户/集群级/批量漂移巡检与修复、基线模板维护） | — |
| **8. 用户密码解密（`secret reveal`）** | **隐藏 & 拦截** | **隐藏 & 拦截** | 可见（单账号 + 可选口令，含已失效租户历史密码） | 全账号（单次仅限 1 个） |
| **9. 系统配置与审计** | **隐藏 & 拦截** | **隐藏 & 拦截** | 可见（凭据与 Vault 安全、多版本工具、导数与磁盘策略、连接护栏、全局过滤与角色规则、审计日志） | — |

> **主菜单单一归属与快捷键约束**：`admin` 一级主菜单固定为 **9 项**，完整匹配 `1-9` 单键直达（`viewer` 3 项、`operator` 3~4 项，非 `admin` 的租户明细与单条 SQL 通过 `obx tenant` / `obx exec` 命令进入）。二级模块按影响面实行单一主归属，避免跨菜单重复：
> - **租户标准化部署**：`新建标准化租户` / `部署任务与历史记录`（展示最近 30 条记录，标注当前列表总数、可续跑数及 `completed (⚠N)` 基线告警状态，支持查看步骤与告警/失败明细、重打双交付单、克隆新建、断点续跑与关单） / `角色模板管理`（`obx template roles`）。
> - **资产与纳管中心**：`租户台账管理`（顶栏扫描直达第 2 层实时纳管，非 `sys` 租户详情支持单目标基线 Diff） / `集群管理`（详情支持第 2 层实时纳管、集群级基线 Diff 及下钻租户详情） / `OCP 4.x 数据源` / `老租户纳管`（第 1/2/3 层缺口向导 + 高级离线 YAML `scan`/`apply`） / `租户一致性对账` / `失效租户清理`。
> - **基线与漂移巡检**：`单租户基线漂移巡检与修复` / `集群级参数漂移巡检与修复` / `批量巡检与导出报告` / `基线模板维护`（顶栏收敛为新建与 Excel/CSV 导入导出/空模板）。
> - **系统配置与审计**：`凭据与 Vault 安全`（整合预设密码 `vault_preset`、5 类运维候选密码池、Vault 密码与门禁策略、在线轮换主密钥，`obx secret` 无参复用） / `多版本工具管理` / `导数与磁盘保护策略` / `连接护栏与熔断管理` / `全局过滤与角色分类规则`（`obx filter`） / `操作审计日志`。

### 3.3 双进程隔离与零明文密码暴露

1. **内核级不可伪造鉴权（`SO_PEERCRED`）**：
   - `obxd` 监听 `/run/obx/obxd.sock`（权限 `0666`，目录 `/run/obx` `0755`）。
   - 每次连接建立时，`obxd` 调用 Linux `getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)` 直接向内核索取对端进程真实 `PID / UID / GID`，客户端传参中的用户名仅作展示，**无法通过环境变量或参数伪造身份**。
   - 配置文件 `/etc/obx/`、主密钥 `/etc/obx/master.key`、数据库 `/var/lib/obx/obx.db` 对 `obuser`/`view`/`obtest` 物理不可读。

2. **连库零明文与防逃逸加固（`obclient` PTY 桥接）**：
   - `obxd` 不把数据库密码下发给 `obx` 进程，而是由 `obxd` 侧代为拉起 `obclient`，并通过 PTY 伪终端（同步 `SIGWINCH` 窗口大小、信号与输入输出流）桥接至用户终端。
   - **降权防提权**：`obxd` 以 `root` 运行，拉起 `obclient` 前强制降权切换至专用无特权非登录系统用户 `_obxrunner`（`nologin`，无 sudo 权限），杜绝交互客户端内执行 `\!` 获得 `root` shell。
   - **匿名 fd 传密与首包即擦除**：Linux 下生成一次性 `my.cnf` 并归属 `_obxrunner` 后立即 `unlink` 文件路径（`/tmp` 零可见文件），通过 `ExtraFiles` 传入 `--defaults-extra-file=/dev/fd/3`；一旦 `obclient` 吐出首包或触发超短兜底定时器，立刻对其文件句柄覆写全 0 并 `Truncate(0)` 截断释放，确保用户即便在会话内执行 `\!` 也无法窃取任何在线用户的数据库密码。
   - **客户端执行边界加固**：所有 `obclient` 启动默认注入 `--local-infile=0` 禁止客户端本地文件加载；启动前自动探测并缓存 `obclient --help`，若目标版本支持 `--sandbox` 则自动启用沙箱模式禁用系统命令转义。
   - **跨会话命令历史隔离持久化**：守护进程在私有数据目录（默认 `/var/lib/obx/history/`，`0700`）按「OS UID + 集群 + 租户」维护命令历史；每次会话启动前拷贝至仅归属 `_obxrunner` 的一次性临时副本并通过 `MYSQL_HISTFILE` 与 `HOME` 注入，退出时校验为常规文件后按增量追加回写（封顶 2000 行、保留 `libedit` 头行）并销毁临时目录，既支持跨会话 `↑` / `Ctrl+R` 历史复用，又杜绝跨用户或跨租户窥探。

3. **导数隔离执行与全链路零明文审计**：
   - 每个导数任务启动前，`obxd` 在私有隔离工作目录（`0700` 归 `_obxrunner`）准备任务执行环境，并降权以 `_obxrunner` 身份运行 `obdumper` / `obloader`；任务日志、SQLite 台账、审计记录与等价命令行全链路严格零明文密码（真实工具运行期局部密码变量在进程启动后立即擦除）；建议跳板机 `/proc` 挂载 `hidepid=2` 配合隔离。
   - 导出的目标目录输出文件需归属或可读于发起任务的 OS 用户（`obxd` 在安全沙箱校验目标路径合法后，处理目录属主与权限映射）。

### 3.4 底层密码学存储与主密钥管理
- **行级 AEAD 加密**：每条数据库密码均生成独立的 96-bit 加密级随机 `Nonce`，使用 **AES-256-GCM** 加密；附加认证数据（AAD）绑定 `<cluster_name>:<tenant_name>:<username>`，彻底杜绝跨租户密文替换攻击。
- **主密钥分离存放与重启自动恢复**：
  - 32 字节主密钥（Master Key）存放在 `/etc/obx/master.key`（权限 `0400`，属主 `root:root`），与 SQLite 数据文件（`/var/lib/obx/obx.db`）分离存放。
  - 跳板机重启时，`systemd` 自动拉起 `obxd`，`obxd` 启动瞬间读取 `/etc/obx/master.key` 载入受保护内存，**所有免密连库与导数服务立即自动恢复，无需人工介入解封**。
  - `obxd` 仅在内存中保留主密钥，**不会把所有数据库密码解成明文常驻内存**；每次连库、导数或解密时按需瞬时解密单条记录，使用后立即将明文 `[]byte` 置零擦除。
- **密钥轮换**：提供 `obx key rotate`（仅 `admin`），支持在服务不中断的前提下生成新主密钥、在 SQLite 事务内完成全量凭证重加密并原子替换 `master.key`。

### 3.5 DBA 用户密码解密与分级 Vault 密码门禁
针对 DBA 临时取回明文密码以及管理员级高危操作，设立了以独立 Vault 密码为核心的分级安全门禁（仅限 `admin` 持有与触发，绝不扩散至 `operator`/`viewer`）：
1. **权限与范围硬限制**：`obx secret reveal` 仅 `admin`（`root`）可调用；**严格单次仅允许查询 1 个租户下的 1 个账号**，接口层与 CLI 层均禁止批量解密或全库导出。
2. **可配置的 4 组高危操作门禁（`obx secret policy`）**：在 `obx init` 或通过 `obx secret policy` 在线热配中，由 DBA 按需启用独立 Vault 密码（`Argon2id` 哈希存储）并配置以下 4 个高危功能域分组（`prod` 环境默认全部开启，`test` 环境默认全部关闭，可按需通过 `obx secret policy` 单独启用）：
   - **分组 1（明文密码暴露 `reveal`）**：单账号明文密码解密（`secret reveal`）、历史重打交付单，以及新建租户/断点续跑当次完成后的明文安全交付单（同一操作流前序已校验过口令时不重复输入）。
   - **分组 2（密钥与凭据变更 `secret_mutate`）**：在线轮换主密钥（`obx key rotate`）、预设密码增删改、探测密码池修改/清空/从预设导入，以及已有集群 `sys`、OCP 查询/管理凭据（含已有管理凭据覆盖/清空与修改 OCP `endpoint`）、租户账号密码的覆盖或清空（首次纳管探测、未纳管账号首次补录与首次补配 OCP 管理凭证不拦截）。
   - **分组 3（远端集群与租户变更 `remote_change`）**：标准化建租户（`provision execute`）、部署断点续跑（`provision resume`）、基线一键修复（`baseline fix`）。
   - **分组 4（本地资产删除与策略变更 `local_admin`）**：下线/删除本地集群、租户、OCP 数据源记录及其关联密文，应用租户一致性对账变更（改名重加密、标记失效、闪回恢复、ID 回填）与批量清理已失效租户本地记录，修改/重置导数与磁盘保护策略（`transfer_policy`），以及在线调整/重置数据库连接护栏策略与手动解除认证冷却熔断（`obx guard`）。
   - **策略管理底线与应急恢复**：门禁启用状态下，修改分组开关、修改或关闭 Vault 密码本身始终强制校验当前 Vault 密码；CLI 非交互场景通过 `--passphrase-stdin` 从标准输入读取口令（不提供明文命令行参数）。若遗忘密码，提供受控本机离线命令 `obx secret reset-passphrase`，强制要求先停止 `obxd` 服务并校验主机 `master.key`/`obx.db` 读写权限与手打确认词后重置，并写入 `vault.passphrase.reset` 高危审计日志。
3. **可选用途与单号**：支持通过 `--reason` / `--ticket`（或 TUI 表单可选项）记录查看原因与变更单号。
4. **防留痕阅后即焚展示**：
   - **默认模式**：进入 TUI **Alternate Screen（备用屏幕缓冲区）** 弹窗显示连接串与明文密码，启动 **30 秒倒计时**（按任意键或倒计时归零自动退出清屏），**明文绝不留在终端滚屏历史（scrollback）与普通会话录屏正文外**。
   - **显式复制模式**：提供 `--plain` 显式参数，仅在特殊复制需求下输出单行明文（终端给出风险提示）。
5. **高危审计留痕**：无论成功操作还是 Vault 密码校验失败，全部强制写入高危级别审计日志（记录操作时间、动作、受控分组或展示模式、目标 `账号@租户#集群`、可选用途/单号、校验结果）。

### 3.6 生产数据库连接安全与性能护栏

为防止 `obx` / `obxd` 直连生产 `sys` 租户与业务租户时因错密重连、并发叠加或空闲会话占用对线上数据库产生连接句柄与资源冲击，建立从底层驱动到守护进程闸门的全链路护栏体系：

1. **连接句柄收口与短连接压缩**：
   - **MySQL 单连接收口**：`ob.OpenDB` 显式配置 `SetMaxOpenConns(1)`、`SetMaxIdleConns(0)`、`SetConnMaxLifetime(2m)`，且所有内部数据库访问统一收敛至受控 `ob.OpenSession` 入口，杜绝连接池多开与空闲连接残留。
   - **Oracle `obclient` 建连超时与进程组回收**：启动前探测并缓存 `--connect-timeout=5`；批处理运行在独立进程组（`Setpgid`），上下文超时或流式中断时强杀进程组。
   - **压缩无谓短连接**：基线漂移巡检（`baseline diff`）对 `OB >= 4` 参数合并为单条 `GV$OB_PARAMETERS WHERE NAME IN (...)` 批量查询，对全局变量优先执行单次 `SHOW GLOBAL VARIABLES`，将 Oracle 租户的几十次 `obclient` 建连压缩至 1~2 次；托管与第 3 层批量账号治理优先复用同一个 `admin` 会话一次拉取用户清单与锁号阈值。

2. **错误分类快断与 SQLite 持久化冷却熔断**：
   - **精确错误分类**：将建连/鉴权异常精确区分为认证失败（`1045` / `ORA-01017` / `Access denied`）、账号锁定（`ORA-28000` / `locked`）、网络/路由连通故障（`i/o timeout` / `ECONNREFUSED` / `Unknown tenant` 等）与其他 SQL 报错。
   - **同请求短路**：批量托管与第 3 层批量治理（`rescan_and_probe` / `probe_only`）中，同一账号遇非密码错误或冷却拦截立即终止后续候选密码，若为连通性故障则立即整租户短路；建租户阶段 2 路由探活遇 `1045`/锁号立即中止重试。
   - **跨请求持久化冷却（`auth_circuit_breakers`）**：按 `(cluster_name, tenant_name, username)` 在 SQLite 持久化连续认证失败次数与 `cooldown_until`（`obxd` 重启不丢失），网络故障不计数，锁号立即冷却；冷却期内阻断自动探测/巡检撞库；更新或验证正确密码（使用 `BypassCooldown`）成功后自动清除，也可由 `admin` 通过 `obx guard unlock` 手动解除。

3. **跨用户分层并发闸门（`obxd` 全局协调，参数存于 SQLite `meta_kv` 在线热生效）**：

| 护栏维度 | `prod` 默认值 | `test` 默认值 | 超限行为 |
| :--- | :---: | :---: | :--- |
| 单集群 `sys` 租户内部短连接并发上限 | `1`（严格串行） | `2` | 排队等待（默认 `5s`），超时拦截返回 |
| 单集群内部短连接并发上限 | `4` | `8` | 排队等待（默认 `5s`），超时拦截返回 |
| 单租户内部短连接并发上限 | `2` | `4` | 排队等待（默认 `5s`），超时拦截返回 |
| 导数/导入并发任务数（全局 / 单租户） | `2` / `1` | `4` / `2` | 立即拒绝并列出当前正在运行的任务 |
| 认证失败熔断阈值（`sys` / 业务租户） | `2` 次 / `3` 次 | `5` 次 / `5` 次 | 触发冷却（`prod` `10m` / `test` `3m`） |
| 内部短查询上下文超时 / `obx exec` 行数上限 | `15s` / `10000` 行 | `15s` / `10000` 行 | 上下文取消 / 超限中断流式读取引导 `dump` |
| 交互式 PTY 空闲自动断开（`obx conn`） | `30` 分钟 | `0`（不限制） | 超时提醒并关闭 `ptmx`、强杀 `obclient` 进程组 |

   - `obx exec` 与 `obx conn` 不覆写数据库端自身的 `ob_query_timeout`，直接尊重租户既有超时基线；客户端 UDS 断连时同样立即回收 `obclient` 进程组。

4. **生产侧来源标识与运维止血入口（`obx guard`）**：
   - MySQL DSN 默认注入 `connectionAttributes=program_name:obx`；内部只读 SQL 在语句尾部安全追加 `/* obx:<op> user=<os_user> */` 注释（不破坏 `/*+ HINT */` 与 OBProxy 前缀路由），便于 DBA 在 `GV$OB_PROCESSLIST` 与 `GV$OB_SQL_AUDIT` 中检索定位。
   - 管理员可通过管理中心「连接护栏与熔断管理」面板或 `obx guard` CLI（接入 `local_admin` Vault 门禁）实时查看活跃短连接/PTY/导数任务与熔断列表、在线热调全部护栏参数或一键恢复默认、以及手动解锁冷却记录。

---

## 4. 核心功能模块详细设计

### 4.1 资产同步与 OCP 混合集成

为兼顾「已接入 OCP 的规范集群」与「未接入 OCP 的独立集群」，采用 **OCP 优先 + 直连兜底** 的混合资产引擎：

1. **OCP OpenAPI 对接规范（基于 OCP V4.1+ / V4.5）**：
   - **认证与读写双凭证隔离**：支持 **AK/SK 签名认证**（`Authorization: OCP-ACCESS-KEY-HMACSHA1 {AK}:{Signature}` + RFC1123 `Date`，严格按请求方法、Content-MD5、Content-Type、Date、Host、`x-ocp-headers`、URI+排序 Query 构造 `message` 计算 `HMAC-SHA1`）与 HTTP Basic 认证。每个 `ocp_sources` 数据源采用**双槽位凭证模型**，并允许两套凭证独立选择鉴权方式：
     - **查询（只读）凭证（必填）**：使用独立 AAD `ocp:<name>` 加密存储于 Vault；用于集群与 OBProxy 发现同步、租户列表扫描，以及建租户前拓扑/租户分布/Unit 规格只读拉取。
     - **管理（建租户）凭证（可选）**：使用独立 AAD `ocp_admin:<name>` 加密存储于 Vault；专用于发起建租户（`POST /api/v2/ob/clusters/{id}/tenants/createTenant`）及轮询该建租户异步任务（`GET /api/v2/tasks/instances/{taskId}`）。执行**严格隔离拦截**——未配置管理凭证的数据源禁止发起建租户并引导通过 `obx ocp edit` 补配；保存管理凭证默认调 `GET /api/v2/ob/clusters` 验通，同时支持 `--skip-verify` 以兼容无集群列表只读权限的专用账号。建租户在 OCP 侧属于集群级变更操作，管理账号需具备目标集群 `CLUSTER_MANAGER`（或含新建租户权限的自定义角色，仅 `TENANT_MANAGER` + `VIEWER` 通常会触发 HTTP 403）；`obx ocp test` 会在管理凭证连通后尽力调用 `GET /api/v2/profiles/me` 展示当前 OCP 角色并在缺少集群管理角色时预警。
   - **流控与容错**：识别 `HTTP 429` 与 `RateLimit-Reset` 响应头做指数退避重试，常规元数据同步缓存至本地元库，避免高频请求打满 OCP 限流窗口。
   - **核心使用接口**：
     - 集群与版本/Zone 拓扑发现：`GET /api/v2/ob/clusters`、`GET /api/v2/ob/clusters/{id}`
     - 租户列表与详情：`GET /api/v2/ob/clusters/{id}/tenants`（支持多页分页拉取全量与全状态租户，解析不可变 `obTenantId` 与 OCP 主键 `id`）、`GET /api/v2/ob/tenants`
     - Unit 规格套餐查询：`GET /api/v2/ob/unitSpecs`（按集群实时拉取规格选项，支持模糊筛选与勾选）
     - OBProxy 接入地址发现：`GET /api/v2/obproxy/clusters` 及关联集群关系
     - 当前账号角色自检：`GET /api/v2/profiles/me`（用于 `obx ocp test` 校验管理凭证角色）
     - 标准化建租户：`POST /api/v2/ob/clusters/{id}/tenants/createTenant` 并轮询异步任务实例状态 `GET /api/v2/tasks/instances/{taskId}`（注意：OCP 创建租户后不会明文返回或同步工具所需的业务/运维账号，由 `obx` 紧接着直连新租户接管初始化）。
2. **直连兜底模式**：
   - 针对未纳入 OCP 的集群，DBA 录入集群 OBProxy 地址与 `sys` 租户凭证后，`obxd` 支持直连 `sys` 租户做资产盘点（OB 4.x 读 `DBA_OB_TENANTS` 的 `TENANT_ID`/`STATUS`/`IN_RECYCLEBIN`，OB 3.x 读 `__all_tenant`）、老租户纳管、租户一致性对账与运维查询；**新建租户本体当前统一通过 OCP API 完成**（暂不做直连 `sys` 执行 `CREATE TENANT`）。

---

### 4.2 租户标准化部署（新建租户，仅 `admin`）

#### 4.2.1 标准化部署流水线（选择为主、两阶段容错）
1. **选择目标集群（仅 OCP 纳管集群）**：从已关联 OCP 的集群中选取目标集群（需关联数据源已配置独立管理/建租户凭证），自动识别 OB 版本，并**实时调用 OCP 查询凭证 API 拉取集群 Zone 拓扑、副本形态与可用 Unit 规格列表**。
2. **选择资源与基础规范（尽量免手输）**：
   - **Zone 副本形态**：跟随目标集群的 Zone 分布自动确定，无需逐 Zone 手工配置；
   - **Unit 数量**：默认固定 `1`（当前不展开 `unit_num > 1`）；
   - **Unit 规格**：从 OCP 实时拉取的规格列表中**模糊搜索/勾选**，当 OCP 返回 Zone 统计时同步展示各 Zone 剩余 CPU/内存并标注超出单 Zone 余量的规格（选中超限规格时提示确认）；
   - **Primary Zone 智能均衡推荐**：**严禁默认 `RANDOM`**（避免分布式执行计划），且均衡仅针对前两个主承载 Zone（如 `zone1` 与 `zone2`，不包含第 3 个备选/仲裁 Zone 如 `zone3`）；向导自动从 OCP 拉取该集群现有业务租户的 `primaryZone` 分布，仅按**业务租户数量**（与 CPU 核数无关）统计以 `zone1` 开头与以 `zone2` 开头的数量，数量更少者自动作为首选推荐（如 `zone2;zone1` 或 `zone1;zone2`，理想状态下集群内各占一半），下拉同时展示当前统计数量并保留 `zone1;zone2;zone3` 等自定义分号顺序备选（绝不出现逗号 `,`）；
   - **白名单**：固定默认 `%`，不增加多余交互；
   - **兼容模式、字符集与字符序**：下拉选择 `MySQL` / `Oracle` 及字符集（`utf8mb4` / `gbk` / `gb18030`）。`MySQL` 模式下联动选择预设字符序（`utf8mb4_general_ci` 默认 / `utf8mb4_bin` / `utf8mb4_unicode_ci` / `utf8mb4_0900_ai_ci`、`gbk_chinese_ci` / `gbk_bin`、`gb18030_chinese_ci` / `gb18030_bin`）或手输自定义合规字符序，建业务库同步显式携带 `DEFAULT CHARACTER SET <charset> COLLATE <collation>`；`Oracle` 模式仅选字符集，不传字符序（由 OCP 默认处理）；
   - **细粒度逐级回退与前置校验**：向导全流程支持逐屏 `Esc` 精确退回上一屏并保留全部已填状态（回显上次光标位置）与顶部面包屑；租户名/业务库名/用户名在输入阶段即时校验标识符规则与集群已有租户重名拦截；手输密码强制非空并要求二次确认；支持从历史部署任务一键**克隆配置**快速发起新租户创建；
   - **版本化场景与 `loadType` 联动**：
     - `OB < 4.2.5`：租户不拆分负载场景，调 OCP API 不传 `loadType`，仅依靠对应版本×模式的 `obx` 基线参数控制；
     - `OB 4.2.5.0 ~ 4.3.x`：租户不拆分负载场景（分别匹配 `ob4.2-<mode>` / `ob4.3-<mode>` 基线），按 OCP 4.3.5+ 规范自动默认传入 `loadType`（默认 `EXPRESS_OLTP`，可选 `EXPRESS_OLTP` / `COMPLEX_OLTP` / `HTAP` / `OLAP` / `KV`，支持确认前微调或 `--no-load-type` 显式跳过），OCP 建完后再由 `obx` 基线参数覆写团队最终规范；
     - `OB >= 4.4`：向导必选业务负载场景（`oltp` / `htap` / `olap`），自动匹配对应场景基线并默认联动 `ocp_load_type`（`EXPRESS_OLTP` / `HTAP` / `OLAP`），同时持久化至 `tenants.workload_type`；
   - **业务标识、业务库与业务用户（单选联想 + 1:1 快捷通道）**：
     - 输入租户名，**业务系统名**支持置顶 1 键沿用租户名、搜索台账历史已登记系统名或手动输入新系统名（存入 `tenants.alias`，兼作模糊搜租户别名与安全交付单系统名）；
     - 提供常规 **1:1 业务快捷通道**（同名库 + 同名用户：`prod` 默认 18 位强随机密码，`test` 环境交互与 CLI 均默认「同名小写密码」——Oracle 模式用户名大写但密码统一小写，避免大小写混用）直接跳过多步录入，需多库/多用户/手输密码时再展开自定义；
     - **批量创建多租户（仅 `test` 环境）**：向导支持「多环境后缀模板（输入前缀并勾选 `dev` / `sit` / `uat` 等后缀）」与「逗号分隔多租户名」两种批量形态，非交互 CLI 同步提供 `--names` 与 `--env-suffixes` 参数（`prod` 环境硬拦截）。单 Zone 集群直接沿用唯一 Zone，多 Zone 集群按双主 Zone 当前业务租户数依次动态交替均衡分配 Primary Zone；自定义业务库/用户支持 `{tenant}` 占位符或固定共享名；确认整批 Dry-Run 汇总卡片（含 `Unit 规格 × N` 余量评估）后顺序创建并汇总输出全部成功租户的研发交付单（直出业务密码，单个失败不中断其他租户）；
     - **MySQL 模式**：支持建 1 个或多个业务库、1 个或多个业务用户，并指定各业务用户拥有读写权限的目标业务库（高频单库/单用户场景回车即自动绑定、跳过映射步骤；多库多用户场景提供至少勾选 1 个库的映射界面，支持一键全选所建业务库）。业务用户除拥有绑定业务库的读写与 DDL 权限外，**默认额外授予全租户只读权限（`GRANT SELECT ON *.*`）**；
     - **Oracle 模式**：用户即 Schema（无独立建库映射步骤），支持便捷录入 1 个或多个业务用户（默认大写），依次授予 `CONNECT, RESOURCE`、`CREATE VIEW`，以及全租户只读权限 `SELECT ANY TABLE, SELECT ANY DICTIONARY`（模板可配）。
3. **强制 Dry-Run 预览与二次确认**：
   - 执行前输出完整脱敏确认卡片：OCP 建租户请求参数（集群/规格/Primary Zone/`loadType`/字符集与字符序）、拟建业务库与全部账号清单（含命名与密码策略，密码脱敏）、拟下发的租户参数与全局变量清单；
   - 确认菜单支持「预览完整脱敏 SQL 清单」与「修改指定配置项」单项微调（含切换目标集群与兼容模式时的不兼容项自动清理补全），校验未通过时严禁触发执行，按 `Esc` 退回基线选择，显式点击取消才退出向导；交互执行期间在终端实时展示已耗时 Spinner（遇 OCP 403 返回精准权限排查指引）。
4. **阶段一：OCP 建租户与立即加密落库**：
   - 调用 `POST /api/v2/ob/clusters/{id}/tenants/createTenant` 创建租户并轮询 `GET /api/v2/tasks/instances/{taskId}` 至成功；
   - 一旦租户就绪，**立即**将租户元数据与管理员（`root`/`SYS`）密码加密写入本地 Vault，并在 `provision_jobs` 表推进任务状态，确保后续初始化阶段任何异常都不会丢失管理员密码。
5. **阶段二：租户内幂等初始化与断点续跑**：
   - 自动探测 OBProxy 路由连通性（带重试等待路由刷新）；
   - 按方言适配器幂等创建**业务库 / Schema**、**业务主账号**，以及勾选启用的标准化运维账号（`readonly`、`sync`、`monitor`、`archive`，自动补齐 MySQL `SELECT ON oceanbase.*` / Oracle `SELECT ANY DICTIONARY` 导数与字典权限，角色与系统权限拆分授权）；
   - 按 **`OB 版本 × 兼容模式`**（`OB < 4.4`）或 **`OB 版本 × 兼容模式 × 场景（oltp / htap / olap）`**（`OB >= 4.4`）加载数据库中的租户基线，直接逐项执行 `ALTER SYSTEM SET` 与 `SET GLOBAL`；**租户参数与全局变量执行失败属于非阻塞告警**（单步记为 `warning` 且不中断其余项下发）：只要建库与账号全部成功，任务即以 `completed` 终态完成（零额外续跑挂单）、退出码为 `0` 并正常输出双交付单（批量部署同步并入汇总交付单），同时在当次摘要、批量汇总与历史任务（`completed (⚠N)` 及详情明细）中醒目标注未生效项，统一交由后续「基线管理与巡检」（`obx baseline diff / fix`）复查修复；
   - 建库或账号创建失败仍保持阻塞（`failed`）并支持断点续跑；混合失败续跑补齐核心步骤后，若仅剩基线参数/变量未生效亦按上述非阻塞告警规则完成并交付；
   - 将全部新建账号加密写入 Vault，新租户即刻按 RBAC 角色生效可用；
   - **安全风控边界与防误续跑四道硬护栏**：仅允许对 `obx` 自身发起且未完成的 `provision_jobs` 执行**幂等断点续跑初始化**；**不做「接管外部手工建的空租户全量初始化」**，杜绝误伤已投产生产租户（外部手工建的租户统一走「老租户纳管」流程按需纳管）。为避免任务中断后被外部手工处理完毕再误触续跑，强制执行四重防护：
     1. **阶段 1 失败硬隔离**：阶段 1（`ocp:create`）未成功建出租户的任务禁止 `resume`，修正后需重新发起新建或查 OCP 后走老租户纳管；
     2. **8 小时硬过期窗口**：超过 8 小时的未完成任务自动锁死禁止续跑；
     3. **续跑前远端现状预检**：每次 `resume` 写入前先连入目标租户探测业务库/Schema 是否已存在用户表以及未完成目标账号是否已存在，一旦发现外部变更信号一律硬阻断并引导关单转纳管；
     4. **不可逆关单终态（`abandoned`）**：支持通过历史记录面板或 `obx tenant close-job <job_id>` 将任务标记为「已人工接管/作废」，永久禁止续跑且不影响本地台账。
6. **按环境隔离的可复制纯文本交付单**：
   - 建完后直接在当前终端滚屏按**无边框纯文本块**输出（清晰分割线区分，零花哨表格边框干扰鼠标划词复制粘贴，全程写审计）：
     - **生产环境（`prod`）双交付单**：
       - **【给安全部门】**：系统名（`alias`）、**仅业务用户**的 OB 三段式用户名（`user@tenant#cluster`）及用户密码（不含管理员及运维用户）；
       - **【给研发人员】**：仅覆盖**业务用户**与**只读用户**，包含 OBProxy 连接信息、租户/库名；只读用户附带密码，**业务用户严禁附带明文密码**并附注提示「业务用户密码请提交安全服务流程申请」；底部统一引导直接输入 `obx` 进入交互工作台完成免密连库、运维快查与数据导出（不再逐行拼接 `obx conn` 命令）。
     - **测试环境（`test`）单交付单**：
       - 不再生成安全部门交付单，仅输出 **【给研发人员】**，**业务用户与只读用户均直接附带明文密码**（仍严禁包含管理员及运维用户；若管理员在 `test` 环境手动开启 Vault `reveal` 门禁，则同样先隐藏并验密展示）；单租户交付单底部引导输入 `obx` 进入交互工作台完成免密连库、运维快查与数据导入导出，批量部署时在汇总末尾统一附注一次。

#### 4.2.2 数据库化角色模板与参数/变量基线（免手工改文件）

##### 1. 存储定位与维护方式（本地 SQLite 元库优先）
- **全数据库管理**：角色模板（`role_templates`）、集群参数基线与租户参数/变量基线（`baseline_profiles` / `baseline_items`）全部存入 `obxd` 元数据库，初始化时自动写入开箱即用的默认数据。
- **工具内交互定制与批量导入为主**：DBA 直接在 `obx` 交互菜单中完成增、删、改、启停、绑定预存密码，以及通过 **Excel (`.xlsx`) / CSV 规范表** 或 **SQL / `key=value` 文本** 批量维护基线。
- **跨跳板机模板迁移（Excel / CSV）**：支持通过 `obx baseline export` / `import` 将全部基线导出为标准 9 列 `.xlsx` 或 `.csv` 规范表（零明文），并在其他跳板机批量导入（支持 `merge` 增量合并与 `replace` 整套替换及 `--dry-run` 预览）。
- **本地 SQLite WAL 高可靠持久化**：单跳板机独占本地 SQLite（WAL 模式 + `MasterKey` 分离存放），彻底消除“救火工具反向依赖外部数据库集群”的可用性风险；配合一致性快照备份与 `/etc/obx/master.key` 异机分离保管即可满足跳板机灾备恢复需求。

##### 2. 账号命名与按类预存密码策略（零明文红线）
- **命名规则可配**：每类运维账号在角色模板中支持配置固定用户名（如全集群统一叫 `ro_user` / `view`）或带租户占位符（如 `ro_{tenant}`）。
- **按类预存固定密码（免手输）**：
  - 除业务账号外，**管理员（`admin`）、只读（`readonly`）、同步（`sync`）、监控（`monitor`）、归档（`archive`）均支持按角色类别绑定 Vault 预存固定密码（`vault_preset`，存于 `secret_presets` 表，支持 `role_key` 按角色归属隔离展示与修改）**，同时支持按需切换为强随机密码（`random`，18 位自动剔除 `@ # ' " $ \` \\` 高危字符）或单次手输（`prompt`）；
  - 业务主账号在生产默认使用强随机密码（或手输），测试环境额外支持与用户名同名/随机/手输。

##### 3. 参数与变量基线维度（不区分 `prod` / `test`）
测试环境统一遵循生产规范，基线不再按 `prod`/`test` 拆分，分为两大作用域：
- **集群参数基线（`scope = cluster`）**：按 **`OB 版本`** 维护（如 `4.2` / `4.3` / `4.4`，每版本 1 套，`compat_mode` 与 `workload_type` 留空），用于集群级漂移巡检与受控对齐修复。
- **租户参数与全局变量基线（`scope = tenant`）**：
  - `OB < 4.4`（如 `4.2` / `4.3`）：按 **`OB 版本 × 兼容模式（mysql / oracle）`** 各维护 1 套（`workload_type` 留空，不拆负载场景）；
  - `OB >= 4.4`：按 **`OB 版本 × 兼容模式（mysql / oracle）× 负载场景（oltp / htap / olap）`** 各维护 1 套；
  - 租户基线统一包含：
    - `ocp_load_type`（仅 `OB >= 4.3` 生效，如 `oltp -> EXPRESS_OLTP`、`htap -> HTAP`、`olap -> OLAP`）；
    - 租户参数项（`tenant_param`，执行 `ALTER SYSTEM SET ...`）；
    - 租户全局变量项（`global_var`，执行 `SET GLOBAL ...`）。
  - **批量导入与规范表体系（纯 Go 零 CGO）**：
    - **Excel (`.xlsx`) / CSV 自适应双模式**：基线总菜单支持 9 列「多基线总表」（`baseline_name, scope, ob_version, compat_mode, workload_type, item_kind, param_name, param_value, comment`）批量导入/导出及空模板生成；单基线详情支持 4 列「单基线明细表」（`item_kind, param_name, param_value, comment`）导入及空模板生成；
    - **SQL / `key=value` 文本批量导入**：支持本地文件、TUI 多行粘贴及 CLI 标准输入，智能混合解析 `ALTER SYSTEM SET ...`、`SET GLOBAL ...`、`SET @@global....`、裸 `k=v` 与 `[tenant_param]`/`[global_var]`/`[cluster_param]` 分段头，自动剥离引号与提取注释备注；
    - **原子校验与合并策略**：所有批量导入均执行全量原子校验（汇总全部错误行号与原因，存在错误整批拒绝不落库）与零明文安全拦截；支持 `Dry-Run` 变更预览后确认落库，默认 `merge`（增量合并）并支持切换 `replace`（整套替换）。

---

### 4.3 老租户批量渐进纳管（仅 `admin`）

针对存量老租户“数量多、账号命名不标准、只读密码相对统一、业务用户密码未知”的现实痛点，设计如下模型与流水线：

#### 4.3.1 1 对多账号建模与渐进纳管原则
- **唯一键与不可变锚点**：活跃租户（非 `missing`）在集群内以 **`集群名/租户名`** 作为唯一业务标识；同时记录集群内不可变的 OceanBase `ob_tenant_id`（优先）与 OCP 主键 `ocp_tenant_id`（兜底），用于跨改名与删旧建新场景精确识别实体。
- **1 对多账号绑定**：每个租户下的 6 类角色标签（`admin` / `biz` / `readonly` / `sync` / `monitor` / `archive`）支持绑定**多个非标准实际用户名**（例如同时存在 `app_rw`、`pay_rw` 两个 `biz` 账号，或 `view_app`、`ro_bi` 两个 `readonly` 账号），并可指定其中 1 个为默认账号。
- **必选 vs 按需边界**：
  - **必选基线**：租户元数据 + 管理员账号（`root` / `SYS`）；
  - **按需渐进**：只读、业务、同步、监控、归档账号全部按需纳管。尚未录入密码的账号标记为 `unmanaged` 状态，**绝不阻塞该租户的纳管上线（DBA 运维、基线巡检、`view` 只读连接均可立即生效）**。

#### 4.3.2 双入口统一批量引擎
1. **入口 A：TUI 批量向导（适合密码统一的老集群）**：
   - 选定集群 → 自动对比现网租户与已纳管台账，列出「未纳管租户」支持一键全选/多选 → 内存输入候选管理员密码池、候选只读密码池 → 实时进度条并发探测入库。
2. **入口 B：两段式清单流水线（适合大规模复杂存量盘点）**：
   - **Step 1 扫描生成清单（`obx onboard scan`）**：从 OCP 或 `sys` 租户拉取未纳管租户，生成**不含任何明文密码**的纳管清单 `onboard_plan.yaml`；当输入管理员候选密码能连通时，顺手只读扫描租户内全部业务账号（按全局 `system_user` 通配符过滤引擎排除 `ORAAUDITOR`/`LBACSYS`/`proxyro`/`ocp_monitor` 等系统账号，并按真实 `(User, Host)` 聚合 `SHOW GRANTS`），严格按「全局管理员（`root`/`SYS` 或全局 `ALL PRIVILEGES ON *.*`）→ 可配置 `account_role_rules` 命名规则 → 权限兜底（库级 `ALL PRIVILEGES` 或写权限归 `biz`，纯 `SELECT` 归 `readonly`）」预分类为 `readonly` / `biz` / `sync` / `monitor` / `archive` 候选列表。
   - **Step 2 人工核对清单**：DBA 编辑 `onboard_plan.yaml`，补充业务别名/标签、剔除待下线租户、微调非标准账号的角色归属，标记本次需纳管或跳过的账号。
   - **Step 3 候选密码池批量应用（`obx onboard apply -f onboard_plan.yaml`）**：
     - 交互式提示 DBA 输入本次内存级候选密码池（例如 1~3 个常用管理员密码、1~3 个统一只读密码，**仅驻留进程内存，绝不写盘**）；
     - 并发连接目标租户校验账号连通性，校验通过即用 `AES-256-GCM` 加密写入 SQLite Vault；
     - 输出成功/跳过/失败汇总报表，并自动将未匹配成功的条目剥离密码后输出为 `failed_plan.yaml`，DBA 补充或更正后可直接幂等重跑。

#### 4.3.3 防锁号保护（安全硬约束）
使用候选密码池自动探测前，`obxd` 先通过已连通账号或元数据查询目标租户的密码失败锁定策略：
- **Oracle 模式**：查询 `DBA_PROFILES` 中的 `FAILED_LOGIN_ATTEMPTS`（如默认 5 或 10 次）；
- **MySQL 模式**：检查 `connection_control_failed_connections_threshold` 等相关变量。
- **硬保护规则**：单账号在一次探测任务中的密码试探上限严格控制为 `min(候选池大小, 锁定阈值 - 2)`（且内置最大安全上限默认不超过 3 次）；一旦检测到锁定阈值极低（`<= 2`）或触发认证告警，立即跳过该账号并标入 `failed_plan.yaml`，**绝不试锁线上业务或管理员账号**。

#### 4.3.4 未纳管业务账号的过渡期处理
当某老租户已纳管管理员/只读账号，但 `biz` 账号仍处于 `unmanaged` 状态时：
- **`env: prod`（`obuser`）**：在连接/导入选择列表里将该账号标灰提示 `[待 DBA 纳管]`，**严格禁止用户自己手输密码绕过 Vault**，引导 DBA 后续通过两种零侵入路径按需补齐：
  1. 业务方提供原密码后，由 DBA 执行 `obx onboard add-account` 校验录入；
  2. 由 DBA **零侵入新建一个独立运维读写账号**（如 `ob_rw`，授予对应业务库读写权限；Oracle 模式自动绑定 `CURRENT_SCHEMA`），完全不碰原业务账号和密码。
- **`env: test`（`obtest`）**：允许用户选择该未纳管业务账号后，**本次交互临时手输密码**完成连接或导入（密码仅用于本次会话且使用后立刻内存擦除，绝不入库，操作照常写审计）。

#### 4.3.5 全局可配置过滤、角色规则与存量台账重算（`obx filter`）
- **双维规则库与通配符语法**：在 SQLite 中持久化 `global_filter_rules`（区分 `system_user` 与 `system_db`，适用模式 `all | mysql | oracle`）与 `account_role_rules`（按 `priority` 升序匹配 `sync | monitor | archive | readonly | biz`）；支持大小写不敏感与 `*` 通配符（无 `*` 即精确匹配），规则修改实时生效并写入操作审计日志。
- **内置规则不可硬删、重启不复活**：首次初始化一次性注入系统内置过滤与常见角色命名规则（如 `oraauditor`、`lbacsys`、`proxyro`、`oms*`、`*dbmon*`、`dlm*`），通过 `meta_kv` 标记防止重启重复复活；内置规则支持按需启用/禁用（如临时放开 `test` 库）及一键 `reset` 恢复，自定义规则支持完整增删改。
- **软过滤边界与 Oracle Schema 联动**：仅作用于自动扫描发现和导数选库列表，CLI 显式传 `-D` 或手工录入账号继续放行；Oracle 模式下导数检索 Schema 列表时自动叠加 `system_user` 规则避免重复维护，并在交互选库末尾提供「显示全部库/Schema（含已过滤项）」切换。
- **存量台账预览清理与重算（`obx filter reconcile`）**：规则变更不自动覆盖历史存量记录，由 DBA 按需触发预览（Dry-Run）与确认应用：若租户存在可用管理员凭证则先连库拉取最新权限，否则降级仅按命名规则重算；仅清理命中 `system_user` 的 `unmanaged` 账号（绝不删除 `managed` 凭证及 `root`/`SYS` 主管理员占位），并按新规则修正错配角色。

#### 4.3.6 租户一致性对账与失效生命周期（`obx tenant reconcile`）
针对远端 OCP 或 OceanBase 侧执行租户改名、删除或删旧建新导致的本地台账漂移，提供覆盖 OCP 与直连集群的按需双向对账机制（每个集群独立对账，不引入守护进程后台轮询）：
- **不可变身份锚定**：新建租户、纳管租户写入时持久化已取得的 `ob_tenant_id` 与 `ocp_tenant_id`。离线 YAML 计划携带扫描时取得的编号，旧计划和 OCP 暂时未返回编号的新租户可在对账时回填。不提供无 ID 历史改名的手动配对或跨租户密码交叉探测（防止触发账号锁定与共用密码池误配）。
- **全状态拉取与防误判护栏**：
  - OCP 集群按多页分页拉取全状态租户；直连集群通过 `sys` 租户查询全状态。支持 `IN_RECYCLEBIN` 的 OB 4.x 视图直接读取该列，OB 3.x 和缺少该列的 OB 4.x 通过 `SHOW RECYCLEBIN` 识别回收站中的租户。
  - 处于 `MODIFYING`、`LOCKED`、`RESTORING`、`CREATING`、`UNAVAILABLE` 等存活非 `NORMAL` 状态的租户保持 `active`，仅在报告中提示远端状态；仅远端彻底消失、`DROPPING`/`DELETING` 或处于回收站的租户进入失效判定。
  - 若远端返回 0 条用户租户且本地存在 `active` 租户，默认拒绝全量标失效并告警，仅在显式传入 `--allow-empty-remote` 时放行。
- **两阶段预览与应用（`dry-run` → `apply`）**：默认只读预览（免 Vault 口令）。TUI 支持选择应用条目，互换和链式改名须一并选择所依赖的变更。服务端应用前重新盘点远端，若所选变更与预览不一致则要求重新预览。全集群操作会逐个报告盘点失败，盘点成功的集群可继续应用。确认应用接入 `local_admin` Vault 门禁并写入结构化审计日志：
  1. **ID 回填**：同集群同名且本地无 ID，补全 `ob_tenant_id` / `ocp_tenant_id`。
  2. **改名迁移**：同集群不可变 ID 匹配但 `tenant_name` 变更，在同一 SQLite 事务内更新租户名并以旧/新 `vault.AccountAAD` 自动重加密该租户全部已纳管 `tenant_accounts` 密文（支持 `A ↔ B` 互换/链式改名临时占位防冲突），同时迁移 `auth_circuit_breakers` 键名。
  3. **标记失效（`missing`，界面展示「已失效」）**：远端消失/删除中/回收站的本地租户先标为 `missing` 并记录 `missing_at`（UTC）与 `missing_reason`，同时清除对应 `auth_circuit_breakers`；默认列表隐藏且拦截连库、`exec`、导数与基线 Diff（`operator`/`viewer` 不可见），保留本地密文与历史。
  4. **删旧建新同名**：同集群同名但 `ob_tenant_id` 变化时，将老记录标为 `missing` 隔离旧密文并释放名称（清除旧熔断），新租户进入未纳管列表供正常纳管。
  5. **闪回自动恢复**：已标 `missing` 的记录若远端同 ID 恢复为存活状态，自动恢复为 `active`（若名称同时变更则同步完成改名与 AAD 重加密）。
- **交互对账汇总**：默认 TUI 和 `obx --ui shell` 编号菜单按集群汇总全部集群的盘点结果，优先显示查询失败和告警。进入单集群后按变更类型查看明细，待纳管、远端状态及告警可单独查看。长列表支持筛选和翻页，可应用的变更集中在同一勾选页。应用后返回原范围的汇总，顶部显示已应用数量和重新盘点后的剩余变更。重新盘点失败时保留已确认的应用数量，并可重试盘点。独立 `obx tenant reconcile` 继续逐行输出对账报告。
- **失效租户查密与本地物理清理**：清理前允许 `admin` 按主键 `tenants.id` 查阅 `missing` 租户历史密码（复用 `reveal` Vault 门禁、单账号阅后即焚与审计）；管理员二次确认后，通过 TUI「失效租户清理」或 CLI `--purge-missing --yes` 批量清理 **obx 本地** SQLite 记录（连带删除关联 `tenant_accounts`、`usage_history`、`transfer_tasks` 及熔断记录，绝不操作远端 OB / OCP）。`audit_logs` 与 `provision_jobs` 历史记录保持原名不可篡改。
- **覆盖率联动与连库报错引导**：`obx onboard coverage` 与「老租户纳管」第 2 层同步展示漂移提示并支持跳转对账；`obx conn` / `exec` / `dump` / `load` 遇到远端「租户不存在」类错误时提示管理员执行 `obx tenant reconcile`。

---

### 4.4 分级免密连接与重名租户模糊检索

#### 4.4.1 重名租户识别与 `fzf` 模糊检索
测试与多集群环境下经常出现同名租户（如 `ob_test_01/t_pay` 与 `ob_test_02/t_pay`）：
- **租户标识**：租户由 `cluster_name` 与 `tenant_name` 共同确定，界面展示为 `租户#集群`。搜索和 CLI 目标同时识别原有的 `集群/租户` 格式，支持按租户名、集群名、业务别名和标签搜索。
- **模糊检索技术**：本地 SQLite 租户元数据加载到轻量内存索引，执行 **`fzf` 风格多字段有序子序列匹配**（同时匹配 `cluster_name`、`tenant_name`、`alias`、`tags`、`compat_mode`、`env`），并叠加 **Frecency 算法**（综合使用频次 + 时间指数衰减）对候选结果排序，高频常用租户自动置顶。
- **防误连拦截**：`obx conn t_pay` 命中多个租户时，由终端选择器展示 `租户#集群`、模式、版本和别名供用户确认。`obx conn 't_pay#ob_test_02'` 与 `obx conn ob_test_02/t_pay` 均可精确指定该租户。

#### 4.4.2 终端连库与脚本化体验
- **高辨识度防手滑提示符与首行彩色 Banner**：首行 Banner 按环境显示醒目颜色（生产红色 `[obx PROD]`、测试青色 `[obx TEST]`，弱读会话附带 `[WEAK 弱读]` 与切换提示）；`obclient --prompt` 保持纯文本防止老版 readline 光标错位，并以标准前缀清晰标注状态：
  - 生产强一致读：`[PROD][t_pay#ob_prod_01][root]> `
  - 生产弱读会话：`[PROD][t_pay#ob_prod_01][ro_app][WEAK]> `
  - 测试会话：`[TEST][t_pay#ob_test_02][biz]> `
- **全链路弱读保护策略（`obx conn` / `obx exec` / `obx dump`）**：
  - **`prod` + `viewer`（`view`）**：强制开启会话只读事务（`SET SESSION transaction_read_only = 1` / `SET TRANSACTION READ ONLY`）与会话弱读（`SET SESSION ob_read_consistency = 'WEAK'` / `SET ob_read_consistency = 'WEAK'`），导数强制 `--weak-read`，不可关闭；
  - **`prod` + `admin` / `operator` 选用 `readonly` 数据库账号**：默认开启 `ob_read_consistency = 'WEAK'` 与 `--weak-read`，同时允许按需切回强一致读——交互连库内可执行 `SET ob_read_consistency = 'STRONG'`，`obx exec` 支持 `--strong-read`，`obx dump` 支持 `--weak-read=false` 或在向导高级面板关闭；
  - **`prod` 选用读写/管理账号及 `test` 全角色**：默认强一致读，可显式开启弱读。
- **命令行非交互执行（`obx exec`）**：支持 `obx exec <tenant#cluster> -u <role_or_user> -e "SELECT ..."` 或 `-f ./script.sql`（支持 `--strong-read` 与 `-o` 轻量快导直出），同样走 `obxd` 凭据隔离、权限校验与审计日志，便于跳板机日常巡检与批量脚本调用。

---

### 4.5 安全通用导数（专业 `obdumper`/`obloader` + 轻量所见即所得快导）与任务中心

#### 4.5.1 双引擎定位与多版本工具路由
为同时兼顾「百万级大表/整库/全对象 DDL 专业导数」与「小表/查询结果秒级所见即所得表格导出」，采用双引擎协同设计：

1. **轻量快导引擎（零 JVM、纯 Go 原生直出单文件）**：
   - 由 `obxd` 通过只读/弱读流式游标直接生成单文件，无需启动 JVM 与外部工具，适合 10 万行以内的日常快照、对账与业务交付（默认上限 `quick_export_max_rows: 100000`，超限自动提示一键切换 `obdumper` 专业模式）。
   - 支持 **5 种所见即所得格式**（全部使用 Go 标准库实现，零额外三方依赖）：
     - **Excel 工作簿（`.xlsx`）**：表头加粗、自动列宽与筛选，支持单表或多表分 Sheet 存入同一 Excel 文件，彻底避免 Windows Excel 中文乱码；
     - **Excel 友好 CSV（`.csv`）**：自动带 UTF-8 BOM；
     - **轻量单文件 SQL（`.sql`）**：可选带 `CREATE TABLE` + 批量 `INSERT INTO`，适合小表随手备份恢复；
     - **Markdown / 对齐文本表（`.md` / `.txt`）**：直接粘贴进文档与工单；
     - **JSON / JSONL（`.json`）**：供研发脚本消费。
   - **双入口融合**：在 `obx dump` 首页提供「轻量快导」与「专业大导数」二选一；同时 `obx exec` 支持 `-o/--out <file.xlsx|csv|sql|md|txt|json>` 一键把查询结果另存为文件。

2. **专业大导数引擎（多版本 `ob-loader-dumper` 注册表与三级路由）**：
   - 复用 `tool_versions` 注册表（支持独立 `JAVA_HOME`、`GC_OPTS`、`ob_version_range`）按 **单次显式指定（仅 `admin`） > 集群强绑定 > OB 版本区间自动匹配 > 默认版本** 自动路由；注册/编辑面板优先填写安装根目录并自动从目录名或 `lib/*ob-loader-dumper*.jar` 提取版本预填 `VersionTag`，`ob_version_range` 提供常用区间预设（`*`、`4.x`、`2.x,3.x` 等）与英文逗号语法校验，保存前实时检测本地二进制与 `JAVA_HOME` 就绪度（缺失高亮告警并需二次确认）。当未配置专用 `JAVA_HOME` 时，守护进程按 `tool.java_home` → 环境变量 `JAVA_HOME` → `java` 可执行路径反推 → `/etc/profile.d/*.sh` → 系统常见 JDK 目录多级自动探测并去重注入 `PATH`。
   - **跨版本能力感知参数编译**：
     - `< V4.3.5`：将 CSV 包围符 `--column-quote` 自动映射为 `--column-delimiter`；
     - `< V4.3.7`：若请求 `--remap-table` 等高版本特性，预检阶段即拦截提示；
     - OB `< 4.0.0`：工具版本 `>= V3.3.2` 自动启用 `--no-sys` 限制模式（免 `sys` 租户账号与密码依赖）；低于 `V3.3.2` 保留静默注入集群 `sys` 只读凭据；OB `>= 4.0.0` 自动省略 `sys` 参数；
     - **防打爆 CPU 硬护栏**：**所有导出与导入命令始终显式注入保守 `--thread` 与 `--mem`（绝不留空走工具默认 `CPU×2`）**；`prod` 环境 `view` 默认 `--thread 2`（上限 `4`）且强制 `--weak-read`，`obuser` 默认 `4`（上限 `8`），`root` 默认 `4`（上限 `16`）；导出多表 DDL 自动封顶 `--thread <= 4`。
   - **隔离传密与 `0700` 家目录自适应落盘/读取**：
     - 由 `_obxrunner` 低权降权拉起 `obdumper`/`obloader`；任务日志、SQLite 台账、审计记录与等效 CLI 全链路严格零明文密码（真实官方工具仅在最终 `exec` 运行时按需注入凭据，并在启动后立即擦除局部密码变量；推荐跳板机 `/proc` 挂载 `hidepid=2` 配合隔离）。
     - **自适应暂存机制**：目标导出父目录对 `_obxrunner` 可穿越时零拷贝直写；若处于 `0700` 用户家目录（如 `/home/view`、`/home/obuser`）或任意不可穿越子目录下，自动先落盘至 `task_work_dir` 下的隔离暂存目录，完成后写入 `.obx_dump_meta.json` 并原子移交（跨分区自动流式复制）至目标目录且递归 `chown` 为发起 OS 用户；`obloader` 导入面对不可读的 `0700` 源目录时自动创建只读暂存副本，任务结束或中止后自动清理暂存。
   - **防磁盘导满多层防护与路径隔离（支持 SQLite 在线热配置）**：
     - **导出路径与角色隔离**：支持在线配置默认导出根目录 `default_export_dir`（支持 `{user}` 按系统账号隔离，如 `/data/obx_exports/{user}`；留空则默认当前工作目录）；启用 `enforce_export_dir_for_non_admin`（默认 `true`）时，`viewer`/`operator` 强制锁定仅可导出至专属根目录内（解析至最深已存在祖先节点校验软链接，防 `../` 与 symlink 逃逸），`admin` 可自由指定任意安全路径。
     - **双分区水位预检与运行期熔断**：支持在线配置最小剩余空间红线 `min_free_disk_mb`（默认 `2048` MB）、最大磁盘使用率红线 `max_disk_usage_percent`（默认 `90%`）以及按角色单任务配额（并发线程 `viewer=4`/`operator=8`/`admin=16`、JVM 内存 `2G`/`4G`/`8G`、单任务体积上限 `viewer=2G`/`operator=10G`/`admin=50G`，体积支持 `0` 不限）。Pre-flight 与 `StartDump` 启动前同时检查目标输出分区与 `task_work_dir` 暂存分区水位；运行期轻量快导通过字节/水位拦截写入器实时防护，专业引擎通过 1.5s Watchdog 持续巡检累计产出体积与分区水位并监听底层 `No space left on device` 报错。
     - **按终止原因区分半成品清理**：因磁盘水位红线、角色体积上限或设备空间不足触发熔断时，立即终止进程并彻底删除本次新建的半成品输出目录/暂存目录与 `.obx.tmp` 临时文件立即释放磁盘；用户主动执行 `cancel` 取消时，暂存模式自动清理暂存区，直写模式则保留现场文件并递归 `chown` 归属发起用户。为防范中断后外部已手工完成导入导致误覆盖或重复写，不提供一键 `task retry`，排障后统一重新走 `obx load`/`obx dump` 完整预检与手打确认。
     - **在线热更新**：全部防爆阈值、角色配额、日志保留天数与路径策略以内置按环境默认值 + SQLite `meta_kv` 覆盖层单源管理，管理员可通过管理中心「导数与磁盘保护策略」面板或 `obx transfer-policy` CLI 免重启 `obxd` 即时调整或一键 `reset` 恢复内置默认值，并全程记录操作审计。

#### 4.5.2 渐进式可回退交互向导与两道前置预检（Preflight Check）
导出与导入均采用**有状态步骤机**，确保交互人性化、防误操作：
- **随时 `Esc` 回退上一步**并保留已选/已填值；顶部持续展示步骤进度与上下文面包屑；确认页支持**原地局部修改**（改完直回确认页无需重走）；单可用账号/整库/自定义 SQL 等场景自动智能跳步；`WHERE`、并发、内存、编码、压缩、表名映射、列分隔符/包围符等高级参数统一收纳于可点选配置面板（布尔/编码一键切换，文本项通过带 `Esc` 返回与 `Ctrl+U` 清空的 Inline 输入框按需编辑）。
- **防线 1（选对象当下实时校验）**：列表多选模式直接查库拉取当前账号真实可见的库与对象（MySQL `SHOW DATABASES` / `information_schema`、Oracle `ALL_USERS` / `ALL_OBJECTS`），并经全局 `system_db` 过滤引擎（Oracle 自动叠加 `system_user`）软过滤系统库与杂项，交互列表支持一键展开全部已过滤项或手工指定；手工粘贴/文件清单输入后当场连库逐一核对存在性，不存在或无权可见的对象立刻红字标出供原地修正。
- **防线 2（确认页提交前 5 项一站式预检条）**：
  1. **对象与权限**：验证对象存在与 `SELECT`/`INSERT`/`CREATE` 权限（专业导数同步检 `oceanbase.*`/`"SYS".*` 及 OB `< 4.0` `sys` 凭证连通性）。`--query-sql` 先在本地检查单条只读语句，MySQL 和 Oracle 模式均使用 `EXPLAIN <查询语句>` 预检语法与权限；
  2. **路径、文件、隔离与磁盘水位**：校验路径合法性、非管理员专属导出根目录隔离边界、目标输出分区与 `task_work_dir` 暂存分区的 `min_free_disk_mb`/`max_disk_usage_percent` 水位以及角色 `max_file_size` 配额；导入校验本地文件/目录非空可读且扩展名与格式匹配；
  3. **工具版本与能力**：校验路由到的 `ob-loader-dumper` 与 `JAVA_HOME` 健康度及高版本参数兼容性；
  4. **轻量快导行数预估**：估算导出行数，超出安全上限时当场提示一键切换为 `obdumper` 专业模式；
  5. **跨租户来源核对**：导入 `obx dump` 目录时比对 `.obx_dump_meta.json` 来源租户，不一致立即红字高亮告警。

#### 4.5.3 数据导出（`obx dump`）与安全导入（`obx load`）
- **导出（`obx dump`）**：覆盖 4 类内容（仅数据 / 仅 DDL / DDL+数据 / 自定义 `--query-sql`）；DDL 支持按对象类别单选或组合多选（MySQL `TABLE`/`VIEW`/`TRIGGER`/`FUNCTION`/`PROCEDURE`/`TABLE-GROUP`，Oracle 增加 `SEQUENCE`/`SYNONYM`/`TYPE`/`TYPE-BODY`/`PACKAGE`/`PACKAGE-BODY`）；支持单/多对象精准导出与整库导出（`--all`，默认排除 `USER,ROLE` 并支持 `--exclude-table`）；高级选项（并发、弱读、分隔符、定界符、`--where`、`--partition`、编码、切分大小、压缩）默认折叠收起。
- **导入（`obx load`）**：
  - **角色边界**：测试环境（`env=test`）开放给 `obtest` 与 `root`；**生产环境（`env=prod`）默认仅限 `root`（DBA）**，对 `obuser` 隐藏并拦截（可通过 `config.yaml` 中 `security.allow_operator_load_in_prod: true` 按需开放）。
  - **3 类导入源**：`obx dump` 整目录导入（自动识别来源与结构）、单/多 `.sql` 文件导入、**第三方外部 CSV/CUT 文件导入**（支持目标表指定、`--remap-table`、分隔符/定界符、编码、`--skip-header`/`--skip-footer`、`--date-format`、`--max-errors`/`--max-discards`、`--max-tps`）；按工具版本自动适配参数（`< V5.0.0` 将 `--skip-header 1` 编译为布尔开关 `--skip-header` 并拦截 `> 1` 及 `--skip-footer`，`>= V4.3.7` DDL 导入强制 `--skip-existing-object`）；`obloader`/`obdumper` 统一注入任务隔离工作目录与 `--log-path`，避免在用户只读导入源目录或守护进程默认工作目录创建 `logs/` 失败。
  - **防导错租户强确认**：确认页红色高亮显示 `租户#集群`、系统名和目标库表，跨租户导入另行告警。手工输入或非交互 `--confirm-target` 必须精确匹配已选租户的 `租户#集群` 或旧写法 `集群/租户`。

#### 4.5.4 运行体验与任务中心（`obx task`）
- **前后台双模式与静默紧凑进度区**：确认页可选「前台跟踪」或「直接后台异步提交」；前台跟踪时原始日志静默落盘，终端原地显示 4~6 行紧凑进度（状态、当前表/对象、耗时、最新关键行），完成后折叠为简洁汇总卡片（加 `--verbose` 可打印原始日志）。
- **直觉化防误杀键位**：
  - 按 **`b`**：无损转入后台继续运行并立即返回命令行；
  - 按 **`Ctrl-C`**：弹出三选一确认（中止并杀死任务 / 仅断开终端留后台继续跑 / 继续观察），避免误杀大导数任务。
- **任务中心（`obx task list | logs | cancel`）与日志目录定期清理**：`obuser`/`obtest`/`view` 仅查看与管理本人任务，`root` 可全局管控全部用户任务；支持列表过滤、实时/历史日志追踪与一键强杀取消（清理子进程树与临时凭据）；`obxd` 后台定期按导数策略 `task_retention_days`（默认 30 天，支持通过 `obx transfer-policy` 在线调整）自动清理过期的已结束导数任务磁盘工作目录（保留数据库摘要与审计日志）。

#### 4.5.5 架构级明确不集成清单（安全硬边界）
为从根源杜绝误操作与功能膨胀，工具在**架构层面永久不集成**以下两类功能：
1. **高危 / 毁灭性参数（生产与测试、含 `admin` 在内均不通过 `obx` 提供）**：
   - `--delete-from-table`、`--truncate-table`、`--replace-object`、`--drop-object`、`--replace-data`、`--direct`、`-y`/`--yes`。
2. **冷门与非跳板通用生态**：
   - 云存储/大数据生态（S3 / OSS / HDFS / Hive / ORC / Parquet / Avro / HBase-OBKV）；
   - `--pos` 定长格式、`--mix` 混合文件、复杂 `--ctl-path` 脚本、ODP Sharding 逻辑库（`--logical-database`）。

---

### 4.6 基线漂移巡检（Diff）与操作审计（仅 `admin`）

#### 4.6.1 基线漂移巡检与受控对齐修复（`obx baseline diff`）
- **覆盖层级与范围**：同时支持**集群级参数**（通过 `sys` 租户巡检）与**租户级参数 + 全局变量**；支持单目标深查与整集群/全量租户并发批量巡检总览（支持一键导出 `.xlsx` / `.csv` 多 Sheet 巡检报告）。
  - OB 4.x：`oceanbase.GV$OB_PARAMETERS`（同步读取 `EDIT_LEVEL`）+ `SHOW GLOBAL VARIABLES`
  - OB 2.x/3.x：`SHOW PARAMETERS` + `SHOW GLOBAL VARIABLES`
- **版本演进与匹配规则**：
  - **OB `< 4.4`（2.x / 3.x / 4.2 / 4.3）**：参数与基线不区分负载场景，统一按 `OB 版本 × 兼容模式 (mysql/oracle)` 匹配（`workload_type` 为空），存量老租户零打标成本；集群级基线按 `OB 版本` 匹配。
  - **OB `>= 4.4`（融合版）**：以租户自身独立的 `tenants.workload_type`（`oltp` / `htap` / `olap`）为唯一准绳匹配基线（绝不盲目从集群继承掩盖错放）；未标定的 4.4 租户巡检时主动提示选择一次并入库；单次巡检均支持 `--baseline <name>` 临时覆盖。
- **语义等价比对与透明呈现**：
  - 内置 OceanBase 语义等价归一（字节单位 `1G == 1024M`、布尔 `ON == 1 == true`、时间单位与大小写不敏感），杜绝格式差异导致假漂移；
  - 单目标交互巡检首页汇总匹配、漂移、缺失和可在线修复数量。可按需打开可搜索的分页明细，核对 `MATCH` / `DRIFT`（当前值与期望值）/ `MISSING` 并判断业务例外。非交互巡检保留完整输出。
- **复选框多选受控修复与严格安全护栏**：
  - 修复仅限钻取到**单个集群或单个租户**内执行，绝不跨多租户一键盲改；支持 Space 多选勾选 1 项或多项，也支持一键导出「修复 SQL + 回滚 SQL」用于变更单审批；
  - 自动按 `EDIT_LEVEL` 分级：`DYNAMIC_EFFECTIVE` / `global_var` 允许勾选在线修复（`SET GLOBAL` 注明对新建连接生效）；`STATIC_EFFECTIVE`（需重启 OBServer 生效）标黄禁止直接在线勾选执行（仅写入导出 SQL）；`READONLY` 标灰禁选；
  - 确认页汇总目标、基线及已选项。可按需核对本次选中项的前后值、修复 SQL 和预估回滚 SQL，其中预估回滚值来自巡检。生产环境在线修复需要手工输入或通过 `--confirm-target` 精确确认目标。租户级接受 `租户#集群` 和 `集群/租户`，集群级使用集群名。
  - 每项修复 SQL 执行成功后立即回查。整批执行结束后，对尚未读到期望值的项每秒重查，整批共用最多 5 秒的复查窗口。窗口结束仍未确认的项标为待核对。复查仅执行查询。
  - 修复结果写入 `audit_logs`（`baseline.fix`）。交互结果页汇总回查通过、待核对、失败和拦截，可查看异常、全部逐项结果和本次实际回滚 SQL。实际回滚值在执行前重新读取。返回巡检时重新比对并刷新摘要。带 `--fix-params` 执行仍输出完整逐项结果及实际回滚 SQL，`--json` 继续返回完整结构化响应。

#### 4.6.2 运维快查（`obx inspect`）
- **定位与双轨扩展模型**：面向单集群或单租户的按需单次只读快照查询与导出工作台（不做持续监控大盘、定时告警或写操作，不侵入 `obclient` 交互会话）：
  1. **深度内置场景引擎**：代码级注册、支持多 SQL 服务端聚合计算、顶部概览摘要卡片、预格式化视觉/附表区块、统一结构化健康检查锚点（`HealthChecks`，全部 10 个场景均输出，供后期应急健康检查复用）与多张明细表复合展示；当前内置 **10 个**跨 **OB 3.x / 4.x × MySQL / Oracle 双模式**场景（集群级 4 个 + 租户级 6 个）：
     - `cluster_topology`（集群 · 集群拓扑与资源容量：零参数直出，以横向 `Region / Zone`（每行最多 3 列）× 纵向 `OBServer` 固定 6 行紧凑水位卡片展示节点健康、CPU/内存/数据盘/日志盘水位条（≥80% 标 `!`）及承载摘要，顶部自动诊断非活跃节点/可用区、高水位、同可用区节点分配差异 ≥20% 与构建版本不一致；下方附「可用区资源余量汇总表」（含单节点最大可建规格）与「节点容量与负载明细表」（含节点实时总/活跃连接数），默认仅 `admin`）；
     - `cluster_leader_dist`（集群 · 租户副本与 Leader 分布：基于轻量元数据视图，以「一租户一行」跨可用区副本矩阵展示浓缩副本形态、单区 Unit 规格与主备分布（1～5 可用区横向展开，>5 可用区自动折合汇总列，异常状态租户置顶其余按字母序）；全量多租户（>5）时不刷屏，结果页按 `f` 可直接搜索勾选当前集群业务租户（或传 `tenant_filter`）自动展开下方「节点级落点明细表」；单可用区不误报 `PRIMARY_ZONE=RANDOM` 与主副本倾斜，默认仅 `admin`）；
     - `cluster_health_ops`（集群 · 集群核心健康与运维状态：零参数三合一巡检，串行采集副本健康与日志同步异常（无主/缺副本/不同步/同步延迟/进行中容灾任务）+ 每日合并状态 + 日志归档与数据备份状态；全正常或未启用归档备份时简洁摘要不刷空表，异常置顶并输出 4 项结构化健康检查锚点，默认仅 `admin`）；
     - `cluster_recent_events`（集群 · 集群近期关键事件时间线：强制时间窗 `hours`（默认 24h、上限 72h，支持 1/6/24/72h 快捷档与自定义）与倒序限流（单表最多 200 条），支持 `only_critical`（`all` / `critical` 单选），排除高频无害噪声后按高危/变更/常规归类标亮，输出「事件模块频次汇总」与「关键事件时间线」，默认仅 `admin`）；
     - `tenant_top_tables`（租户 · TOP 大表统计：严格排除回收站对象（`__recyclebin`、`__recycle_$_%`、`RECYCLE_$_%`、`BIN$%`），按版本分层归并主表数据、全部本地/全局索引与 LOB 物理占用（OB 4.3.4+ 优先 `CDB/DBA_OB_TABLE_SPACE_USAGE`，OB 4.0~4.3.3 `sys` 补查 `__all_virtual_table(table_type=5)` + `__all_virtual_tablet_to_ls` + `CDB_OB_TABLET_REPLICAS`，OB 3.x `sys` 补查 `__all_virtual_storage_stat`），支持 `sort_by`（`total_size`/`data_size`/`index_size`/`row_count`）多维排序与按库筛选，全租户查询时附带「库/Schema 空间分布汇总」表，默认全角色）；
     - `tenant_ddl_progress`（租户 · 建索引与 DDL 任务进度：下推租户过滤解析 `GV$SESSION_LONGOPS` `MESSAGE` 阶段/进度及 OB 3.x 全局索引构建表，按 `r` 刷新，默认全角色）；
     - `tenant_active_sessions`（租户 · 活跃会话与长事务速查：排除空闲与自身查询，支持 `db_name`/`user_name` 筛选及耗时/长事务阈值调整，顶部汇总租户总连接数、真实总活跃会话数、实时 `wait in request queue` 排队会话数与用户分布，SQL 侧置顶覆盖悬挂事务与超阈值长事务，并结构化采集各活跃会话完整 SQL 供按需查看/复制与导出保留，默认全角色）；
     - `tenant_lock_waits`（租户 · 锁等待与阻塞链排查：基于 `GV$OB_LOCKS` 基线列或 OB 3.x 行锁视图拼装阻塞链，按阻塞链涉及的 `TX_ID`/`SESSION_ID` 精准 `IN` 关联持锁会话与根阻塞源，并附近 24 小时死锁历史诊断（0 死锁仅摘要展示不刷空表，有死锁展开冲突环明细），同时按「根阻塞源 → 阻塞源(亦在等待) → 等待方」去重采集完整 SQL 供按需查看/复制与导出保留，默认全角色）；
     - `tenant_resource_load`（租户 · 租户资源负载与排队水位：零参数三合一诊断，串行采集 (a) 各节点内存配额与 MemStore 活跃/已用/冻结/写限流（`writing_throttling_trigger_percentage`）水位及主要内存模块 Top 15 占用（Oracle 无 sys 降级时按官方视图特性自动跳过 `GV$OB_MEMORY` 并提示），(b) 租户连接数按节点与用户分布，(c) 实时 `GV$SESSION_WAIT(wait in request queue)` 与近 15 分钟 SQL Audit 排队统计，默认全角色）；
     - `tenant_slow_sql`（租户 · 慢 SQL 与高频报错 SQL TOP 榜：强制短时间窗 `minutes`（默认 15、上限 60 分钟，提供 5/15/30/60m 快捷档）、`sort_by`（`total_time`/`avg_time`/`max_time`/`executions`/`errors`/`queue_time`）、`top_n`（默认 20、上限 50）与可选 `db_name`/`user_name` 模糊过滤，精确租户过滤并排除内部 SQL，保留原始 SQL 不做字面量脱敏；采用三层长 SQL 展示规范（DB 侧上限 4000 字符截断 + 紧凑榜单 `#序号` 与 64 字符单行摘要 + 结构化完整 SQL 清单默认按需查看，不刷屏平铺；在交互端按 `v` 即时搜索定位、一键剪贴板复制或保存单条 `.sql`，在管道重定向与导出的 `.xlsx`/`.csv`/`.md`/`.txt`/`.json` 中完整保留多行原文），默认全角色）。
  2. **管理员自定义只读场景**：管理员可在工具内交互新增/编辑/删除自定义场景并持久化至本地 SQLite；支持按 `OB 版本区间 × 兼容模式` 挂载 1 条或多条只读 SQL 变体，提供 `{{cluster_name}}` / `{{tenant_name}}` / `{{tenant_id}}` / `{{compat_mode}}` / `{{ob_version}}` 内置上下文变量及 `int` / `string` 强类型安全入参。
- **权限裁剪、受控代跑与安全护栏**：
  - 按场景独立配置开放角色（`admin` / `operator` / `viewer`）与启停状态（默认集群级仅 `admin`，租户级全角色），工作台与场景列表按当前 OS 角色自动裁剪，非管理员无法查看场景底层 SQL 或执行管理接口；
  - 走 `sys` 通道时优先选用已纳管的 `sys` 只读账号，未配置时回退 `sys` 主账号并强制叠加**静态词法级单条只读 SQL 校验（同步拦截 `PARALLEL`/`USE_PX`/`PQ_DISTRIBUTE`/`ENABLE_PARALLEL_DML` 并行 Hint）+ 数据库只读会话约束**双重护栏；租户级场景在集群未配 `sys` 凭证时自动降级走租户内视图并标注降级说明；
  - **生产防冲击护栏**：守护进程层统一提供「同角色+同目标+同场景+同参数 **10 秒短时快照防抖缓存**（不缓存失败，变更策略或定义立即失效）」、「显式 `r` 刷新（`force_refresh`）**最小冷却保护**（`prod` 5 秒 / `test` 2 秒，冷却期内复用快照并提示剩余秒数）」、「`prod` **单操作人同集群每分钟最多 12 次实际落库查询**滑动窗口限流（缓存命中不计次，超限返回 429）」与「**单集群快查并发上限 2**（超限返回 429）」，且所有内置场景内部多条子查询严格串行执行、零并行 Hint；常规场景默认超时 **30 秒**、存储聚合类（`tenant_top_tables`）默认 **60 秒**，支持单次运行覆写（CLI `--timeout` 或交互超时后一键调大重试，上限 **120 秒**），并在数据库会话层双向同步 `ob_query_timeout`（MySQL `SET SESSION ob_query_timeout` / Oracle `SET ob_query_timeout`）；单表返回上限 **500 行**（可配 1~2000 行），统一经 `ob.OpenSession` 受并发闸门管控；辅助子查询降级统一显示 `-` 而非 `0`；生产环境下增改删自定义场景与调整角色权限接入 `local_admin` Vault 口令门禁；
  - 交互端采用极简入口（选集群与选租户均支持直输关键字实时过滤，选集群页补充 OBProxy 接入与租户数；跳过全部可选参数前置询问直接按默认出结果，仅自定义场景无默认值必填项前置询问）与自适应结果页（按终端实际宽高铺满并支持拖拽实时重排，顶部元信息/当前条件与概览摘要按完整项自动折行，CJK 终端显示宽度精确对齐、数值/容量/占比与核心标识列永不截断、仅超长说明/摘要列按屏宽适度收窄，仍超宽时展示 `«`/`»` 溢出标记与横向范围并支持 `H`/`L` 半屏与 `0`/`$` 首尾横移；含完整 SQL 的场景在交互主结果页、`p` 打印与命令行直出屏幕时均保持紧凑榜单不平铺长文，通过 `v` 打开即时搜索 SQL 列表定位单条详情，支持 `c` 经终端 OSC 52 协议一键复制纯 SQL 到本机剪贴板、`e` 保存附标准 `--` 元信息注释的单条 `.sql` 文件及 `[`/`]` 上下条切换；同时支持 `f` 原位条件面板批量修改/候选点选/重置、`o` 一键切换排序、`t` 横向切换目标集群/租户、`r` 受冷却保护的刷新重跑、`p` 打印主结果页无压缩原文至终端滚屏、`e` 导出 `.xlsx`/`.csv`/`.md`/`.txt`/`.json`（完整保留全部 SQL 文本）、`s` 管理员查看底层 SQL），并在集群详情、租户详情提供快捷入口；命令行支持 `obx inspect list|run|sql|policy|delete`（`run` 在交互终端保持紧凑自适应排版并提示获取完整 SQL，管道/重定向与 `--json`/`-o` 保持完整无压缩输出含全部 SQL 文本）。

#### 4.6.3 操作审计（`obx audit`）
- 覆盖全部关键事件：`auth.denied`（越权拦截）、`conn.open` / `conn.close`、`exec.sql`、`inspect.run` / `inspect.scenario.save` / `inspect.scenario.policy` / `inspect.scenario.delete`、`transfer.dump` / `transfer.load` / `transfer.cancel` / `transfer.retry`、`tenant.create` / `tenant.workload`、`baseline.save` / `baseline.import` / `baseline.delete` / `baseline.diff` / `baseline.fix`、`onboard.scan` / `onboard.apply`、`secret.reveal`、`key.rotate`、`config.change`。
- 每条日志不可篡改追加写入 SQLite，记录操作时间、调用方 Linux UID/Username、映射角色、目标 `账号@租户#集群`、脱敏后的动作参数、可选用途/单号、执行状态与耗时摘要，支持按时间/用户/租户/事件类型过滤查询并导出 CSV/JSON 审计报表。

---

## 5. 数据模型（SQLite Schema）与通信协议

### 5.1 SQLite 数据库 Schema（`/var/lib/obx/obx.db`）

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- 1. 系统元信息与安全策略（如 env=prod|test、可选 Vault 查看口令 Argon2id 哈希）
CREATE TABLE IF NOT EXISTS meta_kv (
    k           TEXT PRIMARY KEY,
    v           TEXT NOT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 2. OCP 数据源配置（含独立查询凭证与可选管理/建租户凭证）
CREATE TABLE IF NOT EXISTS ocp_sources (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL UNIQUE,
    endpoint            TEXT NOT NULL,
    auth_type           TEXT NOT NULL CHECK (auth_type IN ('ak_sk', 'basic')),
    ak_or_user          TEXT NOT NULL,
    sk_ciphertext       BLOB NOT NULL,
    sk_nonce            BLOB NOT NULL,
    admin_auth_type     TEXT NOT NULL DEFAULT '' CHECK (admin_auth_type IN ('', 'ak_sk', 'basic')),
    admin_ak_or_user    TEXT NOT NULL DEFAULT '',
    admin_sk_ciphertext BLOB,
    admin_sk_nonce      BLOB,
    insecure_tls        INTEGER NOT NULL DEFAULT 0,
    enabled             INTEGER NOT NULL DEFAULT 1,
    last_sync_at        DATETIME,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 3. OB 集群元数据
CREATE TABLE IF NOT EXISTS clusters (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_name        TEXT NOT NULL UNIQUE,
    source_type         TEXT NOT NULL CHECK (source_type IN ('ocp', 'direct')),
    ocp_source_id       INTEGER REFERENCES ocp_sources(id) ON DELETE SET NULL,
    ocp_cluster_id      INTEGER,
    ob_version          TEXT NOT NULL,              -- 如 4.3.5.0 / 3.2.4.4 / 2.2.77
    obproxy_host        TEXT NOT NULL,
    obproxy_port        INTEGER NOT NULL DEFAULT 2883,
    sys_user            TEXT NOT NULL DEFAULT 'root',
    sys_pwd_ciphertext  BLOB,
    sys_pwd_nonce       BLOB,
    sys_ro_user         TEXT NOT NULL DEFAULT '',   -- 可选：sys 租户自定义只读账号（如 view）
    sys_ro_pwd_ciphertext BLOB,
    sys_ro_pwd_nonce    BLOB,
    bound_tool_version  TEXT,                       -- 集群级强绑定导数工具版本标签
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 4. 纳管租户台账（活跃租户集群内名称唯一；已失效 missing 记录按主键 id 保留）
CREATE TABLE IF NOT EXISTS tenants (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id      INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    tenant_name     TEXT NOT NULL,
    ob_tenant_id    INTEGER NOT NULL DEFAULT 0,     -- OceanBase 内部不可变 TENANT_ID（0 表示待回填）
    ocp_tenant_id   INTEGER NOT NULL DEFAULT 0,     -- OCP 侧租户主键 id（0 表示无/待回填）
    compat_mode     TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
    workload_type   TEXT NOT NULL DEFAULT '',       -- 独立业务场景（OB >= 4.4 区分 oltp/htap/olap）
    alias           TEXT NOT NULL DEFAULT '',       -- 业务中文别名（用于模糊检索）
    tags            TEXT NOT NULL DEFAULT '',       -- 逗号分隔标签
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'missing')),
    missing_at      DATETIME,                       -- 标记失效时间（UTC）
    missing_reason  TEXT NOT NULL DEFAULT '',       -- 失效原因（not_found / dropping / recyclebin / recreated）
    onboard_source  TEXT NOT NULL CHECK (onboard_source IN ('provisioned', 'onboarded')),
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_live_name ON tenants(cluster_id, tenant_name) WHERE status != 'missing';
CREATE INDEX IF NOT EXISTS idx_tenants_ob_id ON tenants(cluster_id, ob_tenant_id);
CREATE INDEX IF NOT EXISTS idx_tenants_ocp_id ON tenants(cluster_id, ocp_tenant_id);

-- 5. 租户账号与加密凭证（1对多非标准账号模型）
CREATE TABLE IF NOT EXISTS tenant_accounts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id           INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role_type           TEXT NOT NULL CHECK (role_type IN ('admin', 'biz', 'readonly', 'sync', 'monitor', 'archive')),
    username            TEXT NOT NULL,
    is_default          INTEGER NOT NULL DEFAULT 0,
    credential_status   TEXT NOT NULL DEFAULT 'managed' CHECK (credential_status IN ('managed', 'unmanaged')),
    pwd_ciphertext      BLOB,
    pwd_nonce           BLOB,
    last_verified_at    DATETIME,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(tenant_id, username)
);

-- 6. 多版本导数/客户端工具注册表
CREATE TABLE IF NOT EXISTS tool_versions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_kind           TEXT NOT NULL CHECK (tool_kind IN ('ob-loader-dumper', 'obclient')),
    version_tag         TEXT NOT NULL,              -- 如 v5.0.0, v4.3.7, v4.2.8
    install_dir         TEXT NOT NULL,
    java_home           TEXT NOT NULL DEFAULT '',
    gc_opts             TEXT NOT NULL DEFAULT '',
    ob_version_range    TEXT NOT NULL DEFAULT '*',
    is_default          INTEGER NOT NULL DEFAULT 0,
    enabled             INTEGER NOT NULL DEFAULT 1,
    UNIQUE(tool_kind, version_tag)
);

-- 7. 租户使用记录（支撑模糊搜索 Frecency 排序）
CREATE TABLE IF NOT EXISTS usage_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    os_uid      INTEGER NOT NULL,
    tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    use_count   INTEGER NOT NULL DEFAULT 1,
    last_used   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(os_uid, tenant_id)
);

-- 8. 导数任务台账
CREATE TABLE IF NOT EXISTS transfer_tasks (
    id              TEXT PRIMARY KEY,               -- UUID
    task_type       TEXT NOT NULL CHECK (task_type IN ('dump', 'load')),
    os_uid          INTEGER NOT NULL,
    os_user         TEXT NOT NULL,
    tenant_id       INTEGER NOT NULL REFERENCES tenants(id),
    account_id      INTEGER REFERENCES tenant_accounts(id),
    tool_version    TEXT NOT NULL,
    params_summary  TEXT NOT NULL,                  -- 脱敏 JSON 参数摘要
    output_or_input TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed', 'canceled')),
    log_path        TEXT NOT NULL,
    started_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at     DATETIME
);

-- 9. 操作审计日志
CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    os_uid          INTEGER NOT NULL,
    os_user         TEXT NOT NULL,
    role            TEXT NOT NULL,
    action          TEXT NOT NULL,
    target_cluster  TEXT NOT NULL DEFAULT '',
    target_tenant   TEXT NOT NULL DEFAULT '',
    target_user     TEXT NOT NULL DEFAULT '',
    reason          TEXT NOT NULL DEFAULT '',
    ticket          TEXT NOT NULL DEFAULT '',
    detail_json     TEXT NOT NULL DEFAULT '{}',     -- 严禁包含任何明文密码
    result          TEXT NOT NULL CHECK (result IN ('success', 'failed', 'denied')),
    error_message   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, os_user);
CREATE INDEX IF NOT EXISTS idx_accounts_tenant_role ON tenant_accounts(tenant_id, role_type);

-- 10. 运维账号统一预设密码库（供 YAML password_strategy=vault_preset 引用，AAD=preset:<name>）
CREATE TABLE IF NOT EXISTS secret_presets (
    name            TEXT PRIMARY KEY,
    role_key        TEXT NOT NULL DEFAULT '',
    description     TEXT NOT NULL DEFAULT '',
    pwd_ciphertext  BLOB NOT NULL,
    pwd_nonce       BLOB NOT NULL,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 11. 资产巡检忽略清单（如 OCP 元数据库集群、备集群、临时测试租户等）
CREATE TABLE IF NOT EXISTS ignored_assets (
    asset_type   TEXT NOT NULL CHECK (asset_type IN ('cluster', 'tenant')),
    cluster_name TEXT NOT NULL,
    tenant_name  TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (asset_type, cluster_name, tenant_name)
);

-- 12. Vault 加密候选探测密码池（5 类运维角色跨集群复用，AAD=probe_pool:<pool_type>）
CREATE TABLE IF NOT EXISTS probe_pools (
    pool_type      TEXT PRIMARY KEY CHECK (pool_type IN ('admin', 'readonly', 'sync', 'monitor', 'archive')),
    item_count     INTEGER NOT NULL DEFAULT 0,
    pwd_ciphertext BLOB NOT NULL,
    pwd_nonce      BLOB NOT NULL,
    updated_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 13. 数据库化角色模板（支持 admin / readonly / sync / monitor / archive 工具内定制与按类绑定预存密码）
CREATE TABLE IF NOT EXISTS role_templates (
    role_key          TEXT PRIMARY KEY,               -- admin | readonly | sync | monitor | archive
    display_name      TEXT NOT NULL,
    enabled_default   INTEGER NOT NULL DEFAULT 1,     -- 建租户向导默认是否勾选创建
    username_pattern  TEXT NOT NULL,                  -- 支持固定名 (如 ro_user) 或占位符 (如 ro_{tenant})
    password_strategy TEXT NOT NULL CHECK (password_strategy IN ('vault_preset', 'random', 'prompt')),
    password_preset   TEXT NOT NULL DEFAULT '',       -- 引用 secret_presets.name
    mysql_spec_json   TEXT NOT NULL DEFAULT '{}',     -- MySQL 权限定义 JSON
    oracle_spec_json  TEXT NOT NULL DEFAULT '{}',     -- Oracle 权限定义 JSON
    description       TEXT NOT NULL DEFAULT '',
    updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 14. 参数与变量基线主表（不区分 prod/test；集群按 OB版本，租户 <4.4 按模式、>=4.4 按模式+oltp/htap/olap 管理）
CREATE TABLE IF NOT EXISTS baseline_profiles (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT NOT NULL UNIQUE,           -- 唯一标识，如 ob4.3-mysql / ob4.4-mysql-oltp / ob4.3-cluster
    scope             TEXT NOT NULL CHECK (scope IN ('cluster', 'tenant')),
    ob_version        TEXT NOT NULL,                  -- 如 4.2 / 4.3 / 4.4 / 3.2
    compat_mode       TEXT NOT NULL DEFAULT '' CHECK (compat_mode IN ('', 'mysql', 'oracle')),
    workload_type     TEXT NOT NULL DEFAULT '' CHECK (workload_type IN ('', 'oltp', 'htap', 'olap')),
    ocp_load_type     TEXT NOT NULL DEFAULT '',       -- OB >= 4.2.5 建租户默认 loadType (EXPRESS_OLTP|COMPLEX_OLTP|OLAP|HTAP|KV)
    is_default        INTEGER NOT NULL DEFAULT 0,
    description       TEXT NOT NULL DEFAULT '',
    updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 15. 参数与变量基线明细项
CREATE TABLE IF NOT EXISTS baseline_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id  INTEGER NOT NULL REFERENCES baseline_profiles(id) ON DELETE CASCADE,
    item_kind   TEXT NOT NULL CHECK (item_kind IN ('cluster_param', 'tenant_param', 'global_var')),
    param_name  TEXT NOT NULL,
    param_value TEXT NOT NULL,
    comment     TEXT NOT NULL DEFAULT '',
    UNIQUE(profile_id, item_kind, param_name)
);

-- 16. 租户标准化创建任务状态机（保障两阶段落库与幂等断点续跑，物理隔离已投产老租户）
CREATE TABLE IF NOT EXISTS provision_jobs (
    id              TEXT PRIMARY KEY,                 -- UUID
    os_uid          INTEGER NOT NULL,
    os_user         TEXT NOT NULL,
    cluster_name    TEXT NOT NULL,
    tenant_name     TEXT NOT NULL,
    system_alias    TEXT NOT NULL DEFAULT '',         -- 业务系统名（同步写入 tenants.alias 与安全交付单）
    compat_mode     TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
    workload_type   TEXT NOT NULL DEFAULT '' CHECK (workload_type IN ('', 'oltp', 'htap', 'olap')),
    ocp_task_id     INTEGER NOT NULL DEFAULT 0,
    stage           TEXT NOT NULL CHECK (stage IN ('ocp_creating', 'ocp_ready', 'initializing', 'completed', 'failed', 'abandoned')),
    plan_json       TEXT NOT NULL,                    -- 脱敏部署计划快照（严禁存明文密码）
    steps_json      TEXT NOT NULL DEFAULT '[]',       -- 各子步骤执行状态（建库/各账号/参数/变量）
    error_message   TEXT NOT NULL DEFAULT '',
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 17. 全局系统用户/系统库过滤规则表（支持大小写不敏感 * 通配符，内置规则可禁用不可硬删）
CREATE TABLE IF NOT EXISTS global_filter_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_kind   TEXT NOT NULL CHECK (rule_kind IN ('system_user', 'system_db')),
    compat_mode TEXT NOT NULL DEFAULT 'all' CHECK (compat_mode IN ('all', 'mysql', 'oracle')),
    pattern     TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    is_builtin  INTEGER NOT NULL DEFAULT 0,
    remark      TEXT NOT NULL DEFAULT '',
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(rule_kind, compat_mode, pattern)
);

-- 18. 账号角色自动分类规则表（按 priority 升序优先匹配）
CREATE TABLE IF NOT EXISTS account_role_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    role_type   TEXT NOT NULL CHECK (role_type IN ('sync', 'monitor', 'archive', 'readonly', 'biz')),
    pattern     TEXT NOT NULL,
    priority    INTEGER NOT NULL DEFAULT 50,
    enabled     INTEGER NOT NULL DEFAULT 1,
    is_builtin  INTEGER NOT NULL DEFAULT 0,
    remark      TEXT NOT NULL DEFAULT '',
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(role_type, pattern)
);

-- 19. 认证失败冷却熔断表（防生产错密连续撞库，重启不丢失）
CREATE TABLE IF NOT EXISTS auth_circuit_breakers (
    cluster_name    TEXT NOT NULL,
    tenant_name     TEXT NOT NULL,
    username        TEXT NOT NULL,
    fail_count      INTEGER NOT NULL DEFAULT 0,
    threshold       INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    cooldown_until  TEXT NOT NULL DEFAULT '',
    updated_at      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cluster_name, tenant_name, username)
);

-- 20. 运维快查内置场景策略覆写表（持久化启停状态与开放角色，重启不复活）
CREATE TABLE IF NOT EXISTS inspect_builtin_overrides (
    scenario_key       TEXT PRIMARY KEY,
    enabled            INTEGER NOT NULL DEFAULT 1,
    allowed_roles_json TEXT NOT NULL DEFAULT '[]',
    updated_at         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 21. 运维快查自定义只读场景表（支持按版本/模式配置多条 SQL 变体与强类型入参）
CREATE TABLE IF NOT EXISTS inspect_custom_scenarios (
    scenario_key       TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    scope              TEXT NOT NULL CHECK (scope IN ('cluster', 'tenant')),
    category           TEXT NOT NULL DEFAULT '自定义',
    description        TEXT NOT NULL DEFAULT '',
    channel            TEXT NOT NULL CHECK (channel IN ('sys', 'tenant_admin', 'tenant_ro')),
    consistency        TEXT NOT NULL DEFAULT 'auto' CHECK (consistency IN ('strong', 'weak', 'auto')),
    timeout_seconds    INTEGER NOT NULL DEFAULT 30,
    max_rows           INTEGER NOT NULL DEFAULT 500,
    allowed_roles_json TEXT NOT NULL DEFAULT '["admin"]',
    enabled            INTEGER NOT NULL DEFAULT 1,
    params_json        TEXT NOT NULL DEFAULT '[]',
    variants_json      TEXT NOT NULL DEFAULT '[]',
    created_at         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

### 5.2 `obx` ↔ `obxd` Unix Domain Socket 通信协议
- **传输承载**：基于 `/run/obx/obxd.sock` 的 **HTTP/1.1-over-UDS**，常规接口使用 JSON 请求/响应，交互式连库（`obx conn`）与实时任务流式日志（`obx dump` / `obx load`）使用协议升级或 SSE / WebSocket-over-UDS。
- **鉴权与会话流程**：
  1. `obx` 发起 UDS 连接；`obxd` 连接拦截器从底层 `net.UnixConn` 提取 `SO_PEERCRED`（`UID`、`GID`、`PID`），查 `/etc/passwd` 与 `/etc/group` 解析 OS 用户名及组，匹配 `config.yaml` 角色（`admin`/`operator`/`viewer`）。
  2. `GET /v1/session/profile`：返回当前环境标签（`prod`/`test`）、用户角色、可见功能菜单列表与允许使用的账号类型。
  3. **交互连库 PTY 协议**：`obx` 发送 `POST /v1/connect/pty`（目标租户、账号、初始终端 `rows/cols`），升级为全双工流传输 stdin/stdout 及 `WINCH` 窗口尺寸变更帧；`obxd` 后端以 `_obxrunner` 拉起 `obclient` 并绑定 PTY，连接结束后自动归档审计耗时。
  4. **租户对账与失效管理协议**：`GET /v1/tenants` 默认仅返回非 `missing` 租户（`admin` 可传 `?status=missing|all` 查询已失效记录）；`POST /v1/tenants/reconcile` 执行单集群/全集群预览（`dry_run=true`）与应用（含选择性 ID 列表、`allow_empty_remote`）；`POST /v1/tenants/purge` 按 `tenant_ids` 批量物理清理本地 `missing` 租户（接入 `local_admin` 门禁）；`POST /v1/secret/reveal` 支持可选 `tenant_id` 字段精准定位已失效租户历史密码。

---

## 6. CLI 命令体系与配置文件规范

### 6.1 交互、半交互与命令模式规则（CLI + 交互双栖）
- **双栖入口与资源列表优先**：在交互式 TTY 下直接运行 `obx` 或相应子命令组（`obx cluster`、`obx tenant`、`obx ocp`、`obx onboard`、`obx secret`、`obx audit`、`obx tool`）可进入驻留菜单。资源列表页统一将全局动作置顶分区（`+` 新增/接入、`▶` 批量/执行、`✓` 确认/提交），选中资源进入详情操作，按 `Esc`/`q`（Shell 模式 `0`/`q`）逐级返回。直接运行 `obx conn` 时，退出 `obclient` 后回到 Shell。
- **双渲染后端（增强型 Inline 内联工作台 + 纯 Shell 分页兜底）**：
  - 默认 **Inline 内联工作台**（Bubble Tea 非全屏模式，不切 Alternate Screen）：
    - **双态搜索与快捷导航**：普通菜单与短列表保持浏览态（保留 `1-9` 单键直达、`j/k`、`g/G` 首尾、`PgUp/PgDn`、`q/Esc`），按 `/` 即原地呼出实时过滤（`Esc` 退出筛选回浏览态）；租户选择器与长资源表开启直输即搜，并采用**两段 `Esc`**（筛选非空先清空、空筛选再返回）、`Ctrl+U` 清空与唯一匹配按 `Enter` 直达提示。
    - **上下文定位、内联通知栏与光标记忆**：顶部常驻环境色标（`PROD` 红标 / `TEST` 青标）与面包屑导航；常规操作结果、提示与排障引导经顶部一次性内联通知栏（`✓ / ! / ✗`）即时回显（独立 CLI 入口无外层菜单时自动直接输出，避免空态静默退出），免除冗余阻塞停顿；全链路按稳定业务标识记忆光标停留位置（严格区分业务默认项与记忆位置），详情钻取按实际写变更标志驱动刷新（无写返回直接复用快照，写成功后即使后续重查失败也保留变更状态并按当前搜索态准确提示刷新重试键——浏览态 `r`、直搜态 `Ctrl+R`、Shell 模式输入 `r`）；远程与慢操作统一展示轻量动态加载指示与实时耗时。
    - **完整留存与内联查看器分层**：`obx exec` SQL 查询结果、导数汇总卡片、租户交付单、基线回滚 SQL 及全部非交互输出保持完整未截断并留存在终端正常滚屏中便于堡垒机划词复制；长日志、审计记录与明细审阅采用内置可滚动查看器（支持竖向/横向滚动、自动换行、页内搜索及按 `p` 一键打印完整原文至终端滚屏）。
    - **主题与色觉自适应**：统一成功/警告/错误/进行中语义色标与中文状态词表，选中行渲染前剥离内层单元格样式避免高亮断裂，自动遵循 `NO_COLOR` 降级。
  - **动态视口与大列表多选器**：按终端高度自适应计算单页可见行数并支持 `PgUp`/`PgDn` 翻页；导数选表与批量对象多选支持**常驻实时模糊搜索 + 跨搜索保留勾选**（`Tab` 勾选、`Ctrl+A` 全选当前筛选结果、`Ctrl+O` 切换仅看已选、`Esc` 清空搜索或返回）。
  - 通过 `--ui shell`、`OBX_UI=shell` 或 `TERM=dumb` 自动降级为**纯 Shell 编号/分页问答菜单**（长列表自动分页，支持 `/词` 过滤、`n`/`p` 翻页、`r` 刷新与 `0`/`q` 返回，无图形快捷键误导文案）；导数前台观察在 Shell TTY 下同样提供实时进度显示、按 `b` 无损转后台及 `Ctrl-C` 处理菜单与默认拒绝中止确认（严格恢复终端模式后再移交标准输入），0 风险兼容任意老旧 SSH 与网页堡垒机。
  - `obx secret reveal`（管理员查看明文密码）始终强制独立全屏 30 秒阅后即焚，绝不留痕于终端滚屏。
- **导数静默收敛体验（`obdumper`/`obloader` 规范）**：
  - 导数前配置向导采用 Inline TUI；一旦确认启动，全量原始日志静默落盘至任务日志文件（绝不直接刷满屏幕淹没历史），终端原地展示固定 4~6 行紧凑进度区（实时提取当前表、完成数、耗时与最新关键行）；结束后自动折叠过程信息，仅在正常滚屏永久留下简洁汇总卡片（成功时展示汇总表/数据目录/日志路径；失败时仅高亮截取关键 `ERROR` 片段 + 日志路径）。按需通过 `--verbose` 或 `obx task logs <id>` 查看完整原始日志。
- **三层零文件资产纳管与分环境策略**：
  - `obx onboard` 按 **第 1 层（OCP → 集群缺口与忽略列表）**、**第 2 层（集群 → 现网未纳管租户与并发一步纳管）**、**第 3 层（已纳管租户 → 多维缺口筛选、批量并发重扫/仅补探/规则纠偏、单租户补密与角色归属修正）** 组织，全状态沉淀于本地 SQLite，彻底免除落地 YAML 中间文件。
  - **准入保护**：第 2 层并发探测时，管理员密码未匹配的租户不写入正常连库列表，保留在未纳管缺口视图待后续补录或标记忽略。
  - **Vault 5 类运维候选池复用与环境分流**：`admin` / `readonly` / `sync` / `monitor` / `archive` 5 类运维角色候选密码池支持独立加密存入 Vault（支持从 `secret_presets` 一键去重导入追加，并随 `obx key rotate` 原子轮换），按账号角色精确路由探测；业务账号按环境自动分流——`prod` 环境严禁批量探测业务密码（仅登记用户名标为 `unmanaged` 按需补密），`test` 环境支持并发尝试「用户名同名密码」（按兼容模式去重尝试大小写变体：Oracle 优先「全小写 → 原样 → 全大写」、MySQL 优先「原样 → 全小写 → 全大写」，受租户防锁号安全探测上限约束）并温和降级未命中项。
- **中文分组帮助与精简参数**：`obx -h` 按「日常连接与查询 / 资产接入与纳管 / 凭据安全与审计 / 部署与系统维护」4 组中文呈现（隐藏 `completion` 与调试/明文传密低频参数，底层保持向后兼容）。
- **非交互脚本模式**：若检测到无 TTY、显式传入 `--non-interactive` 或 `-h`/`--help`，严格走纯 CLI 行为，缺参直接返回非零退出码，绝不挂起等待输入。

### 6.2 CLI 命令速查表

| 命令 | 说明 | 允许角色 |
| :--- | :--- | :--- |
| `obx [--ui auto\|tui\|shell]` | 启动角色专属交互式主工作台（支持 Inline TUI 与纯 Shell 模式切换） | 全角色 |
| `obx conn [tenant#cluster] [-u role_or_user]` | 免密连接租户（同名租户自动弹窗确认，支持模糊搜索） | 全角色 |
| `obx inspect [list \| run \| sql \| policy \| delete]` | 运维快查：无参进入角色裁剪交互工作台；支持集群/租户只读场景快查、刷新导出、底层 SQL 查看（admin）及自定义场景与授权管理 | `list`/`run` 全角色（按场景授权裁剪）；`sql`/`policy`/`delete` 仅 `admin` |
| `obx exec <tenant#cluster> [-u user] (-e sql \| -f file) [-o out.xlsx\|csv\|sql\|md\|json]` | 免密执行单条 SQL/脚本文件，支持 `-o` 一键另存为所见即所得表格文件 | 全角色（受账号读写范围约束） |
| `obx dump [tenant#cluster] [flags]` | 数据/结构导出（支持轻量所见即所得快导与专业 `obdumper` 双引擎、Preflight 预检、静默紧凑进度区） | 全角色（受配额与弱读约束） |
| `obx load [tenant#cluster] [flags]` | 安全数据/结构导入（支持 `obx dump` 目录 / 第三方 CSV / SQL、`--remap-table`、手打目标强确认与防跨租户误导） | 生产默认 `admin`；测试 `admin`/`operator` |
| `obx task [list \| logs \| cancel]` | 导数任务中心：查看进度与日志、强杀中止运行中任务（非 admin 仅看本人任务；失败后重新走 `dump`/`load` 完整校验流程） | 全角色 |
| `obx tenant [list [--status active\|missing\|all] \| delete <tenant#cluster>]` | 无参进入租户资源列表交互菜单；`list` 默认隐藏已失效记录（`admin` 可筛选 `missing`/`all`）；`delete` 本地安全下线（仅 `admin`，绝不动远端 OB） | 列表/直连全角色；`missing`/`delete` 仅 `admin` |
| `obx tenant reconcile [--cluster <name> \| --all] [--apply] [--purge-missing] [--allow-empty-remote] [--yes]` | 拉取远端全状态租户执行一致性对账（默认 `dry-run` 预览）；`--apply` 批量应用改名重加密/标记失效/闪回恢复/编号回填；`--purge-missing` 清理本地失效记录 | `admin` |
| `obx secret reveal --tenant-id <id> -u <username>` | 按本地租户编号查看指定账号的密码，支持已失效租户 | `admin` |
| `obx tenant create [--names ... --env-suffixes ... --charset ... --collation ... --no-baseline --no-load-type --dry-run]` / `resume <job_id>` / `close-job <job_id>` | 通过 OCP API 标准化新建租户（`test` 环境支持 `--names`/`--env-suffixes` 批量创建 `dev`/`sit`/`uat`）+ 租户内初始化 + 受护栏约束的断点续跑 + 关单作废 + 双交付单 | `admin` |
| `obx tenant set-workload <tenant#cluster> <oltp\|htap\|olap>` | 设置租户独立的业务负载场景（用于 OB 4.4+ 基线巡检精确匹配） | `admin` |
| `obx onboard [pool \| rescan \| coverage \| run \| add-account \| scan \| apply]` | 无参进入三层纳管交互菜单；支持 5 类运维候选池管理（含预设导入）、第 3 层批量重扫/补探与批量渐进纳管老租户 | `admin` |
| `obx filter [list \| add \| enable \| disable \| delete \| reset \| role \| reconcile]` | 无参进入治理菜单；在线管理全局过滤与角色匹配规则，支持存量台账预览清理与重算 | `admin` |
| `obx baseline [list \| diff \| import \| export \| template \| delete]` | 工具内管理集群/租户基线、Excel/CSV 与 SQL/k=v 批量导入导出、空模板生成与漂移巡检修复 | `admin` |
| `obx template [roles \| validate]` | 工具内定制数据库化角色模板（含按类预存密码绑定），与初始化配置文件零明文校验 | `admin` |
| `obx secret [reveal \| preset set --role ... \| policy \| reset-passphrase]` | 无参进入「凭据与 Vault 安全」交互菜单（预设密码、候选密码池、门禁策略、主密钥轮换）；`reveal` 单账号阅后即焚查密；`preset` 管理按角色隔离的 `vault_preset`；`policy` 在线配置 Vault 门禁分组与改密；`reset-passphrase` 停服离线应急重置 | `admin` |
| `obx key [rotate]` | 主密钥在线重加密轮换 | `admin` |
| `obx ocp [add \| edit \| test \| sync \| list \| delete]` | 无参进入 OCP 数据源列表交互菜单；支持增量编辑地址/TLS与读写双凭证、双凭证连通性测试及集群勾选同步 | `admin` |
| `obx cluster [add \| list \| set-endpoint \| set-sys \| probe-sys \| delete]` | 无参进入集群资源列表交互菜单；支持 `sys` 凭证纳管、接入点覆盖与本地安全下线（`--force` 级联清理本地记录，绝不动远端 OB） | `admin` |
| `obx tool [register \| list \| check]` | 无参进入工具注册表交互菜单；注册与体检多版本 `ob-loader-dumper` 与 `obclient` | `admin` |
| `obx transfer-policy [show \| set \| reset]` | 在线查看与热更新默认导出目录、非管理员路径锁定、磁盘水位红线、角色导数配额与日志保留天数（免重启 `obxd`） | `show` 全角色；`set`/`reset` 仅 `admin` |
| `obx guard [status \| policy [set \| reset] \| unlock]` | 查看实时活跃连接/导数占用与认证熔断清单、在线热调连接护栏与探测上限参数及手动解锁冷却（免重启 `obxd`） | `admin` |
| `obx audit [list]` | 无参进入审计交互菜单；按动作筛选查询操作审计日志 | `admin` |
| `obx init [--env prod\|test]` | 一站式交互引导初始化跳板机环境（或非交互参数模式） | `admin` |
| `obx upgrade \| update [--from dir]` | 一键无损升级 `obx`/`obxd`（自动备份 DB、原子替换、重启健康检查与失败自动回滚） | `admin` |

### 6.3 跳板机主配置文件样例（`/etc/obx/config.yaml`）

`/etc/obx/config.yaml` 仅保存引导路径、环境信任根（`env`、`os_role_mapping`）及需 OS 层权限确认才可放宽的安全开关；所有运行时阈值与安全策略均以内置按环境默认值 + SQLite `meta_kv` 覆写单源管理，并通过 `obx transfer-policy` / `obx secret policy` / `obx guard policy` 免重启热调整：

```yaml
env: prod # prod 或 test，初始化确定；测试与生产分别部署一套

daemon:
  socket_path: /run/obx/obxd.sock
  db_path: /var/lib/obx/obx.db
  master_key_path: /etc/obx/master.key
  runner_user: _obxrunner            # 用于降权拉起 obclient / obdumper / obloader
  task_work_dir: /var/lib/obx/jobs

security:
  allow_manual_pwd_for_unmanaged_in_test: true
  allow_operator_load_in_prod: false          # 生产环境默认仅限 admin 导入（true 可放开 operator）

os_role_mapping:
  admin:
    users: ["root"]
    groups: []
  operator:
    users: ["obuser"]                # 测试环境改为 ["obtest"]
    groups: []
  viewer:
    users: ["view"]                  # 测试环境可留空
    groups: []

templates:
  baselines_dir: /etc/obx/templates/baselines
  roles_file: /etc/obx/templates/roles/standard_roles.yaml
```

---

## 7. 部署架构与分期实施路线图

### 7.1 跳板机部署清单（Production / Test 各自独立一套）
1. **系统账号与目录权限**：
   - 创建无登录权限低权用户：`useradd -r -s /sbin/nologin _obxrunner`
   - `/usr/local/bin/obx`（`0755`，`root:root`），`/usr/local/sbin/obxd`（`0700`，`root:root`）
   - `/etc/obx/`（`0700`，`root:root`），`/etc/obx/master.key`（`0400`），`/etc/obx/config.yaml`（`0600`）
   - `/var/lib/obx/`（`0750`，`root:_obxrunner`），`/var/lib/obx/jobs/`（`0750`，`root:_obxrunner`）
   - `/run/obx/`（`0755`，`root:root`），Socket `/run/obx/obxd.sock`（`0666`）
   - 建议在跳板机 `/etc/fstab` 为 `/proc` 挂载 `hidepid=2`，屏蔽普通用户对 `_obxrunner` 进程命令行的跨用户可见性。
2. **多版本工具准备**：在 `/opt/ob-tools/` 下解压不同版本 `ob-loader-dumper` 与 `obclient`（确保 `_obxrunner` 可读可执行），并在安装对应 JDK 8+（如遇麒麟等国产 OS，可在注册表中指定 `GC_OPTS="-XX:+UseConcMarkSweepGC"`）。
3. **服务托管**：配置 `systemd` `obxd.service`（`Restart=always`，`ExecStart=/usr/local/sbin/obxd --config /etc/obx/config.yaml`），确保跳板机重启后自动拉起恢复服务。

### 7.2 三阶段分期实施路线图

| 阶段 | 核心交付范围 | 关键验收标准 |
| :--- | :--- | :--- |
| **Phase 1：MVP（安全基座 + 一站式引导 + OCP 同步 + 老租户纳管 + 免密连库）** | 1. `obxd` + `obx` 双进程通信、`SO_PEERCRED`、三级 RBAC 动态菜单裁剪<br>2. 一站式交互引导初始化 `obx init`（二进制安装、`_obxrunner`、配置/密钥、`systemd` 启动与 OCP 引导）<br>3. OCP 4.x（AK/SK HMACSHA1 & Basic）集群发现、OBProxy 匹配、勾选同步与免 `sys` 密码 `onboard scan`<br>4. AES-256-GCM Vault、`master.key` 分离存放与 `obx secret reveal` 阅后即焚<br>5. `_obxrunner` + PTY 免密连库、`fzf` 模糊搜索与 Frecency、操作审计 | • `view`/`obuser`/`root` 登录看到严格不同的菜单且密码零明文暴露<br>• 拷贝 `obx`/`obxd` 到跳板机后单条 `obx init` 交互完成部署并同步 OCP 集群<br>• 同名租户 `tenant#cluster` 不误连，100+ 租户模糊检索毫秒级响应<br>• 重启 `obxd` 后免密服务自动恢复，单账号解密全程可审计 |
| **Phase 2：运维闭环（标准化建租户 + 基线巡检 + 安全导数）** | 1. **租户标准化创建闭环（优先）**：OCP 4.x 拓扑/Unit 规格拉取与建租户、Primary Zone 分号排序、`oltp/htap/olap`（4.4+）与 OB 4.3+ `loadType` 联动、数据库化角色模板（按类预存固定密码）与集群/租户基线管理、两阶段落库与 `provision_jobs` 断点续跑、安全/研发双对象交付单<br>2. **基线管理与漂移巡检修复**：集群与租户（OB `< 4.4` 按模式 / `>= 4.4` 按 `oltp/htap/olap`）漂移巡检、多 Sheet `.xlsx`/`.csv` 报告与修复/回滚 SQL 导出、多选动态项受控对齐修复、Excel/CSV 规范表与 SQL/`key=value` 批量导入导出<br>3. **安全通用导数**：双引擎导出（纯 Go 所见即所得轻量快导 + 多版本 `obdumper`/`obloader` 三级路由）、两道前置预检、可回退向导、导入安全子集、配额控制与任务中心 | • 通过 OCP API 全程“以选代填”建租户，建完即完成库/账号/参数初始化与自动纳管<br>• 失败后可对自建任务幂等续跑，绝不误伤外部已投产租户；输出安全/研发两份可复制交付单<br>• 基线巡检支持静态/只读参数拦截与在线动态项验证；导数命令行零明文，高危参数不可触发 |
| **Phase 3：运维治理与容灾备份增强（后续按需迭代）** | 1. **SQLite 在线一致性热备（`obx db backup`）**：基于 `VACUUM INTO` 原子生成单文件元库快照供 `crontab` 异机同步（与 `/etc/obx/master.key` 分离保管）<br>2. **新建集群参数基线一键标准化下发**：启用已录入的集群级参数基线批量初始化新集群<br>3. **审计多维筛选导出与老租户运维号辅助创建**：支持 `obx audit` 按时间/租户筛选与 CSV/JSON 导出，以及针对未纳管老租户一键在远端创建独立运维读写账号（含 Oracle `CURRENT_SCHEMA` 绑定） | • 定时任务在不停止 `obxd` 的前提下生成 100% 一致的离线快照，恢复演练通过<br>• 新建集群与存量审计报表形成完整合规与初始化闭环 |

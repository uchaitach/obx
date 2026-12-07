# obx 本地 Docker 全链路测试实验室 (`devlab/`)

本目录提供运行期零外网、无需真实 OceanBase、秒级启动的本地 Linux 跳板机 + 仿真 OCP 4.x / OBProxy / OceanBase 多版本实验室（首次构建需拉取 Alpine 基础镜像与 Go 模块依赖），用于本地手测和发版前全链路 E2E 验收。

## 1. 容器拓扑

| 容器名 | 作用 | 预置 OS 账号与 RBAC |
| :--- | :--- | :--- |
| `obx-lab-sim` (`obsim`) | 协议级仿真后端（HTTP `:8080` Mock OCP + TCP `:2883` Mock OBProxy/MySQL） | - |
| `obx-lab-test` | `test` 测试环境 Linux 跳板机 | `root` (`admin`), `obtest` (`operator`), `_obxrunner` |
| `obx-lab-prod` | `prod` 生产环境 Linux 跳板机 | `root` (`admin`), `obuser` (`operator`), `view` (`viewer`), `_obxrunner` |

## 2. 预置仿真数据与凭证清单

- **Mock OCP 4.x**：`http://obsim:8080`
  - AK / SK：`lab-ak` / `lab-sk-secret`
  - Basic Auth：`admin` / `OcpAdmin#1`
- **预置 5 个集群**（`obsim:2883`）：
  - `aptv4` (`v4.2.5.3`)：20 个业务租户（14 MySQL + 4 Oracle + 2 管理员密码不匹配）
  - `apv4` (`v4.3.5.3`)：2 个租户（MySQL + Oracle）
  - `cs_dev` (`v2.2.77`)：1 个 OB 2.x 租户
  - `cs_dev_v3` (`v3.2.4.8`)：1 个 OB 3.x 租户
  - `ocp_meta` (`v4.2.5.3`)：OCP 元库集群（用于测试第 1 层集群忽略）
- **仿真测试密码**：
  - `sys` 租户：`root@sys` = `SysRoot#2026`，自定义只读 `view@sys` = `SysView#2026`
  - 租户管理员候选池：`AdmPool#1,AdmPool#2`（另两个保留未纳管租户为 `SpecialAdm#9`）
  - 租户只读候选池：`RoPool#1`
  - 测试环境业务账号：`app_rw/app_rw`、`t_user/t_user`、`ORA_APP/ORA_APP`、`biz_core/biz_core`、`dev_rw/dev_rw`（同名密码）

## 3. 常用命令

```bash
# 一键自动化全链路 E2E 验收（跑通 14 个阶段并自动清理或保留）
make lab-e2e

# 启动常驻容器供手工交互体验
make lab-up

# 进入生产跳板机以不同 OS 用户体验（支持 obx / obx onboard / obx cluster / obx conn 等）
docker exec -it obx-lab-prod sh
docker exec -it -u obuser obx-lab-prod sh
docker exec -it -u view obx-lab-prod sh

# 进入测试跳板机
docker exec -it obx-lab-test sh

# 动态在 OCP/OB 模拟绕过 obx 新建租户（验证第 2 层实时发现）
curl -s -X POST http://127.0.0.1:18080/_sim/add-tenant \
  -d '{"cluster_name":"aptv4","tenant_name":"t_new_manual","compat_mode":"mysql","admin_password":"AdmPool#1","ro_user":"ro_new","ro_password":"RoPool#1"}'

# 关闭并清理实验室容器
make lab-down
```

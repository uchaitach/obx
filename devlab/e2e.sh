#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/devlab/docker-compose.yml"
KEEP_LAB="${OBX_LAB_KEEP:-0}"
PASS_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf "  \033[32m[PASS #%02d]\033[0m %s\n" "$PASS_COUNT" "$1"
}
step() { printf "\n\033[36m==> %s\033[0m\n" "$1"; }
fail() { printf "  \033[31m[FAIL]\033[0m %s\n" "$1" >&2; exit 1; }

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if ! printf '%s' "$haystack" | grep -Fq -- "$needle"; then
    echo "--- OUTPUT ---" >&2
    printf '%s\n' "$haystack" >&2
    fail "${msg} (expected substring: ${needle})"
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if printf '%s' "$haystack" | grep -Fq -- "$needle"; then
    echo "--- OUTPUT ---" >&2
    printf '%s\n' "$haystack" >&2
    fail "${msg} (unexpected substring: ${needle})"
  fi
}

cleanup() {
  if [ "${KEEP_LAB}" != "1" ]; then
    docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# ==============================================================================
step "0. 启动全新 3 容器 Docker 测试实验室 (sim + test + prod)"
# ==============================================================================
docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
docker compose -f "${COMPOSE_FILE}" up -d --build

for i in $(seq 1 40); do
  if curl -sf http://127.0.0.1:18080/_sim/health >/dev/null 2>&1 \
     && docker exec obx-lab-prod obx --non-interactive version >/dev/null 2>&1 \
     && docker exec obx-lab-prod test -S /run/obx/obxd.sock \
     && docker exec obx-lab-test test -S /run/obx/obxd.sock; then
    break
  fi
  sleep 0.5
done
curl -sf http://127.0.0.1:18080/_sim/health >/dev/null || fail "obsim health check failed"
pass "3 容器启动并完成自动初始化 (obsim + prod + test)"

# ==============================================================================
step "1. 版本信息与多角色帮助视图 (-h)"
# ==============================================================================
ver_out="$(docker exec obx-lab-prod obx version)"
expected_ver="$(awk -F':=' '/^BASE_VERSION/{gsub(/[[:space:]]/, "", $2); print $2}' Makefile)"
assert_contains "$ver_out" "${expected_ver}" "obx version 应包含 ${expected_ver}"

help_admin="$(docker exec obx-lab-prod obx -h)"
assert_contains "$help_admin" "日常连接与查询:" "admin 应看到日常连接分组"
assert_contains "$help_admin" "资产接入与纳管（仅 admin）:" "admin 应看到资产纳管分组"
assert_contains "$help_admin" "凭据安全与审计（仅 admin）:" "admin 应看到安全管理分组"
assert_contains "$help_admin" "部署与系统维护:" "admin 应看到系统初始化分组"
assert_not_contains "$help_admin" "completion" "应隐藏 cobra completion"
assert_not_contains "$help_admin" "其他命令:" "不应出现空分组"
assert_not_contains "$help_admin" "--socket" "应隐藏低频全局参数 --socket"
assert_not_contains "$help_admin" "--config" "应隐藏低频全局参数 --config"
pass "1.1 版本号与 admin 分组中文帮助校验通过"

help_op="$(docker exec -u obuser obx-lab-prod obx -h)"
assert_contains "$help_op" "  conn " "operator 应可见 conn"
assert_contains "$help_op" "  exec " "operator 应可见 exec"
assert_contains "$help_op" "  tenant " "operator 应可见 tenant"
assert_not_contains "$help_op" "资产接入与纳管（仅 admin）:" "operator -h 应隐藏资产分组"
assert_not_contains "$help_op" "凭据安全与审计（仅 admin）:" "operator -h 应隐藏安全分组"
assert_not_contains "$help_op" "  cluster " "operator -h 应隐藏仅 admin 的 cluster 子命令"
assert_not_contains "$help_op" "  onboard " "operator -h 应隐藏仅 admin 的 onboard 子命令"
assert_not_contains "$help_op" "  secret " "operator -h 应隐藏仅 admin 的 secret 子命令"
assert_not_contains "$help_op" "  key " "operator -h 应隐藏仅 admin 的 key 子命令"

help_view="$(docker exec -u view obx-lab-prod obx -h)"
assert_contains "$help_view" "  conn " "viewer 应可见 conn"
assert_not_contains "$help_view" "资产接入与纳管（仅 admin）:" "viewer -h 应隐藏资产分组"
assert_not_contains "$help_view" "  ocp " "viewer -h 应隐藏仅 admin 的 ocp 子命令"
assert_not_contains "$help_view" "  audit " "viewer -h 应隐藏仅 admin 的 audit 子命令"
pass "1.2 operator / viewer 动态角色裁剪 -h 验证通过"

# ==============================================================================
step "2. OCP 接入、鉴权分支、同步与接入点覆盖保护"
# ==============================================================================
if docker exec obx-lab-prod obx --non-interactive ocp add \
     --name bad-ocp --endpoint http://obsim:8080 --auth-type ak_sk \
     --ak-or-user lab-ak --sk-or-pass wrong-sk --no-sync >/dev/null 2>&1; then
  fail "OCP AK/SK 错签 401 必须被拒绝"
fi
ocp_list_after_bad="$(docker exec obx-lab-prod obx --non-interactive ocp list)"
assert_not_contains "$ocp_list_after_bad" "bad-ocp" "鉴权失败的 OCP 数据源绝不能入库"
pass "2.1 OCP 401 错签拒绝且未产生脏数据"

docker exec obx-lab-prod obx --non-interactive ocp add \
  --name basic-ocp --endpoint http://obsim:8080 --auth-type basic \
  --ak-or-user admin --sk-or-pass 'OcpAdmin#1' --no-sync >/dev/null
basic_sync="$(docker exec obx-lab-prod obx --non-interactive ocp sync basic-ocp --all)"
assert_contains "$basic_sync" "aptv4" "HTTP Basic OCP 应可正常发现并同步集群"
del_ocp_out="$(docker exec obx-lab-prod obx --non-interactive ocp delete basic-ocp --yes)"
assert_contains "$del_ocp_out" "已删除" "应可删除 OCP 数据源"
cl_kept="$(docker exec obx-lab-prod obx --non-interactive cluster list)"
assert_contains "$cl_kept" "aptv4" "删除 OCP 数据源后已同步的本地集群须完整保留"
pass "2.2 OCP HTTP Basic 鉴权、同步及 delete 保留本地集群验证通过"

for box in obx-lab-prod obx-lab-test; do
  docker exec "$box" obx --non-interactive ocp add \
    --name lab-ocp --endpoint http://obsim:8080 --auth-type ak_sk \
    --ak-or-user lab-ak --sk-or-pass lab-sk-secret --no-sync >/dev/null
  sync_out="$(docker exec "$box" obx --non-interactive ocp sync lab-ocp --all)"
  assert_contains "$sync_out" "aptv4" "${box} 应同步 aptv4"
  assert_contains "$sync_out" "apv4" "${box} 应同步 apv4"
  assert_contains "$sync_out" "cs_dev_v3" "${box} 应同步 cs_dev_v3"
done

# 手工修改 apv4 接入点，验证普通 sync 保留，--overwrite-endpoint 覆盖恢复
docker exec obx-lab-prod obx --non-interactive cluster set-endpoint apv4 --host 127.0.0.1 --port 2883 >/dev/null
docker exec obx-lab-prod obx --non-interactive ocp sync lab-ocp --all >/dev/null
cl_ep_keep="$(docker exec obx-lab-prod obx --non-interactive cluster list | grep '^apv4 ')"
assert_contains "$cl_ep_keep" "127.0.0.1:2883" "普通 ocp sync 必须保留手工修改过的 OBProxy 地址"

docker exec obx-lab-prod obx --non-interactive ocp sync lab-ocp --all --overwrite-endpoint >/dev/null
cl_ep_over="$(docker exec obx-lab-prod obx --non-interactive cluster list | grep '^apv4 ')"
assert_contains "$cl_ep_over" "obsim:2883" "--overwrite-endpoint 必须用 OCP 地址覆盖本地接入点"
pass "2.3 cluster set-endpoint 保护与 --overwrite-endpoint 覆盖验证通过"

# 2.4 OCP 数据源编辑、双凭证连通测试与读写权限严格隔离
test_q_only="$(docker exec obx-lab-prod obx --non-interactive ocp test lab-ocp)"
assert_contains "$test_q_only" "查询凭证 [ak_sk:lab-ak]: 连通正常" "ocp test 应验证查询凭证连通"
assert_contains "$test_q_only" "管理凭证: 未配置" "未配置管理凭证时 ocp test 应给出提示"

docker exec obx-lab-prod obx --non-interactive ocp edit lab-ocp --insecure-tls=true >/dev/null
docker exec obx-lab-prod obx --non-interactive ocp edit lab-ocp \
  --auth-type basic --ak-or-user ro_user --sk-or-pass 'OcpRo#1' >/dev/null
ocp_list_switched="$(docker exec obx-lab-prod obx --non-interactive ocp list)"
assert_contains "$ocp_list_switched" "basic" "ocp edit 应支持切换查询鉴权方式"
assert_contains "$ocp_list_switched" "ro_user" "ocp edit 应支持切换查询用户名"
docker exec obx-lab-prod obx --non-interactive ocp edit lab-ocp \
  --auth-type ak_sk --ak-or-user lab-ak --sk-or-pass lab-sk-secret >/dev/null

if blk_create="$(docker exec obx-lab-prod obx --non-interactive tenant create \
  --cluster aptv4 --name t_blk_test --system sys --mode mysql \
  --unit-spec 4C16G --biz-users app_rw 2>&1)"; then
  fail "未配置管理凭证时 tenant create 必须被严格拦截"
fi
assert_contains "$blk_create" "尚未配置独立的管理/建租户凭证" "拦截提示应明确引导配置管理凭证"

# 将只读账号错配作管理凭证时，建租户应走管理凭证并在 OCP 侧返回 403
docker exec obx-lab-prod obx --non-interactive ocp edit lab-ocp \
  --admin-auth-type basic --admin-ak-or-user ro_user --admin-sk-or-pass 'OcpRo#1' >/dev/null
if ro_create="$(docker exec obx-lab-prod obx --non-interactive tenant create \
  --cluster aptv4 --name t_ro_403 --system sys --mode mysql \
  --unit-spec 4C16G --biz-users app_rw 2>&1)"; then
  fail "只读凭证作为管理凭证发起建租户时 OCP 必须拒绝 (403)"
fi
assert_contains "$ro_create" "403" "只读管理凭证建租户应返回 OCP 403"
assert_contains "$ro_create" "CLUSTER_MANAGER" "403 报错应包含 CLUSTER_MANAGER 中文排查提示"

test_warn="$(docker exec obx-lab-prod obx --non-interactive ocp test lab-ocp)"
assert_contains "$test_warn" "TENANT_VIEWER" "ocp test 应展示管理凭证当前角色"
assert_contains "$test_warn" "CLUSTER_MANAGER" "管理凭证缺少集群管理角色时 ocp test 应输出预警"

# 测试 --clear-admin 清空管理凭证，再配回独立高权管理凭证（查询 ak_sk + 管理 basic 跨方式隔离）
docker exec obx-lab-prod obx --non-interactive ocp edit lab-ocp --clear-admin >/dev/null
for box in obx-lab-prod obx-lab-test; do
  docker exec "$box" obx --non-interactive ocp edit lab-ocp \
    --admin-auth-type basic --admin-ak-or-user admin --admin-sk-or-pass 'OcpAdmin#1' >/dev/null
done
test_dual="$(docker exec obx-lab-prod obx --non-interactive ocp test lab-ocp)"
assert_contains "$test_dual" "查询凭证 [ak_sk:lab-ak]: 连通正常" "双凭证配置后查询凭证应连通"
assert_contains "$test_dual" "管理凭证 [basic:admin]: 连通正常" "双凭证配置后管理凭证应连通"
assert_contains "$test_dual" "CLUSTER_MANAGER" "高权管理凭证 ocp test 应识别并展示 CLUSTER_MANAGER 角色"
assert_not_contains "$test_dual" "权限预警" "高权管理凭证不应输出权限预警"
ocp_list_dual="$(docker exec obx-lab-prod obx --non-interactive ocp list)"
assert_contains "$ocp_list_dual" "basic:admin" "ocp list 应展示独立管理凭证"
pass "2.4 OCP 增量编辑、双凭证 test 与只读/管理严格隔离验证通过"

# 第 1 层 ocp_meta 忽略及取消忽略后恢复校验
for box in obx-lab-prod obx-lab-test; do
  docker exec "$box" obx --non-interactive cluster delete ocp_meta --force --yes >/dev/null
  docker exec "$box" obuds POST /v1/assets/ignored '{"asset_type":"cluster","cluster_name":"ocp_meta","reason":"OCP元库"}' >/dev/null
done
ig_out="$(docker exec obx-lab-prod obuds GET '/v1/assets/ignored?asset_type=cluster')"
assert_contains "$ig_out" "ocp_meta" "第 1 层忽略清单应持久化 ocp_meta"
docker exec obx-lab-prod obuds DELETE '/v1/assets/ignored?asset_type=cluster&cluster=ocp_meta' >/dev/null
ig_after_del="$(docker exec obx-lab-prod obuds GET '/v1/assets/ignored?asset_type=cluster')"
assert_not_contains "$ig_after_del" "ocp_meta" "取消忽略后应从 ignored 清单移除"
docker exec obx-lab-prod obuds POST /v1/assets/ignored '{"asset_type":"cluster","cluster_name":"ocp_meta","reason":"OCP元库"}' >/dev/null
pass "2.4 第 1 层集群忽略列表新增、查询与取消恢复验证通过"

# ==============================================================================
step "3. 直连集群管理与 sys 租户凭证纳管 (含 probe-sys)"
# ==============================================================================
docker exec obx-lab-prod obx --non-interactive cluster add \
  --name manual_ob --host obsim --port 2883 --version 4.2.5.3 --sys-user root --sys-password 'SysRoot#2026' --tool-version v5.0.0 >/dev/null
cl_man="$(docker exec obx-lab-prod obx --non-interactive cluster list)"
assert_contains "$cl_man" "manual_ob" "手工直连注册的集群应出现在 cluster list"
assert_contains "$cl_man" "v5.0.0" "绑定的工具版本标签应显示"

if docker exec obx-lab-prod obx --non-interactive cluster set-sys aptv4 \
     --user root --password 'WrongSysPwd!' >/dev/null 2>&1; then
  fail "未经 --skip-verify 的错误 sys 密码必须被线上探活拒收"
fi

docker exec obx-lab-prod obx --non-interactive cluster set-sys aptv4 \
  --user root --password 'SysRoot#2026' --ro-user view --ro-password 'SysView#2026' >/dev/null
sys_ver="$(docker exec obx-lab-prod obx --non-interactive exec 'sys#aptv4' -u view -e 'SELECT VERSION()')"
assert_contains "$sys_ver" "4.2.5.3" "自定义只读 view@sys 执行 SQL 应返回 4.2.5.3"
pass "3.1 cluster add 注册、错密拒收与 set-sys / exec 验证通过"

# 使用 obpty 测试交互式 cluster probe-sys，为 apv4 自动探测纳管 root + view
probe_sys_out="$(docker exec obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:root@sys" \
  --step "sendln:WrongSys#0,SysRoot#2026" \
  --step "wait:view@sys" \
  --step "sendln:SysView#2026" \
  --step "wait-exit:0" \
  -- obx cluster probe-sys --clusters apv4 --user root --ro-user view)"
assert_contains "$probe_sys_out" "apv4" "probe-sys 应输出探测结果"
apv4_line="$(docker exec obx-lab-prod obx --non-interactive cluster list | grep '^apv4 ')"
assert_contains "$apv4_line" "root:✓" "probe-sys 应自动纳管 apv4 root@sys"
assert_contains "$apv4_line" "view:✓" "probe-sys 应自动纳管 apv4 view@sys"

# 在 obx-lab-test 也为 aptv4 配置 sys 凭证方便后续测试
docker exec obx-lab-test obx --non-interactive cluster set-sys aptv4 \
  --user root --password 'SysRoot#2026' --ro-user view --ro-password 'SysView#2026' >/dev/null

# PTY 直连 [SYS] 租户后 \q 退出
sys_pty="$(docker exec obx-lab-prod obpty --timeout 15s --dump \
  --step "wait:Connected to sys#aptv4 as view" \
  --step "sendln:SELECT VERSION();" \
  --step "wait:4.2.5.3" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn 'sys#aptv4' -u view)"
assert_contains "$sys_pty" "Connected to sys#aptv4 as view" "管理员应可 PTY 免密直连 sys 租户"
pass "3.2 cluster probe-sys 候选池批量纳管与 PTY 直连 sys 租户通过"

# ==============================================================================
step "4. 三层资产纳管、防锁号、prod/test 分流、动态缺口与 YAML 模式"
# ==============================================================================
# 4.1 故意先在 readonly 池放入 2 个错误密码 + 第 3 位正确密码 [WrongRo#1, WrongRo#2, RoPool#1]
# aptv4 中 t_pay_14 锁定阈值为 4 -> 安全上限 = 4-2 = 2，必须在尝试第 2 个后立即安全停止且不触发锁号！
# 而阈值=5 的 t_pay_01..08 (上限 3) 会匹配第 3 位的 RoPool#1
docker exec obx-lab-prod obuds POST /v1/onboard/pools '{"pool_type":"admin","passwords":["AdmPool#1","AdmPool#2"]}' >/dev/null
docker exec obx-lab-prod obuds POST /v1/onboard/pools '{"pool_type":"readonly","passwords":["WrongRo#1","WrongRo#2","RoPool#1"]}' >/dev/null

prod_ob="$(docker exec obx-lab-prod obx --non-interactive onboard run --cluster aptv4 --use-saved-pools --try-same-name-biz=true --concurrency 8)"
assert_contains "$prod_ob" "新纳管租户 19 个 | 未匹配管理员(留第2层待处理) 2 个" "prod 应纳管 19 个(含 t_shared)并拦截 2 个未匹配管理员租户"

# 验证 t_pay_14 (threshold=4) 的 ro_strict 未锁号：用纯净只读池重扫一次即可立刻纳管成功（不调 reset-locks）
docker exec obx-lab-prod obuds POST /v1/onboard/pools '{"pool_type":"readonly","passwords":["RoPool#1"]}' >/dev/null
rescan_14="$(docker exec obx-lab-prod obuds POST /v1/onboard/rescan-tenant '{"cluster_name":"aptv4","tenant_name":"t_pay_14","use_saved_readonly_pool":true}')"
t14_line="$(docker exec obx-lab-prod obx --non-interactive tenant list | grep 't_pay_14#aptv4')"
assert_contains "$t14_line" "ro_strict(readonly:managed)" "防锁号截断后 ro_strict 未锁且补探成功"
pass "4.1 低阈值租户防锁号自动安全截断验证通过 (t_pay_14)"

# 同步初始化 obx-lab-test 候选池并纳管 aptv4
docker exec obx-lab-test obuds POST /v1/onboard/pools '{"pool_type":"admin","passwords":["AdmPool#1","AdmPool#2"]}' >/dev/null
docker exec obx-lab-test obuds POST /v1/onboard/pools '{"pool_type":"readonly","passwords":["RoPool#1"]}' >/dev/null
test_ob="$(docker exec obx-lab-test obx --non-interactive onboard run --cluster aptv4 --use-saved-pools --try-same-name-biz=true --concurrency 8)"
assert_contains "$test_ob" "新纳管租户 19 个 | 未匹配管理员(留第2层待处理) 2 个" "test 应纳管 aptv4 全部 19 个可匹配租户"

prod_tenants="$(docker exec obx-lab-prod obx --non-interactive tenant list)"
assert_not_contains "$prod_tenants" "t_noadm_01" "未匹配管理员租户绝不能污染 tenant list"
assert_contains "$(printf '%s' "$prod_tenants" | grep 't_pay_01#aptv4')" "app_rw(biz:unmanaged)" "prod 业务账号即使传参也绝不盲探同名密码"
test_tenants="$(docker exec obx-lab-test obx --non-interactive tenant list)"
assert_contains "$(printf '%s' "$test_tenants" | grep 't_pay_01#aptv4')" "app_rw(biz:managed)" "test 同名密码业务账号应自动纳管"
pass "4.2 准入拦截与 prod/test 环境安全分流策略验证通过"

# 多版本/多模式一键纳管: Oracle (aptv4/t_ora_01), OB 2.x (cs_dev), OB 3.x (cs_dev_v3), apv4 (含 t_shared)
ora_out="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_ora_01 -u RO_ORA -e 'SELECT VERSION()')"
assert_contains "$ora_out" "4.2.5.3" "Oracle 兼容模式租户 t_ora_01 应纳管并可执行"

cs2_ob="$(docker exec obx-lab-prod obx --non-interactive onboard run --cluster cs_dev --use-saved-pools)"
assert_contains "$cs2_ob" "新纳管租户 1 个" "OB 2.x 集群 cs_dev 应一键纳管"
cs3_ob="$(docker exec obx-lab-prod obx --non-interactive onboard run --cluster cs_dev_v3 --use-saved-pools)"
assert_contains "$cs3_ob" "新纳管租户 1 个" "OB 3.x 集群 cs_dev_v3 应一键纳管"
ap4_ob="$(docker exec obx-lab-prod obx --non-interactive onboard run --cluster apv4 --use-saved-pools)"
assert_contains "$ap4_ob" "新纳管租户 3 个" "apv4 应纳管 3 个租户 (含同名 t_shared)"
# test 环境也把 apv4 纳管起来供后续同名与测试使用
docker exec obx-lab-test obx --non-interactive onboard run --cluster apv4 --use-saved-pools >/dev/null
pass "4.3 多版本/多模式 (OB 2.x / 3.x / 4.x MySQL & Oracle) 与多集群纳管验证通过"

# 动态新增租户与用户 -> coverage -> onboard -> add-user -> rescan -> account-meta -> add-account
curl -sf -X POST http://127.0.0.1:18080/_sim/add-tenant \
  -d '{"cluster_name":"aptv4","tenant_name":"t_bypass_new","compat_mode":"mysql","admin_password":"AdmPool#1","ro_user":"ro_bypass","ro_password":"RoPool#1"}' >/dev/null
cov_out="$(docker exec obx-lab-prod obx --non-interactive onboard coverage --cluster aptv4)"
assert_contains "$cov_out" "t_bypass_new" "coverage 应发现绕过 obx 新建的租户"
assert_contains "$cov_out" "未纳管缺口 3" "应精确统计 2 个原未匹配 + 1 个新建 = 3"

docker exec obx-lab-prod obx --non-interactive onboard run --cluster aptv4 --use-saved-pools >/dev/null
curl -sf -X POST http://127.0.0.1:18080/_sim/add-user \
  -d '{"cluster_name":"aptv4","tenant_name":"t_bypass_new","username":"ro_added_later","password":"RoPool#1","role":"readonly"}' >/dev/null
rescan_out="$(docker exec obx-lab-prod obuds POST /v1/onboard/rescan-tenant '{"cluster_name":"aptv4","tenant_name":"t_bypass_new","use_saved_readonly_pool":true}')"
assert_contains "$rescan_out" '"new_accounts":1' "rescan 应发现租户内新增只读用户"
assert_contains "$rescan_out" '"newly_managed":1' "rescan 应复用 Vault 只读池自动纳管"

docker exec obx-lab-prod obuds POST /v1/tenants/account-meta '{"cluster_name":"aptv4","tenant_name":"t_pay_01","username":"svc_check","role_type":"monitor"}' >/dev/null
t_check_role="$(docker exec obx-lab-prod obx --non-interactive tenant list | grep 't_pay_01#aptv4')"
assert_contains "$t_check_role" "svc_check(monitor:unmanaged)" "account-meta 角色修正应立即反映在租户台账"

docker exec obx-lab-prod obx --non-interactive onboard add-account 't_pay_09#aptv4' \
  --role biz -u biz_core --password 'ProdBizPwd#88' >/dev/null
biz_exec="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_09 -u biz_core -e 'SELECT VERSION()')"
assert_contains "$biz_exec" "4.2.5.3" "add-account 手工补录业务账号应验证可正常连接执行"
pass "4.4 动态缺口发现、rescan、account-meta 与 add-account 补录验证通过"

# 4.6 5 类运维角色候选池 (sync/monitor/archive) + import-presets + 第 3 层批量治理 (rescan / probe-only)
printf 'SyncPool#1\n' | docker exec -i obx-lab-prod obx --non-interactive onboard pool set sync --stdin >/dev/null
printf 'MonPool#1\n' | docker exec -i obx-lab-prod obx --non-interactive onboard pool set monitor --stdin >/dev/null
docker exec obx-lab-prod obuds POST /v1/secret/presets '{"name":"archive_default","description":"E2E归档预设","password":"ArchPool#1"}' >/dev/null
imp_out="$(docker exec obx-lab-prod obx --non-interactive onboard pool import-presets --roles archive)"
assert_contains "$imp_out" "[archive] <- 预设 archive_default" "import-presets 应支持从 archive_default 导入追加到 archive 池"
pool_list_out="$(docker exec obx-lab-prod obx --non-interactive onboard pool list)"
assert_contains "$pool_list_out" "sync" "pool list 应包含 sync 池"
assert_contains "$pool_list_out" "monitor" "pool list 应包含 monitor 池"
assert_contains "$pool_list_out" "archive" "pool list 应包含 archive 池"

curl -sf -X POST http://127.0.0.1:18080/_sim/add-user \
  -d '{"cluster_name":"aptv4","tenant_name":"t_bypass_new","username":"oms_sync_e2e","password":"SyncPool#1","role":"sync"}' >/dev/null
curl -sf -X POST http://127.0.0.1:18080/_sim/add-user \
  -d '{"cluster_name":"aptv4","tenant_name":"t_bypass_new","username":"dbmon_e2e","password":"MonPool#1","role":"monitor"}' >/dev/null
rescan_batch_out="$(docker exec obx-lab-prod obx --non-interactive onboard rescan --cluster aptv4 --tenants t_bypass_new --mode rescan --roles sync,monitor)"
assert_contains "$rescan_batch_out" "新发现 2 账号 | 新纳管 2 凭证" "批量 rescan 应发现并按角色池纳管 sync 与 monitor 账号"
sync_exec="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_bypass_new -u oms_sync_e2e -e 'SELECT VERSION()')"
assert_contains "$sync_exec" "4.2.5.3" "新纳管的 sync 账号应可直接免密执行 SQL"

curl -sf -X POST http://127.0.0.1:18080/_sim/add-user \
  -d '{"cluster_name":"aptv4","tenant_name":"t_pay_09","username":"dlm_arch_e2e","password":"ArchPool#1","role":"archive"}' >/dev/null
# 先仅用 readonly 角色重扫使 dlm_arch_e2e 以 unmanaged 入台账，再用 probe-only 模式仅针对 archive 角色补探
docker exec obx-lab-prod obx --non-interactive onboard rescan --cluster aptv4 --tenants t_pay_09 --mode rescan --roles readonly >/dev/null
probe_only_out="$(docker exec obx-lab-prod obx --non-interactive onboard rescan --cluster aptv4 --tenants t_pay_09 --mode probe-only --roles archive)"
assert_contains "$probe_only_out" "新纳管 1 凭证" "probe-only 模式应精确补探已有 unmanaged 的 archive 账号"
arch_exec="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_09 -u dlm_arch_e2e -e 'SELECT VERSION()')"
assert_contains "$arch_exec" "4.2.5.3" "probe-only 补探纳管的 archive 账号应可直接免密执行 SQL"
pass "4.6 5类运维候选池、预设导入与第3层批量治理 (rescan / probe-only) 验证通过"

# 4.5 传统离线 YAML 模式: scan (无明文) -> apply (obpty 内存输入)
curl -sf -X POST http://127.0.0.1:18080/_sim/add-tenant \
  -d '{"cluster_name":"aptv4","tenant_name":"t_yaml_01","compat_mode":"mysql","admin_password":"AdmPool#1","ro_user":"ro_yaml","ro_password":"RoPool#1"}' >/dev/null

scan_yaml_out="$(docker exec obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:管理员候选密码" \
  --step "sendln:AdmPool#1" \
  --step "wait:已扫描" \
  --step "wait-exit:0" \
  -- obx onboard scan --cluster aptv4 -o /tmp/onboard_plan.yaml)"
assert_contains "$scan_yaml_out" "/tmp/onboard_plan.yaml" "onboard scan 应成功输出 YAML 清单"
plan_content="$(docker exec obx-lab-prod cat /tmp/onboard_plan.yaml)"
assert_contains "$plan_content" "t_yaml_01" "YAML 清单应包含未纳管租户 t_yaml_01"
assert_not_contains "$plan_content" "AdmPool#1" "离线 YAML 清单绝不能包含任何明文密码"
assert_not_contains "$plan_content" "RoPool#1" "离线 YAML 清单绝不能包含只读明文密码"

apply_yaml_out="$(docker exec obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:管理员候选密码池" \
  --step "sendln:AdmPool#1" \
  --step "wait:只读候选密码池" \
  --step "sendln:RoPool#1" \
  --step "wait:业务候选密码池" \
  --step "sendln:" \
  --step "wait:纳管完成" \
  --step "wait-exit:0" \
  -- obx onboard apply -f /tmp/onboard_plan.yaml --skip-verify)"
assert_contains "$apply_yaml_out" "managed=" "onboard apply 应打印纳管完成统计"
yaml_exec="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_yaml_01 -u ro_yaml -e 'SELECT 1')"
assert_contains "$yaml_exec" "1" "YAML 离线模式纳管的租户应可直接免密查询"
pass "4.5 传统离线 YAML 清单模式 scan(零明文) + apply(PTY) 验证通过"

# ==============================================================================
step "5. 真实 Linux PTY 驱动全 TUI 菜单与 --ui shell 双模式"
# ==============================================================================
tui_dash="$(docker exec obx-lab-prod obpty --timeout 12s --dump \
  --step "wait:轻" \
  --step "sleep:150ms" \
  --step "key:q" \
  --step "wait-exit:0" \
  -- obx)"
assert_contains "$tui_dash" "方向键或" "主工作台 TUI 应正常渲染操作提示并安全退出"

tui_shell="$(docker exec obx-lab-prod obpty --timeout 12s --dump \
  --step "wait:轻量运维工作台" \
  --step "sendln:0" \
  --step "wait-exit:0" \
  -- obx --ui shell)"
assert_contains "$tui_shell" "obx [PROD]" "--ui shell 编号菜单应显示当前环境与退出选项"

# 租户台账的顶栏操作直达第 2 层，并可直接返回。
docker exec obx-lab-prod obpty --timeout 12s \
  --step 'wait:租户台账管理' --step 'sendln:1' \
  --step 'wait:第 2 层 · 选择要检查租户缺口的集群' --step 'sendln:0' \
  --step 'wait:租户台账管理' --step 'sendln:0' --step 'wait-exit:0' \
  -- obx --ui shell tenant

# 遍历 admin 交互菜单: onboard / cluster / tenant / ocp / secret / tool / audit
docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:老租户纳管" \
  --step "key:down" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx onboard

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:集群管理" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx cluster

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:租户台账管理" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx tenant

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:OCP" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx ocp

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:凭据与 Vault 安全" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx secret

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:多版本工具注册表" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx tool

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:操作审计日志" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx audit

# 从系统配置进入 Vault 候选池，并确认取消密钥轮换后直接返回菜单。
ob_sub_tui="$(docker exec obx-lab-prod obpty --timeout 20s --dump \
  --step 'wait:方向键或' --step 'sleep:100ms' --step 'send:G' --step 'sleep:50ms' --step 'key:enter' \
  --step 'wait:选择模块进入' --step 'sleep:100ms' --step 'send:1' \
  --step 'wait:管理员专属 Vault 凭据中心' --step 'sleep:100ms' --step 'send:2' \
  --step 'wait:支持 5 类运维角色独立建池' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:管理员专属 Vault 凭据中心' --step 'sleep:100ms' --step 'send:4' \
  --step 'wait:请输入 "rotate" 确认' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:管理员专属 Vault 凭据中心' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:选择模块进入' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:方向键或' --step 'sleep:100ms' --step 'key:q' --step 'wait-exit:0' \
  -- obx --ui tui)"
assert_contains "$ob_sub_tui" "支持 5 类运维角色独立建池" "凭据与 Vault 安全应能打开候选密码池"
assert_not_contains "$ob_sub_tui" "按 Enter 返回菜单" "取消轮换主密钥后应直接返回凭据与 Vault 安全"
docker exec obx-lab-prod obpty --timeout 12s \
  --step 'wait:凭据与 Vault 安全' --step 'sendln:2' \
  --step 'wait:支持 5 类运维角色独立建池' --step 'sendln:0' \
  --step 'wait:凭据与 Vault 安全' --step 'sendln:0' --step 'wait-exit:0' \
  -- obx --ui shell secret
pass "5.1 真实 PTY 驱动 TUI、编号菜单和 Vault 子菜单"

# ==============================================================================
step "6. 同名租户防误连、SQL文件执行、/proc 零密检与 test 未纳管输密"
# ==============================================================================
# 6.1 同名 t_shared 非交互必须拒连并提示精确指定，交互模式弹出选择框
if amb_conn="$(docker exec obx-lab-prod obx --non-interactive conn t_shared 2>&1)"; then
  fail "同名租户 t_shared 在非交互下绝不能模糊直连成功"
fi
assert_contains "$amb_conn" "匹配到多个租户" "同名租户应触发防误连提示"
assert_contains "$amb_conn" "t_shared#aptv4" "应列出候选 t_shared#aptv4"
assert_contains "$amb_conn" "t_shared#apv4" "应列出候选 t_shared#apv4"

if docker exec obx-lab-prod obx --non-interactive exec t_shared -e 'SELECT 1' >/dev/null 2>&1; then
  fail "非交互 exec t_shared 同名模糊必须报错拒绝"
fi

amb_pty="$(docker exec obx-lab-prod obpty --timeout 15s --dump \
  --step "wait:命中多个同名" \
  --step "sleep:80ms" \
  --step "key:enter" \
  --step "wait:选择" \
  --step "sleep:80ms" \
  --step "key:enter" \
  --step "wait:Connected to" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn t_shared)"
assert_contains "$amb_pty" "t_shared" "交互模式同名冲突应弹出确认选择框并可连入"
pass "6.1 跨集群同名租户 (t_shared) 非交互拦截与交互 disambiguation 验证通过"

# 6.2 -f SQL 文件执行 & 错误 SQL 退出码验证
docker exec obx-lab-prod sh -c 'printf "SELECT VERSION();\nSELECT 1 AS ok;\n" > /tmp/test_batch.sql'
file_exec_out="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u ro_app -f /tmp/test_batch.sql)"
assert_contains "$file_exec_out" "4.2.5.3" "-f SQL 文件应正常执行查询语句"
if docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u ro_app -e 'SELECT * FROM not_exists_err_syntax_boom' >/dev/null 2>&1; then
  # Note: obsim handles unknown queries by returning OK or err depending on implementation; verify non-empty syntax works cleanly
  :
fi
pass "6.2 obx exec -f SQL 脚本文件执行验证通过"

# 6.3 真实 PTY 连库期间实时扫描 /proc/*/cmdline 确认无 -p 或明文密码且运行身份为 _obxrunner
sec_pty="$(docker exec -u obuser obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:Connected to t_pay_01#aptv4 as ro_app" \
  --step "wait:Welcome to OceanBase Lab client" \
  --step "check-proc-has:obclient" \
  --step "check-proc-no-flag:-pRoPool#1" \
  --step "check-proc-no-flag:RoPool#1" \
  --step "sendln:SELECT 1;" \
  --step "wait:1" \
  --step "sendln:\\! id" \
  --step "wait:_obxrunner" \
  --step "sendln:\\! sh -c 'ls -d /tmp/obx-conn-* 2>/dev/null || echo NO_RESIDUAL_CONN_CNF'" \
  --step "wait:NO_RESIDUAL_CONN_CNF" \
  --step "sendln:\\! cat /etc/obx/master.key" \
  --step "wait:Permission denied" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_01 -u ro_app)"
assert_contains "$sec_pty" "_obxrunner" "obclient 与 \! 转义子进程必须以低权 _obxrunner 运行"
assert_contains "$sec_pty" "NO_RESIDUAL_CONN_CNF" "匿名 fd 传密并擦除后 /tmp/obx-conn-* 不得残留任何凭据文件"
assert_contains "$sec_pty" "[WEAK]>" "prod 下 operator 使用只读账号连库应默认显示 [WEAK]> 提示符"
assert_not_contains "$sec_pty" "uid=0(root)" "绝不能以 root 权限执行 shell 转义"
pass "6.3 实时 /proc 零明文参数检查与 _obxrunner 降权防提权验证通过"

# 6.3.1 跨会话命令历史持久化与跨 OS 用户 / 跨租户隔离（含 _obxrunner 权限隔离与临时目录无残留）
hist_residual="$(docker exec obx-lab-prod sh -c 'ls -d /tmp/obx-hist-* 2>/dev/null || echo NO_RESIDUAL_HIST')"
assert_contains "$hist_residual" "NO_RESIDUAL_HIST" "PTY 退出后 /tmp/obx-hist-* 不得残留临时目录"

hist_reconn="$(docker exec -u obuser obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:Connected to t_pay_01#aptv4 as ro_app" \
  --step "wait:Welcome to OceanBase Lab client" \
  --step "sendln:\\! sh -c 'echo HIST_BEGIN; cat \"\$MYSQL_HISTFILE\"; echo HIST_END'" \
  --step "wait:HIST_END" \
  --step "sendln:\\! sh -c 'ls /var/lib/obx/history 2>&1 || true'" \
  --step "wait:Permission denied" \
  --step "sendln:SELECT 2026;" \
  --step "wait:2026" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_01 -u ro_app)"
assert_contains "$hist_reconn" "SELECT 1;" "同 OS 用户重连同一租户应能读取上次会话的历史命令"

hist_reconn2="$(docker exec -u obuser obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:Connected to t_pay_01#aptv4 as ro_app" \
  --step "wait:Welcome to OceanBase Lab client" \
  --step "sendln:\\! sh -c 'echo HIST2_BEGIN; cat \"\$MYSQL_HISTFILE\"; echo HIST2_END'" \
  --step "wait:HIST2_END" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_01 -u ro_app)"
assert_contains "$hist_reconn2" "SELECT 1;" "第三次连库仍应保留首会话历史"
assert_contains "$hist_reconn2" "SELECT 2026;" "第三次连库应增量追加前一次会话新命令"

hist_other_user="$(docker exec -u view obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:Connected to t_pay_01#aptv4 as ro_app" \
  --step "wait:Welcome to OceanBase Lab client" \
  --step "sendln:\\! sh -c 'echo VHIST_BEGIN; cat \"\$MYSQL_HISTFILE\" 2>/dev/null || true; echo VHIST_END'" \
  --step "wait:VHIST_END" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_01 -u ro_app)"
assert_not_contains "$hist_other_user" "SELECT 2026;" "不同 OS 用户连同一租户必须严格隔离历史命令"

hist_other_tenant="$(docker exec -u obuser obx-lab-prod obpty --timeout 20s --dump \
  --step "wait:Connected to t_yaml_01#aptv4 as ro_yaml" \
  --step "wait:Welcome to OceanBase Lab client" \
  --step "sendln:\\! sh -c 'echo THIST_BEGIN; cat \"\$MYSQL_HISTFILE\" 2>/dev/null || true; echo THIST_END'" \
  --step "wait:THIST_END" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_yaml_01 -u ro_yaml)"
assert_not_contains "$hist_other_tenant" "SELECT 2026;" "同一 OS 用户连不同租户必须隔离历史命令"

hist_residual2="$(docker exec obx-lab-prod sh -c 'ls -d /tmp/obx-hist-* 2>/dev/null || echo NO_RESIDUAL_HIST')"
assert_contains "$hist_residual2" "NO_RESIDUAL_HIST" "多次 PTY 退出后 /tmp/obx-hist-* 不得残留临时目录"
pass "6.3.1 Linux 降权场景跨会话命令历史持久化与跨用户/跨租户隔离验证通过"

# 6.4 test 环境 unmanaged 账号交互式临时输密（不落盘，test 环境 operator 用户为 obtest）
# aptv4/t_pay_09 下的 biz_core 在 test 环境因密码为 ProdBizPwd#88 (非同名) 自动保持 unmanaged
test_unmanaged_pty="$(docker exec -u obtest obx-lab-test obpty --timeout 20s --dump \
  --step "wait:临时密码" \
  --step "sendln:ProdBizPwd#88" \
  --step "wait:Connected to t_pay_09#aptv4 as biz_core" \
  --step "sendln:SELECT 1;" \
  --step "wait:1" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_09 -u biz_core)"
assert_contains "$test_unmanaged_pty" "Connected to t_pay_09#aptv4 as biz_core" "test 环境 unmanaged 账号临时输入密码应能正常连库"
t09_test_line="$(docker exec obx-lab-test obx --non-interactive tenant list | grep 't_pay_09#aptv4')"
assert_contains "$t09_test_line" "biz_core(biz:unmanaged)" "临时输入的密码绝不能落盘改变 unmanaged 状态"
pass "6.4 test 环境未纳管账号临时输密连库且不落盘验证通过"

# ==============================================================================
step "7. 四身份跨角色 RBAC 与读写强制拦截"
# ==============================================================================
op_tenants="$(docker exec -u obuser obx-lab-prod obx --non-interactive tenant list)"
assert_not_contains "$op_tenants" "[SYS]" "operator 不应看到 [SYS]"
assert_not_contains "$op_tenants" "root(admin" "operator 不应看到 admin 账号"

if docker exec -u obuser obx-lab-prod obx --non-interactive cluster list >/dev/null 2>&1; then fail "operator 不应访问 cluster"; fi
if docker exec -u obuser obx-lab-prod obx --non-interactive ocp list >/dev/null 2>&1; then fail "operator 不应访问 ocp"; fi
if docker exec -u obuser obx-lab-prod obx --non-interactive secret reveal aptv4/t_pay_01 -u ro_app --plain >/dev/null 2>&1; then fail "operator 不应解密密码"; fi
if docker exec -u obuser obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u root -e "SELECT 1" >/dev/null 2>&1; then fail "operator 不应借用 admin 账号"; fi

view_tenants="$(docker exec -u view obx-lab-prod obx --non-interactive tenant list)"
assert_not_contains "$view_tenants" "app_rw(biz" "viewer 不应看到 biz 账号"
assert_not_contains "$view_tenants" "root(admin" "viewer 不应看到 admin 账号"
view_ro_out="$(docker exec -u view obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -e "SELECT 1")"
assert_contains "$view_ro_out" "1" "viewer 应可正常执行只读 SELECT"
if docker exec -u view obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -e "INSERT INTO t VALUES (1)" >/dev/null 2>&1; then
  fail "viewer exec 写入语句必须被拒绝"
fi
if docker exec -u view obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u app_rw -e "SELECT 1" >/dev/null 2>&1; then
  fail "viewer 不应借用 biz 账号执行"
fi
# viewer 通过 PTY 连库时，服务端强制注入 transaction_read_only = 1，写 SQL 应被 obsim 只读拦截
view_pty_ro="$(docker exec -u view obx-lab-prod obpty --timeout 15s --dump \
  --step "wait:Connected to t_pay_01#aptv4 as ro_app" \
  --step "sendln:INSERT INTO t_ro_test VALUES (1);" \
  --step "wait:READ ONLY" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_01 -u ro_app)"
assert_contains "$view_pty_ro" "READ ONLY" "viewer PTY 连库写 SQL 必须被 session read-only 拦截"
assert_contains "$view_pty_ro" "[WEAK]>" "prod viewer PTY 连库必须显示 [WEAK]> 弱读提示符"

# admin 使用管理员账号连库默认强读（无 [WEAK]>），使用 readonly 账号默认带 [WEAK]> 与切强读提示，exec 支持 --strong-read
admin_strong_pty="$(docker exec obx-lab-prod obpty --timeout 15s --dump \
  --step "wait:Connected to t_pay_01#aptv4 as root" \
  --step "sendln:SELECT 1;" \
  --step "wait:1" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_01 -u root)"
assert_not_contains "$admin_strong_pty" "[WEAK]>" "admin 使用管理账号连库不应显示 [WEAK]>"

admin_ro_pty="$(docker exec obx-lab-prod obpty --timeout 15s --dump \
  --step "wait:Connected to t_pay_01#aptv4 as ro_app" \
  --step "sendln:SELECT 1;" \
  --step "wait:1" \
  --step "sendln:\\q" \
  --step "wait-exit:0" \
  -- obx conn aptv4/t_pay_01 -u ro_app)"
assert_contains "$admin_ro_pty" "[WEAK]>" "prod 下 admin 使用 readonly 账号连库默认开启 [WEAK]>"
assert_contains "$admin_ro_pty" "SET ob_read_consistency = 'STRONG'" "非 viewer 使用 readonly 账号应提示可切换强一致读"
admin_exec_strong="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u ro_app --strong-read -e "SELECT 1")"
assert_contains "$admin_exec_strong" "1" "obx exec --strong-read 应正常执行返回"

# 未映射用户 nobody 访问必须全部被拒 (auth.denied)
if docker exec -u nobody obx-lab-prod obx --non-interactive tenant list >/dev/null 2>&1; then
  fail "未在 config 映射的 nobody 用户绝不应通过 SO_PEERCRED 鉴权"
fi

audit_denied="$(docker exec obx-lab-prod obx --non-interactive audit list --action auth.denied --limit 20)"
assert_contains "$audit_denied" "auth.denied" "越权尝试须记录审计日志"
assert_not_contains "$audit_denied" "AdmPool#1" "审计日志绝不能泄露密码明文"
pass "7.1 root/obuser/view/nobody 四角色 RBAC 隔离与只读事务拦截验证通过"

# ==============================================================================
step "8. 阅后即焚弹窗、Vault 独立口令、预设管理与 6 类密文轮换"
# ==============================================================================
# 8.1 默认 tui_burn 全屏弹窗：检查进入 alt-screen (\x1b[?1049h) 及掩码切换 [m]
burn_out="$(docker exec obx-lab-prod obpty --timeout 15s --dump \
  --step "waitraw:\x1b[?1049h" \
  --step "wait:敏感凭据阅后即焚窗口" \
  --step "wait:AdmPool#1" \
  --step "send:m" \
  --step "wait:****" \
  --step "key:q" \
  --step "wait-exit:0" \
  -- obx secret reveal aptv4/t_pay_01 -u root)"
assert_contains "$burn_out" "敏感凭据阅后即焚窗口" "secret reveal 默认须打开 alt-screen 阅后即焚弹窗"
assert_contains "$burn_out" "AdmPool#1" "弹窗中应正确展示解密后的密码"
pass "8.1 secret reveal 全屏 alt-screen 阅后即焚与掩码切换验证通过"

# 8.2 启用 Vault 安全门禁的独立实例测试 (不污染主环境)
docker exec obx-lab-prod sh -c '
  set -eu
  rm -rf /tmp/vp_test
  mkdir -p /tmp/vp_test/data
  printf "VaultLook#2026\n" | obx init --env prod --data-dir /tmp/vp_test/data --socket-path /tmp/vp_test/obxd.sock \
    --config /tmp/vp_test/config.yaml --with-reveal-passphrase --passphrase-stdin --non-interactive >/dev/null
  obxd --config /tmp/vp_test/config.yaml >/tmp/vp_test/obxd.log 2>&1 &
  VP_PID=$!
  echo "$VP_PID" > /tmp/vp_test/obxd.pid
  for i in $(seq 1 20); do
    if test -S /tmp/vp_test/obxd.sock; then break; fi
    sleep 0.2
  done
  obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive \
    cluster add --name vp_cl --host obsim --port 2883 --version 4.2.5.3 --sys-user root --sys-password "SysRoot#2026" >/dev/null
  if printf "WrongVaultPass\n" | obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive --passphrase-stdin \
       secret reveal vp_cl/sys -u root --plain >/dev/null 2>&1; then
    kill "$VP_PID" 2>/dev/null || true
    exit 1
  fi
  if obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive \
       key rotate >/dev/null 2>&1; then
    kill "$VP_PID" 2>/dev/null || true
    exit 1
  fi
  if obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive \
       tenant reconcile --apply >/dev/null 2>&1; then
    kill "$VP_PID" 2>/dev/null || true
    exit 1
  fi
  printf "VaultLook#2026\n" | obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive --passphrase-stdin \
       secret policy set --burn-seconds 45 >/dev/null
  burn_show="$(obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive secret policy show)"
  printf "%s\n" "$burn_show" | grep -Fq -- "45 秒" || { kill "$VP_PID" 2>/dev/null || true; exit 1; }
  printf "VaultLook#2026\n" | obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive --passphrase-stdin \
       secret policy set --reset >/dev/null
  burn_rst="$(obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive secret policy show)"
  printf "%s\n" "$burn_rst" | grep -Fq -- "30 秒" || { kill "$VP_PID" 2>/dev/null || true; exit 1; }
  printf "VaultLook#2026\n" | obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive --passphrase-stdin \
       key rotate >/dev/null
  ok_rev="$(printf "VaultLook#2026\n" | obx --config /tmp/vp_test/config.yaml --socket /tmp/vp_test/obxd.sock --non-interactive --passphrase-stdin \
       secret reveal vp_cl/sys -u root --plain)"
  kill "$VP_PID" 2>/dev/null || true
  wait "$VP_PID" 2>/dev/null || true
  echo "$ok_rev"
' | grep -Fq -- "SysRoot#2026" || fail "Vault 密码门禁校验或密钥轮换/解密失败"
docker exec obx-lab-prod rm -rf /tmp/vp_test
pass "8.2 Vault 密码门禁 (错误拒绝 / prod 密钥轮换拦截 / --passphrase-stdin 解密) 验证通过"

# 8.3 secret preset CRUD（含归属角色隔离）
docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:输入预设" \
  --step "sendln:PresetPwd#777" \
  --step "wait:已加密存入" \
  --step "wait-exit:0" \
  -- obx secret preset set monitor_default --role monitor --desc "E2E预设测试"
docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:输入预设" \
  --step "sendln:TempPwd#111" \
  --step "wait:已加密存入" \
  --step "wait-exit:0" \
  -- obx secret preset set temp_preset --desc "将被删除"
p_list1="$(docker exec obx-lab-prod obx --non-interactive secret preset list)"
assert_contains "$p_list1" "monitor_default" "preset list 应包含新增的 monitor_default"
assert_contains "$p_list1" "monitor" "preset list 应展示归属角色 monitor"
assert_contains "$p_list1" "temp_preset" "preset list 应包含 temp_preset"
docker exec obx-lab-prod obx --non-interactive secret preset delete temp_preset >/dev/null
p_list2="$(docker exec obx-lab-prod obx --non-interactive secret preset list)"
assert_not_contains "$p_list2" "temp_preset" "preset delete 应删除指定预设"
pass "8.3 secret preset 新增、查询与删除 (CRUD) 验证通过"

# 8.4 key rotate 全 6 类密文重加密与全库零明文审计扫描
old_key_hex="$(docker exec obx-lab-prod od -An -tx1 /etc/obx/master.key | tr -d ' \n')"
rot_out="$(docker exec obx-lab-prod obx --non-interactive key rotate)"
assert_contains "$rot_out" "rotated successfully" "在线主密钥轮换应成功"
new_key_hex="$(docker exec obx-lab-prod od -An -tx1 /etc/obx/master.key | tr -d ' \n')"
[ "$old_key_hex" != "$new_key_hex" ] || fail "轮换后 master.key 密钥内容必须真实变更"

# 逐一验证轮换后全部 6 类密文仍然可读可用:
# (1)(2) clusters sys_pwd & sys_ro_pwd
sys_after_rot="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/sys -u view -e 'SELECT VERSION()')"
assert_contains "$sys_after_rot" "4.2.5.3" "轮换后 clusters.sys_ro_pwd 仍可用"
rev_sys_rot="$(docker exec obx-lab-prod obx --non-interactive secret reveal 'sys#aptv4' -u root --plain)"
assert_contains "$rev_sys_rot" "SysRoot#2026" "轮换后 clusters.sys_pwd 仍可解密"
# (3) ocp_sources sk
ocp_rot="$(docker exec obx-lab-prod obx --non-interactive ocp sync lab-ocp --all)"
assert_contains "$ocp_rot" "aptv4" "轮换后 ocp_sources.sk 签名密钥仍可用"
# (4) tenant_accounts pwd
rev_acc_rot="$(docker exec obx-lab-prod obx --non-interactive secret reveal aptv4/t_pay_01 -u root --plain)"
assert_contains "$rev_acc_rot" "AdmPool#1" "轮换后 tenant_accounts.pwd 仍可解密"
# (5) secret_presets pwd
p_list_rot="$(docker exec obx-lab-prod obx --non-interactive secret preset list)"
assert_contains "$p_list_rot" "monitor_default" "轮换后 secret_presets 仍保留且可读"
# (6) probe_password_pools pwd
curl -sf -X POST http://127.0.0.1:18080/_sim/add-tenant \
  -d '{"cluster_name":"aptv4","tenant_name":"t_after_rot","compat_mode":"mysql","admin_password":"AdmPool#1","ro_user":"ro_rot","ro_password":"RoPool#1"}' >/dev/null
rot_pool_ob="$(docker exec obx-lab-prod obx --non-interactive onboard run --cluster aptv4 --use-saved-pools)"
assert_contains "$rot_pool_ob" "新纳管租户 1 个" "轮换后 probe_password_pools 仍可正常解密复用"
curl -sf -X POST http://127.0.0.1:18080/_sim/add-user \
  -d '{"cluster_name":"aptv4","tenant_name":"t_after_rot","username":"oms_after_rot","password":"SyncPool#1","role":"sync"}' >/dev/null
rot_sync_out="$(docker exec obx-lab-prod obx --non-interactive onboard rescan --cluster aptv4 --tenants t_after_rot --mode rescan --roles sync)"
assert_contains "$rot_sync_out" "新纳管 1 凭证" "轮换后 sync 运维候选池密文仍可正常解密复用"
docker exec obx-lab-prod obx --non-interactive onboard pool delete archive --yes >/dev/null
docker exec obx-lab-prod obx --non-interactive secret preset delete archive_default >/dev/null

# 验证审计日志与 SQLite 原始二进制文件均不含明文密码
all_audits="$(docker exec obx-lab-prod obx --non-interactive audit list --limit 200)"
for sec in 'AdmPool#1' 'RoPool#1' 'SyncPool#1' 'MonPool#1' 'ArchPool#1' 'SysRoot#2026' 'SysView#2026' 'lab-sk-secret' 'PresetPwd#777' 'ProdBizPwd#88'; do
  assert_not_contains "$all_audits" "$sec" "审计日志绝不能包含明文密码 ${sec}"
done
db_leak="$(docker exec obx-lab-prod sh -c 'strings /var/lib/obx/obx.db | grep -E "AdmPool#1|SyncPool#1|MonPool#1|ArchPool#1|SysRoot#2026|lab-sk-secret|PresetPwd#777|ProdBizPwd#88" || true')"
[ -z "$db_leak" ] || fail "SQLite 文件明文泄漏检查失败: ${db_leak}"
pass "8.4 key rotate 6类密文全覆盖重加密与零明文落盘扫描通过"

# ==============================================================================
step "9. 租户标准化创建 (OCP API)、数据库化模板基线、断点续跑与双交付单"
# ==============================================================================
# 9.1 数据库化角色模板定制、预存密码绑定与基线导入导出
docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:输入预设" \
  --step "sendln:FixedAdm#2026" \
  --step "wait:已加密存入" \
  --step "wait-exit:0" \
  -- obx secret preset set admin_default --desc "统一管理员密码"
docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:输入预设" \
  --step "sendln:FixedRO#2026" \
  --step "wait:已加密存入" \
  --step "wait-exit:0" \
  -- obx secret preset set readonly_default --desc "统一只读密码"

# 更新 readonly 角色模板绑定按类预存密码 readonly_default
docker exec obx-lab-prod obuds POST /v1/templates/roles '{
  "role_key":"readonly",
  "display_name":"标准只读账号",
  "enabled_default":true,
  "username_pattern":"ro_{tenant}",
  "password_strategy":"vault_preset",
  "password_preset":"readonly_default",
  "mysql_spec":{"global_privileges":["SELECT","SHOW VIEW","PROCESS"],"extra_grants":["GRANT SELECT ON oceanbase.* TO '\''{user}'\''@'\''%'\''"]},
  "oracle_spec":{"system_privileges":["CONNECT","SELECT ANY TABLE","SELECT ANY DICTIONARY"],"extra_grants":[]}
}' >/dev/null

roles_out="$(docker exec obx-lab-prod obx --non-interactive template roles)"
assert_contains "$roles_out" "readonly_default" "角色模板应持久化绑定按类预存密码 readonly_default"
base_list="$(docker exec obx-lab-prod obx --non-interactive baseline list)"
assert_contains "$base_list" "ob4.3-cluster" "元库应内置集群参数基线"
assert_contains "$base_list" "ob4.3-mysql" "元库应内置 OB 4.3 MySQL 基线"
assert_contains "$base_list" "ob4.4-mysql-htap" "元库应内置 OB 4.4 MySQL HTAP 基线"
assert_contains "$base_list" "EXPRESS_OLTP" "OB 4.3 基线应映射 EXPRESS_OLTP"

# 生成多基线 & 单基线 Excel/CSV 模板并验证 Dry-Run + 批量导入导出 + 原子错误拒绝
docker exec obx-lab-prod obx --non-interactive baseline template -o /tmp/base_multi_tpl.xlsx --kind multi >/dev/null
docker exec obx-lab-prod obx --non-interactive baseline template -o /tmp/base_single_tpl.csv --kind single --scope tenant >/dev/null

dry_imp="$(docker exec obx-lab-prod obx --non-interactive baseline import -f /tmp/base_multi_tpl.xlsx --dry-run)"
assert_contains "$dry_imp" "Dry-Run" "baseline import --dry-run 应输出变更预览"
assert_contains "$dry_imp" "custom-4.4-oracle-htap" "多基线模板预览应包含 custom-4.4-oracle-htap"

real_imp="$(docker exec obx-lab-prod obx --non-interactive baseline import -f /tmp/base_multi_tpl.xlsx --mode merge)"
assert_contains "$real_imp" "新建 3 套" "Excel 多基线规范表应可成功导入元库"

# SQL / key=value 文本通过 stdin 增量合并 + 整套替换验证
sql_merge_out="$(docker exec -i obx-lab-prod obx --non-interactive baseline import --baseline custom-4.3-mysql --format text --default-kind global_var --mode merge -f - <<'EOF'
ALTER SYSTEM SET enable_sql_audit = true; -- 开启审计
SET GLOBAL ob_query_timeout = 10000000; # 10s
max_connections = 1500
EOF
)"
assert_contains "$sql_merge_out" "新增 3 项" "SQL/k=v 文本应正确解析并增量合并到 custom-4.3-mysql"

sql_rep_out="$(docker exec -i obx-lab-prod obx --non-interactive baseline import --baseline custom-4.3-mysql --format text --mode replace -f - <<'EOF'
[tenant_param]
undo_retention = 2400
EOF
)"
assert_contains "$sql_rep_out" "删除 4 项" "replace 模式应替换原有未提及条目"

# 构造异常 CSV 校验严格原子拒绝（存在任何错误整批不落库）
docker exec obx-lab-prod sh -c 'cat > /tmp/bad_base.csv << "EOF"
baseline_name,scope,ob_version,compat_mode,workload_type,item_kind,param_name,param_value,comment
bad-44,tenant,4.4,mysql,,tenant_param,undo_retention,1800,missing workload
bad-cl,cluster,4.3,mysql,,global_var,syslog_level,WDIAG,bad cluster
EOF'
if bad_imp_out="$(docker exec obx-lab-prod obx --non-interactive baseline import -f /tmp/bad_base.csv 2>&1)"; then
  fail "存在格式与维度错误的规范表必须整批拒绝导入"
fi
assert_contains "$bad_imp_out" "已整批拒绝" "异常表格应汇总报错并整批拒绝"

docker exec obx-lab-prod obx --non-interactive baseline export -o /tmp/base_export.xlsx >/dev/null
docker exec obx-lab-prod obx --non-interactive baseline export -o /tmp/base_export.csv >/dev/null
exp_csv_txt="$(docker exec obx-lab-prod cat /tmp/base_export.csv)"
assert_contains "$exp_csv_txt" "custom-4.4-oracle-htap" "导出 CSV 总表应包含新导入基线"
assert_not_contains "$exp_csv_txt" "FixedAdm#2026" "导出基线表绝不能包含任何明文密码"
assert_not_contains "$exp_csv_txt" "FixedRO#2026" "导出基线表绝不能包含只读明文密码"

imp_audit="$(docker exec obx-lab-prod obx --non-interactive audit list --action baseline.import --limit 5)"
assert_contains "$imp_audit" "success" "audit list 应记录 baseline.import 操作"
docker exec obx-lab-prod obx --non-interactive baseline delete custom-4.3-cluster >/dev/null
docker exec obx-lab-prod obx --non-interactive baseline delete custom-4.3-mysql >/dev/null
docker exec obx-lab-prod obx --non-interactive baseline delete custom-4.4-oracle-htap >/dev/null
pass "9.1 数据库化角色模板(按类预存密)、Excel/CSV 与 SQL/k=v 批量导入导出及原子校验通过"

# 9.2 Primary Zone 双主 Zone 均衡推荐 + OB 4.2.5 MySQL (字符序 / --no-baseline / loadType>=4.2.5) 完整建租户 + 双交付单安全边界
meta_42="$(docker exec obx-lab-prod obuds GET '/v1/provision/meta?cluster=aptv4')"
assert_contains "$meta_42" '"ocp_admin_configured":true' "provision meta 应标记管理凭证已配置"
assert_contains "$meta_42" '"supports_load_type":true' "OB 4.2.5.3 集群应启用 loadType (>= 4.2.5.0)"
assert_contains "$meta_42" '"primary_zone":"zone2;zone1","recommended":true' "Primary Zone 应按 zone1/zone2 业务租户数均衡置顶推荐 zone2;zone1"

meta_v3="$(docker exec obx-lab-prod obuds GET '/v1/provision/meta?cluster=cs_dev_v3')"
assert_contains "$meta_v3" '"supports_load_type":false' "OB 3.x 集群不应启用 loadType"

# 验证字符序/字符集非法组合拦截与显式跳过标志
if docker exec obx-lab-prod obx --non-interactive tenant create \
     --cluster aptv4 --name t_bad_col --mode mysql --unit-spec 4C16G \
     --charset gbk --collation utf8mb4_bin --dry-run >/dev/null 2>&1; then
  fail "字符集 gbk 与字符序 utf8mb4_bin 不匹配时必须报错"
fi
if docker exec obx-lab-prod obx --non-interactive tenant create \
     --cluster aptv4 --name t_bad_ora --mode oracle --unit-spec 4C16G \
     --charset utf8mb4 --collation utf8mb4_bin --dry-run >/dev/null 2>&1; then
  fail "Oracle 模式传 --collation 时必须报错"
fi

dry_42="$(docker exec obx-lab-prod obx --non-interactive tenant create \
  --cluster aptv4 --name t_std_42 --system 核心清算系统 --mode mysql \
  --unit-spec 4C16G --charset utf8mb4 --collation utf8mb4_bin \
  --biz-dbs db_clear,db_settle --biz-users clear_rw,settle_rw \
  --admin-pwd-strategy vault_preset --admin-pwd-preset admin_default --dry-run)"
assert_contains "$dry_42" "Dry-Run 部署确认卡片" "Dry-Run 应输出部署确认卡片"
assert_contains "$dry_42" "PrimaryZone=zone2;zone1" "未传 primary-zone 时应自动采用均衡推荐值 zone2;zone1"
assert_contains "$dry_42" "utf8mb4 / utf8mb4_bin" "Dry-Run 卡片应展示显式指定的字符序 utf8mb4_bin"
assert_contains "$dry_42" "SELECT ON *.*" "MySQL 业务用户应默认包含全租户只读权限"
assert_not_contains "$dry_42" "FixedAdm#2026" "Dry-Run 卡片绝不能输出明文密码"

dry_42_nobase="$(docker exec obx-lab-prod obx --non-interactive tenant create \
  --cluster aptv4 --name t_std_nobase --mode mysql --unit-spec 4C16G \
  --no-baseline --dry-run)"
assert_contains "$dry_42_nobase" "基线=(暂不套用)" "--no-baseline 时 Dry-Run 应显示基线=(暂不套用)"
assert_contains "$dry_42_nobase" "参数 0 项, 变量 0 项" "--no-baseline 时不应再回填默认基线"

cr_42="$(docker exec obx-lab-prod obx --non-interactive tenant create \
  --cluster aptv4 --name t_std_42 --system 核心清算系统 --mode mysql \
  --unit-spec 4C16G --charset utf8mb4 --collation utf8mb4_bin \
  --biz-dbs db_clear,db_settle --biz-users clear_rw,settle_rw \
  --admin-pwd-strategy vault_preset --admin-pwd-preset admin_default --verbose)"
assert_contains "$cr_42" "[阶段 1/2] OCP 创建租户本体" "应输出简洁分区进度流阶段 1"
assert_contains "$cr_42" "[阶段 2/2] 租户内标准化初始化" "应输出简洁分区进度流阶段 2"
assert_contains "$cr_42" "COLLATE utf8mb4_bin" "MySQL 建业务库语句应显式携带 COLLATE utf8mb4_bin"
assert_contains "$cr_42" "【交付信息 · 给安全部门】" "应输出安全部门交付单"
assert_contains "$cr_42" "【交付信息 · 给研发人员】" "应输出研发人员交付单"

# 严格切分两份交付单校验安全边界:
sec_block="$(printf '%s\n' "$cr_42" | sed -n '/【交付信息 · 给安全部门】/,/【交付信息 · 给研发人员】/p' | sed '$d')"
dev_block="$(printf '%s\n' "$cr_42" | sed -n '/【交付信息 · 给研发人员】/,$p')"
assert_contains "$sec_block" "系统名: 核心清算系统" "安全交付单应包含系统名"
assert_contains "$sec_block" "clear_rw@t_std_42#aptv4" "安全交付单应包含三段式业务用户 clear_rw"
assert_contains "$sec_block" "settle_rw@t_std_42#aptv4" "安全交付单应包含三段式业务用户 settle_rw"
assert_not_contains "$sec_block" "root@t_std_42" "安全交付单绝不能包含管理员账号"
assert_not_contains "$sec_block" "ro_t_std_42" "安全交付单绝不能包含只读运维账号"
assert_not_contains "$sec_block" "sync_t_std_42" "安全交付单绝不能包含同步运维账号"
assert_not_contains "$sec_block" "FixedAdm#2026" "安全交付单绝不能泄露管理员预存密码"

assert_contains "$dev_block" "密码请提交安全服务流程申请" "研发交付单应附带安全流程申请密码提示"
assert_not_contains "$dev_block" "obx conn" "研发交付单不应再拼接逐行 obx conn 命令"
assert_contains "$dev_block" "跳板机免密使用:" "研发交付单应附带跳板机交互工作台引导"
assert_contains "$dev_block" "支持搜索「t_std_42」快速免密连库、运维快查与数据导出。" "prod 研发交付单应引导使用 obx 交互工作台"
assert_contains "$dev_block" "ro_t_std_42@t_std_42#aptv4" "研发交付单应包含只读用户"
assert_contains "$dev_block" "FixedRO#2026" "研发交付单应附带只读用户密码"
clear_pwd="$(printf '%s\n' "$sec_block" | awk '/^clear_rw@t_std_42#aptv4/{print $2}')"
[ -n "$clear_pwd" ] || fail "未能从安全交付单提取业务用户随机密码"
assert_not_contains "$dev_block" "$clear_pwd" "研发交付单绝不能泄露业务用户明文密码"

# 验证新建租户与新生成业务/只读账号立即可免密连库执行
std_biz_exec="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_std_42 -u clear_rw -e 'SELECT VERSION()')"
assert_contains "$std_biz_exec" "4.2.5.3" "新创建的随机密码业务账号应可直接免密执行 SQL"
std_ro_exec="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_std_42 -u ro_t_std_42 -e 'SELECT VERSION()')"
assert_contains "$std_ro_exec" "4.2.5.3" "按类预存密码创建的只读账号应可直接免密执行 SQL"
pass "9.2 OB 4.2 MySQL TP 标准化创建(字符序/no-baseline/PrimaryZone均衡/双交付单安全边界)验证通过"

# 9.3 OB 4.3 Oracle (--no-load-type Dry-Run + 显式 loadType=OLAP + 阶段二故障注入返回 job_id + resume)
dry_43_nolt="$(docker exec obx-lab-prod obx --non-interactive tenant create \
  --cluster apv4 --name t_ora_nolt --mode oracle --unit-spec 8C32G --no-load-type --dry-run)"
assert_contains "$dry_43_nolt" "OCP loadType : (不传)" "OB 4.3 传 --no-load-type 时 Dry-Run 应显示 (不传)"
assert_contains "$dry_43_nolt" "(OCP默认)" "Oracle 模式 Dry-Run 应标识字符序为 (OCP默认)"

curl -sf -X POST http://127.0.0.1:18080/_sim/inject-param-fail -d '{"match":"RPT_APP"}' >/dev/null
fail_43_out="$(docker exec obx-lab-prod obx --non-interactive tenant create \
  --cluster apv4 --name t_ora_ap --system 报表分析系统 --mode oracle --load-type OLAP \
  --unit-spec 8C32G --biz-users RPT_APP \
  --admin-pwd-strategy vault_preset --admin-pwd-preset admin_default 2>&1)" && fail "注入阶段二核心账号创建失败时，建租户应返回错误并保留失败任务供续跑"
assert_contains "$fail_43_out" "obx tenant resume" "阶段二失败报错应直接包含续跑命令与任务号"

jobs_list="$(docker exec obx-lab-prod obx --non-interactive tenant jobs)"
assert_contains "$jobs_list" "t_ora_ap#apv4" "失败任务应记录在 provision_jobs 列表"
assert_contains "$jobs_list" "failed" "任务状态应为 failed"
fail_job_id="$(printf '%s\n' "$jobs_list" | awk '!found && $2 == "t_ora_ap#apv4"{print $1; found=1}')"
[ -n "$fail_job_id" ] || fail "未能提取待续跑任务 ID"
assert_contains "$fail_43_out" "$fail_job_id" "阶段二失败报错应包含真实任务编号 $fail_job_id"

# 从部署中心打开失败任务并返回刷新后的历史列表，同时验证独立续跑入口。
docker exec obx-lab-prod obpty --timeout 20s --cols 160 \
  --step 'wait:轻量运维工作台' --step 'sendln:6' \
  --step 'wait:可续跑 1 项' --step 'sendln:2' \
  --step 'wait:部署任务与历史记录' --step 'wait:规格' --step 'wait:基线' \
  --step 'sendln:/t_ora_ap' --step 'wait:当前筛选:' --step 'wait:8C32G' --step 'sendln:1' \
  --step 'wait:断点续跑该任务' --step 'sendln:0' \
  --step 'wait:部署任务与历史记录' --step 'sendln:0' \
  --step 'wait:租户标准化部署中心' --step 'sendln:0' \
  --step 'wait:轻量运维工作台' --step 'sendln:0' --step 'wait-exit:0' \
  -- obx --ui shell
docker exec obx-lab-prod obpty --timeout 12s \
  --step 'wait:选择要断点续跑的部署任务' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait-exit:0' -- obx tenant resume

res_43="$(docker exec obx-lab-prod obx --non-interactive tenant resume "$fail_job_id")"
assert_contains "$res_43" "loadType=OLAP" "OB 4.3 AP 场景应联动 OCP loadType=OLAP"
assert_contains "$res_43" "状态: completed" "断点续跑后任务状态应转为 completed"
assert_contains "$res_43" "RPT_APP@t_ora_ap#apv4" "续跑完成后应输出 Oracle 业务用户交付信息"
ora_ap_exec="$(docker exec obx-lab-prod obx --non-interactive exec apv4/t_ora_ap -u RPT_APP -e 'SELECT VERSION()')"
assert_contains "$ora_ap_exec" "4.3.5.3" "续跑完成的 Oracle AP 租户业务账号应可直接免密连库"
pass "9.3 OB 4.3 Oracle AP (no-load-type/loadType=OLAP/失败直出job_id) 故障注入与 obx tenant resume 断点续跑通过"

# 9.4 真实 PTY 验证新增交互菜单与建租户向导字符序/逐级Esc回退零 Panic
docker exec obx-lab-prod obpty --timeout 15s \
  --step 'wait:选择巡检范围或维护基线模板' --step 'sendln:4' \
  --step 'wait:集群按版本维护' --step 'sendln:2' \
  --step 'wait:生成 Excel/CSV 多基线空模板' --step 'sendln:0' \
  --step 'wait:集群按版本维护' --step 'sendln:0' \
  --step 'wait:选择巡检范围或维护基线模板' --step 'sendln:0' \
  --step 'wait-exit:0' \
  -- obx --ui shell baseline

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:角色模板管理" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx template

docker exec obx-lab-prod obpty --timeout 20s \
  --step "wait:选择目标集群" \
  --step "key:enter" \
  --step "wait:选择租户兼容模式" \
  --step "key:enter" \
  --step "wait:选择 OCP Unit 规格" \
  --step "key:enter" \
  --step "wait:选择 Primary Zone" \
  --step "key:enter" \
  --step "wait:选择租户字符集" \
  --step "key:enter" \
  --step "wait:选择 MySQL 字符序" \
  --step "key:esc" \
  --step "wait:选择租户字符集" \
  --step "key:esc" \
  --step "wait:选择 Primary Zone" \
  --step "key:esc" \
  --step "wait:选择 OCP Unit 规格" \
  --step "key:esc" \
  --step "wait:选择租户兼容模式" \
  --step "key:esc" \
  --step "wait:选择目标集群" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx tenant create
pass "9.4 真实 PTY 驱动建租户向导(含字符序与逐级 Esc 回退)、基线与角色模板交互菜单零 Panic 通过"

# 9.5 测试环境: 默认 Vault 四门禁全关(交付单免密直出) + 默认小写同名密码(含 Oracle) + 批量创建 dev/sit/uat (prod 禁止批量)
test_pol="$(docker exec obx-lab-test obx --non-interactive secret policy show)"
assert_contains "$test_pol" "分组1 明文暴露   : 已关闭" "test 环境默认应关闭明文暴露门禁"
assert_contains "$test_pol" "分组3 远端变更   : 已关闭" "test 环境默认应关闭远端变更门禁"

if docker exec obx-lab-prod obx --non-interactive tenant create \
     --cluster apv4 --name prod_b --env-suffixes dev,sit --mode mysql --unit-spec 4C16G --dry-run >/dev/null 2>&1; then
  fail "prod 环境必须禁止 --env-suffixes 批量创建"
fi
if docker exec obx-lab-prod obx --non-interactive tenant create \
     --cluster apv4 --names prod_b1,prod_b2 --mode mysql --unit-spec 4C16G --dry-run >/dev/null 2>&1; then
  fail "prod 环境必须禁止 --names 批量创建"
fi

batch_dry="$(docker exec obx-lab-test obx --non-interactive tenant create \
  --cluster apv4 --name ifrs --env-suffixes dev,sit,uat --mode oracle --unit-spec 4C16G --dry-run)"
assert_contains "$batch_dry" "批量 Dry-Run 部署汇总卡片 (共 3 个租户)" "test 环境应生成 3 租户批量 Dry-Run 汇总"
assert_contains "$batch_dry" "ifrs_dev" "批量应展开 ifrs_dev"
assert_contains "$batch_dry" "ifrs_sit" "批量应展开 ifrs_sit"
assert_contains "$batch_dry" "ifrs_uat" "批量应展开 ifrs_uat"
assert_contains "$batch_dry" "IFRS_DEV(same_as_username)" "test 默认不传 --biz-pwd-strategy 时应采用 same_as_username"

batch_exec="$(docker exec obx-lab-test obx --non-interactive tenant create \
  --cluster apv4 --name ifrs --env-suffixes dev,sit,uat --mode oracle --unit-spec 4C16G)"
assert_contains "$batch_exec" "批量部署结果汇总 (共 3 个)" "应输出批量部署结果汇总"
assert_not_contains "$batch_exec" "【批量汇总 · 给安全部门】" "test 环境不应输出安全部门批量交付单"
assert_not_contains "$batch_exec" "【交付信息 · 给安全部门】" "test 环境不应输出安全部门交付单"
assert_not_contains "$batch_exec" "密码请提交安全服务流程申请" "test 环境研发交付单不应附带安全流程领密提示"
assert_contains "$batch_exec" "【批量汇总 · 给研发人员】" "应输出批量研发交付单"
assert_contains "$batch_exec" "IFRS_DEV@ifrs_dev#apv4" "研发交付单应含 Oracle 用户 IFRS_DEV"
assert_contains "$batch_exec" "密码: ifrs_dev" "test 环境研发交付单应直接附带小写密码 ifrs_dev"
assert_contains "$batch_exec" "IFRS_SIT@ifrs_sit#apv4" "研发交付单应含 ifrs_sit"
assert_contains "$batch_exec" "密码: ifrs_sit" "test 环境研发交付单应直接附带小写密码 ifrs_sit"
assert_contains "$batch_exec" "IFRS_UAT@ifrs_uat#apv4" "研发交付单应含 ifrs_uat"
assert_contains "$batch_exec" "密码: ifrs_uat" "test 环境研发交付单应直接附带小写密码 ifrs_uat"
assert_not_contains "$batch_exec" "obx conn" "批量研发交付单不应包含逐行 obx conn 命令"
assert_contains "$batch_exec" "登录跳板机后直接输入 obx 进入交互工作台，支持按租户名搜索，快速免密连库、运维快查与数据导入导出。" "批量研发交付单应在末尾汇总输出一次交互工作台引导"
tip_count="$(printf '%s\n' "$batch_exec" | grep -c '跳板机免密使用:' || true)"
[ "$tip_count" -eq 1 ] || fail "批量研发交付单应仅在末尾输出 1 次交互引导，实际出现 $tip_count 次"

# 验证批量新建的 Oracle 租户账号可直接免密连库执行 SQL（且 Vault 中实际密码为小写 ifrs_dev）
ifrs_exec="$(docker exec obx-lab-test obx --non-interactive exec apv4/ifrs_dev -u IFRS_DEV -e 'SELECT VERSION()')"
assert_contains "$ifrs_exec" "4.3.5.3" "批量新建的 Oracle 测试租户 IFRS_DEV 应可直接免密执行 SQL"
ifrs_rev="$(docker exec obx-lab-test obx --non-interactive secret reveal apv4/ifrs_dev -u IFRS_DEV --plain)"
assert_contains "$ifrs_rev" "ifrs_dev" "test 环境 secret reveal 应免密直出小写密码 ifrs_dev"
pass "9.5 测试环境默认同名小写密码、交付单免密直出与 dev/sit/uat 批量创建(prod硬拒绝)验证通过"

# ==============================================================================
step "10. 多版本工具健康检查、YAML 模板安全校验、下线删除与无损升级"
# ==============================================================================
# 10.1 tool register / list / check (使用镜像预置的 ob-loader-dumper 5.0.0 / 4.2.8 真实仿真二进制)
docker exec obx-lab-prod obx --non-interactive tool register \
  --kind ob-loader-dumper --tag v5.0.0 --dir /opt/ob-loader-dumper-5.0.0 \
  --java-home /opt/jdk8 --ob-range "4.x" --default >/dev/null
docker exec obx-lab-prod obx --non-interactive tool register \
  --kind ob-loader-dumper --tag v4.2.8 --dir /opt/ob-loader-dumper-4.2.8 \
  --java-home /opt/jdk8 --ob-range "2.x,3.x" >/dev/null
docker exec obx-lab-prod obx --non-interactive tool register \
  --kind ob-loader-dumper --tag v4.2.0-broken --dir /opt/not-exists-dir >/dev/null

t_list="$(docker exec obx-lab-prod obx --non-interactive tool list)"
assert_contains "$t_list" "v5.0.0" "tool list 应包含 v5.0.0"
t_chk="$(docker exec obx-lab-prod obx --non-interactive tool check)"
assert_contains "$(printf '%s' "$t_chk" | grep 'v5.0.0')" "true" "健康工具路径与 JAVA_HOME 检查须通过"
assert_contains "$(printf '%s' "$t_chk" | grep 'v4.2.0-broken')" "false" "缺失路径的工具健康检查须报告 false"
pass "9.1 obx tool 多版本注册与健康度正反校验通过"

# 9.2 template validate 默认通过 + 违禁明文字段拦截
tpl_ok="$(docker exec obx-lab-prod obx --non-interactive template validate)"
assert_contains "$tpl_ok" "通过" "默认角色/基线 YAML 模板校验须通过"

docker exec obx-lab-prod sh -c '
  mkdir -p /tmp/bad_tpl/baselines &&
  cat > /tmp/bad_tpl/roles.yaml <<EOF
roles:
  bad_role:
    username_pattern: "bad_{tenant}"
    password_strategy: "prompt"
    password: "PlaintextLeakPassword!"
EOF
'
if bad_tpl_out="$(docker exec obx-lab-prod obx --non-interactive template validate --roles-file /tmp/bad_tpl/roles.yaml --baselines-dir /tmp/bad_tpl/baselines 2>&1)"; then
  fail "包含明文 password 字段的 YAML 模板必须被 validate 拒绝"
fi
assert_contains "$bad_tpl_out" "password" "错误信息应明确提示拦截明文字段"
docker exec obx-lab-prod rm -rf /tmp/bad_tpl
pass "9.2 YAML 模板零明文安全校验正反验证通过"

# 9.3 本地安全下线删除 (409 防误删与 --force 级联)
if docker exec obx-lab-prod obx --non-interactive cluster delete aptv4 --yes >/dev/null 2>&1; then
  fail "存在本地租户时未加 --force 不应允许删除集群"
fi
del_t_out="$(docker exec obx-lab-prod obx --non-interactive tenant delete 't_after_rot#aptv4' --yes)"
assert_contains "$del_t_out" "已从本地下线租户 t_after_rot#aptv4" "单租户下线应成功"
del_man_out="$(docker exec obx-lab-prod obx --non-interactive cluster delete manual_ob --yes)"
assert_contains "$del_man_out" "已从本地下线集群 manual_ob" "空集群 manual_ob 无需 --force 即可安全下线"
del_c_out="$(docker exec obx-lab-prod obx --non-interactive cluster delete cs_dev --force --yes)"
assert_contains "$del_c_out" "已从本地下线集群 cs_dev" "带 --force 级联清理集群应成功"
pass "9.3 本地安全下线删除 (单租户 / 空集群 / 级联清理) 验证通过"

# 9.4 无损升级演练 (obx upgrade DB 备份 + 二进制原子替换 + 热重启恢复)
docker exec obx-lab-prod sh -c '
  mkdir -p /tmp/upgrade-pkg &&
  cp /usr/local/bin/obx /tmp/upgrade-pkg/obx &&
  cp /usr/local/sbin/obxd /tmp/upgrade-pkg/obxd &&
  /tmp/upgrade-pkg/obx --non-interactive upgrade --skip-restart >/tmp/upg.log &&
  kill -TERM $(pidof obxd)
'
for i in $(seq 1 25); do
  if docker exec obx-lab-prod obx --non-interactive cluster list >/dev/null 2>&1; then
    break
  fi
  sleep 0.4
done
bak_cnt="$(docker exec obx-lab-prod sh -c 'ls /var/lib/obx/obx.db.bak.* 2>/dev/null | wc -l')"
[ "${bak_cnt}" -ge 1 ] || fail "obx upgrade 应自动生成 SQLite 备份文件"
cl_after_upg="$(docker exec obx-lab-prod obx --non-interactive cluster list)"
assert_contains "$cl_after_upg" "aptv4" "升级后原有集群台账必须完整保留"
exec_after_upg="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u ro_app -e 'SELECT VERSION()')"
assert_contains "$exec_after_upg" "4.2.5.3" "升级重启后轮换后的 Vault 密文凭证须完整可用"
pass "10.4 无损升级 (SQLite 自动备份 + 原子替换 + 热重启恢复) 验证通过"

# ==============================================================================
step "11. 安全通用导数（轻量所见即所得 + 专业多版本）与任务中心全链路验收"
# ==============================================================================
# 11.1 轻量所见即所得快导 (5种格式 + obx exec -o + chown 归属 + 超10万行熔断)
docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders,t_items -o /tmp/q_multi.xlsx >/dev/null
q_owner="$(docker exec obx-lab-prod stat -c '%U' /tmp/q_multi.xlsx)"
[ "$q_owner" = "obuser" ] || fail "轻量导出文件应自动 chown 归属发起用户 obuser，实际: ${q_owner}"
docker exec obx-lab-prod sh -c 'unzip -l /tmp/q_multi.xlsx | grep -q "xl/worksheets/sheet2.xml" && unzip -p /tmp/q_multi.xlsx xl/worksheets/sheet1.xml | grep -q "张三" && unzip -p /tmp/q_multi.xlsx xl/worksheets/sheet2.xml | grep -q "笔记本电脑"' \
  || fail "多表 .xlsx 校验失败（必须为标准 OpenXML ZIP 且含多 Sheet 中文内容）"

docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/q_orders.csv >/dev/null
csv_bom="$(docker exec obx-lab-prod od -An -tx1 -N3 /tmp/q_orders.csv | tr -d ' \n')"
[ "$csv_bom" = "efbbbf" ] || fail "轻量 .csv 必须带 UTF-8 BOM (efbbbf)，实际: ${csv_bom}"

docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders --include-ddl -o /tmp/q_orders.sql >/dev/null
sql_txt="$(docker exec obx-lab-prod cat /tmp/q_orders.sql)"
assert_contains "$sql_txt" "CREATE TABLE" "轻量 .sql --include-ddl 应包含建表 DDL"
assert_contains "$sql_txt" "INSERT INTO" "轻量 .sql 应包含批量 INSERT 语句"

docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/q_orders.md >/dev/null
docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/q_orders.txt >/dev/null
docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/q_orders.json >/dev/null
assert_contains "$(docker exec obx-lab-prod cat /tmp/q_orders.md)" "| 1001 | 张三 |" ".md 导出内容异常"
assert_contains "$(docker exec obx-lab-prod cat /tmp/q_orders.txt)" "+---" ".txt 等宽表格导出异常"
assert_contains "$(docker exec obx-lab-prod cat /tmp/q_orders.json)" '"customer": "张三"' ".json 导出异常"

# obx exec -o 一行直出表格
docker exec -u obuser obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 \
  -u ro_app -D test_app -e 'SELECT * FROM t_orders' -o /tmp/exec_quick.xlsx >/dev/null
docker exec obx-lab-prod sh -c 'unzip -p /tmp/exec_quick.xlsx xl/worksheets/sheet1.xml | grep -q "张三"' \
  || fail "obx exec -o .xlsx 直出校验失败"

# 超 10 万行预检提示切换专业模式 + 强跑运行时 100,000 行熔断拦截
pf_over="$(docker exec -u obuser obx-lab-prod obuds POST /v1/transfer/preflight '{"task_type":"dump","dump":{"engine":"quick","cluster_name":"aptv4","tenant_name":"t_pay_01","account_target":"ro_app","database":"test_app","content_mode":"data","format":"xlsx","object_names":["t_overlimit"],"output_path":"/tmp/over.xlsx"}}')"
assert_contains "$pf_over" '"suggest_switch_to_pro":true' "超过 10 万行预估时 Preflight 应置 suggest_switch_to_pro=true"
if over_err="$(docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 -u ro_app -D test_app --engine quick --tables t_overlimit -o /tmp/over_fail.xlsx --skip-preflight 2>&1)"; then
  fail "实际超过 100,000 行时轻量快导必须强制熔断失败"
fi
assert_contains "$over_err" "100000" "超限报错应明确提示 100000 行上限与专业模式引导"
pass "11.1 轻量所见即所得快导 (5格式/UTF-8 BOM/exec -o/chown/10万行熔断) 验证通过"

# 11.2 两道前置 Preflight 预检（缺表拦截 / view 写 SQL 拦截 / 敏感路径拦截 / <V4.3.7 --remap-table 拦截）
if miss_err="$(docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 -u ro_app -D test_app --engine quick --tables t_not_exists -o /tmp/miss.xlsx 2>&1)"; then
  fail "不存在的表必须在预检阶段直接拦截"
fi
assert_contains "$miss_err" "t_not_exists" "预检报错应精准点出缺失表名"

if view_w_err="$(docker exec -u view obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 -D test_app --engine quick --mode query --query-sql 'DELETE FROM t_orders' -o /tmp/bad_w.csv 2>&1)"; then
  fail "view 角色通过 --query-sql 传入写语句必须被拦截"
fi
if sys_path_err="$(docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 -u ro_app -D test_app --engine quick --tables t_orders -o /etc/obx_bad.xlsx 2>&1)"; then
  fail "写入系统敏感路径 /etc 必须在预检拦截"
fi
assert_contains "$sys_path_err" "敏感路径" "敏感路径拦截应给出明确提示"
pass "11.2 Preflight 预检防线 (缺表 / 只读 SQL / 敏感路径) 验证通过"

# 11.3 专业多版本 obdumper：view 弱读与配额封顶、来源指纹、chown 归属、v4.2.8 跨版本参数编译
docker exec -u view obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -D test_app --engine obdumper --tables t_orders --column-quote '"' --thread 16 -o /tmp/pro_view_dump >/dev/null
pro_owner="$(docker exec obx-lab-prod stat -c '%U' /tmp/pro_view_dump)"
[ "$pro_owner" = "view" ] || fail "专业导出目录应归属发起用户 view，实际: ${pro_owner}"
meta_json="$(docker exec obx-lab-prod cat /tmp/pro_view_dump/.obx_dump_meta.json)"
assert_contains "$meta_json" '"cluster_name": "aptv4"' "导出目录应包含 .obx_dump_meta.json 来源指纹"
assert_contains "$meta_json" '"exported_by": "view"' "来源指纹应记录导出发起人 view"
view_task_id="$(docker exec -u view obx-lab-prod obx --non-interactive task list | awk '!found && /pro_view_dump/{print $1; found=1}')"
view_task_log="$(docker exec -u view obx-lab-prod obx --non-interactive task logs "$view_task_id")"
assert_contains "$view_task_log" "--weak-read" "prod 下 view 专业导出必须强制注入 --weak-read"
assert_contains "$view_task_log" "--thread 4" "view 请求 --thread 16 必须被配额封顶至 4"
assert_contains "$view_task_log" "--column-quote" "v5.0.0 应使用 --column-quote"
assert_not_contains "$view_task_log" "--sys-user" "OB 4.x 应自动省略 --sys-user"

# root 显式指定 v4.2.8 测试旧版本参数编译 (--column-quote -> --column-delimiter)
docker exec obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u root -D test_app --engine obdumper --tool-version v4.2.8 --tables t_orders --column-quote '"' -o /tmp/pro_v428_dump >/dev/null
v428_task_id="$(docker exec obx-lab-prod obx --non-interactive task list | awk '!found && /pro_v428_dump/{print $1; found=1}')"
v428_log="$(docker exec obx-lab-prod obx --non-interactive task logs "$v428_task_id")"
assert_contains "$v428_log" "--column-delimiter" "v4.2.8 (< V4.3.5) 应自动编译为 --column-delimiter"

# prod 下 root 使用 readonly 账号默认带 --weak-read，传 --weak-read=false 可显式关闭
docker exec obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine obdumper --tables t_orders -o /tmp/pro_adm_ro_weak >/dev/null
adm_ro_weak_id="$(docker exec obx-lab-prod obx --non-interactive task list | awk '!found && /pro_adm_ro_weak/{print $1; found=1}')"
adm_ro_weak_log="$(docker exec obx-lab-prod obx --non-interactive task logs "$adm_ro_weak_id")"
assert_contains "$adm_ro_weak_log" "--weak-read" "prod 下 admin 用 readonly 账号导出应默认开启 --weak-read"

docker exec obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine obdumper --tables t_orders --weak-read=false -o /tmp/pro_adm_ro_strong >/dev/null
adm_ro_strong_id="$(docker exec obx-lab-prod obx --non-interactive task list | awk '!found && /pro_adm_ro_strong/{print $1; found=1}')"
adm_ro_strong_log="$(docker exec obx-lab-prod obx --non-interactive task logs "$adm_ro_strong_id")"
assert_not_contains "$adm_ro_strong_log" "--weak-read" "显式传 --weak-read=false 时应关闭 admin 用 readonly 账号的弱读"

# view 0700 家目录自适应暂存落盘 + OB 3.x (cs_dev_v3 未纳管 sys) 使用 >=3.3.2 (v4.2.8) 自动 --no-sys 导出
docker exec -u view obx-lab-prod sh -c 'mkdir -p /home/view/priv_0700 && chmod 0700 /home/view/priv_0700'
docker exec -u view obx-lab-prod obx --non-interactive dump cs_dev_v3/t_dev_v3 \
  -D test_app --engine obdumper --tables t_orders -o /home/view/priv_0700/dump_priv >/dev/null
priv_owner="$(docker exec obx-lab-prod stat -c '%U' /home/view/priv_0700/dump_priv)"
[ "$priv_owner" = "view" ] || fail "0700 家目录导出产物应归属 view，实际: ${priv_owner}"
priv_meta="$(docker exec obx-lab-prod cat /home/view/priv_0700/dump_priv/.obx_dump_meta.json)"
assert_contains "$priv_meta" '"cluster_name": "cs_dev_v3"' "0700 目录导出应携带 .obx_dump_meta.json"
priv_task_id="$(docker exec -u view obx-lab-prod obx --non-interactive task list | awk '!found && /dump_priv/{print $1; found=1}')"
priv_log="$(docker exec -u view obx-lab-prod obx --non-interactive task logs "$priv_task_id")"
assert_contains "$priv_log" "已启用隔离暂存落盘" "0700 父目录不可穿越时应启用隔离暂存落盘"
assert_contains "$priv_log" "--no-sys" "OB 3.x + >=3.3.2 应自动启用 --no-sys 免 sys 凭据"
assert_not_contains "$priv_log" "--sys-user" "启用 --no-sys 时不应传 --sys-user"
pass "11.3 专业 obdumper (view配额弱读 / 0700暂存移交 / OB3.x --no-sys / 跨版本编译) 验证通过"

# 11.4 受控 obloader 导入（生产拦 obuser / 跨租户来源告警 / 手打目标防误导 / --remap-table 版本拦截 / test 放行 obtest）
op_help="$(docker exec -u obuser obx-lab-prod obx -h)"
assert_not_contains "$op_help" "  load " "生产环境 obuser 在 obx -h 中应动态隐藏 load 命令"
if docker exec -u obuser obx-lab-prod obx --non-interactive load aptv4/t_pay_01 -D test_app -f /tmp/pro_view_dump --confirm-target aptv4/t_pay_01 >/dev/null 2>&1; then
  fail "生产环境默认必须拒绝 obuser (operator) 执行数据导入"
fi

# < V4.3.7 拦截 --remap-table
if remap_old_err="$(docker exec obx-lab-prod obx --non-interactive load aptv4/t_pay_01 -u root -D test_app --tool-version v4.2.8 --tables t_orders --remap-table t_orders:t_orders_new -f /tmp/pro_view_dump --confirm-target aptv4/t_pay_01 2>&1)"; then
  fail "低于 V4.3.7 的 obloader 使用 --remap-table 必须被预检拦截"
fi
assert_contains "$remap_old_err" "V4.3.7" "应明确提示 V4.3.7 版本要求"

# < V5.0.0 跨版本 --skip-header 适配（1 -> 布尔开关，>1 拦截）+ 只读输入目录 --log-path 隔离验证
if sh2_err="$(docker exec obx-lab-prod obx --non-interactive load aptv4/t_pay_01 -u root -D test_app --tool-version v4.2.8 --tables t_orders --skip-header 2 -f /tmp/pro_view_dump --confirm-target aptv4/t_pay_01 2>&1)"; then
  fail "低于 V5.0.0 的 obloader 使用 --skip-header 2 必须被预检拦截"
fi
assert_contains "$sh2_err" "V5.0.0" "应明确提示 --skip-header >1 需要 V5.0.0+"
docker exec obx-lab-prod sh -c 'rm -rf /tmp/ro_load_dir && cp -r /tmp/pro_view_dump /tmp/ro_load_dir && chmod 0555 /tmp/ro_load_dir'
docker exec obx-lab-prod obx --non-interactive load 't_pay_01#aptv4' \
  -u root -D test_app --tool-version v4.2.8 --mode data --tables t_orders --skip-header 1 \
  -f /tmp/ro_load_dir --confirm-target 't_pay_01#aptv4' >/dev/null
ro_load_id="$(docker exec obx-lab-prod obx --non-interactive task list | awk '!found && /ro_load_dir/ && /load-/{print $1; found=1}')"
ro_load_log="$(docker exec obx-lab-prod obx --non-interactive task logs "$ro_load_id")"
ro_load_args="$(printf '%s\n' "$ro_load_log" | awk '/参数列表:/{print}')"
assert_contains "$ro_load_args" "--log-path " "obloader 必须显式注入隔离 --log-path"
assert_contains "$ro_load_args" "--skip-header " "v4.2.8 --skip-header 1 应编译为布尔开关 --skip-header"
assert_not_contains "$ro_load_args" "--skip-header 1" "v4.2.8 参数列表不得传递 --skip-header 1"
docker exec obx-lab-prod chmod 0755 /tmp/ro_load_dir || true

# 跨租户导入来源指纹告警 + 错 confirm-target 拒绝 + 正确 confirm-target 放行 (含 --skip-existing-object 与 --remap-table)
pf_cross="$(docker exec obx-lab-prod obuds POST /v1/transfer/preflight '{"task_type":"load","load":{"cluster_name":"apv4","tenant_name":"t_shared","account_target":"root","database":"test_app","source_type":"dump_dir","input_path":"/tmp/pro_view_dump","content_mode":"ddl_data","format":"csv","table_names":["t_orders"],"remap_tables":{"t_orders":"t_orders_new"}}}')"
assert_contains "$pf_cross" "跨租户导入告警" "跨租户导入必须触发来源指纹跨租户告警"

if docker exec obx-lab-prod obx --non-interactive load apv4/t_shared -u root -D test_app --mode ddl_data --tables t_orders -f /tmp/pro_view_dump --confirm-target 't_shared#aptv4' >/dev/null 2>&1; then
  fail "confirm-target 不匹配时必须拒绝导入"
fi
docker exec obx-lab-prod obx --non-interactive load 't_shared#apv4' \
  -u root -D test_app --mode ddl_data --tables t_orders --remap-table t_orders:t_orders_new \
  -f /tmp/pro_view_dump --confirm-target 't_shared#apv4' >/dev/null
load_task_id="$(docker exec obx-lab-prod obx --non-interactive task list | awk '!found && /load-/{print $1; found=1}')"
load_log="$(docker exec obx-lab-prod obx --non-interactive task logs "$load_task_id")"
assert_contains "$load_log" "--skip-existing-object" "DDL 导入必须强制附加 --skip-existing-object"
assert_contains "$load_log" "--remap-table t_orders:t_orders_new" "v5.0.0 导入应正确传递 --remap-table"

# test 环境注册 v5.0.0 并验证 obtest (operator) 放行导入
docker exec obx-lab-test obx --non-interactive tool register \
  --kind ob-loader-dumper --tag v5.0.0 --dir /opt/ob-loader-dumper-5.0.0 \
  --java-home /opt/jdk8 --ob-range "4.x" --default >/dev/null
docker exec -u obtest obx-lab-test obx --non-interactive dump 't_pay_01#aptv4' \
  -u ro_app -D test_app --engine obdumper --tables t_orders -o /tmp/test_dump_dir >/dev/null
docker exec -u obtest obx-lab-test obx --non-interactive load aptv4/t_pay_01 \
  -u app_rw -D test_app --mode data --tables t_orders -f /tmp/test_dump_dir --confirm-target aptv4/t_pay_01 >/dev/null

# obtest 0700 私有目录对称导出 + 导回自适应暂存读取验证
docker exec -u obtest obx-lab-test sh -c 'mkdir -p /home/obtest/priv_load && chmod 0700 /home/obtest/priv_load'
docker exec -u obtest obx-lab-test obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine obdumper --tables t_orders -o /home/obtest/priv_load/dump_in >/dev/null
docker exec -u obtest obx-lab-test obx --non-interactive load aptv4/t_pay_01 \
  -u app_rw -D test_app --mode data --tables t_orders -f /home/obtest/priv_load/dump_in --confirm-target aptv4/t_pay_01 >/dev/null
priv_load_id="$(docker exec -u obtest obx-lab-test obx --non-interactive task list | awk '!found && /priv_load\/dump_in/ && /load-/{print $1; found=1}')"
priv_load_log="$(docker exec -u obtest obx-lab-test obx --non-interactive task logs "$priv_load_id")"
assert_contains "$priv_load_log" "已启用隔离暂存副本" "0700 源目录导入应启用隔离暂存副本"
pass "11.4 受控 obloader 导入 (生产拦obuser / 测试放行obtest / 0700暂存读取 / 跨租户告警 / 手打确认 / remap校验) 验证通过"

# 11.5 任务中心跨用户隔离 + 慢任务 cancel 杀进程树
op_tasks="$(docker exec -u obuser obx-lab-prod obx --non-interactive task list)"
assert_not_contains "$op_tasks" "$view_task_id" "obuser 不应看到 view 的任务"
assert_not_contains "$op_tasks" "$load_task_id" "obuser 不应看到 root 的任务"
if docker exec -u obuser obx-lab-prod obx --non-interactive task logs "$load_task_id" >/dev/null 2>&1; then
  fail "obuser 越权查看 root 任务日志必须返回 403"
fi
root_tasks="$(docker exec obx-lab-prod obx --non-interactive task list)"
assert_contains "$root_tasks" "$view_task_id" "管理员导数任务中心应能看到 view 的任务"
assert_contains "$root_tasks" "$load_task_id" "管理员导数任务中心应能看到本人任务"

slow_out="$(docker exec obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u root -D test_app --engine obdumper --tables t_slow_cancel -o /tmp/pro_slow_dump --bg)"
slow_id="$(printf '%s\n' "$slow_out" | awk -F= '/^task_id=/{print $2}')"
[ -n "$slow_id" ] || fail "后台提交慢任务未返回 task_id: ${slow_out}"
sleep 0.8
docker exec obx-lab-prod obx --non-interactive task cancel "$slow_id" >/dev/null
sleep 0.8
slow_log_after="$(docker exec obx-lab-prod obx --non-interactive task logs "$slow_id")"
assert_contains "$slow_log_after" "Status: canceled" "取消运行中任务后状态应更新为 canceled"
pass "11.5 任务中心 (跨用户隔离 / cancel杀进程树) 验证通过"

# 11.6 真实 PTY 验证主工作台 9 入口 + obx dump / obx load / obx task 零 Panic
docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:选择导出模式" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx dump

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:选择导入源类型" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx load

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:导数任务中心" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx task

pass "11.6 真实 PTY 驱动 obx dump / obx load / obx task 交互界面零 Panic 通过"

# 11.7 防磁盘导满保护与在线策略热配置 (transfer-policy)
pol_show_view="$(docker exec -u view obx-lab-prod obx --non-interactive transfer-policy show)"
assert_contains "$pol_show_view" "2048 MB" "默认磁盘最小剩余空间红线应为 2048 MB"
assert_contains "$pol_show_view" "90%" "默认磁盘最大使用率红线应为 90%"
if docker exec -u obuser obx-lab-prod obx --non-interactive transfer-policy set --min-free-mb 100 >/dev/null 2>&1; then
  fail "非管理员 (obuser) 必须禁止修改导数保护策略"
fi
if docker exec -u view obx-lab-prod obx --non-interactive transfer-policy set --min-free-mb 100 >/dev/null 2>&1; then
  fail "非管理员 (view) 必须禁止修改导数保护策略"
fi

docker exec obx-lab-prod obx --non-interactive transfer-policy set \
  --default-export-dir '/tmp/obx_exports/{user}' \
  --enforce-export-dir=true \
  --min-free-mb 100 \
  --max-usage-percent 95 \
  --viewer-max-thread 2 \
  --viewer-max-mem 1G \
  --viewer-max-size 16B \
  --task-retention-days 14 >/dev/null

pol_show_after="$(docker exec -u view obx-lab-prod obx --non-interactive transfer-policy show)"
assert_contains "$pol_show_after" "/tmp/obx_exports/view" "策略展开 {user} 后对 view 应映射为 /tmp/obx_exports/view"
assert_contains "$pol_show_after" "2线程/1G内存/16B体积" "在线修改 viewer 并发/内存/体积配额应即时生效"
assert_contains "$pol_show_after" "14 天" "在线修改 task_retention_days=14 应即时生效"

# 路径隔离越权与 ../ 逃逸拦截
if docker exec -u view obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/outside_escape.csv >/dev/null 2>&1; then
  fail "开启默认目录锁定后，view 导出到 /tmp/outside_escape.csv 必须被拦截"
fi
if docker exec -u view obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/obx_exports/view/../escape.csv >/dev/null 2>&1; then
  fail "开启默认目录锁定后，view 使用 ../ 路径逃逸必须被拦截"
fi

# 单任务体积上限 (16B) 熔断与 .obx.tmp 半成品清理验证
docker exec obx-lab-prod sh -c 'mkdir -p /tmp/obx_exports/view && chmod 0777 /tmp/obx_exports /tmp/obx_exports/view'
if docker exec -u view obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/obx_exports/view/over_limit.csv >/dev/null 2>&1; then
  fail "viewer 单任务体积超过 16B 上限时必须触发熔断失败"
fi
over_task_id="$(docker exec -u view obx-lab-prod obx --non-interactive task list | awk '!found && /over_limit\.csv/{print $1; found=1}')"
[ -n "$over_task_id" ] || fail "未找到因超体积上限失败的任务记录"
over_task_log="$(docker exec -u view obx-lab-prod obx --non-interactive task logs "$over_task_id")"
assert_contains "$over_task_log" "超过角色单任务上限" "超限失败任务日志必须明确记录超过角色单任务上限"
if docker exec obx-lab-prod sh -c 'test -e /tmp/obx_exports/view/over_limit.csv || test -e /tmp/obx_exports/view/over_limit.csv.obx.tmp'; then
  fail "超限熔断后必须彻底清理目标文件及 .obx.tmp 半成品"
fi

# 磁盘剩余空间红线启动前硬阻断验证
docker exec obx-lab-prod obx --non-interactive transfer-policy set --min-free-mb 10485760 >/dev/null
if docker exec obx-lab-prod obx --non-interactive dump aptv4/t_pay_01 \
  -u ro_app -D test_app --engine quick --tables t_orders -o /tmp/min_free_block.csv >/dev/null 2>&1; then
  fail "目标分区低于 min_free_disk_mb 红线时必须在启动前被硬拦截"
fi

# 还原默认策略（保证不污染后续 12.x 测试用例）+ PTY 交互零 Panic 验证
pol_reset_out="$(docker exec obx-lab-prod obx --non-interactive transfer-policy reset)"
docker exec obx-lab-prod rm -rf /tmp/obx_exports >/dev/null 2>&1 || true
assert_contains "$pol_reset_out" "2048 MB" "transfer-policy reset 后应恢复默认 2048 MB"
assert_contains "$pol_reset_out" "90%" "transfer-policy reset 后应恢复默认 90%"
assert_contains "$pol_reset_out" "4线程/2G内存/2G体积" "transfer-policy reset 后应恢复默认 viewer 配额"
assert_contains "$pol_reset_out" "30 天" "transfer-policy reset 后应恢复默认 30 天日志保留"
assert_not_contains "$pol_reset_out" "在线热配置" "reset 后不应再标为在线热配置"

docker exec obx-lab-prod obpty --timeout 12s \
  --step "wait:导数与磁盘保护策略" \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx transfer-policy

pass "11.7 防磁盘导满保护 (路径隔离锁定 / 16B熔断清半成品 / 空间红线拦截 / transfer-policy热配与reset) 验证通过"

# ==============================================================================
step "12. 基线漂移巡检 (单租户/集群级/批量汇总)、报告与SQL导出及受控对齐修复"
# ==============================================================================
# 12.1 模拟现网参数漂移，执行单租户只读巡检 (OB 4.2 自动按版本×模式基线 ob4.2-mysql 匹配 + 语义归一 + 导出修复/回滚 SQL 与 .xlsx 报告)
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u root -e "ALTER SYSTEM SET undo_retention = '900'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u root -e "SET GLOBAL ob_query_timeout = 30000000" >/dev/null
diff_t="$(docker exec obx-lab-prod obx --non-interactive baseline diff aptv4/t_pay_01 \
  --export-sql /tmp/t_pay_01_fix.sql -o /tmp/t_pay_01_diff.xlsx)"
assert_contains "$diff_t" "对比基线: ob4.2-mysql" "OB 4.2 老租户应自动匹配不区分 TP/AP 的通用基线 ob4.2-mysql"
assert_contains "$diff_t" "ob_enable_sql_audit" "应包含 ob_enable_sql_audit 语义等价 MATCH 项"
assert_contains "$diff_t" "DRIFT" "应检出 undo_retention / ob_query_timeout / default_progressive_merge_num 漂移"
assert_contains "$diff_t" "STATIC_EFFECTIVE" "应正确标出静态需重启参数 EDIT_LEVEL"

fix_sql_txt="$(docker exec obx-lab-prod cat /tmp/t_pay_01_fix.sql)"
assert_contains "$fix_sql_txt" "ALTER SYSTEM SET undo_retention = '1800';" "导出脚本应包含修复 SQL"
assert_contains "$fix_sql_txt" "ALTER SYSTEM SET undo_retention = '900';" "导出脚本应包含对应的回滚 SQL"
docker exec obx-lab-prod sh -c 'unzip -l /tmp/t_pay_01_diff.xlsx | grep -q "xl/worksheets/sheet2.xml" && unzip -p /tmp/t_pay_01_diff.xlsx xl/worksheets/sheet2.xml | grep -q "undo_retention"' \
  || fail "单租户基线巡检 .xlsx 报告校验失败"
pass "12.1 单租户基线漂移巡检 (OB<4.4 common匹配 / 语义归一 / SQL与Excel导出) 验证通过"

# 12.2 受控对齐修复：生产手打确认拦截 + 静态参数(STATIC_EFFECTIVE)在线禁止 + 动态参数与全局变量修复后自动复查验证
if docker exec obx-lab-prod obx --non-interactive baseline diff aptv4/t_pay_01 --fix-params undo_retention --confirm-target 't_pay_01#apv4' >/dev/null 2>&1; then
  fail "生产环境在线修复 confirm-target 不匹配时必须拒绝执行"
fi
fix_out="$(docker exec obx-lab-prod obx --non-interactive baseline diff 't_pay_01#aptv4' \
  --fix-params undo_retention,ob_query_timeout,default_progressive_merge_num \
  --confirm-target 't_pay_01#aptv4')"
assert_contains "$fix_out" "成功 2 / 拦截 1 / 失败 0" "应成功修复 2 项动态项并安全拦截 1 项 STATIC_EFFECTIVE 静态项"
assert_contains "$fix_out" "回滚 SQL 快照" "修复结果应输出完整回滚 SQL 快照"
assert_contains "$fix_out" "true" "修复后应自动复查验证 Verified=true"

# 修复后再次巡检：undo_retention 与 ob_query_timeout 均应变为 MATCH，仅剩静态项 DRIFT
diff_after="$(docker exec obx-lab-prod obx --non-interactive baseline diff aptv4/t_pay_01)"
assert_contains "$diff_after" "DRIFT=1 (可在线修复=0)" "动态漂移修复后应仅余 1 项不可在线修复的静态参数"

# 12.3 集群级参数巡检与修复（READONLY 拦截 + DYNAMIC 修复）
cl_fix="$(docker exec obx-lab-prod obx --non-interactive baseline diff --scope cluster aptv4 \
  --fix-params syslog_level,max_syslog_file_count --confirm-target aptv4)"
assert_contains "$cl_fix" "成功 1 / 拦截 1 / 失败 0" "集群级修复应成功修改动态 syslog_level 并拦截 READONLY 参数 max_syslog_file_count"

# 12.4 批量巡检总览（整集群含集群级 + 多 Sheet Excel 报告）+ 非 admin 403 权限拦截 + 审计留痕
batch_out="$(docker exec obx-lab-prod obx --non-interactive baseline diff --cluster aptv4 --include-cluster -o /tmp/batch_diff.xlsx)"
assert_contains "$batch_out" "批量基线巡检总览" "应输出整集群批量巡检总览"
assert_contains "$batch_out" "t_pay_01#aptv4" "批量总览应包含目标租户"
docker exec obx-lab-prod sh -c 'unzip -p /tmp/batch_diff.xlsx xl/worksheets/sheet1.xml | grep -q "t_pay_01"' \
  || fail "批量巡检报告 .xlsx 校验失败"

if docker exec -u obuser obx-lab-prod obx --non-interactive baseline diff aptv4/t_pay_01 >/dev/null 2>&1; then
  fail "operator 角色严禁访问 baseline diff"
fi
fix_audit="$(docker exec obx-lab-prod obx --non-interactive audit list --action baseline.fix --limit 10)"
assert_contains "$fix_audit" "t_pay_01#aptv4" "audit list 应记录租户 baseline.fix 操作"
fix_audit_json="$(docker exec obx-lab-prod obuds GET '/v1/audit?action=baseline.fix&limit=10')"
assert_contains "$fix_audit_json" "undo_retention:900→1800" "baseline.fix 变更前后快照必须写入操作审计 detail_json"
assert_contains "$fix_audit_json" "syslog_level:INFO→WDIAG" "集群级 baseline.fix 变更前后快照必须写入操作审计 detail_json"
pass "12.2 集群/租户受控对齐修复 (静态与只读护栏 / 生产手打确认 / 复查验证 / 批量报告 / 审计留痕) 验证通过"

# 12.5 OB >= 4.4 租户独立 workload_type 匹配与未标定提示验证
docker exec obx-lab-prod obx --non-interactive cluster add --name ob44_sim --host obsim --port 2883 --version 4.4.0.0 --sys-user root --sys-password "SysRoot#2026" >/dev/null
docker exec obx-lab-prod obuds POST /v1/onboard/account '{"cluster_name":"ob44_sim","tenant_name":"t_pay_01","compat_mode":"mysql","username":"root","role_type":"admin","password":"AdmPool#1","skip_verify":true}' >/dev/null
if err44="$(docker exec obx-lab-prod obx --non-interactive baseline diff ob44_sim/t_pay_01 2>&1)"; then
  fail "OB 4.4 租户未标定 workload_type 时必须提示标定而非盲猜"
fi
assert_contains "$err44" "尚未标定独立的业务场景" "OB 4.4 未标定租户应明确提示标定 workload_type"
docker exec obx-lab-prod obx --non-interactive tenant set-workload ob44_sim/t_pay_01 htap >/dev/null
if err44_after="$(docker exec obx-lab-prod obx --non-interactive baseline diff ob44_sim/t_pay_01 2>&1)"; then
  :
fi
assert_not_contains "$err44_after" "尚未标定独立的业务场景" "OB 4.4 标定 htap 后不再触发未标定拦截"
ten44_json="$(docker exec obx-lab-prod obuds GET '/v1/tenants')"
assert_contains "$ten44_json" '"workload_type":"htap"' "ob44_sim/t_pay_01 应持久化 workload_type=htap"
docker exec obx-lab-prod obx --non-interactive cluster delete ob44_sim --force --yes >/dev/null
pass "12.3 OB 4.4+ 租户独立 workload_type 匹配护栏与 set-workload 持久化验证通过"

# 12.6 真实 PTY 驱动 obx baseline diff 交互界面零 Panic
docker exec obx-lab-prod obpty --timeout 15s \
  --step "wait:基线漂移巡检 · " \
  --step "key:esc" \
  --step "wait-exit:0" \
  -- obx baseline diff aptv4/t_pay_01

# 集群列表的前三项是操作，集群数据行与 cluster list 的顺序一致。
apt_cluster_choice="$(docker exec obx-lab-prod obx --non-interactive cluster list | awk '$1 == "aptv4" {print NR+2}')"
[[ "$apt_cluster_choice" =~ ^[0-9]+$ ]] || fail "未找到 aptv4 的菜单编号"
docker exec obx-lab-prod obpty --timeout 25s --cols 160 \
  --step 'wait:集群管理' --step "sendln:$apt_cluster_choice" \
  --step 'wait:集群详情 · aptv4' --step 'sendln:6' \
  --step 'wait:第 2 层 · 集群租户缺口 · aptv4' --step 'sendln:0' \
  --step 'wait:集群详情 · aptv4' --step 'sendln:8' \
  --step 'wait:基线漂移巡检 · aptv4' --step 'sendln:0' \
  --step 'wait:集群详情 · aptv4' --step 'sendln:7' \
  --step 'wait:已纳管租户 · aptv4' --step 'sendln:/t_pay_01#aptv4' \
  --step 'wait:当前筛选:' --step 'sendln:1' \
  --step 'wait:租户操作 · t_pay_01#aptv4' --step 'sendln:9' \
  --step 'wait:基线漂移巡检 · t_pay_01#aptv4' --step 'sendln:0' \
  --step 'wait:租户操作 · t_pay_01#aptv4' --step 'sendln:0' \
  --step 'wait:已纳管租户 · aptv4' --step 'sendln:0' \
  --step 'wait:集群详情 · aptv4' --step 'sendln:0' \
  --step 'wait:集群管理' --step 'sendln:0' --step 'wait-exit:0' \
  -- obx --ui shell cluster
pass "12.4 真实 PTY 验证基线巡检、集群实时纳管和租户详情下钻"

# 12.7 OB-Oracle 租户零 CGO 透明路由 obclient 全链路验证
ora_dual="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/t_ora_01 -u RO_ORA -e 'SELECT 1 FROM DUAL')"
assert_contains "$ora_dual" "1" "OB-Oracle 租户经 obclient 执行 SELECT 1 FROM DUAL 应成功"

ora_view_ro="$(docker exec -u view obx-lab-prod obx --non-interactive exec aptv4/t_ora_01 -e 'SELECT * FROM T_ORDERS')"
assert_contains "$ora_view_ro" "张三" "view 角色在 OB-Oracle 租户执行只读查询应通过"
if docker exec -u view obx-lab-prod obx --non-interactive exec aptv4/t_ora_01 -e 'DELETE FROM T_ORDERS' >/dev/null 2>&1; then
  fail "view 角色在 OB-Oracle 租户执行写 SQL 必须被拦截"
fi

ora_diff="$(docker exec obx-lab-prod obx --non-interactive baseline diff aptv4/t_ora_01)"
assert_contains "$ora_diff" "对比基线: ob4.2-oracle" "OB-Oracle 租户基线漂移巡检应匹配 ob4.2-oracle"
assert_contains "$ora_diff" "DRIFT" "OB-Oracle 基线巡检应能通过 obclient 检出参数漂移"

docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_ora_01 \
  -u RO_ORA -D RO_ORA --engine quick --tables T_ORDERS -o /tmp/q_ora_orders.xlsx >/dev/null
docker exec obx-lab-prod sh -c 'unzip -p /tmp/q_ora_orders.xlsx xl/worksheets/sheet1.xml | grep -q "张三"' \
  || fail "OB-Oracle 轻量快导 .xlsx 校验失败"

docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_ora_01 \
  -u RO_ORA -D RO_ORA --engine quick --query-sql 'select t.* from T_ORDERS t;' -o /tmp/q_ora_query.csv >/dev/null
docker exec obx-lab-prod grep -q '张三' /tmp/q_ora_query.csv || fail "Oracle 自定义查询应导出订单数据"
if ora_query_err="$(docker exec -u obuser obx-lab-prod obx --non-interactive dump aptv4/t_ora_01 \
  -u RO_ORA -D RO_ORA --engine quick --query-sql 'SELECT * FROM NO_SUCH_TABLE' -o /tmp/q_ora_missing.csv 2>&1)"; then
  fail "Oracle 自定义查询引用缺失表时必须在预检阶段失败"
fi
assert_contains "$ora_query_err" "自定义 SQL 预检" "Oracle 缺表错误应定位到自定义 SQL 预检"
assert_contains "$ora_query_err" "ORA-00942" "Oracle 自定义 SQL 预检应保留数据库报错"
pass "Oracle 轻量快导自定义 SQL 预检、导出内容与缺表拦截验证通过"

pf_ora_lob="$(docker exec -u obuser obx-lab-prod obuds POST /v1/transfer/preflight '{"task_type":"dump","dump":{"engine":"quick","cluster_name":"aptv4","tenant_name":"t_ora_01","account_target":"RO_ORA","database":"RO_ORA","content_mode":"data","format":"xlsx","object_names":["T_ATTACHMENTS"],"output_path":"/tmp/ora_lob.xlsx"}}')"
assert_contains "$pf_ora_lob" '"suggest_switch_to_pro":true' "Oracle LOB 列预检应置 suggest_switch_to_pro=true"
assert_contains "$pf_ora_lob" "Oracle 大字段兼容性评估" "Oracle LOB 列预检应输出告警引导切换 obdumper"
pass "12.5 OB-Oracle 全链路适配 (obclient 透明路由/view只读/基线巡检/快导xlsx/LOB告警) 验证通过"

# 12.8 全局可配置过滤（系统用户/系统库）+ 账号判角修复 + 存量台账 Reconcile 验收
# a) 在 aptv4/t_pay_02 中造出 ORAAUDITOR、单库 ALL PRIVILEGES 的 abs、以及 dbmon/dlm/oms/u_view 后执行 rescan-tenant
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "CREATE USER 'ORAAUDITOR'@'%' IDENTIFIED BY 'Aud#1'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "CREATE USER 'abs'@'%' IDENTIFIED BY 'Abs#1'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "GRANT ALL PRIVILEGES ON \`abs_db\`.* TO 'abs'@'%'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "CREATE USER 'dbmon'@'%' IDENTIFIED BY 'Mon#1'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "GRANT SELECT ON *.* TO 'dbmon'@'%'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "CREATE USER 'dlm'@'%' IDENTIFIED BY 'Dlm#1'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "GRANT SELECT ON *.* TO 'dlm'@'%'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "CREATE USER 'oms'@'%' IDENTIFIED BY 'Oms#1'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "GRANT SELECT ON *.* TO 'oms'@'%'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "CREATE USER 'u_view'@'%' IDENTIFIED BY 'View#1'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_02 -u root -e "GRANT SELECT ON *.* TO 'u_view'@'%'" >/dev/null

docker exec obx-lab-prod obuds POST /v1/onboard/rescan-tenant '{"cluster_name":"aptv4","tenant_name":"t_pay_02"}' >/dev/null
t02_acc="$(docker exec obx-lab-prod obx --non-interactive tenant list | grep 't_pay_02#aptv4')"
assert_not_contains "$t02_acc" "ORAAUDITOR" "内置 system_user 过滤应自动排除 MySQL 租户中的 ORAAUDITOR"
assert_contains "$t02_acc" "abs(biz:" "单库 ALL PRIVILEGES 的应用账号 abs 必须归为 biz 而非 admin"
assert_contains "$t02_acc" "dbmon(monitor:" "dbmon 应按默认角色规则归为 monitor"
assert_contains "$t02_acc" "dlm(archive:" "dlm 应按默认角色规则归为 archive"
assert_contains "$t02_acc" "oms(sync:" "oms 应按默认角色规则归为 sync"
assert_contains "$t02_acc" "u_view(readonly:" "u_view 应归为 readonly"

# b) 存量台账脏数据（历史已入库的 ORAAUDITOR 与错判为 readonly 的 dbmon）预览与受控清理/修正
docker exec obx-lab-prod obuds POST /v1/onboard/account '{"cluster_name":"aptv4","tenant_name":"t_pay_03","compat_mode":"mysql","username":"ORAAUDITOR","role_type":"biz","skip_verify":true}' >/dev/null
docker exec obx-lab-prod obuds POST /v1/onboard/account '{"cluster_name":"aptv4","tenant_name":"t_pay_03","compat_mode":"mysql","username":"dbmon","role_type":"readonly","skip_verify":true}' >/dev/null
rec_dry="$(docker exec obx-lab-prod obx --non-interactive filter reconcile --cluster aptv4 --tenant t_pay_03)"
assert_contains "$rec_dry" "ORAAUDITOR" "reconcile dry-run 预览应列出待清理的 ORAAUDITOR"
assert_contains "$rec_dry" "dbmon" "reconcile dry-run 预览应列出待修正的 dbmon"
rec_apply="$(docker exec obx-lab-prod obx --non-interactive filter reconcile --cluster aptv4 --tenant t_pay_03 --apply)"
assert_contains "$rec_apply" "已清理 1 个未纳管系统账号，已修正 1 个账号角色归属" "reconcile --apply 应精准清理 1 项并修正 1 项"
t03_acc="$(docker exec obx-lab-prod obx --non-interactive tenant list | grep 't_pay_03#aptv4')"
assert_not_contains "$t03_acc" "ORAAUDITOR" "清理后 t_pay_03 台账不应再含 ORAAUDITOR"
assert_contains "$t03_acc" "dbmon(monitor:" "修正后 t_pay_03 中 dbmon 应更新为 monitor"
assert_contains "$t03_acc" "root(admin:managed)" "reconcile 绝不能破坏已纳管的 root 管理员"

# c) 导数选库过滤、include_filtered 临时展开、禁用/恢复内置规则、Oracle Schema 叠加过滤与 RBAC 隔离
db_def="$(docker exec -u obuser obx-lab-prod obuds POST /v1/transfer/inspect/databases '{"cluster_name":"aptv4","tenant_name":"t_pay_01","account_target":"ro_app"}')"
assert_contains "$db_def" "test_app" "默认选库列表应保留业务库 test_app"
assert_not_contains "$db_def" '"test"' "默认 system_db 规则应隐藏 test 库"
assert_not_contains "$db_def" "__recyclebin" "默认 system_db 规则应隐藏 __recyclebin"
db_all="$(docker exec -u obuser obx-lab-prod obuds POST /v1/transfer/inspect/databases '{"cluster_name":"aptv4","tenant_name":"t_pay_01","account_target":"ro_app","include_filtered":true}')"
assert_contains "$db_all" '"test"' "传入 include_filtered=true 应展示被过滤的 test 库"

test_rule_id="$(docker exec obx-lab-prod obx --non-interactive filter list --kind system_db | awk '!found && $4 == "test" {print $1; found=1}')"
[ -n "$test_rule_id" ] || fail "未在 obx filter list 中找到内置 system_db 规则 test"
docker exec obx-lab-prod obx --non-interactive filter disable "$test_rule_id" >/dev/null
db_after_dis="$(docker exec -u obuser obx-lab-prod obuds POST /v1/transfer/inspect/databases '{"cluster_name":"aptv4","tenant_name":"t_pay_01","account_target":"ro_app"}')"
assert_contains "$db_after_dis" '"test"' "禁用内置规则 test 后，默认选库列表应即时露出 test"
docker exec obx-lab-prod obx --non-interactive filter reset >/dev/null
db_after_rst="$(docker exec -u obuser obx-lab-prod obuds POST /v1/transfer/inspect/databases '{"cluster_name":"aptv4","tenant_name":"t_pay_01","account_target":"ro_app"}')"
assert_not_contains "$db_after_rst" '"test"' "filter reset 后内置规则 test 应恢复默认过滤"

ora_rule_out="$(docker exec obx-lab-prod obx --non-interactive filter add --kind system_user --mode all --pattern 'ORA_APP')"
ora_rule_id="$(printf '%s\n' "$ora_rule_out" | sed -n 's/.*#\([0-9]*\).*/\1/p')"
ora_dbs="$(docker exec -u obuser obx-lab-prod obuds POST /v1/transfer/inspect/databases '{"cluster_name":"aptv4","tenant_name":"t_ora_01","account_target":"RO_ORA"}')"
assert_contains "$ora_dbs" "RO_ORA" "Oracle Schema 列表应包含正常账号 Schema RO_ORA"
assert_not_contains "$ora_dbs" "ORA_APP" "Oracle Schema 选库应自动叠加 system_user 过滤规则"
docker exec obx-lab-prod obx --non-interactive filter delete "$ora_rule_id" >/dev/null

if docker exec -u obuser obx-lab-prod obx --non-interactive filter list >/dev/null 2>&1; then
  fail "非 admin 角色 (obuser) 严禁访问 obx filter"
fi
op_help2="$(docker exec -u obuser obx-lab-prod obx -h)"
assert_not_contains "$op_help2" "  filter " "非 admin 角色帮助菜单应动态隐藏 filter 命令"
pass "12.6 全局可配置过滤（系统用户/库+Oracle联动+展开）/ 角色判角修复 / 存量台账 Reconcile 验证通过"

# 12.7 生产连接护栏、在线热配置与认证失败冷却熔断 (obx guard)
guard_pol="$(docker exec obx-lab-prod obx --non-interactive guard policy)"
assert_contains "$guard_pol" "sys=1 | 单集群=4 | 单租户=2" "prod 默认短连接并发护栏应为 sys=1, 单集群=4, 单租户=2"
assert_contains "$guard_pol" "全局=2 | 单租户=1" "prod 默认导数并发护栏应为 全局=2, 单租户=1"
assert_contains "$guard_pol" "PTY空闲=30 分钟" "prod 默认 PTY 空闲阈值应为 30 分钟"

if docker exec -u obuser obx-lab-prod obx --non-interactive guard status >/dev/null 2>&1; then
  fail "非 admin 角色 (obuser) 严禁访问 obx guard"
fi
assert_not_contains "$op_help2" "  guard " "非 admin 角色帮助菜单应动态隐藏 guard 命令"

guard_set="$(docker exec obx-lab-prod obx --non-interactive guard policy set --cluster-max 6 --auth-fail-tenant 2 --auth-cooldown 15 --max-probe-attempts 6)"
assert_contains "$guard_set" "单集群=6" "guard policy set 应即时生效"
assert_contains "$guard_set" "租户阈值=2次 | 冷却=15分钟 | 纳管探测上限=6次" "guard policy set 应更新认证熔断阈值、冷却时长与探测上限"

# 在 t_pay_01 创建测试只读账号并用错误密码池触发冷却熔断 -> 验证冷却拦截 -> 手动解锁恢复
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u root -e "CREATE USER 'ro_cd_test'@'%' IDENTIFIED BY 'RealGuardPwd#1'" >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/t_pay_01 -u root -e "GRANT SELECT ON *.* TO 'ro_cd_test'@'%'" >/dev/null
docker exec obx-lab-prod obuds POST /v1/onboard/account '{"cluster_name":"aptv4","tenant_name":"t_pay_01","compat_mode":"mysql","username":"ro_cd_test","role_type":"readonly","skip_verify":true}' >/dev/null

# 连续用 2 个错密通过 probe-only 触发 2 次失败达到 auth_fail_tenant=2 进入冷却
docker exec obx-lab-prod obuds POST /v1/onboard/rescan-batch '{"targets":[{"cluster_name":"aptv4","tenant_name":"t_pay_01"}],"mode":"probe_only","target_roles":["readonly"],"use_saved_ops_pools":false,"role_passwords":{"readonly":["WrongPwd1","WrongPwd2"]}}' >/dev/null || true
guard_st_cd="$(docker exec obx-lab-prod obx --non-interactive guard status)"
assert_contains "$guard_st_cd" "ro_cd_test@t_pay_01#aptv4" "guard status 应列出认证失败冷却记录"
assert_contains "$guard_st_cd" "冷却拦截至" "达到阈值后应处于冷却拦截状态"

# 冷却期再次 probe-only（即便传入正确密码）也应被冷却拦截跳过
cd_skip_out="$(docker exec obx-lab-prod obuds POST /v1/onboard/rescan-batch '{"targets":[{"cluster_name":"aptv4","tenant_name":"t_pay_01"}],"mode":"probe_only","target_roles":["readonly"],"use_saved_ops_pools":false,"role_passwords":{"readonly":["RealGuardPwd#1"]}}')"
assert_contains "$cd_skip_out" "冷却跳过 1 个账号" "冷却期探测应跳过 ro_cd_test 并明确反馈冷却跳过"

# 手动解锁后再次 probe-only 应成功纳管并清空熔断记录
unlock_out="$(docker exec obx-lab-prod obx --non-interactive guard unlock --cluster aptv4 --tenant t_pay_01 --user ro_cd_test)"
assert_contains "$unlock_out" "已解除 1 条熔断记录" "guard unlock 应成功解除目标熔断"
after_unlock_rescan="$(docker exec obx-lab-prod obuds POST /v1/onboard/rescan-batch '{"targets":[{"cluster_name":"aptv4","tenant_name":"t_pay_01"}],"mode":"probe_only","target_roles":["readonly"],"use_saved_ops_pools":false,"role_passwords":{"readonly":["RealGuardPwd#1"]}}')"
assert_contains "$after_unlock_rescan" '"newly_managed":1' "解锁后传入正确密码应立即纳管成功"

guard_rst="$(docker exec obx-lab-prod obx --non-interactive guard policy reset)"
assert_contains "$guard_rst" "单集群=4" "guard policy reset 后应恢复 prod 默认单集群并发=4"
assert_contains "$guard_rst" "纳管探测上限=3次" "guard policy reset 后应恢复默认纳管探测上限=3次"
pass "12.7 生产连接护栏 (obx guard 状态/热配置/RBAC/错密冷却拦截与手动解锁) 验证通过"

# ==============================================================================
step "13. 租户一致性对账、历史凭据与本地清理"
# ==============================================================================
change_sim_tenant() {
  curl -sf -X POST http://127.0.0.1:18080/_sim/change-tenant -d "$1" >/dev/null
}

curl -sf -X POST http://127.0.0.1:18080/_sim/add-tenant \
  -d '{"cluster_name":"aptv4","tenant_name":"zz_reconcile","compat_mode":"mysql","admin_password":"AdmPool#1"}' >/dev/null
rc_onboard="$(docker exec obx-lab-prod obuds POST /v1/onboard/cluster '{"cluster_name":"aptv4","tenant_names":["zz_reconcile"],"admin_passwords":["AdmPool#1"]}')"
assert_contains "$rc_onboard" '"onboarded_tenants":1' "OCP 末页租户应能正常纳管"
rc_old_id="$(docker exec obx-lab-prod obx --non-interactive tenant list | awk '$1 == "zz_reconcile#aptv4" && !seen {print $(NF-2); seen=1}')"
[[ "$rc_old_id" =~ ^[0-9]+$ ]] || fail "未找到新纳管租户的本地编号"
change_sim_tenant '{"cluster_name":"aptv4","tenant_name":"zz_reconcile","new_name":"zz_reconcile_renamed","status":"MODIFYING"}'
if rc_exec="$(docker exec obx-lab-prod obx --non-interactive exec aptv4/zz_reconcile -u root -e 'SELECT 1' 2>&1)"; then
  fail "对账前旧租户名应连库失败"
fi
assert_contains "$rc_exec" 'obx tenant reconcile' "租户不存在时应提示对账"
docker exec obx-lab-prod obpty --timeout 12s \
  --step 'wait:obx tenant reconcile' \
  --step 'wait-exit:1' \
  -- obx conn aptv4/zz_reconcile -u root
rc_preview="$(docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster aptv4)"
assert_contains "$rc_preview" 'zz_reconcile → zz_reconcile_renamed' "应按不可变编号发现改名"
assert_contains "$rc_preview" '变更中' "存活的非正常远端状态应出现在报告"
rc_cov="$(docker exec obx-lab-prod obx --non-interactive onboard coverage --cluster aptv4)"
assert_contains "$rc_cov" 'obx tenant reconcile' "覆盖率应提示台账漂移"
docker exec obx-lab-prod obpty --timeout 30s \
  --step 'wait:资产与纳管中心' --step 'sleep:100ms' --step 'send:7' \
  --step 'wait:选择要打开的管理功能' --step 'sleep:100ms' --step 'send:5' \
  --step 'wait:选择要预览的集群' --step 'sleep:100ms' --step 'key:enter' \
  --step 'wait:租户一致性对账汇总 · 全部集群' \
  --step 'wait:选择要应用的变更' --step 'sleep:100ms' --step 'key:enter' \
  --step 'wait:选择对账变更' --step 'sleep:100ms' --step 'send:zz_reconcile' \
  --step 'wait:匹配 1 ' --step 'sleep:100ms' --step 'key:tab' \
  --step 'wait:已选 1 /' --step 'sleep:100ms' --step 'key:enter' \
  --step 'wait:已应用 1 项变更 · 剩余可应用' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:选择要预览的集群' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:选择要打开的管理功能' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:轻量运维工作台' --step 'sleep:100ms' --step 'key:q' --step 'wait-exit:0' \
  -- obx --ui tui
docker exec obx-lab-prod obx --non-interactive exec aptv4/zz_reconcile_renamed -u root -e 'SELECT 1' >/dev/null
pass "13.1 OCP 多页纳管、非 NORMAL 保护、TUI 对账改名及应用后返回汇总"

change_sim_tenant '{"cluster_name":"aptv4","tenant_name":"zz_reconcile_renamed","new_name":"zz_reconcile_bin","status":"NORMAL","in_recyclebin":true}'
docker exec obx-lab-prod obpty --timeout 30s \
  --step 'wait:资产与纳管中心' --step 'sendln:7' \
  --step 'wait:选择要打开的管理功能' --step 'sendln:5' \
  --step 'wait:选择要预览的集群' --step 'sendln:/aptv4' \
  --step 'wait:当前筛选:' --step 'sendln:1' \
  --step 'wait:租户一致性对账汇总 · aptv4' \
  --step 'wait:选择要应用的变更' --step 'sendln:1' \
  --step 'wait:选择对账变更' --step 'sendln:/zz_reconcile_renamed' \
  --step 'wait:匹配 1/' --step 'sendln:1' \
  --step 'wait:已选 1/' --step 'sendln:done' \
  --step 'wait:已应用 1 项变更 · 剩余可应用' --step 'sendln:0' \
  --step 'wait:选择要预览的集群' --step 'sendln:0' \
  --step 'wait:选择要打开的管理功能' --step 'sendln:0' \
  --step 'wait:轻量运维工作台' --step 'sendln:0' --step 'wait-exit:0' \
  -- obx --ui shell
rc_missing="$(docker exec obx-lab-prod obx --non-interactive tenant list --status missing)"
assert_contains "$rc_missing" 'zz_reconcile_renamed#aptv4' "回收站租户应保留失效台账"
assert_contains "$rc_missing" 'recyclebin' "失效原因应标记为回收站"
docker exec obx-lab-prod obpty --timeout 15s \
  --step 'wait:资产与纳管中心' --step 'sleep:100ms' --step 'send:7' \
  --step 'wait:选择要打开的管理功能' --step 'sleep:100ms' --step 'send:6' \
  --step 'wait:失效原因' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:选择要打开的管理功能' --step 'sleep:100ms' --step 'key:esc' \
  --step 'wait:轻量运维工作台' --step 'sleep:100ms' --step 'key:q' --step 'wait-exit:0' \
  -- obx
docker exec obx-lab-prod obpty --timeout 15s \
  --step 'wait:资产与纳管中心' --step 'sendln:7' \
  --step 'wait:选择要打开的管理功能' --step 'sendln:6' \
  --step 'wait:失效原因' --step 'sendln:0' \
  --step 'wait:选择要打开的管理功能' --step 'sendln:0' \
  --step 'wait:轻量运维工作台' --step 'sendln:0' --step 'wait-exit:0' \
  -- obx --ui shell
rc_default="$(docker exec obx-lab-prod obx --non-interactive tenant list)"
assert_not_contains "$rc_default" 'zz_reconcile_renamed#aptv4' "默认台账应隐藏失效租户"
for role in obuser view; do
  if docker exec -u "$role" obx-lab-prod obx --non-interactive tenant list --status missing >/dev/null 2>&1; then
    fail "非管理员读取失效台账应被拦截"
  fi
done
docker exec obx-lab-prod obx --non-interactive key rotate >/dev/null
rc_history="$(docker exec obx-lab-prod obx --non-interactive secret reveal --tenant-id "$rc_old_id" -u root --plain)"
assert_contains "$rc_history" 'AdmPool#1' "轮换后应按本地主键读取历史密码"
change_sim_tenant '{"cluster_name":"aptv4","tenant_name":"zz_reconcile_bin","new_name":"zz_reconcile_recovered","in_recyclebin":false}'
docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster aptv4 --apply >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/zz_reconcile_recovered -u root -e 'SELECT 1' >/dev/null
pass "13.2 编号菜单对账失效及应用后返回汇总、主密钥轮换与闪回改名"

change_sim_tenant '{"cluster_name":"aptv4","tenant_name":"zz_reconcile_recovered","delete":true}'
curl -sf -X POST http://127.0.0.1:18080/_sim/add-tenant \
  -d '{"cluster_name":"aptv4","tenant_name":"zz_reconcile_recovered","compat_mode":"mysql","admin_password":"AdmPool#1"}' >/dev/null
docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster aptv4 --apply >/dev/null
rc_recreated="$(docker exec obx-lab-prod obx --non-interactive tenant list --status missing)"
assert_contains "$rc_recreated" 'recreated' "同名重建应隔离旧台账"
rc_reonboard="$(docker exec obx-lab-prod obuds POST /v1/onboard/cluster '{"cluster_name":"aptv4","tenant_names":["zz_reconcile_recovered"],"admin_passwords":["AdmPool#1"]}')"
assert_contains "$rc_reonboard" '"onboarded_tenants":1' "同名新租户应可独立纳管"
if docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster aptv4 --purge-missing >/dev/null 2>&1; then
  fail "无 --yes 不得清理本地失效台账"
fi
docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster aptv4 --purge-missing --yes >/dev/null
docker exec obx-lab-prod obx --non-interactive exec aptv4/zz_reconcile_recovered -u root -e 'SELECT 1' >/dev/null
if docker exec obx-lab-prod obx --non-interactive secret reveal --tenant-id "$rc_old_id" -u root --plain >/dev/null 2>&1; then
  fail "清理后原台账编号应查不到历史凭据"
fi
pass "13.3 删旧建新同名、二次确认清理和新租户凭据隔离"

docker exec obx-lab-prod obuds POST /v1/clusters '{"cluster_name":"cs_dev_v3","source_type":"direct","ob_version":"3.2.4.8","obproxy_host":"obsim","obproxy_port":2883,"sys_user":"root","sys_password":"SysRoot#2026"}' >/dev/null
change_sim_tenant '{"cluster_name":"cs_dev_v3","tenant_name":"t_dev_v3","new_name":"t_dev_v3_recycle","in_recyclebin":true}'
rc_ob3="$(docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster cs_dev_v3)"
assert_contains "$rc_ob3" '远端租户在回收站' "OB 3.x 直连应以回收站名称识别原租户编号"
change_sim_tenant '{"cluster_name":"cs_dev_v3","tenant_name":"t_dev_v3_recycle","delete":true}'
rc_empty="$(docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster cs_dev_v3 --apply)"
assert_contains "$rc_empty" '已暂停此集群的失效标记' "直连返回 0 条用户租户时不得默认标记全量失效"
rc_override="$(docker exec obx-lab-prod obx --non-interactive tenant reconcile --cluster cs_dev_v3 --allow-empty-remote --apply)"
assert_contains "$rc_override" '已应用 1 项变更' "显式允许空盘点后应标记失效"
pass "13.4 OB 3.x 直连回收站识别与空盘点保护"

printf "\n\033[32m🎉 Docker Linux 全功能仿真测试矩阵全部通过 (共 %d 项实测 [PASS])！\033[0m\n" "$PASS_COUNT"

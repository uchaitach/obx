package store

const schemaDDL = `
CREATE TABLE IF NOT EXISTS meta_kv (
    k           TEXT PRIMARY KEY,
    v           TEXT NOT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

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

CREATE TABLE IF NOT EXISTS clusters (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_name        TEXT NOT NULL UNIQUE,
    source_type         TEXT NOT NULL CHECK (source_type IN ('ocp', 'direct')),
    ocp_source_id       INTEGER REFERENCES ocp_sources(id) ON DELETE SET NULL,
    ocp_cluster_id      INTEGER,
    ob_version          TEXT NOT NULL,
    obproxy_host        TEXT NOT NULL,
    obproxy_port        INTEGER NOT NULL DEFAULT 2883,
    sys_user            TEXT NOT NULL DEFAULT 'root',
    sys_pwd_ciphertext  BLOB,
    sys_pwd_nonce       BLOB,
    sys_ro_user         TEXT NOT NULL DEFAULT '',
    sys_ro_pwd_ciphertext BLOB,
    sys_ro_pwd_nonce    BLOB,
    bound_tool_version  TEXT NOT NULL DEFAULT '',
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS tenants ` + tenantsTableColumns + `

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

CREATE TABLE IF NOT EXISTS tool_versions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_kind           TEXT NOT NULL CHECK (tool_kind IN ('ob-loader-dumper', 'obclient')),
    version_tag         TEXT NOT NULL,
    install_dir         TEXT NOT NULL,
    java_home           TEXT NOT NULL DEFAULT '',
    gc_opts             TEXT NOT NULL DEFAULT '',
    ob_version_range    TEXT NOT NULL DEFAULT '*',
    is_default          INTEGER NOT NULL DEFAULT 0,
    enabled             INTEGER NOT NULL DEFAULT 1,
    UNIQUE(tool_kind, version_tag)
);

CREATE TABLE IF NOT EXISTS usage_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    os_uid      INTEGER NOT NULL,
    tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    use_count   INTEGER NOT NULL DEFAULT 1,
    last_used   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(os_uid, tenant_id)
);

CREATE TABLE IF NOT EXISTS transfer_tasks (
    id              TEXT PRIMARY KEY,
    task_type       TEXT NOT NULL CHECK (task_type IN ('dump', 'load')),
    os_uid          INTEGER NOT NULL,
    os_user         TEXT NOT NULL,
    tenant_id       INTEGER NOT NULL REFERENCES tenants(id),
    account_id      INTEGER REFERENCES tenant_accounts(id),
    tool_version    TEXT NOT NULL,
    params_summary  TEXT NOT NULL,
    output_or_input TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed', 'canceled')),
    log_path        TEXT NOT NULL,
    started_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at     DATETIME
);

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
    detail_json     TEXT NOT NULL DEFAULT '{}',
    result          TEXT NOT NULL CHECK (result IN ('success', 'failed', 'denied')),
    error_message   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, os_user);
CREATE INDEX IF NOT EXISTS idx_accounts_tenant_role ON tenant_accounts(tenant_id, role_type);

CREATE TABLE IF NOT EXISTS secret_presets (
    name            TEXT PRIMARY KEY,
    role_key        TEXT NOT NULL DEFAULT '',
    description     TEXT NOT NULL DEFAULT '',
    pwd_ciphertext  BLOB NOT NULL,
    pwd_nonce       BLOB NOT NULL,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ignored_assets (
    asset_type   TEXT NOT NULL CHECK (asset_type IN ('cluster', 'tenant')),
    cluster_name TEXT NOT NULL,
    tenant_name  TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (asset_type, cluster_name, tenant_name)
);

CREATE TABLE IF NOT EXISTS probe_pools (
    pool_type      TEXT PRIMARY KEY CHECK (pool_type IN ('admin', 'readonly', 'sync', 'monitor', 'archive')),
    item_count     INTEGER NOT NULL DEFAULT 0,
    pwd_ciphertext BLOB NOT NULL,
    pwd_nonce      BLOB NOT NULL,
    updated_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS role_templates (
    role_key          TEXT PRIMARY KEY,
    display_name      TEXT NOT NULL,
    enabled_default   INTEGER NOT NULL DEFAULT 1,
    username_pattern  TEXT NOT NULL,
    password_strategy TEXT NOT NULL CHECK (password_strategy IN ('vault_preset', 'random', 'prompt')),
    password_preset   TEXT NOT NULL DEFAULT '',
    mysql_spec_json   TEXT NOT NULL DEFAULT '{}',
    oracle_spec_json  TEXT NOT NULL DEFAULT '{}',
    description       TEXT NOT NULL DEFAULT '',
    updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS baseline_profiles (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT NOT NULL UNIQUE,
    scope             TEXT NOT NULL CHECK (scope IN ('cluster', 'tenant')),
    ob_version        TEXT NOT NULL,
    compat_mode       TEXT NOT NULL DEFAULT '' CHECK (compat_mode IN ('', 'mysql', 'oracle')),
    workload_type     TEXT NOT NULL DEFAULT '' CHECK (workload_type IN ('', 'oltp', 'htap', 'olap')),
    ocp_load_type     TEXT NOT NULL DEFAULT '',
    is_default        INTEGER NOT NULL DEFAULT 0,
    description       TEXT NOT NULL DEFAULT '',
    updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS baseline_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id  INTEGER NOT NULL REFERENCES baseline_profiles(id) ON DELETE CASCADE,
    item_kind   TEXT NOT NULL CHECK (item_kind IN ('cluster_param', 'tenant_param', 'global_var')),
    param_name  TEXT NOT NULL,
    param_value TEXT NOT NULL,
    comment     TEXT NOT NULL DEFAULT '',
    UNIQUE(profile_id, item_kind, param_name)
);

CREATE TABLE IF NOT EXISTS provision_jobs (
    id              TEXT PRIMARY KEY,
    os_uid          INTEGER NOT NULL,
    os_user         TEXT NOT NULL,
    cluster_name    TEXT NOT NULL,
    tenant_name     TEXT NOT NULL,
    system_alias    TEXT NOT NULL DEFAULT '',
    compat_mode     TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
    workload_type   TEXT NOT NULL DEFAULT '' CHECK (workload_type IN ('', 'oltp', 'htap', 'olap')),
    ocp_task_id     INTEGER NOT NULL DEFAULT 0,
    stage           TEXT NOT NULL CHECK (stage IN ('ocp_creating', 'ocp_ready', 'initializing', 'completed', 'failed', 'abandoned')),
    plan_json       TEXT NOT NULL,
    steps_json      TEXT NOT NULL DEFAULT '[]',
    error_message   TEXT NOT NULL DEFAULT '',
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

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

CREATE TABLE IF NOT EXISTS inspect_builtin_overrides (
    scenario_key       TEXT PRIMARY KEY,
    enabled            INTEGER NOT NULL DEFAULT 1,
    allowed_roles_json TEXT NOT NULL DEFAULT '[]',
    updated_at         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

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
`

const tenantsTableColumns = `(
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id      INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    tenant_name     TEXT NOT NULL,
    ob_tenant_id    INTEGER NOT NULL DEFAULT 0,
    ocp_tenant_id   INTEGER NOT NULL DEFAULT 0,
    compat_mode     TEXT NOT NULL CHECK (compat_mode IN ('mysql', 'oracle')),
    workload_type   TEXT NOT NULL DEFAULT '',
    alias           TEXT NOT NULL DEFAULT '',
    tags            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'missing')),
    missing_at      DATETIME,
    missing_reason  TEXT NOT NULL DEFAULT '',
    onboard_source  TEXT NOT NULL CHECK (onboard_source IN ('provisioned', 'onboarded')),
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);`

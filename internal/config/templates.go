package config

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type PasswordPolicy struct {
	RandomLength int    `yaml:"random_length"`
	ExcludeChars string `yaml:"exclude_chars"`
}

type DialectRoleSpec struct {
	DBPrivileges     []string `yaml:"db_privileges"`
	GlobalPrivileges []string `yaml:"global_privileges"`
	SystemPrivileges []string `yaml:"system_privileges"`
	ExtraGrants      []string `yaml:"extra_grants"`
}

type RoleTemplate struct {
	UsernamePattern  string          `yaml:"username_pattern"`
	PasswordStrategy string          `yaml:"password_strategy"`
	PasswordPreset   string          `yaml:"password_preset"`
	Description      string          `yaml:"description"`
	MySQL            DialectRoleSpec `yaml:"mysql"`
	Oracle           DialectRoleSpec `yaml:"oracle"`
}

type RolesTemplateFile struct {
	PasswordPolicy PasswordPolicy          `yaml:"password_policy"`
	Roles          map[string]RoleTemplate `yaml:"roles"`
}

type BaselineMeta struct {
	Extends        []string `yaml:"extends"`
	OBVersionRange string   `yaml:"ob_version_range"`
	CompatMode     string   `yaml:"compat_mode"`
	Env            string   `yaml:"env"`
}

type BaselineFile struct {
	Meta             BaselineMeta      `yaml:"meta"`
	TenantParameters map[string]string `yaml:"tenant_parameters"`
	GlobalVariables  map[string]string `yaml:"global_variables"`
}

var forbiddenPlaintextKeys = map[string]bool{
	"password":      true,
	"pwd":           true,
	"secret":        true,
	"pass":          true,
	"plain_pwd":     true,
	"root_password": true,
}

func ValidateTemplates(rolesFile, baselinesDir string) error {
	if rolesFile != "" {
		if err := validateRolesFile(rolesFile); err != nil {
			return err
		}
	}
	if baselinesDir != "" {
		if err := validateBaselinesDir(baselinesDir); err != nil {
			return err
		}
	}
	return nil
}

func validateRolesFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read roles template %s: %w", path, err)
	}
	if err := checkNoPlaintextKeys(data, path); err != nil {
		return err
	}
	var rf RolesTemplateFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return fmt.Errorf("parse roles template %s: %w", path, err)
	}
	if len(rf.Roles) == 0 {
		return fmt.Errorf("roles template %s defines no roles", path)
	}
	for name, r := range rf.Roles {
		if strings.TrimSpace(r.UsernamePattern) == "" {
			return fmt.Errorf("role %q in %s missing username_pattern", name, path)
		}
		switch r.PasswordStrategy {
		case "random", "prompt":
		case "vault_preset":
			if strings.TrimSpace(r.PasswordPreset) == "" {
				return fmt.Errorf("role %q in %s uses vault_preset but missing password_preset", name, path)
			}
		default:
			return fmt.Errorf("role %q in %s has invalid password_strategy %q (want random|vault_preset|prompt)", name, path, r.PasswordStrategy)
		}
	}
	return nil
}

func validateBaselinesDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat baselines dir %s: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("baselines path %s is not a directory", dir)
	}
	found := 0
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		found++
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read baseline %s: %w", path, err)
		}
		if err := checkNoPlaintextKeys(data, path); err != nil {
			return err
		}
		var bf BaselineFile
		if err := yaml.Unmarshal(data, &bf); err != nil {
			return fmt.Errorf("parse baseline %s: %w", path, err)
		}
		for _, rel := range bf.Meta.Extends {
			target := filepath.Clean(filepath.Join(filepath.Dir(path), rel))
			if _, err := os.Stat(target); err != nil {
				return fmt.Errorf("baseline %s extends missing file %s: %w", path, target, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if found == 0 {
		return fmt.Errorf("no YAML baseline files found under %s", dir)
	}
	return nil
}

func checkNoPlaintextKeys(data []byte, path string) error {
	var raw any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parse yaml %s: %w", path, err)
	}
	return walkYAMLKeys(raw, path)
}

func walkYAMLKeys(node any, path string) error {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if forbiddenPlaintextKeys[strings.ToLower(k)] {
				return fmt.Errorf("security violation in %s: forbidden plaintext key %q", path, k)
			}
			if err := walkYAMLKeys(val, path); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := walkYAMLKeys(item, path); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteDefaultTemplates writes starter YAML templates into rolesFile and baselinesDir if absent.
func WriteDefaultTemplates(rolesFile, baselinesDir string) error {
	if err := os.MkdirAll(filepath.Dir(rolesFile), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(rolesFile); os.IsNotExist(err) {
		if err := os.WriteFile(rolesFile, []byte(defaultRolesYAML), 0o644); err != nil {
			return err
		}
	}

	files := map[string]string{
		"base.yaml":            defaultBaseBaselineYAML,
		"4.3/mysql/prod.yaml":  default43MySQLProdYAML,
		"4.3/mysql/test.yaml":  default43MySQLTestYAML,
		"4.3/oracle/prod.yaml": default43OracleProdYAML,
	}
	for rel, content := range files {
		p := filepath.Join(baselinesDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

const defaultRolesYAML = `password_policy:
  random_length: 18
  exclude_chars: "@#'\"$` + "`" + `\\"

roles:
  readonly:
    username_pattern: "ro_{tenant}"
    password_strategy: "random"
    description: "日常查询与数据导出只读用户"
    mysql:
      db_privileges: ["SELECT", "SHOW VIEW"]
      global_privileges: ["PROCESS"]
      extra_grants:
        - "GRANT SELECT ON oceanbase.* TO '{user}'@'%'"
    oracle:
      system_privileges: ["CREATE SESSION", "SELECT ANY TABLE", "SELECT ANY DICTIONARY"]
      extra_grants:
        - "GRANT SELECT ON \"SYS\".* TO \"{user}\""

  sync:
    username_pattern: "sync_{tenant}"
    password_strategy: "random"
    description: "OMS / 数据同步链路专用账号"
    mysql:
      db_privileges: ["SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "INDEX"]
      global_privileges: ["REPLICATION SLAVE", "REPLICATION CLIENT"]
      extra_grants:
        - "GRANT SELECT ON oceanbase.* TO '{user}'@'%'"
    oracle:
      system_privileges: ["CREATE SESSION", "SELECT ANY TABLE", "INSERT ANY TABLE", "UPDATE ANY TABLE", "DELETE ANY TABLE"]

  monitor:
    username_pattern: "mon_{tenant}"
    password_strategy: "vault_preset"
    password_preset: "monitor_default"
    description: "监控采集与巡检专用账号"
    mysql:
      global_privileges: ["PROCESS", "SELECT"]
      extra_grants:
        - "GRANT SELECT ON oceanbase.* TO '{user}'@'%'"
    oracle:
      system_privileges: ["CREATE SESSION", "SELECT ANY DICTIONARY"]

  archive:
    username_pattern: "arch_{tenant}"
    password_strategy: "random"
    description: "历史数据归档与清理专用账号"
    mysql:
      db_privileges: ["SELECT", "DELETE"]
      extra_grants:
        - "GRANT SELECT ON oceanbase.* TO '{user}'@'%'"
    oracle:
      system_privileges: ["CREATE SESSION", "SELECT ANY TABLE", "DELETE ANY TABLE"]
`

const defaultBaseBaselineYAML = `meta:
  ob_version_range: "*"
  compat_mode: common
  env: common

tenant_parameters:
  enable_sql_audit: "true"

global_variables:
  time_zone: "+08:00"
`

const default43MySQLProdYAML = `meta:
  extends:
    - ../../base.yaml
  ob_version_range: ">=4.3.0 <4.4.0"
  compat_mode: mysql
  env: prod

tenant_parameters:
  enable_sql_audit: "true"
  ob_query_timeout: "10000000"
  undo_retention: "1800"
  default_progressive_merge_num: "0"

global_variables:
  time_zone: "+08:00"
  ob_trx_idle_timeout: "86400000000"
  ob_trx_timeout: "86400000000"
  max_connections: "4000"
  wait_timeout: "28800"
`

const default43MySQLTestYAML = `meta:
  extends:
    - ../../base.yaml
  ob_version_range: ">=4.3.0 <4.4.0"
  compat_mode: mysql
  env: test

tenant_parameters:
  enable_sql_audit: "true"
  ob_query_timeout: "30000000"
  undo_retention: "900"

global_variables:
  time_zone: "+08:00"
  ob_trx_idle_timeout: "86400000000"
  ob_trx_timeout: "86400000000"
  max_connections: "2000"
  wait_timeout: "28800"
`

const default43OracleProdYAML = `meta:
  extends:
    - ../../base.yaml
  ob_version_range: ">=4.3.0 <4.4.0"
  compat_mode: oracle
  env: prod

tenant_parameters:
  enable_sql_audit: "true"
  ob_query_timeout: "10000000"
  undo_retention: "1800"

global_variables:
  time_zone: "+08:00"
  ob_trx_idle_timeout: "86400000000"
  ob_trx_timeout: "86400000000"
  nls_date_format: "YYYY-MM-DD HH24:MI:SS"
  nls_timestamp_format: "YYYY-MM-DD HH24:MI:SS.FF6"
`

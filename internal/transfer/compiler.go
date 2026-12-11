package transfer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/tenantref"
)

// ForbiddenTransferFlags are permanently disallowed across ALL environments (test & prod)
// to prevent accidental destructive truncation/overwrites or unsafe direct bypasses.
var ForbiddenTransferFlags = []string{
	"--delete-from-table",
	"--truncate-table",
	"--replace-object",
	"--drop-object",
	"--replace-data",
	"--direct",
	"-y",
	"--yes",
}

func CheckForbiddenArgs(args []string) error {
	for _, a := range args {
		low := strings.ToLower(strings.TrimSpace(a))
		for _, f := range ForbiddenTransferFlags {
			if low == f || strings.HasPrefix(low, f+"=") {
				return fmt.Errorf("安全拦截: 永久禁止高危参数 %q", f)
			}
		}
	}
	return nil
}

var semverRe = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

func ParseToolSemver(versionTag string) (int, int, int) {
	m := semverRe.FindStringSubmatch(versionTag)
	if len(m) < 3 {
		return 4, 3, 0
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	pat := 0
	if len(m) >= 4 && m[3] != "" {
		pat, _ = strconv.Atoi(m[3])
	}
	return maj, min, pat
}

func IsToolVersionAtLeast(versionTag string, reqMaj, reqMin, reqPat int) bool {
	maj, min, pat := ParseToolSemver(versionTag)
	if maj != reqMaj {
		return maj > reqMaj
	}
	if min != reqMin {
		return min > reqMin
	}
	return pat >= reqPat
}

type EffectiveQuota struct {
	Thread   int
	Mem      string
	WeakRead bool
}

func ResolveEffectiveQuota(cfg *config.Config, policy EffectiveTransferPolicy, role auth.Role, reqThread int, reqMem string, reqWeakRead bool, isMultiTableDDL bool) EffectiveQuota {
	var maxThread int
	var maxMem string
	defaultThread := 4
	switch role {
	case auth.RoleAdmin:
		maxThread = policy.AdminMaxThread
		maxMem = policy.AdminMaxMem
		if maxThread <= 0 {
			maxThread = DefaultAdminMaxThread
		}
		if strings.TrimSpace(maxMem) == "" {
			maxMem = DefaultAdminMaxMem
		}
		defaultThread = 4
	case auth.RoleOperator:
		maxThread = policy.OperatorMaxThread
		maxMem = policy.OperatorMaxMem
		if maxThread <= 0 {
			maxThread = DefaultOperatorMaxThread
		}
		if strings.TrimSpace(maxMem) == "" {
			maxMem = DefaultOperatorMaxMem
		}
		defaultThread = 4
	default:
		maxThread = policy.ViewerMaxThread
		maxMem = policy.ViewerMaxMem
		if maxThread <= 0 {
			maxThread = DefaultViewerMaxThread
		}
		if strings.TrimSpace(maxMem) == "" {
			maxMem = DefaultViewerMaxMem
		}
		defaultThread = 2
	}

	thread := reqThread
	if thread <= 0 {
		thread = defaultThread
	}
	if thread > maxThread {
		thread = maxThread
	}
	if isMultiTableDDL && thread > 4 {
		thread = 4
	}
	if thread < 1 {
		thread = 1
	}

	mem := strings.TrimSpace(reqMem)
	if mem == "" {
		mem = maxMem
	} else if parseMemMB(mem) > parseMemMB(maxMem) {
		mem = maxMem
	}

	weakRead := resolveDumpWeakRead(cfg, role, "", reqWeakRead, nil)
	return EffectiveQuota{
		Thread:   thread,
		Mem:      mem,
		WeakRead: weakRead,
	}
}

// resolveDumpWeakRead 按环境、OS 角色、显式覆盖参数与目标账号角色类型综合判定是否开启弱读。
func resolveDumpWeakRead(cfg *config.Config, role auth.Role, accountRoleType string, reqWeakRead bool, override *bool) bool {
	isProd := cfg != nil && cfg.Env == config.EnvProd
	if isProd && role == auth.RoleViewer {
		return true
	}
	if override != nil {
		return *override
	}
	if reqWeakRead {
		return true
	}
	if isProd && strings.EqualFold(strings.TrimSpace(accountRoleType), "readonly") {
		return true
	}
	return false
}

func parseMemMB(s string) int64 {
	u := strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	if strings.HasSuffix(u, "GB") {
		mult = 1024
		u = strings.TrimSuffix(u, "GB")
	} else if strings.HasSuffix(u, "G") {
		mult = 1024
		u = strings.TrimSuffix(u, "G")
	} else if strings.HasSuffix(u, "MB") {
		u = strings.TrimSuffix(u, "MB")
	} else if strings.HasSuffix(u, "M") {
		u = strings.TrimSuffix(u, "M")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(u), 10, 64)
	if err != nil || n <= 0 {
		return 2048
	}
	return n * mult
}

type CompiledCommand struct {
	BinaryPath    string
	Args          []string
	NeedSysCred   bool
	Quota         EffectiveQuota
	EquivalentCLI string
	JavaHome      string
	GCOpts        string
	ToolVersion   string
}

type CompileDumpInput struct {
	Req             protocol.TransferDumpReq
	Host            string
	Port            int
	ClusterName     string
	TenantName      string
	CompatMode      string
	OBVersion       string
	AccountUser     string
	AccountRoleType string
	SysUser         string
	Tool            *protocol.ToolVersionInfo
	Role            auth.Role
	Cfg             *config.Config
	Policy          *EffectiveTransferPolicy
}

func CompileDumpCommand(in CompileDumpInput) (*CompiledCommand, error) {
	req := in.Req
	policy := DefaultTransferPolicy()
	if in.Policy != nil {
		policy = *in.Policy
	}
	isMultiDDL := (req.ContentMode == "ddl" || req.ContentMode == "ddl_data") && (req.AllObjects || len(req.ObjectNames) > 1 || len(req.ObjectTypes) > 1)
	quota := ResolveEffectiveQuota(in.Cfg, policy, in.Role, req.Thread, req.Mem, req.WeakRead, isMultiDDL)
	quota.WeakRead = resolveDumpWeakRead(in.Cfg, in.Role, in.AccountRoleType, req.WeakRead, req.WeakReadOverride)

	if strings.EqualFold(req.Engine, "quick") {
		return &CompiledCommand{
			Quota:         quota,
			ToolVersion:   "quick-builtin",
			EquivalentCLI: BuildEquivalentDumpCLI(req, quota),
		}, nil
	}
	if in.Tool == nil {
		return nil, fmt.Errorf("未找到可用的 obdumper 工具版本")
	}

	binPath := filepath.Join(in.Tool.InstallDir, "bin", "obdumper")
	args := []string{
		"-h", in.Host,
		"-P", strconv.Itoa(in.Port),
		"-u", in.AccountUser,
		"-t", in.TenantName,
		"-c", in.ClusterName,
		"-D", req.Database,
	}

	obMaj := ob.ParseMajorVersion(in.OBVersion)
	needSys := false
	if obMaj < 4 {
		if IsToolVersionAtLeast(in.Tool.VersionTag, 3, 3, 2) {
			args = append(args, "--no-sys")
		} else {
			needSys = true
			if in.SysUser != "" {
				args = append(args, "--sys-user", in.SysUser)
			}
		}
	}

	// Content & Format
	switch req.ContentMode {
	case "ddl":
		args = append(args, "--ddl")
	case "ddl_data":
		args = append(args, "--ddl")
		args = appendFormatFlag(args, req.Format)
	case "query":
		args = appendFormatFlag(args, req.Format)
		if strings.TrimSpace(req.QuerySQL) != "" {
			args = append(args, "--query-sql", strings.TrimSpace(req.QuerySQL))
		}
	default: // data
		args = appendFormatFlag(args, req.Format)
	}

	// Object selectors
	if req.ContentMode != "query" {
		if req.AllObjects {
			args = append(args, "--all")
		} else {
			types := req.ObjectTypes
			if len(types) == 0 {
				types = []string{"TABLE"}
			}
			for _, ot := range types {
				flag := objectTypeFlag(ot)
				if flag == "" {
					continue
				}
				if strings.EqualFold(ot, "TABLE") && len(req.ObjectNames) > 0 {
					args = append(args, flag, strings.Join(req.ObjectNames, ","))
				} else if len(types) == 1 && len(req.ObjectNames) > 0 {
					args = append(args, flag, strings.Join(req.ObjectNames, ","))
				} else {
					args = append(args, flag, "*")
				}
			}
		}
		if len(req.ExcludeTables) > 0 {
			args = append(args, "--exclude-table", strings.Join(req.ExcludeTables, ","))
		}
		if strings.TrimSpace(req.Where) != "" {
			args = append(args, "--where", strings.TrimSpace(req.Where))
		}
		if strings.TrimSpace(req.Partition) != "" {
			args = append(args, "--partition", strings.TrimSpace(req.Partition))
		}
		if len(req.IncludeColumns) > 0 {
			args = append(args, "--include-column-names", strings.Join(req.IncludeColumns, ","))
		}
		if len(req.ExcludeColumns) > 0 {
			args = append(args, "--exclude-column-names", strings.Join(req.ExcludeColumns, ","))
		}
	}

	// Formatting options with cross-version adaptation
	if req.ColumnSplitter != "" {
		args = append(args, "--column-splitter", req.ColumnSplitter)
	}
	if req.ColumnQuote != "" {
		if IsToolVersionAtLeast(in.Tool.VersionTag, 4, 3, 5) {
			args = append(args, "--column-quote", req.ColumnQuote)
		} else {
			args = append(args, "--column-delimiter", req.ColumnQuote)
		}
	}
	if req.FileEncoding != "" {
		args = append(args, "--file-encoding", req.FileEncoding)
	}
	if req.BlockSizeMB > 0 {
		args = append(args, "--block-size", strconv.Itoa(req.BlockSizeMB))
	}
	if req.SkipHeader {
		args = append(args, "--skip-header")
	}
	if req.Compress {
		args = append(args, "--compress")
	}
	if quota.WeakRead {
		args = append(args, "--weak-read")
	}

	// ALWAYS explicitly inject conservative --thread (never rely on CPU*2 default)
	args = append(args, "--thread", strconv.Itoa(quota.Thread))
	args = append(args, "-f", req.OutputPath)

	if err := CheckForbiddenArgs(args); err != nil {
		return nil, err
	}

	return &CompiledCommand{
		BinaryPath:    binPath,
		Args:          args,
		NeedSysCred:   needSys,
		Quota:         quota,
		EquivalentCLI: BuildEquivalentDumpCLI(req, quota),
		JavaHome:      in.Tool.JavaHome,
		GCOpts:        in.Tool.GCOpts,
		ToolVersion:   in.Tool.VersionTag,
	}, nil
}

type CompileLoadInput struct {
	Req         protocol.TransferLoadReq
	Host        string
	Port        int
	ClusterName string
	TenantName  string
	CompatMode  string
	OBVersion   string
	AccountUser string
	SysUser     string
	Tool        *protocol.ToolVersionInfo
	Role        auth.Role
	Cfg         *config.Config
	Policy      *EffectiveTransferPolicy
}

func CompileLoadCommand(in CompileLoadInput) (*CompiledCommand, error) {
	req := in.Req
	if in.Tool == nil {
		return nil, fmt.Errorf("未找到可用的 obloader 工具版本")
	}
	if len(req.RemapTables) > 0 && !IsToolVersionAtLeast(in.Tool.VersionTag, 4, 3, 7) {
		return nil, fmt.Errorf("当前集群匹配的 obloader 版本 (%s) 低于 V4.3.7，不支持 --remap-table 表名映射参数", in.Tool.VersionTag)
	}

	policy := DefaultTransferPolicy()
	if in.Policy != nil {
		policy = *in.Policy
	}
	isMultiDDL := (req.ContentMode == "ddl" || req.ContentMode == "ddl_data") && (len(req.TableNames) == 0 || len(req.TableNames) > 1)
	quota := ResolveEffectiveQuota(in.Cfg, policy, in.Role, req.Thread, req.Mem, false, isMultiDDL)

	binPath := filepath.Join(in.Tool.InstallDir, "bin", "obloader")
	args := []string{
		"-h", in.Host,
		"-P", strconv.Itoa(in.Port),
		"-u", in.AccountUser,
		"-t", in.TenantName,
		"-c", in.ClusterName,
		"-D", req.Database,
	}

	obMaj := ob.ParseMajorVersion(in.OBVersion)
	needSys := false
	if obMaj < 4 {
		if IsToolVersionAtLeast(in.Tool.VersionTag, 3, 3, 2) {
			args = append(args, "--no-sys")
		} else {
			needSys = true
			if in.SysUser != "" {
				args = append(args, "--sys-user", in.SysUser)
			}
		}
	}

	// Content & Format (DDL includes --skip-existing-object on obloader >= V4.3.7)
	hasSkipExisting := IsToolVersionAtLeast(in.Tool.VersionTag, 4, 3, 7)
	switch req.ContentMode {
	case "ddl":
		args = append(args, "--ddl")
		if hasSkipExisting {
			args = append(args, "--skip-existing-object")
		}
	case "ddl_data":
		args = append(args, "--ddl")
		if hasSkipExisting {
			args = append(args, "--skip-existing-object")
		}
		args = appendFormatFlag(args, req.Format)
	default:
		args = appendFormatFlag(args, req.Format)
	}

	if len(req.TableNames) > 0 {
		args = append(args, "--table", strings.Join(req.TableNames, ","))
	} else {
		args = append(args, "--all")
	}

	if len(req.RemapTables) > 0 {
		keys := make([]string, 0, len(req.RemapTables))
		for k := range req.RemapTables {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var pairs []string
		for _, k := range keys {
			pairs = append(pairs, fmt.Sprintf("%s:%s", k, req.RemapTables[k]))
		}
		args = append(args, "--remap-table", strings.Join(pairs, ","))
	}

	if req.ColumnSplitter != "" {
		args = append(args, "--column-splitter", req.ColumnSplitter)
	}
	if req.ColumnQuote != "" {
		if IsToolVersionAtLeast(in.Tool.VersionTag, 4, 3, 5) {
			args = append(args, "--column-quote", req.ColumnQuote)
		} else {
			args = append(args, "--column-delimiter", req.ColumnQuote)
		}
	}
	if req.FileEncoding != "" {
		args = append(args, "--file-encoding", req.FileEncoding)
	}
	if req.SkipHeader > 0 {
		if IsToolVersionAtLeast(in.Tool.VersionTag, 5, 0, 0) {
			args = append(args, "--skip-header", strconv.Itoa(req.SkipHeader))
		} else if req.SkipHeader == 1 {
			args = append(args, "--skip-header")
		} else {
			return nil, fmt.Errorf("当前集群匹配的 obloader 版本 (%s) 低于 V5.0.0，--skip-header 仅支持跳过首行（值为 1），不支持跳过 %d 行", in.Tool.VersionTag, req.SkipHeader)
		}
	}
	if req.SkipFooter > 0 {
		if !IsToolVersionAtLeast(in.Tool.VersionTag, 5, 0, 0) {
			return nil, fmt.Errorf("当前集群匹配的 obloader 版本 (%s) 低于 V5.0.0，不支持 --skip-footer 参数", in.Tool.VersionTag)
		}
		args = append(args, "--skip-footer", strconv.Itoa(req.SkipFooter))
	}
	if req.DateFormat != "" {
		args = append(args, "--date-format", req.DateFormat)
	}
	if req.MaxErrors > 0 {
		args = append(args, "--max-errors", strconv.Itoa(req.MaxErrors))
	}
	if req.MaxDiscards > 0 {
		args = append(args, "--max-discards", strconv.Itoa(req.MaxDiscards))
	}
	if req.MaxTPS > 0 {
		args = append(args, "--max-tps", strconv.Itoa(req.MaxTPS))
	}
	if req.BatchSize > 0 {
		args = append(args, "--batch", strconv.Itoa(req.BatchSize))
	}

	args = append(args, "--thread", strconv.Itoa(quota.Thread))
	args = append(args, "-f", req.InputPath)

	if err := CheckForbiddenArgs(args); err != nil {
		return nil, err
	}

	return &CompiledCommand{
		BinaryPath:    binPath,
		Args:          args,
		NeedSysCred:   needSys,
		Quota:         quota,
		EquivalentCLI: BuildEquivalentLoadCLI(req, quota),
		JavaHome:      in.Tool.JavaHome,
		GCOpts:        in.Tool.GCOpts,
		ToolVersion:   in.Tool.VersionTag,
	}, nil
}

func appendFormatFlag(args []string, format string) []string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "sql":
		return append(args, "--sql")
	case "cut":
		return append(args, "--cut")
	case "ddl":
		return args
	default:
		return append(args, "--csv")
	}
}

func objectTypeFlag(ot string) string {
	switch strings.ToUpper(strings.TrimSpace(ot)) {
	case "TABLE":
		return "--table"
	case "VIEW":
		return "--view"
	case "PROCEDURE":
		return "--procedure"
	case "FUNCTION":
		return "--function"
	case "TRIGGER":
		return "--trigger"
	case "SEQUENCE":
		return "--sequence"
	case "SYNONYM":
		return "--synonym"
	case "TYPE":
		return "--type"
	case "PACKAGE":
		return "--package"
	case "PACKAGE BODY", "PACKAGE_BODY":
		return "--package-body"
	default:
		return ""
	}
}

func BuildEquivalentDumpCLI(req protocol.TransferDumpReq, q EffectiveQuota) string {
	parts := []string{"obx dump", tenantref.ShellArg(req.ClusterName, req.TenantName)}
	if req.Engine != "" {
		parts = append(parts, "--engine", req.Engine)
	}
	if req.AccountTarget != "" {
		parts = append(parts, "-u", req.AccountTarget)
	}
	if req.Database != "" {
		parts = append(parts, "-D", req.Database)
	}
	if req.ContentMode != "" {
		parts = append(parts, "--mode", req.ContentMode)
	}
	if req.Format != "" {
		parts = append(parts, "--format", req.Format)
	}
	if req.AllObjects {
		parts = append(parts, "--all")
	} else if len(req.ObjectNames) > 0 {
		parts = append(parts, "--tables", strings.Join(req.ObjectNames, ","))
	}
	if req.QuerySQL != "" {
		parts = append(parts, "--query-sql", strconv.Quote(req.QuerySQL))
	}
	if req.Where != "" {
		parts = append(parts, "--where", strconv.Quote(req.Where))
	}
	if req.Engine != "quick" {
		parts = append(parts, "--thread", strconv.Itoa(q.Thread), "--mem", q.Mem)
	}
	if q.WeakRead {
		parts = append(parts, "--weak-read")
	}
	if req.OutputPath != "" {
		parts = append(parts, "-o", req.OutputPath)
	}
	return strings.Join(parts, " ")
}

func BuildEquivalentLoadCLI(req protocol.TransferLoadReq, q EffectiveQuota) string {
	parts := []string{"obx load", tenantref.ShellArg(req.ClusterName, req.TenantName)}
	if req.AccountTarget != "" {
		parts = append(parts, "-u", req.AccountTarget)
	}
	if req.Database != "" {
		parts = append(parts, "-D", req.Database)
	}
	if req.SourceType != "" {
		parts = append(parts, "--source-type", req.SourceType)
	}
	if req.ContentMode != "" {
		parts = append(parts, "--mode", req.ContentMode)
	}
	if req.Format != "" {
		parts = append(parts, "--format", req.Format)
	}
	if len(req.TableNames) > 0 {
		parts = append(parts, "--tables", strings.Join(req.TableNames, ","))
	}
	if req.SkipHeader > 0 {
		parts = append(parts, "--skip-header", strconv.Itoa(req.SkipHeader))
	}
	if req.SkipFooter > 0 {
		parts = append(parts, "--skip-footer", strconv.Itoa(req.SkipFooter))
	}
	parts = append(parts, "--thread", strconv.Itoa(q.Thread), "--mem", q.Mem)
	if req.InputPath != "" {
		parts = append(parts, "-f", req.InputPath)
	}
	return strings.Join(parts, " ")
}

const DumpMetaFilename = ".obx_dump_meta.json"

func WriteDumpSourceMeta(dir string, meta protocol.DumpSourceMeta) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, DumpMetaFilename), b, 0o644)
}

func ReadDumpSourceMeta(dir string) (*protocol.DumpSourceMeta, error) {
	p := filepath.Join(dir, DumpMetaFilename)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var m protocol.DumpSourceMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

package transfer

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"obtool/internal/auth"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

const (
	DefaultMinFreeDiskMB       uint64 = 2048
	DefaultMaxDiskUsagePercent int    = 90
	DefaultQuickExportMaxRows  int    = 100000
	DefaultViewerMaxThread     int    = 4
	DefaultOperatorMaxThread   int    = 8
	DefaultAdminMaxThread      int    = 16
	DefaultViewerMaxMem        string = "2G"
	DefaultOperatorMaxMem      string = "4G"
	DefaultAdminMaxMem         string = "8G"
	defaultViewerMaxFileSize          = "2G"
	defaultOperatorMaxFileSize        = "10G"
	defaultAdminMaxFileSize           = "50G"
	DefaultTaskRetentionDays   int    = 30
)

// EffectiveTransferPolicy 表示合并内置默认配置与 SQLite 在线覆写后的当前生效导数保护策略。
type EffectiveTransferPolicy struct {
	DefaultExportDir         string
	EnforceExportDirNonAdmin bool
	MinFreeDiskMB            uint64
	MaxDiskUsagePercent      int
	ViewerMaxThread          int
	OperatorMaxThread        int
	AdminMaxThread           int
	ViewerMaxMem             string
	OperatorMaxMem           string
	AdminMaxMem              string
	ViewerMaxFileSize        string
	OperatorMaxFileSize      string
	AdminMaxFileSize         string
	QuickExportMaxRows       int
	TaskRetentionDays        int
	HasOverrides             bool
	UpdatedAt                string
}

// DefaultTransferPolicy 返回内置默认导数保护与角色配额策略。
func DefaultTransferPolicy() EffectiveTransferPolicy {
	return EffectiveTransferPolicy{
		EnforceExportDirNonAdmin: true,
		MinFreeDiskMB:            DefaultMinFreeDiskMB,
		MaxDiskUsagePercent:      DefaultMaxDiskUsagePercent,
		ViewerMaxThread:          DefaultViewerMaxThread,
		OperatorMaxThread:        DefaultOperatorMaxThread,
		AdminMaxThread:           DefaultAdminMaxThread,
		ViewerMaxMem:             DefaultViewerMaxMem,
		OperatorMaxMem:           DefaultOperatorMaxMem,
		AdminMaxMem:              DefaultAdminMaxMem,
		ViewerMaxFileSize:        defaultViewerMaxFileSize,
		OperatorMaxFileSize:      defaultOperatorMaxFileSize,
		AdminMaxFileSize:         defaultAdminMaxFileSize,
		QuickExportMaxRows:       DefaultQuickExportMaxRows,
		TaskRetentionDays:        DefaultTaskRetentionDays,
	}
}

// ResolveTransferPolicy 合并内置默认值与 SQLite meta_kv 中的在线热配置，得到当前实时生效策略。
func ResolveTransferPolicy(st *store.Store) (EffectiveTransferPolicy, error) {
	p := DefaultTransferPolicy()

	if st != nil {
		ov, updatedAt, err := st.GetTransferPolicyOverride()
		if err != nil {
			return p, err
		}
		if ov != nil {
			hasAny := false
			if ov.DefaultExportDir != nil {
				p.DefaultExportDir = strings.TrimSpace(*ov.DefaultExportDir)
				hasAny = true
			}
			if ov.EnforceExportDirNonAdmin != nil {
				p.EnforceExportDirNonAdmin = *ov.EnforceExportDirNonAdmin
				hasAny = true
			}
			if ov.MinFreeDiskMB != nil {
				p.MinFreeDiskMB = *ov.MinFreeDiskMB
				hasAny = true
			}
			if ov.MaxDiskUsagePercent != nil {
				p.MaxDiskUsagePercent = *ov.MaxDiskUsagePercent
				hasAny = true
			}
			if ov.ViewerMaxThread != nil && *ov.ViewerMaxThread > 0 {
				p.ViewerMaxThread = *ov.ViewerMaxThread
				hasAny = true
			}
			if ov.OperatorMaxThread != nil && *ov.OperatorMaxThread > 0 {
				p.OperatorMaxThread = *ov.OperatorMaxThread
				hasAny = true
			}
			if ov.AdminMaxThread != nil && *ov.AdminMaxThread > 0 {
				p.AdminMaxThread = *ov.AdminMaxThread
				hasAny = true
			}
			if ov.ViewerMaxMem != nil && strings.TrimSpace(*ov.ViewerMaxMem) != "" {
				p.ViewerMaxMem = strings.TrimSpace(*ov.ViewerMaxMem)
				hasAny = true
			}
			if ov.OperatorMaxMem != nil && strings.TrimSpace(*ov.OperatorMaxMem) != "" {
				p.OperatorMaxMem = strings.TrimSpace(*ov.OperatorMaxMem)
				hasAny = true
			}
			if ov.AdminMaxMem != nil && strings.TrimSpace(*ov.AdminMaxMem) != "" {
				p.AdminMaxMem = strings.TrimSpace(*ov.AdminMaxMem)
				hasAny = true
			}
			if ov.ViewerMaxFileSize != nil {
				p.ViewerMaxFileSize = strings.TrimSpace(*ov.ViewerMaxFileSize)
				hasAny = true
			}
			if ov.OperatorMaxFileSize != nil {
				p.OperatorMaxFileSize = strings.TrimSpace(*ov.OperatorMaxFileSize)
				hasAny = true
			}
			if ov.AdminMaxFileSize != nil {
				p.AdminMaxFileSize = strings.TrimSpace(*ov.AdminMaxFileSize)
				hasAny = true
			}
			if ov.QuickExportMaxRows != nil && *ov.QuickExportMaxRows > 0 {
				p.QuickExportMaxRows = *ov.QuickExportMaxRows
				hasAny = true
			}
			if ov.TaskRetentionDays != nil && *ov.TaskRetentionDays != 0 {
				p.TaskRetentionDays = *ov.TaskRetentionDays
				hasAny = true
			}
			p.HasOverrides = hasAny
			p.UpdatedAt = updatedAt
		}
	}
	return p, nil
}

// ToProtocolInfo 转换为面向客户端展示的协议视图（同时附带展开 {user} 后的生效导出路径）。
func (p EffectiveTransferPolicy) ToProtocolInfo(osUser string) protocol.TransferPolicyInfo {
	return protocol.TransferPolicyInfo{
		DefaultExportDir:         p.DefaultExportDir,
		EffectiveExportDir:       ExpandExportDir(p.DefaultExportDir, osUser),
		EnforceExportDirNonAdmin: p.EnforceExportDirNonAdmin,
		MinFreeDiskMB:            p.MinFreeDiskMB,
		MaxDiskUsagePercent:      p.MaxDiskUsagePercent,
		ViewerMaxThread:          p.ViewerMaxThread,
		OperatorMaxThread:        p.OperatorMaxThread,
		AdminMaxThread:           p.AdminMaxThread,
		ViewerMaxMem:             p.ViewerMaxMem,
		OperatorMaxMem:           p.OperatorMaxMem,
		AdminMaxMem:              p.AdminMaxMem,
		ViewerMaxFileSize:        p.ViewerMaxFileSize,
		OperatorMaxFileSize:      p.OperatorMaxFileSize,
		AdminMaxFileSize:         p.AdminMaxFileSize,
		QuickExportMaxRows:       p.QuickExportMaxRows,
		TaskRetentionDays:        p.TaskRetentionDays,
		HasOverrides:             p.HasOverrides,
		UpdatedAt:                p.UpdatedAt,
	}
}

// ExpandExportDir 将默认导出目录模板中的 {user} 替换为目标系统用户名并规整路径；未配置时返回空串。
func ExpandExportDir(tpl, osUser string) string {
	dir := strings.TrimSpace(tpl)
	if dir == "" {
		return ""
	}
	if strings.TrimSpace(osUser) != "" {
		dir = strings.ReplaceAll(dir, "{user}", osUser)
	}
	return filepath.Clean(dir)
}

// ParseSizeBytes 解析体积配置字符串（支持 "0" 不限及 B/K/KB/KiB/M/MB/MiB/G/GB/GiB/T/TB/TiB）。
func ParseSizeBytes(expr string) (int64, error) {
	s := strings.TrimSpace(expr)
	if s == "" || s == "0" {
		return 0, nil
	}
	cut := len(s)
	for i, r := range s {
		if !unicode.IsDigit(r) && r != '.' && r != '+' && r != '-' {
			cut = i
			break
		}
	}
	numPart := strings.TrimSpace(s[:cut])
	unitPart := strings.ToUpper(strings.TrimSpace(s[cut:]))
	if numPart == "" {
		return 0, fmt.Errorf("无效的体积表达式 %q", expr)
	}
	val, err := strconv.ParseFloat(numPart, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, fmt.Errorf("无效的数值 %q", expr)
	}
	if val < 0 {
		return 0, fmt.Errorf("体积上限不能为负数: %q", expr)
	}
	if val == 0 {
		return 0, nil
	}

	var mult float64
	switch unitPart {
	case "", "B":
		mult = 1
	case "K", "KB", "KIB":
		mult = 1024
	case "M", "MB", "MIB":
		mult = 1024 * 1024
	case "G", "GB", "GIB":
		mult = 1024 * 1024 * 1024
	case "T", "TB", "TIB":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("不支持的体积单位 %q（支持 B/K/M/G/T）", unitPart)
	}

	total := val * mult
	if total >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("体积配置超出最大范围: %q", expr)
	}
	bytes := int64(math.Round(total))
	if bytes <= 0 {
		return 1, nil
	}
	return bytes, nil
}

// FormatBytesHuman 将字节数格式化为易读体积描述。
func FormatBytesHuman(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
		tb = 1024 * gb
	)
	switch {
	case b >= tb:
		return fmt.Sprintf("%.2f TB", float64(b)/float64(tb))
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// RoleMaxFileSize 返回指定角色在当前策略下的单任务体积上限表达式与字节上限（0 表示不限）。
func RoleMaxFileSize(policy EffectiveTransferPolicy, role auth.Role) (string, int64, error) {
	var expr string
	switch role {
	case auth.RoleAdmin:
		expr = policy.AdminMaxFileSize
	case auth.RoleOperator:
		expr = policy.OperatorMaxFileSize
	default:
		expr = policy.ViewerMaxFileSize
	}
	limitBytes, err := ParseSizeBytes(expr)
	if err != nil {
		return expr, 0, fmt.Errorf("角色 %s 的体积上限配置无效 (%s): %w", role, expr, err)
	}
	if strings.TrimSpace(expr) == "" {
		expr = "0"
	}
	return expr, limitBytes, nil
}

// evalSymlinksWithMissingSuffix 对可能尚不存在的深层路径，向上定位最深已存在祖先解析符号链接并拼回后缀，避免逃逸或误判。
func evalSymlinksWithMissingSuffix(p string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	cur := abs
	var suffix []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

// ValidateExportPathPolicy 校验导出目标路径是否符合安全规范及非管理员专属根目录隔离策略。
func ValidateExportPathPolicy(outputPath string, role auth.Role, osUser string, policy EffectiveTransferPolicy, isDirMode bool) error {
	if err := validateSafePath(outputPath); err != nil {
		return err
	}
	if !policy.EnforceExportDirNonAdmin || role == auth.RoleAdmin {
		return nil
	}
	allowedRoot := ExpandExportDir(policy.DefaultExportDir, osUser)
	if allowedRoot == "" {
		return nil
	}
	if !filepath.IsAbs(allowedRoot) {
		return fmt.Errorf("系统配置的默认导出根目录必须是绝对路径: %s", allowedRoot)
	}

	rootReal, err := evalSymlinksWithMissingSuffix(allowedRoot)
	if err != nil {
		return fmt.Errorf("解析允许的导出根目录失败 (%s): %w", allowedRoot, err)
	}
	targetReal, err := evalSymlinksWithMissingSuffix(outputPath)
	if err != nil {
		return fmt.Errorf("解析导出路径失败 (%s): %w", outputPath, err)
	}

	rel, err := filepath.Rel(rootReal, targetReal)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("权限策略禁止非管理员导出到指定目录之外（仅允许导出至 %s 内）", allowedRoot)
	}
	if !isDirMode && rel == "." {
		return fmt.Errorf("文件输出路径不能直接指向导出根目录本身，请在 %s 下指定具体文件名", allowedRoot)
	}
	return nil
}

// ValidateMemExpr 校验导数 JVM 内存配额表达式格式（支持 M/MB/G/GB，范围 256M ~ 64G）。
func ValidateMemExpr(expr string) error {
	s := strings.ToUpper(strings.TrimSpace(expr))
	if s == "" {
		return fmt.Errorf("内存配额不能为空")
	}
	cut := len(s)
	for i, r := range s {
		if !unicode.IsDigit(r) {
			cut = i
			break
		}
	}
	if cut == 0 {
		return fmt.Errorf("无效的内存表达式 %q（示例: 512M / 2G / 4G）", expr)
	}
	num, err := strconv.ParseInt(s[:cut], 10, 64)
	if err != nil || num <= 0 {
		return fmt.Errorf("无效的内存数值 %q", expr)
	}
	unit := strings.TrimSpace(s[cut:])
	var mb int64
	switch unit {
	case "M", "MB":
		mb = num
	case "G", "GB":
		mb = num * 1024
	default:
		return fmt.Errorf("不支持的内存单位 %q（仅支持 M/MB/G/GB）", unit)
	}
	if mb < 256 || mb > 64*1024 {
		return fmt.Errorf("内存配额 %q 超出允许范围 (256M ~ 64G)", expr)
	}
	return nil
}

// ValidatePolicyUpdate 校验在线修改策略请求的合法性，防止误配敏感系统目录或无效阈值。
func ValidatePolicyUpdate(req protocol.TransferPolicyUpdateReq) error {
	if req.DefaultExportDir != nil {
		dir := strings.TrimSpace(*req.DefaultExportDir)
		if dir != "" {
			if strings.Contains(dir, "..") {
				return fmt.Errorf("默认导出目录不能包含 '..' 相对路径片段")
			}
			sample := ExpandExportDir(dir, "obtestuser")
			if err := validateSafePath(sample); err != nil {
				return fmt.Errorf("默认导出目录配置不合法: %w", err)
			}
		}
	}
	if req.MinFreeDiskMB != nil && *req.MinFreeDiskMB > 10*1024*1024 {
		return fmt.Errorf("最小剩余空间红线不能超过 10 TB (10485760 MB)")
	}
	if req.MaxDiskUsagePercent != nil {
		pct := *req.MaxDiskUsagePercent
		if pct < 0 || pct > 99 {
			return fmt.Errorf("磁盘最大使用率红线必须为 0（不限）或 1~99 之间的整数")
		}
	}
	for label, ptr := range map[string]*int{
		"viewer":   req.ViewerMaxThread,
		"operator": req.OperatorMaxThread,
		"admin":    req.AdminMaxThread,
	} {
		if ptr != nil && (*ptr < 1 || *ptr > 64) {
			return fmt.Errorf("%s 角色最大并发线程数必须在 1 ~ 64 之间", label)
		}
	}
	for label, ptr := range map[string]*string{
		"viewer":   req.ViewerMaxMem,
		"operator": req.OperatorMaxMem,
		"admin":    req.AdminMaxMem,
	} {
		if ptr != nil {
			if err := ValidateMemExpr(*ptr); err != nil {
				return fmt.Errorf("%s 角色内存配额格式错误: %w", label, err)
			}
		}
	}
	for label, ptr := range map[string]*string{
		"viewer":   req.ViewerMaxFileSize,
		"operator": req.OperatorMaxFileSize,
		"admin":    req.AdminMaxFileSize,
	} {
		if ptr != nil {
			if _, err := ParseSizeBytes(*ptr); err != nil {
				return fmt.Errorf("%s 角色体积上限格式错误: %w", label, err)
			}
		}
	}
	if req.QuickExportMaxRows != nil {
		rows := *req.QuickExportMaxRows
		if rows < 1 || rows > 10000000 {
			return fmt.Errorf("轻量快导行数上限必须在 1 ~ 10000000 之间")
		}
	}
	if req.TaskRetentionDays != nil {
		days := *req.TaskRetentionDays
		if days == 0 || days > 3650 {
			return fmt.Errorf("任务历史日志保留天数必须为负数（禁用自动清理）或 1 ~ 3650 之间的整数")
		}
	}
	return nil
}

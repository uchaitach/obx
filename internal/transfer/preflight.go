package transfer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"obtool/internal/auth"
	"obtool/internal/config"
	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tenantref"
	"obtool/internal/transfer/quickexport"
)

var forbiddenSystemPathPrefixes = []string{
	"/etc",
	"/usr",
	"/bin",
	"/sbin",
	"/boot",
	"/proc",
	"/sys",
	"/dev",
	"/var/lib/obx",
	"/run/obx",
}

func validateSafePath(p string) error {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" || clean == "." || clean == "/" {
		return fmt.Errorf("路径无效或为根目录: %q", p)
	}
	for _, bad := range forbiddenSystemPathPrefixes {
		if clean == bad || strings.HasPrefix(clean, bad+"/") {
			return fmt.Errorf("禁止读写系统敏感路径: %q", clean)
		}
	}
	return nil
}

type PreflightContext struct {
	Cfg        *config.Config
	Store      *store.Store
	Role       auth.Role
	OSUser     string
	Cluster    *store.ClusterRecord
	Tenant     *store.TenantRecord
	Account    *store.AccountRecord
	Password   string
	SysUser    string
	HasSysCred bool
}

func RunDumpPreflight(ctx context.Context, pc PreflightContext, req protocol.TransferDumpReq) (*protocol.TransferPreflightResp, error) {
	resp := &protocol.TransferPreflightResp{OK: true}
	addCheck := func(name, status, msg string) {
		resp.Checks = append(resp.Checks, protocol.TransferPreflightCheck{Name: name, Status: status, Message: ob.WithTenantReconcileHint(msg)})
		if status == "error" {
			resp.OK = false
		} else if status == "warn" {
			resp.HasWarnings = true
		}
	}

	engine := strings.ToLower(strings.TrimSpace(req.Engine))
	if engine == "" {
		engine = "obdumper"
	}
	req.Engine = engine

	policy, perr := ResolveTransferPolicy(pc.Store)
	if perr != nil {
		addCheck("导出保护策略", "warn", fmt.Sprintf("读取在线策略失败（已回退默认配置）: %v", perr))
	}

	// 1. Path isolation & Disk watermark check
	if err := ValidateExportPathPolicy(req.OutputPath, pc.Role, pc.OSUser, policy, engine != "quick"); err != nil {
		addCheck("路径与权限隔离", "error", err.Error())
	} else {
		checkDir := req.OutputPath
		if engine == "quick" {
			checkDir = filepath.Dir(req.OutputPath)
		}
		stat, err := checkDiskGuard(checkDir, policy)
		if err != nil {
			addCheck("路径与磁盘空间", "error", fmt.Sprintf("输出目标未通过磁盘水位安全检查: %v", err))
		} else {
			freeGB := float64(stat.FreeBytes) / (1024 * 1024 * 1024)
			addCheck("路径与磁盘空间", "ok", fmt.Sprintf("路径合规，目标分区可用 %.1f GB（使用率 %d%%；下限 %d MB / 红线 %d%%）",
				freeGB, stat.UsedPercent, policy.MinFreeDiskMB, policy.MaxDiskUsagePercent))
		}
		if engine != "quick" {
			taskWorkDir := "/var/lib/obx/jobs"
			if pc.Cfg != nil && strings.TrimSpace(pc.Cfg.Daemon.TaskWorkDir) != "" {
				taskWorkDir = pc.Cfg.Daemon.TaskWorkDir
			}
			if _, werr := checkDiskGuard(taskWorkDir, policy); werr != nil {
				addCheck("暂存工作区磁盘水位", "error", fmt.Sprintf("暂存工作区 (%s) 未通过磁盘水位安全检查: %v", taskWorkDir, werr))
			}
		}
	}

	// 2. Engine & Tooling check
	var resolvedTool *protocol.ToolVersionInfo
	if engine == "quick" {
		fmtName := req.Format
		if fmtName == "" {
			fmtName = quickexport.FormatFromPath(req.OutputPath)
		}
		if !quickexport.SupportedFormat(fmtName) {
			addCheck("导出格式与引擎", "error", fmt.Sprintf("轻量快导不支持格式 %q（支持 xlsx/csv/sql/md/txt/json）", fmtName))
		} else {
			addCheck("导出格式与引擎", "ok", fmt.Sprintf("内置纯 Go 所见即所得引擎（%s 格式，零 JVM 开销，安全上限 %d 行）", strings.ToUpper(fmtName), policy.QuickExportMaxRows))
		}
		resp.ResolvedToolTag = "quick-builtin"
	} else {
		explicit := ""
		if pc.Role == auth.RoleAdmin {
			explicit = req.ToolVersion
		}
		tv, err := pc.Store.ResolveToolVersion("obdumper", explicit, pc.Cluster.BoundToolVersion, pc.Cluster.OBVersion)
		if err != nil {
			addCheck("导数工具与运行时", "error", err.Error())
		} else {
			resolvedTool = tv
			resp.ResolvedToolTag = tv.VersionTag
			resp.ResolvedToolDir = tv.InstallDir
			if err := checkToolHealth(tv, "obdumper"); err != nil {
				addCheck("导数工具与运行时", "error", err.Error())
			} else {
				addCheck("导数工具与运行时", "ok", fmt.Sprintf("obdumper %s 就绪 (%s)", tv.VersionTag, tv.InstallDir))
			}
		}
		if ob.ParseMajorVersion(pc.Cluster.OBVersion) < 4 {
			if resolvedTool != nil && IsToolVersionAtLeast(resolvedTool.VersionTag, 3, 3, 2) {
				addCheck("OB < 4.0 sys 凭据", "ok", fmt.Sprintf("工具 %s (>= V3.3.2) 已自动启用 --no-sys 限制模式（免 sys 租户凭据）", resolvedTool.VersionTag))
			} else if !pc.HasSysCred {
				addCheck("OB < 4.0 sys 凭据", "error", fmt.Sprintf("集群 %s 版本为 %s (< 4.0)，请 DBA 执行 obx cluster set-sys，或升级 ob-loader-dumper 至 >= 3.3.2 以免除 sys 依赖", pc.Cluster.ClusterName, pc.Cluster.OBVersion))
			} else {
				addCheck("OB < 4.0 sys 凭据", "ok", fmt.Sprintf("将静默注入隔离 sys 只读账号 (%s@sys)", pc.SysUser))
			}
		}
	}

	// 3. Compile & Quota
	accRoleType := ""
	if pc.Account != nil {
		accRoleType = pc.Account.RoleType
	}
	compiled, err := CompileDumpCommand(CompileDumpInput{
		Req:             req,
		Host:            pc.Cluster.OBProxyHost,
		Port:            pc.Cluster.OBProxyPort,
		ClusterName:     pc.Cluster.ClusterName,
		TenantName:      pc.Tenant.TenantName,
		CompatMode:      pc.Tenant.CompatMode,
		OBVersion:       pc.Cluster.OBVersion,
		AccountUser:     pc.Account.Username,
		AccountRoleType: accRoleType,
		SysUser:         pc.SysUser,
		Tool:            resolvedTool,
		Role:            pc.Role,
		Cfg:             pc.Cfg,
		Policy:          &policy,
	})
	if err != nil {
		addCheck("参数编译与安全校验", "error", err.Error())
	} else {
		resp.EffectiveThread = compiled.Quota.Thread
		resp.EffectiveMem = compiled.Quota.Mem
		resp.EffectiveWeakRead = compiled.Quota.WeakRead
		resp.EquivalentCLI = compiled.EquivalentCLI
		quotaMsg := fmt.Sprintf("并发 --thread %d，内存 %s", compiled.Quota.Thread, compiled.Quota.Mem)
		if compiled.Quota.WeakRead {
			if pc.Role == auth.RoleViewer {
				quotaMsg += "，已强制开启弱一致性读 (--weak-read)"
			} else {
				quotaMsg += "，已启用弱一致性读 (--weak-read)"
			}
		}
		if sizeExpr, limitBytes, rerr := RoleMaxFileSize(policy, pc.Role); rerr != nil {
			addCheck("单任务体积配额", "error", rerr.Error())
		} else if limitBytes > 0 {
			quotaMsg += fmt.Sprintf("，单任务体积上限 %s", sizeExpr)
		} else {
			quotaMsg += "，单任务体积不限"
		}
		addCheck("并发配额与安全参数", "ok", quotaMsg)
	}

	// 4. DB Object / Query Preflight
	connP := DBConnParams{
		Host:        pc.Cluster.OBProxyHost,
		Port:        pc.Cluster.OBProxyPort,
		ClusterName: pc.Cluster.ClusterName,
		TenantName:  pc.Tenant.TenantName,
		CompatMode:  pc.Tenant.CompatMode,
		Username:    pc.Account.Username,
		Password:    pc.Password,
		Database:    req.Database,
	}
	if req.ContentMode == "query" || strings.TrimSpace(req.QuerySQL) != "" {
		if err := ValidateQuerySQL(ctx, connP, req.QuerySQL, pc.Role == auth.RoleViewer); err != nil {
			addCheck("自定义 SQL 预检", "error", err.Error())
		} else {
			addCheck("自定义 SQL 预检", "ok", "EXPLAIN 只读与语法校验通过")
		}
	} else if !req.AllObjects && len(req.ObjectNames) > 0 {
		objType := "TABLE"
		if len(req.ObjectTypes) == 1 && req.ObjectTypes[0] != "" {
			objType = req.ObjectTypes[0]
		}
		val, err := ValidateObjects(ctx, connP, req.Database, objType, req.ObjectNames)
		if err != nil {
			addCheck("对象存在与权限预检", "error", fmt.Sprintf("查库校验失败: %v", err))
		} else if len(val.Missing) > 0 {
			addCheck("对象存在与权限预检", "error", fmt.Sprintf("以下 %d 个对象不存在或当前账号无权访问: %s", len(val.Missing), strings.Join(val.Missing, ", ")))
		} else {
			var estTotal int64
			for _, v := range val.Valid {
				estTotal += v.EstRows
			}
			resp.EstimatedRows = estTotal
			addCheck("对象存在与权限预检", "ok", fmt.Sprintf("全部 %d 个对象存在且有权限访问（预估总行数约 %d 行）", len(val.Valid), estTotal))
			if engine == "quick" && estTotal > int64(policy.QuickExportMaxRows) {
				resp.SuggestSwitchToPro = true
				addCheck("轻量快导规模评估", "warn", fmt.Sprintf("预估行数 (%d) 超过轻量快导上限 (%d 行)，建议切换专业大导数模式 (obdumper)", estTotal, policy.QuickExportMaxRows))
			}
			if engine == "quick" && ob.IsOracleCompat(pc.Tenant.CompatMode) {
				if lobCols, lerr := InspectOracleLOBColumns(ctx, connP, req.Database, req.ObjectNames); lerr == nil && len(lobCols) > 0 {
					resp.SuggestSwitchToPro = true
					addCheck("Oracle 大字段兼容性评估", "warn", fmt.Sprintf("检测到 LOB/RAW 列 [%s]，轻量快导 (obclient) 可能截断或产生编码失真，建议切换专业大导数模式 (obdumper)", strings.Join(lobCols, ", ")))
				}
			}
		}
	} else {
		// Whole DB / --all
		objs, err := InspectObjects(ctx, connP, req.Database, []string{"TABLE"})
		if err != nil {
			addCheck("目标库连通性预检", "error", fmt.Sprintf("无法访问库 %s: %v", req.Database, err))
		} else {
			var estTotal int64
			for _, o := range objs {
				estTotal += o.EstRows
			}
			resp.EstimatedRows = estTotal
			addCheck("目标库连通性预检", "ok", fmt.Sprintf("目标库 %s 可访问，包含 %d 张可见表（预估约 %d 行）", req.Database, len(objs), estTotal))
			if engine == "quick" && ob.IsOracleCompat(pc.Tenant.CompatMode) {
				if lobCols, lerr := InspectOracleLOBColumns(ctx, connP, req.Database, nil); lerr == nil && len(lobCols) > 0 {
					resp.SuggestSwitchToPro = true
					addCheck("Oracle 大字段兼容性评估", "warn", fmt.Sprintf("检测到 LOB/RAW 列 [%s]，轻量快导 (obclient) 可能截断或产生编码失真，建议切换专业大导数模式 (obdumper)", strings.Join(lobCols, ", ")))
				}
			}
		}
	}

	return resp, nil
}

func RunLoadPreflight(ctx context.Context, pc PreflightContext, req protocol.TransferLoadReq) (*protocol.TransferPreflightResp, error) {
	resp := &protocol.TransferPreflightResp{OK: true}
	addCheck := func(name, status, msg string) {
		resp.Checks = append(resp.Checks, protocol.TransferPreflightCheck{Name: name, Status: status, Message: ob.WithTenantReconcileHint(msg)})
		if status == "error" {
			resp.OK = false
		} else if status == "warn" {
			resp.HasWarnings = true
		}
	}

	// 1. Env & Role permission check
	if !auth.CanLoadInEnv(pc.Role, pc.Cfg.Env, pc.Cfg.Security.AllowOperatorLoadInProd) {
		addCheck("环境导入权限", "error", fmt.Sprintf("当前环境 (%s) 禁止角色 %s 执行数据导入", pc.Cfg.Env, pc.Role))
	} else {
		addCheck("环境导入权限", "ok", fmt.Sprintf("允许在 %s 环境以 %s 角色执行受控导入", pc.Cfg.Env, pc.Role))
	}

	// 2. Input path & Source meta check
	if err := validateSafePath(req.InputPath); err != nil {
		addCheck("导入源路径校验", "error", err.Error())
	} else if st, err := os.Stat(req.InputPath); err != nil {
		addCheck("导入源路径校验", "error", fmt.Sprintf("导入源不存在或不可读: %v", err))
	} else {
		switch req.SourceType {
		case "dump_dir":
			if !st.IsDir() {
				addCheck("导入源路径校验", "error", fmt.Sprintf("dump_dir 模式要求输入目录，但 %s 是普通文件", req.InputPath))
			} else {
				addCheck("导入源路径校验", "ok", fmt.Sprintf("导入目录可读: %s", req.InputPath))
				if meta, err := ReadDumpSourceMeta(req.InputPath); err == nil {
					resp.SourceMeta = meta
					if meta.ClusterName != pc.Cluster.ClusterName || meta.TenantName != pc.Tenant.TenantName {
						warn := fmt.Sprintf("跨租户导入告警：该目录导出自 [%s] (%s)，即将导入至 [%s]！请务必二次确认目标无误",
							tenantref.Format(meta.ClusterName, meta.TenantName), meta.Database, tenantref.Format(pc.Cluster.ClusterName, pc.Tenant.TenantName))
						resp.CrossTenantWarning = warn
						addCheck("来源指纹比对", "warn", warn)
					} else {
						addCheck("来源指纹比对", "ok", fmt.Sprintf("导出目录来源指纹匹配 [%s]（导出人: %s）", tenantref.Format(meta.ClusterName, meta.TenantName), meta.ExportedBy))
					}
				}
			}
		case "sql_file":
			if !st.IsDir() && !strings.EqualFold(filepath.Ext(req.InputPath), ".sql") {
				addCheck("导入源路径校验", "error", fmt.Sprintf("sql_file 模式文件后缀应为 .sql，当前为 %s", filepath.Ext(req.InputPath)))
			} else {
				addCheck("导入源路径校验", "ok", fmt.Sprintf("SQL 导入源可读: %s", req.InputPath))
			}
		default: // external_csv
			addCheck("导入源路径校验", "ok", fmt.Sprintf("外部文件源可读: %s", req.InputPath))
		}
	}

	// 3. Tool resolution & health
	explicit := ""
	if pc.Role == auth.RoleAdmin {
		explicit = req.ToolVersion
	}
	tv, err := pc.Store.ResolveToolVersion("obloader", explicit, pc.Cluster.BoundToolVersion, pc.Cluster.OBVersion)
	if err != nil {
		addCheck("导数工具与运行时", "error", err.Error())
	} else {
		resp.ResolvedToolTag = tv.VersionTag
		resp.ResolvedToolDir = tv.InstallDir
		if err := checkToolHealth(tv, "obloader"); err != nil {
			addCheck("导数工具与运行时", "error", err.Error())
		} else {
			addCheck("导数工具与运行时", "ok", fmt.Sprintf("obloader %s 就绪 (%s)", tv.VersionTag, tv.InstallDir))
		}
	}

	if ob.ParseMajorVersion(pc.Cluster.OBVersion) < 4 {
		if tv != nil && IsToolVersionAtLeast(tv.VersionTag, 3, 3, 2) {
			addCheck("OB < 4.0 sys 凭据", "ok", fmt.Sprintf("工具 %s (>= V3.3.2) 已自动启用 --no-sys 限制模式（免 sys 租户凭据）", tv.VersionTag))
		} else if !pc.HasSysCred {
			addCheck("OB < 4.0 sys 凭据", "error", fmt.Sprintf("集群 %s 版本为 %s (< 4.0)，请 DBA 执行 obx cluster set-sys，或升级 ob-loader-dumper 至 >= 3.3.2 以免除 sys 依赖", pc.Cluster.ClusterName, pc.Cluster.OBVersion))
		}
	}

	policy, perr := ResolveTransferPolicy(pc.Store)
	if perr != nil {
		addCheck("导出保护策略", "warn", fmt.Sprintf("读取在线策略失败（已回退默认配置）: %v", perr))
	}

	// 4. Compile & high-risk parameter check (also validates < V4.3.7 --remap-table)
	compiled, err := CompileLoadCommand(CompileLoadInput{
		Req:         req,
		Host:        pc.Cluster.OBProxyHost,
		Port:        pc.Cluster.OBProxyPort,
		ClusterName: pc.Cluster.ClusterName,
		TenantName:  pc.Tenant.TenantName,
		CompatMode:  pc.Tenant.CompatMode,
		OBVersion:   pc.Cluster.OBVersion,
		AccountUser: pc.Account.Username,
		SysUser:     pc.SysUser,
		Tool:        tv,
		Role:        pc.Role,
		Cfg:         pc.Cfg,
		Policy:      &policy,
	})
	if err != nil {
		addCheck("参数版本与安全校验", "error", err.Error())
	} else {
		resp.EffectiveThread = compiled.Quota.Thread
		resp.EffectiveMem = compiled.Quota.Mem
		resp.EquivalentCLI = compiled.EquivalentCLI
		msg := fmt.Sprintf("并发 --thread %d，内存 %s；已永久禁绝 7 类高危清表参数", compiled.Quota.Thread, compiled.Quota.Mem)
		if req.ContentMode == "ddl" || req.ContentMode == "ddl_data" {
			if tv != nil && IsToolVersionAtLeast(tv.VersionTag, 4, 3, 7) {
				msg += "；DDL 导入强制附加 --skip-existing-object"
			} else if tv != nil {
				msg += fmt.Sprintf("；obloader %s (< V4.3.7) 不支持 --skip-existing-object，已自动省略（已存在对象将报错且绝不覆盖）", tv.VersionTag)
			}
		}
		addCheck("参数版本与安全校验", "ok", msg)
	}

	// 5. DB connectivity & target table existence check (for pure data load)
	connP := DBConnParams{
		Host:        pc.Cluster.OBProxyHost,
		Port:        pc.Cluster.OBProxyPort,
		ClusterName: pc.Cluster.ClusterName,
		TenantName:  pc.Tenant.TenantName,
		CompatMode:  pc.Tenant.CompatMode,
		Username:    pc.Account.Username,
		Password:    pc.Password,
		Database:    req.Database,
	}
	if req.ContentMode == "data" && len(req.TableNames) > 0 {
		// If remapped, verify target remapped table names
		targetTables := make([]string, 0, len(req.TableNames))
		for _, t := range req.TableNames {
			if mapped, ok := req.RemapTables[t]; ok && strings.TrimSpace(mapped) != "" {
				targetTables = append(targetTables, mapped)
			} else {
				targetTables = append(targetTables, t)
			}
		}
		val, err := ValidateObjects(ctx, connP, req.Database, "TABLE", targetTables)
		if err != nil {
			addCheck("目标表与写入权限预检", "error", fmt.Sprintf("连接目标租户失败: %v", err))
		} else if len(val.Missing) > 0 {
			addCheck("目标表与写入权限预检", "error", fmt.Sprintf("纯数据导入目标表不存在: %s（若需同时建表请选择 ddl_data 模式）", strings.Join(val.Missing, ", ")))
		} else {
			addCheck("目标表与写入权限预检", "ok", fmt.Sprintf("全部 %d 张目标表已就绪", len(val.Valid)))
		}
	} else {
		sess, err := openInspectSession(ctx, connP)
		if err != nil {
			addCheck("目标库连通性预检", "error", fmt.Sprintf("无法连接目标库 %s: %v", req.Database, err))
		} else {
			_ = sess.Close()
			addCheck("目标库连通性预检", "ok", fmt.Sprintf("目标库 %s 连通正常", req.Database))
		}
	}

	return resp, nil
}

func checkToolHealth(tv *protocol.ToolVersionInfo, binName string) error {
	bin := filepath.Join(tv.InstallDir, "bin", binName)
	st, err := os.Stat(bin)
	if err != nil {
		return fmt.Errorf("%s 可执行文件不存在: %s", binName, bin)
	}
	if st.IsDir() || st.Mode()&0o111 == 0 {
		return fmt.Errorf("%s 缺少可执行权限: %s", binName, bin)
	}
	if tv.JavaHome != "" {
		javaBin := filepath.Join(tv.JavaHome, "bin", "java")
		if _, err := os.Stat(javaBin); err != nil {
			return fmt.Errorf("绑定的 JAVA_HOME 无效（找不到 %s）", javaBin)
		}
	} else if ResolveJavaHome("") == "" {
		// Allow static native binaries (e.g. devlab simulator) if java is absent only when bin is ELF/Mach-O,
		// otherwise fail fast with actionable guidance.
		if !IsNativeExecutable(bin) {
			return fmt.Errorf("未配置 JAVA_HOME 且系统中未自动探测到可用的 java（请安装 JDK 8 或在 obx tool 中指定专用 JAVA_HOME）")
		}
	}
	return nil
}

// IsNativeExecutable reports whether path is an ELF or Mach-O native binary rather than a shell wrapper.
func IsNativeExecutable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	if _, err := f.Read(hdr[:]); err != nil {
		return false
	}
	// ELF (\x7fELF) or Mach-O
	if hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		return true
	}
	if (hdr[0] == 0xcf && hdr[1] == 0xfa) || (hdr[0] == 0xfe && hdr[1] == 0xed) {
		return true
	}
	return false
}

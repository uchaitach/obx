package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/search"
	"obtool/internal/tenantref"
	"obtool/internal/transfer"
	"obtool/internal/transfer/quickexport"
	"obtool/internal/tui"
)

func promptLineDefault(prompt, defVal string) (string, bool) {
	val, cancelled, err := tui.PromptInput(prompt, "", "", defVal, nil)
	if err != nil || cancelled {
		return defVal, true
	}
	return val, false
}

func promptLineValidated(title, subtitle, placeholder, defVal string, validate func(string) error) (string, bool) {
	val, cancelled, err := tui.PromptInput(title, subtitle, placeholder, defVal, validate)
	if err != nil || cancelled {
		return defVal, true
	}
	return val, false
}

func validateOptionalInt(minVal int, label string) func(string) error {
	return func(s string) error {
		if s == "" {
			return nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < minVal {
			return fmt.Errorf("%s 需为 >= %d 的整数（或 Ctrl+U 清空恢复默认）", label, minVal)
		}
		return nil
	}
}

func validateOptionalMem(s string) error {
	if s == "" {
		return nil
	}
	u := strings.ToUpper(strings.TrimSpace(s))
	if len(u) < 2 || (u[len(u)-1] != 'G' && u[len(u)-1] != 'M') {
		return fmt.Errorf("格式应类似 2G 或 512M（Ctrl+U 清空可恢复默认）")
	}
	n, err := strconv.Atoi(u[:len(u)-1])
	if err != nil || n <= 0 {
		return fmt.Errorf("内存数值无效，格式应类似 2G 或 512M")
	}
	return nil
}

// runDumpWizard provides a stateful, back-navigable multi-step wizard for both Quick Export and Pro obdumper.
func runDumpWizard(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, preTarget string) error {
	tenants, err := cli.ListTenants(ctx)
	if err != nil {
		return err
	}
	if len(tenants) == 0 {
		return fmt.Errorf("当前没有已纳管的租户，无法导出")
	}

	req := protocol.TransferDumpReq{
		Engine:       "quick",
		ContentMode:  "data",
		Format:       "xlsx",
		FileEncoding: "UTF-8",
	}
	var selectedTenant *protocol.TenantSummary
	var cachedObjs []protocol.DBObjectInfo

	if preTarget != "" {
		if kind, single, _ := search.ResolveTarget(tenants, preTarget); kind == search.ResolveSingle && single != nil {
			selectedTenant = single
			req.ClusterName = single.ClusterName
			req.TenantName = single.TenantName
		}
	}

	breadcrumb := func(stepIdx, total int) string {
		parts := []string{fmt.Sprintf("[%d/%d]", stepIdx, total)}
		if req.Engine == "quick" {
			parts = append(parts, "模式: 轻量快导")
		} else {
			parts = append(parts, "模式: 专业obdumper")
		}
		if req.ClusterName != "" {
			parts = append(parts, fmt.Sprintf("目标: %s", tenantref.Format(req.ClusterName, req.TenantName)))
		}
		if req.AccountTarget != "" {
			parts = append(parts, "账号: "+req.AccountTarget)
		}
		if req.Database != "" {
			parts = append(parts, "库: "+req.Database)
		}
		if req.AllObjects {
			parts = append(parts, "对象: 整库")
		} else if len(req.ObjectNames) > 0 {
			parts = append(parts, fmt.Sprintf("表: %d张", len(req.ObjectNames)))
		}
		return strings.Join(parts, " · ")
	}

	step := 0
	for {
		switch step {
		case 0: // Step 1: Engine selection
			maxRows := prof.QuickExportMaxRows
			if maxRows <= 0 {
				maxRows = 100000
			}
			opts := []tui.Option{
				{ID: "quick", Label: "轻量所见即所得快导（推荐日常备份/拉数）", Detail: fmt.Sprintf("Excel(.xlsx)/CSV/SQL/MD/TXT/JSON，零JVM，上限 %d 行", maxRows)},
				{ID: "obdumper", Label: "专业大导数引擎（obdumper）", Detail: "百万级流式分片、DDL结构、整库/视图/存储过程"},
			}
			sel, err := tui.SelectOne("数据导出向导 — 选择导出模式", "[1/5] 按 Enter 下一步，Esc 退出", opts, false)
			if err != nil {
				return err
			}
			if sel == nil {
				return nil
			}
			if req.Engine != sel.ID {
				req.Engine = sel.ID
				if req.Engine == "quick" {
					req.Format = "xlsx"
					req.AllObjects = false
					if req.ContentMode == "ddl" || req.ContentMode == "ddl_data" {
						req.ContentMode = "data"
					}
				} else {
					req.Format = "csv"
				}
				req.OutputPath = ""
			}
			step = 1

		case 1: // Step 2: Target tenant & account
			t := selectedTenant
			if t == nil || preTarget == "" {
				picked, err := tui.PickTenantInteractive("数据导出向导 — 选择目标租户 ("+breadcrumb(2, 5)+")", tenants, "")
				if err != nil {
					return err
				}
				if picked == nil {
					step = 0
					continue
				}
				t = picked
			}
			acc, err := tui.PickAccountInteractive(*t, prof.AllowedAccountRoles)
			if err != nil {
				return err
			}
			if acc == nil {
				selectedTenant = nil
				preTarget = ""
				step = 0
				continue
			}
			if selectedTenant == nil || selectedTenant.ClusterName != t.ClusterName || selectedTenant.TenantName != t.TenantName || req.AccountTarget != acc.Username {
				cachedObjs = nil
				req.Database = ""
				req.ObjectNames = nil
				req.WeakReadOverride = nil
				req.WeakRead = prof.Env == "prod" && (prof.Role == auth.RoleViewer || strings.EqualFold(acc.RoleType, "readonly"))
			}
			selectedTenant = t
			req.ClusterName = t.ClusterName
			req.TenantName = t.TenantName
			req.AccountTarget = acc.Username
			step = 2

		case 2: // Step 3: Target database / schema (live query with global filter & show-all toggle)
			pickedDB, back, err := pickDatabaseInteractive(
				ctx, cli,
				"数据导出向导 — 选择目标库/Schema",
				breadcrumb(3, 5)+" | Esc 返回上一步",
				req.ClusterName, req.TenantName, req.AccountTarget, req.Database,
			)
			if err != nil {
				return err
			}
			if back {
				step = 1
				continue
			}
			if req.Database != pickedDB {
				cachedObjs = nil
				req.ObjectNames = nil
			}
			req.Database = pickedDB
			step = 3

		case 3: // Step 4: Content mode & Objects (with Defense Line 1 real-time validation)
			ok, err := wizardDumpStepContentAndObjects(ctx, cli, &req, &cachedObjs, breadcrumb(4, 5))
			if err != nil {
				return err
			}
			if !ok {
				step = 2
				continue
			}
			step = 4

		case 4: // Step 5: Format, Output Path & Advanced options
			ok, err := wizardDumpStepFormatAndPath(&req, prof, breadcrumb(5, 5))
			if err != nil {
				return err
			}
			if !ok {
				step = 3
				continue
			}
			step = 5

		case 5: // Step 6: Preflight Check & Confirmation Card (with in-place edit)
			tui.InlineStatus("正在执行一站式前置预检（对象权限 / 磁盘空间 / 工具链 / 行数估算）...")
			pf, err := cli.TransferPreflight(ctx, protocol.TransferPreflightReq{
				TaskType: "dump",
				Dump:     &req,
			})
			tui.ClearInlineStatus()
			if err != nil {
				fmt.Fprintf(os.Stderr, "\n[!] 预检接口调用失败: %v\n", err)
				pauseBeforeMenu()
				step = 4
				continue
			}
			printPreflightSummary("导出", pf, req.ClusterName, req.TenantName, req.Database, req.OutputPath)

			var opts []tui.Option
			if pf.OK {
				opts = append(opts,
					tui.Option{ID: "run_fg", Label: "立即执行（前台紧凑进度观察，按 b 可无损转后台）"},
					tui.Option{ID: "run_bg", Label: "提交至后台静默执行（立即返回任务 ID）"},
				)
			}
			if pf.SuggestSwitchToPro && req.Engine == "quick" {
				opts = append(opts, tui.Option{ID: "switch_pro", Label: "★ 一键切换为专业大导数模式 (obdumper)", Detail: "解决超轻量上限问题，保留已选库与对象"})
			}
			opts = append(opts,
				tui.Option{ID: "edit_objects", Label: "原地修改：导出内容 / 对象 / 条件"},
				tui.Option{ID: "edit_format", Label: "原地修改：导出格式 / 路径 / 高级参数"},
				tui.Option{ID: "back", Label: "返回上一步"},
				tui.Option{ID: "cancel", Label: "取消导出"},
			)
			sel, err := tui.SelectOne("导出确认与操作", "请核对预检结果与等价 CLI（可原地微调后直回此页）", opts, false)
			if err != nil {
				return err
			}
			if sel == nil || sel.ID == "back" {
				step = 4
				continue
			}
			switch sel.ID {
			case "cancel":
				return nil
			case "switch_pro":
				req.Engine = "obdumper"
				req.Format = "csv"
				req.OutputPath = defaultDumpOutputPath(prof, req)
				continue
			case "edit_objects":
				_, err := wizardDumpStepContentAndObjects(ctx, cli, &req, &cachedObjs, breadcrumb(4, 5))
				if err != nil {
					return err
				}
				continue
			case "edit_format":
				_, err := wizardDumpStepFormatAndPath(&req, prof, breadcrumb(5, 5))
				if err != nil {
					return err
				}
				continue
			case "run_fg", "run_bg":
				req.Background = sel.ID == "run_bg"
				task, err := cli.StartDump(ctx, req)
				if err != nil {
					fmt.Fprintf(os.Stderr, "\n[✗] 启动导出任务失败: %v\n", err)
					pauseBeforeMenu()
					continue
				}
				if req.Background {
					fmt.Fprintf(os.Stderr, "\n✓ 导出任务已提交至后台运行\n")
					fmt.Fprintf(os.Stderr, "  任务 ID  : %s\n", task.ID)
					fmt.Fprintf(os.Stderr, "  输出路径 : %s\n", task.OutputOrInput)
					fmt.Fprintf(os.Stderr, "  查看日志 : obx task logs %s\n", task.ID)
					printCLITip(pf.EquivalentCLI)
					pauseBeforeMenu()
					return nil
				}
				if err := watchTransferTask(ctx, cli, task.ID, req.Verbose); err != nil {
					return err
				}
				printCLITip(pf.EquivalentCLI)
				pauseBeforeMenu()
				return nil
			}
		}
	}
}

func wizardDumpStepContentAndObjects(ctx context.Context, cli *client.Client, req *protocol.TransferDumpReq, cachedObjs *[]protocol.DBObjectInfo, crumb string) (bool, error) {
	var modeOpts []tui.Option
	if req.Engine == "quick" {
		modeOpts = []tui.Option{
			{ID: "data", Label: "表数据导出（单表或多表，.xlsx 自动分 Sheet）"},
			{ID: "query", Label: "自定义 SELECT 查询结果导出（所见即所得）"},
		}
	} else {
		modeOpts = []tui.Option{
			{ID: "data", Label: "仅导出表数据 (--csv / --sql / --cut)"},
			{ID: "ddl", Label: "仅导出对象结构 DDL (--ddl)"},
			{ID: "ddl_data", Label: "同时导出结构 DDL + 表数据"},
			{ID: "query", Label: "自定义 --query-sql 查询结果导出"},
		}
	}
	selMode, err := tui.SelectOne("数据导出向导 — 选择导出内容类型", crumb+" | Esc 返回上一步", modeOpts, false)
	if err != nil {
		return false, err
	}
	if selMode == nil {
		return false, nil
	}
	req.ContentMode = selMode.ID

	if req.ContentMode == "query" {
		req.AllObjects = false
		req.ObjectNames = nil
		q, back := promptLineDefault("请输入 SELECT 查询语句", req.QuerySQL)
		if back {
			return false, nil
		}
		if strings.TrimSpace(q) == "" {
			fmt.Fprintln(os.Stderr, "SQL 不能为空。")
			return false, nil
		}
		req.QuerySQL = q
		return true, nil
	}

	req.QuerySQL = ""
	// Object selection method
	pickOpts := []tui.Option{
		{ID: "list_multi", Label: "从库中实时拉取并多选表（推荐，自动过滤不可见表）"},
		{ID: "paste", Label: "手工输入 / 粘贴表名清单（逗号分隔，当场连库校验存在性）"},
	}
	if req.Engine != "quick" {
		pickOpts = append(pickOpts, tui.Option{ID: "all", Label: "导出整库全部对象 (--all)"})
	}
	selPick, err := tui.SelectOne("数据导出向导 — 选择对象方式", crumb+" | Esc 返回上一步", pickOpts, false)
	if err != nil {
		return false, err
	}
	if selPick == nil {
		return false, nil
	}

	switch selPick.ID {
	case "all":
		req.AllObjects = true
		req.ObjectNames = nil
		req.ObjectTypes = nil
		ex, back := promptLineDefault("排除的表名 (可选，逗号分隔，回车跳过)", strings.Join(req.ExcludeTables, ","))
		if back {
			return false, nil
		}
		req.ExcludeTables = splitCSVNonEmpty(ex)
		return true, nil

	case "list_multi":
		req.AllObjects = false
		if len(*cachedObjs) == 0 {
			tui.InlineStatus(fmt.Sprintf("正在连库查询 %s 中的可见对象...", req.Database))
			resp, err := cli.InspectObjects(ctx, protocol.InspectObjectsReq{
				ClusterName:   req.ClusterName,
				TenantName:    req.TenantName,
				AccountTarget: req.AccountTarget,
				Database:      req.Database,
				ObjectTypes:   []string{"TABLE"},
			})
			tui.ClearInlineStatus()
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] 拉取对象列表失败: %v，将转手工输入\n", err)
			} else {
				*cachedObjs = resp.Objects
			}
		}
		if len(*cachedObjs) == 0 {
			fmt.Fprintln(os.Stderr, "该库未查询到可见表，请尝试手工输入表名。")
			return false, nil
		}
		initSel := make(map[string]bool)
		for _, n := range req.ObjectNames {
			initSel[n] = true
		}
		opts := make([]tui.Option, 0, len(*cachedObjs))
		for _, o := range *cachedObjs {
			detail := o.ObjectType
			if o.EstRows > 0 {
				detail += fmt.Sprintf(" · 约 %d 行", o.EstRows)
			}
			opts = append(opts, tui.Option{ID: o.ObjectName, Label: o.ObjectName, Detail: detail})
		}
		chosen, canceled, err := tui.SelectMultiRequired("勾选需要导出的表", crumb, opts, initSel)
		if err != nil {
			return false, err
		}
		if canceled || len(chosen) == 0 {
			return false, nil
		}
		names := make([]string, 0, len(chosen))
		for _, c := range chosen {
			names = append(names, c.ID)
		}
		req.ObjectNames = names
		req.ObjectTypes = []string{"TABLE"}

	case "paste":
		req.AllObjects = false
		for {
			raw, back := promptLineDefault("请输入表名（多个用逗号分隔）", strings.Join(req.ObjectNames, ","))
			if back {
				return false, nil
			}
			names := splitCSVNonEmpty(raw)
			if len(names) == 0 {
				fmt.Fprintln(os.Stderr, "至少输入一张表名。")
				continue
			}
			tui.InlineStatus("正在连库校验表是否存在及有访问权限...")
			vResp, err := cli.ValidateObjects(ctx, protocol.ValidateObjectsReq{
				ClusterName:   req.ClusterName,
				TenantName:    req.TenantName,
				AccountTarget: req.AccountTarget,
				Database:      req.Database,
				ObjectType:    "TABLE",
				ObjectNames:   names,
			})
			tui.ClearInlineStatus()
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] 实时校验失败: %v\n", err)
				req.ObjectNames = names
				req.ObjectTypes = []string{"TABLE"}
				break
			}
			if len(vResp.Missing) > 0 {
				fmt.Fprintf(os.Stderr, "\n\033[31m[✗] 发现 %d 张表不存在或当前账号无权限: %s\033[0m\n", len(vResp.Missing), strings.Join(vResp.Missing, ", "))
				if len(vResp.Valid) > 0 {
					var validNames []string
					for _, v := range vResp.Valid {
						validNames = append(validNames, v.ObjectName)
					}
					fmt.Fprintf(os.Stderr, "\033[32m[✓] 校验通过 %d 张表: %s\033[0m\n", len(validNames), strings.Join(validNames, ", "))
					fixOpts := []tui.Option{
						{ID: "keep_valid", Label: fmt.Sprintf("仅保留有效表继续 (%d 张)", len(validNames))},
						{ID: "reenter", Label: "重新输入修正表名"},
						{ID: "back", Label: "返回上一步"},
					}
					fix, _ := tui.SelectOne("检测到缺失对象，请选择处理方式", "", fixOpts, false)
					if fix == nil || fix.ID == "back" {
						return false, nil
					}
					if fix.ID == "keep_valid" {
						req.ObjectNames = validNames
						req.ObjectTypes = []string{"TABLE"}
						break
					}
					continue
				}
				continue
			}
			validNames := make([]string, 0, len(vResp.Valid))
			for _, v := range vResp.Valid {
				validNames = append(validNames, v.ObjectName)
			}
			fmt.Fprintf(os.Stderr, "\033[32m[✓] 全部 %d 张表校验通过。\033[0m\n", len(validNames))
			req.ObjectNames = validNames
			req.ObjectTypes = []string{"TABLE"}
			break
		}
	}
	return true, nil
}

func wizardDumpStepFormatAndPath(req *protocol.TransferDumpReq, prof *protocol.SessionProfile, crumb string) (bool, error) {
	if req.Engine == "quick" {
		fmtOpts := []tui.Option{
			{ID: "xlsx", Label: "Excel 工作簿 (.xlsx) [推荐]", Detail: "标准 OpenXML，表头加粗筛选冻结，多表自动分 Sheet"},
			{ID: "csv", Label: "通用 CSV (.csv)", Detail: "自动带 UTF-8 BOM，Excel/WPS 双击打开中文不乱码"},
			{ID: "sql", Label: "单文件 SQL (.sql)", Detail: "批量 INSERT INTO 语句，可选附带建表 DDL"},
			{ID: "md", Label: "Markdown 表格 (.md)", Detail: "适合贴入文档、工单与飞书/企微"},
			{ID: "txt", Label: "等宽对齐文本 (.txt)", Detail: "ASCII 边框表格，所见即所得"},
			{ID: "json", Label: "JSON 数组 (.json)", Detail: "结构化数据，方便脚本二次消费"},
		}
		selFmt, err := tui.SelectOne("数据导出向导 — 选择轻量导出格式", crumb+" | Esc 返回上一步", fmtOpts, false)
		if err != nil {
			return false, err
		}
		if selFmt == nil {
			return false, nil
		}
		if req.Format != selFmt.ID {
			req.Format = selFmt.ID
			req.OutputPath = ""
		}
		if req.Format == "sql" {
			ddlOpts := []tui.Option{
				{ID: "yes", Label: "附带建表 DDL (SHOW CREATE TABLE) + INSERT 数据"},
				{ID: "no", Label: "仅导出 INSERT INTO 数据语句"},
			}
			selDDL, _ := tui.SelectOne("SQL 文件是否包含建表语句？", crumb, ddlOpts, false)
			if selDDL == nil {
				return false, nil
			}
			req.IncludeDDLInSQL = selDDL.ID == "yes"
		}
	} else if req.ContentMode != "ddl" {
		fmtOpts := []tui.Option{
			{ID: "csv", Label: "CSV 文本 (--csv) [推荐]", Detail: "高吞吐通用格式，可被 obloader 高速回灌"},
			{ID: "sql", Label: "SQL 语句 (--sql)", Detail: "标准 INSERT SQL 文件"},
			{ID: "cut", Label: "自定义分隔符 (--cut)", Detail: "支持多字符分隔符"},
		}
		selFmt, err := tui.SelectOne("数据导出向导 — 选择专业导出格式", crumb+" | Esc 返回上一步", fmtOpts, false)
		if err != nil {
			return false, err
		}
		if selFmt == nil {
			return false, nil
		}
		req.Format = selFmt.ID
	} else {
		req.Format = "ddl"
	}

	if req.OutputPath == "" {
		req.OutputPath = defaultDumpOutputPath(prof, *req)
	}
	pathSubtitle := crumb
	if prof != nil && prof.EnforceExportDir && prof.DefaultExportDir != "" && prof.Role != auth.RoleAdmin {
		pathSubtitle = fmt.Sprintf("%s | 安全策略锁定仅可导出到 %s 内", crumb, prof.DefaultExportDir)
	}
	outPath, back := promptLineValidated("请输入导出保存路径", pathSubtitle, "输入导出文件或目录路径", req.OutputPath, validateNonEmpty("导出保存路径"))
	if back {
		return false, nil
	}
	absOut, err := filepath.Abs(outPath)
	if err == nil {
		outPath = absOut
	}
	req.OutputPath = outPath

	// Collapsed advanced options (applicable to both quick and obdumper)
	hasWhere := req.ContentMode == "data" || req.ContentMode == "ddl_data"
	hasAdvanced := req.Engine != "quick" || hasWhere || prof.Role != auth.RoleViewer
	if hasAdvanced {
		for {
			advDetail := "WHERE 条件 / 弱读"
			if req.Engine != "quick" {
				advDetail = "WHERE 条件 / 并发 --thread / 内存 / 编码 / 弱读 / 压缩 / 分隔符"
			}
			advOpts := []tui.Option{
				{ID: "default", Label: "使用当前安全参数直接进入预检 [推荐]", Detail: dumpAdvancedSummary(*req, prof.Role)},
				{ID: "advanced", Label: "展开高级参数配置面板", Detail: advDetail},
			}
			selAdv, err := tui.SelectOne("高级参数配置（默认折叠）", crumb+" | Esc 返回上一步", advOpts, false)
			if err != nil {
				return false, err
			}
			if selAdv == nil {
				return false, nil
			}
			if selAdv.ID == "default" {
				break
			}
			done, err := editDumpAdvancedOptions(req, prof, crumb)
			if err != nil {
				return false, err
			}
			if done {
				break
			}
		}
	}
	return true, nil
}

func dumpAdvancedSummary(req protocol.TransferDumpReq, role auth.Role) string {
	var parts []string
	if req.Where != "" {
		parts = append(parts, "WHERE已设")
	}
	if req.Engine != "quick" {
		if req.Thread > 0 {
			parts = append(parts, fmt.Sprintf("thread=%d", req.Thread))
		} else {
			parts = append(parts, "thread=默认")
		}
		if req.Mem != "" {
			parts = append(parts, "mem="+req.Mem)
		}
		enc := req.FileEncoding
		if enc == "" {
			enc = "UTF-8"
		}
		parts = append(parts, enc)
		if req.Compress {
			parts = append(parts, "gzip")
		}
	}
	if role != auth.RoleViewer && req.WeakRead {
		parts = append(parts, "weak-read")
	}
	if len(parts) == 0 {
		return "保守并发/内存配额、UTF-8 编码"
	}
	return strings.Join(parts, " · ")
}

func displayValOrDefault(val, def string) string {
	if strings.TrimSpace(val) == "" {
		return def
	}
	return val
}

func onOffLabel(b bool) string {
	if b {
		return "开启"
	}
	return "关闭"
}

func editDumpAdvancedOptions(req *protocol.TransferDumpReq, prof *protocol.SessionProfile, crumb string) (bool, error) {
	for {
		var opts []tui.Option
		opts = append(opts, tui.Option{ID: "__done__", Label: "[✓ 完成高级配置，进入预检]", IsAction: true})

		if req.ContentMode == "data" || req.ContentMode == "ddl_data" {
			opts = append(opts, tui.Option{
				ID:     "where",
				Label:  "WHERE 过滤条件",
				Detail: displayValOrDefault(req.Where, "(未设置，Ctrl+U 可清空)"),
			})
		}
		if prof.Role != auth.RoleViewer {
			opts = append(opts, tui.Option{
				ID:     "weak_read",
				Label:  "弱一致性读 (--weak-read)",
				Detail: onOffLabel(req.WeakRead) + " (按 Enter 一键切换)",
			})
		}
		if req.Engine != "quick" {
			opts = append(opts,
				tui.Option{ID: "thread", Label: "并发线程数 (--thread)", Detail: displayValOrDefault(intStrOrEmpty(req.Thread), "角色安全默认")},
				tui.Option{ID: "mem", Label: "JVM 内存上限 (--mem)", Detail: displayValOrDefault(req.Mem, "角色安全默认")},
				tui.Option{ID: "encoding", Label: "文件编码 (--file-encoding)", Detail: displayValOrDefault(req.FileEncoding, "UTF-8") + " (按 Enter 切换 UTF-8 / GBK)"},
				tui.Option{ID: "compress", Label: "GZIP 压缩 (--compress)", Detail: onOffLabel(req.Compress) + " (按 Enter 一键切换)"},
			)
			if req.Format == "csv" || req.Format == "cut" {
				opts = append(opts,
					tui.Option{ID: "splitter", Label: "列分隔符 (--column-splitter)", Detail: displayValOrDefault(req.ColumnSplitter, "工具默认")},
					tui.Option{ID: "quote", Label: "列包围符 (--column-quote)", Detail: displayValOrDefault(req.ColumnQuote, "工具默认")},
				)
			}
		}

		sel, err := tui.SelectOne("导出高级参数配置", crumb+" | 选择参数修改/切换，Esc 返回", opts, false)
		if err != nil {
			return false, err
		}
		if sel == nil {
			return false, nil
		}
		switch sel.ID {
		case "__done__":
			return true, nil
		case "where":
			if w, b := promptLineValidated("WHERE 过滤条件", "不带 WHERE 关键字；Ctrl+U 清空后回车可取消过滤", "如: created_at >= '2026-01-01'", req.Where, nil); !b {
				req.Where = w
			}
		case "weak_read":
			req.WeakRead = !req.WeakRead
			v := req.WeakRead
			req.WeakReadOverride = &v
		case "thread":
			if tStr, b := promptLineValidated("并发线程数 --thread", "Ctrl+U 清空恢复角色安全默认配额", "输入正整数，如 4", intStrOrEmpty(req.Thread), validateOptionalInt(1, "并发线程数")); !b {
				if tStr == "" {
					req.Thread = 0
				} else if n, err := strconv.Atoi(tStr); err == nil {
					req.Thread = n
				}
			}
		case "mem":
			if mStr, b := promptLineValidated("JVM 内存上限 --mem", "如 2G / 4G / 512M；Ctrl+U 清空恢复默认", "如: 2G", req.Mem, validateOptionalMem); !b {
				req.Mem = strings.ToUpper(mStr)
			}
		case "encoding":
			if strings.EqualFold(req.FileEncoding, "GBK") {
				req.FileEncoding = "UTF-8"
			} else {
				req.FileEncoding = "GBK"
			}
		case "compress":
			req.Compress = !req.Compress
		case "splitter":
			if sp, b := promptLineValidated("列分隔符 --column-splitter", "Ctrl+U 清空恢复默认", "如: , 或 |", req.ColumnSplitter, nil); !b {
				req.ColumnSplitter = sp
			}
		case "quote":
			if qt, b := promptLineValidated("列包围符 --column-quote", "Ctrl+U 清空恢复默认", `如: " 或 '`, req.ColumnQuote, nil); !b {
				req.ColumnQuote = qt
			}
		}
	}
}

func defaultDumpOutputPath(prof *protocol.SessionProfile, req protocol.TransferDumpReq) string {
	ts := time.Now().Format("20060102_150405")
	baseDir := ""
	if prof != nil && strings.TrimSpace(prof.DefaultExportDir) != "" {
		baseDir = strings.TrimSpace(prof.DefaultExportDir)
	}
	if baseDir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			baseDir = "/tmp"
		} else {
			baseDir = cwd
		}
	}
	safeBase := fmt.Sprintf("%s_%s_%s", req.TenantName, req.Database, ts)
	if req.Engine == "quick" {
		ext := req.Format
		if ext == "" {
			ext = "xlsx"
		}
		return filepath.Join(baseDir, safeBase+"."+ext)
	}
	return filepath.Join(baseDir, "dump_"+safeBase)
}

// runLoadWizard provides a stateful, back-navigable safe load wizard with cross-tenant warning & typed confirmation.
func runLoadWizard(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile, preTarget string) error {
	if !prof.CanLoad {
		return fmt.Errorf("当前环境 (%s) 角色 %s 无数据导入权限（生产环境默认仅限 root 执行）", prof.Env, prof.Role)
	}
	tenants, err := cli.ListTenants(ctx)
	if err != nil {
		return err
	}
	if len(tenants) == 0 {
		return fmt.Errorf("当前没有已纳管的租户，无法导入")
	}

	req := protocol.TransferLoadReq{
		SourceType:   "dump_dir",
		ContentMode:  "data",
		Format:       "csv",
		FileEncoding: "UTF-8",
		RemapTables:  make(map[string]string),
	}
	var selectedTenant *protocol.TenantSummary
	if preTarget != "" {
		if kind, single, _ := search.ResolveTarget(tenants, preTarget); kind == search.ResolveSingle && single != nil {
			selectedTenant = single
			req.ClusterName = single.ClusterName
			req.TenantName = single.TenantName
		}
	}

	step := 0
	for {
		switch step {
		case 0: // Source type & path
			srcOpts := []tui.Option{
				{ID: "dump_dir", Label: "obx dump 导出的整目录（推荐）", Detail: "自动识别来源指纹 .obx_dump_meta.json 并核对跨租户风险"},
				{ID: "external_csv", Label: "第三方外部 CSV / CUT 文件", Detail: "支持指定目标表、--remap-table、编码、跳表头与容错限流"},
				{ID: "sql_file", Label: "单/多 .sql 脚本文件", Detail: "安全追加导入 SQL 数据或结构"},
			}
			selSrc, err := tui.SelectOne("数据导入向导 — 选择导入源类型", "[1/4] 永久禁止 7 类清表覆盖参数 | Esc 退出", srcOpts, false)
			if err != nil {
				return err
			}
			if selSrc == nil {
				return nil
			}
			req.SourceType = selSrc.ID
			switch req.SourceType {
			case "sql_file":
				req.Format = "sql"
			default:
				req.Format = "csv"
			}
			p, back := promptLineDefault("请输入导入源目录或文件路径", req.InputPath)
			if back {
				continue
			}
			if abs, err := filepath.Abs(p); err == nil {
				p = abs
			}
			if _, err := os.Stat(p); err != nil {
				fmt.Fprintf(os.Stderr, "[!] 路径不可访问: %v\n", err)
				continue
			}
			req.InputPath = p
			if req.SourceType == "dump_dir" {
				if meta, err := transfer.ReadDumpSourceMeta(p); err == nil {
					fmt.Fprintf(os.Stderr, "\n[来源指纹] 该目录导出自 %s (库: %s, 格式: %s, 导出人: %s)\n",
						tenantref.Format(meta.ClusterName, meta.TenantName), meta.Database, meta.Format, meta.ExportedBy)
					if meta.Format != "" {
						req.Format = meta.Format
					}
					if meta.ContentMode != "" && meta.ContentMode != "query" {
						req.ContentMode = meta.ContentMode
					}
				}
			}
			step = 1

		case 1: // Target tenant, account, database
			t := selectedTenant
			if t == nil || preTarget == "" {
				picked, err := tui.PickTenantInteractive("数据导入向导 — 选择【导入目标】租户 ([2/4])", tenants, "")
				if err != nil {
					return err
				}
				if picked == nil {
					step = 0
					continue
				}
				t = picked
			}
			acc, err := tui.PickAccountInteractive(*t, prof.AllowedAccountRoles)
			if err != nil {
				return err
			}
			if acc == nil {
				selectedTenant = nil
				preTarget = ""
				step = 0
				continue
			}
			selectedTenant = t
			req.ClusterName = t.ClusterName
			req.TenantName = t.TenantName
			req.AccountTarget = acc.Username

			pickedDB, back, err := pickDatabaseInteractive(
				ctx, cli,
				"数据导入向导 — 选择目标库/Schema",
				"[2/4] 目标: "+tenantref.Format(req.ClusterName, req.TenantName),
				req.ClusterName, req.TenantName, req.AccountTarget, req.Database,
			)
			if err != nil {
				return err
			}
			if back {
				step = 0
				continue
			}
			req.Database = pickedDB
			step = 2

		case 2: // Content mode, tables, remap & advanced options
			modeOpts := []tui.Option{
				{ID: "data", Label: "仅导入数据（要求目标表已存在）"},
				{ID: "ddl", Label: "仅导入结构 DDL（强制 --skip-existing-object）"},
				{ID: "ddl_data", Label: "导入结构 DDL + 数据（强制 --skip-existing-object）"},
			}
			selMode, err := tui.SelectOne("数据导入向导 — 选择导入内容模式", "[3/4] Esc 返回上一步", modeOpts, false)
			if err != nil {
				return err
			}
			if selMode == nil {
				step = 1
				continue
			}
			req.ContentMode = selMode.ID

			tblStr, back := promptLineDefault("指定导入表名 (逗号分隔；留空按源目录整库 --all 导入)", strings.Join(req.TableNames, ","))
			if back {
				step = 1
				continue
			}
			req.TableNames = splitCSVNonEmpty(tblStr)

			goBack := false
			for {
				advOpts := []tui.Option{
					{ID: "default", Label: "使用当前安全参数直接进入预检 [推荐]", Detail: loadAdvancedSummary(req)},
					{ID: "advanced", Label: "展开高级导入参数配置面板", Detail: "表名映射 --remap-table / 跳表头 / 编码 / 容错与限流 / 并发"},
				}
				selAdv, err := tui.SelectOne("高级导入参数（默认折叠）", "[3/4] | Esc 返回上一步", advOpts, false)
				if err != nil {
					return err
				}
				if selAdv == nil {
					goBack = true
					break
				}
				if selAdv.ID == "default" {
					break
				}
				done, err := editLoadAdvancedOptions(&req)
				if err != nil {
					return err
				}
				if done {
					break
				}
			}
			if goBack {
				step = 1
				continue
			}
			step = 3

		case 3: // Preflight + Red Banner + Mandatory Typed Confirmation
			tui.InlineStatus("正在执行导入前一站式预检...")
			pf, err := cli.TransferPreflight(ctx, protocol.TransferPreflightReq{
				TaskType: "load",
				Load:     &req,
			})
			tui.ClearInlineStatus()
			if err != nil {
				fmt.Fprintf(os.Stderr, "\n[!] 预检调用失败: %v\n", err)
				pauseBeforeMenu()
				step = 2
				continue
			}
			printPreflightSummary("导入", pf, req.ClusterName, req.TenantName, req.Database, req.InputPath)
			fmt.Fprintf(os.Stderr, "\n\033[1;31m══════════════════════════════════════════════════════════\033[0m\n")
			fmt.Fprintf(os.Stderr, "\033[1;31m  [写入目标核对] 租户#集群: %s | 库: %s | 账号: %s\033[0m\n", tenantref.Format(req.ClusterName, req.TenantName), req.Database, req.AccountTarget)
			if selectedTenant != nil && selectedTenant.Alias != "" {
				fmt.Fprintf(os.Stderr, "\033[1;31m  [业务系统别名] %s\033[0m\n", selectedTenant.Alias)
			}
			if pf.CrossTenantWarning != "" {
				fmt.Fprintf(os.Stderr, "\033[1;31m  [!!! 跨租户警告] %s\033[0m\n", pf.CrossTenantWarning)
			}
			fmt.Fprintf(os.Stderr, "\033[1;31m══════════════════════════════════════════════════════════\033[0m\n")

			var opts []tui.Option
			if pf.OK {
				opts = append(opts,
					tui.Option{ID: "run_fg", Label: "确认无误，进入手打目标确认并前台执行"},
					tui.Option{ID: "run_bg", Label: "确认无误，进入手打目标确认并后台执行"},
				)
			}
			opts = append(opts,
				tui.Option{ID: "edit_src", Label: "原地修改：导入源路径"},
				tui.Option{ID: "edit_opts", Label: "原地修改：内容模式 / 表名 / 高级项"},
				tui.Option{ID: "cancel", Label: "取消导入"},
			)
			sel, err := tui.SelectOne("导入最终确认", "执行前必须手工输入目标 <tenant#cluster> 二次核验", opts, false)
			if err != nil {
				return err
			}
			if sel == nil || sel.ID == "cancel" {
				return nil
			}
			switch sel.ID {
			case "edit_src":
				step = 0
				continue
			case "edit_opts":
				step = 2
				continue
			case "run_fg", "run_bg":
				expected := tenantref.Format(req.ClusterName, req.TenantName)
				ok, cerr := tui.PromptTypedConfirm("数据导入最终确认", "即将向目标租户写入数据，请核对上方预检结论。",
					expected, tenantref.Legacy(req.ClusterName, req.TenantName))
				if cerr != nil || !ok {
					fmt.Fprintln(os.Stderr, "已取消导入。")
					pauseBeforeMenu()
					continue
				}
				req.ConfirmTarget = expected
				req.Background = sel.ID == "run_bg"
				task, err := cli.StartLoad(ctx, req)
				if err != nil {
					fmt.Fprintf(os.Stderr, "\n[✗] 启动导入任务失败: %v\n", err)
					pauseBeforeMenu()
					continue
				}
				if req.Background {
					fmt.Fprintf(os.Stderr, "\n✓ 导入任务已提交至后台运行\n")
					fmt.Fprintf(os.Stderr, "  任务 ID  : %s\n", task.ID)
					fmt.Fprintf(os.Stderr, "  查看日志 : obx task logs %s\n", task.ID)
					printCLITip(pf.EquivalentCLI)
					pauseBeforeMenu()
					return nil
				}
				if err := watchTransferTask(ctx, cli, task.ID, req.Verbose); err != nil {
					return err
				}
				printCLITip(pf.EquivalentCLI)
				pauseBeforeMenu()
				return nil
			}
		}
	}
}

func printPreflightSummary(opLabel string, pf *protocol.TransferPreflightResp, cluster, tenant, db, path string) {
	fmt.Fprintf(os.Stderr, "\n── %s前置预检报告 (%s · %s) ─────────────────────\n", opLabel, tenantref.Format(cluster, tenant), db)
	for _, c := range pf.Checks {
		icon := "\033[32m✓\033[0m"
		if c.Status == "warn" {
			icon = "\033[33m!\033[0m"
		} else if c.Status == "error" {
			icon = "\033[31m✗\033[0m"
		}
		fmt.Fprintf(os.Stderr, "  %s %-20s %s\n", icon, c.Name, c.Message)
	}
	fmt.Fprintf(os.Stderr, "  路径   : %s\n", path)
	if pf.ResolvedToolTag != "" {
		fmt.Fprintf(os.Stderr, "  引擎   : %s (并发=%d, 内存=%s)\n", pf.ResolvedToolTag, pf.EffectiveThread, pf.EffectiveMem)
	}
	if pf.EquivalentCLI != "" {
		fmt.Fprintf(os.Stderr, "  CLI    : \033[2m%s\033[0m\n", pf.EquivalentCLI)
	}
}

// watchTransferTask shows a clean 4-6 line in-place progress panel.
// Supports pressing 'b' to detach losslessly to background, and Ctrl-C for a 3-way confirmation.
func watchTransferTask(ctx context.Context, cli *client.Client, taskID string, verbose bool) error {
	start := time.Now()
	fd := int(os.Stdin.Fd())
	isTTY := term.IsTerminal(fd) && !flagNonInteractive

	keyCh := make(chan byte, 4)
	stopKey := make(chan struct{})
	var oldState *term.State
	if isTTY {
		if st, err := term.MakeRaw(fd); err == nil {
			oldState = st
			go func() {
				buf := make([]byte, 1)
				for {
					select {
					case <-stopKey:
						return
					default:
					}
					n, err := os.Stdin.Read(buf)
					if err != nil || n == 0 {
						return
					}
					select {
					case keyCh <- buf[0]:
					default:
					}
				}
			}()
		}
	}
	restoreTerm := func() {
		if oldState != nil {
			_ = term.Restore(fd, oldState)
			oldState = nil
		}
	}
	defer func() {
		close(stopKey)
		restoreTerm()
	}()

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	firstDraw := true
	for {
		info, err := cli.GetTransferTask(ctx, taskID)
		if err != nil {
			restoreTerm()
			return err
		}

		elapsed := time.Since(start).Round(time.Second)
		prog := info.ProgressLine
		if prog == "" {
			prog = "执行中..."
		}
		if len(prog) > 90 {
			prog = prog[:87] + "..."
		}

		if isTTY && oldState != nil {
			if !firstDraw {
				// Move cursor up 4 lines and clear to end of screen
				fmt.Fprint(os.Stderr, "\r\033[4A\033[J")
			}
			firstDraw = false
			fmt.Fprintf(os.Stderr, "任务 [%s] (%s · %s) 状态: %s\r\n", info.ID, tenantref.Format(info.ClusterName, info.TenantName), info.Engine, info.Status)
			fmt.Fprintf(os.Stderr, "路径: %s | 已耗时: %s\r\n", info.OutputOrInput, elapsed)
			fmt.Fprintf(os.Stderr, "进度: %s\r\n", prog)
			fmt.Fprintf(os.Stderr, "\033[2m快捷键: [b] 无损转后台继续跑  |  [Ctrl-C] 退出/中止选项\033[0m\r\n")
		}

		if info.Status != "running" {
			restoreTerm()
			fmt.Fprintln(os.Stderr)
			switch info.Status {
			case "success":
				fmt.Fprintf(os.Stderr, "\033[32m✓ 任务 %s 已完成\033[0m（耗时 %s）\n", info.ID, elapsed)
				fmt.Fprintf(os.Stderr, "  产物路径 : %s\n", info.OutputOrInput)
				fmt.Fprintf(os.Stderr, "  完整日志 : obx task logs %s\n", info.ID)
			case "canceled":
				fmt.Fprintf(os.Stderr, "\033[33m! 任务 %s 已中止\033[0m（耗时 %s）\n", info.ID, elapsed)
			default:
				fmt.Fprintf(os.Stderr, "\033[31m✗ 任务 %s 执行失败\033[0m（耗时 %s）\n", info.ID, elapsed)
				verbose = true
			}
			if verbose {
				if logs, lerr := cli.GetTransferTaskLogs(ctx, info.ID, 60); lerr == nil && strings.TrimSpace(logs.Content) != "" {
					fmt.Fprintf(os.Stderr, "\n── 任务日志尾部 ──────────────────────────────────────\n%s\n", strings.TrimRight(logs.Content, "\n"))
				}
			}
			if info.Status == "failed" {
				return fmt.Errorf("导数任务 %s 执行失败（请先排查日志后重新发起导出/导入）", info.ID)
			}
			return nil
		}

		select {
		case k := <-keyCh:
			if k == 'b' || k == 'B' {
				restoreTerm()
				fmt.Fprintf(os.Stderr, "\n\033[36m✓ 任务 %s 已无损转入后台继续运行。\033[0m\n", info.ID)
				fmt.Fprintf(os.Stderr, "  随时查看进度: obx task logs %s\n", info.ID)
				return nil
			}
			if k == 3 { // Ctrl-C
				restoreTerm()
				choiceOpts := []tui.Option{
					{ID: "bg", Label: "仅断开前台观察，让任务留在后台继续运行（推荐）"},
					{ID: "cancel", Label: "中止并立即杀掉后台导数进程"},
					{ID: "resume", Label: "继续留在本页观察进度"},
				}
				sel, _ := tui.SelectOne("检测到 Ctrl-C，请选择对运行中任务的处理方式", "任务 ID: "+info.ID, choiceOpts, false)
				if sel == nil || sel.ID == "resume" {
					if st, err := term.MakeRaw(fd); err == nil {
						oldState = st
						firstDraw = true
					}
					continue
				}
				if sel.ID == "bg" {
					fmt.Fprintf(os.Stderr, "\n✓ 任务 %s 已留在后台继续运行，可随时执行 obx task logs %s 查看。\n", info.ID, info.ID)
					return nil
				}
				if sel.ID == "cancel" {
					if cerr := cli.CancelTransferTask(ctx, info.ID); cerr != nil {
						fmt.Fprintf(os.Stderr, "[!] 取消任务失败: %v\n", cerr)
					} else {
						fmt.Fprintf(os.Stderr, "\n! 已发送中止信号并清理任务 %s 进程树。\n", info.ID)
					}
					return nil
				}
			}
		case <-ticker.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func runTaskCenterMenu(ctx context.Context, cli *client.Client, prof *protocol.SessionProfile) error {
	statusFilter := ""
	for {
		tasks, err := cli.ListTransferTasks(ctx, statusFilter, 50)
		if err != nil {
			return err
		}
		title := "我的导数任务"
		if prof.Role == auth.RoleAdmin {
			title = "导数任务中心（Admin 视角）"
		}
		sub := fmt.Sprintf("当前筛选: %s | 共 %d 条记录 | Esc 返回主菜单", firstNonEmptyStr(statusFilter, "全部"), len(tasks))

		opts := []tui.Option{
			{ID: "__filter__", Label: "切换状态筛选 (全部 / running / failed / success)"},
			{ID: "__refresh__", Label: "刷新任务列表"},
		}
		for _, t := range tasks {
			ownerTag := ""
			if prof.Role == auth.RoleAdmin {
				ownerTag = t.OSUser + " · "
			}
			label := fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(t.Status), t.ID, tenantref.Format(t.ClusterName, t.TenantName))
			detail := fmt.Sprintf("%s%s · %s · %s", ownerTag, t.Engine, formatLocalTime(t.StartedAt, "01-02 15:04"), t.OutputOrInput)
			opts = append(opts, tui.Option{ID: t.ID, Label: label, Detail: detail})
		}

		sel, err := tui.SelectOne(title, sub, opts, true)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}
		if sel.ID == "__refresh__" {
			continue
		}
		if sel.ID == "__filter__" {
			fOpts := []tui.Option{
				{ID: "", Label: "全部状态"},
				{ID: "running", Label: "仅运行中 (running)"},
				{ID: "failed", Label: "仅失败 (failed)"},
				{ID: "success", Label: "仅已完成 (success)"},
				{ID: "canceled", Label: "仅已取消 (canceled)"},
			}
			fs, _ := tui.SelectOne("按状态筛选任务", "", fOpts, false)
			if fs != nil {
				statusFilter = fs.ID
			}
			continue
		}

		// Task detail action menu
		task, err := cli.GetTransferTask(ctx, sel.ID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取任务详情失败: %v\n", err)
			pauseBeforeMenu()
			continue
		}
		actOpts := []tui.Option{
			{ID: "logs", Label: "查看任务日志 (tail 120)"},
		}
		if task.Status == "running" {
			actOpts = append(actOpts,
				tui.Option{ID: "watch", Label: "接入前台实时进度观察"},
				tui.Option{ID: "cancel", Label: "中止并清理该运行中任务"},
			)
		}
		actOpts = append(actOpts, tui.Option{ID: "back", Label: "返回任务列表"})
		act, _ := tui.SelectOne("任务详情: "+task.ID, fmt.Sprintf("状态: %s | 引擎: %s | 路径: %s", task.Status, task.Engine, task.OutputOrInput), actOpts, false)
		if act == nil || act.ID == "back" {
			continue
		}
		switch act.ID {
		case "logs":
			logs, err := cli.GetTransferTaskLogs(ctx, task.ID, 120)
			if err != nil {
				fmt.Fprintf(os.Stderr, "读取日志失败: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "\n── 任务 %s 日志 (状态: %s) ─────────────────────\n%s\n", task.ID, logs.Status, logs.Content)
			}
			pauseBeforeMenu()
		case "watch":
			_ = watchTransferTask(ctx, cli, task.ID, false)
			pauseBeforeMenu()
		case "cancel":
			if err := cli.CancelTransferTask(ctx, task.ID); err != nil {
				fmt.Fprintf(os.Stderr, "取消失败: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "✓ 已发送取消信号给任务 %s\n", task.ID)
			}
			pauseBeforeMenu()
		}
	}
}

func printTransferTasksTable(tasks []protocol.TransferTaskInfo, showOwner bool) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	if showOwner {
		fmt.Fprintln(w, "TASK_ID\tTYPE\tENGINE\tUSER\tTARGET\tSTATUS\tSTARTED_AT\tPATH")
	} else {
		fmt.Fprintln(w, "TASK_ID\tTYPE\tENGINE\tTARGET\tSTATUS\tSTARTED_AT\tPATH")
	}
	for _, t := range tasks {
		ts := formatLocalTime(t.StartedAt, "2006-01-02 15:04:05")
		if showOwner {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				t.ID, t.TaskType, t.Engine, t.OSUser, tenantref.Format(t.ClusterName, t.TenantName), t.Status, ts, t.OutputOrInput)
		} else {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				t.ID, t.TaskType, t.Engine, tenantref.Format(t.ClusterName, t.TenantName), t.Status, ts, t.OutputOrInput)
		}
	}
	_ = w.Flush()
}

func intStrOrEmpty(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func boolYN(b bool) string {
	if b {
		return "y"
	}
	return "n"
}

func parseRemapPairs(raw string) map[string]string {
	out := make(map[string]string)
	for _, tok := range splitCSVNonEmpty(raw) {
		parts := strings.SplitN(tok, ":", 2)
		if len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			if k != "" && v != "" {
				out[k] = v
			}
		}
	}
	return out
}

func formatRemapPairs(m map[string]string) string {
	var parts []string
	for k, v := range m {
		parts = append(parts, k+":"+v)
	}
	return strings.Join(parts, ",")
}

func loadAdvancedSummary(req protocol.TransferLoadReq) string {
	var parts []string
	if len(req.RemapTables) > 0 {
		parts = append(parts, fmt.Sprintf("remap=%d", len(req.RemapTables)))
	}
	if req.SkipHeader > 0 {
		parts = append(parts, fmt.Sprintf("skip-header=%d", req.SkipHeader))
	}
	if req.MaxErrors > 0 {
		parts = append(parts, fmt.Sprintf("max-errors=%d", req.MaxErrors))
	}
	if req.MaxTPS > 0 {
		parts = append(parts, fmt.Sprintf("max-tps=%d", req.MaxTPS))
	}
	if req.Thread > 0 {
		parts = append(parts, fmt.Sprintf("thread=%d", req.Thread))
	}
	enc := req.FileEncoding
	if enc == "" {
		enc = "UTF-8"
	}
	parts = append(parts, enc)
	return strings.Join(parts, " · ")
}

func editLoadAdvancedOptions(req *protocol.TransferLoadReq) (bool, error) {
	for {
		opts := []tui.Option{
			{ID: "__done__", Label: "[✓ 完成高级配置，进入预检]", IsAction: true},
			{ID: "remap", Label: "表名映射 (--remap-table)", Detail: displayValOrDefault(formatRemapPairs(req.RemapTables), "(未设置，需 V4.3.7+)")},
			{ID: "skip_header", Label: "跳过表头行数 (--skip-header)", Detail: displayValOrDefault(intStrOrEmpty(req.SkipHeader), "0")},
			{ID: "encoding", Label: "文件编码 (--file-encoding)", Detail: displayValOrDefault(req.FileEncoding, "UTF-8") + " (按 Enter 切换 UTF-8 / GBK)"},
			{ID: "max_errors", Label: "最大允许错误行 (--max-errors)", Detail: displayValOrDefault(intStrOrEmpty(req.MaxErrors), "工具默认")},
			{ID: "max_tps", Label: "写入限流 (--max-tps)", Detail: displayValOrDefault(intStrOrEmpty(req.MaxTPS), "不限")},
			{ID: "thread", Label: "并发线程数 (--thread)", Detail: displayValOrDefault(intStrOrEmpty(req.Thread), "角色安全默认")},
			{ID: "splitter", Label: "列分隔符 (--column-splitter)", Detail: displayValOrDefault(req.ColumnSplitter, "工具默认")},
			{ID: "quote", Label: "列包围符 (--column-quote)", Detail: displayValOrDefault(req.ColumnQuote, "工具默认")},
		}
		sel, err := tui.SelectOne("导入高级参数配置", "[3/4] 选择参数修改/切换，Esc 返回", opts, false)
		if err != nil {
			return false, err
		}
		if sel == nil {
			return false, nil
		}
		switch sel.ID {
		case "__done__":
			return true, nil
		case "remap":
			if rm, b := promptLineValidated("表名映射 --remap-table", "格式 old1:new1,old2:new2（需 V4.3.7+）；Ctrl+U 清空", "old_tbl:new_tbl", formatRemapPairs(req.RemapTables), nil); !b {
				req.RemapTables = parseRemapPairs(rm)
			}
		case "skip_header":
			if sh, b := promptLineValidated("跳过表头行数 --skip-header", "Ctrl+U 清空恢复 0", "输入 >= 0 整数", intStrOrEmpty(req.SkipHeader), validateOptionalInt(0, "跳过表头行数")); !b {
				if sh == "" {
					req.SkipHeader = 0
				} else if n, err := strconv.Atoi(sh); err == nil {
					req.SkipHeader = n
				}
			}
		case "encoding":
			if strings.EqualFold(req.FileEncoding, "GBK") {
				req.FileEncoding = "UTF-8"
			} else {
				req.FileEncoding = "GBK"
			}
		case "max_errors":
			if me, b := promptLineValidated("最大允许错误行 --max-errors", "Ctrl+U 清空恢复默认", "输入 >= 0 整数", intStrOrEmpty(req.MaxErrors), validateOptionalInt(0, "最大允许错误行")); !b {
				if me == "" {
					req.MaxErrors = 0
				} else if n, err := strconv.Atoi(me); err == nil {
					req.MaxErrors = n
				}
			}
		case "max_tps":
			if tps, b := promptLineValidated("写入限流 --max-tps", "Ctrl+U 清空不限制", "输入正整数", intStrOrEmpty(req.MaxTPS), validateOptionalInt(1, "写入限流")); !b {
				if tps == "" {
					req.MaxTPS = 0
				} else if n, err := strconv.Atoi(tps); err == nil {
					req.MaxTPS = n
				}
			}
		case "thread":
			if tStr, b := promptLineValidated("并发线程数 --thread", "Ctrl+U 清空恢复角色安全默认", "输入正整数，如 4", intStrOrEmpty(req.Thread), validateOptionalInt(1, "并发线程数")); !b {
				if tStr == "" {
					req.Thread = 0
				} else if n, err := strconv.Atoi(tStr); err == nil {
					req.Thread = n
				}
			}
		case "splitter":
			if sp, b := promptLineValidated("列分隔符 --column-splitter", "Ctrl+U 清空恢复默认", "如: , 或 |", req.ColumnSplitter, nil); !b {
				req.ColumnSplitter = sp
			}
		case "quote":
			if qt, b := promptLineValidated("列包围符 --column-quote", "Ctrl+U 清空恢复默认", `如: " 或 '`, req.ColumnQuote, nil); !b {
				req.ColumnQuote = qt
			}
		}
	}
}

func inferQuickFormatOrError(outPath, explicitFormat string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(explicitFormat))
	if f == "" {
		f = quickexport.FormatFromPath(outPath)
	}
	if !quickexport.SupportedFormat(f) {
		return "", fmt.Errorf("无法从输出路径 %q 推断轻量导出格式，请使用 .xlsx/.csv/.sql/.md/.txt/.json 后缀或显式指定 --format", outPath)
	}
	return f, nil
}

func pickDatabaseInteractive(ctx context.Context, cli *client.Client, title, subtitle, clusterName, tenantName, accountTarget, currentDB string) (string, bool, error) {
	includeFiltered := false
	for {
		tui.InlineStatus(fmt.Sprintf("正在连库检索 %s (%s) 可见数据库...", tenantref.Format(clusterName, tenantName), accountTarget))
		dbResp, err := cli.InspectDatabases(ctx, protocol.InspectDatabasesReq{
			ClusterName:     clusterName,
			TenantName:      tenantName,
			AccountTarget:   accountTarget,
			IncludeFiltered: includeFiltered,
		})
		tui.ClearInlineStatus()
		if err != nil || (len(dbResp.Databases) == 0 && dbResp.FilteredCount == 0) {
			v, back := promptLineDefault("未能自动列出库名，请手工输入目标库名/Schema", currentDB)
			if back {
				return "", true, nil
			}
			if v == "" {
				fmt.Fprintln(os.Stderr, "库名不能为空。")
				continue
			}
			return v, false, nil
		}

		opts := make([]tui.Option, 0, len(dbResp.Databases)+2)
		for _, d := range dbResp.Databases {
			opts = append(opts, tui.Option{ID: d, Label: d})
		}
		if !includeFiltered && dbResp.FilteredCount > 0 {
			opts = append(opts, tui.Option{
				ID:    "__show_all__",
				Label: fmt.Sprintf("显示全部库/Schema（含已过滤的 %d 个系统项）", dbResp.FilteredCount),
			})
		}
		opts = append(opts, tui.Option{ID: "__manual__", Label: "手工输入库名 / Schema..."})

		sel, err := tui.SelectOne(title, subtitle, opts, true)
		if err != nil {
			return "", false, err
		}
		if sel == nil {
			return "", true, nil
		}
		switch sel.ID {
		case "__show_all__":
			includeFiltered = true
			continue
		case "__manual__":
			v, back := promptLineDefault("请输入目标库名 / Schema", currentDB)
			if back {
				continue
			}
			if v == "" {
				fmt.Fprintln(os.Stderr, "库名不能为空。")
				continue
			}
			return v, false, nil
		default:
			return sel.ID, false, nil
		}
	}
}

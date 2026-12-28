package tui

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"obtool/internal/auth"
	"obtool/internal/protocol"
)

func TestThemeNoColorContextBarAndFlashNotice(t *testing.T) {
	t.Cleanup(func() {
		ResetSessionContext()
		SetUIMode(ModeAuto)
	})
	SetUIMode(ModeTUI)

	// Uninitialized session context produces empty context bar.
	ResetSessionContext()
	if got := RenderContextBar(100); got != "" {
		t.Fatalf("expected empty context bar before init, got %q", got)
	}

	// NO_COLOR disables ANSI sequences in RenderTone and FormatNotice.
	t.Setenv("NO_COLOR", "1")
	if ColorsEnabled() {
		t.Fatalf("expected ColorsEnabled()=false when NO_COLOR=1")
	}
	styled := RenderTone(ToneSuccess, "已纳管")
	if strings.Contains(styled, "\x1b[") || styled != "已纳管" {
		t.Fatalf("expected plain text under NO_COLOR, got %q", styled)
	}

	// Breadcrumb push, narrow-width left elision, and idempotent pop.
	SetSessionContext("prod", "dba", "admin")
	pop1 := PushBreadcrumb("主工作台")
	pop2 := PushBreadcrumb("资产与纳管中心")
	pop3 := PushBreadcrumb("集群管理")
	pop4 := PushBreadcrumb("ob_core_prod_cluster")
	if got := CurrentBreadcrumb(); got != "主工作台 › 资产与纳管中心 › 集群管理 › ob_core_prod_cluster" {
		t.Fatalf("unexpected breadcrumb: %q", got)
	}
	bar := RenderContextBar(42)
	if !strings.Contains(bar, "[PROD]") || !strings.Contains(bar, "ob_core_prod_cluster") {
		t.Fatalf("expected env badge and trailing segment in narrow context bar: %q", bar)
	}
	pop4()
	pop4() // idempotent
	if got := CurrentBreadcrumb(); got != "主工作台 › 资产与纳管中心 › 集群管理" {
		t.Fatalf("unexpected breadcrumb after idempotent pop: %q", got)
	}
	pop3()
	pop2()
	pop1()

	// Flash notice one-shot consumption.
	SetErrorNotice("连接失败", "请确认 obxd 已启动")
	n := ConsumeNotice()
	if n == nil || n.Level != NoticeError || n.Text != "连接失败" || n.Hint != "请确认 obxd 已启动" {
		t.Fatalf("unexpected consumed notice: %+v", n)
	}
	if second := ConsumeNotice(); second != nil {
		t.Fatalf("expected notice to be consumed once, got %+v", second)
	}
	renderedNotice := FormatNotice(*n, 80)
	if !strings.Contains(renderedNotice, "✗ 连接失败") || !strings.Contains(renderedNotice, "请确认 obxd 已启动") {
		t.Fatalf("unexpected formatted notice:\n%s", renderedNotice)
	}

	// PromptHint adapts to UI mode.
	SetUIMode(ModeTUI)
	if got := PromptHint("Esc 返回", "< 返回"); got != "Esc 返回" {
		t.Fatalf("expected TUI hint, got %q", got)
	}
	SetUIMode(ModeShell)
	if got := PromptHint("Esc 返回", "< 返回"); got != "< 返回" {
		t.Fatalf("expected Shell hint, got %q", got)
	}
}

func TestSelectorDualModeSearchTwoStageEscRefreshAndMultilineSubtitle(t *testing.T) {
	t.Cleanup(func() { SetUIMode(ModeAuto) })
	SetUIMode(ModeTUI)

	opts := []Option{
		{ID: "c1", Label: "ob_prod_pay", Columns: []string{"ob_prod_pay", "已纳管"}, ColumnTones: []CellTone{ToneDefault, ToneSuccess}},
		{ID: "c2", Label: "ob_prod_crm", Columns: []string{"ob_prod_crm", "未纳管"}, ColumnTones: []CellTone{ToneDefault, ToneWarn}},
		{ID: "c3", Label: "ob_test_oms", Columns: []string{"ob_test_oms", "已纳管"}, ColumnTones: []CellTone{ToneDefault, ToneSuccess}},
	}

	// 1. SearchOnDemand: starts in browse mode -> '/' enters search -> filter -> Esc exits search without quitting -> second Esc quits.
	m := newSelectorModelConfig(SelectConfig{
		Title:        "集群管理",
		Subtitle:     "第一行指标\n第二行补充说明",
		Headers:      []string{"集群名", "状态"},
		Options:      opts,
		SearchMode:   SearchOnDemand,
		AllowRefresh: true,
		Notice:       &Notice{Level: NoticeSuccess, Text: "已保存配置"},
	})
	m.width = 90
	m.height = 24
	view := m.View()
	if !strings.Contains(view, "第一行指标") || !strings.Contains(view, "第二行补充说明") {
		t.Fatalf("expected multiline subtitle lines rendered:\n%s", view)
	}
	if !strings.Contains(view, "✓ 已保存配置") {
		t.Fatalf("expected flash notice rendered:\n%s", view)
	}
	if !strings.Contains(view, "/ 搜索") || !strings.Contains(view, "r 刷新") {
		t.Fatalf("expected browse footer hints:\n%s", view)
	}

	// Press 'G' then 'g' for end/home jump.
	var tm tea.Model = m
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	if tm.(selectorModel).cursor != 2 {
		t.Fatalf("expected G to jump to last item, got cursor=%d", tm.(selectorModel).cursor)
	}
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	if tm.(selectorModel).cursor != 0 {
		t.Fatalf("expected g to jump to first item, got cursor=%d", tm.(selectorModel).cursor)
	}

	// Press '/' to enter on-demand search and filter down to unique item 'crm'.
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	if !tm.(selectorModel).searching {
		t.Fatalf("expected '/' to activate search mode")
	}
	tm = typeRunes(tm, "crm")
	sm := tm.(selectorModel)
	if len(sm.filtered) != 1 || sm.filtered[0].ID != "c2" {
		t.Fatalf("expected 1 match c2, got %+v", sm.filtered)
	}
	if !strings.Contains(sm.View(), "仅 1 项匹配，按 Enter 直达") {
		t.Fatalf("expected unique match hint in view:\n%s", sm.View())
	}

	// Esc exits on-demand search back to browse mode without quitting.
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	sm = tm.(selectorModel)
	if sm.searching || sm.quitting || sm.cancelled || len(sm.filtered) != 3 {
		t.Fatalf("expected Esc to exit on-demand search and restore full list, got searching=%v quitting=%v len=%d", sm.searching, sm.quitting, len(sm.filtered))
	}

	// Browse mode 'r' returns RefreshActionID.
	tmRef, _ := tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	smRef := tmRef.(selectorModel)
	if smRef.selected == nil || smRef.selected.ID != RefreshActionID || !smRef.quitting || smRef.View() != "" {
		t.Fatalf("expected 'r' to return RefreshActionID and quit cleanly, got %+v", smRef.selected)
	}

	// Second Esc in browse mode cancels with empty View.
	tmEsc, _ := tm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	smEsc := tmEsc.(selectorModel)
	if !smEsc.cancelled || !smEsc.quitting || smEsc.View() != "" {
		t.Fatalf("expected Esc in browse mode to cancel cleanly")
	}

	// 2. SearchImmediate: two-stage Esc + Ctrl+R refresh.
	imm := newSelectorModelConfig(SelectConfig{
		Title:        "租户台账",
		Options:      opts,
		SearchMode:   SearchImmediate,
		AllowRefresh: true,
	})
	var itm tea.Model = imm
	itm = typeRunes(itm, "oms")
	if len(itm.(selectorModel).filtered) != 1 {
		t.Fatalf("expected 1 match for oms")
	}
	// First Esc clears query without quitting.
	itm, _ = itm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	ism := itm.(selectorModel)
	if ism.cancelled || ism.quitting || ism.input.Value() != "" || len(ism.filtered) != 3 {
		t.Fatalf("first Esc in SearchImmediate should only clear query")
	}
	// Ctrl+R triggers refresh even in SearchImmediate.
	itmRef, _ := itm.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	if itmRef.(selectorModel).selected == nil || itmRef.(selectorModel).selected.ID != RefreshActionID {
		t.Fatalf("expected Ctrl+R to return RefreshActionID")
	}
	// Second Esc cancels.
	itm, _ = itm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if !itm.(selectorModel).cancelled || itm.(selectorModel).View() != "" {
		t.Fatalf("second Esc with empty query should cancel cleanly")
	}
}

func TestShellCursorIDVsDefaultIDAndRefresh(t *testing.T) {
	var opts []Option
	for i := 1; i <= 50; i++ {
		id := fmt.Sprintf("item_%02d", i)
		opts = append(opts, Option{ID: id, Label: id, Detail: "说明"})
	}

	// 1. CursorID on page 2 jumps to page 2, but empty Enter MUST still return nil (go back)!
	var out bytes.Buffer
	chosen, err := selectTableShellConfig(strings.NewReader("\n"), &out, SelectConfig{
		Title:        "测试列表",
		Options:      opts,
		SearchMode:   SearchImmediate,
		CursorID:     "item_25",
		AllowRefresh: true,
		Paged:        true,
	}, 20)
	if err != nil {
		t.Fatalf("selectTableShellConfig error: %v", err)
	}
	if chosen != nil {
		t.Fatalf("expected empty Enter with CursorID only (no DefaultID) to return nil, got %+v", chosen)
	}
	if !strings.Contains(out.String(), "显示 21-40 / 共 50 项") || strings.Contains(out.String(), "[默认") {
		t.Fatalf("expected CursorID to land on page 2 without [默认] hint:\n%s", out.String())
	}

	// 2. Shell 'r' triggers RefreshActionID even when SearchMode == SearchImmediate (must NOT fall into text filter).
	out.Reset()
	refChosen, err := selectTableShellConfig(strings.NewReader("r\n"), &out, SelectConfig{
		Title:        "测试列表",
		Options:      opts,
		SearchMode:   SearchImmediate,
		AllowRefresh: true,
		Paged:        true,
	}, 20)
	if err != nil || refChosen == nil || refChosen.ID != RefreshActionID {
		t.Fatalf("expected 'r' in shell mode to return RefreshActionID, got chosen=%+v err=%v\n%s", refChosen, err, out.String())
	}

	// 3. Explicit DefaultID selects on empty Enter, while 0/q still cancels.
	out.Reset()
	defChosen, err := selectTableShellConfig(strings.NewReader("\n"), &out, SelectConfig{
		Title:      "测试默认",
		Options:    opts,
		DefaultID:  "item_25",
		SearchMode: SearchOnDemand,
		Paged:      true,
	}, 20)
	if err != nil || defChosen == nil || defChosen.ID != "item_25" {
		t.Fatalf("expected explicit DefaultID on page 2 to select item_25 on empty Enter, got %+v err=%v", defChosen, err)
	}
	out.Reset()
	qChosen, err := selectTableShellConfig(strings.NewReader("q\n"), &out, SelectConfig{
		Title:     "测试默认",
		Options:   opts,
		DefaultID: "item_25",
		Paged:     true,
	}, 20)
	if err != nil || qChosen != nil {
		t.Fatalf("expected q to return nil even with DefaultID, got %+v err=%v", qChosen, err)
	}
}

func TestPickerTwoStageEscAndDashboardCursorMemory(t *testing.T) {
	items := []protocol.TenantSummary{
		{ClusterName: "prod", TenantName: "t_pay", OBVersion: "4.3.5.0", CompatMode: "mysql"},
		{ClusterName: "prod", TenantName: "t_crm", OBVersion: "4.3.5.0", CompatMode: "oracle"},
	}
	var pm tea.Model = NewPickerModel("选择租户", items, "")
	pm = typeRunes(pm, "crm")
	if len(pm.(PickerModel).filtered) != 1 {
		t.Fatalf("expected 1 match for crm")
	}
	if !strings.Contains(pm.(PickerModel).View(), "仅 1 项匹配，按 Enter 直达") {
		t.Fatalf("expected unique match hint in PickerModel")
	}
	// First Esc clears query
	pm, _ = pm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if pm.(PickerModel).Cancelled || pm.(PickerModel).input.Value() != "" {
		t.Fatalf("first Esc in PickerModel should clear query")
	}
	// Second Esc cancels cleanly
	pm, _ = pm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if !pm.(PickerModel).Cancelled || pm.(PickerModel).View() != "" {
		t.Fatalf("second Esc in PickerModel should cancel with empty View")
	}

	// Dashboard cursor memory + notice + g/G navigation.
	prof := protocol.SessionProfile{Env: "prod", OSUser: "dba", Role: auth.RoleAdmin, Menus: auth.VisibleMenus(auth.RoleAdmin)}
	dm := NewDashboardModelWithState(prof, "assets", &Notice{Level: NoticeWarn, Text: "示例提醒"})
	if dm.cursor != 6 {
		t.Fatalf("expected cursor on 'assets' (index 6), got %d", dm.cursor)
	}
	if !strings.Contains(dm.View(), "! 示例提醒") {
		t.Fatalf("expected notice rendered in dashboard view")
	}
	var dtm tea.Model = dm
	dtm, _ = dtm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	if dtm.(DashboardModel).cursor != len(prof.Menus)-1 {
		t.Fatalf("expected G to jump to last menu item")
	}
	dtm, _ = dtm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	if dtm.(DashboardModel).cursor != 0 {
		t.Fatalf("expected g to jump to first menu item")
	}
}

func TestRunWithSpinnerInteractiveAndStatic(t *testing.T) {
	// Interactive renders frames and clears line on finish.
	var buf bytes.Buffer
	err := runWithSpinnerTo(context.Background(), &buf, true, 10*time.Millisecond, "正在探测集群", func(ctx context.Context) error {
		time.Sleep(25 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := buf.String()
	if !strings.Contains(got, "正在探测集群") || !strings.HasSuffix(got, "\r\033[2K") {
		t.Fatalf("expected spinner output to render label and clear line, got %q", got)
	}

	// Non-interactive degrades to a single static line.
	buf.Reset()
	err = runWithSpinnerTo(context.Background(), &buf, false, 10*time.Millisecond, "正在同步", func(ctx context.Context) error {
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if buf.String() != "● 正在同步...\n" {
		t.Fatalf("unexpected static spinner output: %q", buf.String())
	}
}

func TestRenderTableFullAndConstrainedWidth(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	wideVal := "ALTER SYSTEM SET _enable_defensive_check = '1' TENANT = 't_core_pay_01' /* very long sql statement beyond 100 columns */"
	headers := []string{"参数名", "完整修复语句"}
	rows := [][]string{{"_enable_defensive_check", wideVal}}

	full := RenderTable(headers, rows, 0)
	if !strings.Contains(full, wideVal) {
		t.Fatalf("expected full table (maxWidth<=0) to preserve wide value untruncated:\n%s", full)
	}

	// Narrow table budget check + ANSI-safe styled row check.
	styledRow := FormatRowStyled([]string{"ob_prod", "已纳管"}, []CellTone{ToneDefault, ToneSuccess}, []int{10, 8}, 2, true)
	plainRow := FormatRow([]string{"ob_prod", "已纳管"}, []int{10, 8}, 2)
	if DisplayWidth(styledRow) != DisplayWidth(plainRow) {
		t.Fatalf("styled row display width (%d) differs from plain row (%d)", DisplayWidth(styledRow), DisplayWidth(plainRow))
	}
	// Selected row in selectorModel must contain zero inner reset codes before outer selected highlight.
	t.Setenv("NO_COLOR", "")
	SetUIMode(ModeTUI)
	sm := newSelectorModelConfig(SelectConfig{
		Title:   "样式安全",
		Headers: []string{"名称", "状态"},
		Options: []Option{
			{ID: "1", Label: "ob_prod", Columns: []string{"ob_prod", "已纳管"}, ColumnTones: []CellTone{ToneDefault, ToneSuccess}},
			{ID: "2", Label: "ob_test", Columns: []string{"ob_test", "未纳管"}, ColumnTones: []CellTone{ToneDefault, ToneWarn}},
		},
	})
	sm.width = 80
	for _, ln := range strings.Split(sm.View(), "\n") {
		if strings.Contains(ln, "> ob_prod") {
			// Verify plain text inside selected row (StripANSI must contain exact plain formatted row).
			if !strings.Contains(StripANSI(ln), "> ob_prod") || !strings.Contains(StripANSI(ln), "已纳管") {
				t.Fatalf("unexpected selected row line: %q", ln)
			}
			// Selected row must not embed inner foreground ANSI breaks between cell 1 and cell 2.
			strippedLead := strings.TrimPrefix(ln, "\x1b[")
			idxCell1 := strings.Index(strippedLead, "ob_prod")
			idxCell2 := strings.Index(strippedLead, "已纳管")
			if idxCell1 >= 0 && idxCell2 > idxCell1 && strings.Contains(strippedLead[idxCell1:idxCell2], "\x1b[") {
				t.Fatalf("selected row contains inner ANSI escape breaking background highlight: %q", ln)
			}
		}
	}
}

func TestDetailPagerWideScrollWrapSearchAndPrintPersist(t *testing.T) {
	t.Cleanup(func() { SetUIMode(ModeAuto) })
	SetUIMode(ModeTUI)

	var bodyLines []string
	wideSQL := "SELECT tenant_name, zone_list, primary_zone, resource_pool_list FROM oceanbase.DBA_OB_TENANTS WHERE tenant_name = 't_super_long_payment_core_001' ORDER BY tenant_id;"
	bodyLines = append(bodyLines, wideSQL)
	for i := 2; i <= 40; i++ {
		bodyLines = append(bodyLines, fmt.Sprintf("line-%02d: 普通日志行", i))
	}
	bodyLines = append(bodyLines, "line-41: TARGET_KEYWORD_FOUND")
	body := strings.Join(bodyLines, "\n")

	m := newDetailModel("完整详情测试", "共 41 行", body)
	m.width = 70
	m.height = 20
	var tm tea.Model = m

	// Horizontal scroll reveals right-end tail of wide SQL.
	for i := 0; i < 15; i++ {
		tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRight})
	}
	if !strings.Contains(tm.(detailModel).View(), "ORDER BY tenant_id;") {
		t.Fatalf("expected horizontal scroll to reveal tail of wide SQL:\n%s", tm.(detailModel).View())
	}

	// Reset xOffset via '0', then toggle wrap via 'w' so wide line stays completely visible across wrapped rows.
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'w'}})
	if !tm.(detailModel).wrapped || !strings.Contains(tm.(detailModel).View(), "ORDER BY tenant_id;") {
		t.Fatalf("expected wrap mode to show full wide SQL:\n%s", tm.(detailModel).View())
	}

	// In-page search jumps to line 41.
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	tm = typeRunes(tm, "TARGET_KEYWORD")
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(tm.(detailModel).View(), "TARGET_KEYWORD_FOUND") {
		t.Fatalf("expected in-page search to jump to matched line:\n%s", tm.(detailModel).View())
	}

	// 'p' sets printOnExit and renders empty View() for clean exit before printing full text.
	tmPrint, _ := tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	dmPrint := tmPrint.(detailModel)
	if !dmPrint.printOnExit || !dmPrint.quitting || dmPrint.View() != "" {
		t.Fatalf("expected 'p' to set printOnExit and empty View, got %+v", dmPrint)
	}

	// 'q' closes cleanly without printing.
	tmQuit, _ := tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	dmQuit := tmQuit.(detailModel)
	if dmQuit.printOnExit || !dmQuit.quitting || dmQuit.View() != "" {
		t.Fatalf("expected 'q' to quit cleanly without printing")
	}

	// Non-TTY outputs complete untruncated body.
	var nonTTYOut bytes.Buffer
	if err := showDetailWithIO(strings.NewReader(""), &nonTTYOut, false, "测试", "", body); err != nil {
		t.Fatalf("non-TTY showDetail error: %v", err)
	}
	if !strings.Contains(nonTTYOut.String(), wideSQL) || !strings.Contains(nonTTYOut.String(), "TARGET_KEYWORD_FOUND") {
		t.Fatalf("non-TTY detail output truncated body")
	}

	// Shell mode supports 'a' to print complete untruncated body.
	SetUIMode(ModeShell)
	var shellOut bytes.Buffer
	if err := showDetailShell(strings.NewReader("a\n"), &shellOut, "测试", "", body, 10); err != nil {
		t.Fatalf("shell showDetail error: %v", err)
	}
	if !strings.Contains(shellOut.String(), wideSQL) || !strings.Contains(shellOut.String(), "TARGET_KEYWORD_FOUND") {
		t.Fatalf("shell 'a' did not print complete untruncated body")
	}
}

func TestRefreshHintsAndFlushNoticeAndBreadcrumbDepth(t *testing.T) {
	t.Cleanup(func() {
		SetUIMode(ModeAuto)
		ResetSessionContext()
	})
	ResetSessionContext()

	if BreadcrumbDepth() != 0 {
		t.Fatalf("expected initial BreadcrumbDepth=0, got %d", BreadcrumbDepth())
	}
	pop1 := PushBreadcrumb("主工作台")
	if BreadcrumbDepth() != 1 {
		t.Fatalf("expected BreadcrumbDepth=1, got %d", BreadcrumbDepth())
	}
	pop2 := PushBreadcrumb("租户台账管理")
	if BreadcrumbDepth() != 2 {
		t.Fatalf("expected BreadcrumbDepth=2, got %d", BreadcrumbDepth())
	}
	pop2()
	pop1()
	if BreadcrumbDepth() != 0 {
		t.Fatalf("expected BreadcrumbDepth=0 after pops, got %d", BreadcrumbDepth())
	}

	SetUIMode(ModeTUI)
	if h := RefreshRetryHint(SearchImmediate); !strings.Contains(h, "Ctrl+R") {
		t.Fatalf("expected Ctrl+R in TUI SearchImmediate retry hint, got %q", h)
	}
	if h := RefreshRetryHint(SearchOnDemand); !strings.Contains(h, "按 r") || strings.Contains(h, "Ctrl+R") {
		t.Fatalf("expected '按 r' in TUI SearchOnDemand retry hint, got %q", h)
	}
	if h := RefreshOrBackHint(SearchImmediate); !strings.Contains(h, "Ctrl+R") || !strings.Contains(h, "Esc") {
		t.Fatalf("unexpected TUI SearchImmediate RefreshOrBackHint: %q", h)
	}

	SetUIMode(ModeShell)
	if h := RefreshRetryHint(SearchImmediate); !strings.Contains(h, "输入 r") || strings.Contains(h, "Ctrl+R") {
		t.Fatalf("expected Shell retry hint to mention '输入 r' without Ctrl+R, got %q", h)
	}
	if h := RefreshOrBackHint(SearchImmediate); !strings.Contains(h, "输入 r") || !strings.Contains(h, "输入 0") || strings.Contains(h, "Esc") {
		t.Fatalf("unexpected Shell RefreshOrBackHint: %q", h)
	}

	SetInfoNotice("独立入口提示")
	var buf bytes.Buffer
	if !FlushNotice(&buf) {
		t.Fatalf("expected FlushNotice to return true when notice queued")
	}
	if !strings.Contains(buf.String(), "独立入口提示") {
		t.Fatalf("expected flushed notice output, got %q", buf.String())
	}
	if FlushNotice(&buf) {
		t.Fatalf("expected second FlushNotice to return false after notice consumed")
	}
}

func TestDetailViewerCustomActions(t *testing.T) {
	t.Cleanup(func() { SetUIMode(ModeAuto) })
	actions := []DetailAction{
		{Key: "r", ID: "refresh", Label: "刷新重跑"},
		{Key: "e", ID: "export", Label: "导出文件"},
		{Key: "s", ID: "sql", Label: "查看底层SQL"},
	}

	// Bubble Tea action key triggers corresponding action ID cleanly
	SetUIMode(ModeTUI)
	m := newDetailModelWithActions("运维快查", "OB v4.3.5", "line1\nline2", actions)
	if v := m.View(); !strings.Contains(v, "r 刷新重跑") || !strings.Contains(v, "e 导出文件") || !strings.Contains(v, "s 查看底层SQL") {
		t.Fatalf("expected footer action hints in detail view, got:\n%s", v)
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	res := next.(detailModel)
	if res.triggeredID != "refresh" || !res.quitting {
		t.Fatalf("expected 'r' to trigger refresh action, got id=%q quitting=%v", res.triggeredID, res.quitting)
	}

	// Shell mode short-body action prompt triggers matching action
	SetUIMode(ModeShell)
	var shellOut bytes.Buffer
	gotID, err := showDetailShellWithActions(strings.NewReader("e\n"), &shellOut, "运维快查", "", "short line", 10, actions)
	if err != nil {
		t.Fatalf("shell action error: %v", err)
	}
	if gotID != "export" {
		t.Fatalf("expected shell 'e' to return export, got %q", gotID)
	}

	// Registered action key 'f' must take precedence over fallback page-down alias 'f',
	// while unbound 'f' still pages down normally.
	SetUIMode(ModeTUI)
	bodyLines := make([]string, 40)
	for i := range bodyLines {
		bodyLines[i] = fmt.Sprintf("row-%02d", i+1)
	}
	mFilter := newDetailModelWithActions("运维快查", "OB v4.3.5", strings.Join(bodyLines, "\n"), []DetailAction{
		{Key: "f", ID: "filter", Label: "筛选/条件"},
	})
	mFilter.height = 20
	nextF, _ := mFilter.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	resF := nextF.(detailModel)
	if resF.triggeredID != "filter" || !resF.quitting {
		t.Fatalf("expected registered 'f' action to trigger filter, got id=%q quitting=%v", resF.triggeredID, resF.quitting)
	}

	mPlain := newDetailModelWithActions("纯详情", "", strings.Join(bodyLines, "\n"), nil)
	mPlain.height = 20
	nextPlain, _ := mPlain.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	resPlain := nextPlain.(detailModel)
	if resPlain.quitting || resPlain.yOffset == 0 {
		t.Fatalf("expected unbound 'f' to page down, got quitting=%v yOffset=%d", resPlain.quitting, resPlain.yOffset)
	}
}

func TestAdaptiveDividersByPageType(t *testing.T) {
	t.Cleanup(func() { SetUIMode(ModeAuto) })
	SetUIMode(ModeTUI)
	t.Setenv("NO_COLOR", "1")

	// Compact divider stays capped at 120 for short forms/prompts.
	if got := len(FormatDivider(190)); got != 120 {
		t.Fatalf("expected FormatDivider(190) = 120, got %d", got)
	}
	// Full divider spans terminal width without 120 cap for detail viewers.
	if got := len(FormatFullDivider(190)); got != 188 {
		t.Fatalf("expected FormatFullDivider(190) = 188, got %d", got)
	}
	// Fit divider tracks content width (min 60, max termW-2).
	if got := len(FormatFitDivider(88, 190)); got != 88 {
		t.Fatalf("expected FormatFitDivider(88, 190) = 88, got %d", got)
	}
	if got := len(FormatFitDivider(165, 190)); got != 165 {
		t.Fatalf("expected FormatFitDivider(165, 190) = 165, got %d", got)
	}
	if got := len(FormatFitDivider(220, 190)); got != 188 {
		t.Fatalf("expected FormatFitDivider(220, 190) = 188, got %d", got)
	}

	// Compact dashboard keeps its divider fitted to content on wide terminals rather than stretching to 188.
	prof := protocol.SessionProfile{Env: "prod", OSUser: "dba", Role: auth.RoleAdmin, Menus: auth.VisibleMenus(auth.RoleAdmin)}
	dm := NewDashboardModelWithState(prof, "", nil)
	dm.width = 190
	var dashDivLen int
	for _, ln := range strings.Split(dm.View(), "\n") {
		if len(ln) >= 40 && strings.Trim(ln, "-") == "" {
			dashDivLen = len(ln)
			break
		}
	}
	if dashDivLen == 0 || dashDivLen >= 160 {
		t.Fatalf("expected dashboard divider to fit compact menu content on 190-col terminal, got %d", dashDivLen)
	}

	// Wide multi-column selector table stretches its divider past 120 to match table width.
	sm := newSelectorModelConfig(SelectConfig{
		Title:   "运维快查",
		Headers: []string{"场景名称", "作用域", "分类", "来源", "默认通道", "说明"},
		Options: []Option{
			{
				ID:      "sc:slow",
				Label:   "慢 SQL 与高频报错 SQL TOP 榜",
				Columns: []string{"慢 SQL 与高频报错 SQL TOP 榜", "租户级", "性能", "内置", "sys(优先只读)", "统计近 N 分钟最慢或高频报错 SQL，附带完整 SQL 文本清单便于排查与导出"},
			},
		},
	})
	sm.width = 190
	var tableDivLen int
	for _, ln := range strings.Split(sm.View(), "\n") {
		if len(ln) >= 40 && strings.Trim(ln, "-") == "" {
			tableDivLen = len(ln)
			break
		}
	}
	if tableDivLen <= 120 || tableDivLen > 188 {
		t.Fatalf("expected wide selector table divider > 120 and <= 188 on 190-col terminal, got %d", tableDivLen)
	}
}

func TestDetailPagerFullSizeOverflowResizeAndLosslessOutput(t *testing.T) {
	t.Cleanup(func() { SetUIMode(ModeAuto) })
	SetUIMode(ModeTUI)
	t.Setenv("NO_COLOR", "1")

	if DisplayWidth("«") != 1 || DisplayWidth("»") != 1 {
		t.Fatalf("expected overflow markers width=1, got left=%d right=%d", DisplayWidth("«"), DisplayWidth("»"))
	}

	// 1. Tall & wide terminal: no 28-row height cap and no 120-col divider cap.
	var manyLines []string
	for i := 1; i <= 60; i++ {
		manyLines = append(manyLines, fmt.Sprintf("line-%02d: %s", i, strings.Repeat("A", 160)))
	}
	tallModel := newDetailModelConfig(DetailViewConfig{
		Title:    "大屏视口测试",
		Subtitle: "OB v4.3.5 · MYSQL · 通道:sys只读 · 一致性:WEAK · 耗时:88ms · 快照时间:2026-12-27 00:00:00\n当前条件: 时间窗:近 15 分钟 · 排序:总耗时 · 库:全部 · 用户:全部 · 条数:20",
		Body:     strings.Join(manyLines, "\n"),
		Actions: []DetailAction{
			{Key: "f", ID: "filter", Label: "筛选/条件"},
			{Key: "o", ID: "sort", Label: "切换排序"},
			{Key: "t", ID: "target", Label: "切换租户"},
			{Key: "r", ID: "refresh", Label: "刷新重跑"},
			{Key: "e", ID: "export", Label: "导出文件"},
			{Key: "s", ID: "sql", Label: "查看底层SQL"},
		},
	})
	var tm tea.Model = tallModel
	tm, _ = tm.Update(tea.WindowSizeMsg{Width: 180, Height: 52})
	wideView := tm.(detailModel).View()
	if !strings.Contains(wideView, strings.Repeat("-", 178)) {
		t.Fatalf("expected 178-col divider on 180-col terminal:\n%s", wideView)
	}
	if !strings.Contains(wideView, "line-35:") {
		t.Fatalf("expected tall terminal (height=52) to display >28 rows (including line-35):\n%s", wideView)
	}

	// 2. Narrow terminal: subtitle wraps without truncation, footer stays <= width-2, overflow markers & H/L/$ work.
	tm, _ = tm.Update(tea.WindowSizeMsg{Width: 92, Height: 24})
	narrowView := tm.(detailModel).View()
	if !strings.Contains(narrowView, "条数:20") {
		t.Fatalf("expected wrapped subtitle to preserve trailing condition without truncation:\n%s", narrowView)
	}
	if !strings.Contains(narrowView, "»") || !strings.Contains(narrowView, "右余") {
		t.Fatalf("expected right overflow marker '»' and remaining-cols status on narrow viewport:\n%s", narrowView)
	}
	for _, ln := range strings.Split(strings.TrimRight(narrowView, "\n"), "\n") {
		if w := DisplayWidth(StripANSI(ln)); w > 92 {
			t.Fatalf("rendered line exceeded terminal width 92 (got %d): %q", w, ln)
		}
	}

	// Half-page right ('L') shows left overflow marker '«'; '$' jumps to far right cleanly.
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'L'}})
	midView := tm.(detailModel).View()
	if !strings.Contains(midView, "« ") {
		t.Fatalf("expected left overflow marker '« ' after scrolling right:\n%s", midView)
	}
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'$'}})
	endView := tm.(detailModel).View()
	if !strings.Contains(endView, "已到最右") || strings.Contains(endView, "»") {
		t.Fatalf("expected far-right status without right overflow marker:\n%s", endView)
	}
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'H'}})
	if tm.(detailModel).xOffset >= tm.(detailModel).maxLineWidth()-tm.(detailModel).contentWidth() {
		t.Fatalf("expected 'H' to scroll left by half-page")
	}

	// 3. Dynamic Render callback re-renders on resize while non-TTY prints lossless full Body.
	var renderedWidths []int
	dynCfg := DetailViewConfig{
		Title:    "动态重排",
		Subtitle: "FULL_SUBTITLE",
		Body:     "FULL_UNTRUNCATED_PAYLOAD",
		Render: func(cw int) (string, string) {
			renderedWidths = append(renderedWidths, cw)
			return fmt.Sprintf("SUB_%d", cw), fmt.Sprintf("BODY_WIDTH_%d", cw)
		},
	}
	var dynM tea.Model = newDetailModelConfig(dynCfg)
	dynM, _ = dynM.Update(tea.WindowSizeMsg{Width: 160, Height: 30})
	if !strings.Contains(dynM.(detailModel).View(), "BODY_WIDTH_156") {
		t.Fatalf("expected dynamic view rendered for contentWidth=156:\n%s", dynM.(detailModel).View())
	}
	dynM, _ = dynM.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	if !strings.Contains(dynM.(detailModel).View(), "BODY_WIDTH_96") {
		t.Fatalf("expected live resize re-render for contentWidth=96:\n%s", dynM.(detailModel).View())
	}

	var nonTTYBuf bytes.Buffer
	if _, err := showDetailViewWithIO(strings.NewReader(""), &nonTTYBuf, false, dynCfg); err != nil {
		t.Fatalf("non-TTY showDetailViewWithIO error: %v", err)
	}
	if !strings.Contains(nonTTYBuf.String(), "FULL_UNTRUNCATED_PAYLOAD") {
		t.Fatalf("expected non-TTY output to print lossless full Body, got:\n%s", nonTTYBuf.String())
	}
}

func TestOSC52ClipboardAndDetailNoticeHidePrint(t *testing.T) {
	// 1. OSC 52 sequence encodes UTF-8 multiline SQL faithfully and rejects empty input.
	sampleSQL := "-- 注释\nSELECT id, name FROM orders WHERE note = '中文测试';"
	var clipBuf bytes.Buffer
	if err := CopyToClipboard(&clipBuf, sampleSQL); err != nil {
		t.Fatalf("CopyToClipboard error: %v", err)
	}
	got := clipBuf.String()
	if !strings.HasPrefix(got, "\x1b]52;c;") || !strings.HasSuffix(got, "\x07") {
		t.Fatalf("unexpected OSC 52 framing: %q", got)
	}
	if got != FormatOSC52(sampleSQL) {
		t.Fatalf("CopyToClipboard output mismatch FormatOSC52")
	}
	if err := CopyToClipboard(&clipBuf, ""); err == nil {
		t.Fatalf("expected error on empty clipboard copy")
	}

	// 2. DetailViewConfig Notice renders inside View and reduces pageSize accordingly;
	// HidePrint removes 'p' hint from footer and ignores 'p' key press.
	cfg := DetailViewConfig{
		Title:     "单条 SQL 详情",
		Subtitle:  "目标:t_pay#c4",
		Body:      "SELECT 1\nSELECT 2",
		Actions:   []DetailAction{{Key: "c", ID: "copy", Label: "复制SQL"}, {Key: "e", ID: "save", Label: "保存.sql"}},
		Notice:    &Notice{Level: NoticeSuccess, Text: "已发送纯 SQL 到本机剪贴板", Hint: "可按 e 保存为 .sql"},
		HidePrint: true,
	}
	m := newDetailModelConfig(cfg)
	m.width = 120
	m.height = 24
	view := StripANSI(m.View())
	if !strings.Contains(view, "已发送纯 SQL 到本机剪贴板") || !strings.Contains(view, "可按 e 保存为 .sql") {
		t.Fatalf("expected inline notice & hint in detail view:\n%s", view)
	}
	if strings.Contains(view, "p 打印") {
		t.Fatalf("expected HidePrint to omit 'p' print hint from footer:\n%s", view)
	}
	var tm tea.Model = m
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if res := tm.(detailModel); res.printOnExit || res.quitting {
		t.Fatalf("expected 'p' key to be ignored when HidePrint is true")
	}
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if res := tm.(detailModel); res.triggeredID != "copy" || !res.quitting {
		t.Fatalf("expected 'c' action to trigger 'copy', got id=%q quitting=%v", res.triggeredID, res.quitting)
	}
}

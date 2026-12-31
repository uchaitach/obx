package tui

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"obtool/internal/auth"
	"obtool/internal/protocol"
)

func TestAdminDashboardNumberShortcuts(t *testing.T) {
	profile := protocol.SessionProfile{Menus: auth.VisibleMenus(auth.RoleAdmin)}
	limit := len(profile.Menus)
	if limit > 9 {
		limit = 9
	}
	for i := 0; i < limit; i++ {
		menu := profile.Menus[i]
		key := rune('1' + i)
		model := NewDashboardModel(profile)
		next, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}})
		got := next.(DashboardModel)
		if got.chosen != menu.ID || !got.quitting {
			t.Errorf("shortcut %c selected %q, want %q", key, got.chosen, menu.ID)
		}
	}
	if len(profile.Menus) > 9 {
		model := NewDashboardModel(profile)
		next, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
		next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
		got := next.(DashboardModel)
		want := profile.Menus[len(profile.Menus)-1].ID
		if got.chosen != want || !got.quitting {
			t.Errorf("G+Enter selected %q, want %q", got.chosen, want)
		}
	}
}

func TestEffectiveUIModeResolution(t *testing.T) {
	t.Cleanup(func() { SetUIMode(ModeAuto) })

	SetUIMode(ModeShell)
	if !IsShellMode() {
		t.Fatalf("expected shell mode when explicitly set")
	}

	SetUIMode(ModeTUI)
	if IsShellMode() {
		t.Fatalf("expected tui mode when explicitly set")
	}

	SetUIMode(ModeAuto)
	t.Setenv("OBX_UI", "shell")
	if !IsShellMode() {
		t.Fatalf("expected shell mode via OBX_UI=shell")
	}

	t.Setenv("OBX_UI", "")
	t.Setenv("TERM", "dumb")
	if !IsShellMode() {
		t.Fatalf("expected shell fallback when TERM=dumb")
	}

	t.Setenv("TERM", "xterm-256color")
	if IsShellMode() {
		t.Fatalf("expected inline tui mode for xterm-256color")
	}
}

func TestSelectOneShellFilterAndSelect(t *testing.T) {
	opts := []Option{
		{ID: "c1", Label: "ob_prod_pay", Detail: "v4.3.5.0"},
		{ID: "c2", Label: "ob_prod_crm", Detail: "v3.2.4.4"},
		{ID: "add", Label: "[+ 注册集群]", IsAction: true},
	}

	// Filter by "crm", then pick item 1
	in := strings.NewReader("crm\n1\n")
	var out bytes.Buffer
	chosen, err := selectOneShell(in, &out, "集群列表", "选一个", opts, true)
	if err != nil {
		t.Fatalf("selectOneShell error: %v", err)
	}
	if chosen == nil || chosen.ID != "c2" {
		t.Fatalf("expected c2, got %+v (output=%s)", chosen, out.String())
	}

	// Cancel via 0
	in2 := strings.NewReader("0\n")
	var out2 bytes.Buffer
	chosen2, err := selectOneShell(in2, &out2, "集群列表", "", opts, false)
	if err != nil || chosen2 != nil {
		t.Fatalf("expected nil on cancel, got %+v err=%v", chosen2, err)
	}
}

func TestSelectPagedTableShellBoundsAndFiltersLongLists(t *testing.T) {
	var opts []Option
	for i := 1; i <= 105; i++ {
		name := fmt.Sprintf("tenant_%03d", i)
		opts = append(opts, Option{ID: name, Label: name, Columns: []string{name, "待纳管"}})
	}
	render := func(input string) (*Option, string) {
		t.Helper()
		var out bytes.Buffer
		chosen, err := selectTableShellPaged(strings.NewReader(input), &out, "待纳管", "", []string{"租户", "详情"}, opts, true, "", 20)
		if err != nil {
			t.Fatal(err)
		}
		return chosen, out.String()
	}

	first, output := render("0\n")
	if first != nil || !strings.Contains(output, "显示 1-20 / 共 105 项") || strings.Contains(output, "tenant_021") {
		t.Fatalf("first page exceeds its viewport or does not return:\n%s", output)
	}
	last, output := render(strings.Repeat("n\n", 5) + "105\n")
	if last == nil || last.ID != "tenant_105" || !strings.Contains(output, "显示 101-105 / 共 105 项") {
		t.Fatalf("last page or its numbering is wrong: option=%+v\n%s", last, output)
	}
	filtered, output := render("n\n/tenant_105\n1\n")
	if filtered == nil || filtered.ID != "tenant_105" || !strings.Contains(output, "当前筛选") {
		t.Fatalf("filter did not restart on the first page: option=%+v\n%s", filtered, output)
	}
}

func TestDisplayWidthAndCJKAlignment(t *testing.T) {
	// CJK characters take 2 cells each; ASCII takes 1 cell.
	s1 := "1. 免密连库"        // 3 + 8 = 11 cells
	s2 := "9. 系统配置与审计中心" // 3 + 18 = 21 cells
	if got := DisplayWidth(s1); got != 11 {
		t.Fatalf("DisplayWidth(%q) = %d, want 11", s1, got)
	}
	if got := DisplayWidth(s2); got != 21 {
		t.Fatalf("DisplayWidth(%q) = %d, want 21", s2, got)
	}

	p1 := PadRight(s1, 22)
	p2 := PadRight(s2, 22)
	if DisplayWidth(p1) != 22 || DisplayWidth(p2) != 22 {
		t.Fatalf("PadRight mismatch: w(p1)=%d w(p2)=%d", DisplayWidth(p1), DisplayWidth(p2))
	}

	// Verify table row formatting keeps exact cell width across mixed CJK/ASCII rows
	headers := []string{"集群名", "版本", "OBProxy 接入", "sys 凭证"}
	rows := [][]string{
		{"ob_prod_01", "v4.3.5.0", "10.0.0.1:2883", "root:OK"},
		{"ob_core_pay_cn", "v3.2.4.4", "vip.ob.local:2883", "root:未纳管 | view:OK"},
	}
	widths := ComputeColumnWidths(headers, rows, 90, 2)
	hLine := FormatRow(headers, widths, 2)
	r1 := FormatRow(rows[0], widths, 2)
	r2 := FormatRow(rows[1], widths, 2)
	if DisplayWidth(hLine) != DisplayWidth(r1) || DisplayWidth(r1) != DisplayWidth(r2) {
		t.Fatalf("table row display widths differ: hdr=%d r1=%d r2=%d\n%s\n%s\n%s",
			DisplayWidth(hLine), DisplayWidth(r1), DisplayWidth(r2), hLine, r1, r2)
	}

	// Verify narrow terminal truncation never exceeds budget
	narrowWidths := ComputeColumnWidths(headers, rows, 48, 2)
	narrowRow := FormatRow(rows[1], narrowWidths, 2)
	if DisplayWidth(narrowRow) > 48 {
		t.Fatalf("narrow row exceeded budget 48: got %d (%q)", DisplayWidth(narrowRow), narrowRow)
	}
}

func TestShellTenantPickerFiltersBothFormats(t *testing.T) {
	items := []Option{
		tenantPickerOption(0, protocol.TenantSummary{ClusterName: "prod", TenantName: "pay", Alias: "支付"}),
		tenantPickerOption(1, protocol.TenantSummary{ClusterName: "test", TenantName: "pay"}),
	}
	for _, query := range []string{"prod", "pay prod", "pay#prod", "prod/pay", "支付"} {
		matches := filterOptions(items, query)
		if len(matches) != 1 || matches[0].Label != "pay#prod" {
			t.Errorf("filterOptions(%q) = %+v; want pay#prod", query, matches)
		}
	}
	if matches := filterOptions(items, "pay"); len(matches) != 2 {
		t.Errorf("tenant name alone should match both clusters; got %+v", matches)
	}
}

func TestAllTUIViewsRenderWithoutPanic(t *testing.T) {
	items := []protocol.TenantSummary{
		{
			ClusterName: "ob_prod",
			TenantName:  "sys",
			IsSystem:    true,
			OBVersion:   "4.3.5.0",
			CompatMode:  "mysql",
			Alias:       "[SYS 系统租户]",
			Accounts:    []protocol.AccountSummary{{Username: "root", RoleType: "admin", CredentialStatus: "managed"}},
		},
	}
	// Empty query (renders CJK placeholder) + CJK query across normal and narrow terminals
	for _, q := range []string{"", "支付核心租户超长中文关键字测试过滤输入"} {
		pm := NewPickerModel("选择要连接的 OceanBase 租户", items, q)
		pm.width = 100
		if out := pm.View(); q == "" && !strings.Contains(out, "sys#ob_prod") {
			t.Fatalf("unexpected PickerModel view at width 100: %s", out)
		}
		pm.width = 60
		_ = pm.View()
	}

	sm := newSelectorModel("租户台账管理", "副标题", []string{"租户#集群", "模式"}, []Option{
		{ID: "1", Label: "sys#ob_prod", Columns: []string{"sys#ob_prod", "mysql"}, SearchText: "ob_prod/sys"},
		{ID: "add", Label: "[+ 扫描集群]", Detail: "自动发现", IsAction: true},
	}, true)
	sm.width = 60
	_ = sm.View()
	sm.input.SetValue("超长中文关键字测试输入不影响渲染")
	sm.applyFilter()
	_ = sm.View()

	dm := NewDashboardModel(protocol.SessionProfile{
		Env:    "prod",
		OSUser: "root",
		Role:   "admin",
		Menus:  auth.VisibleMenus(auth.RoleAdmin),
	})
	dm.width = 80
	if out := dm.View(); !strings.Contains(out, "免密连库") {
		t.Fatalf("unexpected DashboardModel view: %s", out)
	}

	cm := NewClusterMultiModel("选择要同步的集群", []protocol.OCPDiscoveredCluster{
		{ClusterName: "ob_c1", OBVersion: "4.3.5.0", Status: "RUNNING", TenantCount: 3, OBProxyHost: "10.0.0.1", OBProxyPort: 2883, EndpointSource: "obproxy_vip"},
	})
	cm.width = 80
	_ = cm.View()
}

func TestSelectTableTopPinnedActionsRenderOrder(t *testing.T) {
	opts := []Option{
		{ID: "all", Label: "[▶ 一键并发纳管全部未纳管租户 (2 个)]", Detail: "置顶批量操作", IsAction: true},
		{ID: "pick", Label: "[▶ 勾选部分未纳管租户批量纳管]", Detail: "多选并发", IsAction: true},
		{ID: "t1", Label: "t_pay_01", Columns: []string{"t_pay_01", "mysql", "未纳管"}},
		{ID: "t2", Label: "t_pay_02", Columns: []string{"t_pay_02", "oracle", "未纳管"}},
	}
	headers := []string{"租户名", "模式", "状态"}

	// Inline TUI mode: pinned actions must render BEFORE table headers and data rows
	sm := newSelectorModel("第 2 层: 集群租户缺口", "副标题", headers, opts, true)
	sm.width = 100
	view := sm.View()
	idxAct := strings.Index(view, "一键并发纳管全部未纳管租户")
	idxPick := strings.Index(view, "勾选部分未纳管租户批量纳管")
	idxHdr := strings.Index(view, "租户名")
	idxRow := strings.Index(view, "t_pay_01")
	if idxAct < 0 || idxPick < 0 || idxHdr < 0 || idxRow < 0 {
		t.Fatalf("missing expected text in TUI view:\n%s", view)
	}
	if !(idxAct < idxPick && idxPick < idxHdr && idxHdr < idxRow) {
		t.Fatalf("expected pinned actions before headers and data rows (act=%d, pick=%d, hdr=%d, row=%d)\n%s",
			idxAct, idxPick, idxHdr, idxRow, view)
	}

	// Shell fallback mode: same ordering + selects item 1 cleanly
	in := strings.NewReader("1\n")
	var out bytes.Buffer
	chosen, err := selectTableShell(in, &out, "第 2 层", "", headers, opts, true)
	if err != nil || chosen == nil || chosen.ID != "all" {
		t.Fatalf("selectTableShell failed: chosen=%+v err=%v", chosen, err)
	}
	shellOut := out.String()
	sAct := strings.Index(shellOut, "一键并发纳管全部未纳管租户")
	sHdr := strings.Index(shellOut, "租户名")
	sRow := strings.Index(shellOut, "t_pay_01")
	if !(sAct >= 0 && sAct < sHdr && sHdr < sRow) {
		t.Fatalf("expected pinned actions before headers and data rows in shell mode:\n%s", shellOut)
	}
}

func TestMultiSelectPaginationCrossSearchAndInlineClear(t *testing.T) {
	// 1. Build 300 tables to simulate large schema export
	opts := make([]Option, 0, 300)
	for i := 1; i <= 100; i++ {
		name := fmt.Sprintf("t_order_%03d", i)
		opts = append(opts, Option{ID: name, Label: name, Detail: "TABLE"})
	}
	for i := 1; i <= 100; i++ {
		name := fmt.Sprintf("t_pay_%03d", i)
		opts = append(opts, Option{ID: name, Label: name, Detail: "TABLE"})
	}
	for i := 1; i <= 100; i++ {
		name := fmt.Sprintf("t_log_%03d", i)
		opts = append(opts, Option{ID: name, Label: name, Detail: "TABLE"})
	}

	m := newOptionMultiModel("勾选需要导出的表", "[3/5] 库: test_app", opts, nil, true)
	m.width = 100
	m.height = 24
	view := m.View()
	if lineCnt := strings.Count(view, "\n"); lineCnt >= 24 {
		t.Fatalf("expected viewport height < 24 rows, got %d lines:\n%s", lineCnt, view)
	}

	// 2. Enter with 0 selected under requireAtLeastOne must stay open with hint
	nextM, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nextM.(optionMultiModel)
	if m.confirmed || cmd != nil || !strings.Contains(m.View(), "请先按 Tab 勾选至少 1 项") {
		t.Fatalf("expected empty required selection to stay open with hint, confirmed=%v", m.confirmed)
	}

	// 3. Search "order" -> Tab select first two -> Esc clears search without quitting
	for _, r := range "order" {
		nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = nextM.(optionMultiModel)
	}
	if len(m.filtered) != 100 {
		t.Fatalf("expected 100 filtered matches for 'order', got %d", len(m.filtered))
	}
	nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = nextM.(optionMultiModel)
	nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = nextM.(optionMultiModel)
	nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = nextM.(optionMultiModel)

	nextM, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = nextM.(optionMultiModel)
	if m.cancelled || cmd != nil || m.input.Value() != "" {
		t.Fatalf("first Esc with non-empty query should only clear search, cancelled=%v q=%q", m.cancelled, m.input.Value())
	}

	// 4. Search "pay" -> Tab select 1 -> Ctrl+O shows only selected (3 total)
	for _, r := range "pay" {
		nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = nextM.(optionMultiModel)
	}
	nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = nextM.(optionMultiModel)
	if len(m.selected) != 3 {
		t.Fatalf("expected 3 selected across searches, got %d (%+v)", len(m.selected), m.selected)
	}

	// Clear query via Esc, then Ctrl+O only-selected toggle
	nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = nextM.(optionMultiModel)
	nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlO})
	m = nextM.(optionMultiModel)
	if !m.onlySelected || len(m.filtered) != 3 {
		t.Fatalf("expected Ctrl+O only-selected mode with 3 items, got onlySelected=%v len=%d", m.onlySelected, len(m.filtered))
	}

	// 5. Enter confirms and renders empty view for inline screen clearing
	nextM, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nextM.(optionMultiModel)
	if !m.confirmed || !m.quitting || m.View() != "" {
		t.Fatalf("expected clean empty exit view on confirm, confirmed=%v quitting=%v view=%q", m.confirmed, m.quitting, m.View())
	}

	// 6. Verify all other inline models render empty View() on quit (inplace refresh)
	sm := newSelectorModel("标题", "副标题", nil, []Option{{ID: "a", Label: "A"}}, false)
	smNext, _ := sm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if smRes := smNext.(selectorModel); !smRes.quitting || smRes.View() != "" {
		t.Fatalf("selectorModel exit view should be empty")
	}

	pm := NewPickerModel("租户", []protocol.TenantSummary{{ClusterName: "c1", TenantName: "t1"}}, "")
	pmNext, _ := pm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if pmRes := pmNext.(PickerModel); !pmRes.quitting || pmRes.View() != "" {
		t.Fatalf("PickerModel exit view should be empty")
	}

	dm := NewDashboardModel(protocol.SessionProfile{Menus: auth.VisibleMenus(auth.RoleAdmin)})
	dmNext, _ := dm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if dmRes := dmNext.(DashboardModel); !dmRes.quitting || dmRes.View() != "" {
		t.Fatalf("DashboardModel exit view should be empty")
	}

	cm := NewClusterMultiModel("集群", []protocol.OCPDiscoveredCluster{{ClusterName: "c1", Status: "RUNNING"}})
	cmNext, _ := cm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmRes := cmNext.(ClusterMultiModel); !cmRes.quitting || cmRes.View() != "" {
		t.Fatalf("ClusterMultiModel exit view should be empty")
	}
}

func TestPromptInputEditClearValidateAndQuitClear(t *testing.T) {
	validatePositive := func(s string) error {
		if s == "" {
			return nil
		}
		if s == "bad" {
			return fmt.Errorf("必须为正整数")
		}
		return nil
	}

	m := newInputModel("并发线程数 --thread", "留空恢复安全默认", "", "4", validatePositive)
	if !strings.Contains(m.View(), "4") {
		t.Fatalf("expected initial value '4' rendered in input view:\n%s", m.View())
	}

	// Ctrl+U clears the prefilled default
	nextM, _ := m.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	m = nextM.(inputModel)
	if m.input.Value() != "" {
		t.Fatalf("expected Ctrl+U to clear input, got %q", m.input.Value())
	}

	// Validation failure keeps prompt open and shows error message
	for _, r := range "bad" {
		nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = nextM.(inputModel)
	}
	nextM, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nextM.(inputModel)
	if m.confirmed || cmd != nil || !strings.Contains(m.View(), "必须为正整数") {
		t.Fatalf("expected validation failure to stay open with error, confirmed=%v view=%s", m.confirmed, m.View())
	}

	// Clear then confirm empty value (reset to default) -> exits cleanly with empty View()
	nextM, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	m = nextM.(inputModel)
	nextM, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nextM.(inputModel)
	if !m.confirmed || !m.quitting || cmd == nil || m.View() != "" {
		t.Fatalf("expected clean empty exit view on confirm, confirmed=%v quitting=%v view=%q", m.confirmed, m.quitting, m.View())
	}

	// Esc cancels cleanly with empty View()
	mEsc := newInputModel("标题", "", "", "val", nil)
	nextEsc, cmdEsc := mEsc.Update(tea.KeyMsg{Type: tea.KeyEsc})
	mEscRes := nextEsc.(inputModel)
	if !mEscRes.cancelled || !mEscRes.quitting || cmdEsc == nil || mEscRes.View() != "" {
		t.Fatalf("expected clean empty exit view on Esc")
	}
}

func TestStripLeadingNumberPrefixAndNoDoubleNumbering(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "1. 安装根目录", want: "安装根目录"},
		{in: "12.  多空格字段", want: "多空格字段"},
		{in: "4.3.5", want: "4.3.5"},
		{in: "2.x,3.x", want: "2.x,3.x"},
		{in: "3.x", want: "3.x"},
		{in: "2.x", want: "2.x"},
	}
	for _, tc := range cases {
		if got := stripLeadingNumberPrefix(tc.in); got != tc.want {
			t.Fatalf("stripLeadingNumberPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	opts := []Option{
		{ID: "dir", Label: "1. 安装根目录: /opt/dumper", Detail: "测试细节"},
		{ID: "ver", Label: "2.x,3.x", Detail: "版本号不被剥离"},
	}
	m := newSelectorModel("测试标题", "", nil, opts, false)
	v := m.View()
	if strings.Contains(v, "1. 1.") {
		t.Fatalf("View rendered duplicate number prefix:\n%s", v)
	}
	if !strings.Contains(v, "1. 安装根目录: /opt/dumper") {
		t.Fatalf("expected stripped label with single numbering in View:\n%s", v)
	}
	if !strings.Contains(v, "2. 2.x,3.x") {
		t.Fatalf("expected version label preserved in View:\n%s", v)
	}

	var shellOut bytes.Buffer
	chosen, err := selectOneShell(strings.NewReader("1\n"), &shellOut, "测试标题", "", opts, false)
	if err != nil || chosen == nil || chosen.ID != "dir" {
		t.Fatalf("selectOneShell unexpected result: chosen=%+v err=%v", chosen, err)
	}
	if strings.Contains(shellOut.String(), "1) 1.") {
		t.Fatalf("selectOneShell rendered duplicate number prefix:\n%s", shellOut.String())
	}
	if !strings.Contains(shellOut.String(), " 1) 安装根目录: /opt/dumper") {
		t.Fatalf("expected stripped label in selectOneShell output:\n%s", shellOut.String())
	}
}

func TestSelectorDefaultPreselectionAndShellDefaultEnter(t *testing.T) {
	opts := []Option{
		{ID: "utf8mb4_general_ci", Label: "utf8mb4_general_ci [推荐默认]", Detail: "通用"},
		{ID: "utf8mb4_bin", Label: "utf8mb4_bin", Detail: "二进制"},
		{ID: "utf8mb4_unicode_ci", Label: "utf8mb4_unicode_ci", Detail: "Unicode"},
	}

	m := newSelectorModelDefault("选择字符序", "", nil, opts, false, "utf8mb4_bin")
	if m.cursor != 1 {
		t.Fatalf("expected default cursor=1 for utf8mb4_bin, got %d", m.cursor)
	}

	// Shell 模式：空回车命中 defaultID，0 返回 nil
	var shellOut bytes.Buffer
	chosen, err := selectTableShellDefault(strings.NewReader("\n"), &shellOut, "选择字符序", "", nil, opts, false, "utf8mb4_bin")
	if err != nil || chosen == nil || chosen.ID != "utf8mb4_bin" {
		t.Fatalf("expected empty enter to pick default utf8mb4_bin, got chosen=%+v err=%v", chosen, err)
	}
	if !strings.Contains(shellOut.String(), "[默认 2]") {
		t.Fatalf("expected [默认 2] prompt hint, got:\n%s", shellOut.String())
	}

	chosenCancel, err := selectTableShellDefault(strings.NewReader("0\n"), &shellOut, "选择字符序", "", nil, opts, false, "utf8mb4_bin")
	if err != nil || chosenCancel != nil {
		t.Fatalf("expected 0 to cancel even with defaultID, got %+v err=%v", chosenCancel, err)
	}
}

func TestSelectorDoubleDigitNumberingAndAlignment(t *testing.T) {
	opts := make([]Option, 0, 11)
	for i := 1; i <= 11; i++ {
		opts = append(opts, Option{
			ID:     fmt.Sprintf("item_%d", i),
			Label:  fmt.Sprintf("配置模块_%02d", i),
			Detail: fmt.Sprintf("detail_%02d", i),
		})
	}

	m := newSelectorModel("系统配置与审计中心", "测试两位数编号", nil, opts, false)
	m.width = 100
	m.height = 30
	view := m.View()

	for _, want := range []string{" 1. 配置模块_01", " 9. 配置模块_09", "10. 配置模块_10", "11. 配置模块_11"} {
		if !strings.Contains(view, want) {
			t.Fatalf("expected %q in view:\n%s", want, view)
		}
	}

	// Verify item 1 and item 10 align on label start column and detail column.
	var line1, line10 string
	for _, ln := range strings.Split(view, "\n") {
		if strings.Contains(ln, "配置模块_01") {
			line1 = ln
		}
		if strings.Contains(ln, "配置模块_10") {
			line10 = ln
		}
	}
	if line1 == "" || line10 == "" {
		t.Fatalf("missing rendered lines for item 1 or item 10:\n%s", view)
	}
	lblStart1 := strings.Index(line1, "配置模块_01")
	lblStart10 := strings.Index(line10, "配置模块_10")
	// line1 has "> " prefix wrapped in ANSI; compare suffix alignment after label/detail start.
	detStart1 := strings.Index(line1, "detail_01")
	detStart10 := strings.Index(line10, "detail_10")
	if lblStart1 < 0 || lblStart10 < 0 || detStart1 < 0 || detStart10 < 0 {
		t.Fatalf("missing expected label/detail markers: line1=%q line10=%q", line1, line10)
	}
	// Check relative distance from label start to detail start matches exactly across single/double digit items.
	if DisplayWidth(line1[lblStart1:detStart1]) != DisplayWidth(line10[lblStart10:detStart10]) {
		t.Fatalf("detail column misaligned between 1 and 10: w1=%d w10=%d\nline1=%q\nline10=%q",
			DisplayWidth(line1[lblStart1:detStart1]), DisplayWidth(line10[lblStart10:detStart10]), line1, line10)
	}
	// On unselected lines (move cursor away from 0), check exact prefix alignment of item 2 and item 10.
	moved, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	unselectedView := moved.(selectorModel).View()
	var uLine1, uLine10 string
	for _, ln := range strings.Split(unselectedView, "\n") {
		if strings.Contains(ln, "配置模块_01") {
			uLine1 = ln
		}
		if strings.Contains(ln, "配置模块_10") {
			uLine10 = ln
		}
	}
	if strings.Index(uLine1, "配置模块_01") != strings.Index(uLine10, "配置模块_10") {
		t.Fatalf("label start column misaligned: line1=%q line10=%q", uLine1, uLine10)
	}
	if strings.Index(uLine1, "detail_01") != strings.Index(uLine10, "detail_10") {
		t.Fatalf("detail start column misaligned: line1=%q line10=%q", uLine1, uLine10)
	}

	// Verify <= 9 items keep compact "1. " format without leading space.
	shortM := newSelectorModel("短菜单", "", nil, opts[:3], false)
	shortM.width = 100
	shortM.height = 24
	shortView := shortM.View()
	if !strings.Contains(shortView, "> 1. 配置模块_01") || strings.Contains(shortView, ">  1. 配置模块_01") {
		t.Fatalf("expected compact '1. ' format for <= 9 items, got:\n%s", shortView)
	}

	// Verify quick key '1' selects item 1.
	quickModel, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	quickRes := quickModel.(selectorModel)
	if quickRes.selected == nil || quickRes.selected.ID != "item_1" || !quickRes.quitting {
		t.Fatalf("expected quick key '1' to select item_1, got selected=%+v quitting=%v", quickRes.selected, quickRes.quitting)
	}

	// Verify cursor navigation down to item 10 and Enter selects item 10.
	navModel := tea.Model(m)
	for i := 0; i < 9; i++ {
		navModel, _ = navModel.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	navModel, _ = navModel.Update(tea.KeyMsg{Type: tea.KeyEnter})
	navRes := navModel.(selectorModel)
	if navRes.selected == nil || navRes.selected.ID != "item_10" || !navRes.quitting {
		t.Fatalf("expected down x9 + enter to select item_10, got selected=%+v quitting=%v", navRes.selected, navRes.quitting)
	}
}

func TestFormatTenantAccountsSummaryFiltersAuxiliaryRoles(t *testing.T) {
	cases := []struct {
		name     string
		accs     []protocol.AccountSummary
		wantText string
		wantTone CellTone
	}{
		{
			name: "core managed only ignores unmanaged auxiliary roles",
			accs: []protocol.AccountSummary{
				{Username: "ro", RoleType: "readonly", CredentialStatus: "managed"},
				{Username: "app1", RoleType: "biz", CredentialStatus: "managed"},
				{Username: "app2", RoleType: "biz", CredentialStatus: "managed"},
				{Username: "root", RoleType: "admin", CredentialStatus: "managed"},
				{Username: "oms_sync", RoleType: "sync", CredentialStatus: "unmanaged"},
				{Username: "ob_mon", RoleType: "monitor", CredentialStatus: "unmanaged"},
				{Username: "ob_arc", RoleType: "archive", CredentialStatus: "managed"},
			},
			wantText: "4可用 (管理/业务/只读)",
			wantTone: ToneSuccess,
		},
		{
			name: "partial core unmanaged warns",
			accs: []protocol.AccountSummary{
				{Username: "root", RoleType: "admin", CredentialStatus: "managed"},
				{Username: "ro", RoleType: "readonly", CredentialStatus: "managed"},
				{Username: "app", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "sync1", RoleType: "sync", CredentialStatus: "unmanaged"},
			},
			wantText: "2可用 (管理/只读) · 1未纳管",
			wantTone: ToneWarn,
		},
		{
			name: "zero core managed with core unmanaged",
			accs: []protocol.AccountSummary{
				{Username: "root", RoleType: "admin", CredentialStatus: "unmanaged"},
				{Username: "app", RoleType: "biz", CredentialStatus: "unmanaged"},
			},
			wantText: "0可用 · 2未纳管",
			wantTone: ToneWarn,
		},
		{
			name: "only auxiliary accounts treated as no login accounts",
			accs: []protocol.AccountSummary{
				{Username: "oms_sync", RoleType: "sync", CredentialStatus: "managed"},
				{Username: "ob_mon", RoleType: "monitor", CredentialStatus: "unmanaged"},
			},
			wantText: "无可用账号",
			wantTone: ToneError,
		},
		{
			name:     "empty accounts",
			accs:     nil,
			wantText: "无可用账号",
			wantTone: ToneError,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotText, gotTone := FormatTenantAccountsSummary(tc.accs)
			if gotText != tc.wantText || gotTone != tc.wantTone {
				t.Fatalf("FormatTenantAccountsSummary() = (%q, %v), want (%q, %v)", gotText, gotTone, tc.wantText, tc.wantTone)
			}
		})
	}
}

func TestFormatTenantAccountsPreviewOrderAndWidthBounds(t *testing.T) {
	accs := []protocol.AccountSummary{
		{Username: "ob_ro", RoleType: "readonly", IsDefault: true, CredentialStatus: "managed"},
		{Username: "pay_app2", RoleType: "biz", CredentialStatus: "managed"},
		{Username: "pay_app", RoleType: "biz", IsDefault: true, CredentialStatus: "managed"},
		{Username: "root", RoleType: "admin", IsDefault: true, CredentialStatus: "managed"},
		{Username: "pay_unm", RoleType: "biz", CredentialStatus: "unmanaged"},
		{Username: "sync_u", RoleType: "sync", CredentialStatus: "managed"},
		{Username: "mon_u", RoleType: "monitor", CredentialStatus: "unmanaged"},
	}

	wide := FormatTenantAccountsPreview(accs, 120)
	wantWide := "当前账号: root*[管理] · pay_app*[业务] · pay_app2[业务] · ob_ro*[只读] | 未纳管: pay_unm[业务]"
	if wide != wantWide {
		t.Fatalf("wide preview = %q, want %q", wide, wantWide)
	}
	if strings.Contains(wide, "sync_u") || strings.Contains(wide, "mon_u") {
		t.Fatalf("preview must exclude auxiliary accounts: %q", wide)
	}

	// Narrow widths must fit strictly within budget, truncate whole entries with ...+N, and keep unmanaged hint.
	for _, w := range []int{72, 60, 48, 32} {
		got := FormatTenantAccountsPreview(accs, w)
		if DisplayWidth(got) > w {
			t.Fatalf("width %d exceeded: DisplayWidth(%q) = %d", w, got, DisplayWidth(got))
		}
		if w >= 48 && !strings.Contains(got, "...+") {
			t.Fatalf("expected whole-entry truncation marker ...+N at width %d, got %q", w, got)
		}
		if w >= 48 && !strings.Contains(got, "未纳管") {
			t.Fatalf("expected unmanaged summary preserved at width %d, got %q", w, got)
		}
	}

	// Only auxiliary accounts -> no core login accounts.
	onlyAux := FormatTenantAccountsPreview([]protocol.AccountSummary{
		{Username: "sync_u", RoleType: "sync", CredentialStatus: "managed"},
	}, 80)
	if onlyAux != "当前账号: 无可用登录账号" {
		t.Fatalf("onlyAux preview = %q", onlyAux)
	}
}

func TestPickerAndSelectorFixedPreviewHeightStability(t *testing.T) {
	items := []protocol.TenantSummary{
		{
			ClusterName: "ob_prod",
			TenantName:  "pay_core",
			CompatMode:  "mysql",
			OBVersion:   "4.2.5",
			Alias:       "核心支付",
			Accounts: []protocol.AccountSummary{
				{Username: "root", RoleType: "admin", IsDefault: true, CredentialStatus: "managed"},
				{Username: "pay_app", RoleType: "biz", CredentialStatus: "managed"},
				{Username: "oms_sync", RoleType: "sync", CredentialStatus: "unmanaged"},
			},
		},
		{
			ClusterName: "ob_prod",
			TenantName:  "crm_ro",
			CompatMode:  "oracle",
			OBVersion:   "4.2.5",
			Accounts: []protocol.AccountSummary{
				{Username: "CRM_RO", RoleType: "readonly", IsDefault: true, CredentialStatus: "unmanaged"},
			},
		},
	}

	pm := NewPickerModel("选择租户", items, "")
	pm.width = 100
	pm.height = 24
	// MatchTenants sorts alphabetically when frecency is tied: crm_ro#ob_prod comes first, then pay_core#ob_prod.
	view0 := StripANSI(pm.View())
	if !strings.Contains(view0, "0可用 · 1未纳管") || !strings.Contains(view0, "CRM_RO*[只读]") || strings.Contains(view0, "oms_sync") {
		t.Fatalf("unexpected initial PickerModel view:\n%s", view0)
	}
	lines0 := strings.Count(view0, "\n")
	if lines0 >= 24 {
		t.Fatalf("PickerModel exceeded 24-row viewport: %d lines\n%s", lines0, view0)
	}

	nextPM, _ := pm.Update(tea.KeyMsg{Type: tea.KeyDown})
	pm = nextPM.(PickerModel)
	view1 := StripANSI(pm.View())
	if !strings.Contains(view1, "2可用 (管理/业务)") || !strings.Contains(view1, "root*[管理]") || strings.Contains(view1, "oms_sync") {
		t.Fatalf("expected preview to follow cursor on PickerModel:\n%s", view1)
	}
	if strings.Count(view1, "\n") != lines0 {
		t.Fatalf("PickerModel height jittered between rows: %d vs %d", lines0, strings.Count(view1, "\n"))
	}

	// Verify selectorModel keeps constant height between top action placeholder and tenant preview row.
	opts := []Option{
		{ID: "action:scan", Label: "+ 扫描集群", Detail: "置顶操作", IsAction: true},
		{
			ID:      "tenant:1",
			Label:   "pay_core#ob_prod",
			Columns: []string{"pay_core#ob_prod", "mysql", "正常", "v4.2.5", "核心支付", "2可用 (管理/业务)"},
			PreviewFn: func(maxW int) string {
				return FormatTenantAccountsPreview(items[0].Accounts, maxW)
			},
		},
	}
	sm := newSelectorModelConfig(SelectConfig{
		Title:              "租户管理",
		Subtitle:           "可见 1 个租户",
		Headers:            []string{"租户#集群", "模式", "状态", "版本", "别名", "可用账号"},
		Options:            opts,
		SearchMode:         SearchImmediate,
		PreviewPlaceholder: "移动光标至租户行查看账号明细",
	})
	sm.width = 100
	sm.height = 24
	sView0 := StripANSI(sm.View())
	if !strings.Contains(sView0, "移动光标至租户行查看账号明细") {
		t.Fatalf("expected placeholder on top action row:\n%s", sView0)
	}
	sLines0 := strings.Count(sView0, "\n")
	if sLines0 >= 24 {
		t.Fatalf("selectorModel exceeded 24-row viewport: %d lines\n%s", sLines0, sView0)
	}

	nextSM, _ := sm.Update(tea.KeyMsg{Type: tea.KeyDown})
	sm = nextSM.(selectorModel)
	sView1 := StripANSI(sm.View())
	if !strings.Contains(sView1, "root*[管理]") {
		t.Fatalf("expected tenant account preview on cursor row:\n%s", sView1)
	}
	if strings.Count(sView1, "\n") != sLines0 {
		t.Fatalf("selectorModel height jittered between action row and tenant row: %d vs %d", sLines0, strings.Count(sView1, "\n"))
	}
}

func TestAmbiguousWidthNeverWrapsInlineViews(t *testing.T) {
	// East Asian Ambiguous characters must be conservatively counted as 2 cells so
	// CJK SSH clients never physically wrap inline Bubble Tea frames and leave ghost rows.
	for _, ch := range []string{"·", "↑", "↓", "←", "→", "—", "─", "●"} {
		if got := DisplayWidth(ch); got != 2 {
			t.Fatalf("DisplayWidth(%q) = %d, want 2 (conservative East Asian Ambiguous width)", ch, got)
		}
	}
	for _, ch := range []string{"«", "»", "›", "✓", "✗", "▸", "↳"} {
		if got := DisplayWidth(ch); got != 1 {
			t.Fatalf("DisplayWidth(%q) = %d, want 1 (neutral width)", ch, got)
		}
	}

	// Reproduce the exact tenant-picker scenario: 2 managed + 6 unmanaged accounts joined by " · ".
	items := []protocol.TenantSummary{
		{
			ClusterName: "cstp01",
			TenantName:  "ibp",
			CompatMode:  "oracle",
			OBVersion:   "3.2.4.8",
			Accounts: []protocol.AccountSummary{
				{Username: "SYS", RoleType: "admin", IsDefault: true, CredentialStatus: "managed"},
				{Username: "U_VIEW", RoleType: "readonly", CredentialStatus: "managed"},
				{Username: "AFABAP", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "AFABATCH", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "AFACONSOLE", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "APOLLOCONFIG", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "IBP_CORE", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "SECU", RoleType: "biz", CredentialStatus: "unmanaged"},
			},
		},
		{
			ClusterName: "arch01",
			TenantName:  "ibp_arch",
			CompatMode:  "oracle",
			OBVersion:   "4.2.1.10",
			Accounts: []protocol.AccountSummary{
				{Username: "SYS", RoleType: "admin", IsDefault: true, CredentialStatus: "managed"},
				{Username: "U_VIEW", RoleType: "readonly", CredentialStatus: "managed"},
				{Username: "AFABAP", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "AFABATCH", RoleType: "biz", CredentialStatus: "unmanaged"},
				{Username: "SECU", RoleType: "biz", CredentialStatus: "unmanaged"},
			},
		},
	}

	assertNoPhysicalWrap := func(label, view string, termW int) {
		t.Helper()
		for idx, ln := range strings.Split(StripANSI(view), "\n") {
			eaW := eastAsianWidthCond.StringWidth(ln)
			if eaW >= termW {
				t.Fatalf("%s at termW=%d line %d physically wraps on CJK terminals (eastAsianWidth=%d >= %d): %q",
					label, termW, idx, eaW, termW, ln)
			}
		}
	}

	// Sweep terminal widths across critical boundaries where 5-6 middle dots previously overflowed by 4-6 cells.
	for termW := 70; termW <= 165; termW++ {
		pm := NewPickerModel("选择要连接的 OceanBase 租户", items, "ibp")
		pm.width = termW
		pm.height = 28

		v0 := pm.View()
		assertNoPhysicalWrap("PickerModel[cursor=0]", v0, termW)
		lines0 := strings.Count(v0, "\n")

		next, _ := pm.Update(tea.KeyMsg{Type: tea.KeyDown})
		pm = next.(PickerModel)
		v1 := pm.View()
		assertNoPhysicalWrap("PickerModel[cursor=1]", v1, termW)
		if strings.Count(v1, "\n") != lines0 {
			t.Fatalf("PickerModel line count drifted at termW=%d: %d vs %d", termW, lines0, strings.Count(v1, "\n"))
		}

		opts := []Option{
			{
				ID:      "ibp#cstp01",
				Label:   "ibp#cstp01",
				Columns: tenantRowCells(items[0]),
				PreviewFn: func(maxW int) string {
					return FormatTenantAccountsPreview(items[0].Accounts, maxW)
				},
			},
		}
		sm := newSelectorModelConfig(SelectConfig{
			Title:      "租户管理",
			Headers:    []string{"租户#集群", "模式", "版本", "别名", "可用账号"},
			Options:    opts,
			SearchMode: SearchImmediate,
		})
		sm.width = termW
		sm.height = 28
		assertNoPhysicalWrap("selectorModel", sm.View(), termW)
	}

	// Verify pager view also never wraps lines with many middle dots or box-drawing chars.
	dm := newDetailModel(
		"运维快查 · 慢 SQL",
		"OB v4.3.5 · ORACLE · 通道:sys只读 · 一致性:WEAK · 耗时:88ms · 节点:10.1.1.1 · 租户:ibp",
		strings.Repeat("AFABAP[业务] · ", 14)+"\n"+strings.Repeat("─", 140),
	)
	dm.width = 96
	dm.height = 24
	assertNoPhysicalWrap("detailModel[hscroll]", dm.View(), 96)
	dm.wrapped = true
	assertNoPhysicalWrap("detailModel[wrapped]", dm.View(), 96)
}

func TestFormatAccountRoleLabelAndEmptyPickerView(t *testing.T) {
	cases := map[string]string{
		"admin":    "管理",
		"biz":      "业务",
		"readonly": "只读",
		"sync":     "同步",
		"monitor":  "监控",
		"archive":  "归档",
		"custom":   "custom",
	}
	for in, want := range cases {
		if got := FormatAccountRoleLabel(in); got != want {
			t.Fatalf("FormatAccountRoleLabel(%q) = %q, want %q", in, got, want)
		}
	}

	emptyPM := NewPickerModel("选择要连接的租户", nil, "")
	if view := StripANSI(emptyPM.View()); !strings.Contains(view, "(暂无可选租户)") {
		t.Fatalf("empty picker without query should show 暂无可选租户, got:\n%s", view)
	}
	filteredPM := NewPickerModel("选择要连接的租户", nil, "pay")
	if view := StripANSI(filteredPM.View()); !strings.Contains(view, "(无匹配租户，按 Esc 清空筛选)") {
		t.Fatalf("empty picker with query should show 无匹配租户提示, got:\n%s", view)
	}

	rm := NewRevealModel(protocol.SecretRevealResp{
		ClusterName: "aptv4",
		TenantName:  "t_pay",
		CompatMode:  "mysql",
		Username:    "root",
		RoleType:    "admin",
		Password:    "secret",
		BurnSeconds: 30,
	})
	if view := StripANSI(rm.View()); !strings.Contains(view, "root [管理]") {
		t.Fatalf("reveal modal should render Chinese role label, got:\n%s", view)
	}
}

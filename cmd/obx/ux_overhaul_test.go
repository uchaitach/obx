package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/creack/pty"

	"obtool/internal/auth"
	"obtool/internal/protocol"
	"obtool/internal/tui"
)

func TestFourHighRiskConfirmationPathsDefaultNoAndRPCCounts(t *testing.T) {
	origConfirm := promptConfirmFn
	origSelect := selectMenuFn
	t.Cleanup(func() {
		promptConfirmFn = origConfirm
		selectMenuFn = origSelect
		tui.ResetSessionContext()
	})

	type confirmCase struct {
		name      string
		yes       bool
		cancelled bool
		err       error
		wantCalls int
		wantDone  bool
		wantErr   bool
	}
	cases := []confirmCase{
		{name: "reject", yes: false, cancelled: false, wantCalls: 0, wantDone: false},
		{name: "cancel_esc", yes: true, cancelled: true, wantCalls: 0, wantDone: false},
		{name: "confirm_error", yes: false, cancelled: false, err: errors.New("tty read failed"), wantCalls: 0, wantDone: false, wantErr: true},
		{name: "explicit_confirm", yes: true, cancelled: false, wantCalls: 1, wantDone: true},
	}

	// Paths A, B, C: global filter reset, role rules reset, task detail cancel.
	for _, tc := range cases {
		t.Run("global_filter_reset/"+tc.name, func(t *testing.T) {
			var gotDefaultYes bool
			promptConfirmFn = func(title, subtitle string, defaultYes bool) (bool, bool, error) {
				gotDefaultYes = defaultYes
				return tc.yes, tc.cancelled, tc.err
			}
			calls := 0
			done, err := confirmAndRunGlobalFilterReset(context.Background(), func(context.Context) error {
				calls++
				return nil
			})
			if gotDefaultYes {
				t.Fatalf("expected defaultYes=false")
			}
			if (err != nil) != tc.wantErr || done != tc.wantDone || calls != tc.wantCalls {
				t.Fatalf("got done=%v calls=%d err=%v; want done=%v calls=%d wantErr=%v", done, calls, err, tc.wantDone, tc.wantCalls, tc.wantErr)
			}
		})

		t.Run("role_rules_reset/"+tc.name, func(t *testing.T) {
			var gotDefaultYes bool
			promptConfirmFn = func(title, subtitle string, defaultYes bool) (bool, bool, error) {
				gotDefaultYes = defaultYes
				return tc.yes, tc.cancelled, tc.err
			}
			calls := 0
			done, err := confirmAndRunRoleRulesReset(context.Background(), func(context.Context) error {
				calls++
				return nil
			})
			if gotDefaultYes {
				t.Fatalf("expected defaultYes=false")
			}
			if (err != nil) != tc.wantErr || done != tc.wantDone || calls != tc.wantCalls {
				t.Fatalf("got done=%v calls=%d err=%v; want done=%v calls=%d wantErr=%v", done, calls, err, tc.wantDone, tc.wantCalls, tc.wantErr)
			}
		})

		t.Run("task_detail_cancel/"+tc.name, func(t *testing.T) {
			var gotDefaultYes bool
			promptConfirmFn = func(title, subtitle string, defaultYes bool) (bool, bool, error) {
				gotDefaultYes = defaultYes
				return tc.yes, tc.cancelled, tc.err
			}
			calls := 0
			done, err := confirmAndRunTransferCancel(context.Background(), "tr_1001", func(_ context.Context, id string) error {
				if id != "tr_1001" {
					t.Fatalf("unexpected taskID %q", id)
				}
				calls++
				return nil
			})
			if gotDefaultYes {
				t.Fatalf("expected defaultYes=false")
			}
			if (err != nil) != tc.wantErr || done != tc.wantDone || calls != tc.wantCalls {
				t.Fatalf("got done=%v calls=%d err=%v; want done=%v calls=%d wantErr=%v", done, calls, err, tc.wantDone, tc.wantCalls, tc.wantErr)
			}
		})

		// Path D: foreground watcher Ctrl-C menu -> "cancel" branch.
		t.Run("watch_ctrlc_cancel/"+tc.name, func(t *testing.T) {
			selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) {
				return &tui.Option{ID: "cancel"}, nil
			}
			var gotDefaultYes bool
			promptConfirmFn = func(title, subtitle string, defaultYes bool) (bool, bool, error) {
				gotDefaultYes = defaultYes
				return tc.yes, tc.cancelled, tc.err
			}
			calls := 0
			doneWatching, err := handleWatchCtrlCMenu(context.Background(), "tr_2002", func(_ context.Context, id string) error {
				if id != "tr_2002" {
					t.Fatalf("unexpected taskID %q", id)
				}
				calls++
				return nil
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotDefaultYes {
				t.Fatalf("expected defaultYes=false")
			}
			// Rejected/cancelled/errored cancel must stay in foreground watch (doneWatching=false) and make 0 RPCs.
			wantDoneWatching := tc.wantDone
			if doneWatching != wantDoneWatching || calls != tc.wantCalls {
				t.Fatalf("got doneWatching=%v calls=%d; want doneWatching=%v calls=%d", doneWatching, calls, wantDoneWatching, tc.wantCalls)
			}
		})
	}

	// Verify foreground watch Ctrl-C "bg" and "resume" never invoke cancelFn.
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) { return &tui.Option{ID: "bg"}, nil }
	calls := 0
	doneWatching, err := handleWatchCtrlCMenu(context.Background(), "tr_bg", func(context.Context, string) error { calls++; return nil })
	if err != nil || !doneWatching || calls != 0 {
		t.Fatalf("expected bg to exit watch with 0 cancel calls, got done=%v calls=%d err=%v", doneWatching, calls, err)
	}

	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) { return &tui.Option{ID: "resume"}, nil }
	doneWatching, err = handleWatchCtrlCMenu(context.Background(), "tr_res", func(context.Context, string) error { calls++; return nil })
	if err != nil || doneWatching || calls != 0 {
		t.Fatalf("expected resume to stay watching with 0 cancel calls, got done=%v calls=%d err=%v", doneWatching, calls, err)
	}
}

func TestTransferWatchModelStateTransitionsAndCleanExit(t *testing.T) {
	info := &protocol.TransferTaskInfo{
		ID:            "tr_watch_1",
		ClusterName:   "prod",
		TenantName:    "t_pay",
		Engine:        "obdumper",
		Status:        "running",
		OutputOrInput: "/tmp/out",
		ProgressLine:  "exporting table t_orders...",
	}
	poll := func(context.Context) (*protocol.TransferTaskInfo, error) { return info, nil }

	// Detach via 'b'
	m := newTransferWatchModel(context.Background(), poll, info, time.Now())
	if !strings.Contains(m.View(), "tr_watch_1") {
		t.Fatalf("expected task ID in watch view:\n%s", m.View())
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	res := next.(transferWatchModel)
	if res.reason != watchExitDetach || !res.quitting || res.View() != "" {
		t.Fatalf("expected clean detach exit, got %+v", res)
	}

	// Ctrl-C exits watch model cleanly so stdin is released before interactive confirmation.
	m2 := newTransferWatchModel(context.Background(), poll, info, time.Now())
	next2, _ := m2.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	res2 := next2.(transferWatchModel)
	if res2.reason != watchExitCtrlC || !res2.quitting || res2.View() != "" {
		t.Fatalf("expected clean ctrl-c exit, got %+v", res2)
	}

	// Non-running poll completes watch cleanly.
	doneInfo := *info
	doneInfo.Status = "success"
	m3 := newTransferWatchModel(context.Background(), poll, info, time.Now())
	next3, _ := m3.Update(watchPollMsg{info: &doneInfo})
	res3 := next3.(transferWatchModel)
	if res3.reason != watchExitCompleted || !res3.quitting || res3.View() != "" {
		t.Fatalf("expected clean completed exit, got %+v", res3)
	}
}

func TestGuardMenusCancelledRegressionFixes(t *testing.T) {
	origConfirm := promptConfirmFn
	origInput := promptInputFn
	t.Cleanup(func() {
		promptConfirmFn = origConfirm
		promptInputFn = origInput
	})

	// 1. promptIntField must treat cancelled=false as accepted, cancelled=true as cancelled.
	promptInputFn = func(title, subtitle, placeholder, initialVal string, validate func(string) error) (string, bool, error) {
		return "12", false, nil
	}
	val, ok, err := promptIntField("并发上限", "", 4, 1, 32)
	if err != nil || !ok || val != 12 {
		t.Fatalf("expected valid non-cancelled input to succeed: val=%d ok=%v err=%v", val, ok, err)
	}

	promptInputFn = func(title, subtitle, placeholder, initialVal string, validate func(string) error) (string, bool, error) {
		return "12", true, nil
	}
	val, ok, err = promptIntField("并发上限", "", 4, 1, 32)
	if err != nil || ok || val != 4 {
		t.Fatalf("expected cancelled input to keep curVal and return ok=false: val=%d ok=%v err=%v", val, ok, err)
	}

	// 2. confirmAndResetGuardPolicy must execute on yes=true, cancelled=false and skip on reject/cancel.
	resetCalls := 0
	promptConfirmFn = func(title, subtitle string, defaultYes bool) (bool, bool, error) {
		if defaultYes {
			t.Fatalf("guard reset confirm must default to false")
		}
		return true, false, nil
	}
	done, err := confirmAndResetGuardPolicy(context.Background(), func(context.Context) error { resetCalls++; return nil })
	if err != nil || !done || resetCalls != 1 {
		t.Fatalf("expected confirmed guard reset to run once: done=%v calls=%d err=%v", done, resetCalls, err)
	}

	promptConfirmFn = func(title, subtitle string, defaultYes bool) (bool, bool, error) {
		return true, true, nil
	}
	done, err = confirmAndResetGuardPolicy(context.Background(), func(context.Context) error { resetCalls++; return nil })
	if err != nil || done || resetCalls != 1 {
		t.Fatalf("expected cancelled guard reset not to run: done=%v calls=%d err=%v", done, resetCalls, err)
	}
}

func TestTenantPurgeEmptyListEmitsFriendlyNotice(t *testing.T) {
	tui.ResetSessionContext()
	t.Cleanup(tui.ResetSessionContext)

	// Nested entry (inside parent menu) queues notice for parent menu display.
	popParent := tui.PushBreadcrumb("资产与纳管中心")
	err := runTenantPurgeMenuWithList(context.Background(), func(context.Context) ([]protocol.TenantSummary, error) {
		return nil, nil
	}, nil, &protocol.SessionProfile{Role: auth.RoleAdmin})
	popParent()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	n := tui.ConsumeNotice()
	if n == nil || !strings.Contains(n.Text, "当前没有已失效租户") {
		t.Fatalf("expected friendly empty notice in nested mode, got %+v", n)
	}
}

func TestTenantLedgerSnapshotReuseMutationRefreshDeletionAndRetry(t *testing.T) {
	origSelect := selectMenuFn
	t.Cleanup(func() {
		selectMenuFn = origSelect
		tui.SetUIMode(tui.ModeAuto)
		tui.ResetSessionContext()
	})
	tui.SetUIMode(tui.ModeTUI)
	tui.ResetSessionContext()

	prof := &protocol.SessionProfile{Env: "test", OSUser: "dba", Role: auth.RoleAdmin}

	t1 := protocol.TenantSummary{
		ID: 101, ClusterName: "c1", TenantName: "t_pay", CompatMode: "mysql", OBVersion: "4.3.5.0", Status: "active",
		Accounts: []protocol.AccountSummary{{Username: "app", RoleType: "biz", CredentialStatus: "unmanaged"}},
	}
	t2 := protocol.TenantSummary{
		ID: 102, ClusterName: "c1", TenantName: "t_crm", CompatMode: "oracle", OBVersion: "4.3.5.0", Status: "active",
		Accounts: []protocol.AccountSummary{{Username: "ro", RoleType: "readonly", CredentialStatus: "managed"}},
	}

	// Dynamic backend state driven by test steps.
	currentList := []protocol.TenantSummary{t1, t2}
	listCalls := 0
	failNextList := false
	listFn := func(context.Context) ([]protocol.TenantSummary, error) {
		listCalls++
		if failNextList {
			failNextList = false
			return nil, errors.New("temporary uds timeout")
		}
		out := make([]protocol.TenantSummary, len(currentList))
		copy(out, currentList)
		return out, nil
	}

	// Step sequence:
	// 1. Pick tenant:101 -> detail returns mutated=false -> parent must NOT re-fetch (listCalls stays 1) and CursorID="tenant:101".
	// 2. Pick tenant:101 -> detail mutates account to managed & returns mutated=true -> parent re-fetches (listCalls=2) and shows "已纳管".
	// 3. Pick tenant:101 -> detail deletes tenant:101 & returns mutated=true, next list fails once -> parent keeps snapshot + emits Ctrl+R retry notice.
	// 4. Trigger RefreshActionID -> list succeeds without tenant:101 -> parent removes tenant:101 and resets CursorID.
	// 5. Return nil (exit).
	selectStep := 0
	var capturedConfigs []tui.SelectConfig
	var refreshFailNotice *tui.Notice
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) {
		capturedConfigs = append(capturedConfigs, cfg)
		selectStep++
		switch selectStep {
		case 1:
			return &tui.Option{ID: "tenant:101"}, nil
		case 2:
			if listCalls != 1 {
				t.Fatalf("read-only drilldown should reuse snapshot without extra ListTenants call; got listCalls=%d", listCalls)
			}
			if cfg.CursorID != "tenant:101" {
				t.Fatalf("expected stable CursorID=tenant:101, got %q", cfg.CursorID)
			}
			return &tui.Option{ID: "tenant:101"}, nil
		case 3:
			if listCalls != 2 {
				t.Fatalf("mutated detail return should trigger parent ListTenants refresh; got listCalls=%d", listCalls)
			}
			// Verify updated account summary and preview reflected in parent snapshot.
			foundManaged := false
			for _, o := range cfg.Options {
				if o.ID == "tenant:101" && strings.Contains(strings.Join(o.Columns, " "), "1可用 (业务)") && o.PreviewFn != nil && strings.Contains(o.PreviewFn(100), "app[业务]") {
					foundManaged = true
				}
			}
			if !foundManaged {
				t.Fatalf("expected parent list to show updated managed account summary and preview for tenant:101: %+v", cfg.Options)
			}
			return &tui.Option{ID: "tenant:101"}, nil
		case 4:
			// Refresh after deletion failed once -> notice should advise Ctrl+R retry (SearchImmediate in TUI) and keep old snapshot.
			refreshFailNotice = tui.ConsumeNotice()
			return &tui.Option{ID: tui.RefreshActionID}, nil
		case 5:
			// After retry refresh, tenant:101 must be gone and CursorID must not point to deleted ID.
			for _, o := range cfg.Options {
				if o.ID == "tenant:101" {
					t.Fatalf("deleted tenant:101 should be removed from parent list")
				}
			}
			if cfg.CursorID == "tenant:101" {
				t.Fatalf("CursorID should not point to removed tenant:101")
			}
			return nil, nil
		default:
			return nil, nil
		}
	}

	detailCall := 0
	detailFn := func(_ context.Context, _ *protocol.SessionProfile, target protocol.TenantSummary) (bool, error) {
		detailCall++
		switch detailCall {
		case 1:
			return false, nil
		case 2:
			currentList[0].Accounts[0].CredentialStatus = "managed"
			return true, nil
		case 3:
			currentList = []protocol.TenantSummary{t2}
			failNextList = true
			return true, nil
		default:
			return false, nil
		}
	}

	mutated, err := runTenantLedgerMenuWithOps(context.Background(), prof, "", listFn, detailFn, nil, nil)
	if err != nil {
		t.Fatalf("runTenantLedgerMenuWithOps error: %v", err)
	}
	if !mutated {
		t.Fatalf("expected mutated=true when detail performed writes")
	}
	if listCalls != 4 {
		t.Fatalf("expected 4 total list calls (initial + after mutate + failed refresh + retry), got %d", listCalls)
	}
	if refreshFailNotice == nil || !strings.Contains(refreshFailNotice.Text, "刷新租户列表失败") || !strings.Contains(refreshFailNotice.Hint, "Ctrl+R") {
		t.Fatalf("expected Ctrl+R retryable refresh failure notice in TUI SearchImmediate mode, got %+v", refreshFailNotice)
	}
}

func TestTenantLedgerEmptyDirectVsNestedTUIAndShell(t *testing.T) {
	for _, mode := range []string{tui.ModeTUI, tui.ModeShell} {
		t.Run("mode_"+string(mode), func(t *testing.T) {
			t.Cleanup(func() {
				tui.SetUIMode(tui.ModeAuto)
				tui.ResetSessionContext()
			})
			tui.SetUIMode(mode)
			prof := &protocol.SessionProfile{Env: "prod", OSUser: "view", Role: auth.RoleViewer}
			emptyList := func(context.Context) ([]protocol.TenantSummary, error) { return nil, nil }

			// 1. Direct standalone CLI entry (no parent menu breadcrumb): must emit visible output immediately.
			tui.ResetSessionContext()
			origStderr := os.Stderr
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			os.Stderr = w
			mutated, runErr := runTenantLedgerMenuWithOps(context.Background(), prof, "", emptyList, nil, nil, nil)
			_ = w.Close()
			os.Stderr = origStderr
			outBytes, _ := io.ReadAll(r)
			_ = r.Close()

			if runErr != nil || mutated {
				t.Fatalf("expected nil error and mutated=false, got mutated=%v err=%v", mutated, runErr)
			}
			if !strings.Contains(string(outBytes), "当前没有可访问的已纳管租户") {
				t.Fatalf("direct CLI entry produced invisible/missing empty state: %q", string(outBytes))
			}
			if n := tui.ConsumeNotice(); n != nil {
				t.Fatalf("direct entry should print directly instead of leaving unconsumed notice: %+v", n)
			}

			// 2. Nested entry (parent breadcrumb active): queues inline notice for parent menu.
			tui.ResetSessionContext()
			pop := tui.PushBreadcrumb("主工作台")
			_, runErr = runTenantLedgerMenuWithOps(context.Background(), prof, "", emptyList, nil, nil, nil)
			pop()
			if runErr != nil {
				t.Fatalf("nested empty ledger error: %v", runErr)
			}
			n := tui.ConsumeNotice()
			if n == nil || !strings.Contains(n.Text, "当前没有可访问的已纳管租户") {
				t.Fatalf("expected queued notice for nested entry, got %+v", n)
			}
		})
	}
}

func TestWatchTransferTaskShellTTYRealPTYHandoff(t *testing.T) {
	origStdin := os.Stdin
	origStderr := os.Stderr
	origSelect := selectMenuFn
	origConfirm := promptConfirmFn
	origNonInt := flagNonInteractive
	t.Cleanup(func() {
		os.Stdin = origStdin
		os.Stderr = origStderr
		selectMenuFn = origSelect
		promptConfirmFn = origConfirm
		flagNonInteractive = origNonInt
		tui.SetUIMode(tui.ModeAuto)
		tui.ResetSessionContext()
	})
	flagNonInteractive = false
	tui.SetUIMode(tui.ModeShell)
	selectMenuFn = tui.Select
	promptConfirmFn = askConfirm

	type ptyHarness struct {
		master *os.File
		slave  *os.File
		mu     sync.Mutex
		buf    bytes.Buffer
		done   chan struct{}
	}
	startHarness := func(t *testing.T) *ptyHarness {
		t.Helper()
		m, s, err := pty.Open()
		if err != nil {
			t.Fatalf("pty.Open: %v", err)
		}
		h := &ptyHarness{master: m, slave: s, done: make(chan struct{})}
		go func() {
			defer close(h.done)
			tmp := make([]byte, 1024)
			for {
				n, rerr := m.Read(tmp)
				if n > 0 {
					h.mu.Lock()
					h.buf.Write(tmp[:n])
					h.mu.Unlock()
				}
				if rerr != nil {
					return
				}
			}
		}()
		os.Stdin = s
		os.Stderr = s
		return h
	}
	closeHarness := func(h *ptyHarness) {
		os.Stdin = origStdin
		os.Stderr = origStderr
		_ = h.slave.Close()
		_ = h.master.Close()
		<-h.done
	}
	waitOut := func(t *testing.T, h *ptyHarness, substr string, afterLen int) int {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			h.mu.Lock()
			s := h.buf.String()
			h.mu.Unlock()
			if len(s) >= afterLen {
				if idx := strings.Index(s[afterLen:], substr); idx >= 0 {
					return afterLen + idx + len(substr)
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		h.mu.Lock()
		got := h.buf.String()
		h.mu.Unlock()
		t.Fatalf("timed out waiting for %q in PTY output:\n%s", substr, got)
		return 0
	}

	runningInfo := func(id string) *protocol.TransferTaskInfo {
		return &protocol.TransferTaskInfo{
			ID:            id,
			ClusterName:   "prod",
			TenantName:    "t_pay",
			Engine:        "obdumper",
			Status:        "running",
			OutputOrInput: "/tmp/export_dir",
			ProgressLine:  "exporting table orders 42%",
		}
	}

	// Case 1: Shell TTY shows progress and pressing 'b' detaches cleanly without canceling.
	t.Run("shell_tty_progress_and_detach_b", func(t *testing.T) {
		h := startHarness(t)
		defer closeHarness(h)

		var cancelCalls atomic.Int32
		errCh := make(chan error, 1)
		go func() {
			errCh <- watchTransferTaskWithOps(
				context.Background(),
				"tr_pty_bg",
				false,
				func(context.Context) (*protocol.TransferTaskInfo, error) { return runningInfo("tr_pty_bg"), nil },
				func(context.Context, string) error { cancelCalls.Add(1); return nil },
				nil,
				h.slave,
				h.slave,
			)
		}()

		pos := waitOut(t, h, "exporting table orders 42%", 0)
		_, _ = h.master.Write([]byte{'b'})

		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("watchTransferTaskWithOps returned error on 'b': %v", err)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("watchTransferTaskWithOps hung after pressing 'b' in Shell TTY")
		}
		waitOut(t, h, "已切到后台继续运行", pos)
		if cancelCalls.Load() != 0 {
			t.Fatalf("expected 0 cancel calls on detach, got %d", cancelCalls.Load())
		}
	})

	// Case 2: Ctrl-C -> choose cancel -> reject (default-No) -> cleanly resume watch -> press 'b' to exit.
	t.Run("shell_tty_ctrlc_reject_resume_then_detach", func(t *testing.T) {
		h := startHarness(t)
		defer closeHarness(h)

		var cancelCalls atomic.Int32
		errCh := make(chan error, 1)
		go func() {
			errCh <- watchTransferTaskWithOps(
				context.Background(),
				"tr_pty_resume",
				false,
				func(context.Context) (*protocol.TransferTaskInfo, error) { return runningInfo("tr_pty_resume"), nil },
				func(context.Context, string) error { cancelCalls.Add(1); return nil },
				nil,
				h.slave,
				h.slave,
			)
		}()

		pos := waitOut(t, h, "tr_pty_resume", 0)
		_, _ = h.master.Write([]byte{3}) // Ctrl-C
		pos = waitOut(t, h, "检测到 Ctrl-C", pos)
		_, _ = h.master.Write([]byte("2\n")) // Select "中止并立即清理后台导数进程"
		pos = waitOut(t, h, "[y/N]", pos)
		_, _ = h.master.Write([]byte("n\n")) // Reject cancel (default-No)
		pos = waitOut(t, h, "已放弃中止", pos)
		// Must re-enter live watch and accept 'b' with zero stolen keystrokes.
		pos = waitOut(t, h, "快捷键: [b]", pos)
		_, _ = h.master.Write([]byte{'b'})

		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("unexpected error after resume+detach: %v", err)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("watchTransferTaskWithOps hung after rejecting cancel and pressing 'b'")
		}
		waitOut(t, h, "已切到后台继续运行", pos)
		if cancelCalls.Load() != 0 {
			t.Fatalf("expected 0 cancel calls when rejected, got %d", cancelCalls.Load())
		}
	})

	// Case 3: Ctrl-C -> choose cancel -> confirm 'y' -> invokes cancelFn exactly once.
	t.Run("shell_tty_ctrlc_confirm_cancel_once", func(t *testing.T) {
		h := startHarness(t)
		defer closeHarness(h)

		var cancelCalls atomic.Int32
		errCh := make(chan error, 1)
		go func() {
			errCh <- watchTransferTaskWithOps(
				context.Background(),
				"tr_pty_cancel",
				false,
				func(context.Context) (*protocol.TransferTaskInfo, error) { return runningInfo("tr_pty_cancel"), nil },
				func(context.Context, string) error { cancelCalls.Add(1); return nil },
				nil,
				h.slave,
				h.slave,
			)
		}()

		pos := waitOut(t, h, "tr_pty_cancel", 0)
		_, _ = h.master.Write([]byte{3}) // Ctrl-C
		pos = waitOut(t, h, "检测到 Ctrl-C", pos)
		_, _ = h.master.Write([]byte("2\n"))
		pos = waitOut(t, h, "[y/N]", pos)
		_, _ = h.master.Write([]byte("y\n"))

		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("unexpected error after confirmed cancel: %v", err)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("watchTransferTaskWithOps hung after confirmed cancel")
		}
		waitOut(t, h, "已发送中止信号", pos)
		if cancelCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 cancel call, got %d", cancelCalls.Load())
		}
	})
}

func TestBatchBaselineDiffMutatedWithErrorStillRefreshesAndHintsCtrlR(t *testing.T) {
	origSelect := selectMenuFn
	t.Cleanup(func() {
		selectMenuFn = origSelect
		tui.SetUIMode(tui.ModeAuto)
		tui.ResetSessionContext()
	})
	tui.SetUIMode(tui.ModeTUI)
	tui.ResetSessionContext()

	prof := &protocol.SessionProfile{Env: "test", OSUser: "dba", Role: auth.RoleAdmin}
	fetchCalls := 0
	failFetch := false
	currentDrift := 2

	fetchBatch := func(context.Context) (*protocol.BaselineBatchDiffResp, error) {
		fetchCalls++
		if failFetch {
			failFetch = false
			return nil, errors.New("uds refresh timeout")
		}
		return &protocol.BaselineBatchDiffResp{
			TotalTargets: 1,
			DriftTargets: 1,
			Results: []protocol.BaselineDiffResp{
				{Scope: "tenant", ClusterName: "c1", TenantName: "t_pay", OBVersion: "4.3.5.0", BaselineName: "ob4.3-mysql", MatchCount: 10, DriftCount: currentDrift},
			},
		}, nil
	}

	singleCall := 0
	singleDiff := func(context.Context, *protocol.SessionProfile, string, string, string, string) (bool, error) {
		singleCall++
		switch singleCall {
		case 1:
			// Read-only drilldown -> must NOT trigger batch refresh.
			return false, nil
		case 2:
			// Write succeeded, then single-target re-diff failed -> batch overview MUST still refresh!
			currentDrift = 0
			failFetch = true
			return true, errors.New("single re-diff timeout")
		default:
			return false, nil
		}
	}

	step := 0
	var retryNotice *tui.Notice
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) {
		step++
		switch step {
		case 1:
			return &tui.Option{ID: "tenant:t_pay#c1"}, nil
		case 2:
			if fetchCalls != 1 {
				t.Fatalf("read-only drilldown must reuse batch snapshot; got fetchCalls=%d", fetchCalls)
			}
			return &tui.Option{ID: "tenant:t_pay#c1"}, nil
		case 3:
			// After mutated=true + derr!=nil, fetchBatch was attempted (fetchCalls=2) and failed once.
			if fetchCalls != 2 {
				t.Fatalf("expected mutated=true with error to still trigger batch refresh; got fetchCalls=%d", fetchCalls)
			}
			retryNotice = tui.ConsumeNotice()
			return &tui.Option{ID: tui.RefreshActionID}, nil
		case 4:
			if fetchCalls != 3 {
				t.Fatalf("expected manual retry refresh to invoke fetchBatch; got fetchCalls=%d", fetchCalls)
			}
			// Updated drift=0 should now be visible in options.
			foundClean := false
			for _, o := range cfg.Options {
				if o.ID == "tenant:t_pay#c1" && len(o.Columns) > 0 && o.Columns[0] == "一致" {
					foundClean = true
				}
			}
			if !foundClean {
				t.Fatalf("expected refreshed batch snapshot to show clean target: %+v", cfg.Options)
			}
			return nil, nil
		default:
			return nil, nil
		}
	}

	if err := runBatchBaselineDiffFlowWithOps(context.Background(), prof, fetchBatch, singleDiff, nil); err != nil {
		t.Fatalf("runBatchBaselineDiffFlowWithOps error: %v", err)
	}
	if retryNotice == nil || !strings.Contains(retryNotice.Hint, "Ctrl+R") {
		t.Fatalf("expected Ctrl+R retry hint in TUI SearchImmediate mode, got %+v", retryNotice)
	}
}

func TestClusterDetailReadOnlyVsMutatedPropagation(t *testing.T) {
	origSelect := selectMenuFn
	t.Cleanup(func() {
		selectMenuFn = origSelect
		tui.ResetSessionContext()
	})
	tui.ResetSessionContext()

	prof := &protocol.SessionProfile{Env: "test", OSUser: "dba", Role: auth.RoleAdmin}
	listCalls := 0
	listClusters := func(context.Context) ([]protocol.ClusterInfo, error) {
		listCalls++
		return []protocol.ClusterInfo{{ClusterName: "c1", OBVersion: "4.3.5.0", OBProxyHost: "127.0.0.1", OBProxyPort: 2883, TenantCount: listCalls}}, nil
	}

	// 1. Read-only drilldown into scan_tenants and list_tenants must NOT refresh detail or return mutated=true.
	step := 0
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) {
		step++
		switch step {
		case 1:
			return &tui.Option{ID: "scan_tenants"}, nil
		case 2:
			return &tui.Option{ID: "list_tenants"}, nil
		default:
			return nil, nil
		}
	}
	mutated, err := runClusterDetailMenuWithOps(
		context.Background(), nil, prof, "c1", listClusters,
		func(context.Context, *protocol.SessionProfile, string) (bool, error) { return false, nil },
		func(context.Context, *protocol.SessionProfile, string) (bool, error) { return false, nil },
	)
	if err != nil || mutated {
		t.Fatalf("read-only cluster drilldowns must return mutated=false, err=nil; got mutated=%v err=%v", mutated, err)
	}
	if listCalls != 1 {
		t.Fatalf("read-only cluster drilldowns must not re-query ListClusters; got %d calls", listCalls)
	}

	// 2. Drilldown returning (true, err) must preserve mutated=true and refresh cluster detail.
	listCalls = 0
	step = 0
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) {
		step++
		if step == 1 {
			return &tui.Option{ID: "list_tenants"}, nil
		}
		return nil, nil
	}
	mutated, err = runClusterDetailMenuWithOps(
		context.Background(), nil, prof, "c1", listClusters,
		func(context.Context, *protocol.SessionProfile, string) (bool, error) { return false, nil },
		func(context.Context, *protocol.SessionProfile, string) (bool, error) {
			return true, errors.New("subsequent refresh error")
		},
	)
	if err != nil || !mutated {
		t.Fatalf("expected mutated=true when drilldown wrote before error; got mutated=%v err=%v", mutated, err)
	}
	if listCalls != 2 {
		t.Fatalf("expected cluster detail refresh after mutated drilldown; got %d calls", listCalls)
	}
}

func TestOnboardLayer2AndLayer3SnapshotReuseAndWritePropagation(t *testing.T) {
	origSelect := selectMenuFn
	t.Cleanup(func() {
		selectMenuFn = origSelect
		tui.SetUIMode(tui.ModeAuto)
		tui.ResetSessionContext()
	})
	tui.SetUIMode(tui.ModeTUI)
	tui.ResetSessionContext()

	prof := &protocol.SessionProfile{Env: "test", OSUser: "dba", Role: auth.RoleAdmin}

	// Layer 2: read-only managed drilldown reuses coverage snapshot; mutated+err drilldown refreshes coverage and returns mutated=true.
	covCalls := 0
	failNextCov := false
	fetchCov := func(context.Context, string) (*protocol.ClusterTenantCoverageResp, error) {
		covCalls++
		if failNextCov {
			failNextCov = false
			return nil, errors.New("coverage rpc error")
		}
		return &protocol.ClusterTenantCoverageResp{
			ClusterName:  "c1",
			Source:       "sys",
			TotalRemote:  1,
			ManagedCount: 1,
			Items:        []protocol.ClusterTenantGapItem{{TenantName: "t_pay", CompatMode: "mysql", Status: "managed", AccountCount: 2}},
		}, nil
	}

	l2Step := 0
	openCall := 0
	var l2FailNotice *tui.Notice
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) {
		l2Step++
		switch l2Step {
		case 1:
			return &tui.Option{ID: "managed:t_pay"}, nil
		case 2:
			if covCalls != 1 {
				t.Fatalf("Layer 2 read-only managed drilldown must not re-fetch coverage; got %d", covCalls)
			}
			return &tui.Option{ID: "managed:t_pay"}, nil
		case 3:
			if covCalls != 2 {
				t.Fatalf("Layer 2 mutated drilldown must attempt coverage refresh; got %d", covCalls)
			}
			l2FailNotice = tui.ConsumeNotice()
			return &tui.Option{ID: tui.RefreshActionID}, nil
		case 4:
			if covCalls != 3 {
				t.Fatalf("Layer 2 manual retry refresh must invoke fetchCoverage; got %d", covCalls)
			}
			return nil, nil
		default:
			return nil, nil
		}
	}
	l2Mutated, err := runLayer2ClusterTenantGapMenuWithOps(
		context.Background(), prof, "c1", fetchCov,
		nil, nil, nil, nil,
		func(context.Context, *protocol.SessionProfile, string, string) (bool, error) {
			openCall++
			if openCall == 1 {
				return false, nil
			}
			failNextCov = true
			return true, errors.New("detail follow-up failed")
		},
	)
	if err != nil || !l2Mutated {
		t.Fatalf("Layer 2 expected mutated=true, err=nil; got mutated=%v err=%v", l2Mutated, err)
	}
	if l2FailNotice == nil || !strings.Contains(l2FailNotice.Hint, "按 r") {
		t.Fatalf("expected browse-mode '按 r' retry hint on small Layer 2 table, got %+v", l2FailNotice)
	}

	// Layer 3 single tenant detail: read-only open/exit must perform 0 ListTenants calls; mutation refreshes and returns mutated=true.
	tenantSnap := protocol.TenantSummary{
		ID: 101, ClusterName: "c1", TenantName: "t_pay", CompatMode: "mysql", OBVersion: "4.3.5.0",
		Accounts: []protocol.AccountSummary{{Username: "app", RoleType: "biz", CredentialStatus: "unmanaged"}},
	}
	l3ListCalls := 0
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) { return nil, nil }
	l3Mut, err := runLayer3SingleTenantGovMenuWithOps(
		context.Background(), prof, tenantSnap,
		func(context.Context) ([]protocol.TenantSummary, error) { l3ListCalls++; return []protocol.TenantSummary{tenantSnap}, nil },
		nil, nil, nil, nil,
	)
	if err != nil || l3Mut || l3ListCalls != 0 {
		t.Fatalf("Layer 3 single tenant read-only visit must make 0 ListTenants calls; got mut=%v calls=%d err=%v", l3Mut, l3ListCalls, err)
	}

	// Layer 3 account governance parent: switching filter reuses snapshot (0 extra RPC); mutated child triggers refresh.
	parentListCalls := 0
	pStep := 0
	selectMenuFn = func(cfg tui.SelectConfig) (*tui.Option, error) {
		pStep++
		switch pStep {
		case 1:
			return &tui.Option{ID: "action:filter"}, nil
		case 2:
			return &tui.Option{ID: "all"}, nil
		case 3:
			if parentListCalls != 1 {
				t.Fatalf("Layer 3 filter switch must reuse snapshot; got %d calls", parentListCalls)
			}
			return &tui.Option{ID: "tenant:101"}, nil
		case 4:
			if parentListCalls != 1 {
				t.Fatalf("Layer 3 read-only child drilldown must reuse snapshot; got %d calls", parentListCalls)
			}
			return &tui.Option{ID: "tenant:101"}, nil
		case 5:
			if parentListCalls != 2 {
				t.Fatalf("Layer 3 mutated child must trigger refresh; got %d calls", parentListCalls)
			}
			return nil, nil
		default:
			return nil, nil
		}
	}
	childCalls := 0
	err = runLayer3AccountGovernanceMenuWithOps(
		context.Background(), prof,
		func(context.Context) ([]protocol.TenantSummary, error) {
			parentListCalls++
			return []protocol.TenantSummary{tenantSnap}, nil
		},
		nil,
		func(context.Context, *protocol.SessionProfile, protocol.TenantSummary) (bool, error) {
			childCalls++
			if childCalls == 1 {
				return false, nil
			}
			return true, nil
		},
	)
	if err != nil {
		t.Fatalf("Layer 3 parent menu error: %v", err)
	}
}

func TestFormatCloneResumeNoticeMatchesActualStartStep(t *testing.T) {
	t.Cleanup(func() { tui.SetUIMode(tui.ModeAuto) })

	// 1. Historical spec still available -> starts at tenant name input step.
	tui.SetUIMode(tui.ModeTUI)
	msg := formatCloneResumeNotice("c1", "mysql", "4C16G", "utf8mb4")
	if !strings.Contains(msg, "规格:4C16G") || !strings.Contains(msg, "请输入新租户名") || !strings.Contains(msg, "按 Esc") {
		t.Fatalf("unexpected TUI clone notice with valid spec: %q", msg)
	}

	tui.SetUIMode(tui.ModeShell)
	msg = formatCloneResumeNotice("c1", "mysql", "4C16G", "utf8mb4")
	if !strings.Contains(msg, "规格:4C16G") || !strings.Contains(msg, "请输入新租户名") || !strings.Contains(msg, "输入 <") || strings.Contains(msg, "Esc") {
		t.Fatalf("unexpected Shell clone notice with valid spec: %q", msg)
	}

	// 2. Historical spec removed -> starts at Unit spec selector step (Shell uses 0/q, NOT <).
	tui.SetUIMode(tui.ModeTUI)
	msg = formatCloneResumeNotice("c1", "oracle", "", "utf8mb4")
	if !strings.Contains(msg, "规格:待重选") || !strings.Contains(msg, "重新选择 Unit 规格") || !strings.Contains(msg, "按 Esc") {
		t.Fatalf("unexpected TUI clone notice with removed spec: %q", msg)
	}

	tui.SetUIMode(tui.ModeShell)
	msg = formatCloneResumeNotice("c1", "oracle", "", "utf8mb4")
	if !strings.Contains(msg, "规格:待重选") || !strings.Contains(msg, "重新选择 Unit 规格") || !strings.Contains(msg, "输入 0/q") || strings.Contains(msg, "输入 <") || strings.Contains(msg, "Esc") {
		t.Fatalf("unexpected Shell clone notice with removed spec: %q", msg)
	}
}

func TestTransferCopyHelpers(t *testing.T) {
	quickDef := dumpAdvancedSummary(protocol.TransferDumpReq{Engine: "quick"}, auth.RoleOperator)
	if strings.Contains(quickDef, "并发") || strings.Contains(quickDef, "内存") {
		t.Fatalf("quick export default summary must not mention thread/mem quota, got %q", quickDef)
	}
	proDef := dumpAdvancedSummary(protocol.TransferDumpReq{Engine: "obdumper"}, auth.RoleOperator)
	if !strings.Contains(proDef, "角色默认并发") {
		t.Fatalf("pro export default summary expected default concurrency hint, got %q", proDef)
	}
	if got := transferEngineDisplay("quick"); got != "轻量导出" {
		t.Fatalf("expected quick display as 轻量导出, got %q", got)
	}
	if got := transferEngineDisplay("obdumper"); got != "obdumper" {
		t.Fatalf("expected obdumper display unchanged, got %q", got)
	}
}

func TestAssetAndOnboardCopyHelpers(t *testing.T) {
	if got := formatClusterSourceLabel("direct"); got != "直连" {
		t.Fatalf("direct source label = %q, want 直连", got)
	}
	if got := formatClusterSourceLabel("ocp"); got != "OCP" {
		t.Fatalf("ocp source label = %q, want OCP", got)
	}
	if got := formatAccountRoleWithCode("biz"); got != "业务（biz）" {
		t.Fatalf("biz role label = %q, want 业务（biz）", got)
	}
	if got := formatBoolYesNo(true); got != "是" {
		t.Fatalf("bool true label = %q, want 是", got)
	}
	if got := formatBoolYesNo(false); got != "否" {
		t.Fatalf("bool false label = %q, want 否", got)
	}

	gap := summarizeTenantOpsGap(protocol.TenantSummary{
		Accounts: []protocol.AccountSummary{
			{Username: "ro_u", RoleType: "readonly", CredentialStatus: "unmanaged"},
			{Username: "mon_u", RoleType: "monitor", CredentialStatus: "unmanaged"},
			{Username: "arch_u", RoleType: "archive", CredentialStatus: "unmanaged"},
		},
	})
	if gap.OpsGapLabel != "缺只读+只读(1)+监控(1)+归档(1)" {
		t.Fatalf("OpsGapLabel = %q, want 缺只读+只读(1)+监控(1)+归档(1)", gap.OpsGapLabel)
	}

	poolSummary := formatSavedOpsSummary(map[string]int{"readonly": 2, "monitor": 1, "archive": 3})
	if poolSummary != "只读:2 / 监控:1 / 归档:3" {
		t.Fatalf("formatSavedOpsSummary = %q, want 只读:2 / 监控:1 / 归档:3", poolSummary)
	}
}

func TestSystemConfigCopyHelpers(t *testing.T) {
	if got := formatPresetRoleDisplay("admin"); got != "管理（admin）" {
		t.Fatalf("formatPresetRoleDisplay(admin) = %q", got)
	}
	if got := formatPresetRoleDisplay(""); got != "通用（全部角色）" {
		t.Fatalf("formatPresetRoleDisplay('') = %q", got)
	}
	if got := formatAuditResultLabel("denied"); got != "拒绝" {
		t.Fatalf("formatAuditResultLabel(denied) = %q", got)
	}
	if got := formatGuardItemKindLabel("pty"); got != "交互终端" {
		t.Fatalf("formatGuardItemKindLabel(pty) = %q", got)
	}
	if got := formatFilterCompatModeLabel("all"); got != "全部" {
		t.Fatalf("formatFilterCompatModeLabel(all) = %q", got)
	}
}

func TestNoHardcodedEscHintOutsidePromptHintInCmdObx(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for idx, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "Esc") &&
				!strings.Contains(line, "PromptHint(") &&
				!strings.Contains(line, "SetEscapeHTML") &&
				!strings.HasPrefix(strings.TrimSpace(line), "//") {
				t.Errorf("%s:%d contains raw hardcoded 'Esc' hint outside tui.PromptHint: %s", f, idx+1, strings.TrimSpace(line))
			}
		}
	}
}

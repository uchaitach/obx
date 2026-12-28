package ptyrunner

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestBuildPersistentHistoryPathIsolation(t *testing.T) {
	base := t.TempDir()
	p1 := buildPersistentHistoryPath(base, 1001, "prod_c1", "t_pay")
	p2 := buildPersistentHistoryPath(base, 1002, "prod_c1", "t_pay")
	p3 := buildPersistentHistoryPath(base, 1001, "prod_c1", "t_order")
	p4 := buildPersistentHistoryPath(base, 1001, "../escape", "../../etc/passwd")

	if p1 == "" || p1 == p2 || p1 == p3 {
		t.Fatalf("expected distinct history paths, got p1=%q p2=%q p3=%q", p1, p2, p3)
	}
	if !strings.HasPrefix(p4, filepath.Join(base, "uid_1001")+string(filepath.Separator)) {
		t.Fatalf("path traversal not contained under uid dir: %q", p4)
	}
	if buildPersistentHistoryPath("", 1001, "c1", "t1") != "" {
		t.Fatal("empty historyDir should disable persistence")
	}
}

func TestDiffAppendedHistoryLines(t *testing.T) {
	cases := []struct {
		name    string
		base    []string
		current []string
		want    []string
	}{
		{
			name:    "first session",
			base:    nil,
			current: []string{"SELECT 1;", "SHOW DATABASES;"},
			want:    []string{"SELECT 1;", "SHOW DATABASES;"},
		},
		{
			name:    "no new commands",
			base:    []string{"SELECT 1;"},
			current: []string{"SELECT 1;"},
			want:    nil,
		},
		{
			name:    "normal append including duplicate",
			base:    []string{"SELECT 1;"},
			current: []string{"SELECT 1;", "SELECT 1;", "SELECT 2;"},
			want:    []string{"SELECT 1;", "SELECT 2;"},
		},
		{
			name:    "rolled over by client internal limit",
			base:    []string{"A", "B", "C"},
			current: []string{"B", "C", "D", "E"},
			want:    []string{"D", "E"},
		},
		{
			name:    "empty temp file should not wipe history",
			base:    []string{"A", "B"},
			current: nil,
			want:    nil,
		},
	}

	for _, tc := range cases {
		got := diffAppendedHistoryLines(tc.base, tc.current)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("%s: got %#v, want %#v", tc.name, got, tc.want)
		}
	}
}

func TestSessionHistoryConcurrentAppendTrimAndLibeditHeader(t *testing.T) {
	histDir := t.TempDir()
	persistPath := buildPersistentHistoryPath(histDir, 1001, "c1", "t1")

	// 预置带 libedit V2 头行的初始历史
	if err := os.MkdirAll(filepath.Dir(persistPath), 0o700); err != nil {
		t.Fatal(err)
	}
	initContent := libeditMagicHeader + "\nSELECT 0;\n"
	if err := os.WriteFile(persistPath, []byte(initContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 同用户同租户双窗口并发打开，二者看到同一份初始快照
	h1 := prepareSessionHistory(histDir, 1001, "c1", "t1", "")
	h2 := prepareSessionHistory(histDir, 1001, "c1", "t1", "")
	if h1 == nil || h2 == nil {
		t.Fatalf("expected non-nil sessionHistory handles")
	}

	// 窗口 1 追加 SQL 并先退出
	if err := os.WriteFile(h1.tmpFile, []byte(initContent+"SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h1.CommitAndCleanup()

	// 窗口 2 追加另一条 SQL 后退出
	if err := os.WriteFile(h2.tmpFile, []byte(initContent+"SELECT 2;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h2.CommitAndCleanup()

	raw, err := os.ReadFile(persistPath)
	if err != nil {
		t.Fatalf("read persisted history: %v", err)
	}
	header, lines := parseHistoryContent(raw)
	if header != libeditMagicHeader {
		t.Fatalf("expected libedit header preserved, got %q", header)
	}
	want := []string{"SELECT 0;", "SELECT 1;", "SELECT 2;"}
	if !slices.Equal(lines, want) {
		t.Fatalf("concurrent merged lines = %#v, want %#v", lines, want)
	}

	// 触发超过 historyMaxLines 上限时保留末尾 2000 条且保留 libedit 头行
	h3 := prepareSessionHistory(histDir, 1001, "c1", "t1", "")
	var b strings.Builder
	b.Write(raw)
	for i := 3; i < historyMaxLines+50; i++ {
		fmt.Fprintf(&b, "SELECT %d;\n", i)
	}
	if err := os.WriteFile(h3.tmpFile, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	h3.CommitAndCleanup()

	trimmedRaw, err := os.ReadFile(persistPath)
	if err != nil {
		t.Fatal(err)
	}
	trimmedHeader, trimmedLines := parseHistoryContent(trimmedRaw)
	if trimmedHeader != libeditMagicHeader {
		t.Fatalf("expected libedit header preserved after trim, got %q", trimmedHeader)
	}
	if len(trimmedLines) != historyMaxLines {
		t.Fatalf("expected %d lines after trim, got %d", historyMaxLines, len(trimmedLines))
	}
	if trimmedLines[0] != "SELECT 50;" || trimmedLines[len(trimmedLines)-1] != fmt.Sprintf("SELECT %d;", historyMaxLines+49) {
		t.Fatalf("unexpected trim window: first=%q last=%q", trimmedLines[0], trimmedLines[len(trimmedLines)-1])
	}
}

func TestSessionHistoryRejectsSymlinkOnCommit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink test")
	}
	histDir := t.TempDir()
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET_LINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	h := prepareSessionHistory(histDir, 1001, "c1", "t1", "")
	if h == nil {
		t.Fatal("expected sessionHistory")
	}
	if err := os.Remove(h.tmpFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, h.tmpFile); err != nil {
		t.Fatal(err)
	}
	h.CommitAndCleanup()

	if _, err := os.Stat(h.persistPath); !os.IsNotExist(err) {
		t.Fatalf("symlinked tmp history must not be persisted, stat err=%v", err)
	}
	if _, err := os.Stat(h.tmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected tmpDir cleaned up, stat err=%v", err)
	}
}

func TestRunOBClientPTYPersistsIsolatedHistory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix pty test")
	}
	dir := t.TempDir()
	histDir := filepath.Join(dir, "history")
	fakeBin := filepath.Join(dir, "fake-obclient")
	script := `#!/bin/sh
if [ "$1" = "--help" ]; then exit 0; fi
echo "Welcome to fake obclient"
echo "HIST_ENV=$MYSQL_HISTFILE"
echo "HOME_MATCH=$( [ "$HOME/.mysql_history" = "$MYSQL_HISTFILE" ] && echo yes || echo no )"
if [ -f "$MYSQL_HISTFILE" ]; then
  echo "PREV_BEGIN"
  cat "$MYSQL_HISTFILE"
  echo "PREV_END"
fi
if [ -n "$NEXT_CMD" ]; then
  printf '%s\n' "$NEXT_CMD" >> "$MYSQL_HISTFILE"
fi
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	runOnce := func(uid uint32, cluster, tenant, nextCmd string) string {
		t.Helper()
		// 通过包装脚本注入本次要追加的模拟命令，避免依赖真实终端键盘输入
		wrapBin := filepath.Join(dir, fmt.Sprintf("wrap-%d-%s-%s.sh", uid, cluster, tenant))
		wrap := fmt.Sprintf("#!/bin/sh\nexport NEXT_CMD=%q\nexec %q \"$@\"\n", nextCmd, fakeBin)
		if err := os.WriteFile(wrapBin, []byte(wrap), 0o755); err != nil {
			t.Fatal(err)
		}

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		var out strings.Builder
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				typ, payload, err := ReadFrame(c2)
				if err != nil {
					return
				}
				if typ == FrameData {
					out.Write(payload)
				}
			}
		}()

		code := RunOBClientPTY(c1, ConnectParams{
			Env:         "prod",
			OSUID:       uid,
			HistoryDir:  histDir,
			OBClientBin: wrapBin,
			Host:        "127.0.0.1",
			Port:        2883,
			ClusterName: cluster,
			TenantName:  tenant,
			CompatMode:  "mysql",
			Username:    "ro",
			Password:    "pwd",
		})
		_ = c1.Close()
		<-done
		if code != 0 {
			t.Fatalf("RunOBClientPTY exited with %d, output=%s", code, out.String())
		}
		return out.String()
	}

	out1 := runOnce(1001, "c1", "t_pay", "SELECT * FROM orders;")
	if !strings.Contains(out1, "HOME_MATCH=yes") {
		t.Fatalf("expected HOME/.mysql_history == MYSQL_HISTFILE, got:\n%s", out1)
	}

	// 同用户同租户重连应读到上次历史，并追加新命令
	out2 := runOnce(1001, "c1", "t_pay", "SHOW PROCESSLIST;")
	if !strings.Contains(out2, "SELECT * FROM orders;") {
		t.Fatalf("expected second session to inherit previous history, got:\n%s", out2)
	}

	// 第三次连接应看到前两次全部历史
	out3 := runOnce(1001, "c1", "t_pay", "")
	if !strings.Contains(out3, "SELECT * FROM orders;") || !strings.Contains(out3, "SHOW PROCESSLIST;") {
		t.Fatalf("expected third session to see both commands, got:\n%s", out3)
	}

	// 不同 OS 用户连接同一租户，隔离不可见
	outOtherUser := runOnce(1002, "c1", "t_pay", "")
	if strings.Contains(outOtherUser, "SELECT * FROM orders;") {
		t.Fatalf("other OS user must not see uid 1001 history, got:\n%s", outOtherUser)
	}

	// 同 OS 用户连接不同租户，隔离不可见
	outOtherTenant := runOnce(1001, "c1", "t_other", "")
	if strings.Contains(outOtherTenant, "SELECT * FROM orders;") {
		t.Fatalf("other tenant must not see t_pay history, got:\n%s", outOtherTenant)
	}
}

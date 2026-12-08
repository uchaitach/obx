package ptyrunner

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"obtool/internal/ob"
)

func TestBuildOBClientPromptAndBanner(t *testing.T) {
	strongPrompt := buildOBClientPrompt("prod", "aptv4", "t_pay", "root", false)
	if strongPrompt != "[PROD][t_pay#aptv4][root]> " {
		t.Fatalf("unexpected strong prompt: %q", strongPrompt)
	}
	weakPrompt := buildOBClientPrompt("prod", "aptv4", "t_pay", "ro_app", true)
	if weakPrompt != "[PROD][t_pay#aptv4][ro_app][WEAK]> " {
		t.Fatalf("unexpected weak prompt: %q", weakPrompt)
	}

	opWeakBanner := buildConnectBanner(ConnectParams{
		Env: "prod", ClusterName: "aptv4", TenantName: "t_pay", CompatMode: "mysql",
		Username: "ro_app", IsViewer: false, WeakRead: true,
	})
	if !strings.Contains(opWeakBanner, "Connected to t_pay#aptv4 as ro_app") || !strings.Contains(opWeakBanner, "[WEAK 弱读]") || !strings.Contains(opWeakBanner, "SET ob_read_consistency = 'STRONG'") {
		t.Fatalf("expected weak badge and strong switch hint for non-viewer, got: %q", opWeakBanner)
	}

	vwWeakBanner := buildConnectBanner(ConnectParams{
		Env: "prod", ClusterName: "aptv4", TenantName: "t_pay", CompatMode: "mysql",
		Username: "ro_app", IsViewer: true, WeakRead: true,
	})
	if !strings.Contains(vwWeakBanner, "[WEAK 弱读]") || strings.Contains(vwWeakBanner, "SET ob_read_consistency = 'STRONG'") {
		t.Fatalf("viewer banner should not offer STRONG override hint: %q", vwWeakBanner)
	}
}

func TestBuildOBClientInitCommandAndArgs(t *testing.T) {
	cases := []struct {
		mode     string
		isViewer bool
		weakRead bool
		want     string
	}{
		{"mysql", true, true, "SET SESSION transaction_read_only = 1; SET SESSION ob_read_consistency = 'WEAK'"},
		{"mysql", false, true, "SET SESSION ob_read_consistency = 'WEAK'"},
		{"mysql", true, false, "SET SESSION transaction_read_only = 1"},
		{"mysql", false, false, ""},
		{"oracle", true, true, "SET ob_read_consistency = 'WEAK'; SET TRANSACTION READ ONLY"},
		{"oracle", false, true, "SET ob_read_consistency = 'WEAK'"},
		{"oracle", true, false, "SET TRANSACTION READ ONLY"},
	}
	for _, tc := range cases {
		got := buildOBClientInitCommand(tc.mode, tc.isViewer, tc.weakRead)
		if got != tc.want {
			t.Fatalf("initCmd(%s, viewer=%v, weak=%v) = %q, want %q", tc.mode, tc.isViewer, tc.weakRead, got, tc.want)
		}
	}

	argsWithSandbox := buildOBClientArgs("/dev/fd/3", "127.0.0.1", 2883, "u@t#c", "[PROD]> ", "SET SESSION ob_read_consistency = 'WEAK'", true)
	joined := strings.Join(argsWithSandbox, " ")
	if !strings.Contains(joined, "--local-infile=0") || !strings.Contains(joined, "--sandbox") || !strings.Contains(joined, "--defaults-extra-file=/dev/fd/3") {
		t.Fatalf("unexpected args with sandbox: %s", joined)
	}

	argsNoSandbox := buildOBClientArgs("/tmp/x.cnf", "127.0.0.1", 2883, "u@t#c", "[PROD]> ", "", false)
	joinedNo := strings.Join(argsNoSandbox, " ")
	if !strings.Contains(joinedNo, "--local-infile=0") || strings.Contains(joinedNo, "--sandbox") || strings.Contains(joinedNo, "--init-command") {
		t.Fatalf("unexpected args without sandbox: %s", joinedNo)
	}
}

func TestSupportsSandboxFlagDetection(t *testing.T) {
	tmp := t.TempDir()
	binYes := filepath.Join(tmp, "obclient_yes")
	binNo := filepath.Join(tmp, "obclient_no")
	if err := os.WriteFile(binYes, []byte("#!/bin/sh\necho 'Usage: obclient --sandbox --local-infile'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binNo, []byte("#!/bin/sh\necho 'Usage: obclient --local-infile'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if !supportsSandboxFlag(binYes) {
		t.Fatal("expected supportsSandboxFlag=true when --help contains --sandbox")
	}
	if supportsSandboxFlag(binNo) {
		t.Fatal("expected supportsSandboxFlag=false when --help omits --sandbox")
	}
}

func TestPrepareEphemeralDefaultsFileWipe(t *testing.T) {
	authFile, err := prepareEphemeralDefaultsFile("SuperSecret#1", "")
	if err != nil {
		t.Fatalf("prepareEphemeralDefaultsFile: %v", err)
	}
	if runtime.GOOS == "linux" {
		if authFile.defaultsArg != "/dev/fd/3" || authFile.extraFile == nil {
			t.Fatalf("expected anonymous /dev/fd/3 on linux, got %+v", authFile)
		}
	}
	// 调用擦除并确保不留任何临时文件（且重复调用幂等安全）
	authFile.cleanupAll()
	authFile.wipe()

	if authFile.defaultsArg != "/dev/fd/3" {
		if _, statErr := os.Stat(authFile.defaultsArg); !os.IsNotExist(statErr) {
			t.Fatalf("expected wiped defaults file removed: %s", authFile.defaultsArg)
		}
		if _, statDirErr := os.Stat(filepath.Dir(authFile.defaultsArg)); !os.IsNotExist(statDirErr) {
			t.Fatalf("expected temp auth dir removed: %s", filepath.Dir(authFile.defaultsArg))
		}
	}
}

func TestShouldWipeAuthOutput(t *testing.T) {
	prompt := "[PROD][aptv4/sys][view][WEAK]> "
	if shouldWipeAuthOutput("SELECT VERSION();\r\n", prompt) {
		t.Fatal("user SQL ECHO must NOT trigger early wipe")
	}
	if !shouldWipeAuthOutput("Welcome to OceanBase client\n", prompt) {
		t.Fatal("Welcome banner should trigger wipe")
	}
	if !shouldWipeAuthOutput("SELECT 1;\r\n"+prompt, prompt) {
		t.Fatal("promptTag should trigger wipe")
	}
	if !shouldWipeAuthOutput("ERROR 1045: Access denied\n", prompt) {
		t.Fatal("ERROR output should trigger wipe")
	}
}

type fakeStreamSess struct {
	cols []string
	rows int
}

func (f *fakeStreamSess) Ping(context.Context) error { return nil }
func (f *fakeStreamSess) Query(context.Context, string) (*ob.QueryResult, error) {
	return &ob.QueryResult{}, nil
}
func (f *fakeStreamSess) Exec(context.Context, string) (int64, error) { return 0, nil }
func (f *fakeStreamSess) Close() error                                { return nil }
func (f *fakeStreamSess) QueryStream(_ context.Context, _ string, fn func([]string, []ob.Cell) error) error {
	if err := fn(f.cols, nil); err != nil {
		return err
	}
	for i := 0; i < f.rows; i++ {
		if err := fn(f.cols, []ob.Cell{{Valid: true, Text: fmt.Sprintf("v%d", i)}}); err != nil {
			return err
		}
	}
	return nil
}

func TestExecSessionMaxRowsGuard(t *testing.T) {
	sess := &fakeStreamSess{cols: []string{"c1"}, rows: 10}
	resp, err := execSessionWithLimit(context.Background(), sess, "mysql", "SELECT c1 FROM t1", false, false, 10, time.Now())
	if err != nil || len(resp.Rows) != 10 {
		t.Fatalf("expected 10 rows within limit, got resp=%+v err=%v", resp, err)
	}

	sessOver := &fakeStreamSess{cols: []string{"c1"}, rows: 50}
	_, err = execSessionWithLimit(context.Background(), sessOver, "mysql", "SELECT c1 FROM t1", false, false, 5, time.Now())
	if err == nil || !strings.Contains(err.Error(), "单次展示上限 5 行") {
		t.Fatalf("expected max rows error, got %v", err)
	}
}

func TestRunOBClientPTYIdleTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix pty test")
	}
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "fake-obclient")
	script := "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\necho 'Welcome to fake obclient'\nsleep 5\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Drain client side frames in background so writes never block
	doneDrain := make(chan struct{})
	var seenIdleNotice atomic.Bool
	go func() {
		defer close(doneDrain)
		for {
			typ, payload, err := ReadFrame(c2)
			if err != nil {
				return
			}
			if typ == FrameData && strings.Contains(string(payload), "空闲超过") {
				seenIdleNotice.Store(true)
			}
		}
	}()

	code := RunOBClientPTY(c1, ConnectParams{
		Env: "prod", OBClientBin: fakeBin, Host: "127.0.0.1", Port: 2883,
		ClusterName: "c1", TenantName: "t1", CompatMode: "mysql", Username: "ro", Password: "pwd",
		IdleTimeout: 150 * time.Millisecond,
	})
	_ = c1.Close()
	<-doneDrain
	if code != 124 {
		t.Fatalf("expected exit code 124 on idle timeout, got %d", code)
	}
	if !seenIdleNotice.Load() {
		t.Fatalf("expected idle timeout notice frame")
	}
}


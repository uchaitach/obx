package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

type stepList []string

func (s *stepList) String() string { return strings.Join(*s, "; ") }
func (s *stepList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

var (
	ansiCSIRegex = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOSCRegex = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiEscRegex = regexp.MustCompile(`\x1b[@-Z\\-_]`)
)

func stripANSI(s string) string {
	s = ansiOSCRegex.ReplaceAllString(s, "")
	s = ansiCSIRegex.ReplaceAllString(s, "")
	s = ansiEscRegex.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

func keyBytes(name string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "enter", "return":
		return []byte("\r"), nil
	case "esc", "escape":
		return []byte("\x1b"), nil
	case "up":
		return []byte("\x1b[A"), nil
	case "down":
		return []byte("\x1b[B"), nil
	case "right":
		return []byte("\x1b[C"), nil
	case "left":
		return []byte("\x1b[D"), nil
	case "tab":
		return []byte("\t"), nil
	case "backspace":
		return []byte("\x7f"), nil
	case "space":
		return []byte(" "), nil
	case "ctrl+c":
		return []byte("\x03"), nil
	case "ctrl+d":
		return []byte("\x04"), nil
	case "q", "y", "n":
		return []byte(strings.ToLower(strings.TrimSpace(name))), nil
	default:
		return nil, fmt.Errorf("unknown key %q", name)
	}
}

type outputBuffer struct {
	mu      sync.Mutex
	raw     bytes.Buffer
	notify  chan struct{}
	closed  bool
	readErr error
}

func newOutputBuffer() *outputBuffer {
	return &outputBuffer{notify: make(chan struct{}, 64)}
}

func (b *outputBuffer) pump(r io.Reader) {
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			b.mu.Lock()
			b.raw.Write(buf[:n])
			b.mu.Unlock()
			select {
			case b.notify <- struct{}{}:
			default:
			}
		}
		if err != nil {
			b.mu.Lock()
			b.closed = true
			b.readErr = err
			b.mu.Unlock()
			select {
			case b.notify <- struct{}{}:
			default:
			}
			return
		}
	}
}

func (b *outputBuffer) snapshotRaw() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.raw.String(), b.closed
}

func waitForText(buf *outputBuffer, needle string, rawMode bool, cursor *int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		raw, closed := buf.snapshotRaw()
		haystack := raw
		if !rawMode {
			haystack = stripANSI(raw)
		}
		if *cursor <= len(haystack) {
			if idx := strings.Index(haystack[*cursor:], needle); idx >= 0 {
				*cursor = *cursor + idx + len(needle)
				return nil
			}
		}
		if closed {
			return fmt.Errorf("pty closed before matching %q (tail=%q)", needle, tailString(stripANSI(raw), 600))
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return fmt.Errorf("timeout waiting for %q (tail=%q)", needle, tailString(stripANSI(raw), 600))
		}
		timer := time.NewTimer(rem)
		select {
		case <-buf.notify:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func tailString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}

func scanProcCmdlines(selfPID int) ([]string, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == selfPID {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(data) == 0 {
			continue
		}
		cmd := strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
		if cmd != "" {
			out = append(out, fmt.Sprintf("%d:%s", pid, cmd))
		}
	}
	return out, nil
}

func checkProcNoFlag(needle string) error {
	lines, err := scanProcCmdlines(os.Getpid())
	if err != nil {
		return fmt.Errorf("scan /proc failed: %w", err)
	}
	for _, l := range lines {
		if strings.Contains(l, needle) {
			return fmt.Errorf("forbidden process cmdline matched %q: %s", needle, l)
		}
	}
	return nil
}

func checkProcHas(needle string) error {
	lines, err := scanProcCmdlines(os.Getpid())
	if err != nil {
		return fmt.Errorf("scan /proc failed: %w", err)
	}
	for _, l := range lines {
		if strings.Contains(l, needle) {
			return nil
		}
	}
	return fmt.Errorf("expected process cmdline containing %q not found", needle)
}

func unescapeSend(s string) string {
	r := strings.NewReplacer(`\r`, "\r", `\n`, "\n", `\t`, "\t", `\x1b`, "\x1b", `\e`, "\x1b")
	return r.Replace(s)
}

func main() {
	var steps stepList
	timeout := flag.Duration("timeout", 25*time.Second, "total execution timeout")
	stepTimeout := flag.Duration("step-timeout", 8*time.Second, "per wait step timeout")
	cols := flag.Int("cols", 120, "pty width")
	rows := flag.Int("rows", 40, "pty height")
	dumpOut := flag.Bool("dump", false, "print cleaned pty output to stdout after exit")
	flag.Var(&steps, "step", "repeatable PTY step: wait:<txt> | waitraw:<txt> | send:<txt> | sendln:<txt> | key:<name> | sleep:<dur> | check-proc-no-flag:<sub > | check-proc-has:<sub> | wait-exit[:code|any]")
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: obpty [flags] -- <cmd> [args...]")
		os.Exit(2)
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Rows: uint16(*rows),
		Cols: uint16(*cols),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "start pty failed: %v\n", err)
		os.Exit(1)
	}
	defer ptmx.Close()

	buf := newOutputBuffer()
	go buf.pump(ptmx)

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	totalDeadline := time.Now().Add(*timeout)
	cleanCursor := 0
	rawCursor := 0
	waitedExit := false
	desiredExit := "0"

	fail := func(msg string) {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			time.Sleep(150 * time.Millisecond)
			_ = cmd.Process.Kill()
		}
		raw, _ := buf.snapshotRaw()
		fmt.Fprintf(os.Stderr, "obpty error: %s\n--- captured output ---\n%s\n", msg, stripANSI(raw))
		os.Exit(1)
	}

	for i, st := range steps {
		remTotal := time.Until(totalDeadline)
		if remTotal <= 0 {
			fail(fmt.Sprintf("overall timeout before step %d (%s)", i, st))
		}
		parts := strings.SplitN(st, ":", 2)
		op := parts[0]
		arg := ""
		if len(parts) == 2 {
			arg = parts[1]
		}
		switch op {
		case "wait":
			t := *stepTimeout
			if remTotal < t {
				t = remTotal
			}
			if err := waitForText(buf, arg, false, &cleanCursor, t); err != nil {
				fail(fmt.Sprintf("step %d (%s): %v", i, st, err))
			}
		case "waitraw":
			t := *stepTimeout
			if remTotal < t {
				t = remTotal
			}
			if err := waitForText(buf, unescapeSend(arg), true, &rawCursor, t); err != nil {
				fail(fmt.Sprintf("step %d (%s): %v", i, st, err))
			}
		case "send":
			if _, err := io.WriteString(ptmx, unescapeSend(arg)); err != nil {
				fail(fmt.Sprintf("step %d (%s): write failed: %v", i, st, err))
			}
		case "sendln":
			if _, err := io.WriteString(ptmx, unescapeSend(arg)+"\r"); err != nil {
				fail(fmt.Sprintf("step %d (%s): write failed: %v", i, st, err))
			}
		case "key":
			b, err := keyBytes(arg)
			if err != nil {
				fail(fmt.Sprintf("step %d (%s): %v", i, st, err))
			}
			if _, err := ptmx.Write(b); err != nil {
				fail(fmt.Sprintf("step %d (%s): key write failed: %v", i, st, err))
			}
		case "sleep":
			d, err := time.ParseDuration(arg)
			if err != nil {
				fail(fmt.Sprintf("step %d (%s): invalid duration: %v", i, st, err))
			}
			time.Sleep(d)
		case "check-proc-no-flag":
			if err := checkProcNoFlag(arg); err != nil {
				fail(fmt.Sprintf("step %d (%s): %v", i, st, err))
			}
		case "check-proc-has":
			if err := checkProcHas(arg); err != nil {
				fail(fmt.Sprintf("step %d (%s): %v", i, st, err))
			}
		case "wait-exit":
			waitedExit = true
			if arg != "" {
				desiredExit = arg
			}
			select {
			case err := <-waitDone:
				code := exitCode(err)
				if desiredExit != "any" {
					want, convErr := strconv.Atoi(desiredExit)
					if convErr != nil {
						fail(fmt.Sprintf("step %d invalid wait-exit code %q", i, desiredExit))
					}
					if code != want {
						fail(fmt.Sprintf("step %d unexpected exit code: got %d want %d (err=%v)", i, code, want, err))
					}
				}
			case <-time.After(remTotal):
				fail(fmt.Sprintf("step %d timeout waiting for process exit", i))
			}
		default:
			fail(fmt.Sprintf("step %d unknown op %q", i, op))
		}
	}

	if !waitedExit {
		remTotal := time.Until(totalDeadline)
		if remTotal <= 0 {
			fail("overall timeout before process exit")
		}
		select {
		case err := <-waitDone:
			code := exitCode(err)
			if *dumpOut {
				raw, _ := buf.snapshotRaw()
				fmt.Print(stripANSI(raw))
			}
			os.Exit(code)
		case <-time.After(remTotal):
			fail("timeout waiting for process exit")
		}
	}

	if *dumpOut {
		raw, _ := buf.snapshotRaw()
		fmt.Print(stripANSI(raw))
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return 1
}

package main

import (
	"testing"
	"time"
)

func TestStripANSI(t *testing.T) {
	in := "\x1b[?1049h\x1b[32mHello\x1b[0m\r\nWorld\x1b]0;title\x07!"
	got := stripANSI(in)
	want := "Hello\nWorld!"
	if got != want {
		t.Fatalf("stripANSI mismatch: got %q want %q", got, want)
	}
}

func TestWaitForTextCursorAdvance(t *testing.T) {
	buf := newOutputBuffer()
	buf.raw.WriteString("\x1b[36mStep 1: OK\x1b[0m\r\nStep 2: OK\r\n")
	buf.closed = true

	cursor := 0
	if err := waitForText(buf, "OK", false, &cursor, time.Second); err != nil {
		t.Fatalf("first match failed: %v", err)
	}
	if err := waitForText(buf, "OK", false, &cursor, time.Second); err != nil {
		t.Fatalf("second match failed: %v", err)
	}
	if err := waitForText(buf, "OK", false, &cursor, 50*time.Millisecond); err == nil {
		t.Fatalf("expected error when no third OK exists")
	}
}

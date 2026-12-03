package main

import (
	"testing"
	"time"
)

func TestFormatLocalTimeAndTimestampStr(t *testing.T) {
	origLocal := time.Local
	time.Local = time.FixedZone("CST", 8*3600)
	defer func() { time.Local = origLocal }()

	if got := formatLocalTime(time.Time{}, "2006-01-02 15:04:05"); got != "-" {
		t.Fatalf("zero time got %q, want '-'", got)
	}

	utcTime := time.Date(2026, 12, 3, 11, 30, 0, 0, time.UTC)
	if got := formatLocalTime(utcTime, "2006-01-02 15:04:05"); got != "2026-12-03 19:30:00" {
		t.Fatalf("formatLocalTime got %q, want 2026-12-03 19:30:00", got)
	}

	if got := formatLocalTimestampStr("2026-12-03 11:30:00", "2006-01-02 15:04:05"); got != "2026-12-03 19:30:00" {
		t.Fatalf("sqlite utc string got %q, want 2026-12-03 19:30:00", got)
	}
	if got := formatLocalTimestampStr("2026-12-03T11:30:00Z", "2006-01-02 15:04:05"); got != "2026-12-03 19:30:00" {
		t.Fatalf("rfc3339 utc string got %q, want 2026-12-03 19:30:00", got)
	}
	if got := formatLocalTimestampStr("", "2006-01-02 15:04:05"); got != "" {
		t.Fatalf("empty string got %q, want ''", got)
	}
	if got := formatLocalTimestampStr("not-a-time", "2006-01-02 15:04:05"); got != "not-a-time" {
		t.Fatalf("invalid string got %q, want 'not-a-time'", got)
	}
}

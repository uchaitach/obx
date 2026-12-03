package main

import (
	"strings"
	"time"
)

// formatLocalTime 将时间统一转换为当前本地时区并按指定 layout 格式化；零值返回 "-"。
func formatLocalTime(t time.Time, layout string) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format(layout)
}

// formatLocalTimestampStr 将常见的 RFC3339 或 SQLite UTC 时间字符串转换为当前本地时区展示；空串原样返回，无法解析则回退原串。
func formatLocalTimestampStr(raw, layout string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for _, l := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(l, s); err == nil {
			return t.Local().Format(layout)
		}
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.UTC); err == nil {
		return t.Local().Format(layout)
	}
	return raw
}

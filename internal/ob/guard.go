package ob

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// ErrorKind classifies OceanBase connection and query errors so callers can
// immediately abort on connectivity issues and only count real auth failures.
type ErrorKind string

const (
	ErrKindNone         ErrorKind = "none"
	ErrKindAuth         ErrorKind = "auth"
	ErrKindLocked       ErrorKind = "locked"
	ErrKindConnectivity ErrorKind = "connectivity"
	ErrKindOther        ErrorKind = "other"
)

// CooldownError indicates an account is currently in auth-failure cooldown and blocked from auto-probing.
type CooldownError struct {
	ClusterName   string
	TenantName    string
	Username      string
	FailCount     int
	CooldownUntil string
}

func (e *CooldownError) Error() string {
	until := e.CooldownUntil
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, strings.TrimSpace(until)); err == nil {
			until = t.Local().Format("2006-01-02 15:04:05")
			break
		}
	}
	return fmt.Sprintf("账号 %s@%s#%s 连续认证失败已达上限（累计 %d 次），处于防冲击冷却期至 %s（可通过 obx guard unlock 手动解除或更新正确密码后自动清除）",
		e.Username, e.TenantName, e.ClusterName, e.FailCount, until)
}

// IsCooldownError reports whether err (or any wrapped cause) is a CooldownError.
func IsCooldownError(err error) bool {
	var ce *CooldownError
	return errors.As(err, &ce)
}

// ConcurrencyLimitError indicates a daemon-level connection or task concurrency gate rejected/timed out the request.
type ConcurrencyLimitError struct {
	Scope   string
	Limit   int
	Active  int
	Message string
}

func (e *ConcurrencyLimitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("并发护栏拦截（%s 当前活跃 %d 已达上限 %d），请稍后重试", e.Scope, e.Active, e.Limit)
}

// IsConcurrencyLimitError reports whether err (or any wrapped cause) is a ConcurrencyLimitError.
func IsConcurrencyLimitError(err error) bool {
	var cle *ConcurrencyLimitError
	return errors.As(err, &cle)
}

var tenantNotFoundPattern = regexp.MustCompile(`(?i)\b(?:unknown tenant|(?:ob_)?tenant_not_exist|tenant(?:\s+['"\x60][^'"\x60\r\n]*['"\x60])? (?:not exist|does not exist|not found))\b`)

func IsTenantNotFound(message string) bool {
	return tenantNotFoundPattern.MatchString(message) || strings.Contains(message, "租户不存在")
}

const TenantReconcileHint = "请联系管理员执行 obx tenant reconcile 核对租户台账。"

func WithTenantReconcileHint(message string) string {
	if IsTenantNotFound(message) && !strings.Contains(message, TenantReconcileHint) {
		return message + "\n" + TenantReconcileHint
	}
	return message
}

// ClassifyConnError categorizes database connection errors into locked, auth, connectivity, or other.
func ClassifyConnError(err error) ErrorKind {
	if err == nil {
		return ErrKindNone
	}
	if IsCooldownError(err) || IsConcurrencyLimitError(err) {
		return ErrKindOther
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrKindConnectivity
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrKindConnectivity
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ETIMEDOUT) {
		return ErrKindConnectivity
	}

	low := strings.ToLower(err.Error())
	if IsTenantNotFound(low) {
		return ErrKindConnectivity
	}

	// 1. Account locked must be checked before generic auth errors
	if (strings.Contains(low, "account is locked") ||
		strings.Contains(low, "ora-28000") ||
		(strings.Contains(low, "locked") && !strings.Contains(low, "lock wait"))) &&
		!strings.Contains(low, "deadlock") {
		return ErrKindLocked
	}

	// 2. Authentication failures (MySQL 1045 / Oracle ORA-01017 / OBProxy auth denied)
	if strings.Contains(low, "error 1045") ||
		strings.Contains(low, "1045 (28000)") ||
		strings.Contains(low, "access denied") ||
		strings.Contains(low, "ora-01017") ||
		strings.Contains(low, "invalid username/password") ||
		strings.Contains(low, "authentication failed") {
		return ErrKindAuth
	}

	// 3. Connectivity / network / OBProxy route / nonexistent tenant
	for _, kw := range []string{
		"connection refused",
		"i/o timeout",
		"dial tcp",
		"connect timeout",
		"read timeout",
		"write timeout",
		"context deadline exceeded",
		"no such host",
		"broken pipe",
		"unexpected eof",
		"eof",
		"connection reset",
		"fail to connect",
		"can't connect to",
		"lost connection",
		"bad connection",
		"network is unreachable",
		"no route to host",
		"obclient binary not found",
	} {
		if strings.Contains(low, kw) {
			return ErrKindConnectivity
		}
	}
	return ErrKindOther
}

// OpContext carries caller operation metadata across context boundaries for SQL tagging and guard tracking.
type OpContext struct {
	Op             string
	OSUser         string
	BypassCooldown bool
}

type opCtxKey struct{}

// WithOpContext attaches operation name and initiating OS user to ctx.
func WithOpContext(ctx context.Context, op, osUser string) context.Context {
	cur := OpContextFrom(ctx)
	if strings.TrimSpace(op) != "" {
		cur.Op = strings.TrimSpace(op)
	}
	if strings.TrimSpace(osUser) != "" {
		cur.OSUser = strings.TrimSpace(osUser)
	}
	return context.WithValue(ctx, opCtxKey{}, cur)
}

// WithBypassCooldown marks ctx so credential-update verification probes bypass existing auth cooldowns.
func WithBypassCooldown(ctx context.Context) context.Context {
	cur := OpContextFrom(ctx)
	cur.BypassCooldown = true
	return context.WithValue(ctx, opCtxKey{}, cur)
}

// OpContextFrom extracts OpContext from ctx if present.
func OpContextFrom(ctx context.Context) OpContext {
	if ctx == nil {
		return OpContext{}
	}
	if v, ok := ctx.Value(opCtxKey{}).(OpContext); ok {
		return v
	}
	return OpContext{}
}

// SessionMeta describes an outbound database session for concurrency gating, cooldowns, and observability.
type SessionMeta struct {
	ClusterName    string
	TenantName     string
	Username       string
	CompatMode     string
	Op             string
	OSUser         string
	BypassCooldown bool
}

// GuardHook allows the daemon to enforce concurrency limits, auth-failure circuit breakers, and timeouts centrally.
type GuardHook interface {
	BeforeOpen(ctx context.Context, meta SessionMeta) (release func(), err error)
	ReportOpenResult(meta SessionMeta, err error)
	InternalQueryTimeout() time.Duration
}

func sanitizeTagToken(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// TagReadOnlySQL appends a safe trailing /* obx:<op> user=<os_user> */ comment to read-only SQL statements
// so DBAs can identify obx traffic in GV$OB_PROCESSLIST / GV$OB_SQL_AUDIT without breaking /*+ HINT */ or OBProxy routing.
func TagReadOnlySQL(sqlStr, op, osUser string) string {
	trimmed := strings.TrimSpace(sqlStr)
	if trimmed == "" {
		return sqlStr
	}
	if strings.Contains(trimmed, "/* obx:") {
		return sqlStr
	}
	cleanOp := sanitizeTagToken(op)
	if cleanOp == "" {
		return sqlStr
	}
	upper := strings.ToUpper(trimmed)
	isReadOnly := strings.HasPrefix(upper, "SELECT") ||
		strings.HasPrefix(upper, "SHOW") ||
		strings.HasPrefix(upper, "WITH") ||
		strings.HasPrefix(upper, "EXPLAIN")
	if !isReadOnly {
		return sqlStr
	}
	// Multi-statement Oracle wrappers like "SET TRANSACTION READ ONLY;\nSELECT ..." should not receive trailing tags blindly
	if strings.Contains(trimmed, ";") && !strings.HasSuffix(trimmed, ";") {
		return sqlStr
	}

	tag := "/* obx:" + cleanOp
	if cleanUser := sanitizeTagToken(osUser); cleanUser != "" {
		tag += " user=" + cleanUser
	}
	tag += " */"

	if strings.HasSuffix(trimmed, ";") {
		body := strings.TrimSpace(strings.TrimSuffix(trimmed, ";"))
		return body + " " + tag + ";"
	}
	return trimmed + " " + tag
}

package ob

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
)

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func TestClassifyConnError(t *testing.T) {
	var _ net.Error = timeoutNetErr{}
	cases := []struct {
		name string
		err  error
		want ErrorKind
	}{
		{"nil", nil, ErrKindNone},
		{"mysql_1045", errors.New("Error 1045 (28000): Access denied for user 'root'@'%'"), ErrKindAuth},
		{"oracle_01017", errors.New("ORA-01017: invalid username/password; logon denied"), ErrKindAuth},
		{"locked_oracle", errors.New("ORA-28000: the account is locked"), ErrKindLocked},
		{"locked_generic", errors.New("account is locked"), ErrKindLocked},
		{"lock_wait_not_locked", errors.New("Lock wait timeout exceeded"), ErrKindOther},
		{"deadline", context.DeadlineExceeded, ErrKindConnectivity},
		{"net_timeout", timeoutNetErr{}, ErrKindConnectivity},
		{"econnrefused", syscall.ECONNREFUSED, ErrKindConnectivity},
		{"unknown_tenant", errors.New("ERROR 4012: Unknown tenant name"), ErrKindConnectivity},
		{"cooldown_err", &CooldownError{ClusterName: "c1", TenantName: "t1", Username: "u1"}, ErrKindOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyConnError(tc.err); got != tc.want {
				t.Fatalf("ClassifyConnError(%v) = %s, want %s", tc.err, got, tc.want)
			}
		})
	}
}

func TestTagReadOnlySQLAndBuildDSNWithAttrs(t *testing.T) {
	q1 := TagReadOnlySQL("SELECT /*+ READ_CONSISTENCY(WEAK) */ * FROM t1;", "baseline_diff", "ob user!")
	if !strings.HasPrefix(q1, "SELECT /*+ READ_CONSISTENCY(WEAK) */ * FROM t1 /* obx:baseline_diff user=obuser */;") {
		t.Fatalf("unexpected tagged SQL: %s", q1)
	}
	if TagReadOnlySQL(q1, "other", "u2") != q1 {
		t.Fatalf("already tagged SQL should not be double-tagged")
	}
	if TagReadOnlySQL("ALTER SYSTEM SET undo_retention = '900'", "baseline_fix", "root") != "ALTER SYSTEM SET undo_retention = '900'" {
		t.Fatalf("write SQL must not be tagged")
	}
	if TagReadOnlySQL("SET TRANSACTION READ ONLY;\nSELECT 1 FROM DUAL", "exec_sql", "view") != "SET TRANSACTION READ ONLY;\nSELECT 1 FROM DUAL" {
		t.Fatalf("multi-statement Oracle SQL should not receive trailing tag")
	}

	dsn := BuildDSNWithAttrs("127.0.0.1", 2883, "root", "sys", "obc", "pwd", "", map[string]string{"_client_name": "libobclient"})
	if !strings.Contains(dsn, "connectionAttributes=") || !strings.Contains(dsn, "program_name%3Aobx") || !strings.Contains(dsn, "_client_name%3Alibobclient") {
		t.Fatalf("unexpected DSN with attrs: %s", dsn)
	}
}

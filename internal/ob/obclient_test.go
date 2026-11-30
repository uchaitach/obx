package ob

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormatMyCNFPassword(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"plain", `"plain"`},
		{"abc#123;xyz", `"abc#123;xyz"`},
		{`p"a\s#s` + "\n1", `"p\"a\\s#s\n1"`},
	}
	for _, tc := range cases {
		if got := FormatMyCNFPassword(tc.in); got != tc.want {
			t.Fatalf("FormatMyCNFPassword(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseBatchTSVLine(t *testing.T) {
	line := "1\thello\\tworld\t\\N\t\tline1\\nline2\\\\tail\r\n"
	cells := ParseBatchTSVLine(line)
	if len(cells) != 5 {
		t.Fatalf("expected 5 cells, got %d: %+v", len(cells), cells)
	}
	if !cells[0].Valid || cells[0].Text != "1" {
		t.Fatalf("cell 0 mismatch: %+v", cells[0])
	}
	if !cells[1].Valid || cells[1].Text != "hello\tworld" {
		t.Fatalf("cell 1 mismatch: %+v", cells[1])
	}
	if cells[2].Valid {
		t.Fatalf("cell 2 should be NULL, got %+v", cells[2])
	}
	if !cells[3].Valid || cells[3].Text != "" {
		t.Fatalf("cell 3 should be valid empty string, got %+v", cells[3])
	}
	if !cells[4].Valid || cells[4].Text != "line1\nline2\\tail" {
		t.Fatalf("cell 4 mismatch: %+v", cells[4])
	}
}

func writeFakeOBClient(t *testing.T, dir string) (binPath, logDir string) {
	t.Helper()
	logDir = filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath = filepath.Join(dir, "obclient")
	script := `#!/bin/sh
set -eu
LOG_DIR="` + logDir + `"
echo "$@" > "$LOG_DIR/args.txt"
DEFAULTS=""
for arg in "$@"; do
  case "$arg" in
    --defaults-extra-file=*)
      DEFAULTS="${arg#--defaults-extra-file=}"
      ;;
  esac
done
if [ -n "$DEFAULTS" ] && [ -f "$DEFAULTS" ]; then
  cp "$DEFAULTS" "$LOG_DIR/my.cnf"
fi
SQL_IN=$(cat)
printf "%s" "$SQL_IN" > "$LOG_DIR/stdin.sql"
case "$SQL_IN" in
  *"SELECT 1 FROM DUAL"*)
    printf "1\n1\n"
    ;;
  *"DBA_PROFILES"*)
    printf "LIMIT\n7\n"
    ;;
  *"ALL_USERS"*)
    printf "USERNAME\nAPP_ORA\nRO_USER\n"
    ;;
  *"FAIL_ME"*)
    echo "obclient: [Warning] Using a password on the command line interface can be insecure." >&2
    echo "ERROR 942 (42S02): ORA-00942: table or view does not exist" >&2
    exit 1
    ;;
  *"CREATE USER"*)
    ;;
  *)
    printf '%s\t%s\t%s\n' 'ID' 'NAME' 'NOTE'
    printf '1\talice\t%s\n' '\N'
    printf '2\tbob\t%s\n' 'ok\ttab'
    ;;
esac
`
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binPath, logDir
}

func TestOBClientSessionFlowAndSecurity(t *testing.T) {
	tmp := t.TempDir()
	fakeBin, logDir := writeFakeOBClient(t, tmp)

	ctx := context.Background()
	sess, err := OpenSession(ctx, ConnConfig{
		Host:        "127.0.0.1",
		Port:        2883,
		ClusterName: "obdemo",
		TenantName:  "t_ora_01",
		CompatMode:  "oracle",
		Username:    "SYS",
		Password:    `Sec#Pass"1`,
		OBClientBin: fakeBin,
	})
	if err != nil {
		t.Fatalf("OpenSession failed: %v", err)
	}
	defer sess.Close()

	// Verify my.cnf quoting and that password/SQL never leak into argv
	argsBytes, err := os.ReadFile(filepath.Join(logDir, "args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	argsStr := string(argsBytes)
	if strings.Contains(argsStr, `Sec#Pass`) || strings.Contains(argsStr, " -e ") || strings.Contains(argsStr, "--execute") {
		t.Fatalf("secret or SQL leaked to command line args: %s", argsStr)
	}
	if !strings.Contains(argsStr, "-B --quick") {
		t.Fatalf("expected batch/quick flags in args: %s", argsStr)
	}

	cnfBytes, err := os.ReadFile(filepath.Join(logDir, "my.cnf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cnfBytes), `password="Sec#Pass\"1"`) {
		t.Fatalf("unexpected my.cnf content: %s", string(cnfBytes))
	}

	// Query + TSV NULL/escape decoding
	res, err := sess.Query(ctx, "SELECT id, name, note FROM t_orders")
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(res.Columns) != 3 || res.Columns[0] != "ID" || res.Columns[2] != "NOTE" {
		t.Fatalf("unexpected columns: %+v", res.Columns)
	}
	if len(res.Rows) != 2 || res.Rows[0][2].Valid || res.Rows[1][2].Text != "ok\ttab" {
		t.Fatalf("unexpected rows: len=%d r0c2=%#v r1c2=%#v", len(res.Rows), res.Rows[0][2], res.Rows[1][2])
	}

	// Exec with password inside SQL must pass exclusively via stdin
	if _, err := sess.Exec(ctx, `CREATE USER app IDENTIFIED BY "App#999"`); err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	argsAfterExec, _ := os.ReadFile(filepath.Join(logDir, "args.txt"))
	if strings.Contains(string(argsAfterExec), "App#999") {
		t.Fatalf("SQL secret leaked to argv: %s", string(argsAfterExec))
	}
	stdinBytes, _ := os.ReadFile(filepath.Join(logDir, "stdin.sql"))
	if !strings.Contains(string(stdinBytes), `CREATE USER app IDENTIFIED BY "App#999";`) {
		t.Fatalf("unexpected stdin SQL: %s", string(stdinBytes))
	}

	// Verify LockoutThreshold + ListUsersInTenant via Session
	if th := CheckLockoutThreshold(ctx, sess, "oracle"); th != 7 {
		t.Fatalf("expected threshold 7, got %d", th)
	}
	users, err := ListUsersInTenant(ctx, sess, "oracle")
	if err != nil {
		t.Fatalf("ListUsersInTenant failed: %v", err)
	}
	if len(users) != 2 || users[0].Username != "APP_ORA" || users[1].Username != "RO_USER" {
		t.Fatalf("unexpected oracle users: %+v", users)
	}

	// Verify warning stripping on stderr error
	_, err = sess.Query(ctx, "SELECT * FROM FAIL_ME")
	if err == nil || strings.Contains(err.Error(), "[Warning]") || !strings.Contains(err.Error(), "ORA-00942") {
		t.Fatalf("unexpected error formatting: %v", err)
	}
}

func TestOpenSessionOracleMissingOBClient(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	old := defaultOBClientPaths
	defaultOBClientPaths = nil
	t.Cleanup(func() { defaultOBClientPaths = old })
	ConfigureRuntime(RuntimeConfig{})

	_, err := OpenSession(context.Background(), ConnConfig{
		Host:       "127.0.0.1",
		Port:       2883,
		TenantName: "ora",
		CompatMode: "oracle",
		Username:   "SYS",
		Password:   "pwd",
	})
	if err == nil || !strings.Contains(err.Error(), "obclient") {
		t.Fatalf("expected missing obclient error, got: %v", err)
	}
}

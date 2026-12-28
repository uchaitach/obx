package main

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	_ "github.com/go-sql-driver/mysql"
	"obtool/internal/ob"
)

func main() {
	var defaultsFile, host, fullUser, prompt, initCmd, database, execArg string
	var batchMode, skipColNames bool
	port := 2883

	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--help" || a == "-?":
			fmt.Println("obclient-sim: OceanBase lab CLI simulator (--defaults-extra-file, -h, -P, -u, -D, -e, -B, --quick, --local-infile, --connect-timeout, --prompt, --init-command)")
			os.Exit(0)
		case strings.HasPrefix(a, "--defaults-extra-file="):
			defaultsFile = strings.TrimPrefix(a, "--defaults-extra-file=")
		case a == "--defaults-extra-file" && i+1 < len(args):
			i++
			defaultsFile = args[i]
		case a == "-h" && i+1 < len(args):
			i++
			host = args[i]
		case strings.HasPrefix(a, "-h") && len(a) > 2:
			host = a[2:]
		case a == "-P" && i+1 < len(args):
			i++
			port, _ = strconv.Atoi(args[i])
		case strings.HasPrefix(a, "-P") && len(a) > 2:
			port, _ = strconv.Atoi(a[2:])
		case a == "-u" && i+1 < len(args):
			i++
			fullUser = args[i]
		case strings.HasPrefix(a, "-u") && len(a) > 2:
			fullUser = a[2:]
		case a == "-D" && i+1 < len(args):
			i++
			database = args[i]
		case strings.HasPrefix(a, "-D") && len(a) > 2:
			database = a[2:]
		case strings.HasPrefix(a, "--database="):
			database = strings.TrimPrefix(a, "--database=")
		case a == "-e" && i+1 < len(args):
			i++
			execArg = args[i]
			batchMode = true
		case strings.HasPrefix(a, "--execute="):
			execArg = strings.TrimPrefix(a, "--execute=")
			batchMode = true
		case a == "-B" || a == "--batch":
			batchMode = true
		case a == "--quick" || a == "-q" || a == "-A" || a == "--sandbox" || a == "--local-infile" || strings.HasPrefix(a, "--local-infile=") || strings.HasPrefix(a, "--connect-timeout="):
		case a == "--connect-timeout" && i+1 < len(args):
			i++
		case a == "-N" || a == "--skip-column-names":
			skipColNames = true
		case strings.HasPrefix(a, "--prompt="):
			prompt = strings.TrimPrefix(a, "--prompt=")
		case strings.HasPrefix(a, "--init-command="):
			initCmd = strings.TrimPrefix(a, "--init-command=")
		}
	}

	if prompt == "" {
		prompt = "obclient> "
	}

	password := ""
	if defaultsFile != "" {
		raw, err := os.ReadFile(defaultsFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR reading defaults file %s: %v\n", defaultsFile, err)
			os.Exit(1)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "password=") {
				password = parseMyCNFPassword(strings.TrimPrefix(t, "password="))
				break
			}
		}
	}

	clusterName, tenantName, username := splitOBUser(fullUser)
	ctx := context.Background()
	dsn := ob.BuildDSNWithAttrs(host, port, username, tenantName, clusterName, password, database, map[string]string{"_client_name": "libobclient"})
	password = ""
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR 1045: %v\n", err)
		os.Exit(1)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		fmt.Fprintf(os.Stderr, "ERROR 1045: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	if batchMode {
		sqlInput := execArg
		if sqlInput == "" {
			raw, rerr := io.ReadAll(os.Stdin)
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "ERROR reading stdin: %v\n", rerr)
				os.Exit(1)
			}
			sqlInput = string(raw)
		}
		conn, cerr := db.Conn(ctx)
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "ERROR acquiring connection: %v\n", cerr)
			os.Exit(1)
		}
		defer conn.Close()

		if initCmd != "" {
			for _, st := range splitSQLStatements(initCmd) {
				if _, err := conn.ExecContext(ctx, st); err != nil {
					fmt.Fprintf(os.Stderr, "ERROR init-command: %v\n", err)
					os.Exit(1)
				}
			}
		}
		for _, stmt := range splitSQLStatements(sqlInput) {
			if err := execBatchStatement(ctx, conn, stmt, skipColNames); err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
				os.Exit(1)
			}
		}
		return
	}

	conn, cerr := db.Conn(ctx)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "ERROR acquiring connection: %v\n", cerr)
		os.Exit(1)
	}
	defer conn.Close()

	if initCmd != "" {
		for _, st := range splitSQLStatements(initCmd) {
			if _, err := conn.ExecContext(ctx, st); err != nil {
				fmt.Fprintf(os.Stderr, "ERROR init-command: %v\n", err)
				os.Exit(1)
			}
		}
	}

	histPath := os.Getenv("MYSQL_HISTFILE")
	if histPath == "" {
		if home := os.Getenv("HOME"); home != "" {
			histPath = filepath.Join(home, ".mysql_history")
		}
	}
	var histLines []string
	if histPath != "" {
		if raw, rerr := os.ReadFile(histPath); rerr == nil && len(raw) > 0 {
			for _, ln := range strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n") {
				if ln != "" {
					histLines = append(histLines, ln)
				}
			}
		}
		defer func() {
			if len(histLines) > 0 {
				_ = os.WriteFile(histPath, []byte(strings.Join(histLines, "\n")+"\n"), 0o600)
			}
		}()
	}

	fmt.Printf("Welcome to OceanBase Lab client (obclient-sim). Commands: SQL | \\! cmd | \\q\n")
	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print(prompt)
		if !scanner.Scan() {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if line == `\q` || strings.EqualFold(line, "quit") || strings.EqualFold(line, "exit") {
			fmt.Println("Bye")
			return
		}
		if strings.HasPrefix(line, `\!`) {
			shCmd := strings.TrimSpace(strings.TrimPrefix(line, `\!`))
			if shCmd != "" {
				c := exec.Command("/bin/sh", "-c", shCmd)
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				c.Stdin = os.Stdin
				_ = c.Run()
			}
			continue
		}

		histLines = append(histLines, line)
		execInteractiveSQL(ctx, conn, line)
	}
}

func parseMyCNFPassword(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] != '\\' || i+1 >= len(inner) {
				b.WriteByte(inner[i])
				continue
			}
			i++
			switch inner[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '"', '\\':
				b.WriteByte(inner[i])
			default:
				b.WriteByte(inner[i])
			}
		}
		return b.String()
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	if idx := strings.IndexAny(s, "#;"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

func splitSQLStatements(input string) []string {
	var stmts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(input) {
				i++
				cur.WriteByte(input[i])
				continue
			}
			if ch == quote {
				if i+1 < len(input) && input[i+1] == quote {
					i++
					cur.WriteByte(input[i])
				} else {
					quote = 0
				}
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ';' {
			if t := strings.TrimSpace(cur.String()); t != "" {
				stmts = append(stmts, t)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		stmts = append(stmts, t)
	}
	return stmts
}

func isQueryStatement(stmt string) bool {
	upper := strings.ToUpper(strings.TrimSpace(stmt))
	if strings.HasPrefix(upper, "EXPLAIN PLAN FOR") {
		return false
	}
	for _, p := range []string{"SELECT", "SHOW", "DESC", "DESCRIBE", "EXPLAIN", "WITH"} {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

func execBatchStatement(ctx context.Context, conn *sql.Conn, stmt string, skipColNames bool) error {
	if !isQueryStatement(stmt) {
		_, err := conn.ExecContext(ctx, stmt)
		return err
	}
	rows, err := conn.QueryContext(ctx, stmt)
	if err != nil {
		return err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	if !skipColNames && len(cols) > 0 {
		fmt.Println(strings.Join(cols, "\t"))
	}

	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		rowStr := make([]string, len(cols))
		for i, b := range vals {
			if b == nil {
				rowStr[i] = `\N`
			} else {
				rowStr[i] = escapeBatchField(string(b))
			}
		}
		fmt.Println(strings.Join(rowStr, "\t"))
	}
	return rows.Err()
}

func escapeBatchField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case 0:
			b.WriteString(`\0`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func execInteractiveSQL(ctx context.Context, conn *sql.Conn, query string) {
	q := strings.TrimRight(strings.TrimSpace(query), ";")
	upper := strings.ToUpper(q)
	if strings.HasPrefix(upper, "SELECT") || strings.HasPrefix(upper, "SHOW") || strings.HasPrefix(upper, "DESC") {
		rows, err := conn.QueryContext(ctx, q)
		if err != nil {
			fmt.Printf("ERROR: %v\n", err)
			return
		}
		defer rows.Close()
		cols, err := rows.Columns()
		if err != nil {
			fmt.Printf("ERROR: %v\n", err)
			return
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, strings.Join(cols, "\t"))
		vals := make([]sql.RawBytes, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		cnt := 0
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				fmt.Printf("ERROR: %v\n", err)
				return
			}
			rowStr := make([]string, len(cols))
			for i, b := range vals {
				rowStr[i] = string(b)
			}
			fmt.Fprintln(w, strings.Join(rowStr, "\t"))
			cnt++
		}
		_ = w.Flush()
		fmt.Printf("%d rows in set\n", cnt)
		return
	}

	res, err := conn.ExecContext(ctx, q)
	if err != nil {
		fmt.Printf("ERROR: %v\n", err)
		return
	}
	aff, _ := res.RowsAffected()
	fmt.Printf("Query OK, %d rows affected\n", aff)
}

func splitOBUser(full string) (clusterName, tenantName, username string) {
	at := strings.IndexByte(full, '@')
	if at == -1 {
		return "", "sys", full
	}
	username = full[:at]
	rest := full[at+1:]
	hash := strings.IndexByte(rest, '#')
	if hash == -1 {
		return "", rest, username
	}
	return rest[hash+1:], rest[:hash], username
}

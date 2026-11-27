package main

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"text/tabwriter"

	"obtool/internal/ob"
)

func main() {
	var defaultsFile, host, fullUser, prompt, initCmd string
	port := 2883

	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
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
		case strings.HasPrefix(a, "--prompt="):
			prompt = strings.TrimPrefix(a, "--prompt=")
		case strings.HasPrefix(a, "--init-command="):
			initCmd = strings.TrimPrefix(a, "--init-command=")
		case a == "-A":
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
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "password=") {
				password = strings.TrimPrefix(line, "password=")
				break
			}
		}
	}

	clusterName, tenantName, username := splitOBUser(fullUser)
	ctx := context.Background()
	db, err := ob.OpenDB(ctx, host, port, username, tenantName, clusterName, password, "")
	password = ""
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR 1045: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	if initCmd != "" {
		if _, err := db.ExecContext(ctx, initCmd); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR init-command: %v\n", err)
			os.Exit(1)
		}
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

		execInteractiveSQL(ctx, db, line)
	}
}

func execInteractiveSQL(ctx context.Context, db *sql.DB, query string) {
	q := strings.TrimRight(strings.TrimSpace(query), ";")
	upper := strings.ToUpper(q)
	if strings.HasPrefix(upper, "SELECT") || strings.HasPrefix(upper, "SHOW") || strings.HasPrefix(upper, "DESC") {
		rows, err := db.QueryContext(ctx, q)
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

	res, err := db.ExecContext(ctx, q)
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

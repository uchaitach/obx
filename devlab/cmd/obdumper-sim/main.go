package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var forbiddenFlags = []string{
	"--delete-from-table",
	"--truncate-table",
	"--replace-object",
	"--drop-object",
	"--replace-data",
	"--direct",
	"-y",
	"--yes",
}

func main() {
	prog := filepath.Base(os.Args[0])
	args := os.Args[1:]

	// 1. Security assertions: NEVER allow plaintext password flags or 7 forbidden destructive flags in argv
	hasThread := false
	hasSysUser := false
	hasWeakRead := false
	hasSkipExisting := false
	hasRetry := false
	hasColQuote := false
	hasColDelim := false
	remapVal := ""
	targetPath := ""
	logPath := ""
	tablesVal := ""
	isLegacyV4 := strings.Contains(os.Args[0], "4.2.8")

	for i := 0; i < len(args); i++ {
		a := args[i]
		low := strings.ToLower(a)
		if a == "-p" || strings.HasPrefix(a, "-p=") || low == "--password" || strings.HasPrefix(low, "--password=") ||
			low == "--sys-password" || strings.HasPrefix(low, "--sys-password=") {
			fmt.Fprintf(os.Stderr, "[SIM-SECURITY-FAIL] plaintext password flag %q MUST NOT appear in argv\n", a)
			os.Exit(99)
		}
		for _, f := range forbiddenFlags {
			if low == f || strings.HasPrefix(low, f+"=") {
				fmt.Fprintf(os.Stderr, "[SIM-SECURITY-FAIL] forbidden high-risk flag %q detected in argv\n", a)
				os.Exit(98)
			}
		}
		switch low {
		case "--thread":
			hasThread = true
		case "--sys-user":
			hasSysUser = true
		case "--weak-read":
			hasWeakRead = true
		case "--skip-existing-object":
			if prog == "obloader" && isLegacyV4 {
				fmt.Fprintf(os.Stderr, "Unknown option: '--skip-existing-object'\n")
				os.Exit(1)
			}
			hasSkipExisting = true
		case "--skip-header":
			if prog == "obloader" && isLegacyV4 && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				fmt.Fprintf(os.Stderr, "picocli.CommandLine$UnmatchedArgumentException: Unmatched argument at index %d: '%s'\n", i+1, args[i+1])
				os.Exit(1)
			}
		case "--retry":
			hasRetry = true
		case "--column-quote":
			hasColQuote = true
		case "--column-delimiter":
			hasColDelim = true
		case "--remap-table":
			if i+1 < len(args) {
				remapVal = args[i+1]
			}
		case "--log-path":
			if i+1 < len(args) {
				logPath = args[i+1]
			}
		case "-f":
			if i+1 < len(args) {
				targetPath = args[i+1]
			}
		case "--table":
			if i+1 < len(args) {
				tablesVal = args[i+1]
			}
		}
	}

	if !hasThread {
		fmt.Fprintf(os.Stderr, "[SIM-SECURITY-FAIL] --thread MUST be explicitly specified\n")
		os.Exit(97)
	}

	// 2. Verify isolated credential file exists & is readable by current user (_obxrunner)
	credFile := os.Getenv("OBX_CRED_FILE")
	if credFile == "" {
		fmt.Fprintf(os.Stderr, "[SIM-SECURITY-FAIL] OBX_CRED_FILE env var is missing\n")
		os.Exit(96)
	}
	credBytes, err := os.ReadFile(credFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[SIM-SECURITY-FAIL] cannot read OBX_CRED_FILE %s: %v\n", credFile, err)
		os.Exit(95)
	}
	credStr := string(credBytes)
	if !strings.Contains(credStr, "OBX_DB_PASSWORD=") {
		fmt.Fprintf(os.Stderr, "[SIM-SECURITY-FAIL] OBX_DB_PASSWORD missing in cred file\n")
		os.Exit(94)
	}
	if hasSysUser && !strings.Contains(credStr, "OBX_SYS_PASSWORD=") {
		fmt.Fprintf(os.Stderr, "[SIM-SECURITY-FAIL] --sys-user passed but OBX_SYS_PASSWORD missing in cred file\n")
		os.Exit(93)
	}

	// 3. Simulate real obloader/obdumper log directory initialization (<log-path>/logs or <f>/logs)
	effectiveLogBase := logPath
	if effectiveLogBase == "" {
		if targetPath != "" {
			effectiveLogBase = targetPath
		} else {
			effectiveLogBase = "."
		}
	}
	logsDir := filepath.Join(effectiveLogBase, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "[%s-sim] cannot create logs dir %s: %v\n", prog, logsDir, err)
		os.Exit(6)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "ob-loader-dumper.info"), []byte("sim info log\n"), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[%s-sim] cannot write log file in %s: %v\n", prog, logsDir, err)
		os.Exit(7)
	}

	fmt.Printf("[%s-sim] started uid=%d args=%s\n", prog, os.Geteuid(), strings.Join(args, " "))
	fmt.Printf("[%s-sim] flags: sys=%v weak_read=%v skip_existing=%v retry=%v quote=%v delim=%v remap=%q\n",
		prog, hasSysUser, hasWeakRead, hasSkipExisting, hasRetry, hasColQuote, hasColDelim, remapVal)

	// Optional slow mode to test cancellation & process-group cleanup
	if strings.Contains(strings.ToLower(tablesVal), "slow") && !hasRetry {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		for step := 1; step <= 20; step++ {
			fmt.Printf("[%s-sim] slow export progress %d/20\n", prog, step)
			select {
			case sig := <-sigCh:
				fmt.Printf("[%s-sim] received signal %v, exiting cleanly\n", prog, sig)
				os.Exit(143)
			case <-time.After(500 * time.Millisecond):
			}
		}
	}

	if prog == "obdumper" {
		if targetPath == "" {
			fmt.Fprintln(os.Stderr, "missing -f output directory")
			os.Exit(2)
		}
		dataDir := filepath.Join(targetPath, "data")
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir %s failed: %v\n", dataDir, err)
			os.Exit(3)
		}
		csvBody := "id,customer,amount\n1001,张三,128.50\n1002,李四,256.00\n"
		if err := os.WriteFile(filepath.Join(dataDir, "t_orders.csv"), []byte(csvBody), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write csv failed: %v\n", err)
			os.Exit(4)
		}
		_ = os.WriteFile(filepath.Join(targetPath, "manifest.bin"), []byte("obdumper-sim-manifest-v1\n"), 0o644)
		fmt.Printf("[%s-sim] exported 2 rows to %s\n", prog, filepath.Join(dataDir, "t_orders.csv"))
		fmt.Printf("[%s-sim] ALL TASKS FINISHED SUCCESSFULLY\n", prog)
		return
	}

	// obloader mode
	if targetPath == "" {
		fmt.Fprintln(os.Stderr, "missing -f input path")
		os.Exit(2)
	}
	if _, err := os.Stat(targetPath); err != nil {
		fmt.Fprintf(os.Stderr, "input path %s not readable: %v\n", targetPath, err)
		os.Exit(5)
	}
	fmt.Printf("[%s-sim] loaded source %s successfully\n", prog, targetPath)
	fmt.Printf("[%s-sim] ALL TASKS FINISHED SUCCESSFULLY\n", prog)
}

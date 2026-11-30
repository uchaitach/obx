package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestDetectToolVersionFromDir(t *testing.T) {
	if got := detectToolVersionFromDir("ob-loader-dumper", "/usr/local/ob-loader-dumper-3.2.0-SNAPSHOT"); got != "v3.2.0" {
		t.Fatalf("expected v3.2.0, got %q", got)
	}
	if got := detectToolVersionFromDir("obclient", "PATH"); got != "system-path" {
		t.Fatalf("expected system-path, got %q", got)
	}

	tmp := t.TempDir()
	libDir := filepath.Join(tmp, "lib")
	if err := os.MkdirAll(libDir, 0o755); err != nil {
		t.Fatal(err)
	}
	jar := filepath.Join(libDir, "ob-loader-dumper-4.3.5.1.jar")
	if err := os.WriteFile(jar, []byte("jar"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := detectToolVersionFromDir("ob-loader-dumper", tmp); got != "v4.3.5" {
		t.Fatalf("expected v4.3.5 from jar name, got %q", got)
	}
}

func TestInspectToolPaths(t *testing.T) {
	tmp := t.TempDir()
	warns := inspectToolPaths("ob-loader-dumper", tmp, filepath.Join(tmp, "bad-jdk"))
	if len(warns) != 3 {
		t.Fatalf("expected 3 missing path warnings, got %v", warns)
	}

	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(binDir, "obdumper"), []byte(""), 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "obloader"), []byte(""), 0o755)

	warnsOK := inspectToolPaths("ob-loader-dumper", tmp, "")
	if len(warnsOK) != 0 {
		t.Fatalf("expected 0 warnings when bin/obdumper and bin/obloader exist, got %v", warnsOK)
	}

	warnsOBC := inspectToolPaths("obclient", tmp, "")
	if len(warnsOBC) != 1 || !strings.Contains(warnsOBC[0], "obclient") {
		t.Fatalf("expected missing bin/obclient warning, got %v", warnsOBC)
	}
}

func TestValidateToolVersionTagAndOBRange(t *testing.T) {
	if err := validateToolVersionTag("ob-loader-dumper", "v3.2.0"); err != nil {
		t.Fatalf("expected valid v3.2.0, got %v", err)
	}
	if err := validateToolVersionTag("ob-loader-dumper", "4.3.5"); err != nil {
		t.Fatalf("expected valid 4.3.5, got %v", err)
	}
	if err := validateToolVersionTag("ob-loader-dumper", "prod-legacy"); err == nil {
		t.Fatalf("expected error for ob-loader-dumper tag without semver")
	}
	if err := validateToolVersionTag("obclient", "system-path"); err != nil {
		t.Fatalf("expected obclient system-path allowed, got %v", err)
	}

	validRanges := []string{"*", "4.x", "2.x,3.x", "4.2, 4.3.5", "v4.x"}
	for _, r := range validRanges {
		if err := validateOBVersionRange(r); err != nil {
			t.Fatalf("expected valid OB range %q, got %v", r, err)
		}
	}
	invalidRanges := []string{"", "2.x-3.x", ">=4.0", "4.x 3.x", "4.x,"}
	for _, r := range invalidRanges {
		if err := validateOBVersionRange(r); err == nil {
			t.Fatalf("expected invalid OB range %q to fail", r)
		}
	}
}

func TestNoManualNumberPrefixInOptionLabels(t *testing.T) {
	re := regexp.MustCompile(`Label:\s*(?:"[0-9]+\.\s|fmt\.Sprintf\("[^\"]*?(?:[0-9]+|%d)\.\s|[^\n]*\+\s*"\.\s")`)
	patterns := []string{"*.go", filepath.Join("..", "..", "internal", "tui", "*.go")}
	for _, pat := range patterns {
		entries, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range entries {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(raw), "\n")
			for idx, line := range lines {
				if re.MatchString(line) {
					t.Fatalf("%s:%d contains manual number prefix in Option Label (tui.SelectOne adds numbering automatically): %s", path, idx+1, strings.TrimSpace(line))
				}
			}
		}
	}
}

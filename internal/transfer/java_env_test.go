package transfer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createFakeJDK(t *testing.T, dir string) string {
	t.Helper()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	javaBin := filepath.Join(binDir, "java")
	if err := os.WriteFile(javaBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestResolveJavaHomePrecedence(t *testing.T) {
	tmp := t.TempDir()
	explicitJDK := createFakeJDK(t, filepath.Join(tmp, "explicit-jdk"))
	envJDK := createFakeJDK(t, filepath.Join(tmp, "env-jdk"))
	profileJDK := createFakeJDK(t, filepath.Join(tmp, "profile-jdk"))
	globJDK := createFakeJDK(t, filepath.Join(tmp, "jvm", "java-8-openjdk"))

	// 1. Explicit wins when valid; returns empty when explicit invalid
	if got := resolveJavaHomeWith(explicitJDK, envJDK, "", nil, nil); got != explicitJDK {
		t.Fatalf("expected explicit JDK %q, got %q", explicitJDK, got)
	}
	if got := resolveJavaHomeWith(filepath.Join(tmp, "missing-jdk"), envJDK, "", nil, nil); got != "" {
		t.Fatalf("expected empty when explicit configured path is invalid, got %q", got)
	}

	// 2. Env JAVA_HOME when configured is empty
	if got := resolveJavaHomeWith("", envJDK, "", nil, nil); got != envJDK {
		t.Fatalf("expected env JDK %q, got %q", envJDK, got)
	}

	// 3. Path symlink (including jre/bin/java -> parent JDK)
	jreJDK := createFakeJDK(t, filepath.Join(tmp, "jre-parent"))
	jreBinDir := filepath.Join(jreJDK, "jre", "bin")
	if err := os.MkdirAll(jreBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	jreJava := filepath.Join(jreBinDir, "java")
	_ = os.WriteFile(jreJava, []byte("#!/bin/sh\n"), 0o755)
	symlinkPath := filepath.Join(tmp, "java-link")
	_ = os.Symlink(jreJava, symlinkPath)
	wantJREParent, _ := filepath.EvalSymlinks(jreJDK)
	if got := resolveJavaHomeWith("", "", symlinkPath, nil, nil); got != wantJREParent {
		t.Fatalf("expected parent JDK %q from jre symlink, got %q", wantJREParent, got)
	}

	// 4. Shell profile fallback
	profileFile := filepath.Join(tmp, "java.sh")
	_ = os.WriteFile(profileFile, []byte("# comment\nexport JAVA_HOME=\""+profileJDK+"\"\nexport PATH=$JAVA_HOME/bin:$PATH\n"), 0o644)
	if got := resolveJavaHomeWith("", "", "", []string{profileFile}, nil); got != profileJDK {
		t.Fatalf("expected profile JDK %q, got %q", profileJDK, got)
	}

	// 5. Glob fallback
	if got := resolveJavaHomeWith("", "", "", nil, []string{filepath.Join(tmp, "jvm", "*")}); got != globJDK {
		t.Fatalf("expected glob JDK %q, got %q", globJDK, got)
	}
}

func TestParseJavaHomeFromShellScript(t *testing.T) {
	script := `
# JAVA_HOME=/ignored/comment
export JAVA_HOME='/usr/lib/jvm/java-1.8.0' ; # trailing comment
JAVA_HOME=${JAVA_HOME:-/skip/unexpanded}
`
	if got := parseJavaHomeFromShellScript(script); got != "/usr/lib/jvm/java-1.8.0" {
		t.Fatalf("unexpected parsed JAVA_HOME: %q", got)
	}
}

func TestBuildProcessEnvDeduplicatesPathAndInjectsJavaHome(t *testing.T) {
	env := BuildProcessEnv("/usr/bin:/opt/jdk8/bin:/usr/bin", "/tmp/cred.env", "4G", "/opt/jdk8", "-XX:+UseG1GC")
	pathCount := 0
	var pathVal, jhVal string
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			pathCount++
			pathVal = strings.TrimPrefix(kv, "PATH=")
		}
		if strings.HasPrefix(kv, "JAVA_HOME=") {
			jhVal = strings.TrimPrefix(kv, "JAVA_HOME=")
		}
	}
	if pathCount != 1 {
		t.Fatalf("expected exactly 1 PATH entry, got %d (%v)", pathCount, env)
	}
	if pathVal != "/opt/jdk8/bin:/usr/bin" {
		t.Fatalf("unexpected dedup PATH: %q", pathVal)
	}
	if jhVal != "/opt/jdk8" {
		t.Fatalf("expected JAVA_HOME=/opt/jdk8, got %q", jhVal)
	}
}

func TestParseProcHidePIDFromMounts(t *testing.T) {
	withoutHide := "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
	if ok, _ := parseProcHidePIDFromMounts(withoutHide); ok {
		t.Fatalf("expected hidepid=false when option missing")
	}

	withHide := "proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=2 0 0\n"
	if ok, _ := parseProcHidePIDFromMounts(withHide); !ok {
		t.Fatalf("expected hidepid=true when hidepid=2 set")
	}
}

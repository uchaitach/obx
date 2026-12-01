package transfer

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

var defaultProfileFiles = []string{
	"/etc/profile",
	"/etc/environment",
}

var defaultJDKGlobs = []string{
	"/usr/lib/jvm/*",
	"/usr/java/*",
	"/opt/jdk*",
	"/opt/java*",
	"/usr/local/jdk*",
	"/usr/local/java*",
}

// ResolveJavaHome resolves a valid JAVA_HOME directory containing bin/java.
// When configured is non-empty, only that explicit directory is validated
// (so invalid explicit paths fail fast rather than silently falling back).
func ResolveJavaHome(configured string) string {
	profileFiles := append([]string(nil), defaultProfileFiles...)
	if extra, err := filepath.Glob("/etc/profile.d/*.sh"); err == nil {
		sort.Strings(extra)
		profileFiles = append(profileFiles, extra...)
	}
	looked, _ := exec.LookPath("java")
	return resolveJavaHomeWith(configured, os.Getenv("JAVA_HOME"), looked, profileFiles, defaultJDKGlobs)
}

func resolveJavaHomeWith(configured, envJavaHome, pathJavaBin string, profileFiles, jdkGlobs []string) string {
	cfg := strings.TrimSpace(configured)
	if cfg != "" {
		if hasValidJavaBin(cfg) {
			return filepath.Clean(cfg)
		}
		return ""
	}

	if env := strings.TrimSpace(envJavaHome); env != "" && hasValidJavaBin(env) {
		return filepath.Clean(env)
	}

	if pathJavaBin != "" {
		if jh := javaHomeFromBinPath(pathJavaBin); jh != "" {
			return jh
		}
	}

	for _, pf := range profileFiles {
		data, err := os.ReadFile(pf)
		if err != nil {
			continue
		}
		if cand := parseJavaHomeFromShellScript(string(data)); cand != "" && hasValidJavaBin(cand) {
			return filepath.Clean(cand)
		}
	}

	for _, pat := range jdkGlobs {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			if hasValidJavaBin(m) {
				return filepath.Clean(m)
			}
		}
	}
	return ""
}

func hasValidJavaBin(javaHome string) bool {
	if strings.TrimSpace(javaHome) == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(javaHome, "bin", "java"))
	return err == nil && !info.IsDir()
}

func javaHomeFromBinPath(javaBin string) string {
	if strings.TrimSpace(javaBin) == "" {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(javaBin)
	if err != nil {
		resolved = javaBin
	}
	binDir := filepath.Dir(resolved)
	if filepath.Base(binDir) != "bin" {
		return ""
	}
	home := filepath.Dir(binDir)
	if filepath.Base(home) == "jre" {
		parent := filepath.Dir(home)
		if hasValidJavaBin(parent) {
			return parent
		}
		if _, err := os.Stat(filepath.Join(parent, "bin", "javac")); err == nil {
			return parent
		}
	}
	if hasValidJavaBin(home) {
		return home
	}
	return ""
}

func parseJavaHomeFromShellScript(content string) string {
	var found string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "JAVA_HOME=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "JAVA_HOME="))
		// Strip inline trailing comment when not quoted inside
		if idx := strings.Index(val, " #"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		val = strings.TrimSuffix(val, ";")
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		val = strings.TrimSpace(val)
		if val == "" || strings.ContainsAny(val, "$%") {
			continue
		}
		found = val
	}
	return found
}

// BuildProcessEnv builds a clean deduplicated environment slice for transfer child processes.
func BuildProcessEnv(basePath, credFile, mem, javaHome, gcOpts string) []string {
	var pathParts []string
	seen := make(map[string]bool)
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		cleaned := filepath.Clean(p)
		if !seen[cleaned] {
			seen[cleaned] = true
			pathParts = append(pathParts, cleaned)
		}
	}

	if strings.TrimSpace(javaHome) != "" {
		addPath(filepath.Join(javaHome, "bin"))
	}
	for _, p := range filepath.SplitList(basePath) {
		addPath(p)
	}
	if len(pathParts) == 0 {
		addPath("/usr/local/sbin")
		addPath("/usr/local/bin")
		addPath("/usr/sbin")
		addPath("/usr/bin")
		addPath("/sbin")
		addPath("/bin")
	}

	env := []string{
		"PATH=" + strings.Join(pathParts, string(os.PathListSeparator)),
		"LANG=en_US.UTF-8",
		"OBX_MEM=" + mem,
	}
	if credFile != "" {
		env = append(env, "OBX_CRED_FILE="+credFile)
	}
	if strings.TrimSpace(javaHome) != "" {
		env = append(env, "JAVA_HOME="+filepath.Clean(javaHome))
	}
	if strings.TrimSpace(gcOpts) != "" {
		env = append(env, "JAVA_OPTS="+strings.TrimSpace(gcOpts)+" -Xmx"+mem)
	} else {
		env = append(env, "JAVA_OPTS=-Xmx"+mem)
	}
	return env
}

// CheckProcHidePID checks on Linux whether /proc is mounted with hidepid=2 or hidepid=invisible.
func CheckProcHidePID() (bool, string) {
	if runtime.GOOS != "linux" {
		return true, "non-linux"
	}
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return true, "unreadable"
	}
	return parseProcHidePIDFromMounts(string(data))
}

func parseProcHidePIDFromMounts(mounts string) (bool, string) {
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[1] == "/proc" && fields[2] == "proc" {
			for _, opt := range strings.Split(fields[3], ",") {
				low := strings.ToLower(strings.TrimSpace(opt))
				if low == "hidepid=2" || low == "hidepid=invisible" {
					return true, "hidepid=2 已开启"
				}
			}
			return false, "建议在跳板机 /etc/fstab 为 /proc 挂载 hidepid=2，以防止普通用户通过 ps 查看 _obxrunner 进程参数"
		}
	}
	return false, "建议在跳板机 /etc/fstab 为 /proc 挂载 hidepid=2，以防止普通用户通过 ps 查看 _obxrunner 进程参数"
}

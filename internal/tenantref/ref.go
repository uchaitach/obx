// Package tenantref formats and parses tenant references used at the command line.
package tenantref

import "strings"

func Format(cluster, tenant string) string {
	return tenant + "#" + cluster
}

func Legacy(cluster, tenant string) string {
	return cluster + "/" + tenant
}

// Parse splits a qualified target. A slash retains the legacy interpretation.
func Parse(target string) (cluster, tenant string, ok bool) {
	if cluster, tenant, ok = strings.Cut(target, "/"); ok {
		return cluster, tenant, cluster != "" && tenant != ""
	}
	tenant, cluster, ok = strings.Cut(target, "#")
	return cluster, tenant, ok && cluster != "" && tenant != ""
}

// Confirms compares the input to the two exact spellings of an already selected target.
func Confirms(input, cluster, tenant string) bool {
	input = strings.TrimSpace(input)
	return input == Format(cluster, tenant) || input == Legacy(cluster, tenant)
}

// ShellArg quotes a complete tenant reference for use as one argument in a shell.
func ShellArg(cluster, tenant string) string {
	return "'" + strings.ReplaceAll(Format(cluster, tenant), "'", "'\"'\"'") + "'"
}

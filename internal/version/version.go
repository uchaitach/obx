package version

import "fmt"

// Default values can be overridden at build time via -ldflags -X.
var (
	Version   = "0.10.0"
	GitCommit = "unknown"
	BuildTime = "unknown"
)

// Full returns the full human-readable version string with git commit and build timestamp.
func Full() string {
	return fmt.Sprintf("%s (commit %s, built %s)", Version, GitCommit, BuildTime)
}

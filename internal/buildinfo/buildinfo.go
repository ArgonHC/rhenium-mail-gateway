// Package buildinfo holds version information injected at build time with
// -ldflags "-X github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo.Version=v1.0.0".
package buildinfo

import "runtime"

var (
	// Version is the release version (a git tag such as v1.0.0).
	Version = "v0.1.0-dev"
	// Commit is the abbreviated git commit of the build.
	Commit = "unknown"
	// Date is the build date (RFC 3339), empty for development builds.
	Date = ""
)

// GoVersion returns the Go toolchain version the binary was built with.
func GoVersion() string { return runtime.Version() }

// UserAgent is sent with outbound HTTP requests (webhooks, release checks).
func UserAgent() string { return "Rhenium-Mail-Gateway/" + Version }

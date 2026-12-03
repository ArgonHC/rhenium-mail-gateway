//go:build !rhenium_devsqlite

package store

// Release builds use the pure-Go SQLite driver, so the binary stays static
// (CGO_ENABLED=0). It registers itself as "sqlite".
import _ "modernc.org/sqlite"

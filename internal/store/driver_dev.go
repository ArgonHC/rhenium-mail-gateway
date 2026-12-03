//go:build rhenium_devsqlite

package store

// Offline development builds use the system SQLite library through a minimal
// cgo driver with the same name and DSN syntax (see internal/store/devsqlite).
import _ "github.com/ArgonHC/rhenium-mail-gateway/internal/store/devsqlite"

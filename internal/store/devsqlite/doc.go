// Package devsqlite is a minimal database/sql driver for the system SQLite
// library, compiled only with the build tag rhenium_devsqlite (and cgo). It
// lets the test suite run against real SQLite without downloading modules;
// release builds use the pure-Go modernc.org/sqlite driver.
package devsqlite

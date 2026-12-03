// Package webui embeds the browser UI (HTML, CSS, JavaScript, fonts and
// assets) into the binary. It has no third-party code.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed index.html app.css theme.js manifest.webmanifest js assets fonts
var files embed.FS

// FS returns the UI files.
func FS() fs.FS { return files }

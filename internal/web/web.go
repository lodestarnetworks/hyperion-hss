// Package web embeds the operator console (a dependency-free single-page
// application styled after lodestarnetworks.co.uk).
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var static embed.FS

// FS returns the console's static files rooted at the web root.
func FS() fs.FS {
	sub, err := fs.Sub(static, "static")
	if err != nil {
		panic(err)
	}
	return sub
}

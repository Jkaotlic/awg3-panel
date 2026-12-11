//go:build !readonly

package web

import (
	"embed"
	"html/template"
)

//go:embed assets/peers.js assets/junktune.js assets/defaults.js assets/newiface.js assets/manage.js assets/update.js
var fullAssets embed.FS

func fullJS(name string) template.JS {
	b, err := fullAssets.ReadFile("assets/" + name)
	if err != nil {
		panic(err)
	}
	return template.JS(b)
}

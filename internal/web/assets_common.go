package web

import (
	"embed"
	"html/template"
)

//go:embed assets/index.html assets/app.css assets/core.js
var commonAssets embed.FS

func mustReadCommon(name string) string {
	b, err := commonAssets.ReadFile("assets/" + name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

var (
	appCSS = template.CSS(mustReadCommon("app.css"))
	coreJS = template.JS(mustReadCommon("core.js"))
)

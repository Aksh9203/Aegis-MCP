package web

import "embed"

// DistFS embeds the compiled React + TypeScript + Tailwind dashboard from web/dist.
//
//go:embed all:dist
var DistFS embed.FS

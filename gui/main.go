// Command gui is the Wails desktop app for netscope: one binary that embeds the frontend
// AND imports the engine directly (mono-serve). It streams each captured exchange to the UI
// in real time via runtime.EventsEmit — no separate server, no second codebase.
//
// Build:  cd gui && npm --prefix frontend install && npm --prefix frontend run build && wails build
// Dev:    cd gui && wails dev
package main

import (
	"embed"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()
	err := wails.Run(&options.App{
		Title:            "netscope",
		Width:            1280,
		Height:           820,
		MinWidth:         640,
		MinHeight:        420,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 255, G: 255, B: 255, A: 255},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind:             []any{app},
	})
	if err != nil {
		println("netscope-gui error:", err.Error())
	}
}

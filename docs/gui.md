# GUI (Wails, mono-serve)

A single desktop binary that **embeds the frontend and imports the engine directly** — one
codebase, one executable, no separate server. Lives in [`gui/`](../gui) inside the netscope
module, so it imports `internal/*` while the engine stays headless-importable for other
projects. The GUI is purely a *reader*; the core never imports it.

## Realtime

Each captured exchange is pushed to the UI the instant it's decoded:

```
capture.Run(opt, emit) ──► emit(ex) { profile.Decode; analyze.Run; runtime.EventsEmit(ctx,"exchange",ex) }
                                                                        │
   frontend: rt.EventsOn("exchange", ex => addRow(ex))  ◄──────────────┘   (a new row appears live)
```

History backfills from the JSONL (`LoadHistory`). Live capture can be stopped (`Stop` closes
the engine's `Stop` channel); `.pcap` files replay via a native file dialog (`PickPcap`).

## Bound backend methods (`gui/app.go`)

`GetSettings`, `StartLive(iface)`, `OpenPcap(path)`, `PickPcap()`, `Stop()`,
`LoadHistory(date, limit)`. Events emitted: `exchange`, `capture-started`,
`capture-stopped`, `capture-error`.

## UI

- **Flow list** (left): live-appending rows — Method · Path · Status · Size · Time. Auto-scrolls
  when pinned to the bottom; filter box narrows by path/method/status/host.
- **Detail** (right): Request / Response / Details tabs — request line + headers + decoded
  layers, response layers, and the connection + findings + decrypt-meta + packet dissection.
  Full payloads (no terminal-style truncation — the GUI is where you see everything).
- **Resizable**: a draggable splitter sets the list/detail ratio; on narrow widths the panes
  stack vertically. Fluid throughout (relative units + `clamp()`).

## Design system — Ollama-inspired monochrome

Zero chromaticity: `#fff` bg, `#000` text, `#666` muted/borders, `#f5f5f5` fills. Pill geometry
(`border-radius: 9999px`) on every button/input/tag/tab. Flat — no shadows, no depth. Rounded
geometric sans (`SF Pro Rounded` → `ui-rounded` → `Inter` → system). Documentation-first density
of whitespace. Method/status carry meaning through weight/fill, never color (4xx/5xx = filled
black pill). A minimalist line-art llama mascot (uniform stroke, solid black on white) sits in
the top bar. All in [`gui/frontend/src/style.css`](../gui/frontend/src/style.css).

## Build & run

```bash
cd gui
npm --prefix frontend install      # first time
wails dev                          # hot-reload dev window
wails build                        # → gui/build/bin/netscope-gui.app

# or without the wails CLI:
npm --prefix frontend run build && go build -o netscope-gui .
```

Config is the same `.env` as the CLI (keys, iface, port). Live capture needs sudo for libpcap;
`.pcap` replay does not.

> **Note:** `gui/frontend/dist/` is committed so `go build ./...` works out of the box; rebuild
> it with `npm run build` after editing the frontend. `node_modules/`, `gui/build/`, and the
> generated `wailsjs/` are gitignored.

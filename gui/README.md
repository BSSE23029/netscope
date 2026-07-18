# netscope GUI (Wails)

Realtime desktop app for netscope. One binary that embeds this frontend **and** imports the
engine (`../internal/*`) directly — no separate server. Design + architecture live in
[../docs/gui.md](../docs/gui.md); this file is the setup you'll want when you come back to it.

## Prerequisites

- **Go** ≥ 1.21, **Node** + **npm**
- **Wails CLI**: `go install github.com/wailsapp/wails/v2/cmd/wails@latest`
  — this drops `wails` in `$(go env GOPATH)/bin` (`~/go/bin`), which is **often not on `PATH`**.
  If `wails: command not found`, add it once:

  ```bash
  echo 'export PATH="$PATH:$(go env GOPATH)/bin"' >> ~/.zshrc && source ~/.zshrc
  ```

  (or just call it by full path: `~/go/bin/wails build`)
- macOS: WebKit is built in. `wails doctor` checks everything.

## First-time setup

```bash
cd gui
npm --prefix frontend install     # install frontend deps (once)
```

## Run

```bash
cd gui

# hot-reload dev window (rebuilds frontend on change):
wails dev

# packaged app:
wails build                       # → gui/build/bin/netscope-gui.app

# no wails CLI? build by hand:
npm --prefix frontend run build && go build -o netscope-gui .
```

**Live capture needs root** (libpcap): run the built binary with `sudo`, or `sudo wails dev`.
`.pcap` replay (the "Open .pcap" button) does **not** need root.

> npm 11 may print `allow-scripts` warnings for `esbuild`/`fsevents`. Usually harmless
> (esbuild ships its binary as a platform optional-dep). Only if the build actually fails on
> them: `npm --prefix frontend approve-scripts --all && npm --prefix frontend rebuild`.

## Config

Same `.env` as the CLI, loaded from the repo root — `NETSCOPE_SECRET_KEY`,
`NETSCOPE_PLATFORM_KEYS`, `NETSCOPE_IFACE`, `NETSCOPE_SERVER_PORT`, … (see `../.env.example`).
Without keys, the app still runs and dissects packets; encrypted bodies just won't decode.

## Structure

```
gui/
  main.go            # //go:embed frontend/dist + wails.Run
  app.go             # bound methods (StartLive/OpenPcap/PickPcap/Stop/GetSettings/LoadHistory)
  wails.json         # wails project config
  frontend/
    index.html
    src/main.ts      # realtime flow list + detail tabs + splitter
    src/style.css    # Ollama monochrome design system
    dist/            # built assets (committed so `go build ./...` works)
```

Bound methods are callable from JS as `window.go.main.App.*`; events arrive via
`window.runtime.EventsOn("exchange"|"capture-started"|"capture-stopped"|"capture-error", …)`.

## Gotchas

- **`dist/` is committed** so `go build ./...` works out of the box. After editing the frontend,
  run `npm --prefix frontend run build` (or `wails build`/`dev`) to regenerate it, then commit.
- **`gui/` binary vs dir:** don't `go build ./gui` from the repo root (output name clashes with
  the `gui` directory). Build from inside `gui/` (`go build .`) or use `wails build`.
- **Offline / restricted network:** if `go get`/`wails build` can't reach `sum.golang.org`,
  prefix with `GOSUMDB=off` (deps still download from the proxy; only the checksum DB is skipped).
- **`node_modules/`, `build/`, `wailsjs/`** are gitignored; the generated `wailsjs/` bindings are
  optional — the frontend calls the injected `window.go` / `window.runtime` globals directly.

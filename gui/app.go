package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"netscope/internal/analyze"
	"netscope/internal/capture"
	"netscope/internal/config"
	"netscope/internal/core"
	"netscope/internal/profile"
)

// App is the Wails-bound backend. Its exported methods are callable from JS as
// window.go.main.App.*, and it pushes "exchange" / "capture-*" events to the UI.
type App struct {
	ctx context.Context
	cfg config.Config

	mu      sync.Mutex
	running bool
	stop    chan struct{}
}

func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if cfg, err := config.Load(".env", "config.json"); err == nil {
		a.cfg = cfg
	}
}

func (a *App) shutdown(context.Context) { a.Stop() }

// Settings the UI reads on load.
type Settings struct {
	Iface         string `json:"iface"`
	ServerPort    int    `json:"serverPort"`
	BPF           string `json:"bpf"`
	Profile       string `json:"profile"`
	Analyzers     bool   `json:"analyzers"`
	LogDir        string `json:"logDir"`
	SchemaVersion int    `json:"schemaVersion"`
	HasKeys       bool   `json:"hasKeys"`
	Running       bool   `json:"running"`
}

func (a *App) GetSettings() Settings {
	a.mu.Lock()
	running := a.running
	a.mu.Unlock()
	return Settings{
		Iface: a.cfg.Iface, ServerPort: a.cfg.ServerPort, BPF: a.bpf(),
		Profile: a.cfg.Profile, Analyzers: a.cfg.Analyzers, LogDir: a.cfg.LogDir,
		SchemaVersion: core.SchemaVersion, HasKeys: a.cfg.HMS.SecretKey != "", Running: running,
	}
}

// StartLive begins a live capture on iface (blank = configured). Returns "" on success.
func (a *App) StartLive(iface string) string {
	if iface == "" {
		iface = a.cfg.Iface
	}
	if iface == "" {
		return "no interface configured (set NETSCOPE_IFACE in .env or pass one)"
	}
	return a.start(capture.Options{Iface: iface, BPF: a.bpf(), ServerPort: a.cfg.ServerPort})
}

// OpenPcap replays a .pcap file, streaming each exchange. Returns "" on success.
func (a *App) OpenPcap(path string) string {
	if path == "" {
		return "no file"
	}
	return a.start(capture.Options{PcapFile: path, BPF: a.bpf(), ServerPort: a.cfg.ServerPort})
}

func (a *App) start(opt capture.Options) string {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return "capture already running — stop it first"
	}
	a.running = true
	a.stop = make(chan struct{})
	stop := a.stop
	a.mu.Unlock()
	opt.Stop = stop

	prof := profile.New(a.cfg.Profile, a.cfg.HMS)
	var ans []core.Analyzer
	if a.cfg.Analyzers {
		ans = analyze.Default(analyze.Config{SecretKey: a.cfg.HMS.SecretKey})
	}

	runtime.EventsEmit(a.ctx, "capture-started", srcLabel(opt))
	go func() {
		err := capture.Run(opt, func(ex *core.Exchange) {
			prof.Decode(ex)
			analyze.Run(ans, ex)
			runtime.EventsEmit(a.ctx, "exchange", ex)
		})
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
		if err != nil {
			runtime.EventsEmit(a.ctx, "capture-error", err.Error())
		}
		runtime.EventsEmit(a.ctx, "capture-stopped", srcLabel(opt))
	}()
	return ""
}

// PickPcap opens a native file dialog and replays the chosen .pcap. Returns "" on success
// or when cancelled.
func (a *App) PickPcap() string {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Open a capture",
		Filters: []runtime.FileFilter{
			{DisplayName: "pcap", Pattern: "*.pcap;*.pcapng;*.cap"},
		},
	})
	if err != nil || path == "" {
		return ""
	}
	return a.OpenPcap(path)
}

// Stop ends a running live capture.
func (a *App) Stop() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running && a.stop != nil {
		close(a.stop)
		a.stop = nil
	}
	return ""
}

// LoadHistory returns up to `limit` most-recent exchanges from a day's JSONL
// (date = "YYYYMMDD"; blank = today). Lets the UI backfill without a live capture.
func (a *App) LoadHistory(date string, limit int) []core.Exchange {
	if date == "" {
		date = time.Now().Format("20060102")
	}
	if limit <= 0 {
		limit = 500
	}
	path := filepath.Join(a.cfg.LogDir, date+".jsonl")
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []core.Exchange
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for sc.Scan() {
		var ex core.Exchange
		if json.Unmarshal(sc.Bytes(), &ex) == nil {
			out = append(out, ex)
		}
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func (a *App) bpf() string {
	if a.cfg.BPF != "" {
		return a.cfg.BPF
	}
	return fmt.Sprintf("tcp port %d", a.cfg.ServerPort)
}

func srcLabel(opt capture.Options) string {
	if opt.PcapFile != "" {
		return "file:" + opt.PcapFile
	}
	return "iface:" + opt.Iface
}

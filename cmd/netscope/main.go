// Command netscope passively captures traffic to a backend and pretty-prints every
// exchange layer by layer: L2/L3/L4 dissection -> HTTP -> decoded payload layers ->
// security findings. Generic core; the only project-specific piece is the profile.
//
// Config comes from .env (friendly, no flags needed) with an optional config.json underlay;
// CLI flags override both. Authorized use only: your own system, your own keys. See README.
package main

import (
	"flag"
	"fmt"
	"os"

	"netscope/internal/analyze"
	"netscope/internal/capture"
	"netscope/internal/config"
	"netscope/internal/core"
	"netscope/internal/profile"
	"netscope/internal/render"
)

func main() {
	envPath := flag.String("env", ".env", "env file")
	cfgPath := flag.String("c", "config.json", "config file (optional underlay)")
	iface := flag.String("i", "", "capture interface (overrides config; e.g. lo0, en0)")
	pcapFile := flag.String("r", "", "read packets from a .pcap file instead of live capture")
	bpf := flag.String("f", "", "BPF filter (overrides config)")
	logDir := flag.String("log", "", "JSONL log directory (overrides config)")
	full := flag.Bool("full", false, "print full payloads in the terminal (no truncation)")
	flag.Parse()

	cfg, err := config.Load(*envPath, *cfgPath)
	if err != nil {
		die("config: %v", err)
	}
	// CLI flags win over .env/config.
	setIf(&cfg.Iface, *iface)
	setIf(&cfg.PcapFile, *pcapFile)
	setIf(&cfg.BPF, *bpf)
	setIf(&cfg.LogDir, *logDir)
	render.MaxBody = cfg.MaxBody // resolved from .env (NETSCOPE_FULL / NETSCOPE_MAX_JSON)
	if *full {
		render.MaxBody = 0
	}

	if cfg.Iface == "" && cfg.PcapFile == "" {
		die("no source: set NETSCOPE_IFACE/NETSCOPE_PCAP in .env, or pass -i/-r")
	}
	if cfg.BPF == "" {
		cfg.BPF = fmt.Sprintf("tcp port %d", cfg.ServerPort)
	}

	prof := profile.New(cfg.Profile, cfg.Layered)
	var ans []core.Analyzer
	if cfg.Analyzers {
		ans = analyze.Default(analyze.Config{SecretKey: cfg.Layered.SecretKey})
	}

	src := cfg.Iface
	if cfg.PcapFile != "" {
		src = cfg.PcapFile
	}
	fmt.Fprintf(os.Stderr, "netscope: source=%s bpf=%q profile=%s analyzers=%v log=%s\n",
		src, cfg.BPF, prof.Name(), cfg.Analyzers, cfg.LogDir)

	emit := func(ex *core.Exchange) {
		prof.Decode(ex)
		analyze.Run(ans, ex)
		fmt.Print(render.Terminal(ex))
		if err := render.AppendJSONL(ex, cfg.LogDir); err != nil {
			fmt.Fprintf(os.Stderr, "log error: %v\n", err)
		}
	}

	if err := capture.Run(capture.Options{
		Iface:      cfg.Iface,
		PcapFile:   cfg.PcapFile,
		BPF:        cfg.BPF,
		ServerPort: cfg.ServerPort,
	}, emit); err != nil {
		die("%v", err)
	}
}

func setIf(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "netscope: "+f+"\n", a...)
	os.Exit(1)
}

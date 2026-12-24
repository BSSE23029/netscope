// Package config loads netscope settings from a .env file (friendly, no flags needed),
// with an optional config.json underlay and NETSCOPE_* environment overrides. Precedence,
// low -> high: defaults < config.json < .env / environment < CLI flags (applied by main).
package config

import (
	"bufio"
	"encoding/json"
	"os"
	"strconv"
	"strings"

	"netscope/internal/profile"
)

type Config struct {
	Iface      string
	PcapFile   string
	BPF        string
	ServerPort int
	LogDir     string
	Profile    string
	Analyzers  bool
	MaxBody    int // terminal payload cap in bytes; 0 = unlimited (NETSCOPE_FULL / NETSCOPE_MAX_JSON)
	Layered    profile.LayeredConfig
}

// Load returns the resolved config. envPath defaults to ".env"; jsonPath to "config.json".
// Missing files are fine — they're simply skipped.
func Load(envPath, jsonPath string) (Config, error) {
	cfg := Config{ServerPort: 3030, LogDir: "logs", Profile: "passthrough", Analyzers: true, MaxBody: 2000}

	// 1) config.json underlay (optional)
	if jsonPath == "" {
		jsonPath = "config.json"
	}
	if raw, err := os.ReadFile(jsonPath); err == nil {
		var j struct {
			Iface      string                `json:"iface"`
			BPF        string                `json:"bpf"`
			ServerPort int                   `json:"serverPort"`
			LogDir     string                `json:"logDir"`
			Profile    string                `json:"profile"`
			Analyzers  *bool                 `json:"analyzers"`
			Layered    profile.LayeredConfig `json:"layered"`
		}
		if err := json.Unmarshal(raw, &j); err != nil {
			return cfg, err
		}
		setIf(&cfg.Iface, j.Iface)
		setIf(&cfg.BPF, j.BPF)
		setIf(&cfg.LogDir, j.LogDir)
		setIf(&cfg.Profile, j.Profile)
		if j.ServerPort != 0 {
			cfg.ServerPort = j.ServerPort
		}
		if j.Analyzers != nil {
			cfg.Analyzers = *j.Analyzers
		}
		if j.Layered.SecretKey != "" {
			cfg.Layered.SecretKey = j.Layered.SecretKey
		}
		if j.Layered.PlatformKeys != nil {
			cfg.Layered.PlatformKeys = j.Layered.PlatformKeys
		}
	}

	// 2) .env into the environment (does not clobber already-set vars)
	if envPath == "" {
		envPath = ".env"
	}
	loadDotenv(envPath)

	// 3) NETSCOPE_* environment overrides (highest, before CLI flags)
	setIf(&cfg.Iface, os.Getenv("NETSCOPE_IFACE"))
	setIf(&cfg.PcapFile, os.Getenv("NETSCOPE_PCAP"))
	setIf(&cfg.BPF, os.Getenv("NETSCOPE_BPF"))
	setIf(&cfg.LogDir, os.Getenv("NETSCOPE_LOG_DIR"))
	setIf(&cfg.Profile, os.Getenv("NETSCOPE_PROFILE"))
	if v := os.Getenv("NETSCOPE_SERVER_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.ServerPort = n
		}
	}
	if v := os.Getenv("NETSCOPE_ANALYZERS"); v != "" {
		cfg.Analyzers = v == "1" || strings.EqualFold(v, "true")
	}
	setIf(&cfg.Layered.SecretKey, os.Getenv("NETSCOPE_SECRET_KEY"))
	if v := os.Getenv("NETSCOPE_PLATFORM_KEYS"); v != "" {
		var m map[string]string
		if json.Unmarshal([]byte(v), &m) == nil {
			cfg.Layered.PlatformKeys = m
		}
	}
	if v := os.Getenv("NETSCOPE_MAX_JSON"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MaxBody = n
		}
	}
	if v := os.Getenv("NETSCOPE_FULL"); v == "1" || strings.EqualFold(v, "true") {
		cfg.MaxBody = 0 // full wins over any byte cap
	}
	return cfg, nil
}

func setIf(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

// loadDotenv parses a minimal KEY=VALUE .env (『#』comments, blank lines, optional quotes)
// and sets vars that aren't already present in the environment.
func loadDotenv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20) // platformKeys JSON can be long
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		if _, exists := os.LookupEnv(k); !exists {
			os.Setenv(k, v)
		}
	}
}

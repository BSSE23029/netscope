// Package render turns a decoded Exchange into the terminal stacked view and the
// per-day JSONL log line. Presentation only — no decoding logic lives here.
package render

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netscope/internal/core"
	"netscope/internal/dissect"
)

var useColor = os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"

// MaxBody caps how many bytes of a decoded payload / raw body the TERMINAL prints
// (the JSONL log is always full). 0 = unlimited. Default from NETSCOPE_MAX_JSON.
// The `-full` flag sets this to 0. Ciphertext hex stays short regardless.
var MaxBody = envInt("NETSCOPE_MAX_JSON", 2000)

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func c(code, s string) string {
	if !useColor {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

const (
	dim    = "2"
	bold   = "1"
	cyan   = "36"
	green  = "32"
	yellow = "33"
	red    = "31"
	mag    = "35"
)

// Terminal renders the full box for one exchange.
func Terminal(ex *core.Exchange) string {
	var b strings.Builder
	line := strings.Repeat("═", 78)
	b.WriteString(c(cyan, line) + "\n")
	b.WriteString(c(bold, ex.Time.Format("15:04:05.000")) + "   " + Summary(ex) + "\n\n")

	// Connection
	b.WriteString(c(mag, "Connection") + "\n")
	fmt.Fprintf(&b, "  %s:%d\n     %s\n  %s:%d\n\n",
		ex.SrcIP, ex.SrcPort, c(dim, "↓"), ex.DstIP, ex.DstPort)

	// Packet dissection (request side is the representative frame)
	if ex.ReqPacket != nil {
		section(&b, "RAW FRAME — L2/L3/L4 dissection (request)")
		writePacket(&b, ex.ReqPacket)
	}

	// HTTP request line
	section(&b, "HTTP")
	fmt.Fprintf(&b, "  %s %s %s\n", c(green, ex.Method), ex.URL, c(dim, ex.Proto))
	writeHeaders(&b, ex.ReqHeaders)

	// Request layers
	if len(ex.ReqLayers) > 0 {
		b.WriteString("\n")
		writeLayers(&b, ex.ReqLayers)
	}

	// Response
	section(&b, "Response")
	fmt.Fprintf(&b, "  %s\n", c(green, ex.Status))
	if len(ex.RespLayers) > 0 {
		writeLayers(&b, ex.RespLayers)
	}

	// Findings
	if len(ex.Findings) > 0 {
		section(&b, "Security findings")
		for _, f := range ex.Findings {
			fmt.Fprintf(&b, "  %s %s %s\n", sev(f.Severity), c(dim, "["+f.Analyzer+"]"), f.Title)
			if f.Detail != "" {
				fmt.Fprintf(&b, "      %s\n", c(dim, f.Detail))
			}
		}
	}
	b.WriteString(c(cyan, line) + "\n")
	return b.String()
}

// Summary is the one-line, browser-devtools-style digest of an exchange:
// METHOD  path  STATUS  size  time. Also handy for a future GUI flow table.
func Summary(ex *core.Exchange) string {
	method := ex.Method
	if method == "" {
		method = "?"
	}
	path := ex.URL
	if path == "" {
		path = "(unpaired response)"
	}
	status := statusColor(ex.Status)
	return fmt.Sprintf("%s %-46s %s  %8s  %7s",
		c(green, fmt.Sprintf("%-6s", method)), truncPlain(path, 46),
		status, humanSize(ex.RespSize), humanDur(ex.Duration))
}

func statusColor(s string) string {
	code := strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(code, "2"):
		return c(green, s)
	case strings.HasPrefix(code, "3"):
		return c(cyan, s)
	case strings.HasPrefix(code, "4"), strings.HasPrefix(code, "5"):
		return c(red, s)
	}
	return c(dim, s)
}

func humanSize(n int) string {
	switch {
	case n <= 0:
		return "0b"
	case n < 1024:
		return fmt.Sprintf("%db", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fkb", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1fmb", float64(n)/(1024*1024))
	}
}

func humanDur(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

func truncPlain(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func section(b *strings.Builder, title string) {
	fmt.Fprintf(b, "%s\n%s\n", c(yellow, title), c(dim, strings.Repeat("-", 62)))
}

func writePacket(b *strings.Builder, pv *core.PacketView) {
	for _, blk := range pv.Blocks {
		fmt.Fprintf(b, "  %s\n", c(bold, blk.Title))
		for _, f := range blk.Fields {
			fmt.Fprintf(b, "    %-18s %s\n", f.Name+":", f.Value)
		}
	}
	b.WriteString("\n")
	// annotated hex dump, indented
	for _, ln := range strings.Split(strings.TrimRight(dissect.HexDump(pv), "\n"), "\n") {
		b.WriteString("  " + ln + "\n")
	}
	b.WriteString("\n")
}

func writeHeaders(b *strings.Builder, h map[string][]string) {
	for k, vs := range h {
		fmt.Fprintf(b, "    %s: %s\n", c(dim, k), strings.Join(vs, ", "))
	}
}

func writeLayers(b *strings.Builder, layers []core.Layer) {
	for _, l := range layers {
		name := l.Name
		if l.Note != "" {
			name += "  " + c(dim, "("+l.Note+")")
		}
		fmt.Fprintf(b, "  %s\n", c(bold, name))
		switch l.Kind {
		case "cipher":
			b.WriteString(indent(hexPreview(l.Text, 48), "    "))
		case "json":
			b.WriteString(indent(prettyJSON(l.JSON, MaxBody), "    "))
		default:
			b.WriteString(indent(truncate(l.Text, MaxBody), "    "))
		}
		b.WriteString("\n")
	}
}

func sev(s string) string {
	switch s {
	case "high":
		return c(red, "●HIGH")
	case "med":
		return c(yellow, "●MED ")
	case "low":
		return c(yellow, "●LOW ")
	}
	return c(dim, "●INFO")
}

// hexPreview shows the first n bytes of a base64 ciphertext as a hex row (or the
// raw string if it isn't base64).
func hexPreview(b64 string, n int) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return truncate(b64, 120) + "\n"
	}
	if len(raw) > n {
		raw = raw[:n]
	}
	var sb strings.Builder
	for i, x := range raw {
		fmt.Fprintf(&sb, "%02x ", x)
		if (i+1)%16 == 0 {
			sb.WriteByte('\n')
		}
	}
	fmt.Fprintf(&sb, "%s\n", c(dim, fmt.Sprintf("… %d bytes total", len(mustDecode(b64)))))
	return sb.String()
}

func mustDecode(b64 string) []byte { r, _ := base64.StdEncoding.DecodeString(b64); return r }

func prettyJSON(v any, cap int) string {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v\n", v)
	}
	return truncate(string(out), cap) + "\n"
}

func truncate(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s // n<=0 => unlimited (the -full flag)
	}
	return s[:n] + c(dim, fmt.Sprintf("\n    … (+%d bytes — full payload in the JSONL log)", len(s)-n))
}

func indent(s, pad string) string {
	var b strings.Builder
	for _, ln := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		b.WriteString(pad + ln + "\n")
	}
	return b.String()
}

// AppendJSONL writes one exchange as a JSON object to <dir>/<YYYYMMDD>.jsonl,
// bucketed by the exchange's own date. Full (untruncated) layers/payloads.
func AppendJSONL(ex *core.Exchange, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	name := ex.Time.Format("20060102") + ".jsonl"
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	return enc.Encode(ex)
}

// Command replay is an OPTIONAL, authorized-only demonstration of the consequence of
// AES-ECB without integrity: because we hold the real keys, we can craft or mutate a
// request, re-encrypt it, and the server accepts it — no signature, no nonce, no replay
// protection. It is off unless you pass --i-own-this-dev-server, and it refuses any target
// that isn't the loopback/dev backend. Never point this at anything you don't own.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"netscope/internal/config"
	"netscope/internal/profile"
)

func main() {
	cfgPath := flag.String("c", "config.json", "config file (for the AES keys)")
	target := flag.String("url", "http://127.0.0.1:3030/api/items", "target URL (dev only)")
	method := flag.String("method", "GET", "HTTP method")
	platform := flag.String("platform", "Web_App|1.0.0", "PlatformName|PlatformVersion")
	token := flag.String("token", "", "access token (for AUTH endpoints)")
	body := flag.String("body", "{}", "JSON payload to encrypt")
	sets := multiFlag{}
	flag.Var(&sets, "set", "override a payload field: key=value (repeatable)")
	own := flag.Bool("i-own-this-dev-server", false, "REQUIRED acknowledgement of authorized use")
	flag.Parse()

	if !*own {
		die("refusing to run without --i-own-this-dev-server (authorized use only)")
	}
	u, err := url.Parse(*target)
	if err != nil {
		die("bad url: %v", err)
	}
	if !isDevHost(u.Hostname()) {
		die("refusing non-dev target %q — this tool only targets loopback/dev backends", u.Hostname())
	}

	cfg, err := config.Load(".env", *cfgPath)
	if err != nil {
		die("config: %v", err)
	}
	keys := cfg.Layered
	if keys.SecretKey == "" {
		die("no secret key in .env/config — cannot encrypt")
	}
	p := profile.NewLayered(keys)

	// Build payload and apply --set mutations (the "tamper" step).
	payload := map[string]any{}
	if err := json.Unmarshal([]byte(*body), &payload); err != nil {
		die("bad -body json: %v", err)
	}
	for _, kv := range sets {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			die("bad -set %q (want key=value)", kv)
		}
		payload[k] = coerce(v)
	}
	pn, pv, _ := strings.Cut(*platform, "|")
	cipher, err := p.BuildEncryptedRequest(pn, pv, *token, payload)
	if err != nil {
		die("encrypt: %v", err)
	}

	fmt.Printf("→ %s %s\n  payload (tampered): %s\n  platform: %s  auth: %v\n\n",
		*method, *target, mustJSON(payload), *platform, *token != "")

	req := buildReq(*method, *target, cipher, *token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		die("send: %v", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	fmt.Printf("← %s  (%d bytes)\n", resp.Status, len(rb))

	// Decrypt the response so the demo shows the server truly processed the tampered request.
	if data := extractData(rb); data != "" {
		if dec, err := decryptResp(p, pn, pv, *token, keys, data); err == nil {
			fmt.Printf("  server accepted it — decrypted response:\n%s\n", indent(dec))
			return
		}
	}
	fmt.Printf("  raw response: %s\n", truncate(string(rb), 400))
}

func buildReq(method, target, cipher, token string) *http.Request {
	var req *http.Request
	if method == "GET" || method == "DELETE" {
		req, _ = http.NewRequest(method, target, nil)
		req.Header.Set("encryptedrequest", cipher)
	} else {
		payload, _ := json.Marshal(map[string]string{"encryptedRequest": cipher})
		req, _ = http.NewRequest(method, target, strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("accesstoken", token)
	}
	return req
}

// decryptResp reuses the profile to peel the response envelope's encrypted data.
func decryptResp(p *profile.Layered, pn, pv, token string, cfg profile.LayeredConfig, data string) (string, error) {
	// Reuse the profile's composite logic by round-tripping through a fake exchange is
	// overkill; the response uses the same composite (accessToken + platformKey).
	composite := token + cfg.PlatformKeys[pn+"|"+pv]
	dec, err := profile.DecryptForReplay(data, composite)
	if err != nil {
		return "", err
	}
	var v any
	_ = json.Unmarshal(dec, &v)
	return mustJSONIndent(v), nil
}

func isDevHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

func extractData(b []byte) string {
	var m struct {
		Data string `json:"data"`
	}
	_ = json.Unmarshal(b, &m)
	return m.Data
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error {
	*m = append(*m, s)
	return nil
}

func coerce(s string) any {
	var v any
	if json.Unmarshal([]byte(s), &v) == nil {
		return v // numbers, bools, null, quoted strings, arrays
	}
	return s // bare string
}

func mustJSON(v any) string       { b, _ := json.Marshal(v); return string(b) }
func mustJSONIndent(v any) string { b, _ := json.MarshalIndent(v, "  ", "  "); return string(b) }
func indent(s string) string      { return "    " + strings.ReplaceAll(s, "\n", "\n    ") }
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
func die(f string, a ...any) { fmt.Fprintf(os.Stderr, "replay: "+f+"\n", a...); os.Exit(1) }

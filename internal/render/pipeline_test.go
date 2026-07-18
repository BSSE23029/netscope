package render_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netscope/internal/analyze"
	"netscope/internal/core"
	"netscope/internal/profile"
	"netscope/internal/render"
)

// Full-pipeline check with NO pcap: take the real HMS golden vector, run it through
// profile.Decode -> analyze.Run -> render.Terminal, and assert the stacked output
// carries the peeled layers, the decrypted fields, and the ECB weakness finding.
// Skips when the (gitignored) fixture is absent.
func TestFullPipeline(t *testing.T) {
	path := filepath.Join("..", "profile", "testdata", "golden.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no fixture (%v)", err)
	}
	var fx struct {
		SecretKey    string            `json:"secretKey"`
		PlatformKeys map[string]string `json:"platformKeys"`
		Vectors      []struct {
			ReqHeaders map[string]string `json:"reqHeaders"`
			RespBody   string            `json:"respBody"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	v := fx.Vectors[0]

	h := http.Header{}
	for k, val := range v.ReqHeaders {
		h.Set(k, val)
	}
	ex := &core.Exchange{
		Time: time.Now(), Method: "GET", URL: "/api/guest/hotels", Proto: "HTTP/1.1",
		Status: "200 OK", ReqHeaders: h, RespBody: []byte(v.RespBody),
	}

	prof := profile.NewHMS(profile.HMSConfig{SecretKey: fx.SecretKey, PlatformKeys: fx.PlatformKeys})
	prof.Decode(ex)
	analyze.Run(analyze.Default(analyze.Config{SecretKey: fx.SecretKey}), ex)

	// Turn off ANSI so assertions match plain text.
	os.Setenv("NO_COLOR", "1")
	out := render.Terminal(ex)

	for _, want := range []string{
		"AES Layer 1 — SECRET_KEY envelope",
		"request payload",
		"actionPerformerURDD",       // decrypted request field
		"AES — response data",       // response cipher layer
		"response payload",          // decrypted response
		"AES-ECB in use",            // ecb analyzer fired
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("pipeline output missing %q\n----\n%s", want, out)
		}
	}
	if len(ex.Findings) == 0 {
		t.Fatal("expected analyzer findings")
	}
	if testing.Verbose() {
		t.Logf("\n%s", out)
	}
}

package profile

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"netscope/internal/core"
)

// Golden test against a recorded request/response
// (docs/response-localization/localhost.har), decrypted here with the real keys.
// The fixture carries the SECRET_KEY, so testdata/golden.json is gitignored and the
// test skips when it is absent. Regenerate it with the node snippet in README.
type fixture struct {
	SecretKey    string            `json:"secretKey"`
	PlatformKeys map[string]string `json:"platformKeys"`
	Vectors      []struct {
		Name                 string            `json:"name"`
		ReqHeaders           map[string]string `json:"reqHeaders"`
		ReqBody              string            `json:"reqBody"`
		RespBody             string            `json:"respBody"`
		ExpectRequestInner   any               `json:"expectRequestInner"`
		ExpectResponseHasKey string            `json:"expectResponseHasKey"`
	} `json:"vectors"`
}

func lastJSONLayer(ls []core.Layer) (core.Layer, bool) {
	for i := len(ls) - 1; i >= 0; i-- {
		if ls[i].Kind == "json" {
			return ls[i], true
		}
	}
	return core.Layer{}, false
}

func TestLayeredGolden(t *testing.T) {
	path := filepath.Join("testdata", "golden.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no fixture at %s (run the README generator): %v", path, err)
	}
	var fx fixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	p := NewLayered(LayeredConfig{SecretKey: fx.SecretKey, PlatformKeys: fx.PlatformKeys})

	for _, v := range fx.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			h := http.Header{}
			for k, val := range v.ReqHeaders {
				h.Set(k, val)
			}
			ex := &core.Exchange{ReqHeaders: h, ReqBody: []byte(v.ReqBody), RespBody: []byte(v.RespBody)}
			p.Decode(ex)

			// Request inner payload must match the real decrypted body.
			if v.ExpectRequestInner != nil {
				l, ok := lastJSONLayer(ex.ReqLayers)
				if !ok {
					t.Fatalf("no decoded request JSON layer; got %d layers", len(ex.ReqLayers))
				}
				if !jsonEqual(l.JSON, v.ExpectRequestInner) {
					t.Fatalf("request payload mismatch:\n got: %s\nwant: %s", mustJSON(l.JSON), mustJSON(v.ExpectRequestInner))
				}
			}
			// Response payload must decrypt and contain the expected top-level key.
			if v.ExpectResponseHasKey != "" {
				l, ok := lastJSONLayer(ex.RespLayers)
				if !ok {
					t.Fatalf("no decoded response JSON layer; got %d layers", len(ex.RespLayers))
				}
				m, ok := l.JSON.(map[string]any)
				if !ok || func() bool { _, has := m[v.ExpectResponseHasKey]; return !has }() {
					t.Fatalf("response payload missing key %q; got keys %v", v.ExpectResponseHasKey, keysOf(l.JSON))
				}
			}
		})
	}
}

// TestECBRepeatedBlocks is a self-contained unit check for the ECB-weakness detector:
// two identical 16-byte plaintext blocks under ECB produce a repeated ciphertext block.
func TestECBRepeatedBlocks(t *testing.T) {
	// 32 identical plaintext bytes -> after our decrypt path we only inspect ciphertext,
	// so build ciphertext by encrypting; but the detector runs on base64 ciphertext.
	// Craft base64 of two identical 16-byte blocks:
	block := make([]byte, 16)
	for i := range block {
		block[i] = 0xAB
	}
	dup := append(append([]byte{}, block...), block...)
	b64 := base64.StdEncoding.EncodeToString(dup)
	total, repeated := ecbRepeatedBlocks(b64)
	if total != 2 || repeated != 1 {
		t.Fatalf("want total=2 repeated=1, got total=%d repeated=%d", total, repeated)
	}
}

// TestBuildRoundTrip: encrypt a payload with BuildEncryptedRequest, then Decode it back,
// proving the encrypt/decrypt sides agree (the basis of cmd/replay).
func TestBuildRoundTrip(t *testing.T) {
	p := NewLayered(LayeredConfig{SecretKey: "devsecret", PlatformKeys: map[string]string{"Web_App|1.0.0": "demo-key"}})
	payload := map[string]any{"actionPerformerURDD": float64(5671), "userId": float64(317), "tampered": true}
	cipher, err := p.BuildEncryptedRequest("Web_App", "1.0.0", "", payload)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("encryptedrequest", cipher)
	ex := &core.Exchange{ReqHeaders: h}
	p.Decode(ex)
	l, ok := lastJSONLayer(ex.ReqLayers)
	if !ok || !jsonEqual(l.JSON, payload) {
		t.Fatalf("round-trip mismatch: got %v", l.JSON)
	}
}

// TestThreeModes pins the three backend encryption configs, each detected purely from the
// wire (netscope never sees the API config):
//
//	PUBLIC           encryption:false          -> no ciphertext, plain JSON
//	PUBLIC_ENCRYPTED platformEncryption:true    -> composite = platformKey
//	AUTH             +accessToken:true          -> composite = accessToken + platformKey
func TestThreeModes(t *testing.T) {
	p := NewLayered(LayeredConfig{SecretKey: "devsecret", PlatformKeys: map[string]string{"Web_App|1.0.0": "demo-key"}})
	payload := map[string]any{"actionPerformerURDD": float64(5671)}

	t.Run("PUBLIC plain", func(t *testing.T) {
		ex := &core.Exchange{ReqHeaders: http.Header{}, ReqBody: []byte(`{"hello":"world"}`)}
		p.Decode(ex)
		l, ok := lastJSONLayer(ex.ReqLayers)
		if !ok || !jsonEqual(l.JSON, map[string]any{"hello": "world"}) {
			t.Fatalf("plain body not passed through: %+v", ex.ReqLayers)
		}
		if ex.Meta["composite"] != "" {
			t.Fatalf("plain request should not derive a composite key")
		}
	})

	t.Run("PUBLIC_ENCRYPTED platformKey-only", func(t *testing.T) {
		cipher, _ := p.BuildEncryptedRequest("Web_App", "1.0.0", "", payload)
		ex := &core.Exchange{ReqHeaders: hdr("encryptedrequest", cipher)}
		p.Decode(ex)
		if !strings.Contains(ex.Meta["composite"], "public") {
			t.Fatalf("want public composite, got %q", ex.Meta["composite"])
		}
		if l, _ := lastJSONLayer(ex.ReqLayers); !jsonEqual(l.JSON, payload) {
			t.Fatalf("public-encrypted payload wrong")
		}
	})

	t.Run("AUTH accessToken+platformKey", func(t *testing.T) {
		token := "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySWQiOjMxN30.sig"
		cipher, _ := p.BuildEncryptedRequest("Web_App", "1.0.0", token, payload)
		ex := &core.Exchange{ReqHeaders: hdr("encryptedrequest", cipher)}
		p.Decode(ex)
		if !strings.Contains(ex.Meta["composite"], "AUTH") {
			t.Fatalf("want AUTH composite, got %q", ex.Meta["composite"])
		}
		if ex.Meta["accessToken"] != token {
			t.Fatalf("access token not surfaced for analyzers: %q", ex.Meta["accessToken"])
		}
		if l, _ := lastJSONLayer(ex.ReqLayers); !jsonEqual(l.JSON, payload) {
			t.Fatalf("AUTH payload wrong")
		}
	})
}

// TestPublicEndpointWithStrayToken reproduces the live bug: a PUBLIC_ENCRYPTED endpoint
// whose request carries an `accesstoken` header (the frontend sends it everywhere), but
// whose payloads are encrypted with the platform key ONLY. netscope must not force AUTH —
// it must fall back to the platform key and still decrypt, while still surfacing the token
// for the jwt analyzer.
func TestPublicEndpointWithStrayToken(t *testing.T) {
	p := NewLayered(LayeredConfig{SecretKey: "devsecret", PlatformKeys: map[string]string{"Web_App|1.0.0": "demo-key"}})

	reqPayload := map[string]any{"q": "sort"}
	rb, _ := json.Marshal(reqPayload)
	reqData, _ := encryptECB(rb, "demo-key") // public: platformKey only
	env, _ := json.Marshal(map[string]any{
		"reqData":           reqData,
		"encryptionDetails": map[string]any{"PlatformName": "Web_App", "PlatformVersion": "1.0.0"},
	})
	cipher, _ := encryptECB(env, "devsecret")

	respPayload := map[string]any{"return": []any{float64(1), float64(2)}}
	rpb, _ := json.Marshal(respPayload)
	respData, _ := encryptECB(rpb, "demo-key") // response also platformKey only
	respEnv, _ := json.Marshal(map[string]any{"success": true, "data": respData})

	h := hdr("encryptedrequest", cipher)
	h.Set("accesstoken", "stray.jwt.token") // stray token, not used for encryption here
	ex := &core.Exchange{ReqHeaders: h, RespBody: respEnv}
	p.Decode(ex)

	if !strings.Contains(ex.Meta["composite"], "public") {
		t.Fatalf("should fall back to platformKey; composite=%q", ex.Meta["composite"])
	}
	if l, ok := lastJSONLayer(ex.RespLayers); !ok {
		t.Fatalf("response did not decrypt (the live bug)")
	} else if m, _ := l.JSON.(map[string]any); m["return"] == nil {
		t.Fatalf("response payload wrong: %v", l.JSON)
	}
	if ex.Meta["accessToken"] != "stray.jwt.token" {
		t.Fatalf("token should still surface for the jwt analyzer, got %q", ex.Meta["accessToken"])
	}
}

func hdr(k, v string) http.Header {
	h := http.Header{}
	h.Set(k, v)
	return h
}

func jsonEqual(a, b any) bool {
	// Normalize through JSON so numeric/type quirks line up.
	na, nb := mustJSON(a), mustJSON(b)
	var va, vb any
	_ = json.Unmarshal([]byte(na), &va)
	_ = json.Unmarshal([]byte(nb), &vb)
	return reflect.DeepEqual(va, vb)
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func keysOf(v any) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

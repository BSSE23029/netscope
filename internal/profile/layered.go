package profile

import (
	"encoding/json"
	"fmt"
	"strings"

	"netscope/internal/core"
)

// LayeredConfig carries the static keys for the layered AES profile. No DB, no guessing.
type LayeredConfig struct {
	SecretKey    string            `json:"secretKey"`
	PlatformKeys map[string]string `json:"platformKeys"` // "PlatformName|PlatformVersion" -> key
}

// Layered decodes a two-layer AES-ECB onion.
//
//	request  : encryptedRequest = AES(SECRET_KEY, { reqData, encryptionDetails })
//	           reqData          = AES(composite, <real request JSON>)   (may be absent)
//	response : envelope.data    = AES(composite, <real response JSON>)  (single layer)
//	composite = accessToken(if present) + platformKey
type Layered struct{ cfg LayeredConfig }

func NewLayered(cfg LayeredConfig) *Layered { return &Layered{cfg: cfg} }

func (Layered) Name() string { return "layered" }

type layeredEnvelope struct {
	ReqData           string `json:"reqData"`
	EncryptionDetails struct {
		AccessToken     string `json:"accessToken"`
		PlatformName    string `json:"PlatformName"`
		PlatformVersion string `json:"PlatformVersion"`
	} `json:"encryptionDetails"`
}

func (h *Layered) Decode(ex *core.Exchange) {
	cipher := ciphertextFromRequest(ex.ReqHeaders, ex.ReqBody)
	if cipher == "" {
		// Unencrypted (PUBLIC_PLATFORM) endpoint — show bodies as-is.
		(Passthrough{}).Decode(ex)
		return
	}

	// ── Request Layer 1: SECRET_KEY envelope ──
	env := core.Layer{Name: "AES Layer 1 — SECRET_KEY envelope", Kind: "cipher", Text: cipher, Note: "decrypt(SECRET_KEY)"}
	plain1, err := decryptECB(cipher, h.cfg.SecretKey)
	if err != nil {
		env.Note = "decrypt failed: " + err.Error()
		ex.ReqLayers = []core.Layer{env}
		return
	}
	var e layeredEnvelope
	if err := json.Unmarshal(plain1, &e); err != nil {
		env.Note = "envelope parse failed: " + err.Error()
		ex.ReqLayers = []core.Layer{env}
		return
	}
	var envView any
	_ = json.Unmarshal(plain1, &envView)
	ex.ReqLayers = append(ex.ReqLayers, env,
		core.Layer{Name: "↳ envelope (SECRET_KEY plaintext)", Kind: "json", Raw: plain1, JSON: envView})

	// ── Resolve candidate composites ──
	// The mode is NOT knowable from the wire alone: the frontend may send an `accesstoken`
	// header even on public endpoints, while the backend only folds the token into the key
	// when the endpoint's config says accessToken:true (which netscope can't see). So we try
	// both composites and keep whichever actually decrypts to valid JSON.
	det := e.EncryptionDetails
	token := ex.ReqHeaders.Get("accesstoken") // backend prefers the header, then the envelope
	if token == "" {
		token = det.AccessToken
	}
	pkName := det.PlatformName + "|" + det.PlatformVersion
	platformKey, known := h.cfg.PlatformKeys[pkName]
	cands := candidateKeys(token, platformKey, det.PlatformName, known)

	ex.SetMeta("platform", pkName)
	if token != "" {
		ex.SetMeta("accessToken", token) // surfaced for the jwt analyzer regardless of crypto use
	}

	// ── Request Layer 2 ──
	var chosen *candidate
	if e.ReqData != "" {
		l2 := core.Layer{Name: "AES Layer 2 — composite", Kind: "cipher", Text: e.ReqData}
		if inner, c := tryCandidates(e.ReqData, cands); c != nil {
			chosen = c
			l2.Note = "decrypt(" + c.label + ")"
			var v any
			_ = json.Unmarshal(inner, &v)
			ex.ReqLayers = append(ex.ReqLayers, l2,
				core.Layer{Name: "↳ request payload", Kind: "json", Raw: inner, JSON: v})
		} else {
			l2.Note = "decrypt failed with all candidates (" + candLabels(cands) + ")"
			ex.ReqLayers = append(ex.ReqLayers, l2)
		}
	}
	if chosen != nil {
		ex.SetMeta("composite", chosen.label)
	}

	// ── Response: same server-side composite, inside a plaintext envelope ──
	h.decodeResponse(ex, cands, chosen)
}

type candidate struct{ label, key string }

// candidateKeys lists composites to try, most-specific first. "token present" does NOT prove
// AUTH (frontends send it on public endpoints too), so both are offered when a token exists.
func candidateKeys(token, platformKey, pname string, known bool) []candidate {
	warn := ""
	if !known {
		warn = "  ⚠ platform key not in config"
	}
	var cs []candidate
	if token != "" {
		cs = append(cs, candidate{fmt.Sprintf("accessToken + platformKey(%s)  [AUTH]%s", pname, warn), token + platformKey})
	}
	pub := fmt.Sprintf("platformKey(%s)  [public]%s", pname, warn)
	if token != "" {
		pub = fmt.Sprintf("platformKey(%s)  [public — token present but unused for encryption]%s", pname, warn)
	}
	return append(cs, candidate{pub, platformKey})
}

// tryCandidates returns the first composite whose decryption yields valid JSON. A wrong key
// almost always fails PKCS7; the json.Valid guard rejects the rare padding-passes-but-garbage.
func tryCandidates(cipher string, cands []candidate) ([]byte, *candidate) {
	for i := range cands {
		if dec, err := decryptECB(cipher, cands[i].key); err == nil && json.Valid(dec) {
			return dec, &cands[i]
		}
	}
	return nil, nil
}

func candLabels(cands []candidate) string {
	l := make([]string, len(cands))
	for i, c := range cands {
		l[i] = c.label
	}
	return strings.Join(l, " | ")
}

// BuildEncryptedRequest constructs a layered `encryptedRequest` ciphertext from a plaintext
// payload and the configured keys — the inverse of Decode. Used by cmd/replay to re-wrap a
// (possibly mutated) request with the real keys. accessToken may be "" for public endpoints.
func (h *Layered) BuildEncryptedRequest(platformName, platformVersion, accessToken string, payload any) (string, error) {
	inner, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	composite := accessToken + h.cfg.PlatformKeys[platformName+"|"+platformVersion]
	reqData, err := encryptECB(inner, composite)
	if err != nil {
		return "", err
	}
	det := map[string]any{"PlatformName": platformName, "PlatformVersion": platformVersion}
	if accessToken != "" {
		det["accessToken"] = accessToken
	}
	envelope, err := json.Marshal(map[string]any{"reqData": reqData, "encryptionDetails": det})
	if err != nil {
		return "", err
	}
	return encryptECB(envelope, h.cfg.SecretKey)
}

func (h *Layered) decodeResponse(ex *core.Exchange, cands []candidate, chosen *candidate) {
	if len(ex.RespBody) == 0 {
		return
	}
	var envView any
	if err := json.Unmarshal(ex.RespBody, &envView); err != nil {
		ex.RespLayers = []core.Layer{{Name: "Response body", Kind: "raw", Raw: ex.RespBody, Text: string(ex.RespBody)}}
		return
	}
	ex.RespLayers = append(ex.RespLayers,
		core.Layer{Name: "Response envelope (plaintext)", Kind: "json", Raw: ex.RespBody, JSON: envView})

	// data is either an encrypted string, or already-plain JSON (unencrypted endpoints).
	m, _ := envView.(map[string]any)
	data, _ := m["data"].(string)
	if data == "" {
		return
	}
	// Prefer the composite that decrypted the request, then fall back to the others.
	order := cands
	if chosen != nil {
		order = append([]candidate{*chosen}, cands...)
	}
	l := core.Layer{Name: "AES — response data (composite)", Kind: "cipher", Text: data}
	inner, c := tryCandidates(data, order)
	if c == nil {
		l.Note = "decrypt failed with all candidates (" + candLabels(cands) + ")"
		ex.RespLayers = append(ex.RespLayers, l)
		return
	}
	l.Note = "decrypt(" + c.label + ")"
	if chosen == nil {
		ex.SetMeta("composite", c.label) // GET with null reqData: response settled the mode
	}
	var v any
	_ = json.Unmarshal(inner, &v)
	ex.RespLayers = append(ex.RespLayers, l,
		core.Layer{Name: "↳ response payload", Kind: "json", Raw: inner, JSON: v})
}

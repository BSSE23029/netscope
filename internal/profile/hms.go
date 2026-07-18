package profile

import (
	"encoding/json"
	"fmt"

	"netscope/internal/core"
)

// HMSConfig carries the static keys copied from the HMS env. No DB, no guessing.
type HMSConfig struct {
	SecretKey    string            `json:"secretKey"`
	PlatformKeys map[string]string `json:"platformKeys"` // "PlatformName|PlatformVersion" -> key
}

// HMS decodes the HMS two-layer AES-ECB onion.
//
//	request  : encryptedRequest = AES(SECRET_KEY, { reqData, encryptionDetails })
//	           reqData          = AES(composite, <real request JSON>)   (may be absent)
//	response : envelope.data    = AES(composite, <real response JSON>)  (single layer)
//	composite = accessToken(if present) + platformKey
type HMS struct{ cfg HMSConfig }

func NewHMS(cfg HMSConfig) *HMS { return &HMS{cfg: cfg} }

func (HMS) Name() string { return "hms" }

type hmsEnvelope struct {
	ReqData           string `json:"reqData"`
	EncryptionDetails struct {
		AccessToken     string `json:"accessToken"`
		PlatformName    string `json:"PlatformName"`
		PlatformVersion string `json:"PlatformVersion"`
	} `json:"encryptionDetails"`
}

func (h *HMS) Decode(ex *core.Exchange) {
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
	var e hmsEnvelope
	if err := json.Unmarshal(plain1, &e); err != nil {
		env.Note = "envelope parse failed: " + err.Error()
		ex.ReqLayers = []core.Layer{env}
		return
	}
	var envView any
	_ = json.Unmarshal(plain1, &envView)
	ex.ReqLayers = append(ex.ReqLayers, env,
		core.Layer{Name: "↳ envelope (SECRET_KEY plaintext)", Kind: "json", Raw: plain1, JSON: envView})

	// ── Resolve composite key deterministically ──
	det := e.EncryptionDetails
	accessToken := det.AccessToken
	if accessToken == "" {
		accessToken = ex.ReqHeaders.Get("accesstoken")
	}
	pkName := det.PlatformName + "|" + det.PlatformVersion
	platformKey, known := h.cfg.PlatformKeys[pkName]
	composite := accessToken + platformKey
	desc := fmt.Sprintf("platformKey(%s)", det.PlatformName)
	if accessToken != "" {
		desc = "accessToken + " + desc + "  [AUTH]"
	} else {
		desc += "  [public]"
	}
	if !known {
		desc += "  ⚠ platform key not in config"
	}
	ex.SetMeta("composite", desc)
	ex.SetMeta("platform", pkName)
	if accessToken != "" {
		ex.SetMeta("accessToken", accessToken)
	}

	// ── Request Layer 2: composite payload ──
	if e.ReqData != "" {
		l2 := core.Layer{Name: "AES Layer 2 — composite", Kind: "cipher", Text: e.ReqData, Note: "decrypt(" + desc + ")"}
		inner, err := decryptECB(e.ReqData, composite)
		if err != nil {
			l2.Note += "  → failed: " + err.Error()
			ex.ReqLayers = append(ex.ReqLayers, l2)
		} else {
			var v any
			_ = json.Unmarshal(inner, &v)
			ex.ReqLayers = append(ex.ReqLayers, l2,
				core.Layer{Name: "↳ request payload", Kind: "json", Raw: inner, JSON: v})
		}
	}

	// ── Response: single composite layer inside a plaintext envelope ──
	h.decodeResponse(ex, composite, desc)
}

// BuildEncryptedRequest constructs an HMS `encryptedRequest` ciphertext from a plaintext
// payload and the configured keys — the inverse of Decode. Used by cmd/replay to re-wrap a
// (possibly mutated) request with the real keys. accessToken may be "" for public endpoints.
func (h *HMS) BuildEncryptedRequest(platformName, platformVersion, accessToken string, payload any) (string, error) {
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

func (h *HMS) decodeResponse(ex *core.Exchange, composite, desc string) {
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

	// data may be an encrypted string, or already-plain (unencrypted endpoints).
	m, _ := envView.(map[string]any)
	data, _ := m["data"].(string)
	if data == "" {
		return
	}
	l := core.Layer{Name: "AES — response data (composite)", Kind: "cipher", Text: data, Note: "decrypt(" + desc + ")"}
	inner, err := decryptECB(data, composite)
	if err != nil {
		l.Note += "  → failed: " + err.Error()
		ex.RespLayers = append(ex.RespLayers, l)
		return
	}
	var v any
	_ = json.Unmarshal(inner, &v)
	ex.RespLayers = append(ex.RespLayers, l,
		core.Layer{Name: "↳ response payload", Kind: "json", Raw: inner, JSON: v})
}

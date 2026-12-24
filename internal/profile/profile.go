// Package profile turns an HTTP body into named display layers. The Profile
// interface (in core) is the single project-specific seam of netscope: to point
// the tool at a different backend, add one file here and select it in config.
package profile

import (
	"encoding/json"
	"net/http"

	"netscope/internal/core"
)

// Passthrough is the generic default: it shows the body as one layer, parsed as
// JSON when possible, otherwise raw. Any project works with this out of the box.
type Passthrough struct{}

func (Passthrough) Name() string { return "passthrough" }

func (Passthrough) Decode(ex *core.Exchange) {
	ex.ReqLayers = []core.Layer{bodyLayer("Request body", ex.ReqBody)}
	if len(ex.RespBody) > 0 {
		ex.RespLayers = []core.Layer{bodyLayer("Response body", ex.RespBody)}
	}
}

func bodyLayer(name string, body []byte) core.Layer {
	var v any
	if len(body) > 0 && json.Unmarshal(body, &v) == nil {
		return core.Layer{Name: name, Kind: "json", Raw: body, JSON: v}
	}
	return core.Layer{Name: name, Kind: "raw", Raw: body, Text: string(body)}
}

// New returns a profile by name. Unknown names fall back to Passthrough.
func New(name string, keys LayeredConfig) core.Profile {
	switch name {
	case "layered":
		return NewLayered(keys)
	default:
		return Passthrough{}
	}
}

// ciphertextFromRequest pulls the layered envelope ciphertext from either the
// `encryptedrequest` header (GET) or the JSON body `{"encryptedRequest": "..."}`.
func ciphertextFromRequest(h http.Header, body []byte) string {
	if v := h.Get("encryptedrequest"); v != "" {
		return v
	}
	if len(body) > 0 {
		var m struct {
			EncryptedRequest string `json:"encryptedRequest"`
		}
		if json.Unmarshal(body, &m) == nil {
			return m.EncryptedRequest
		}
	}
	return ""
}

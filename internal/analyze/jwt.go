package analyze

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"netscope/internal/core"
)

// JWT decodes the layered AES access token, prints its claims, and — because we hold the
// SECRET_KEY — verifies the HS256 signature and flags tampering/expiry. The backend
// signs with jsonwebtoken using SECRET_KEY as the raw HMAC key (not the AES-padded key).
type JWT struct{ secret string }

func (JWT) Name() string { return "jwt" }

func (j JWT) Inspect(ex *core.Exchange) []core.Finding {
	tok := findToken(ex)
	if tok == "" {
		return nil
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return []core.Finding{{Analyzer: "jwt", Severity: "info", Title: "non-JWT access token", Detail: "token is not a 3-part JWT"}}
	}
	var claims map[string]any
	if payload, err := b64url(parts[1]); err == nil {
		_ = json.Unmarshal(payload, &claims)
	}

	var out []core.Finding
	detail := claimSummary(claims)
	out = append(out, core.Finding{Analyzer: "jwt", Severity: "info", Title: "access token decoded", Detail: detail})

	// signature verification (we have the secret)
	if j.secret != "" {
		mac := hmac.New(sha256.New, []byte(j.secret))
		mac.Write([]byte(parts[0] + "." + parts[1]))
		want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if hmac.Equal([]byte(want), []byte(parts[2])) {
			out = append(out, core.Finding{Analyzer: "jwt", Severity: "info", Title: "signature valid (HS256)", Detail: "verified with SECRET_KEY"})
		} else {
			out = append(out, core.Finding{Analyzer: "jwt", Severity: "high", Title: "signature INVALID — token tampered or wrong secret", Detail: "recomputed HS256 does not match"})
		}
	}
	// expiry
	if exp, ok := claims["exp"].(float64); ok {
		when := time.Unix(int64(exp), 0)
		if when.Before(ex.Time) {
			out = append(out, core.Finding{Analyzer: "jwt", Severity: "med", Title: "token expired", Detail: fmt.Sprintf("exp %s, request %s", when.Format(time.RFC3339), ex.Time.Format(time.RFC3339))})
		}
	}
	return out
}

func claimSummary(c map[string]any) string {
	var parts []string
	for _, k := range []string{"userId", "deviceId", "OTP", "exp"} {
		if v, ok := c[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	if p, ok := c["providedPermissions"].([]any); ok {
		parts = append(parts, fmt.Sprintf("providedPermissions=%d", len(p)))
	}
	return strings.Join(parts, "  ")
}

// findToken looks for the access token in profile handoff, request/response headers,
// or a decoded body field (login responses carry access_token).
func findToken(ex *core.Exchange) string {
	if ex.Meta != nil && ex.Meta["accessToken"] != "" {
		return ex.Meta["accessToken"]
	}
	if ex.ReqHeaders != nil {
		if v := ex.ReqHeaders.Get("accesstoken"); v != "" {
			return v
		}
	}
	if ex.RespHeaders != nil {
		if v := ex.RespHeaders.Get("x-new-accesstoken"); v != "" {
			return v
		}
	}
	var found string
	for _, l := range jsonLayers(ex) {
		walkJSON(l.JSON, "", func(_, key string, val any) {
			if found != "" {
				return
			}
			if key == "access_token" || key == "accessToken" {
				if s, ok := val.(string); ok {
					found = s
				}
			}
		})
	}
	return found
}

func b64url(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

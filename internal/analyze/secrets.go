package analyze

import (
	"fmt"
	"strings"

	"netscope/internal/core"
)

// Secrets flags sensitive fields that surface in decrypted bodies — what a wire
// attacker holding the platform key would harvest. The HMS LoginWithPassword flow
// sends the password in plaintext (behind AES only), so this fires there.
type Secrets struct{}

func (Secrets) Name() string { return "secrets" }

// sensitiveKeys are matched case-insensitively as substrings of the JSON key.
var sensitiveKeys = []string{"password", "otp", "access_token", "refresh_token", "accesstoken", "token", "secret", "cvv", "card", "pin"}

func (Secrets) Inspect(ex *core.Exchange) []core.Finding {
	hits := map[string]string{} // path -> redacted value
	for _, l := range jsonLayers(ex) {
		walkJSON(l.JSON, "", func(path, key string, val any) {
			lk := strings.ToLower(key)
			for _, s := range sensitiveKeys {
				if strings.Contains(lk, s) {
					if sv, ok := val.(string); ok && sv != "" {
						hits[path] = redact(sv)
					}
					break
				}
			}
		})
	}
	if len(hits) == 0 {
		return nil
	}
	var lines []string
	sev := "med"
	for p, v := range hits {
		lines = append(lines, fmt.Sprintf("%s = %s", p, v))
		if strings.Contains(strings.ToLower(p), "password") {
			sev = "high"
		}
	}
	return []core.Finding{{
		Analyzer: "secrets", Severity: sev,
		Title:  fmt.Sprintf("%d sensitive field(s) in plaintext payload", len(hits)),
		Detail: strings.Join(lines, "  |  ") + "  — recoverable by anyone with the platform key.",
	}}
}

func redact(s string) string {
	if len(s) <= 6 {
		return strings.Repeat("*", len(s))
	}
	return s[:3] + strings.Repeat("*", len(s)-6) + s[len(s)-3:]
}

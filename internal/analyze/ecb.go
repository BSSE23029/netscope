package analyze

import (
	"encoding/base64"
	"fmt"

	"netscope/internal/core"
)

// ECB is the teaching centerpiece: AES-ECB encrypts each 16-byte block independently,
// with no IV and no MAC. So identical plaintext blocks yield identical ciphertext blocks
// (the "ECB penguin" leak), and every message is malleable and replayable. This analyzer
// flags the mode and any repeated ciphertext blocks it can see.
type ECB struct{}

func (ECB) Name() string { return "ecb" }

func (ECB) Inspect(ex *core.Exchange) []core.Finding {
	cl := cipherLayers(ex)
	if len(cl) == 0 {
		return nil
	}
	out := []core.Finding{{
		Analyzer: "ecb", Severity: "med",
		Title:  "AES-ECB in use — no IV, no integrity",
		Detail: "ECB is deterministic and unauthenticated: payloads are malleable and replayable (no nonce/MAC).",
	}}
	for _, l := range cl {
		total, repeated := repeatedBlocks(l.Text)
		if repeated > 0 {
			out = append(out, core.Finding{
				Analyzer: "ecb", Severity: "high",
				Title:  "ECB block leak: repeated ciphertext blocks",
				Detail: fmt.Sprintf("%s: %d/%d 16-byte blocks are duplicates — identical plaintext is visible in the ciphertext.", l.Name, repeated, total),
			})
		}
	}
	return out
}

func repeatedBlocks(b64 string) (total, repeated int) {
	ct, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(ct)%16 != 0 {
		return 0, 0
	}
	seen := map[string]int{}
	for i := 0; i+16 <= len(ct); i += 16 {
		seen[string(ct[i:i+16])]++
		total++
	}
	for _, c := range seen {
		if c > 1 {
			repeated += c - 1
		}
	}
	return total, repeated
}

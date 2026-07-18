// Package analyze runs passive security analyzers over a decoded Exchange.
// Every analyzer is independent and read-only; adding or removing one never
// touches the capture/dissect/render core. Authorized use only — see README.
package analyze

import "netscope/internal/core"

// Config carries what analyzers need (e.g. the SECRET_KEY to verify JWT signatures).
type Config struct {
	SecretKey string
}

// Default returns the standard analyzer set. Session is stateful (correlates across
// exchanges) so it is constructed once and reused for the whole capture.
func Default(cfg Config) []core.Analyzer {
	return []core.Analyzer{
		&JWT{secret: cfg.SecretKey},
		ECB{},
		Secrets{},
		newSession(),
	}
}

// Run applies every analyzer to the exchange and collects findings onto it.
func Run(ans []core.Analyzer, ex *core.Exchange) {
	for _, a := range ans {
		ex.Findings = append(ex.Findings, a.Inspect(ex)...)
	}
}

// walkJSON visits every (key, value) pair in a decoded JSON tree, calling fn with a
// dotted path. Used by the secrets/jwt scanners.
func walkJSON(v any, path string, fn func(path, key string, val any)) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			p := k
			if path != "" {
				p = path + "." + k
			}
			fn(p, k, child)
			walkJSON(child, p, fn)
		}
	case []any:
		for i, child := range t {
			walkJSON(child, path+"["+itoa(i)+"]", fn)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// jsonLayers returns the decoded (Kind=="json") layers of an exchange, both directions.
func jsonLayers(ex *core.Exchange) []core.Layer {
	var out []core.Layer
	for _, l := range append(append([]core.Layer{}, ex.ReqLayers...), ex.RespLayers...) {
		if l.Kind == "json" {
			out = append(out, l)
		}
	}
	return out
}

// cipherLayers returns the ciphertext (Kind=="cipher") layers, both directions.
func cipherLayers(ex *core.Exchange) []core.Layer {
	var out []core.Layer
	for _, l := range append(append([]core.Layer{}, ex.ReqLayers...), ex.RespLayers...) {
		if l.Kind == "cipher" {
			out = append(out, l)
		}
	}
	return out
}

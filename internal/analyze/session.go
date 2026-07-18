package analyze

import (
	"fmt"

	"netscope/internal/core"
)

// Session is stateful: it correlates exchanges by actor (decoded userId, else the
// access token) into a running per-actor timeline across the whole capture.
type Session struct {
	seen map[string]int
}

func newSession() *Session { return &Session{seen: map[string]int{}} }

func (Session) Name() string { return "session" }

func (s *Session) Inspect(ex *core.Exchange) []core.Finding {
	actor := actorID(ex)
	if actor == "" {
		return nil
	}
	s.seen[actor]++
	return []core.Finding{{
		Analyzer: "session", Severity: "info",
		Title:  fmt.Sprintf("actor %s — request #%d this capture", actor, s.seen[actor]),
		Detail: ex.Method + " " + ex.URL,
	}}
}

// actorID picks the most stable identity available: userId from a decoded body,
// then actionPerformerURDD, then a short prefix of the access token.
func actorID(ex *core.Exchange) string {
	var id string
	for _, l := range jsonLayers(ex) {
		walkJSON(l.JSON, "", func(_, key string, val any) {
			if id != "" {
				return
			}
			if key == "userId" || key == "actionPerformerURDD" {
				id = fmt.Sprintf("%s=%v", key, val)
			}
		})
	}
	if id != "" {
		return id
	}
	if ex.Meta != nil {
		if t := ex.Meta["accessToken"]; len(t) > 12 {
			return "token:" + t[:12] + "…"
		}
	}
	return ""
}

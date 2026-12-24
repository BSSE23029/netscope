// Package core holds the shared types every other package depends on.
// Keeping them here (and nothing else) avoids import cycles between
// capture -> dissect -> profile -> analyze -> render.
package core

import (
	"net/http"
	"time"
)

// Layer is one peeled layer of a payload, in display order (outermost first).
// Kind drives how render prints it: "cipher" -> hex, "json" -> pretty JSON, "raw" -> text.
type Layer struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Raw  []byte `json:"-"`              // ciphertext or plaintext bytes
	Text string `json:"text,omitempty"` // raw as string when useful (base64 cipher / plain text)
	JSON any    `json:"json,omitempty"` // parsed value when Kind=="json"
	Note string `json:"note,omitempty"` // annotation, e.g. "composite = platformKey (public)"
}

// Field is one named value inside a dissected protocol header.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HeaderBlock is one protocol header (Ethernet / IPv4 / TCP / TLS record) with its
// byte length inside the frame, so the hex dumper knows where each block ends.
type HeaderBlock struct {
	Title  string  `json:"title"`
	Len    int     `json:"len"` // bytes this block occupies in the frame
	Fields []Field `json:"fields"`
}

// PacketView is the L2/L3/L4 dissection of a single representative frame.
type PacketView struct {
	Raw           []byte        `json:"-"`
	Blocks        []HeaderBlock `json:"blocks"`
	PayloadOffset int           `json:"payloadOffset"` // where L7 payload starts in Raw
	PayloadNote   string        `json:"payloadNote,omitempty"`
}

// Finding is one security observation from an Analyzer.
type Finding struct {
	Analyzer string `json:"analyzer"`
	Severity string `json:"severity"` // info | low | med | high
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// SchemaVersion is the JSONL record schema version. Bump it on any
// breaking change to the Exchange JSON shape so consumers (GUIs) can adapt.
const SchemaVersion = 1

// Exchange is one request/response pair as it flows through the pipeline. Its JSON tags
// ARE the JSONL contract that downstream readers (a GUI/TUI) depend on — see README.
type Exchange struct {
	V       int       `json:"v"`  // schema version (SchemaVersion)
	ID      string    `json:"id"` // stable per-exchange key for a flow table
	Time    time.Time `json:"time"`
	SrcIP   string    `json:"srcIP"`
	DstIP   string    `json:"dstIP"`
	SrcPort int       `json:"srcPort"`
	DstPort int       `json:"dstPort"`

	ReqPacket  *PacketView `json:"reqPacket,omitempty"`
	RespPacket *PacketView `json:"respPacket,omitempty"`

	Method      string        `json:"method"`
	Host        string        `json:"host"` // from the request Host header (empty for unpaired responses)
	URL         string        `json:"url"`  // request-URI (path + query)
	Proto       string        `json:"proto"`
	Status      string        `json:"status"`
	ReqSize     int           `json:"reqSize"`    // request body bytes
	RespSize    int           `json:"respSize"`   // response body bytes
	Duration    time.Duration `json:"durationNs"` // request-parsed -> response-parsed
	ReqHeaders  http.Header   `json:"reqHeaders,omitempty"`
	RespHeaders http.Header   `json:"respHeaders,omitempty"`
	ReqBody     []byte        `json:"-"`
	RespBody    []byte        `json:"-"`

	ReqLayers  []Layer   `json:"reqLayers,omitempty"`
	RespLayers []Layer   `json:"respLayers,omitempty"`
	Findings   []Finding `json:"findings,omitempty"`

	// Meta is a small profile -> analyzer handoff (e.g. accessToken, composite-key
	// description, platform). Set by the Profile, read by Analyzers/render.
	Meta map[string]string `json:"meta,omitempty"`
}

// SetMeta stores a profile/analyzer scratch value, lazily allocating the map.
func (e *Exchange) SetMeta(k, v string) {
	if e.Meta == nil {
		e.Meta = map[string]string{}
	}
	e.Meta[k] = v
}

// Profile decodes an Exchange's payloads into display Layers. It is the ONE
// project-specific seam: layered AES implements the two-layer AES onion; Passthrough is
// the generic default. A profile fills ex.ReqLayers and ex.RespLayers.
type Profile interface {
	Name() string
	Decode(ex *Exchange)
}

// Analyzer inspects a decoded Exchange and returns security findings. Passive.
type Analyzer interface {
	Name() string
	Inspect(ex *Exchange) []Finding
}

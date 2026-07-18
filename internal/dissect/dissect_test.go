package dissect

import (
	"strings"
	"testing"

	"netscope/internal/core"
)

// Hand-built Ethernet + IPv4 + TCP frame carrying "GET / HTTP/1.1" — verifies field
// extraction, header lengths, payload offset, and the hex-dump boundary markers.
func sampleFrame() []byte {
	eth := []byte{
		0x00, 0x0c, 0x29, 0x3e, 0xb4, 0x1a, // dst mac
		0x00, 0x50, 0x56, 0xc0, 0x00, 0x08, // src mac
		0x08, 0x00, // ethertype IPv4
	}
	ip := []byte{
		0x45, 0x00, 0x00, 0x00, // v4/ihl=5, dscp, total len (patched below)
		0xa1, 0xb2, 0x40, 0x00, // id, flags=DF, frag=0
		0x40, 0x06, 0x00, 0x00, // ttl=64, proto=6 TCP, checksum (0 for test)
		192, 168, 1, 5, // src
		192, 168, 1, 10, // dst
	}
	tcp := []byte{
		0x01, 0xbb, 0x1f, 0x90, // src port 443, dst port 8080
		0x00, 0x00, 0x00, 0x01, // seq
		0x00, 0x00, 0x00, 0x01, // ack
		0x50, 0x18, 0xfa, 0xf0, // data offset=5 words(20B), flags=PSH|ACK, window
		0xb3, 0x22, 0x00, 0x00, // checksum, urgent
	}
	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	frame := append(append(append(eth, ip...), tcp...), payload...)
	return frame
}

func TestParseEthernetIPTCP(t *testing.T) {
	pv := Parse(sampleFrame(), LinkEthernet)
	if len(pv.Blocks) < 3 {
		t.Fatalf("want >=3 blocks (Eth/IP/TCP), got %d", len(pv.Blocks))
	}
	if pv.Blocks[0].Title != "Ethernet II" || pv.Blocks[0].Len != 14 {
		t.Fatalf("bad ethernet block: %+v", pv.Blocks[0])
	}
	if !strings.HasPrefix(pv.Blocks[1].Title, "IPv4") || pv.Blocks[1].Len != 20 {
		t.Fatalf("bad ipv4 block: %+v", pv.Blocks[1])
	}
	if !strings.HasPrefix(pv.Blocks[2].Title, "TCP") || pv.Blocks[2].Len != 20 {
		t.Fatalf("bad tcp block: %+v", pv.Blocks[2])
	}
	if pv.PayloadOffset != 14+20+20 {
		t.Fatalf("payload offset = %d, want 54", pv.PayloadOffset)
	}
	if !strings.Contains(pv.PayloadNote, "HTTP") {
		t.Fatalf("payload note = %q, want HTTP", pv.PayloadNote)
	}
	// field spot-checks
	if !hasField(pv.Blocks[1].Fields, "Source", "192.168.1.5") {
		t.Fatalf("ipv4 source not parsed: %+v", pv.Blocks[1].Fields)
	}
	if !hasField(pv.Blocks[2].Fields, "Dest port", "8080") {
		t.Fatalf("tcp dst port not parsed: %+v", pv.Blocks[2].Fields)
	}
	if !hasFieldContains(pv.Blocks[2].Fields, "Flags", "PSH") {
		t.Fatalf("tcp flags not parsed: %+v", pv.Blocks[2].Fields)
	}
	// hex dump must carry boundary markers and the ASCII of the request line
	dump := HexDump(pv)
	for _, want := range []string{"Ethernet II", "IPv4", "TCP", "GET / HTTP"} {
		if !strings.Contains(dump, want) {
			t.Fatalf("hex dump missing %q\n%s", want, dump)
		}
	}
}

func TestParseLoopback(t *testing.T) {
	// macOS lo0: 4-byte host-endian AF_INET (2) then IPv4.
	ip := []byte{
		0x45, 0x00, 0x00, 0x00, 0xa1, 0xb2, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
		127, 0, 0, 1, 127, 0, 0, 1,
	}
	frame := append([]byte{0x02, 0x00, 0x00, 0x00}, ip...)
	pv := Parse(frame, LinkLoopback)
	if pv.Blocks[0].Title != "BSD Loopback" || pv.Blocks[0].Len != 4 {
		t.Fatalf("bad loopback block: %+v", pv.Blocks[0])
	}
	if !strings.HasPrefix(pv.Blocks[1].Title, "IPv4") {
		t.Fatalf("ipv4 not parsed after loopback header: %+v", pv.Blocks)
	}
}

func hasField(fs []core.Field, name, val string) bool {
	for _, f := range fs {
		if f.Name == name && f.Value == val {
			return true
		}
	}
	return false
}
func hasFieldContains(fs []core.Field, name, sub string) bool {
	for _, f := range fs {
		if f.Name == name && strings.Contains(f.Value, sub) {
			return true
		}
	}
	return false
}

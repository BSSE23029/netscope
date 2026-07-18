// Package dissect hand-parses the L2/L3/L4 headers of a captured frame into
// core.PacketView, and renders the annotated offset/hex/ASCII dump. Hand-parsing
// (rather than leaning on gopacket) is deliberate: this is the learning centerpiece,
// it stays pure-stdlib so it unit-tests without libpcap, and every field is explained.
package dissect

import (
	"fmt"
	"strings"

	"netscope/internal/core"
)

// LinkType abstracts pcap's DLT so this package never imports gopacket/pcap.
type LinkType int

const (
	LinkEthernet LinkType = iota // DLT_EN10MB — real NICs (en0)
	LinkLoopback                 // DLT_NULL   — macOS lo0: 4-byte host-endian AF family, no MAC
	LinkRawIP                    // DLT_RAW    — IP directly
)

// Parse dissects one frame. It never fails hard: whatever it can't decode it leaves
// as payload, so a malformed/truncated capture still renders something useful.
func Parse(raw []byte, lt LinkType) *core.PacketView {
	pv := &core.PacketView{Raw: raw}
	off := 0

	switch lt {
	case LinkEthernet:
		if len(raw) >= 14 {
			et := uint16(raw[12])<<8 | uint16(raw[13])
			pv.Blocks = append(pv.Blocks, core.HeaderBlock{Title: "Ethernet II", Len: 14, Fields: []core.Field{
				{Name: "Dst MAC", Value: mac(raw[0:6])},
				{Name: "Src MAC", Value: mac(raw[6:12])},
				{Name: "EtherType", Value: fmt.Sprintf("0x%04x (%s)", et, etherName(et))},
			}})
			off = 14
			if et != 0x0800 { // not IPv4 — stop structured parse
				pv.PayloadOffset = off
				pv.PayloadNote = "non-IPv4 payload"
				return pv
			}
		}
	case LinkLoopback:
		if len(raw) >= 4 {
			fam := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24 // host-endian
			pv.Blocks = append(pv.Blocks, core.HeaderBlock{Title: "BSD Loopback", Len: 4, Fields: []core.Field{
				{Name: "Address family", Value: fmt.Sprintf("%d (%s)", fam, afName(fam))},
			}})
			off = 4
		}
	case LinkRawIP:
		// off stays 0
	}

	off = parseIPv4(raw, off, pv)
	return pv
}

func parseIPv4(raw []byte, off int, pv *core.PacketView) int {
	if len(raw) < off+20 || raw[off]>>4 != 4 {
		pv.PayloadOffset = off
		return off
	}
	ihl := int(raw[off]&0x0f) * 4
	totalLen := int(raw[off+2])<<8 | int(raw[off+3])
	flags := raw[off+6] >> 5
	frag := (int(raw[off+6]&0x1f) << 8) | int(raw[off+7])
	proto := raw[off+9]
	csum := uint16(raw[off+10])<<8 | uint16(raw[off+11])
	pv.Blocks = append(pv.Blocks, core.HeaderBlock{Title: fmt.Sprintf("IPv4 (%dB)", ihl), Len: ihl, Fields: []core.Field{
		{Name: "Version/IHL", Value: fmt.Sprintf("4 / %d words (%dB)", ihl/4, ihl)},
		{Name: "DSCP/ECN", Value: fmt.Sprintf("0x%02x", raw[off+1])},
		{Name: "Total length", Value: fmt.Sprintf("%d", totalLen)},
		{Name: "Identification", Value: fmt.Sprintf("0x%04x", uint16(raw[off+4])<<8|uint16(raw[off+5]))},
		{Name: "Flags", Value: fmt.Sprintf("%s (0x%x)", ipFlags(flags), flags)},
		{Name: "Fragment offset", Value: fmt.Sprintf("%d", frag)},
		{Name: "TTL", Value: fmt.Sprintf("%d", raw[off+8])},
		{Name: "Protocol", Value: fmt.Sprintf("%d (%s)", proto, protoName(proto))},
		{Name: "Header checksum", Value: fmt.Sprintf("0x%04x (%s)", csum, ipv4ChecksumStatus(raw[off:off+ihl], csum))},
		{Name: "Source", Value: ipv4(raw[off+12 : off+16])},
		{Name: "Destination", Value: ipv4(raw[off+16 : off+20])},
	}})
	next := off + ihl
	if proto == 6 { // TCP
		return parseTCP(raw, next, pv)
	}
	pv.PayloadOffset = next
	pv.PayloadNote = protoName(proto) + " payload"
	return next
}

func parseTCP(raw []byte, off int, pv *core.PacketView) int {
	if len(raw) < off+20 {
		pv.PayloadOffset = off
		return off
	}
	dataOff := int(raw[off+12]>>4) * 4
	flags := raw[off+13]
	pv.Blocks = append(pv.Blocks, core.HeaderBlock{Title: fmt.Sprintf("TCP (%dB)", dataOff), Len: dataOff, Fields: []core.Field{
		{Name: "Source port", Value: fmt.Sprintf("%d", u16(raw, off))},
		{Name: "Dest port", Value: fmt.Sprintf("%d", u16(raw, off+2))},
		{Name: "Sequence", Value: fmt.Sprintf("%d", u32(raw, off+4))},
		{Name: "Acknowledgment", Value: fmt.Sprintf("%d", u32(raw, off+8))},
		{Name: "Data offset", Value: fmt.Sprintf("%d words (%dB)", dataOff/4, dataOff)},
		{Name: "Flags", Value: fmt.Sprintf("%s (0x%03x)", tcpFlags(flags), flags)},
		{Name: "Window", Value: fmt.Sprintf("%d", u16(raw, off+14))},
		{Name: "Checksum", Value: fmt.Sprintf("0x%04x", u16(raw, off+16))},
		{Name: "Urgent pointer", Value: fmt.Sprintf("%d", u16(raw, off+18))},
	}})
	payload := off + dataOff
	pv.PayloadOffset = payload
	classifyPayload(raw, payload, pv)
	return payload
}

// classifyPayload peeks at L7: HTTP text, a TLS record (dissected + flagged, never
// decrypted), or unknown bytes.
func classifyPayload(raw []byte, off int, pv *core.PacketView) {
	if off >= len(raw) {
		pv.PayloadNote = "(no payload — control segment)"
		return
	}
	p := raw[off:]
	if len(p) >= 5 && p[0] == 0x16 && p[1] == 0x03 { // TLS handshake record
		pv.Blocks = append(pv.Blocks, tlsRecordBlock(p))
		pv.PayloadNote = "TLS record — encrypted (no keylog: dissected, not decrypted)"
		return
	}
	if len(p) >= 3 && (p[0] == 0x17 || p[0] == 0x15) && p[1] == 0x03 {
		pv.Blocks = append(pv.Blocks, tlsRecordBlock(p))
		pv.PayloadNote = "TLS record — encrypted application data"
		return
	}
	if isHTTP(p) {
		pv.PayloadNote = "HTTP (plaintext)"
		return
	}
	pv.PayloadNote = "application data"
}

func tlsRecordBlock(p []byte) core.HeaderBlock {
	ctype := map[byte]string{20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}[p[0]]
	f := []core.Field{
		{Name: "Content type", Value: fmt.Sprintf("%d (%s)", p[0], ctype)},
		{Name: "Version", Value: fmt.Sprintf("0x%02x%02x (%s)", p[1], p[2], tlsVer(p[1], p[2]))},
		{Name: "Length", Value: fmt.Sprintf("%d", int(p[3])<<8|int(p[4]))},
	}
	if p[0] == 22 && len(p) >= 6 {
		f = append(f, core.Field{Name: "Handshake type", Value: fmt.Sprintf("%d (%s)", p[5], handshakeName(p[5]))})
	}
	return core.HeaderBlock{Title: "TLS Record", Len: 5, Fields: f}
}

// HexDump renders the classic offset | hex | ASCII table with boundary markers
// (<- Ethernet, <- IPv4, <- TCP, <- payload) computed from the parsed block lengths.
func HexDump(pv *core.PacketView) string {
	// boundary offset -> label for the block that STARTS there
	marks := map[int]string{}
	pos := 0
	for _, b := range pv.Blocks {
		marks[pos] = b.Title
		pos += b.Len
	}
	if pv.PayloadOffset > 0 {
		marks[pv.PayloadOffset] = "payload — " + pv.PayloadNote
	}

	var sb strings.Builder
	raw := pv.Raw
	for row := 0; row < len(raw); row += 16 {
		end := min(row+16, len(raw))
		var hex, asc strings.Builder
		var labels []string
		for i := row; i < row+16; i++ {
			if i < end {
				fmt.Fprintf(&hex, "%02x ", raw[i])
				asc.WriteByte(printable(raw[i]))
			} else {
				hex.WriteString("   ")
				asc.WriteByte(' ')
			}
			if i == row+7 {
				hex.WriteByte(' ')
			}
			if m, ok := marks[i]; ok {
				labels = append(labels, m)
			}
		}
		fmt.Fprintf(&sb, "%04x  %s |%s|", row, hex.String(), asc.String())
		if len(labels) > 0 {
			fmt.Fprintf(&sb, "  <- %s", strings.Join(labels, ", "))
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

package dissect

import (
	"fmt"
	"strings"
)

func u16(b []byte, o int) uint16 { return uint16(b[o])<<8 | uint16(b[o+1]) }
func u32(b []byte, o int) uint32 {
	return uint32(b[o])<<24 | uint32(b[o+1])<<16 | uint32(b[o+2])<<8 | uint32(b[o+3])
}

func mac(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}
func ipv4(b []byte) string { return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3]) }

func etherName(et uint16) string {
	switch et {
	case 0x0800:
		return "IPv4"
	case 0x0806:
		return "ARP"
	case 0x86dd:
		return "IPv6"
	case 0x8100:
		return "VLAN"
	}
	return "?"
}

func afName(f uint32) string {
	switch f {
	case 2:
		return "AF_INET"
	case 30:
		return "AF_INET6"
	}
	return "?"
}

func protoName(p byte) string {
	switch p {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	}
	return "?"
}

func ipFlags(f byte) string {
	var s []string
	if f&0x2 != 0 {
		s = append(s, "DF")
	}
	if f&0x1 != 0 {
		s = append(s, "MF")
	}
	if len(s) == 0 {
		return "-"
	}
	return strings.Join(s, "|")
}

// tcpFlags renders the 9-bit flag field low->high in the conventional order.
func tcpFlags(f byte) string {
	names := []struct {
		bit  byte
		name string
	}{
		{0x80, "CWR"}, {0x40, "ECE"}, {0x20, "URG"}, {0x10, "ACK"},
		{0x08, "PSH"}, {0x04, "RST"}, {0x02, "SYN"}, {0x01, "FIN"},
	}
	var s []string
	for _, n := range names {
		if f&n.bit != 0 {
			s = append(s, n.name)
		}
	}
	if len(s) == 0 {
		return "-"
	}
	return strings.Join(s, "|")
}

func tlsVer(hi, lo byte) string {
	switch {
	case hi == 3 && lo == 1:
		return "TLS 1.0"
	case hi == 3 && lo == 2:
		return "TLS 1.1"
	case hi == 3 && lo == 3:
		return "TLS 1.2"
	case hi == 3 && lo == 4:
		return "TLS 1.3"
	}
	return "?"
}

func handshakeName(t byte) string {
	switch t {
	case 1:
		return "ClientHello"
	case 2:
		return "ServerHello"
	case 11:
		return "Certificate"
	case 16:
		return "ClientKeyExchange"
	}
	return "?"
}

// ipv4ChecksumStatus verifies the (easy, no-pseudo-header) IPv4 header checksum and
// reports ok/bad — a small correctness signal for the reader. TCP's checksum needs a
// pseudo-header, so we only display it, not verify. // ponytail: verify IPv4 only.
func ipv4ChecksumStatus(hdr []byte, stored uint16) string {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 { // skip the checksum field itself
			continue
		}
		sum += uint32(hdr[i])<<8 | uint32(hdr[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if uint16(^sum) == stored {
		return "valid"
	}
	return "check"
}

func isHTTP(p []byte) bool {
	for _, m := range []string{"GET ", "POST", "PUT ", "DELE", "HEAD", "OPTI", "PATC", "HTTP"} {
		if len(p) >= len(m) && strings.HasPrefix(string(p[:len(m)]), m) {
			return true
		}
	}
	return false
}

func printable(b byte) byte {
	if b >= 0x20 && b < 0x7f {
		return b
	}
	return '.'
}

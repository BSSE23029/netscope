package capture_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"netscope/internal/capture"
	"netscope/internal/core"
	"netscope/internal/profile"
)

const (
	cliPort = 50000
	srvPort = 8080
)

// End-to-end over a crafted pcap: build a real TCP stream (Ethernet/IPv4/TCP) carrying
// the golden layered AES request + response, write it to a .pcap, then run the offline capture
// path and assert it reassembles the HTTP, dissects L2/L3/L4, and (via the layered AES profile)
// decrypts the payloads. No root, no live server — exercises the whole pipeline.
func TestOfflineCaptureE2E(t *testing.T) {
	fxPath := filepath.Join("..", "profile", "testdata", "golden.json")
	raw, err := os.ReadFile(fxPath)
	if err != nil {
		t.Skipf("no fixture (%v)", err)
	}
	var fx struct {
		SecretKey    string            `json:"secretKey"`
		PlatformKeys map[string]string `json:"platformKeys"`
		Vectors      []struct {
			ReqHeaders map[string]string `json:"reqHeaders"`
			RespBody   string            `json:"respBody"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	v := fx.Vectors[0]

	// Build the raw HTTP request/response bytes.
	var reqHead strings.Builder
	reqHead.WriteString("GET /api/items?language_code=en HTTP/1.1\r\nHost: 127.0.0.1\r\n")
	for k, val := range v.ReqHeaders {
		reqHead.WriteString(k + ": " + val + "\r\n")
	}
	reqHead.WriteString("\r\n")
	respBytes := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
		itoa(len(v.RespBody)) + "\r\n\r\n" + v.RespBody

	pcapPath := filepath.Join(t.TempDir(), "sample.pcap")
	writePcap(t, pcapPath, []byte(reqHead.String()), []byte(respBytes))

	// Run the offline capture.
	var mu sync.Mutex
	var got []*core.Exchange
	err = capture.Run(capture.Options{PcapFile: pcapPath, ServerPort: srvPort, BPF: ""},
		func(ex *core.Exchange) { mu.Lock(); got = append(got, ex); mu.Unlock() })
	if err != nil {
		t.Fatalf("capture.Run: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 exchange, got %d", len(got))
	}
	ex := got[0]

	// HTTP reassembled
	if ex.Method != "GET" || !strings.Contains(ex.URL, "/api/items") {
		t.Fatalf("bad request line: %s %s", ex.Method, ex.URL)
	}
	if !strings.Contains(ex.Status, "200") || len(ex.RespBody) != len(v.RespBody) {
		t.Fatalf("bad response: status=%q bodyLen=%d want=%d", ex.Status, len(ex.RespBody), len(v.RespBody))
	}
	// L2/L3/L4 dissection attached
	if ex.ReqPacket == nil || len(ex.ReqPacket.Blocks) < 3 {
		t.Fatalf("request packet not dissected: %+v", ex.ReqPacket)
	}
	titles := blockTitles(ex.ReqPacket)
	if !strings.HasPrefix(titles[1], "IPv4") || !strings.HasPrefix(titles[2], "TCP") {
		t.Fatalf("unexpected dissection blocks: %v", titles)
	}
	if ex.SrcPort != cliPort || ex.DstPort != srvPort {
		t.Fatalf("connection ports wrong: %d -> %d", ex.SrcPort, ex.DstPort)
	}

	// layered AES decode over the reassembled bytes
	profile.NewLayered(profile.LayeredConfig{SecretKey: fx.SecretKey, PlatformKeys: fx.PlatformKeys}).Decode(ex)
	if !hasJSONLayerWithKey(ex.RespLayers, "return") {
		t.Fatalf("response did not decrypt to a {return:...} payload; layers=%d", len(ex.RespLayers))
	}
}

func blockTitles(pv *core.PacketView) []string {
	var t []string
	for _, b := range pv.Blocks {
		t = append(t, b.Title)
	}
	return t
}

func hasJSONLayerWithKey(ls []core.Layer, key string) bool {
	for _, l := range ls {
		if l.Kind == "json" {
			if m, ok := l.JSON.(map[string]any); ok {
				if _, has := m[key]; has {
					return true
				}
			}
		}
	}
	return false
}

// writePcap serializes a realistic TCP exchange — 3-way handshake, then the request,
// then the segmented response — into an Ethernet .pcap. The handshake matters: without
// a SYN, tcpassembly has no sequence baseline and delivery of the first data segment is
// unreliable (real traffic always has one).
func writePcap(t *testing.T, path string, req, resp []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	cliMAC, srvMAC := []byte{2, 0, 0, 0, 0, 1}, []byte{2, 0, 0, 0, 0, 2}
	ip4 := []byte{127, 0, 0, 1}

	emit := func(fromCli bool, seq, ack uint32, syn, ackf, psh bool, payload []byte) {
		eth := &layers.Ethernet{EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: ip4, DstIP: ip4}
		tcp := &layers.TCP{SYN: syn, ACK: ackf, PSH: psh, Window: 65535, Seq: seq, Ack: ack}
		if fromCli {
			eth.SrcMAC, eth.DstMAC = cliMAC, srvMAC
			tcp.SrcPort, tcp.DstPort = cliPort, srvPort
		} else {
			eth.SrcMAC, eth.DstMAC = srvMAC, cliMAC
			tcp.SrcPort, tcp.DstPort = srvPort, cliPort
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Fatal(err)
		}
	}

	// 3-way handshake (ISN client=1000, server=9000)
	emit(true, 1000, 0, true, false, false, nil)
	emit(false, 9000, 1001, true, true, false, nil)
	emit(true, 1001, 9001, false, true, false, nil)
	// request, then response segmented at 1400B
	reqAck := uint32(1001 + len(req))
	emit(true, 1001, 9001, false, true, true, req)
	for off := 0; off < len(resp); off += 1400 {
		end := off + 1400
		if end > len(resp) {
			end = len(resp)
		}
		emit(false, 9001+uint32(off), reqAck, false, true, true, resp[off:end])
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

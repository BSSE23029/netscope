// Package capture is the generic wire layer: it opens a libpcap live handle, runs
// gopacket TCP reassembly, parses HTTP request/response from each half-stream, pairs
// them into a core.Exchange, and attaches the L2/L3/L4 dissection of a representative
// frame. It knows nothing about layered AES — the decode/analyze/render steps are the caller's.
package capture

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/tcpassembly"
	"github.com/gopacket/gopacket/tcpassembly/tcpreader"

	"netscope/internal/core"
	"netscope/internal/dissect"
)

var debugOn = os.Getenv("NSDEBUG") != ""

func dbg(f string, a ...any) {
	if debugOn {
		fmt.Fprintf(os.Stderr, "[dbg] "+f+"\n", a...)
	}
}

// Options configures a live capture, or an offline read when PcapFile is set.
type Options struct {
	Iface      string
	PcapFile   string          // if set, read this .pcap instead of a live interface
	BPF        string          // e.g. "tcp port 3030"
	ServerPort int             // used to tell request (→port) from response (←port)
	Snaplen    int32           // 0 -> 65535
	Stop       <-chan struct{} // close to stop a live capture (nil = run until source ends)
}

// EmitFunc receives every fully-paired exchange.
type EmitFunc func(*core.Exchange)

// Run opens the capture and blocks, calling emit for each exchange until the packet
// source is exhausted (or the process is killed).
func Run(opt Options, emit EmitFunc) error {
	snap := opt.Snaplen
	if snap == 0 {
		snap = 65535
	}
	var handle *pcap.Handle
	var err error
	if opt.PcapFile != "" {
		handle, err = pcap.OpenOffline(opt.PcapFile)
	} else {
		handle, err = pcap.OpenLive(opt.Iface, snap, true, pcap.BlockForever)
	}
	if err != nil {
		return fmt.Errorf("open %s%s: %w (live capture needs sudo)", opt.Iface, opt.PcapFile, err)
	}
	defer handle.Close()
	if opt.BPF != "" {
		if err := handle.SetBPFFilter(opt.BPF); err != nil {
			return fmt.Errorf("bpf %q: %w", opt.BPF, err)
		}
	}
	lt := mapLinkType(handle.LinkType())

	c := &collector{serverPort: opt.ServerPort, emitFn: emit, frames: map[string]*core.PacketView{}}
	factory := &streamFactory{c: c}
	pool := tcpassembly.NewStreamPool(factory)
	asm := tcpassembly.NewAssembler(pool)

	src := gopacket.NewPacketSource(handle, handle.LinkType())
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-opt.Stop:
			asm.FlushAll()
			c.wg.Wait()
			return nil
		case pkt, ok := <-src.Packets():
			if !ok {
				asm.FlushAll()
				c.wg.Wait() // let response goroutines emit their last exchange (offline reads)
				return nil
			}
			net := pkt.NetworkLayer()
			tl := pkt.TransportLayer()
			if net == nil || tl == nil {
				continue
			}
			tcp, ok := tl.(*layers.TCP)
			if !ok {
				continue
			}
			// Stash the first payload-bearing frame per direction for dissection.
			if len(tcp.Payload) > 0 {
				c.rememberFrame(frameKey(net, tcp), pkt.Data(), lt)
			}
			asm.AssembleWithTimestamp(net.NetworkFlow(), tcp, pkt.Metadata().Timestamp)
		case <-ticker.C:
			asm.FlushOlderThan(time.Now().Add(-2 * time.Minute))
		}
	}
}

func mapLinkType(l layers.LinkType) dissect.LinkType {
	switch l {
	case layers.LinkTypeEthernet:
		return dissect.LinkEthernet
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		return dissect.LinkLoopback
	default:
		return dissect.LinkRawIP
	}
}

func frameKey(net gopacket.NetworkLayer, tcp *layers.TCP) string {
	nf := net.NetworkFlow()
	return fmt.Sprintf("%s:%d>%s:%d", nf.Src(), tcp.SrcPort, nf.Dst(), tcp.DstPort)
}

// collector holds shared state across all streams: captured frames and per-connection
// request queues awaiting their responses.
type collector struct {
	serverPort int
	emitFn     EmitFunc

	seq    atomic.Uint64 // per-run monotonic exchange counter -> stable id
	wg     sync.WaitGroup
	emitMu sync.Mutex // serialize emits: goroutines print/log concurrently otherwise

	mu     sync.Mutex
	frames map[string]*core.PacketView
	conns  map[string]*conn
}

func (c *collector) emit(ex *core.Exchange) {
	c.emitMu.Lock()
	defer c.emitMu.Unlock()
	c.emitFn(ex)
}

func (c *collector) rememberFrame(key string, raw []byte, lt dissect.LinkType) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.frames[key]; ok {
		return
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	c.frames[key] = dissect.Parse(cp, lt)
}

func (c *collector) frame(key string) *core.PacketView {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.frames[key]
}

// conn is one TCP connection; requests flow in on reqCh and are matched FIFO to
// responses (HTTP/1.1 keep-alive is in-order).
type conn struct {
	reqCh                  chan *reqRecord
	reqDone                chan struct{} // closed when the request half-stream ends
	clientIP, serverIP     string
	clientPort, serverPort int
}

func (c *collector) conn(clientIP string, clientPort int, serverIP string, serverPort int) *conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conns == nil {
		c.conns = map[string]*conn{}
	}
	key := clientIP + ":" + strconv.Itoa(clientPort)
	cn := c.conns[key]
	if cn == nil {
		cn = &conn{reqCh: make(chan *reqRecord, 64), reqDone: make(chan struct{}), clientIP: clientIP, clientPort: clientPort, serverIP: serverIP, serverPort: serverPort}
		c.conns[key] = cn
	}
	return cn
}

type reqRecord struct {
	req  *http.Request
	body []byte
	t    time.Time
}

// streamFactory creates one goroutine per TCP half-stream.
type streamFactory struct{ c *collector }

func (f *streamFactory) New(netFlow, tcpFlow gopacket.Flow) tcpassembly.Stream {
	rs := tcpreader.NewReaderStream()
	srcPort, _ := strconv.Atoi(tcpFlow.Src().String())
	dstPort, _ := strconv.Atoi(tcpFlow.Dst().String())
	srcIP, dstIP := netFlow.Src().String(), netFlow.Dst().String()

	f.c.wg.Add(1)
	if dstPort == f.c.serverPort {
		// client -> server (requests)
		cn := f.c.conn(srcIP, srcPort, dstIP, dstPort)
		go func() { defer f.c.wg.Done(); f.readRequests(&rs, cn) }()
	} else if srcPort == f.c.serverPort {
		// server -> client (responses)
		cn := f.c.conn(dstIP, dstPort, srcIP, srcPort)
		go func() { defer f.c.wg.Done(); f.readResponses(&rs, cn) }()
	} else {
		go func() { defer f.c.wg.Done(); tcpreader.DiscardBytesToEOF(&rs) }() // not our port
	}
	return &rs
}

func (f *streamFactory) readRequests(r io.Reader, cn *conn) {
	defer close(cn.reqDone) // signal responses that no more requests are coming
	br := bufio.NewReader(r)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			dbg("readRequests end: %v", err)
			return
		}
		dbg("readRequests parsed: %s %s", req.Method, req.URL)
		body, _ := io.ReadAll(req.Body)
		req.Body.Close()
		dbg("req queued: %s %s (conn %s)", req.Method, req.URL, cn.label())
		cn.reqCh <- &reqRecord{req: req, body: body, t: time.Now()}
	}
}

func (f *streamFactory) readResponses(r io.Reader, cn *conn) {
	br := bufio.NewReader(r)
	for {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			dbg("readResponses end: %v", err)
			return
		}
		body, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		dbg("readResponses parsed: %s bodyLen=%d readErr=%v", resp.Status, len(body), rerr)
		f.c.emit(f.build(cn, waitForRequest(cn), resp, body))
	}
}

// waitForRequest returns the next pending request for this connection, blocking until
// one arrives OR the request half-stream has ended (then draining any straggler). This
// removes the request/response goroutine race deterministically — no arbitrary timeout.
func waitForRequest(cn *conn) *reqRecord {
	select {
	case rec := <-cn.reqCh:
		return rec
	case <-cn.reqDone:
		select {
		case rec := <-cn.reqCh:
			return rec
		default:
			dbg("response with no matching request (capture started mid-connection?) conn=%s", cn.label())
			return nil
		}
	case <-time.After(5 * time.Second):
		// Safety backstop: a response half with no request half (capture started
		// mid-connection) would otherwise block forever. Never hang.
		dbg("request wait timed out after 5s conn=%s", cn.label())
		return nil
	}
}

func (f *streamFactory) build(cn *conn, rec *reqRecord, resp *http.Response, respBody []byte) *core.Exchange {
	respTime := time.Now()
	ex := &core.Exchange{
		V:           core.SchemaVersion,
		ID:          fmt.Sprintf("%d-%06d", respTime.UnixNano(), f.c.seq.Add(1)),
		Time:        respTime,
		SrcIP:       cn.clientIP,
		SrcPort:     cn.clientPort,
		DstIP:       cn.serverIP,
		DstPort:     cn.serverPort,
		Status:      resp.Status,
		Proto:       resp.Proto,
		RespHeaders: resp.Header,
		RespBody:    respBody,
		RespSize:    len(respBody),
		RespPacket:  f.c.frame(fmt.Sprintf("%s:%d>%s:%d", cn.serverIP, cn.serverPort, cn.clientIP, cn.clientPort)),
	}
	if rec != nil {
		ex.Time = rec.t
		ex.Host = rec.req.Host
		ex.ReqSize = len(rec.body)
		ex.Duration = respTime.Sub(rec.t) // ponytail: wall-clock parse gap ~ round-trip; near-zero for offline reads
		ex.Method = rec.req.Method
		ex.Proto = rec.req.Proto
		ex.ReqHeaders = rec.req.Header
		ex.ReqBody = rec.body
		u := *rec.req.URL
		if u.Host == "" {
			u.Host = rec.req.Host
		}
		ex.URL = u.RequestURI()
		ex.ReqPacket = f.c.frame(fmt.Sprintf("%s:%d>%s:%d", cn.clientIP, cn.clientPort, cn.serverIP, cn.serverPort))
	}
	dbg("exchange: %s %s -> %s  (paired=%v, dissected=%v)", ex.Method, ex.URL, ex.Status, rec != nil, ex.ReqPacket != nil)
	return ex
}

func (cn *conn) label() string {
	return fmt.Sprintf("%s:%d<->%s:%d", cn.clientIP, cn.clientPort, cn.serverIP, cn.serverPort)
}

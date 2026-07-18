# Protocol coverage

What the engine parses today. The JSONL schema is a general container (see
[jsonl-schema.md](jsonl-schema.md)); coverage is bounded by what the engine can decode.

| On the wire | Status | Notes |
|-------------|--------|-------|
| **TCP** | ✅ full | dissect + gopacket reassembly + request/response pairing |
| **UDP** | ⚠️ IP-level only | packets are currently skipped (`capture.go` keeps only `*layers.TCP`); dissector shows IP but no UDP header / app parse |
| **TLS** | ⚠️ dissect + flag | shows the TLS record header, marks payload "encrypted — no keylog"; not decrypted |
| **HTTP/1.0 & 1.1** | ✅ full | Go stdlib `http.ReadRequest/Response` — chunked, keep-alive, pipelining |
| **HTTP/2** | ❌ not parsed | binary HPACK-compressed multiplexed frames; would show as TCP/TLS payload |
| **HTTP/3** | ❌ not supported | QUIC-over-UDP, encrypted; needs UDP capture + QUIC decryption |

**For HMS: fully covered** — HMS is HTTP/1.1 over plain TCP, so every layer it uses is handled
end to end. Nothing above is a gap for HMS.

Each addition is an isolated stage swap, never a rewrite:

- **UDP** → an 8-byte UDP header dissector (trivial) + a per-protocol app parser (UDP has no
  reassembly; the app framing does the work).
- **HTTP/2** → a frame + HPACK parser replacing the stdlib HTTP step.
- **TLS decryption** → an `SSLKEYLOGFILE`-driven decrypt stage between `dissect` and the HTTP
  parse (only if dev runs HTTPS; needs the server started with keylog, i.e. a runtime change).

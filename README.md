# netscope

A passive, layer-by-layer traffic dissector for the HMS backend — and any other
project, via a swappable profile. It sniffs traffic to a backend and pretty-prints
every exchange all the way down the stack, then peels the application-layer
encryption and runs a set of passive security analyzers.

```
Ethernet ▸ IPv4 ▸ TCP ▸ annotated hex dump ▸ HTTP ▸ AES Layer 1 ▸ AES Layer 2 (JSON) ▸ Response ▸ findings
```

It is **standalone** — separate from `hms/backend` and `hms/frontend`, and it never
touches production code or the database. Keys are copied in from the HMS envs.

> **Authorized use only.** Your own systems, your own keys, for learning / defensive /
> pentest work. The one active feature (`cmd/replay`) is off by default and refuses any
> target that isn't a loopback/dev backend.

## Why a sniffer, not a proxy

Showing the real **IP/TCP headers and wire hex** is the whole point — and only a passive
packet sniffer can. A proxy (mitmproxy, go-mitmproxy, goproxy) sits in the data path and
receives kernel-**reassembled** L7 streams, so it can never show L2–L4 (MAC, seq/ack, TTL,
the hex dump). A sniffer also needs no CA trust and nothing in the data path — the client
just uses the backend's IP normally. The genuinely hard parts (live capture, TCP
reassembly) are handled by `gopacket`; HTTP parsing is Go's stdlib. The bespoke code is the
dissection **renderer** (deliberately hand-written so every byte is explained) and the HMS
AES onion — which no proxy library does, because the ciphertext is app-layer inside the body.

## The OSI layers it shows

| OSI | On the wire? | Where |
|-----|--------------|-------|
| L1 Physical | ✗ hardware-only (libpcap taps at L2; the NIC strips preamble/SFD/FCS) | — |
| L2 Data Link | ✓ | Ethernet / BSD-loopback block |
| L3 Network | ✓ | IPv4 block (+ checksum verify) |
| L4 Transport | ✓ | TCP block (ports, seq/ack, flags, window) |
| L5 Session | folded into L7 | tokens / keep-alive |
| L6 Presentation | ✓ — **this is the AES** | AES Layer 1 / Layer 2 |
| L7 Application | ✓ | HTTP + decrypted JSON |

L1 is absent for everyone — software's earliest tap point is the L2 frame.

## HMS encryption, detected from the wire

netscope has **no** knowledge of API config (`encryption: true/false`, `accessToken: …`).
It infers the mode from what's on the wire:

| Backend config | Wire signal | Composite key used |
|----------------|-------------|--------------------|
| `encryption: false` (PUBLIC) | no `encryptedRequest` | none — plain JSON shown as-is |
| `platformEncryption: true` (PUBLIC_ENCRYPTED) | ciphertext, no token in envelope | `platformKey` |
| `+ accessToken: true` (AUTH) | ciphertext + token in envelope / `accesstoken` header | `accessToken + platformKey` |

Protocol (AES-256-ECB + PKCS7, base64, key padded/truncated to 32 bytes):

```
reqData          = AES_ECB(payload, composite)          # null for GET
encryptedRequest = AES_ECB({ reqData, encryptionDetails }, SECRET_KEY)
POST/PUT → body:   { "encryptedRequest": "<c>" }
GET      → header: encryptedrequest: <c>
response.data    = AES_ECB(payload, composite)          # single layer, plaintext envelope
```

The access token rides *inside* the Layer-1 envelope, so there's **no DB and no guessing**.
(The middleware also supports a `plainKey` in the composite, but no guest platform uses it
and there's no wire signal for it; such an endpoint would visibly show "decrypt failed"
rather than mislead.)

## Layout

```
cmd/netscope     # the sniffer/dissector CLI
cmd/replay       # OPTIONAL active demo (off by default, dev-scoped)
internal/capture # GENERIC: pcap live/offline, TCP reassembly, HTTP parse, req/resp pairing
internal/dissect # GENERIC: Ethernet/IP/TCP/TLS field decode + annotated hex dump
internal/render  # GENERIC: terminal stacked view + per-day JSONL + devtools summary line
internal/analyze # GENERIC: passive analyzers (jwt, ecb, secrets, session)
internal/profile # profile.go (interface + Passthrough) + hms.go  ← the ONLY project-specific file
internal/core    # shared types (Exchange, Layer, PacketView, Finding, Profile, Analyzer)
```

**Porting to another project** = add one `profile/<x>.go` implementing `core.Profile`
(+ optionally analyzers) and select it in config. The whole capture/dissect/render/analyze
core is untouched.

## Analyzers (passive)

- **jwt** — decodes the access token and **verifies the HS256 signature with SECRET_KEY**;
  flags expired / tampered tokens.
- **ecb** — flags AES-ECB (no IV, no MAC → malleable + replayable) and detects repeated
  16-byte ciphertext blocks (the "ECB penguin" leak).
- **secrets** — surfaces passwords / OTPs / tokens / emails appearing in decrypted bodies.
- **session** — correlates exchanges by actor (userId / URDD / token) into a timeline.

## Build & run

```bash
go build ./cmd/netscope
cp .env.example .env        # fill in NETSCOPE_SECRET_KEY + NETSCOPE_PLATFORM_KEYS

# live — pick the interface the traffic crosses:
#   lo0  = same-machine client (local sim / curl / localhost frontend)
#   en0  = a phone/other device hitting this machine's LAN IP  (see: ifconfig)
sudo ./netscope            # uses NETSCOPE_IFACE from .env, no flags needed

# offline: dissect a saved capture (no root)
sudo tcpdump -i lo0 -w cap.pcap 'tcp port 3030'   # while traffic flows
./netscope -r cap.pcap

# verbose internals (packet pairing, per-exchange trace)
NSDEBUG=1 ./netscope -r cap.pcap
```

**Config is `.env`** (loaded automatically, gitignored — it holds secrets). Everything has a
`NETSCOPE_*` key; see `.env.example`. Flags override `.env` for one-off runs: `-i <iface>`,
`-r <file.pcap>`, `-f <bpf>`, `-log <dir>`, `-full`. `NO_COLOR=1` disables ANSI. (A `config.json`
underlay is also accepted but redundant — prefer `.env`.)

### Seeing large payloads in full

The terminal is the *glance* and truncates big bodies (`… +N bytes`); the **JSONL log is
always complete**. Three ways to see everything:

```bash
./netscope -full                 # no terminal truncation for this run
NETSCOPE_MAX_JSON=0 ./netscope   # same, via env (any byte cap; 0 = unlimited)

# the full record is always in logs/YYYYMMDD.jsonl — inspect/search with jq:
tail -1 logs/$(date +%Y%m%d).jsonl | jq '.respLayers[] | select(.name|test("payload")) | .json'
jq 'select(.url|test("landing")) | .respLayers' logs/20260718.jsonl
```

## cmd/replay (optional, authorized-only)

Because we hold the real keys, we can craft or mutate a request, re-encrypt it, and the
server accepts it — proof that AES-ECB here has **no integrity or replay protection**.

```bash
go build ./cmd/replay
./replay --i-own-this-dev-server \
  -url http://127.0.0.1:3030/api/guest/hotels \
  -body '{"actionPerformerURDD":5671,"userId":317}' \
  -set userId=999                 # tamper a field
```

It refuses to run without `--i-own-this-dev-server` and refuses any non-loopback/non-private
target. Never point it at anything you don't own.

## Tests

```bash
go test ./...
```

- `internal/profile` — golden decrypt against a **real** captured exchange, the three
  encryption modes, and an encrypt/decrypt round-trip.
- `internal/dissect` — Ethernet/IP/TCP field parsing + hex-dump boundary markers, loopback.
- `internal/capture` — end-to-end over a crafted pcap (handshake → request → segmented
  response → reassembly → dissection → HMS decrypt), no root or live server.
- `internal/render` — full pipeline (decode → analyze → render) on the real vector.

The golden fixture (`internal/profile/testdata/golden.json`) carries the SECRET_KEY, so it
is **gitignored**; tests skip when it's absent. Regenerate it from the backend HAR + env:

```bash
# in hms/backend, node:
#   read docs/response-localization/localhost.har, decrypt an entry with
#   Services/SysFunctions/Encryption/aes.js + .env SECRET_KEY + platforms.encryption_key,
#   write { secretKey, platformKeys, vectors:[{reqHeaders, respBody, expectRequestInner,
#   expectResponseHasKey}] } to internal/profile/testdata/golden.json
```

## JSONL schema (the GUI/TUI contract)

`logs/YYYYMMDD.jsonl` is one JSON object per exchange — the stable interface any frontend
codes against (Go or not). Breaking changes bump `v` (`core.SchemaVersion`).

```jsonc
{
  "v": 1,                      // schema version
  "id": "<ns>-<seq>",          // stable per-exchange key (flow-table row id)
  "time": "2026-07-18T…Z",
  "srcIP": "…", "srcPort": 50000, "dstIP": "…", "dstPort": 3030,
  "host": "127.0.0.1:3030",    // from the request Host header
  "method": "GET", "url": "/api/…?…", "proto": "HTTP/1.1",
  "status": "200 OK",
  "reqSize": 0, "respSize": 18557, "durationNs": 62917,
  "reqHeaders": {…}, "respHeaders": {…},
  "reqPacket":  { "blocks": [ {"title":"IPv4 (20B)","len":20,"fields":[…]} , … ],
                  "payloadOffset": 54, "payloadNote": "HTTP (plaintext)" },
  "respPacket": { … },
  "reqLayers":  [ {"name":"AES Layer 1 …","kind":"cipher","text":"<b64>","note":"…"},
                  {"name":"↳ request payload","kind":"json","json": {…} } ],
  "respLayers": [ … ],         // same shape; kind ∈ "cipher" | "json" | "raw"
  "findings":   [ {"analyzer":"ecb","severity":"high","title":"…","detail":"…"} ],
  "meta": { "composite":"platformKey(Web_App)  [public]", "platform":"Web_App|1.0.0",
            "accessToken":"…" }
}
```

Notes for a consumer: raw bytes are intentionally omitted (`Layer.text` carries base64
ciphertext; `Layer.json` the decoded value) to keep lines small. `reqPacket`/`respPacket`
are the L2/L3/L4 dissection (render the hex from your side, or show the field tables).
A GUI/TUI keys rows on `id`, renders the flow table from the scalar fields, and expands
`reqLayers`/`respLayers`/`findings` in a detail pane. Live tail: `tail -f` the current file.

## Roadmap

- **Phase 2 — Wails GUI.** The capture engine emits JSON-serializable `Exchange` objects
  through a callback, so a Wails desktop app can replace the terminal `render` with a
  mitmweb-style flow table (Path/Method/Status/Size/Time) + Request/Response/Details tabs,
  reusing capture/dissect/profile/analyze unchanged. The Replay toolbar maps to `cmd/replay`.
- **TLS decryption** (only if dev ever runs HTTPS): today a TLS record is dissected and
  flagged, not decrypted — passive decryption needs `SSLKEYLOGFILE` from an endpoint, which
  would mean changing how the server runs. Slots in between `dissect` and the HTTP parse.
```

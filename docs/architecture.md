# Architecture

## Why a sniffer, not a proxy

Showing the real **IP/TCP headers and wire hex** is the whole point — and only a passive
packet sniffer can. A proxy (mitmproxy, go-mitmproxy, goproxy) sits in the data path and
receives kernel-**reassembled** L7 streams, so it can never show L2–L4 (MAC, seq/ack, TTL,
the hex dump). A sniffer also needs no CA trust and nothing in the data path — the client
just uses the backend's IP normally. The genuinely hard parts (live capture, TCP
reassembly) are handled by `gopacket`; HTTP parsing is Go's stdlib. The bespoke code is the
dissection **renderer** (deliberately hand-written so every byte is explained) and the layered AES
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

## Module layout

```
cmd/netscope     # the sniffer/dissector CLI
cmd/replay       # OPTIONAL active demo (off by default, dev-scoped)
internal/capture # GENERIC: pcap live/offline, TCP reassembly, HTTP parse, req/resp pairing
internal/dissect # GENERIC: Ethernet/IP/TCP/TLS field decode + annotated hex dump
internal/render  # GENERIC: terminal stacked view + per-day JSONL + devtools summary line
internal/analyze # GENERIC: passive analyzers (jwt, ecb, secrets, session)
internal/config  # GENERIC: .env / config.json / NETSCOPE_* resolution
internal/profile # profile.go (interface + Passthrough) + layered.go  ← the ONLY project-specific file
internal/core    # shared types (Exchange, Layer, PacketView, Finding, Profile, Analyzer)
```

## One-directional dependency rule

Everything flows one way: the core emits `core.Exchange` (plain data); presentations
(`render`, a future TUI/GUI) consume it. **Nothing presentational is ever imported by the
core** — Go's import-cycle rules enforce it. That's why adding a GUI is additive and can't
make the engine rigid.

## Porting to another project

Add one `profile/<x>.go` implementing `core.Profile` (+ optionally analyzers) and select it in
config. The whole capture/dissect/render/analyze core is untouched.

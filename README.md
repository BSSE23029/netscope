# netscope

A passive, layer-by-layer traffic dissector for the HMS backend — and any other project, via a
swappable profile. It sniffs traffic to a backend and pretty-prints every exchange all the way
down the stack, then peels the application-layer encryption and runs passive security analyzers.

```
Ethernet ▸ IPv4 ▸ TCP ▸ annotated hex dump ▸ HTTP ▸ AES Layer 1 ▸ AES Layer 2 (JSON) ▸ Response ▸ findings
```

**Standalone** — separate from `hms/backend` and `hms/frontend`, never touches production code
or the database. Keys are copied in from the HMS envs. Only a passive sniffer can show the real
IP/TCP wire bytes (a proxy sees kernel-reassembled L7 only) — see
[docs/architecture.md](docs/architecture.md).

> **Authorized use only.** Your own systems, your own keys, for learning / defensive / pentest
> work. The one active feature (`cmd/replay`) is off by default and refuses any non-dev target.

## Quickstart

```bash
go build ./cmd/netscope
cp .env.example .env        # fill in NETSCOPE_SECRET_KEY + NETSCOPE_PLATFORM_KEYS

# live — pick the interface the traffic crosses:
#   lo0 = same-machine client (local sim / curl / localhost frontend)
#   en0 = a phone/other device hitting this machine's LAN IP  (see: ifconfig)
sudo ./netscope            # uses NETSCOPE_IFACE from .env, no flags needed

# offline — dissect a saved capture (no root):
sudo tcpdump -i lo0 -w cap.pcap 'tcp port 3030'
./netscope -r cap.pcap

./netscope -full           # don't truncate big payloads in the terminal
NSDEBUG=1 ./netscope …     # verbose internals (packet pairing, per-exchange trace)
```

Config is **`.env`** (auto-loaded, gitignored — holds secrets); every setting has a `NETSCOPE_*`
key, see `.env.example`. Flags override for one-off runs: `-i -r -f -log -full`. `NO_COLOR=1`
disables ANSI. The terminal is the glance and truncates big bodies; the **JSONL log is always
complete** (`logs/YYYYMMDD.jsonl`) — inspect with `jq` or `-full`.

## Tests

```bash
go test ./...
```

Golden decrypt against a real captured exchange, the three encryption modes, encrypt round-trip,
a crafted-pcap end-to-end (handshake → reassembly → dissection → decrypt), and the full
decode→analyze→render pipeline. The golden fixture carries the SECRET_KEY, so it's gitignored and
those tests skip when it's absent.

## Docs

- [architecture.md](docs/architecture.md) — sniffer-vs-proxy, OSI layers, module layout, the
  one-directional dependency rule, porting to another project
- [encryption.md](docs/encryption.md) — HMS AES modes, the protocol, wire-based mode detection
- [analyzers.md](docs/analyzers.md) — the passive analyzers and `cmd/replay`
- [jsonl-schema.md](docs/jsonl-schema.md) — the versioned JSONL contract (universal spine vs
  protocol overlay) a GUI/TUI codes against
- [protocol-coverage.md](docs/protocol-coverage.md) — TCP/UDP/TLS/HTTP-variant support today
- [gui.md](docs/gui.md) — the Wails desktop app (realtime, mono-serve, Ollama design)
- [roadmap.md](docs/roadmap.md) — TLS decryption, broader protocols

## GUI

A realtime Wails desktop app lives in [`gui/`](gui) — one binary that embeds the frontend and
imports the engine, streaming each exchange live into a mitmweb-style flow table (Ollama
monochrome design). Run it: `cd gui && npm --prefix frontend install && wails dev`. See
[docs/gui.md](docs/gui.md).

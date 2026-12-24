<h1><picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/banner-dark.svg">
  <img src=".github/banner-light.svg" alt="netscope: see every byte of a request, from the wire to the JSON" width="100%">
</picture></h1>

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25599656.svg)](https://doi.org/10.5281/zenodo.25599656)

**See every byte of an HTTP request, from the wire to the JSON.** netscope listens to traffic on your machine, puts the packets back together, and explains each exchange layer by layer. There's no proxy to set up and nothing to change in your app.

> Use it only on systems you own or have permission to inspect. Its logs contain full request and response bodies.

## What it shows you

- **Every header, explained.** Ethernet, IPv4 and TCP fields are parsed by hand, with checksums verified.
- **An annotated hex dump** that marks where each layer begins.
- **Whole conversations.** TCP streams are reassembled, and each request is matched to its response.
- **Security findings.** It decodes JWTs, spots repeated blocks from AES-ECB, and flags passwords and tokens that are readable.
- **Two ways to look.** A coloured terminal view with a JSON log, or a [desktop app](gui/README.md).

## Quick start

You need Go 1.26.4 or newer, a C compiler, and libpcap. macOS already has libpcap; on Debian or Ubuntu run `sudo apt install libpcap-dev`.

```sh
git clone https://github.com/BSSE23029/netscope && cd netscope
go build ./cmd/netscope
```

Watch a server running on port 8080 (use `lo` instead of `lo0` on Linux):

```sh
sudo env NETSCOPE_SERVER_PORT=8080 NETSCOPE_BPF='tcp port 8080' ./netscope -i lo0
```

Or read a saved capture, with no `sudo` needed:

```sh
NETSCOPE_SERVER_PORT=8080 ./netscope -r capture.pcap
```

It reads plain HTTP/1.x, so point it at your app before TLS is added.

## How it works

```mermaid
flowchart LR
  W[Network or .pcap] --> C[Capture and reassemble] --> D[Dissect layers] --> P[Decode] --> A[Analyze] --> T[Terminal and JSON log]
  A --> G[Desktop app]
```

Decoding is pluggable. The default profile shows bodies as they are. A second one opens [layered AES payloads](docs/layered-aes.md) when you supply the keys, and you can add your own by implementing two methods.

## Settings

Copy `.env.example` to `.env`. The ones you'll use most:

| Setting | Purpose |
|---|---|
| `NETSCOPE_SERVER_PORT` | The port your server uses |
| `NETSCOPE_BPF` | Capture filter |
| `NETSCOPE_FULL=true` | Show whole bodies instead of shortened ones |

## Learn more

[Architecture](docs/architecture.md) · [Analyzers](docs/analyzers.md) · [Log format](docs/jsonl-schema.md) · [Protocols](docs/protocol-coverage.md)

Built by [Mukarram Raza](https://razadev.pages.dev/), software engineer. See it with the rest of my [work](https://razadev.pages.dev/work/#p-netscope).

## License

[MIT](LICENSE)

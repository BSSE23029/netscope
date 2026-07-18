# Roadmap

## Phase 2 — Wails GUI (mono-serve, decided)

A single Wails binary that embeds the frontend assets *and* imports the engine directly:
`capture.Run`'s emit callback becomes `runtime.EventsEmit(ctx, "exchange", ex)` for the live
stream, backed by the JSONL for history. **One codebase, one executable** — no separate server
to run.

The `internal/*` engine stays a plain importable library, so the other projects keep using it
headless; the GUI is purely additive and never imported by the core (see
[architecture.md](architecture.md#one-directional-dependency-rule)).

UI: a mitmweb-style flow table (Path / Method / Status / Size / Time) + Request / Response /
Details tabs, driven by the [JSONL schema](jsonl-schema.md) (rows keyed on `id`; the HTTP
overlay shown when `proto` is HTTP). The Replay toolbar maps to `cmd/replay`.

**UI spec:** see [gui-spec.md](gui-spec.md) *(to be supplied).*

## TLS decryption

Today a TLS record is dissected and flagged, not decrypted. Passive decryption needs
`SSLKEYLOGFILE` from an endpoint, which means changing how the server runs — so it's deferred
until dev actually runs HTTPS. Slots in between `dissect` and the HTTP parse.

## Broader protocol support

See [protocol-coverage.md](protocol-coverage.md). UDP header dissection is the cheapest next
step if a non-HTTP/TCP target appears.

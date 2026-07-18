# JSONL schema (the GUI/TUI contract)

`logs/YYYYMMDD.jsonl` is one JSON object per exchange — the stable interface any frontend
codes against (Go or not). Breaking changes bump `v` (`core.SchemaVersion`). Defined by the
JSON tags on `core.Exchange`.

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

Raw bytes are intentionally omitted (`Layer.text` carries base64 ciphertext; `Layer.json` the
decoded value) to keep lines small. A GUI/TUI keys rows on `id`, renders the flow table from
the scalar fields, and expands `reqLayers`/`respLayers`/`findings` in a detail pane. Live tail:
`tail -f` the current file.

## Universal spine vs protocol overlay

The schema holds **any** protocol, not just HTTP — treat it in two parts:

- **Universal spine (every protocol):** `id, v, time, srcIP/Port, dstIP/Port`, `proto` (the
  discriminator — `"HTTP/1.1"` today, `"DNS"`/`"MQTT"`/`"HTTP/2"` later), `reqPacket`/`respPacket`
  (L2–L4 dissection of any IP packet), `reqLayers`/`respLayers` (named, typed
  `{kind: cipher|json|raw}` layers representing *any* decoded content), and `findings`. A GUI can
  always render a row and a detail pane from these alone.
- **HTTP overlay (only when `proto` starts with `HTTP`):** `method, host, url, status,
  reqHeaders, respHeaders`. Non-HTTP records leave these empty.

A frontend branches on `proto`: HTTP → show method/url/status columns; otherwise → drive the
label and detail from `proto` + `layers`. The layers are deliberately generic (`{name, kind, …}`)
rather than hardcoded to "AES Layer 1/2" precisely so a future DNS/MQTT profile emits its own
layers into the same shape.

**One structural bias:** a record is a request/response **pair** (`Exchange`). That fits HTTP,
DNS, RPC. Fire-and-forget/streaming protocols (one-way UDP, pub/sub) map as one record per
message with the other side empty — all fields are `omitempty`, so it degrades cleanly, but a
true message-model (vs pairing) is the one thing to revisit if such a protocol lands.

## Reading it

```bash
tail -1 logs/$(date +%Y%m%d).jsonl | jq '.respLayers[] | select(.name|test("payload")) | .json'
jq 'select(.url|test("landing")) | .respLayers' logs/20260718.jsonl
```

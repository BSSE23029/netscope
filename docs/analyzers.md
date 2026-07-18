# Analyzers (passive, whitehacking)

Each analyzer is independent and read-only; it inspects a decoded `core.Exchange` and returns
`Finding{analyzer, severity, title, detail}`. Adding or removing one never touches the
capture/dissect/render core. Authorized use only — your own system, your own keys.

- **jwt** — decodes the access token and **verifies the HS256 signature with `SECRET_KEY`**
  (we hold it); flags expired / tampered tokens. Prints `userId, deviceId, OTP, exp,
  providedPermissions`.
- **ecb** — flags AES-ECB (no IV, no MAC → malleable + replayable) and detects repeated
  16-byte ciphertext blocks (the "ECB penguin" leak — real HMS responses trip this).
- **secrets** — surfaces sensitive fields (passwords / OTPs / tokens / emails) appearing in
  decrypted bodies: what a wire attacker holding the platform key would harvest.
- **session** — correlates exchanges by actor (userId / URDD / token) into a running timeline.

Toggle with `NETSCOPE_ANALYZERS=false`. Findings ride along in the terminal view and in the
JSONL `findings` array.

## Active demo — `cmd/replay`

Because we hold the real keys, we can craft or mutate a request, re-encrypt it, and the server
accepts it — proof that AES-ECB here has **no integrity or replay protection**.

```bash
go build ./cmd/replay
./replay --i-own-this-dev-server \
  -url http://127.0.0.1:3030/api/guest/hotels \
  -body '{"actionPerformerURDD":5671,"userId":317}' \
  -set userId=999                 # tamper a field
```

It refuses to run without `--i-own-this-dev-server` and refuses any non-loopback/non-private
target. Never point it at anything you don't own.

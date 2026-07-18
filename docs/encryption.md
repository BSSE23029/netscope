# HMS encryption (detected from the wire)

netscope has **no** knowledge of API config (`encryption: true/false`, `accessToken: …`).
It infers the mode from what's on the wire.

## The three modes

| Backend config | Wire signal | Composite key |
|----------------|-------------|---------------|
| `encryption: false` (PUBLIC) | no `encryptedRequest` | none — plain JSON shown as-is |
| `platformEncryption: true` (PUBLIC_ENCRYPTED) | ciphertext, platform-key envelope | `platformKey` |
| `+ accessToken: true` (AUTH) | ciphertext + access token | `accessToken + platformKey` |

## Protocol

AES-256-ECB + PKCS7, base64, key padded/truncated to 32 bytes:

```
reqData          = AES_ECB(payload, composite)          # null for GET
encryptedRequest = AES_ECB({ reqData, encryptionDetails }, SECRET_KEY)
POST/PUT → body:   { "encryptedRequest": "<c>" }
GET      → header: encryptedrequest: <c>
response.data    = AES_ECB(payload, composite)          # single layer, plaintext envelope
```

The access token rides *inside* the Layer-1 envelope, so there's **no DB**. The middleware
also supports a `plainKey` in the composite, but no guest platform uses it and there's no wire
signal for it; such an endpoint would visibly show "decrypt failed" rather than mislead.

## Mode is NOT knowable from the wire — so we try both

The frontend sends an `accesstoken` header even on **public-encrypted** endpoints, while the
backend only folds the token into the key when the endpoint's config says `accessToken: true`
(which netscope can't see). So "token present" does **not** prove AUTH.

netscope therefore builds candidate composites — `[accessToken + platformKey, platformKey]` —
and keeps whichever decrypts to **valid JSON** (a wrong key almost always fails PKCS7; a
`json.Valid` guard rejects the rare garbage). The chosen label is shown, e.g.
`platformKey(Web_App) [public — token present but unused for encryption]`. The token still
surfaces for the jwt analyzer regardless of whether it was used for encryption.

> If a response ever shows `decrypt failed with all candidates`, the server used a key neither
> candidate reproduces — most likely a **renewed access token** (`x-new-accesstoken`). That's
> the case to extend the candidate set for.

## Keys

Static, copied from the HMS envs (see `.env.example`): `NETSCOPE_SECRET_KEY` (the outer
envelope key + JWT HMAC key) and `NETSCOPE_PLATFORM_KEYS` (a `"PlatformName|Version" → key`
map from the `platforms` table). No database access.

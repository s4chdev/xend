# Wire format

Everything here is the contract between `index.html` and the backend in
`backend/main.go`.
Change one side, change the other, or old links break.

## Share link

```
https://<host>/send#<20 chars>      44 chars total
```

- The secret is 15 random bytes from `crypto.getRandomValues`, base64url encoded
  without padding. 15 bytes is the largest payload that fits 20 chars with no unused
  padding bits, so `{20}` is exactly 120 bits of entropy.
- `id` is 32 hex chars and is **derived, not carried**:
  `id = hex(sha256(secret)[0..16])`. The client sends it when reserving (`"hash"`),
  reads it back as authoritative, and builds the link.
- Knowing the id reveals nothing about the secret; the server learns only an opaque
  public name.
- Exactly one link format exists. Links from earlier formats are dead by decision
  (2026-11-28): the parser only accepts a 20-char key.
- The fragment never reaches the server: browsers do not send `#...` in HTTP
  requests. That is the whole security model.

## Key schedule

```
material = sha256(secret)          32 bytes, one hash drives everything
aesKey   = material[16..32]        AES-128 key
ivRoot   = material[0..16]         16 bytes
id       = hex(material[0..16])    same bytes as ivRoot

chunkIv(seq)   = ivRoot[0..8] || uint32_be(seq)          (12 bytes total)
chunkAad(seq,isLast) = uint32_be(seq) || 0x00000000 || (isLast ? 0x01 : 0x00)   (9 bytes)
```

The secret is stretched to a 128-bit AES key because WebCrypto rejects a 120-bit
key (128/192/256 only). That is not free entropy: the key has at most the secret's
120 bits of strength, which is the ceiling for a 20-character link and is the
deliberate trade for short URLs on uploads that self-destruct within 24 hours.

## Chunks

- Plaintext split into 6 MiB (6291456 byte) slices, last slice may be short.
- `ct = AES-256-GCM(aesKey, iv=chunkIv(seq), aad=chunkAad(seq,isLast), plaintext)`
  with a 128-bit tag appended by WebCrypto.
- Stored as `NNNNNN.bin` with a 6-digit decimal seq, e.g. `000000.bin`.
- Max accepted body: `CHUNK + 16 + 2` bytes.

## Filename tag (`meta`)

- Plaintext: `uint16_be(nameLen) || utf8(name[0..255])`.
- `ct = AES-GCM(aesKey, iv=chunkIv(0xFFFFFFFF), aad=none, plaintext)`
- No AAD, so the tag is not bound to the upload id. Filename only, no content.
- Stored as `meta.bin`, 3..1024 bytes.

## Store layout

```
/var/lib/axio/send/<id>/
  info.json     {id,chunks,size,ttl,created,expires,meta}
  meta.bin      encrypted filename tag
  000000.bin    chunk 0
  000001.bin    chunk 1
  ...
```

`info.json` is written tmp-file + `rename()` so readers never see a partial JSON.
`*.bin` chunks are opened with mode `'x'`, so a re-upload of the same seq returns
HTTP 409 (`chunk already uploaded`) instead of silently overwriting.

## API

All ops are `?op=` on `/api/send`. Responses are JSON except `chunk` and `getmeta`,
which stream raw octets via `X-Accel-Redirect`.

`POST new` body `{chunks, size, ttl, hash?}` -> `{ok:true, id}`
  - `chunks` 1..128, `size` 1..536870912, `ttl` clamped to 1..24 hours
  - `hash` is the optional client-derived id; when present the server uses it
    verbatim (must match `^[a-f0-9]{32}$`) and answers 409 if that id already
    exists, so two uploads can never share a name. The frontend always sends it.
    Omit it and the server generates a random id, which is available for tooling
    but produces an upload that no short link can address.
  - Fails 507 when the store watermark (2 GiB) is exceeded

`POST put?id&seq` raw ciphertext -> `{ok:true}` | 409 already uploaded | 400 bad seq

`POST meta?id` raw tag -> `{ok:true}`

`GET info?id` -> `{ok, chunks, size, hasMeta, expiresIn}` (410 when expired)

`GET chunk?id&seq` -> ciphertext bytes, via internal `/_axio-send/<id>/<seq>.bin`

`GET getmeta?id` -> tag bytes, via internal `/_axio-send/<id>/meta.bin`

`POST burn?id` -> `{ok:true}`, deletes immediately (404 if id is unknown)

CLI only (`sendd sweep -key <64hex>`, and `sendd burn -key <64hex> -id <32hex>`):
deletes expired uploads and dead reservations. Never reachable over HTTP.

## Status codes the client reacts to

| code | meaning | client behaviour |
|---|---|---|
| 404 | unknown / burned id | "Link not found — it may have been burned." |
| 410 | expired | "Link expired — files self-destruct after 24 h." |
| 507 | store full | surfaces server message |
| 409 | chunk re-upload | aborts with "upload failed at chunk N" |

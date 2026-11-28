# Wire format

Everything here is the contract between `index.html` and the backend in
`backend/main.go`.
Change one side, change the other, or old links break.

## Share link

```
https://<host>/send#<keyBase64url>          current, 67 chars total
https://<host>/send#<id32hex>:<keyBase64url>  legacy, still accepted, 100 chars
```

- `key` is exactly 32 random bytes from `crypto.getRandomValues`, base64url encoded
  without padding (always 43 chars).
- `id` is 32 lowercase hex chars (128 bits) and is **derived, not carried**:
  `id = hex(sha256(key)[0..16])`. Since `ivRoot` is already `sha256(key)`, the id
  is just the first 16 bytes of it.
- Knowing the id reveals nothing about the key; the server learns only an opaque
  public name.
- The client sends the derived id when reserving (`POST new` with `"hash"`), read it
  back as the authoritative `id`, and builds the short link.
- Both shapes parse. The long form exists only for links created before this change.
- The fragment never reaches the server: browsers do not send `#...` in HTTP
  requests. That is the whole security model.

## Key schedule

```
rawKey  = 32 random bytes                    (client only)
aesKey  = importKey('raw', rawKey, 'AES-GCM')   encrypt + decrypt
ivRoot  = SHA-256(rawKey)                    (32 bytes)

chunkIv(seq)   = ivRoot[0..8] || uint32_be(seq)          (12 bytes total)
chunkAad(seq,isLast) = uint32_be(seq) || 0x00000000 || (isLast ? 0x01 : 0x00)   (9 bytes)
```

Note the AAD is 9 bytes: 4 seq bytes, 4 unused zero bytes, then the last-chunk
flag at index 8. That gap is intentional-but-odd; preserve it exactly, or every
existing upload stops decrypting.

`seq` for the filename tag is the sentinel `0xFFFFFFFF`, so it can never collide
with a real chunk index (chunks are capped at 128).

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
    exists, so two uploads can never share a name. Omit it and the server
    generates a random id, which is what the legacy long-form link does.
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

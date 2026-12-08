# Wire format

Everything here is the contract between `index.html` and the backend in
`backend/main.go`.
Change one side, change the other, or old links break.

## Share link

```
https://<host>/send#<8 chars>      32 chars total
```

- The secret is 6 random bytes from `crypto.getRandomValues`, base64url encoded
  without padding. 6 bytes is the largest payload that fits 8 chars with no unused
  padding bits, so `{8}` is exactly 48 bits.
- `id` is 32 hex chars and is **derived, not carried**:
  `id = hex(material[0..16])` where `material = PBKDF2-SHA256(secret)`. The client
  sends it when reserving (`"hash"`), reads it back as authoritative, and builds
  the link.
- The server learns only an opaque public name. But note that the id is public: it
  appears in every request URL, so it can appear in logs. That is why the squeeze
  below is expensive (PBKDF2) rather than cheap (a raw hash).
- One format only. Anything that is not exactly 8 chars is rejected.
- The fragment never reaches the server: browsers do not send `#...` in HTTP
  requests. That is the whole security model.

### Why 48 bits plus a slow KDF is enough

The id is published in every request URL, and the id is a prefix of the KDF output,
so anyone who can see an id (a log line, a proxy, a backup) can test candidate
secrets offline against it. The whole defence against that is the cost of one guess.

One RTX 4090 does ~22e9 SHA-256/s (hashcat mode 1400), so:

| derivation | guesses/s per 4090 | full 2^48 keyspace |
|---|---|---|
| v1, raw `sha256(secret)` | 22e9 | **3.6 hours** (26 min on 8 cards) |
| v2, PBKDF2-SHA256, 600k iters | ~37e3 | **243 GPU-years** (30 years on 8 cards) |

Against the live service, `limit_req` at 2 req/s per IP puts online enumeration at
millions of years, and an id collision needs ~16.8 million uploads in flight.

v1 links (a raw sha256 stretch) are not decodable by this client. The 24 h TTL
bounds the blast radius of that change: after a day no old link can be opened
anyway. If you raise the TTL, raise the iteration count with it. `KDF_ITER` in
`index.html` is the single knob, and every extreme value listed below assumes it
stays at 600k.

## Key schedule

```
material = PBKDF2-SHA256(secret, salt="xend/share/v1", iterations=600000, 32 bytes)
aesKey   = material[16..32]        AES-128 key
ivRoot   = material[0..16]         16 bytes
id       = hex(material[0..16])    same bytes as ivRoot

chunkIv(seq)   = ivRoot[0..8] || uint32_be(seq)          (12 bytes total)
chunkAad(seq,isLast) = uint32_be(seq) || 0x00000000 || (isLast ? 0x01 : 0x00)   (9 bytes)
```

The KDF output is 32 bytes because that is what the schedule needs (16 for the IV
root, 16 for the key), not because the key is strong: it holds at most the secret's
48 bits either way. What the 600k iterations buy is that one offline guess costs
600k hashes instead of one, for about 0.45 s of client CPU per upload or download. The salt is a fixed protocol string, so a precomputed
table is shared across every deployment that uses the same iteration count; at 243
GPU-years per keyspace it stays out of reach. If you want per-deployment resistance
to a shared table, raise `KDF_ITER` rather than inventing a salt, because a per-
upload salt cannot be used: the id has to be computable before the server sees
anything.

## Chunks

- The files are sent as one concatenated plaintext stream, in the order the
  manifest lists them; nothing per-file is ever encrypted separately.
- Plaintext split into 6 MiB (6291456 byte) slices, last slice may be short.
  A slice can therefore hold the tail of one file and the head of the next.
- `ct = AES-128-GCM(aesKey, iv=chunkIv(seq), aad=chunkAad(seq,isLast), plaintext)`
  with a 128-bit tag appended by WebCrypto.
- Stored as `NNNNNN.bin` with a 6-digit decimal seq, e.g. `000000.bin`.
- Max accepted body: `CHUNK + 16 + 2` bytes.

## Filename tag (`meta`)

One tag per upload, holding the manifest of everything inside it. The first
byte versions it, because a legacy tag always begins with `0x00` (its leading
`uint16_be` name length is at most 255), so `0x01` can never be mistaken for one.

Version 2, current:

```
0x01 | uint16_be(fileCount) | fileCount * ( uint16_be(nameLen) | utf8 name | uint64_be(size) )
```

- `fileCount` is 1..64, `nameLen` is 1..255 bytes of UTF-8 (truncated on a codepoint
  boundary by the client), `size` is the file's byte count and may be 0.
- Offsets are not stored: file *n* starts at the sum of the sizes before it, and
  the sum must equal `info.size` or the client refuses to decrypt.
- 64 files at 255-byte names is about 17 KiB, which is why the tag cap is 16 KiB.
  Real links are a few hundred bytes.

Version 0, legacy single file (still accepted by every client):

```
uint16_be(nameLen) | utf8 name                     # no version byte
```

- `ct = AES-128-GCM(aesKey, iv=chunkIv(0xFFFFFFFF), aad=none, plaintext)`
- No AAD, so the tag is not bound to the upload id. Names and sizes only, never content.
- Stored as `meta.bin`, 3..16384 bytes.

## Store layout

```
/var/lib/xend/store/<id>/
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

`GET chunk?id&seq` -> ciphertext bytes, via internal `/_xend/<id>/<seq>.bin`

`GET getmeta?id` -> tag bytes, via internal `/_xend/<id>/meta.bin`

`POST burn?id` -> `{ok:true}`, deletes immediately (404 if id is unknown)

CLI only (`xendd sweep -key <64hex>`, and `xendd burn -key <64hex> -id <32hex>`):
deletes expired uploads and dead reservations. Never reachable over HTTP.

## Status codes the client reacts to

| code | meaning | client behaviour |
|---|---|---|
| 404 | unknown / burned id | "Link not found, it may have been burned." |
| 410 | expired | "Link expired, files self-destruct after 24 h." |
| 507 | store full | surfaces server message |
| 409 | chunk re-upload | aborts with "upload failed at chunk N" |

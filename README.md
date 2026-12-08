# xend

End-to-end encrypted, self-destructing file transfer. One link carries up to 64
files: they are concatenated, chunked, and encrypted as a single stream, and the
browser gets every name and size back from the encrypted tag.

The browser encrypts with AES-128-GCM. The key lives only in the URL fragment and
never reaches the server, so the backend stores an id, ciphertext blobs, and a
separately encrypted filename tag, and nothing else.

Share links are short: `https://<host>/send#<8-char secret>`, 32 characters. The
upload id is derived from the secret (`material[0..16]` of the stretched secret)
rather than carried in the URL. The secret is 6 bytes because that is the largest
payload that fits 8 base64url chars with no padding bits, giving exactly 48 bits.

48 bits is a deliberate trade for short links, and it only holds because the
derivation is expensive. The id is published in every request URL, so anyone who
sees one can test candidate secrets offline against it:

| derivation | guesses/s per RTX 4090 | full 2^48 keyspace |
|---|---|---|
| v1, raw `sha256(secret)` | 22e9 | 3.6 hours |
| v2, PBKDF2-SHA256, 600k iters | ~37e3 | 243 GPU-years |

Hence `PBKDF2-SHA256(secret, "xend/share/v1", 600000)`, which costs about 0.45 s once
per upload or download in the browser (measured with Node's webcrypto on a laptop CPU;
expect under a second on a phone), and hence the access log
format in `deploy/nginx-xend.conf`, which logs the path and the op but never the
query string. Both matter: the slow KDF is the defence, keeping ids out of logs is
the hygiene. `docs/wire-format.md` has the full numbers and the threat model.

## Layout

```
index.html                    single-file frontend, no build step, no deps
qrcode.min.js                 vendored QR generator for share links (MIT)
backend/main.go               the backend: Go, stdlib only, no dependencies
backend/go.mod                zero requires, so it builds offline
host/systemd/xend.service     systemd unit (runs as www-data on 127.0.0.1:8099)
scripts/xend-sweep.sh         expiry sweep runner for cron
deploy/cron.d-xend            root cron: refresh the sweep token every 10 min
deploy/nginx-xend.conf        rate-limit zone, id-free log format, route fragments
docs/wire-format.md           key schedule, chunk and meta encoding, API contract
tests/conformance.sh          25-check HTTP contract suite
tests/browser-e2e.js          Playwright round trip through the real page, one file
tests/multi-e2e.js            Playwright round trip, many files + legacy tag (33 checks)
```

## Run it

The app needs four things from the host: a store directory it can write, a sweep
token file it can read, a systemd unit, and nginx in front of it. Nothing else.

```bash
# store: owned by the service user, 0770 so nginx can read via X-Accel-Redirect
sudo install -d -o www-data -g www-data -m 0770 /var/lib/xend/store

# sweep token: 64 hex, readable by the service group
sudo install -d -m 0750 -o root -g www-data /run/xend
sudo openssl rand -hex 32 | sudo tee /run/xend/allow >/dev/null
sudo chown root:www-data /run/xend/allow && sudo chmod 640 /run/xend/allow

# build + install
cd backend && go build -trimpath -ldflags "-s -w" -o xendd .
sudo install -m 0755 xendd /usr/local/bin/xendd
sudo install -m 0644 ../host/systemd/xend.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now xend

# keep the token fresh (the unit reads it; the app never holds it in memory)
sudo install -m 0644 ../deploy/cron.d-xend /etc/cron.d/xend

# 15-minute expiry sweep
sudo install -m 0755 ../scripts/xend-sweep.sh /usr/local/bin/xend-sweep.sh
( crontab -l; echo "*/15 * * * * /usr/local/bin/xend-sweep.sh >> /var/log/xend-sweep.log 2>&1" ) | crontab -
```

The unit sets `XEND_ADDR=127.0.0.1:8099`, `XEND_STORE=/var/lib/xend/store`,
`XEND_TOKEN_FILE=/run/xend/allow`, and `XEND_XACCEL=1`. That last one is what makes
the process hand bytes to nginx instead of copying them itself; set it to `0` to have
the service stream files directly (then drop the `/_xend/` alias).

## nginx

`deploy/nginx-xend.conf` is the whole surface, ready to paste: the `limit_req` zone,
the `log_format` that keeps upload ids out of the access log, the `/send` page, the
`/api/send` proxy, and the `internal` alias nginx serves ciphertext from.

The two lines that actually matter:

```nginx
limit_req_zone $binary_remote_addr zone=xendapi:10m rate=2r/s;

log_format xend '$remote_addr - $remote_user [$time_local] "$request_method $uri" '
                'op=$arg_op status=$status bytes=$body_bytes_sent '
                'rt=$request_time "$http_user_agent"';
```

Do not use the default `combined` format on this vhost: it logs `$request`, which
means `?op=chunk&id=<hex>` goes to disk on every call.

## Verify

```bash
./tests/conformance.sh http://127.0.0.1:8099/send   # 25 checks, no browser
./tests/conformance.sh https://example.com/api/send # same, through nginx
BASE=http://127.0.0.1:8080 API_PATH=/api/send node tests/browser-e2e.js   # 12 checks
BASE=http://127.0.0.1:8080 node tests/multi-e2e.js                        # 27 checks
EDGE=1 node tests/multi-e2e.js                      # + the 8 MiB cross-file chunk case
```

`browser-e2e.js` stages a file through the real input, uploads, follows the share
link, checks the page decrypts the name, then decrypts chunk 0 independently from
`docs/wire-format.md` and burns the upload.

`multi-e2e.js` does the same for a 3-file link (33 checks): it compares every per-file download
and every zip member byte for byte, proves a file that straddles a chunk boundary is
sliced correctly, proves a one-chunk file costs exactly one chunk request, and that a
legacy unversioned tag still opens as a single file.

Both browser suites need a page served over plain HTTP with the API next to it, so
for local runs put `index.html` at `/send` behind the same origin as the service.

## Limits

512 MB per link (all files summed), 64 files per link, 2 GB store watermark,
24 h max TTL, 128 chunks, 6 MiB per chunk. The encrypted tag holds the whole
manifest and is capped at 16 KiB, which is well past 64 long filenames.
The 2 req/s per IP is nginx's `limit_req` zone, not the app: with `burst=25` a 512 MB
upload in 6 MiB pieces goes through fine, but a tight retry loop gets 503s.

## Security notes

- The server never sees plaintext, keys, or filenames.
- The secret is stretched with PBKDF2-SHA256 at 600k iterations, because the id is
  public and derivable from the same material. A cheap stretch made leaked ids worth
  guessing; see the table above and `docs/wire-format.md`.
- Ids are validated against `^[a-f0-9]{32}$` before any filesystem access.
- Chunks are opened with `O_EXCL`, so a re-upload of the same seq returns 409 instead
  of silently overwriting.
- `/_xend/` must stay `internal`, or ciphertext becomes directly downloadable.
- The sweep token is compared in constant time against a 64-hex file, is regenerated
  every 10 minutes, and is never passed to the app over the network.
- The app logs `op` and a duration, nothing else: no ids, no sizes, no keys.
- No analytics, no third-party scripts, `noindex` on the page.

## Naming

The project is xend. The wire paths (`/send`, `/api/send`), the store layout, and the
`.bin` chunk names keep their original names on purpose: share links already in the
wild point at `/send#...`, and changing the path would break every one of them. An
earlier deployment of this code is installed as `sendd` with `SEND_*` env vars, a
`/etc/cron.d/axio-send` unit, and `/var/lib/axio/send`; the unit, cron file, and
sweep script here use `xend`, `xendd`, `XEND_*`, and `/var/lib/xend`.

## Licence

MIT. See `LICENSE`. `qrcode.min.js` is Kazuhiko Arase's MIT-licensed QR generator,
header intact.

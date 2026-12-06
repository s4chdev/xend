# axio send

End-to-end encrypted, self-destructing file transfer. Live at [axio.qd.je/send](https://axio.qd.je/send).
One link carries up to 64 files: they are concatenated, chunked, and encrypted as a
single stream, and the browser gets every name and size back from the encrypted tag.

The browser encrypts with AES-256-GCM. The key lives only in the URL fragment and
never reaches the server, so the backend stores an id, ciphertext blobs, and a
separately encrypted filename tag, and nothing else.

Share links are short: `https://axio.qd.je/send#<8-char secret>`, 32 characters. The
upload id is derived from the secret (`sha256(secret)[0..16]`) rather than carried in
the URL, and the secret is 6 bytes because that is the largest payload that fits 8
base64url chars with no padding bits, giving exactly 48 bits.

That key length is a deliberate trade for short links on self-destructing uploads.
It holds because `/api/send` is rate limited to 2 req/s per IP, uploads expire in
24 h, and the store is not publicly readable. Raise the key length if any of those
change; `docs/wire-format.md` has the numbers.

## Layout

```
index.html                    single-file frontend, no build step
qrcode.min.js                 vendored QR generator for share links
backend/main.go               the backend: Go, stdlib only, no dependencies
backend/go.mod                zero requires, so it builds offline
host/systemd/axio-send.service   systemd unit (runs as www-data on 127.0.0.1:8099)
scripts/axio-send-sweep.sh    expiry sweep runner for cron
deploy/cron.d-axio-send       root cron: refresh the sweep token every 10 min
docs/wire-format.md           key schedule, chunk and meta encoding, API contract
tests/conformance.sh          25-check HTTP contract suite
tests/browser-e2e.js          Playwright round trip through the real page, one file
tests/multi-e2e.js            Playwright round trip, many files + legacy tag
```

## Run it

The app needs four things from the host: a store directory it can write, a sweep
token file it can read, a systemd unit, and nginx in front of it. Nothing else.

```bash
# store: owned by the service user, 0770 so nginx can read via X-Accel-Redirect
sudo install -d -o www-data -g www-data -m 0770 /var/lib/axio/send

# sweep token: 64 hex, readable by the service group
sudo install -d -m 0750 -o root -g www-data /run/axio-send
sudo openssl rand -hex 32 | sudo tee /run/axio-send/allow >/dev/null
sudo chown root:www-data /run/axio-send/allow && sudo chmod 640 /run/axio-send/allow

# build + install
cd backend && go build -trimpath -ldflags "-s -w" -o sendd .
sudo install -m 0755 sendd /usr/local/bin/sendd
sudo install -m 0644 ../host/systemd/axio-send.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now axio-send

# keep the token fresh (the unit reads it; the app never holds it in memory)
sudo install -m 0644 ../deploy/cron.d-axio-send /etc/cron.d/axio-send

# 15-minute expiry sweep
sudo install -m 0755 ../scripts/axio-send-sweep.sh /usr/local/bin/axio-send-sweep.sh
( crontab -l; echo "*/15 * * * * /usr/local/bin/axio-send-sweep.sh >> /var/log/axio-send-sweep.log 2>&1" ) | crontab -
```

The unit sets `SEND_ADDR=127.0.0.1:8099`, `SEND_STORE=/var/lib/axio/send`,
`SEND_TOKEN_FILE=/run/axio-send/allow`, and `SEND_XACCEL=1`. That last one is what
makes the process hand bytes to nginx instead of copying them itself; set it to `0`
to have the service stream files directly (then drop the `/_axio-send/` alias).

## nginx

nginx terminates TLS, proxies the API, and serves the ciphertext straight off disk
so the app never copies 6 MiB chunks through itself. This is the whole surface:

```nginx
# http context, once
limit_req_zone $binary_remote_addr zone=axioapi:10m rate=2r/s;

# server context
location = /send {
    add_header Cache-Control "no-cache";
    try_files /send/index.html =404;
}
location = /send/ { return 301 /send; }
location = /send/qrcode.min.js {
    expires 1d;
    try_files /send/qrcode.min.js =404;
}

location /api/send {
    client_max_body_size 9m;        # one 6 MiB chunk + GCM tag + slack
    limit_req zone=axioapi burst=25 nodelay;
    proxy_pass http://127.0.0.1:8099/send;
    proxy_http_version 1.1;
    proxy_request_buffering off;    # the service drains bodies before refusing
    proxy_read_timeout 180s;
    proxy_send_timeout 180s;
}

location ^~ /_axio-send/ {
    internal;                       # reachable only via X-Accel-Redirect
    alias /var/lib/axio/send/;
}
```

If the host already injects something into `</head>` with `sub_filter`, add
`sub_filter '</head>' '</head>';` to the `/send` block to override it and keep the
page untouched.

## Verify

```bash
./tests/conformance.sh http://127.0.0.1:8099/send   # 25 checks, no browser
./tests/conformance.sh https://axio.qd.je/api/send  # same, through nginx
API_PATH=/api/send node tests/browser-e2e.js        # 12 checks, real Chromium
node tests/multi-e2e.js                             # 27 checks, many files
EDGE=1 node tests/multi-e2e.js                      # + the 8 MiB cross-file chunk case
```

`browser-e2e.js` stages a file through the real input, uploads, follows the share
link, checks the page decrypts the name, then decrypts chunk 0 independently from
`docs/wire-format.md` and burns the upload.

`multi-e2e.js` does the same for a 3-file link: it compares every per-file download
and every zip member byte for byte, proves a file that straddles a chunk boundary is
sliced correctly, proves a one-chunk file costs exactly one chunk request, and that a
legacy unversioned tag still opens as a single file.

## Limits

512 MB per link (all files summed), 64 files per link, 2 GB store watermark,
24 h max TTL, 128 chunks, 6 MiB per chunk. The encrypted tag holds the whole
manifest and is capped at 16 KiB, which is well past 64 long filenames.
The 2 req/s per IP is nginx's `limit_req` zone, not the app: with `burst=25` a 512 MB
upload in 6 MiB pieces goes through fine, but a tight retry loop gets 503s.

## Security notes

- The server never sees plaintext, keys, or filenames.
- Ids are validated against `^[a-f0-9]{32}$` before any filesystem access.
- Chunks are opened with `O_EXCL`, so a re-upload of the same seq returns 409
  instead of silently overwriting.
- `/_axio-send/` must stay `internal`, or ciphertext becomes directly downloadable.
- The sweep token is compared in constant time against a 64-hex file.
- No analytics, no ids or sizes in the logs, `noindex` on the page.

MIT. See `LICENSE`.

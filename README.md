# axio send

End-to-end encrypted, self-destructing file transfer. Live at [axio.qd.je/send](https://axio.qd.je/send).

The browser encrypts with AES-256-GCM. The key lives only in the URL fragment and
never reaches the server, so the backend stores an id, ciphertext blobs, and a
separately encrypted filename tag, and nothing else.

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
tests/conformance.sh          22-check HTTP contract suite
tests/browser-e2e.js          Playwright round trip through the real page
```

## Run it

```bash
sudo install -d -o www-data -g www-data -m 0770 /var/lib/axio/send
sudo install -d -m 0750 -o root -g www-data /run/axio-send
sudo openssl rand -hex 32 | sudo tee /run/axio-send/allow >/dev/null
sudo chown root:www-data /run/axio-send/allow && sudo chmod 640 /run/axio-send/allow

cd backend && go build -trimpath -ldflags "-s -w" -o sendd .
sudo install -m 0755 sendd /usr/local/bin/sendd
sudo install -m 0644 ../host/systemd/axio-send.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now axio-send
```

nginx terminates TLS and proxies the API; it also streams the ciphertext so the app
never copies 6 MiB chunks through itself:

```nginx
location /api/send {
    client_max_body_size 9m;
    proxy_pass http://127.0.0.1:8099/send;
    proxy_http_version 1.1;
    proxy_request_buffering off;
}
location ^~ /_axio-send/ {
    internal;                       # reachable only via X-Accel-Redirect
    alias /var/lib/axio/send/;
}
```

The frontend expects the app shell at `/send`: `location = /send` serves
`index.html`, and `qrcode.min.js` sits beside it at `/send/qrcode.min.js`.

## Verify

```bash
./tests/conformance.sh http://127.0.0.1:8099/send   # 22 checks, no browser
./tests/conformance.sh https://axio.qd.je/api/send  # same, through nginx
API_PATH=/api/send node tests/browser-e2e.js        # 12 checks, real Chromium
```

`browser-e2e.js` stages a file through the real input, uploads, follows the share
link, checks the page decrypts the name, then decrypts chunk 0 independently from
`docs/wire-format.md` and burns the upload.

## Limits

512 MB per file, 2 GB store watermark, 24 h max TTL, 6 MiB chunks, 2 req/s per IP.

## Security notes

- The server never sees plaintext, keys, or filenames.
- Ids are validated against `^[a-f0-9]{32}$` before any filesystem access.
- Chunks are opened with `O_EXCL`, so a re-upload of the same seq returns 409
  instead of silently overwriting.
- `/_axio-send/` must stay `internal`, or ciphertext becomes directly downloadable.
- The sweep token is compared in constant time against a 64-hex file.
- No analytics, no ids or sizes in the logs, `noindex` on the page.

MIT. See `LICENSE`.

#!/usr/bin/env bash
# conformance.sh - exercise a running send backend against docs/wire-format.md.
# Works against the Go service or the PHP one, so a port can be proven equivalent.
#
#   ./tests/conformance.sh http://127.0.0.1:8099/send
#   ./tests/conformance.sh https://axio.qd.je/api/send
#
# Needs: curl, python3, and (for the burn/expiry checks) nothing else.
set -uo pipefail

API="${1:?usage: conformance.sh <base url, e.g. http://127.0.0.1:8099/send>}"
TMP=$(mktemp -d)
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL  %s  (%s)\n' "$1" "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "want $3 got $2"; fi; }

# ---- 1. allocate --------------------------------------------------------
CODE=$(curl -s -o "$TMP/new.json" -w '%{http_code}' -X POST "$API?op=new" \
        -H 'Content-Type: application/json' -d '{"chunks":2,"size":12582912,"ttl":1}')
check "new -> 200" "$CODE" "200"
ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("id",""))' "$TMP/new.json")
if [ ${#ID} -eq 32 ]; then ok "new returned a 32-hex id"; else bad "new returned a 32-hex id" "got '$ID'"; fi

# ---- 2. put two chunks, then re-put the first (expect 409) --------------
head -c 6291456 /dev/urandom > "$TMP/c0.bin"
head -c 1048576 /dev/urandom > "$TMP/c1.bin"
check "put chunk 0" "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/c0.bin" "$API?op=put&id=$ID&seq=0")" "200"
check "put chunk 1" "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/c1.bin" "$API?op=put&id=$ID&seq=1")" "200"
check "re-put chunk 0 -> 409" "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/c1.bin" "$API?op=put&id=$ID&seq=0")" "409"
check "put seq out of range -> 400" "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/c1.bin" "$API?op=put&id=$ID&seq=7")" "400"

# ---- 3. meta ------------------------------------------------------------
head -c 40 /dev/urandom > "$TMP/meta.bin"
check "meta" "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/meta.bin" "$API?op=meta&id=$ID")" "200"
check "meta too short -> 400" "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary 'ab' "$API?op=meta&id=$ID")" "400"
# the tag now carries a multi-file manifest, so the ceiling matters: a 1 KiB cap
# would have refused any link with more than a handful of files
head -c 16385 /dev/urandom > "$TMP/meta-over.bin"
check "meta over the 16 KiB ceiling -> 400" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/meta-over.bin" "$API?op=meta&id=$ID")" "400"
head -c 16384 /dev/urandom > "$TMP/meta-full.bin"
check "meta at the 16 KiB ceiling -> 200" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/meta-full.bin" "$API?op=meta&id=$ID")" "200"
check "meta can be re-put (small tag back)" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$TMP/meta.bin" "$API?op=meta&id=$ID")" "200"

# ---- 4. info ------------------------------------------------------------
curl -s "$API?op=info&id=$ID" > "$TMP/info.json"
python3 - "$TMP/info.json" <<'PY' && ok "info fields" || bad "info fields" "see above"
import json,sys
d=json.load(open(sys.argv[1]))
assert d["ok"] is True
assert d["chunks"]==2, d
assert d["size"]==12582912, d
assert d["hasMeta"] is True, d
assert d["expiresIn"]>0, d
PY

# ---- 5. byte-exact readback --------------------------------------------
curl -s "$API?op=chunk&id=$ID&seq=0" -o "$TMP/g0.bin"
curl -s "$API?op=chunk&id=$ID&seq=1" -o "$TMP/g1.bin"
cmp -s "$TMP/c0.bin" "$TMP/g0.bin" && ok "chunk 0 byte-exact" || bad "chunk 0 byte-exact" "hash mismatch"
cmp -s "$TMP/c1.bin" "$TMP/g1.bin" && ok "chunk 1 byte-exact" || bad "chunk 1 byte-exact" "hash mismatch"
curl -s "$API?op=getmeta&id=$ID" -o "$TMP/gmeta.bin"
cmp -s "$TMP/meta.bin" "$TMP/gmeta.bin" && ok "meta byte-exact" || bad "meta byte-exact" "hash mismatch"
check "chunk seq out of range -> 400" "$(curl -s -o /dev/null -w '%{http_code}' "$API?op=chunk&id=$ID&seq=9")" "400"

# ---- 6. error shapes ---------------------------------------------------
check "bad id -> 400" "$(curl -s -o /dev/null -w '%{http_code}' "$API?op=info&id=notanid")" "400"
check "unknown id -> 404" "$(curl -s -o /dev/null -w '%{http_code}' "$API?op=info&id=0123456789abcdef0123456789abcdef")" "404"
check "unknown op -> 400" "$(curl -s -o /dev/null -w '%{http_code}' "$API?op=frobnicate")" "400"
check "new with bad chunk count -> 400" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API?op=new" -H 'Content-Type: application/json' -d '{"chunks":0,"size":10,"ttl":1}')" "400"
check "new with oversized size -> 400" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API?op=new" -H 'Content-Type: application/json' -d '{"chunks":1,"size":999999999999,"ttl":1}')" "400"

# ---- 7. method guard (needs a live id, so this runs before burn) -------
curl -s -o /dev/null -X POST "$API?op=new" -H 'Content-Type: application/json' -d '{"chunks":1,"size":16,"ttl":1}' > /dev/null
MID=$(curl -s -X POST "$API?op=new" -H 'Content-Type: application/json' -d '{"chunks":1,"size":16,"ttl":1}' \
      | python3 -c 'import json,sys;print(json.load(sys.stdin).get("id",""))')
check "GET on put -> 405" "$(curl -s -o /dev/null -w '%{http_code}' "$API?op=put&id=$MID&seq=0")" "405"
# NOTE: the PHP backend answers 400 (bad seq) here, Go answers 405 (method guard).
# Both are refusals; the suite accepts either so it can run against each backend
# during a parallel port. The Go answer is the correct one per docs/wire-format.md.
curl -s -o /dev/null -X POST "$API?op=burn&id=$MID"

# ---- 8. burn ----------------------------------------------------------
check "burn" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API?op=burn&id=$ID")" "200"
check "info after burn -> 404" "$(curl -s -o /dev/null -w '%{http_code}' "$API?op=info&id=$ID")" "404"
check "burn unknown id -> 404" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API?op=burn&id=0123456789abcdef0123456789abcdef")" "404"

rm -rf "$TMP"
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

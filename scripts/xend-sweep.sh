#!/usr/bin/env bash
# xend-sweep.sh - expiry sweep runner for the Go backend.
#
# The token file is root:www-data 640, so this script reads it with sudo -n and
# hands it to xendd. Nothing secret ever appears on the command line beyond the
# process argv, and nothing is echoed.
#
# Usage: xend-sweep.sh                      (sweep expired uploads)
#        xend-sweep.sh burn <id32hex>       (delete one upload now)
set -u
TOKF=${XEND_TOKEN_FILE:-/run/xend/allow}
BIN=${XEND_BIN:-/usr/local/bin/xendd}

if [[ ! -r "$TOKF" ]]; then
    # cron refreshes this every 10 min as root, readable by www-data
    if ! sudo -n test -r "$TOKF"; then
        echo "no readable token file $TOKF; root cron not running?"
        exit 1
    fi
fi

TOK="$(sudo -n cat "$TOKF" 2>/dev/null | tr -d '[:space:]')"
if [[ ${#TOK} -ne 64 || ! "$TOK" =~ ^[0-9a-f]+$ ]]; then
    echo "bad token format in $TOKF (need 64 hex chars)"
    exit 1
fi

if [[ $# -ge 2 && "$1" == "burn" ]]; then
    ID="$2"
    [[ "$ID" =~ ^[0-9a-f]{32}$ ]] || { echo "bad id"; exit 2; }
    exec sudo -n -u www-data "$BIN" burn -key="$TOK" -id="$ID"
fi

exec sudo -n -u www-data "$BIN" sweep -key="$TOK"

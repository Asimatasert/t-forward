#!/bin/bash
# Regression test: some GlobalProtect gateways do not confirm secure
# renegotiation (RFC 5746) to a client that asks for it the way OpenSSL does
# since 3.4. OpenSSL then refuses the connection ("unsafe legacy renegotiation
# disabled"), before any login. The entrypoint accepts such a gateway for the gp
# protocol. Nothing else may become weaker, so this checks as well that
#   - the pinned certificate is still enforced for gp
#   - the other protocols still refuse such a gateway
#
# The gateway is a gnutls-serv that never confirms secure renegotiation. It
# speaks no VPN protocol, so no tunnel comes up here: only the TLS part counts.
#
# Needs docker on the host. The image under test is built beforehand
# (docker build -t <image> .); the gateway container installs gnutls-utils.
#
# usage: tests/gp-renegotiation.sh [IMAGE]      (default: t-forward:test)
set -u

IMG=${1:-t-forward:test}
PFX="${TEST_NAME_PREFIX:-tf-gp-reneg}-$$"
NET="$PFX-net"; GW="$PFX-gw"; TUNNEL="$PFX-tunnel"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/$PFX.XXXXXX") || exit 2
fails=0

cleanup() {
    docker rm -f "$GW" "$TUNNEL" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    docker run --rm --name "$PFX-cleanup" -v "$WORK:/w" --user 0 --entrypoint sh "$IMG" \
        -c 'rm -rf /w/auth' >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

check() { # check DESCRIPTION CONDITION-EXIT-CODE
    if [ "$2" -eq 0 ]; then echo "ok   - $1"; else echo "FAIL - $1"; fails=$((fails + 1)); fi
}

docker network create "$NET" >/dev/null || exit 2
docker run -d --name "$GW" --network "$NET" --user 0 --entrypoint sh "$IMG" -c '
    apk add -q --no-cache gnutls-utils && cd /tmp || exit 1
    printf "%s\n" "cn = vpn.example.com" "expiration_days = 2" tls_www_server signing_key >cert.cfg
    certtool --generate-privkey --key-type rsa --bits 2048 --outfile key.pem 2>/dev/null
    certtool --generate-self-signed --load-privkey key.pem --template cert.cfg --outfile cert.pem 2>/dev/null
    certtool -i --infile cert.pem | grep -o "pin-sha256:.*" | head -n 1 >pin
    exec gnutls-serv --http --port 443 --x509keyfile key.pem --x509certfile cert.pem \
        --priority "NORMAL:-VERS-ALL:+VERS-TLS1.2:%DISABLE_SAFE_RENEGOTIATION"' >/dev/null || exit 2
i=0
until docker exec "$GW" bash -c ': </dev/tcp/127.0.0.1/443' 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -lt 180 ] || { echo "the test gateway did not start:" >&2; docker logs "$GW" >&2; exit 2; }
    sleep 1
done
PIN=$(docker exec "$GW" cat /tmp/pin)
case "$PIN" in pin-sha256:?*) ;; *) echo "no certificate pin from the test gateway" >&2; exit 2 ;; esac

# Runs the real entrypoint against the gateway with the privileges the CLI gives
# it, until it gives up (it always does: there is no VPN behind the TLS port).
connect() { # connect PROTOCOL PIN -> $LOG
    local i=0
    docker rm -f "$TUNNEL" >/dev/null 2>&1
    docker run --rm --name "$PFX-auth" -v "$WORK:/w" --user 0 --entrypoint sh "$IMG" \
        -c 'rm -rf /w/auth && mkdir /w/auth && echo not-a-password >/w/auth/password'
    docker run -d --name "$TUNNEL" --network "$NET" --user 0 --cap-add NET_ADMIN --device /dev/net/tun \
        -e TUNNEL_TYPE=vpn -e VPN_PROTOCOL="$1" -e VPN_SERVER="$GW" -e VPN_USER=username1 \
        -e SERVERCERT="$2" -e CONNECT_TIMEOUT=15 -v "$WORK/auth:/auth" "$IMG" >/dev/null || exit 2
    while [ "$(docker inspect -f '{{.State.Running}}' "$TUNNEL" 2>/dev/null)" = "true" ] && [ "$i" -lt 40 ]; do
        i=$((i + 1)); sleep 1
    done
    LOG=$(docker logs "$TUNNEL" 2>&1)
}
log_has() { grep -qF -- "$1" <<<"$LOG"; }

REFUSED="unsafe legacy renegotiation disabled"
CONNECTED="with ciphersuite TLSv1.2"

connect gp "$PIN"
log_has "$CONNECTED" && ! log_has "$REFUSED"
check "gp: a gateway that does not confirm secure renegotiation is accepted" $?

connect gp "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
# openconnect's own message about the pin: the certificate is self-signed, so it
# would be refused without a pin as well, and the entrypoint's error only shows
# that a pin was configured, not that openconnect got it
! log_has "$CONNECTED" && ! log_has "$REFUSED" && log_has "specified via --servercert match"
check "gp: a certificate that does not match the pin is still refused" $?

# also proves that this gateway triggers the refusal at all
connect anyconnect "$PIN"
! log_has "$CONNECTED" && log_has "$REFUSED"
check "anyconnect: the same gateway is still refused" $?

if [ "$fails" -eq 0 ]; then
    echo "all checks passed"
else
    echo "$fails check(s) failed; log of the last connection:"
    printf '%s\n' "$LOG" | tail -n 15 | sed 's/^/  | /'
    exit 1
fi

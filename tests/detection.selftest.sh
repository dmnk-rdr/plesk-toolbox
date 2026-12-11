#!/usr/bin/env bash
# Selftest: the checks see what they claim to see. Each case pairs a broken state (must be
# reported) with a sound one (must pass), all through fake commands on PATH, no network.
# Cases 1 and 3 need GNU date/csplit: skipped without them, they run on a server.
# shellcheck disable=SC2329,SC2016,SC2030,SC2031  # helpers run through check(); eval strings expand later on purpose; PATH is set per subshell on purpose
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }
skip() { echo "skip $1"; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
fake() {  # fake <dir> <name> <sh body>
    mkdir -p "$1"; printf '#!/bin/sh\n%s\n' "$3" > "$1/$2"; chmod +x "$1/$2"
}
audit() {  # $1 audit file, $2 PATH → stdout of the audit
    (
        set +euo pipefail  # as bin/plesk-audit
        export PTBOX_ROOT="$ROOT" NO_COLOR=1 PATH="$2"
        # shellcheck source=/dev/null
        . "$ROOT/lib/common.sh"
        # shellcheck source=/dev/null
        . "$ROOT/lib/runner.sh"
        _runner_reset_counters
        # shellcheck source=/dev/null
        . "$1"
    ) 2>/dev/null
}
# The web checks first probe :443 over /dev/tcp: in a copy that probe always succeeds.
noprobe() { sed 's|timeout 3 bash -c .>/dev/tcp/\$1/443. _ "\$d"|true|' "$ROOT/$1" > "$T/$(basename "$1")"; echo "$T/$(basename "$1")"; }

real_openssl="$(command -v openssl)"
fake "$T/p" plesk 'case "$*" in *COUNT*) echo 3 ;; *) echo example.com ;; esac'
gnu=1; { date -d @0 >/dev/null 2>&1 && csplit --version >/dev/null 2>&1; } || gnu=0

# 1) web TLS: a valid date on a cert for another name (or self-signed) is not a pass.
fake "$T/o1" openssl 'case "$1" in
  s_client) cat > /dev/null; echo "-----BEGIN CERTIFICATE-----"; echo "Verify return code: $VR" ;;
  x509) cat > /dev/null; echo "notAfter=Dec 31 00:00:00 2099 GMT" ;;
esac'
w() { VR="$1" audit "$(noprobe audits.d/sec/50-web-tls.sh)" "$T/o1:$T/p:$PATH"; }
if (( gnu )); then
    export VR
    check "web tls: foreign cert is a fail" grep -q 'untrusted' <<< "$(w '62 (hostname mismatch)')"
    check "web tls: self-signed is a fail" grep -q 'untrusted' <<< "$(w '18 (self-signed certificate)')"
    check "web tls: trusted cert passes" grep -q 'valid' <<< "$(w '0 (ok)')"
    check "web tls: no verify result is a fail" grep -q 'untrusted' <<< "$(w '')"
else
    skip "web tls cases (need GNU date)"
fi

# 1b) _tls_verify with real openssl: own CA, a local server, right name vs. foreign name.
if command -v timeout >/dev/null 2>&1; then
    o() { "$real_openssl" "$@" 2>/dev/null; }
    o req -x509 -newkey rsa:2048 -nodes -subj /CN=test-ca -days 2 -keyout "$T/ca.key" -out "$T/ca.pem"
    for n in localhost other.example; do
        o req -newkey rsa:2048 -nodes -subj "/CN=$n" -addext "subjectAltName=DNS:$n" -keyout "$T/$n.key" -out "$T/$n.csr"
        printf 'subjectAltName=DNS:%s\n' "$n" > "$T/$n.ext"
        o x509 -req -in "$T/$n.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -days 2 -extfile "$T/$n.ext" -out "$T/$n.pem"
    done
    tv() {  # tv <cert name> → _tls_verify localhost against a server presenting that cert
        local port=$((20000 + RANDOM % 20000)) pid r
        "$real_openssl" s_server -quiet -accept "127.0.0.1:$port" -cert "$T/$1.pem" -key "$T/$1.key" >/dev/null 2>&1 < /dev/null &
        pid=$!
        for _ in 1 2 3 4 5 6 7 8 9 10; do (: < "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.5; done
        # shellcheck source=/dev/null
        r="$(. "$ROOT/lib/tls.sh"; SSL_CERT_FILE="$T/ca.pem" _tls_verify localhost "$port")"
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        echo "$r"
    }
    check "tls verify: right name under a trusted CA is ok" test "$(tv localhost)" = "0 (ok)"
    check "tls verify: foreign name is not ok" grep -q '^62 ' <<< "$(tv other.example)"
    # A server that takes the connection and hangs up without TLS: openssl still prints "0 (ok)".
    port=$((20000 + RANDOM % 20000))
    python3 -c 'import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5); s.settimeout(15)
while True:
    try: c, _ = s.accept()
    except OSError: break
    c.close()' "$port" &
    pid=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do (: < "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.5; done
    # shellcheck source=/dev/null
    check "tls verify: a handshake without certificate gives no verdict" \
        test -z "$(. "$ROOT/lib/tls.sh"; SSL_CERT_FILE="$T/ca.pem" _tls_verify localhost "$port")"
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
else
    skip "tls verify with real openssl (needs timeout)"
fi

# 2) headers: HSTS of the host's own answer, the page headers where the browser ends up.
cat > "$T/hops" <<'EOF'
HTTP/2 301
strict-transport-security: max-age=63072000
content-security-policy: default-src 'self'
x-frame-options: DENY
location: https://www.example.com/

HTTP/2 200
x-content-type-options: nosniff
EOF
fake "$T/c2" curl "case \"\$*\" in *-sI*) cat \"\$HOPS\" ;; *http_code*) printf 200 ;; *) echo '<html>site</html>' ;; esac"
export HOPS
h() { HOPS="$1" audit "$(noprobe audits.d/sec/52-web-security-headers.sh)" "$T/c2:$T/p:$PATH"; }
out="$(h "$T/hops")"
check "headers: CSP only on the redirect does not count" grep -q 'add a Content-Security-Policy header' <<< "$out"
check "headers: HSTS on the host's own redirect counts" eval '! grep -q "add header: Strict-Transport-Security" <<< "$out"'
cat > "$T/final-only" <<'EOF'
HTTP/2 301
location: https://www.example.com/

HTTP/2 200
strict-transport-security: max-age=63072000
x-content-type-options: nosniff
EOF
check "headers: HSTS only on the final page is missing for the host" \
    grep -q 'add header: Strict-Transport-Security' <<< "$(h "$T/final-only")"
printf 'HTTP/2 301\nlocation: /docs/\n\nHTTP/2 200\nstrict-transport-security: max-age=63072000\n' > "$T/same-host"
printf 'HTTP/2 301\nlocation: //www.example.com/\n\nHTTP/2 200\nstrict-transport-security: max-age=63072000\n' > "$T/proto-rel"
printf 'HTTP/2 301\nlocation:\thttp://example.com/\n\nHTTP/1.1 200 OK\nstrict-transport-security: max-age=63072000\n' > "$T/to-http"
check "headers: HSTS of www behind a protocol-relative redirect does not count" \
    grep -q 'add header: Strict-Transport-Security' <<< "$(h "$T/proto-rel")"
check "headers: HSTS from a plain-http answer does not count" \
    grep -q 'add header: Strict-Transport-Security' <<< "$(h "$T/to-http")"
check "headers: HSTS after a redirect on the same host counts" \
    eval '! grep -q "add header: Strict-Transport-Security" <<< "$(h "$T/same-host")"'

# 3) DANE: a matching TLSA counts only in a zone that validates.
"$real_openssl" req -x509 -newkey rsa:2048 -nodes -subj /CN=mail.example.com -keyout /dev/null -out "$T/cert.pem" 2>/dev/null
spki="$("$real_openssl" x509 -in "$T/cert.pem" -noout -pubkey | "$real_openssl" pkey -pubin -outform DER | "$real_openssl" dgst -sha256 -hex | awk '{print $NF}')"
fake "$T/d3" openssl "[ \"\$1\" = s_client ] && { cat > /dev/null; cat '$T/cert.pem'; exit 0; }; exec '$real_openssl' \"\$@\""
fake "$T/d3" dig "case \"\$*\" in *'A mail.example.com'*) echo 192.0.2.1 ;; *TLSA*._tcp.mail.example.com*) echo \"3 1 1 \${SPKI:-$spki}\" ;; esac"
fake "$T/d3" delv 'case "$DV" in ok) echo "; fully validated" ;; unsigned) echo "; unsigned answer" ;; bogus) echo ";; resolution failed: broken trust chain" ;; timeout) echo ";; connection timed out" ;; unreach) echo ";; no servers could be reached" ;; servfail) echo ";; resolution failed: SERVFAIL" ;; nocrypto) echo ";; no crypto support" ;; esac'
export SPKI
dane() { DV="$1" audit "$ROOT/audits.d/sec/57-mail-dane.sh" "$T/d3:$T/p:$PATH" | grep 'example.com'; }
if (( gnu )); then
    export DV
    check "dane: validated zone with a match passes" grep -q '✓ all' <<< "$(dane ok)"
    check "dane: broken DNSSEC is a fail" grep -q 'dnssec' <<< "$(dane bogus)"
    check "dane: unsigned TLSA is a warn" grep -q 'unsigned' <<< "$(dane unsigned)"
    for v in timeout unreach servfail nocrypto empty; do
        out="$(dane "$v")"
        check "dane: delv $v is a warn, not a pass and not a registrar fault" \
            eval 'grep -q "⚠ example.com" <<< "$out" && ! grep -q dnssec <<< "$out"'
    done
    mkdir -p "$T/d3b" && cp "$T/d3/dig" "$T/d3/openssl" "$T/d3b/"
    nodelv="$T/d3b:$T/p"  # and PATH minus every dir that has a real delv
    check "dane: without delv a skip line says so" grep -q 'delv(1) not available' \
        <<< "$(DV=ok audit "$ROOT/audits.d/sec/57-mail-dane.sh" "$nodelv:$(tr ':' '\n' <<< "$PATH" | while read -r d; do [ -x "$d/delv" ] || printf '%s:' "$d"; done)")"
    check "dane: unsigned does not hide a mismatch" grep -q '✗ example.com' <<< "$(SPKI=00 dane unsigned)"
else
    skip "dane cases (need GNU csplit)"
fi

# 4) autoconfig: the servers it names must be reachable ones.
printf '<clientConfig><emailProvider><incomingServer type="imap"><port>993</port></incomingServer><outgoingServer type="smtp"><port>%s</port></outgoingServer></emailProvider></clientConfig>' 465 > "$T/ac465"
printf '<clientConfig><emailProvider><incomingServer type="imap"><port>993</port></incomingServer><outgoingServer type="smtp"><port>%s</port></outgoingServer></emailProvider></clientConfig>' 587 > "$T/ac587"
: > "$T/acnone"
fake "$T/c4" dig '[ -n "$NOHOST" ] && exit 0; case "$*" in *"A autoconfig.example.com"*) echo 192.0.2.1 ;; esac'
fake "$T/c4" curl 'case "$*" in *http_code*) printf 200 ;; *-sf*) [ -n "$FAILFETCH" ] && exit 28; cat "$AC" ;; *) cat "$AC" ;; esac'
export NOHOST FAILFETCH
ac() { AC="$1" audit "$ROOT/audits.d/sec/58-mail-autoconfig.sh" "$T/c4:$T/p:$PATH" | grep 'example.com'; }
export AC
check "autoconfig: SMTP on a port not allowed is a warn" grep -q 'ports' <<< "$(ac "$T/ac465")"
check "autoconfig: allowed ports pass" grep -q '✓ host 200' <<< "$(ac "$T/ac587")"
check "autoconfig: 200 without servers is a warn" grep -q 'no-xml' <<< "$(ac "$T/acnone")"
for port in 465 587; do
    printf "<clientConfig>\n<outgoingServer type = 'smtp'>\n<port>\n %s \n</port>\n</outgoingServer></clientConfig>" "$port" > "$T/acodd$port"
done
check "autoconfig: quotes, spaces and line breaks are still read (port not allowed)" grep -q 'sends clients to smtp:465,' <<< "$(AC="$T/acodd465" audit "$ROOT/audits.d/sec/58-mail-autoconfig.sh" "$T/c4:$T/p:$PATH")"
check "autoconfig: quotes, spaces and line breaks are still read (allowed port)" grep -q '✓ host 200' <<< "$(ac "$T/acodd587")"
printf '<clientConfig><outgoingServer type="smtp"><port>465</port><!-- <port>587</port> --></outgoingServer></clientConfig>' > "$T/accomment"
check "autoconfig: a commented-out port does not count" grep -q 'ports' <<< "$(ac "$T/accomment")"
printf '<clientConfig><outgoingServer type="SMTP"><port>587</port></outgoingServer></clientConfig>' > "$T/acbad"
check "autoconfig: an entry it cannot read is a warn" grep -q 'ports' <<< "$(ac "$T/acbad")"
check "autoconfig: .well-known is checked too" grep -q 'ports' <<< "$(NOHOST=1 ac "$T/ac465")"
check "autoconfig: a failed second fetch is a warn" grep -q 'could not fetch' <<< "$(FAILFETCH=1 AC="$T/ac587" audit "$ROOT/audits.d/sec/58-mail-autoconfig.sh" "$T/c4:$T/p:$PATH")"

# 5) relay: unlisted networks in mynetworks and a missing reject are reported.
fake "$T/r5" postconf 'case "$*" in *mynetworks*) echo "$MYN" ;; *-xP*) printf "%s\n" "$MP" ;; *relay_restrictions*) echo "$RELAY" ;; *) echo "$RESTR" ;; esac'
export MP RELAY
relay() { MYN="$1" RESTR="$2" MAIL_RELAY_NETWORKS_OK="${3:-}" audit "$ROOT/audits.d/sec/55-mail-relay.sh" "$T/r5:$PATH"; }
export MYN RESTR MAIL_RELAY_NETWORKS_OK
d_ok='permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination'
check "relay: unlisted network is a warn" grep -q 'WARN.*192.0.2.0/25' <<< "$(relay '127.0.0.0/8, 192.0.2.0/25, [::1]/128' "$d_ok")"
check "relay: listed network passes" grep -q 'PASS.*relay_networks' <<< "$(relay '127.0.0.0/8, 192.0.2.0/25, [::1]/128' "$d_ok" 192.0.2.0/25)"
check "relay: missing reject_unauth_destination is a fail" grep -q 'FAIL.*open relay' <<< "$(relay '127.0.0.0/8' 'permit_mynetworks, permit')"
check "relay: defer present passes" grep -q 'PASS.*open_relay' <<< "$(relay '127.0.0.0/8' "$d_ok")"
check "relay: reject present passes" grep -q 'PASS.*open_relay' <<< "$(relay '127.0.0.0/8' 'permit_sasl_authenticated, reject_unauth_destination')"
check "relay: permit before reject is a fail" grep -q 'FAIL.*open relay' <<< "$(relay '127.0.0.0/8' 'permit, reject_unauth_destination')"
check "relay: no restrictions at all is a warn" grep -q 'WARN.*relay settings unknown' <<< "$(relay '127.0.0.0/8' '')"
check "relay: 127.0.0.1/0 is not localhost" grep -q 'WARN.*127.0.0.1/0' <<< "$(relay '127.0.0.1/0' "$d_ok")"
check "relay: open master.cf override is a fail" grep -q 'FAIL.*on submission' \
    <<< "$(MP='submission/inet/smtpd_recipient_restrictions = permit_mynetworks,permit' relay '127.0.0.0/8' "$d_ok")"
check "relay: open relay-list override is a fail" grep -q 'FAIL.*on submission' \
    <<< "$(RELAY="$d_ok" MP='submission/inet/smtpd_relay_restrictions = permit' relay '127.0.0.0/8' 'permit_mynetworks')"
check "relay: a service overriding both lists open is a fail" grep -q 'FAIL.*on smtp' \
    <<< "$(RELAY="$d_ok" MP=$'smtp/inet/smtpd_relay_restrictions = permit\nsmtp/inet/smtpd_recipient_restrictions = permit' relay '127.0.0.0/8' "$d_ok")"
check "relay: a bare reject guards" grep -q 'PASS.*open_relay' <<< "$(relay '127.0.0.0/8' 'permit_sasl_authenticated, reject')"
check "relay: guarded master.cf override passes" grep -q 'PASS.*open_relay' \
    <<< "$(MP='submission/inet/smtpd_recipient_restrictions = permit_sasl_authenticated,reject_unauth_destination' relay '127.0.0.0/8' "$d_ok")"
mkdir -p "$T/globdir/1" && : > "$T/globdir/1/128"  # what "[::1]/128" globs to
check "relay: [::1]/128 is not globbed against files" \
    eval '! grep -q "WARN" <<< "$(cd "$T/globdir" && relay "127.0.0.0/8, [::1]/128" "$d_ok")"'

# 6) local tools: found outside the install dir, the shipped one wins on a name clash.
mkdir -p "$T/local/x" "$T/local/system"
printf 'main() { echo local-ok; }\n' > "$T/local/x/probe.sh"
lt() { ( set +euo pipefail; export PTBOX_ROOT="$ROOT" PTBOX_LOCAL_TOOLS="$T/local" NO_COLOR=1
         # shellcheck source=/dev/null
         . "$ROOT/lib/common.sh"; . "$ROOT/lib/runner.sh"; "$@" ) 2>&1; }
check "local tools: a tool outside the install dir runs" grep -qx 'local-ok' <<< "$(lt run_tool x/probe)"
check "local tools: listed" grep -q 'x/probe' <<< "$(lt list_tools)"
printf '# a local shadow\n' > "$T/local/system/top-open-files.sh"
check "local tools: the shipped tool wins a name clash" eval '! grep -q "local shadow\|$T/local" <<< "$(lt run_tool system/top-open-files --help)"'
check "local tools: unknown tool still says not found" grep -q 'tool not found' <<< "$(lt run_tool x/nope)"

exit "$fail"

#!/usr/bin/env bash
# Selftest: outside data (mail senders, HTTP headers, DNS records) must stay data.
# Runs locally; the full maillog case needs gawk (skipped without it, runs on a server).
# shellcheck disable=SC2329  # helpers below are called through check()
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

audit() {  # $1 audit file, rest NAME=VALUE → stdout of the audit
    local file="$1"; shift
    (
        set +euo pipefail  # as bin/plesk-audit; under -u the planted names here would abort before running
        export PTBOX_ROOT="$ROOT" NO_COLOR=1 MAIL_GREYLIST_LOG_DIR="$T/log"
        for kv in "$@"; do export "${kv?}"; done
        # shellcheck source=/dev/null
        . "$ROOT/lib/common.sh"
        # shellcheck source=/dev/null
        . "$ROOT/lib/runner.sh"
        _runner_reset_counters
        # shellcheck source=/dev/null
        . "$ROOT/$file"
    ) 2>/dev/null
}

# 1) greylist: a crafted awk result must never reach (( )) — bash guard on its own.
mkdir -p "$T/log" "$T/fake"; : > "$T/log/maillog"
cat > "$T/fake/awk" <<EOF
#!/bin/sh
case "\$*" in
  *mindelay*) cat >/dev/null
    printf '%s\n' 'TOTAL=1' 'DELAYED=1' 'PCT=100.0' 'AVG_DELAYED=x[\$(touch $T/pwned-kv)]' 'P95=1' 'MAX=1' \
      'TOP|a|99999|x[\$(touch $T/pwned-top)]|0' ;;
  *) exec /usr/bin/awk "\$@" ;;
esac
EOF
chmod +x "$T/fake/awk"
for mode in 0 1; do
    audit audits.d/health/44-mail-greylist.sh "PATH=$T/fake:$PATH" "JSON_OUTPUT=$mode" >/dev/null || true
done
check "greylist: TOP field stays data" test ! -e "$T/pwned-top"
check "greylist: KEY=VAL stays data"   test ! -e "$T/pwned-kv"

# 2) greylist end to end with a real maillog (needs gawk: mktime/asort).
if awk 'BEGIN { n = split("b a", x); asort(x); exit !(mktime("2026 01 01 00 00 00") > 0 && x[1] == "a") }' 2>/dev/null; then
    now=$(date +%s)
    stamp() { date -d "@$1" '+%b %e %H:%M:%S'; }
    {
        echo "$(stamp $((now-600))) host psa-pc-remote[1]: ABCDEF1234: from=<\"x@a|99999|x[\$(touch $T/pwned-log)]|0\"@evil.example> to=<u@local.example>"
        echo "$(stamp $((now-300))) host postfix/pipe[2]: ABCDEF1234: to=<u@local.example>, relay=plesk_virtual, status=sent (delivered via plesk_virtual service)"
    } > "$T/log/maillog"
    o="$(audit audits.d/health/44-mail-greylist.sh JSON_OUTPUT=0 || true)"
    check "greylist maillog: sender stays data" test ! -e "$T/pwned-log"
    check "greylist maillog: sender domain reduced to host characters" grep -q 'a_99999_x' <<< "$o"
else
    echo "skip greylist maillog case (no gawk)"
fi

# 3) control characters from outside data: valid JSON, no escape sequences on the terminal.
emit_one() {  # $1 JSON_OUTPUT
    (
        export PTBOX_ROOT="$ROOT" NO_COLOR=1 JSON_OUTPUT="$1"
        # shellcheck source=/dev/null
        . "$ROOT/lib/common.sh"
        _JSON_FIRST=1
        emit "t.ctrl" "high" "warn" $'XFO \x01\x1b[2J value' $'fix \x07'
        table_init "A"; table_row $'cell \x1b]0;title\x07'; table_render
    )
}
json_ok() { emit_one 1 | python3 -c 'import json,sys; json.loads(sys.stdin.read())' 2>/dev/null; }
no_esc()  { ! grep -q $'\x1b' <<< "$(emit_one 0)"; }
colour_cell() {  # $1 cell → rendered table
    (
        export PTBOX_ROOT="$ROOT" NO_COLOR=1 JSON_OUTPUT=0
        # shellcheck source=/dev/null
        . "$ROOT/lib/common.sh"
        table_init "A"; table_row "$1"; table_render
    )
}
keeps_colour() { grep -qF $'\e[32mok\e[0m' <<< "$(colour_cell $'\e[32mok\e[0m')"; }
no_esc_mixed() { ! grep -q $'\x1b' <<< "$(colour_cell $'\e[32mok\e[0m\e]0;title\a')"; }
check "own colour codes in table cells survive" keeps_colour
check "colour plus foreign escape: no ESC at all" no_esc_mixed
check "emit JSON with control characters parses" json_ok
check "terminal output free of control characters" no_esc

# 3b) the notifier must survive invalid UTF-8 from outside data and still report the real finding.
mkdir -p "$T/nbin"
printf '#!/bin/sh\nprintf '"'"'{"results":[{"id":"sec.web.headers.x","severity":"high","status":"fail","message":"XFO caf\\351","fix":""}]}'"'"'\n' > "$T/nbin/plesk-sec-audit"
printf '#!/bin/sh\necho '"'"'{"results":[{"id":"h.ok","severity":"info","status":"pass","message":"ok","fix":""}]}'"'"'\n' > "$T/nbin/plesk-audit"
chmod +x "$T/nbin/"*
notify_ok() {
    local out
    out="$(PATH="$T/nbin:$PATH" PTBOX_NOTIFY_MAILTO=a@example.com PTBOX_NOTIFY_STATE="$T/state" \
        bash "$ROOT/bin/plesk-audit-notify" --dry-run 2>&1)"
    grep -q 'sec.web.headers.x' <<< "$out" && ! grep -q 'AUDIT-ERROR' <<< "$out"
}
check "notifier reports a finding despite invalid UTF-8" notify_ok

# 4) SPF tokens are not glob patterns (root would expand them against the filesystem).
eval "$(sed -n '/^_spf_authorizes() {/,/^}/p' "$ROOT/audits.d/health/42-mail-hygiene.sh")"
declare -F _spf_authorizes >/dev/null || bad "_spf_authorizes not found: SPF cases below would pass blind"
export SERVER_V4=(192.0.2.10) SERVER_V6=()  # read by _spf_authorizes
mkdir -p "$T/cwd"; : > "$T/cwd/ip4:192.0.2.10"
if (cd "$T/cwd" && _spf_authorizes 'v=spf1 ip4:192.0.2.1? -all' example.com); then
    bad "SPF token was glob-expanded"
else
    ok "SPF tokens are taken literally"
fi

# 5) SPF a:/mx: names come from foreign DNS: a name like "-f<file>" must not become a dig option
#    (dig -f reads a batch file as root and sends its lines out as queries).
mkdir -p "$T/dbin"
cat > "$T/dbin/dig" <<'DIG'
#!/bin/bash
# Minimal dig option parser: -q/-t take the next word; any other "-f…" is the batch-file option.
# An MX query answers with a hostile exchange name, so the per-MX A/AAAA lookups run too.
while (( $# )); do
    case "$1" in -q|-t) [[ "$1 $2" == "-t MX" ]] && echo '10 -f/etc/hostname.'; shift ;; -f*) : > "${MARK:?}" ;; esac
    shift
done
DIG
chmod +x "$T/dbin/dig"
for spf in 'v=spf1 a:-f/etc/hostname -all' 'v=spf1 mx:-f/etc/hostname -all'; do
    (PATH="$T/dbin:$PATH" MARK="$T/dig-f" _spf_authorizes "$spf" example.com) || true
done
check "SPF a:/mx: names are never dig options" test ! -e "$T/dig-f"

# 6) a hanging audit is named as such in the mail, not as a JSON error.
mkdir -p "$T/tbin"; cp "$T/nbin/plesk-audit" "$T/tbin/"
printf '#!/bin/sh\nexit 124\n' > "$T/tbin/plesk-sec-audit"; chmod +x "$T/tbin/plesk-sec-audit"
timeout_named() {
    grep -q 'sec audit produced no usable result: timed out' <<< "$(PATH="$T/tbin:$PATH" \
        PTBOX_NOTIFY_MAILTO=a@example.com PTBOX_NOTIFY_STATE="$T/state2" \
        bash "$ROOT/bin/plesk-audit-notify" --dry-run 2>&1)"
}
check "notifier names a timed-out audit" timeout_named

# 7) HSTS max-age from a customer header: quoted, upper case or absurdly long still parse.
hsts_pass() {
    (
        # shellcheck source=/dev/null
        . "$ROOT/lib/common.sh"
        eval "$(sed -n '/^_grade_hsts() {/,/^}/p' "$ROOT/audits.d/sec/52-web-security-headers.sh")"
        export WEB_HEADERS_HSTS_MIN_DAYS=180 NO_COLOR=1
        _grade_hsts "$1"
        [[ "$H_HSTS_STATUS" == pass ]]
    ) 2>/dev/null
}
check "HSTS quoted max-age"    hsts_pass 'max-age="31536000"; includeSubDomains'
check "HSTS upper-case MAX-AGE" hsts_pass 'MAX-AGE=31536000'
check "HSTS 19-digit max-age (2^63)" hsts_pass 'max-age=9223372036854775808'
check "HSTS low max-age is not a pass" eval '! hsts_pass "max-age=300"'
check "HSTS zero-padded low max-age is not a pass" eval '! hsts_pass "max-age=0000000000000000300"'
check "HSTS max-age=0 is not a pass" eval '! hsts_pass "max-age=0"'

exit "$fail"

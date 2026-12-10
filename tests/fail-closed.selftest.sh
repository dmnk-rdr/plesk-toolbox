#!/usr/bin/env bash
# Selftest: a check that cannot look must never read as PASS or as "resolved".
# Every case pairs a blind state (must not pass) with a seeing one (must pass).
# Runs locally with fake commands on PATH; needs /etc/ssh/sshd_config to exist (case 3).
# shellcheck disable=SC2329,SC2016,SC2030,SC2031  # helpers run through check(); eval strings expand later on purpose; PATH is set per subshell on purpose
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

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
fake() {  # fake <dir> <name> <sh body>
    mkdir -p "$1"; printf '#!/bin/sh\n%s\n' "$3" > "$1/$2"; chmod +x "$1/$2"
}

# 1) updates: apt failing, or a kernel update that plain "upgrade" keeps back.
fake "$T/apt-broken" apt-get 'exit 100'
fake "$T/apt-held" apt-get 'case "$*" in *dist-upgrade*) echo "Inst linux-image-amd64 [6.1.0-1] (6.1.0-2 Debian-Security:12/stable-security [amd64])";; esac'
fake "$T/apt-clean" apt-get 'exit 0'
u() { audit "$ROOT/audits.d/sec/12-system-updates.sh" "$1:$PATH"; }
check "updates: apt failing is not a pass" eval '! grep -q "\[PASS\]" <<< "$(u "$T/apt-broken")"'
check "updates: held-back security update is seen" grep -q '\[FAIL\].*1 security' <<< "$(u "$T/apt-held")"
mkdir -p "$T/dnf-broken"; for c in awk grep; do ln -s "$(command -v "$c")" "$T/dnf-broken/$c"; done
fake "$T/dnf-broken" dnf 'exit 1'
check "updates: dnf failing is not a pass" eval '! grep -q "\[PASS\]" <<< "$(audit "$ROOT/audits.d/sec/12-system-updates.sh" "$T/dnf-broken")"'
check "updates: nothing pending passes" grep -q '\[PASS\].*no pending' <<< "$(u "$T/apt-clean")"

# 2) ports: an empty or failing ss is blindness.
fake "$T/ss-none" ss 'exit 1'
fake "$T/ss-ok" ss 'echo "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"'
p() { audit "$ROOT/audits.d/sec/20-network-ports.sh" "$1:$PATH"; }
check "ports: no ss output is not a pass" eval '! grep -q "\[PASS\].*whitelist" <<< "$(p "$T/ss-none")"'
check "ports: a whitelisted port passes" grep -q '\[PASS\].*whitelist' <<< "$(p "$T/ss-ok")"

# 3) ssh: without sshd -T there is no file grep (it misses Include drop-ins).
mkdir -p "$T/nosshd"
for c in awk sed grep tr cat; do ln -s "$(command -v "$c")" "$T/nosshd/$c"; done
fake "$T/sshd-ok" sshd 'printf "permitrootlogin no\npasswordauthentication no\n"'
s() { audit "$ROOT/audits.d/sec/10-system-ssh.sh" "$1"; }
check "ssh: no sshd says so, no pass" grep -q 'sshd not on PATH' <<< "$(s "$T/nosshd")"
check "ssh: no sshd is not a pass" eval '! grep -q "\[PASS\]" <<< "$(s "$T/nosshd")"'
check "ssh: effective settings pass" grep -q '\[PASS\].*PasswordAuthentication=no' <<< "$(s "$T/sshd-ok:$PATH")"

# 4) domain cap: a loop that stopped at its cap says so; one that skipped on purpose does not.
cap() {
    ( . "$ROOT/lib/common.sh"; export NO_COLOR=1 X_MAX=2; cap_note sec.x "$1" "$2" X_MAX ) 2>/dev/null
}
check "cap: stopped at the cap warns" grep -q 'stopped at the cap of 2 of 3' <<< "$(cap 2 3)"
check "cap: all checked is a pass row" eval 'grep -q "\[PASS\].*all 2 domains" <<< "$(cap 2 2)"'
check "cap: skipped domains below the cap do not warn" eval '! grep -q "stopped at the cap" <<< "$(cap 1 3)"'

# 5) DKIM: an unreadable signing key must not pass the DNS compare.
openssl genrsa -out "$T/key.pem" 2048 2>/dev/null
pub="$(openssl rsa -in "$T/key.pem" -pubout 2>/dev/null | awk '/-----BEGIN /{f=1;next} /-----END /{f=0} f' | tr -d '\n')"
fake "$T/dig" dig "echo '\"v=DKIM1; k=rsa; p=$pub\"'"
dkim() {
    (
        set +euo pipefail  # as bin/plesk-audit
        export PATH="$T/dig:$PATH" NO_COLOR=1 DKIM_SELECTOR=default
        eval "$(grep -E '^: "\$\{MAIL_DKIM_[A-Z_]+:=' "$ROOT/audits.d/health/42-mail-hygiene.sh")"
        # shellcheck source=/dev/null
        . "$ROOT/lib/common.sh"
        eval "$(sed -n '/^_dkim_dns_p() {/,/^}/p; /^_pem_body() {/,/^}/p; /^_rsa_bits() {/,/^}/p; /^_grade_dkim() {/,/^}/p' \
            "$ROOT/audits.d/health/42-mail-hygiene.sh")"
        _plesk_dkim_key_path() { echo "$KEY"; }
        DKIM_STATUS=pass; _grade_dkim example.com; echo "$DKIM_STATUS"
    ) 2>/dev/null
}
printf 'not a key\n' > "$T/garbage.pem"
check "dkim: unreadable key is a warn, not a pass" eval '[[ "$(KEY="$T/garbage.pem" dkim)" == warn ]]'
check "dkim: matching key passes" eval '[[ "$(KEY="$T/key.pem" dkim)" == pass ]]'

# 6) panel cert: an unreadable cert must not pass with an empty subject.
fake "$T/plesk" plesk 'exit 0'
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=panel.example.com -keyout /dev/null -out "$T/good.pem" 2>/dev/null
pc() {
    sed "s|/usr/local/psa/admin/conf/httpsd.pem|$1|" "$ROOT/audits.d/sec/30-plesk-panel.sh" > "$T/30.sh"
    audit "$T/30.sh" "$T/plesk:$PATH" | grep 'panel_cert\|panel cert'
}
check "panel cert: unreadable is not a pass" eval '! grep -q "\[PASS\]" <<< "$(pc "$T/garbage.pem")"'
check "panel cert: real cert passes" grep -q '\[PASS\].*panel.example.com' <<< "$(pc "$T/good.pem")"

# 7) notifier: a check that could look and now cannot is UNVERIFIED, never "resolved".
mkdir -p "$T/nb"
printf '#!/bin/sh\ncat "%s/sec.json"; exit 1\n' "$T" > "$T/nb/plesk-sec-audit"
printf '#!/bin/sh\ncat "%s/health.json"; exit 1\n' "$T" > "$T/nb/plesk-audit"
printf '#!/bin/sh\ncat > /dev/null\n' > "$T/nb/sendmail"
chmod +x "$T/nb/"*
js() { printf '{"results":[%s]}' "$1"; }
r() { printf '{"id":"%s","severity":"high","status":"%s","message":"m"}' "$1" "$2"; }
notify() {  # $1 sec items, $2 health items, rest: notifier options
    js "$1" > "$T/sec.json"; js "$2" > "$T/health.json"; shift 2
    PATH="$T/nb:$PATH" PTBOX_NOTIFY_MAILTO=a@example.com PTBOX_NOTIFY_STATE="$T/nstate/state" \
        bash "$ROOT/bin/plesk-audit-notify" "$@" 2>&1
}
H="$(r health.disk pass)"
notify "$(r sec.dane.x pass),$(r sec.tls.y fail)" "$H" > /dev/null          # day 1: x seen, y broken
check "notify: known state written" grep -q $'sec.dane.x\tpass' "$T/nstate/audit-known.tsv"
notify "$(r sec.dane.x pass),$(r sec.new.z pass)" "$H" --dry-run > /dev/null
check "notify: --dry-run records nothing" eval '! grep -q sec.new.z "$T/nstate/audit-known.tsv"'
notify "$(r sec.dane.x pass),$(r sec.tls.y fail),$(r sec.new.z skip)" "$H" > /dev/null
check "notify: a check never seen (only skip) is not recorded" eval '! grep -q sec.new.z "$T/nstate/audit-known.tsv"'
out="$(notify "$(r sec.dane.x skip)" "$H" --dry-run)"                           # day 2: x blind, y gone
check "notify: pass that turned skip is UNVERIFIED" grep -q 'UNVERIFIED.*sec.dane.x' <<< "$out"
check "notify: fail that vanished is UNVERIFIED" grep -q 'UNVERIFIED.*sec.tls.y' <<< "$out"
check "notify: blind checks are not 'all clear'" eval '! grep -q "all clear" <<< "$out"'
out="$(notify "$(r sec.dane.x pass),$(r sec.tls.y pass)" "$H" --dry-run)"       # day 2': both seen again
check "notify: checks that see again are not UNVERIFIED" eval '! grep -q UNVERIFIED <<< "$out"'
out="$(notify "" "$H" --dry-run)"                                               # sec audit broke
check "notify: a broken audit is one AUDIT-ERROR, not a flood" \
    eval 'grep -q AUDIT-ERROR <<< "$out" && ! grep -q UNVERIFIED <<< "$out"'
rm -rf "$T/nstate"
notify "$(r sec.dane.x pass)" "$H" > /dev/null                                  # quiet first run: no mail
check "notify: a quiet run (no mail) still records what it saw" grep -q $'sec.dane.x\tpass' "$T/nstate/audit-known.tsv"
mv "$T/nstate/audit-known.tsv" "$T/kn"; mkdir "$T/nstate/audit-known.tsv"
check "notify: unreadable known state is an AUDIT-ERROR" grep -q 'AUDIT-ERROR.*known-state' <<< "$(notify "$(r sec.dane.x pass)" "$H" --dry-run)"
rmdir "$T/nstate/audit-known.tsv"; mv "$T/kn" "$T/nstate/audit-known.tsv"
check "notify: then going blind is UNVERIFIED" grep -q 'UNVERIFIED.*sec.dane.x' <<< "$(notify "$(r sec.dane.x skip)" "$H" --dry-run)"

exit "$fail"

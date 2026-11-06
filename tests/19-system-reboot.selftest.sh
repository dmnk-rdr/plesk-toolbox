#!/usr/bin/env bash
# Selftest for audits.d/health/19-system-reboot.sh — runs locally, no panel.
# Every warn the notify run must mail is "warn high"; low warns are not mailed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
touch "$T/hook"

age() {  # $1 file, $2 age in minutes — exact mtime, portable (BSD and GNU touch differ)
    python3 -c 'import os,sys,time; t=time.time()-int(sys.argv[2])*60; os.utime(sys.argv[1],(t,t))' "$1" "$2"
}
run() {  # env overrides as NAME=VALUE args → "id status severity|message"
    (
        export PTBOX_ROOT="$ROOT" JSON_OUTPUT=1 NO_COLOR=1 \
            REBOOT_REQUIRED_FILE="$T/flag" REBOOT_FIRST_SEEN_FILE="$T/seen" REBOOT_FLAG_HOOKS="$T/hook"
        for kv in "$@"; do export "${kv?}"; done
        # shellcheck source=/dev/null
        . "$ROOT/lib/common.sh"
        # shellcheck source=/dev/null
        . "$ROOT/lib/runner.sh"
        _runner_reset_counters
        # shellcheck source=/dev/null
        . "$ROOT/audits.d/health/19-system-reboot.sh"
    ) | python3 -c '
import sys, json, re
for m in re.finditer(r"\{[^{}]*\}", sys.stdin.read()):
    d = json.loads(m.group(0))
    if "id" in d and "status" in d:
        print("%s %s %s|%s" % (d["id"], d["status"], d.get("severity", ""), d.get("message", "")))'
}
expect() {  # $1 name, $2 output, $3 regex
    if grep -qE "^$3" <<< "$2"; then echo "ok   $1"; else echo "FAIL $1 — expected /$3/, got: $2"; fail=1; fi
}
reset() { rm -f "$T/flag" "$T/flag.pkgs" "$T/seen"; }
D=1440  # minutes per day

reset
o="$(run)"
expect "no flag + hook present is a pass"         "$o" "health.system.reboot_pending pass info\|"
o="$(run REBOOT_FLAG_HOOKS="$T/no-hook $T/no-hook2")"
expect "no flag + no hook is a skip, not a pass"  "$o" "health.system.reboot_pending skip info\|cannot tell"

touch "$T/seen"; run >/dev/null
if [[ -e "$T/seen" ]]; then echo "FAIL stale marker without flag is removed"; fail=1; else echo "ok   stale marker without flag is removed"; fi

reset; touch "$T/flag"; printf 'linux-image-6.1.0-54-amd64\n' > "$T/flag.pkgs"
o="$(run)"
expect "fresh pending is a low warn"              "$o" "health.system.reboot_pending warn low\|.*linux-image-6.1.0-54-amd64"
if [[ -e "$T/seen" ]]; then echo "ok   first sighting writes the marker"; else echo "FAIL first sighting writes the marker"; fail=1; fi

# The alarm must not turn into an "all clear" when a later kernel install touches the flag again.
reset; touch "$T/flag"; touch "$T/seen"; age "$T/seen" $((8*D))
o="$(run)"
expect "new kernel does not reset the age"        "$o" "health.system.reboot_pending warn high\|reboot pending for more than 7 days"

# Exact boundary at REBOOT_PENDING_WARN_DAYS (default 7).
reset; touch "$T/flag"; touch "$T/seen"; age "$T/seen" $((7*D+60))
o="$(run)"
expect "7 days + 1 h is high"                     "$o" "health.system.reboot_pending warn high\|"
age "$T/seen" $((7*D-60))
o="$(run)"
expect "7 days - 1 h is low"                      "$o" "health.system.reboot_pending warn low\|"
o="$(run REBOOT_PENDING_WARN_DAYS=3)"
expect "threshold is read (3 days)"               "$o" "health.system.reboot_pending warn high\|.*more than 3 days"
o="$(run REBOOT_PENDING_WARN_DAYS=08)"
expect "leading zero is decimal, not octal"       "$o" "health.system.reboot_pending warn low\|"

# Marker cannot be written (non-root run): fall back to the flag's own age.
reset; touch "$T/flag"; age "$T/flag" $((9*D))
o="$(run REBOOT_FIRST_SEEN_FILE="$T/missing-dir/seen")"
expect "unwritable marker falls back to flag age" "$o" "health.system.reboot_pending warn high\|reboot pending for more than 7 days.*unknown packages"

reset; touch "$T/flag"
for bad in abc 1.5 -3 999999 ''; do
    o="$(run REBOOT_PENDING_WARN_DAYS="$bad")"
    if [[ -z "$bad" ]]; then  # empty means "use the default"
        expect "empty threshold falls back to 7"  "$o" "health.system.reboot_pending warn low\|.*up to 7 days"
    else
        expect "bad threshold '$bad' is high, not low" "$o" "health.system.reboot_pending warn high\|.*not a whole number"
    fi
done

exit "$fail"

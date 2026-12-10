# audits.d/sec/12-system-updates.sh - pending security updates
section "security: package updates"

if command -v apt-get >/dev/null 2>&1; then
    # -s simulation, no locking, no network fetch. dist-upgrade: plain upgrade keeps
    # back packages that need new dependencies, kernel updates among them.
    if ! out="$(apt-get -s -o Debug::NoLocking=true dist-upgrade 2>/dev/null)"; then
        emit "sec.system.updates_security" "high" "warn" "apt-get simulation failed: pending updates unknown" \
            "run: apt-get -s dist-upgrade"
        return 0
    fi
    total="$(awk '/^Inst/ {c++} END {print c+0}' <<< "$out")"
    security="$(awk '/^Inst.*-security/ {c++} END {print c+0}' <<< "$out")"
    if (( security > 0 )); then
        emit "sec.system.updates_security" "high" "fail" \
            "${security} security updates pending" \
            "review: apt-get update && apt-get -s full-upgrade, then apply"
    elif (( total > 0 )); then
        emit "sec.system.updates_security" "low" "warn" \
            "${total} non-security updates pending"
    else
        emit "sec.system.updates_security" "high" "pass" "no pending updates"
    fi
elif command -v dnf >/dev/null 2>&1; then
    if ! out="$(dnf -q updateinfo list security 2>/dev/null)"; then
        emit "sec.system.updates_security" "high" "warn" "dnf updateinfo failed: pending updates unknown"
    elif [[ -n "$out" ]]; then
        count="$(grep -c . <<< "$out")"
        emit "sec.system.updates_security" "high" "fail" \
            "${count} security updates pending" \
            "run: dnf upgrade --security"
    else
        emit "sec.system.updates_security" "high" "pass" "no pending security updates"
    fi
else
    emit "sec.system.updates_security" "medium" "skip" "no supported package manager found"
fi

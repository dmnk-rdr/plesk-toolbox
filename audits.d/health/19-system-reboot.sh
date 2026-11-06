# audits.d/health/19-system-reboot.sh - installed updates waiting for a reboot
# shellcheck shell=bash
section "health: pending reboot"

: "${REBOOT_REQUIRED_FILE:=/run/reboot-required}"
# Remembers when THIS check first saw the flag. Every kernel install touches the flag itself, so its
# mtime would reset the age and turn a mailed alarm into an "all clear". /run is tmpfs: a reboot clears both.
: "${REBOOT_FIRST_SEEN_FILE:=/run/plesk-toolbox-reboot-first-seen}"
# What creates the flag: Debian's unattended-upgrades kernel hook, Ubuntu's update-notifier.
: "${REBOOT_FLAG_HOOKS:=/etc/kernel/postinst.d/unattended-upgrades /usr/share/update-notifier/notify-reboot-required}"
: "${REBOOT_PENDING_WARN_DAYS:=7}"

_reboot_hook_present() {
    local h
    for h in $REBOOT_FLAG_HOOKS; do [[ -e "$h" ]] && return 0; done
    return 1
}

if [[ ! -e "$REBOOT_REQUIRED_FILE" ]]; then
    rm -f "$REBOOT_FIRST_SEEN_FILE" 2>/dev/null || true   # flag removed by hand: start the next count fresh
    if _reboot_hook_present; then
        emit "health.system.reboot_pending" "info" "pass" "no reboot pending"
    else
        # No flag because nothing writes one is not "no reboot pending".
        emit "health.system.reboot_pending" "info" "skip" \
            "cannot tell: nothing on this host writes ${REBOOT_REQUIRED_FILE} (none of: ${REBOOT_FLAG_HOOKS})"
    fi
else
    pkgs="$(tr '\n' ' ' 2>/dev/null < "${REBOOT_REQUIRED_FILE}.pkgs" || true)"
    pkgs="${pkgs:-unknown packages}"
    pkgs="${pkgs% }"
    # Unwritable marker (non-root run): fall back to the flag's own mtime, i.e. "since the last update".
    since="$REBOOT_FIRST_SEEN_FILE"
    [[ -e "$since" ]] || touch "$since" 2>/dev/null || since="$REBOOT_REQUIRED_FILE"
    if [[ ! "$REBOOT_PENDING_WARN_DAYS" =~ ^[0-9]{1,5}$ ]]; then
        # A bad threshold must not silently downgrade the alarm to low.
        emit "health.system.reboot_pending" "high" "warn" \
            "reboot pending, age not checked: REBOOT_PENDING_WARN_DAYS='${REBOOT_PENDING_WARN_DAYS}' is not a whole number of days — ${pkgs}" \
            "fix REBOOT_PENDING_WARN_DAYS in /etc/plesk-toolbox.conf"
    elif ! found="$(find "$since" -mmin +$(( 10#$REBOOT_PENDING_WARN_DAYS * 1440 )) 2>&1)"; then
        emit "health.system.reboot_pending" "high" "warn" \
            "reboot pending, age not checked: find failed on ${since}: ${found} — ${pkgs}"
    elif [[ -n "$found" ]]; then
        emit "health.system.reboot_pending" "high" "warn" \
            "reboot pending for more than ${REBOOT_PENDING_WARN_DAYS} days (running kernel $(uname -r)): ${pkgs}" \
            "reboot; is the weekly window active? systemctl list-timers plesk-patch-reboot.timer"
    else
        emit "health.system.reboot_pending" "low" "warn" \
            "reboot pending for up to ${REBOOT_PENDING_WARN_DAYS} days: ${pkgs}" \
            "next weekly window: systemctl list-timers plesk-patch-reboot.timer"
    fi
fi

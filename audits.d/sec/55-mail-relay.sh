# shellcheck shell=bash
# audits.d/sec/55-mail-relay.sh — who may send mail through this server without logging in
#
# Postfix relays for every address in mynetworks, no login asked. Plesk adds each entry of
# its mail server "white list" there, which reads like a spam allowlist but is a relay grant.
section "security: mail relay"

# Networks allowed to relay on purpose (CIDR as postconf prints it, space-separated).
: "${MAIL_RELAY_NETWORKS_OK:=}"

if ! command -v postconf >/dev/null 2>&1; then
    emit "sec.mail.relay" "medium" "skip" "postconf(1) not available"
    return 0
fi

# Postfix runs smtpd_relay_restrictions, then smtpd_recipient_restrictions; mail passes when
# neither rejects. A list guards when reject/defer_unauth_destination (or a bare reject/defer)
# comes before a bare "permit". A service relays openly when neither of ITS lists guards: a
# master.cf -o override replaces the main.cf list for that service only. -x expands $names.
_guards() { tr ',' ' ' <<< "$1" | awk '{ for (i = 1; i <= NF; i++) { if ($i ~ /^(reject|defer)(_unauth_destination)?$/) { print 1; exit } if ($i == "permit") exit } }'; }
if ! relay_l="$(postconf -xh smtpd_relay_restrictions 2>/dev/null)" \
        || ! rcpt_l="$(postconf -xh smtpd_recipient_restrictions 2>/dev/null)" \
        || [[ -z "$relay_l$rcpt_l" ]]; then
    emit "sec.mail.open_relay" "high" "warn" "postconf gave no restrictions: relay settings unknown"
else
    open=""
    [[ -n "$(_guards "$relay_l")$(_guards "$rcpt_l")" ]] || open="smtpd "
    overrides="$(postconf -xP 2>/dev/null | grep -E '^[^/ ]+/[^/ ]+/smtpd_(relay|recipient)_restrictions =')"
    while IFS= read -r svc; do
        [[ -n "$svc" ]] || continue
        r="$relay_l"; c="$rcpt_l"
        while IFS= read -r line; do
            v="${line#* =}"; v="${v# }"
            case "$line" in
                "$svc/smtpd_relay_restrictions ="*)     r="$v" ;;
                "$svc/smtpd_recipient_restrictions ="*) c="$v" ;;
            esac
        done <<< "$overrides"
        [[ -n "$(_guards "$r")$(_guards "$c")" ]] || open+="${svc%%/*} "
    done < <(cut -d/ -f1-2 <<< "$overrides" | sort -u)
    if [[ -n "$open" ]]; then
        emit "sec.mail.open_relay" "critical" "fail" "open relay: no reject_unauth_destination before permit on ${open% }" \
            "add reject_unauth_destination before any permit in smtpd_relay_restrictions"
    else
        emit "sec.mail.open_relay" "high" "pass" "foreign destinations need a login or mynetworks"
    fi
fi

if ! nets="$(postconf -xh mynetworks 2>/dev/null)" || [[ -z "$nets" ]]; then
    emit "sec.mail.relay_networks" "high" "warn" "postconf gave no mynetworks: relay networks unknown"
    return 0
fi
# read -a, not an unquoted loop: "[::1]/128" would glob against the working directory.
read -ra entries <<< "${nets//,/ }"
extra=""
for n in "${entries[@]}"; do
    case "$n" in
        "[::1]"|"[::1]/128"|"[::ffff:127.0.0.0]/104") continue ;;
        127.*) [[ "$n" != */* || "${n##*/}" =~ ^([89]|[12][0-9]|3[0-2])$ ]] && continue ;;
    esac
    [[ " $MAIL_RELAY_NETWORKS_OK " == *" $n "* ]] && continue
    extra+="${n} "
done
if [[ -n "$extra" ]]; then
    emit "sec.mail.relay_networks" "high" "warn" "mynetworks lets these relay without login: ${extra% }" \
        "remove them (Plesk: Mail Server Settings, white list) or list them in MAIL_RELAY_NETWORKS_OK"
else
    emit "sec.mail.relay_networks" "high" "pass" "relay without login only for localhost and listed networks"
fi

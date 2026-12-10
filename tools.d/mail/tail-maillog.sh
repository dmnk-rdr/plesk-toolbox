# tools.d/mail/tail-maillog.sh - tail mail log, optionally filtered by domain
# Usage: plesk-tool mail/tail-maillog [domain]

main() {
    local domain="${1:-}"
    local log=""
    for f in /var/log/mail.log /var/log/maillog /var/log/messages; do
        [[ -r "$f" ]] && { log="$f"; break; }
    done

    if [[ -z "$log" ]]; then
        printf 'no readable mail log found\n' >&2
        return 1
    fi

    section "tail: ${log}${domain:+ (filter: $domain)}"
    # The log holds senders' raw bytes (syslog-ng passes ESC through): no control
    # characters reach the terminal. grep -a: a line with invalid UTF-8 must not vanish.
    if [[ -n "$domain" ]]; then
        tail -F "$log" | grep -a --line-buffered -iF -- "$domain" | sed -u 's/[[:cntrl:]]/?/g'
    else
        tail -F "$log" | sed -u 's/[[:cntrl:]]/?/g'
    fi
}

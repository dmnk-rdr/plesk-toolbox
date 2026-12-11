# lib/runner.sh - shared loader for audits.d/ and tools.d/ modules
[[ -n "${__PTBOX_RUNNER_LOADED:-}" ]] && return 0
__PTBOX_RUNNER_LOADED=1

: "${PTBOX_ROOT:=/opt/plesk-toolbox}"
# Own tools outside the install dir: found like tools.d/, kept across reinstalls.
: "${PTBOX_LOCAL_TOOLS:=/usr/local/lib/plesk-toolbox/tools.d}"

# _runner_reset_counters
_runner_reset_counters() {
    _CNT_PASS=0; _CNT_FAIL=0; _CNT_WARN=0; _CNT_SKIP=0
    _JSON_FIRST=1
}

# run_audit_dir <absolute-dir> [filter-glob]
# Sources every NN-*.sh under the directory (sorted), in the current shell.
run_audit_dir() {
    local dir="$1" filter="${2:-*.sh}"
    local f
    [[ -d "$dir" ]] || { printf '  (no checks in %s)\n' "$dir" >&2; return 0; }
    shopt -s nullglob
    for f in "$dir"/$filter; do
        [[ -f "$f" ]] || continue
        # shellcheck disable=SC1090
        . "$f"
    done
    shopt -u nullglob
}

# run_audit_profile <profile>
# Profile shorthand:
#   (empty)        — full audit (sec + health)
#   sec | health   — that pillar only
#   sec/<group>    — group within a pillar (filters NN-<group>-*.sh)
#   <group>        — group across all pillars (e.g. "mail" → sec/mail + health/mail)
run_audit_profile() {
    local profile="${1:-}"
    local base="${PTBOX_ROOT}/audits.d"
    [[ -z "$profile" ]] && {
        run_audit_dir "${base}/sec"
        run_audit_dir "${base}/health"
        return
    }
    local pillar="${profile%%/*}"
    local group="${profile#*/}"
    [[ "$pillar" == "$group" ]] && group=""

    # Cross-pillar group shorthand: any bare token that isn't sec|health.
    if [[ -z "$group" && "$pillar" != "sec" && "$pillar" != "health" ]]; then
        local p
        for p in sec health; do
            [[ -d "${base}/${p}" ]] || continue
            run_audit_dir "${base}/${p}" "*-${pillar}-*.sh"
        done
        return
    fi

    if [[ -z "$group" ]]; then
        run_audit_dir "${base}/${pillar}"
    else
        run_audit_dir "${base}/${pillar}" "*-${group}-*.sh"
    fi
}

# list_audits [pillar]
list_audits() {
    local pillar="${1:-}" base="${PTBOX_ROOT}/audits.d"
    local dir files f
    if [[ -n "$pillar" ]]; then
        dir="${base}/${pillar}"
        [[ -d "$dir" ]] || { echo "(no audits in $dir)"; return 1; }
        printf '%s:\n' "$pillar"
        for f in "$dir"/*.sh; do
            [[ -f "$f" ]] && printf '  %s\n' "$(basename "$f" .sh)"
        done
        return 0
    fi
    for p in sec health; do
        dir="${base}/${p}"
        [[ -d "$dir" ]] || continue
        printf '%s:\n' "$p"
        for f in "$dir"/*.sh; do
            [[ -f "$f" ]] && printf '  %s\n' "$(basename "$f" .sh)"
        done
    done
}

# run_tool <group/name> <args...>
run_tool() {
    local spec="$1"; shift || true
    [[ -z "$spec" ]] && { echo "usage: plesk-tool <group>/<name> [args...]" >&2; return 2; }
    # Resolve group/name to a file: own tools first, then local ones; extension optional.
    local path="" base cand
    for base in "${PTBOX_ROOT}/tools.d" "$PTBOX_LOCAL_TOOLS"; do
        for cand in "${base}/${spec}.sh" "${base}/${spec}"; do
            [[ -f "$cand" ]] && { path="$cand"; break 2; }
        done
    done
    [[ -n "$path" ]] || { printf 'tool not found: %s\n' "$spec" >&2; return 2; }
    _PTBOX_TOOL_ARGS="$*"
    # shellcheck disable=SC1090
    . "$path"

    # --help / -h short-circuit: every tool gets help-for-free if it defines
    # a usage() function. Fall back to the leading comment block of the file
    # so even tools without usage() print *something* useful.
    local a
    for a in "$@"; do
        case "$a" in
            --help|-h)
                if declare -F usage >/dev/null; then
                    usage
                else
                    # Fall back: print the leading comment block so even
                    # tools without an explicit usage() function give the
                    # operator something to read.
                    awk '/^[^#]/ && NR>1 {exit} /^#/ {sub(/^# ?/,""); print}' "$path"
                    printf '\n(no detailed usage block — see source: %s)\n' "$path"
                fi
                return 0 ;;
        esac
    done

    if declare -F main >/dev/null; then
        main "$@"
    else
        printf 'tool %s missing main() function\n' "$spec" >&2
        return 2
    fi
}

# list_tools
list_tools() {
    local base group f
    [[ -d "${PTBOX_ROOT}/tools.d" || -d "$PTBOX_LOCAL_TOOLS" ]] || { echo "(no tools installed)"; return 0; }
    for base in "${PTBOX_ROOT}/tools.d" "$PTBOX_LOCAL_TOOLS"; do
        for group in "$base"/*/; do
            [[ -d "$group" ]] || continue
            printf '%s:\n' "$(basename "$group")"
            for f in "$group"*.sh; do
                [[ -f "$f" ]] && printf '  %s/%s\n' "$(basename "$group")" "$(basename "$f" .sh)"
            done
        done
    done
}

# Print summary line after an audit run (counts + colors if TTY)
audit_summary() {
    [[ "${JSON_OUTPUT:-0}" -eq 1 ]] && return 0
    printf '\n%ssummary:%s %s%d pass%s  %s%d warn%s  %s%d fail%s  %s%d skip%s\n' \
        "${C_BOLD:-}" "${C_RST:-}" \
        "${C_GRN:-}" "$_CNT_PASS" "${C_RST:-}" \
        "${C_YEL:-}" "$_CNT_WARN" "${C_RST:-}" \
        "${C_RED:-}" "$_CNT_FAIL" "${C_RST:-}" \
        "${C_DIM:-}" "$_CNT_SKIP" "${C_RST:-}"
}

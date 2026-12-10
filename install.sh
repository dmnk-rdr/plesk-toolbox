#!/usr/bin/env bash
# install.sh - plesk-toolbox installer
# Installs the source tree to /opt/plesk-toolbox, links shims into /usr/local/bin,
# creates runtime dirs, and enables the 'motd' mod by default.
set -euo pipefail

PREFIX="${PREFIX:-/opt/plesk-toolbox}"
# rm -rf, rsync --delete and chown -R act on PREFIX: only a directory of its own.
PREFIX="$(realpath -m "$PREFIX")"
[[ "$PREFIX" == /?*/*plesk-toolbox* ]] || { echo "refusing PREFIX=${PREFIX} (must be a plesk-toolbox directory)" >&2; exit 1; }
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="/var/log/plesk-toolbox"
STATE_DIR="/var/lib/plesk-toolbox"

SHIMS=(plesk-toolbox plesk-audit plesk-sec-audit plesk-tool plesk-mod)

uninstall() {
    echo "→ disabling enabled mods"
    if [[ -x "${BIN_DIR}/plesk-toolbox" ]]; then
        for m in "${STATE_DIR}/mods"/*.manifest; do
            [[ -f "$m" ]] || continue
            name="$(basename "$m" .manifest)"
            "${BIN_DIR}/plesk-toolbox" mod disable "$name" || true
        done
    fi

    echo "→ removing weekly patch-reboot units"
    systemctl disable --now plesk-patch-reboot.timer 2>/dev/null || true
    rm -f /etc/systemd/system/plesk-patch-reboot.{timer,service}
    systemctl daemon-reload 2>/dev/null || true

    echo "→ removing shims"
    for s in "${SHIMS[@]}"; do rm -f "${BIN_DIR}/${s}"; done
    rm -f "${BIN_DIR}/server-motd-refresh"

    echo "→ removing source tree"
    rm -rf "$PREFIX"

    echo "done. /etc/plesk-toolbox.conf and ${LOG_DIR} kept — remove manually if desired."
}

if [[ "${1:-}" == "--uninstall" ]]; then
    uninstall
    exit 0
fi

if [[ $EUID -ne 0 ]]; then
    echo "must run as root (try: sudo $0)" >&2
    exit 1
fi

echo "→ installing plesk-toolbox to ${PREFIX}"
mkdir -p "$PREFIX"
# Sync tree components. rsync handles re-installs cleanly (removes deleted
# files); plain cp -a would nest dirs on second run. Falls back to a
# rm-rf-then-cp sequence if rsync isn't available.
for d in bin lib audits.d tools.d mods.d share; do
    [[ -d "${SRC_DIR}/${d}" ]] || continue
    if command -v rsync >/dev/null 2>&1; then
        rsync -a --delete "${SRC_DIR}/${d}/" "${PREFIX}/${d}/"
    else
        rm -rf "${PREFIX:?}/${d}"
        cp -a "${SRC_DIR}/${d}" "$PREFIX/"
    fi
done
[[ -f "${SRC_DIR}/plesk-toolbox.conf.example" ]] && \
    cp "${SRC_DIR}/plesk-toolbox.conf.example" "$PREFIX/"
[[ -f "${SRC_DIR}/README.md" ]] && cp "${SRC_DIR}/README.md" "$PREFIX/"
[[ -f "${SRC_DIR}/LICENSE" ]] && cp "${SRC_DIR}/LICENSE" "$PREFIX/"

find "${PREFIX}/bin" -type f -exec chmod +x {} \;
find "${PREFIX}/mods.d" -name '*.sh' -exec chmod +x {} \; 2>/dev/null || true
# root runs this code daily: it must belong to root and be writable by root only
# (tar/rsync as root keep the deploying machine's uid, e.g. 501 from a Mac).
chown -R root:root "$PREFIX"
chmod -R go-w "$PREFIX"

echo "→ creating shims in ${BIN_DIR}"
for s in "${SHIMS[@]}"; do
    ln -sfn "${PREFIX}/bin/${s}" "${BIN_DIR}/${s}"
done
ln -sfn "${PREFIX}/bin/server-motd-refresh" "${BIN_DIR}/server-motd-refresh"

echo "→ creating runtime directories"
mkdir -p "$LOG_DIR" "${STATE_DIR}/mods" /var/cache/server-motd

echo "→ installing example config"
if [[ ! -f /etc/plesk-toolbox.conf && -f "${PREFIX}/plesk-toolbox.conf.example" ]]; then
    install -m 0644 "${PREFIX}/plesk-toolbox.conf.example" /etc/plesk-toolbox.conf
    echo "  wrote /etc/plesk-toolbox.conf (review it)"
fi

echo "→ installing bash completion"
if [[ -d /etc/bash_completion.d && -f "${PREFIX}/share/completion/plesk-toolbox.bash" ]]; then
    install -m 0644 "${PREFIX}/share/completion/plesk-toolbox.bash" \
        /etc/bash_completion.d/plesk-toolbox
fi

if [[ -d /run/systemd/system ]]; then
    echo "→ installing weekly patch-reboot units (opt-in, not enabled; local changes: use a drop-in)"
    install -m 0644 "${PREFIX}/share/systemd/plesk-patch-reboot.service" \
        "${PREFIX}/share/systemd/plesk-patch-reboot.timer" /etc/systemd/system/
    systemctl daemon-reload
    echo "  enable: systemctl enable --now plesk-patch-reboot.timer"
fi

echo "→ enabling 'motd' mod"
"${BIN_DIR}/plesk-toolbox" mod enable motd || true

cat <<EOF

✓ plesk-toolbox installed.

Try:
  sudo plesk-toolbox audit              # run the full audit
  sudo plesk-sec-audit                  # legacy alias, still works
  sudo plesk-toolbox audit --list       # list available checks
  sudo plesk-tool domain/show <domain>  # inspect a hosted domain
  sudo plesk-mod list                   # mod status

Logs:     ${LOG_DIR}/
Config:   /etc/plesk-toolbox.conf
Source:   ${PREFIX}

Uninstall: sudo ${SRC_DIR}/install.sh --uninstall
EOF

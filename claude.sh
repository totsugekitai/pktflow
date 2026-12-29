#!/bin/bash
# Start Claude Code as the current user with the capabilities pktflow needs to
# drive mlx5 NICs without root. Extra arguments are passed to claude.
#
# Usage: ./claude.sh [claude options]    e.g. ./claude.sh --continue
#   HUGEPAGES=<n>  Number of 2MB hugepages to reserve (default: 1024)
set -euo pipefail

readonly HUGEPAGES="${HUGEPAGES:-1024}"
readonly NR_HUGEPAGES=/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
readonly HUGE_DIR=/dev/hugepages
# NET_RAW: raw Ethernet queues, NET_ADMIN: link status and other device config
readonly CAPS=+net_raw,+net_admin

die() {
    echo "$0: $*" >&2
    exit 1
}

[ "$(id -u)" -ne 0 ] || die "run as a regular user, not root"
[[ "$HUGEPAGES" =~ ^[1-9][0-9]*$ ]] || die "HUGEPAGES must be a positive integer: $HUGEPAGES"
claude_bin="$(command -v claude)" || die "claude not found in PATH"

cd "$(dirname "${BASH_SOURCE[0]}")"

### Hugepages (reset on every reboot)

if [ "$(cat "$NR_HUGEPAGES")" -lt "$HUGEPAGES" ]; then
    echo "$HUGEPAGES" | sudo tee "$NR_HUGEPAGES" > /dev/null
    reserved="$(cat "$NR_HUGEPAGES")"
    [ "$reserved" -ge "$HUGEPAGES" ] ||
        die "reserved only $reserved of $HUGEPAGES hugepages (not enough contiguous memory)"
fi
if [ ! -w "$HUGE_DIR" ]; then
    sudo chown "$(id -u):$(id -g)" "$HUGE_DIR"
fi

### Launch

# sudo resets the environment, so pass on what claude and cargo build need.
env_args=("USER=$(id -un)" "LOGNAME=$(id -un)")
for name in HOME SHELL PATH PKG_CONFIG_PATH XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS \
    LANG TERM COLORTERM SSH_CONNECTION SSH_TTY; do
    if [ -n "${!name:-}" ]; then
        env_args+=("$name=${!name}")
    fi
done

exec sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
    --inh-caps="$CAPS" --ambient-caps="$CAPS" \
    env "${env_args[@]}" "$claude_bin" "$@"

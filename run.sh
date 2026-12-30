#!/bin/bash
# Run pktflow as the current user. sudo is used only to prepare the host and to
# grant the capabilities pktflow needs, not to run pktflow as root.
set -euo pipefail

readonly HUGEPAGES="${HUGEPAGES:-2048}"
readonly NR_HUGEPAGES=/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
readonly HUGE_DIR=/dev/hugepages
# For mlx5. NET_RAW: raw Ethernet queues, NET_ADMIN: link status and other device config
readonly CAPS=+net_raw,+net_admin
readonly CAPS_MASK=0x3000 # the same capabilities as bits: 12 and 13

binds=()
config_file='pktflow.toml'
is_release="false"
is_daemon="false"
LOG=${RUST_LOG:-info}

short_optstr='b:c:dh'
long_optstr='bind:,config:,daemon,release,help'
progname="$0"

die() {
    echo "$progname: $*" >&2
    exit 1
}

### Usage
help() {
    echo "$progname [options]"
    echo "Options:"
    echo "  -b,--bind <PCI address>    Bind NIC to DPDK."
    echo "                             This option can be specified multiple times."
    echo "                             <PCI address> is, for example, 0000:02:00.1"
    echo "  -c,--config <Config file>  Specify a config file formatted TOML."
    echo "                             If don't use this option, default \"pktflow.toml\"."
    echo "  -d,--daemon                Run as a daemon driven by the REST API."
    echo "  --release                  Use release build."
    echo "  -h,--help                  Help message."
    echo "Environment variables:"
    echo "  HUGEPAGES=<n>              Minimum number of 2MB hugepages (default: 2048)."
    echo "  RUST_LOG=<filter>          Log filter (default: info)."
}

### Parse options

OPTS=$(getopt -o "$short_optstr" -l "$long_optstr" -n "$progname" -- "$@")

eval set -- "$OPTS"
unset OPTS

while true; do
    case "$1" in
        '-b'|'--bind')
            binds+=("$2")
            shift 2
            ;;
        '-c'|'--config')
            config_file="$2"
            shift 2
            ;;
        '-d'|'--daemon')
            is_daemon="true"
            shift
            ;;
        '--release')
            is_release="true"
            shift
            ;;
        '-h'|'--help')
            help
            exit 0
            ;;
        '--')
            shift
            break
            ;;
    esac
done

[ "$(id -u)" -ne 0 ] || die "run as a regular user, not root"
[[ "$HUGEPAGES" =~ ^[1-9][0-9]*$ ]] || die "HUGEPAGES must be a positive integer: $HUGEPAGES"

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

### Bind NICs

# Print the path of dpdk-devbind.py, which may be installed outside of PATH.
find_devbind() {
    local prefix
    command -v dpdk-devbind.py && return
    prefix="$(pkg-config --variable=prefix libdpdk)" || return
    [ -x "$prefix/bin/dpdk-devbind.py" ] && echo "$prefix/bin/dpdk-devbind.py"
}

if [ "${#binds[@]}" -gt 0 ]; then
    devbind="$(find_devbind)" || die "dpdk-devbind.py not found in PATH or the prefix of libdpdk"
    sudo modprobe vfio-pci
    # Own the VFIO group, so that pktflow can open it without root.
    sudo "$devbind" -b vfio-pci --uid "$(id -un)" --gid "$(id -gn)" "${binds[@]}"
fi

### Execute program

env_args=("RUST_LOG=$LOG")
if [ "$is_release" = "true" ]; then
    cmd=(./target/release/pktflow)
else
    cmd=(./target/debug/pktflow)
    env_args+=("RUST_BACKTRACE=1")
    ulimit -c unlimited
fi
if [ "$is_daemon" = "true" ]; then
    cmd+=(daemon)
fi
cmd+=("$config_file")

ambient_caps="0x$(awk '$1 == "CapAmb:" { print $2 }' /proc/self/status)"

# Without root, VFIO counts the memory mapped for DMA against the memlock limit.
if (( (ambient_caps & CAPS_MASK) == CAPS_MASK )) && ulimit -l unlimited 2> /dev/null; then
    exec env "${env_args[@]}" "${cmd[@]}"
fi

# sudo resets the environment, so pass on what pktflow and DPDK read.
for name in HOME XDG_RUNTIME_DIR TMPDIR; do
    if [ -n "${!name:-}" ]; then
        env_args+=("$name=${!name}")
    fi
done

exec sudo prlimit --memlock=unlimited --core="$(ulimit -Sc):$(ulimit -Hc)" \
    setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
    --inh-caps="$CAPS" --ambient-caps="$CAPS" \
    env "${env_args[@]}" "${cmd[@]}"

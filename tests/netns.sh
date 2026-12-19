#!/bin/sh
# End-to-end test in an isolated network: client -> router -> target, IPv4
# and IPv6, covering all three probe methods. Needs no root: it runs inside an
# unprivileged user + network + mount namespace (needs iproute2 and
# unprivileged user namespaces, which Debian and Arch kernels allow).
#
#   sh tests/netns.sh ./btr
set -eu

BTR=$(realpath "${1:-./btr}")

if [ "${BTR_IN_NS:-}" != 1 ]; then
    exec env BTR_IN_NS=1 unshare --user --map-root-user --net --mount \
        --propagation private sh "$0" "$BTR"
fi

mount -t tmpfs tmpfs /run     # private /run/netns for "ip netns"
ip netns add router
ip netns add target
R="ip netns exec router"
T="ip netns exec target"

ip link set lo up
ip link add c0 type veth peer name r0 netns router
$R ip link add r1 type veth peer name t0 netns target

ip addr add 10.0.1.2/24 dev c0
ip addr add fd00:1::2/64 dev c0 nodad
ip link set c0 up
ip route add default via 10.0.1.1
ip -6 route add default via fd00:1::1

$R ip link set lo up
$R ip addr add 10.0.1.1/24 dev r0
$R ip addr add fd00:1::1/64 dev r0 nodad
$R ip addr add 10.0.2.1/24 dev r1
$R ip addr add fd00:2::1/64 dev r1 nodad
$R ip link set r0 up
$R ip link set r1 up
$R sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0

$T ip link set lo up
$T ip addr add 10.0.2.2/24 dev t0
$T ip addr add fd00:2::2/64 dev t0 nodad
$T ip link set t0 up
$T ip route add default via 10.0.2.1
$T ip -6 route add default via fd00:2::1
$T sysctl -qw net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0

# Warm up ARP/neighbor discovery so first-probe latency doesn't skew results.
for i in 1 2 3 4 5 6 7 8 9 10; do
    if $R ping -c1 -W1 10.0.2.2 >/dev/null 2>&1 && $R ping -c1 -W1 fd00:2::2 >/dev/null 2>&1 &&
       $T ping -c1 -W1 10.0.1.2 >/dev/null 2>&1 && $T ping -c1 -W1 fd00:1::2 >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

fail=0
check() {   # check NAME EXPECTED-METHOD TARGET "BTR-OPTIONS" [WRAPPER...]
    name=$1 method=$2 dst=$3 opts=$4
    shift 4
    # shellcheck disable=SC2086
    out=$("$@" "$BTR" $opts -j -n -c 3 -i 0.1 -Z 1 "$dst" 2>/dev/null) || true
    hop1=$(printf '%s\n' "$out" | grep '"hop": 1,' || true)
    hop2=$(printf '%s\n' "$out" | grep '"hop": 2,' || true)
    if printf '%s' "$out" | grep -q "\"method\": \"$method\"" &&
       printf '%s' "$out" | grep -q '"reached": true' &&
       printf '%s' "$hop1" | grep -q '"received": 3' &&
       printf '%s' "$hop2" | grep -q '"received": 3' &&
       ! printf '%s' "$out" | grep -q '"hop": 3,'; then
        echo "ok   $name"
    else
        echo "FAIL $name"
        printf '%s\n' "$out" | sed 's/^/     /'
        fail=1
    fi
}

# A new network namespace starts with ping_group_range "1 0" (ping sockets
# off), and we are root in it, so ICMP goes over raw sockets.
check "raw ICMP, IPv4" "ICMP (raw)" 10.0.2.2  ""
check "raw ICMP, IPv6" "ICMP (raw)" fd00:2::2 ""
check "UDP, IPv4"      "UDP"        10.0.2.2  -u
check "UDP, IPv6"      "UDP"        fd00:2::2 -u

# TCP: a listener answers SYN-ACK; a closed port answers RST. Both mean "reached".
$T python3 -c '
import socket, time
s = socket.create_server(("::", 8080), family=socket.AF_INET6, dualstack_ipv6=True)
time.sleep(60)' &
LISTENER=$!
sleep 0.5
check "TCP open port, IPv4"   "TCP" 10.0.2.2  "-T -P 8080"
check "TCP open port, IPv6"   "TCP" fd00:2::2 "-T -P 8080"
check "TCP closed port, IPv4" "TCP" 10.0.2.2  "-T -P 9"
check "TCP closed port, IPv6" "TCP" fd00:2::2 "-T -P 9"
kill $LISTENER 2>/dev/null || true

# The kernel resends an unanswered SYN after ~1 s. With the target 1.5 s away,
# TCP must count it as lost, never report a bogus ~1000 ms time.
if $R tc qdisc add dev r1 root netem delay 1500ms 2>/dev/null; then
    out=$("$BTR" -T -P 9 -j -n -c 2 -i 0.2 10.0.2.2 2>/dev/null) || true
    if printf '%s' "$out" | grep '"hop": 1,' | grep -q '"received": 2' &&
       ! printf '%s' "$out" | grep '"hop": 2,' | grep -q '"received": [1-9]'; then
        echo "ok   TCP answers after the SYN resend are not trusted"
    else
        echo "FAIL TCP answers after the SYN resend are not trusted"
        printf '%s\n' "$out" | sed 's/^/     /'; fail=1
    fi
    $R tc qdisc del dev r1 root
else
    echo "skip TCP SYN-resend check (netem not available)"
fi

# No ping sockets and no CAP_NET_RAW: btr must fall back to UDP on its own.
NOCAPS="setpriv --securebits=+noroot,+noroot_locked --inh-caps=-all --bounding-set=-all"
check "fallback to UDP, IPv4" "UDP" 10.0.2.2  "" $NOCAPS
check "fallback to UDP, IPv6" "UDP" fd00:2::2 "" $NOCAPS

# A router with no route must end the path with "unreachable", not "reached".
out=$("$BTR" -j -n -c 2 -i 0.1 -Z 1 10.9.9.9 2>/dev/null) || true
if printf '%s' "$out" | grep -q '"reached": false' &&
   printf '%s' "$out" | grep '"hop": 1,' | grep -q '"unreachable": true' &&
   ! printf '%s' "$out" | grep -q '"hop": 2,'; then
    echo "ok   unreachable network ends the path at the router"
else
    echo "FAIL unreachable network"; printf '%s\n' "$out" | sed 's/^/     /'; fail=1
fi

# A send the kernel refuses (no route) must be reported, not shown as plain loss.
ip route add unreachable 10.66.0.0/16
err=$("$BTR" -r -n -c 1 -i 0.1 -Z 0.5 10.66.0.1 2>&1 >/dev/null) || true
if printf '%s' "$err" | grep -q 'could not be sent'; then
    echo "ok   send failures are reported"
else
    echo "FAIL send failures are reported: got '$err'"; fail=1
fi

# --icmp must refuse to fall back.
if $NOCAPS "$BTR" --icmp -r -c 1 10.0.2.2 >/dev/null 2>&1; then
    echo "FAIL --icmp without ICMP access should exit with an error"; fail=1
else
    echo "ok   --icmp without ICMP access fails cleanly"
fi

sysctl -qw net.ipv4.ping_group_range="0 0"   # only gid 0 exists in this namespace
check "ping socket, IPv4" "ICMP (unprivileged)" 10.0.2.2  ""
check "ping socket, IPv6" "ICMP (unprivileged)" fd00:2::2 ""


exit $fail

#!/bin/sh
# Quick checks that need no network beyond loopback and no privileges.
#   sh tests/smoke.sh ./btr
set -u
BTR=${1:-./btr}
fail=0
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

"$BTR" --version | grep -q '^btr ' && ok "--version" || bad "--version"
"$BTR" --help | grep -q 'Usage:' && ok "--help" || bad "--help"
"$BTR" >/dev/null 2>&1;            [ $? -eq 2 ] && ok "no host -> exit 2" || bad "no host -> exit 2"
"$BTR" -i 0 x >/dev/null 2>&1;     [ $? -eq 2 ] && ok "bad interval rejected" || bad "bad interval rejected"
"$BTR" -m 0 x >/dev/null 2>&1;     [ $? -eq 2 ] && ok "bad max-ttl rejected" || bad "bad max-ttl rejected"
"$BTR" -r no.such.host.invalid >/dev/null 2>&1; [ $? -eq 1 ] && ok "unknown host -> exit 1" || bad "unknown host -> exit 1"

for dst in 127.0.0.1 ::1; do
    if [ "$dst" = ::1 ] && ! grep -q . /proc/net/if_inet6 2>/dev/null; then
        echo "skip $dst (no IPv6)"; continue
    fi
    for mode in "" -u; do
        out=$("$BTR" $mode -j -n -c 3 -i 0.1 "$dst" 2>/dev/null)
        if printf '%s' "$out" | grep -q '"reached": true' &&
           printf '%s' "$out" | grep -q '"received": 3'; then
            ok "loopback $dst ${mode:-default}"
        else
            bad "loopback $dst ${mode:-default}"; printf '%s\n' "$out"
        fi
    done
done

out=$("$BTR" -T -P 9 -j -n -c 2 -i 0.1 127.0.0.1 2>/dev/null)
printf '%s' "$out" | grep -q '"method": "TCP"' && printf '%s' "$out" | grep -q '"reached": true' &&
    ok "loopback TCP (closed port answers RST)" || bad "loopback TCP"
"$BTR" -u -P 65000 x >/dev/null 2>&1; [ $? -eq 2 ] && ok "UDP base port range checked" || bad "UDP base port range checked"

out=$("$BTR" -C -n -c 2 -i 0.1 127.0.0.1)
[ "$(printf '%s\n' "$out" | head -1 | cut -d, -f1)" = hop ] && ok "csv header" || bad "csv header"
"$BTR" -r -n -c 2 -i 0.1 127.0.0.1 | grep -q '^  1\.|-- 127\.0\.0\.1' && ok "text report" || bad "text report"

exit $fail

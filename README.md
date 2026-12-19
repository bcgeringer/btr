# btr

A network diagnostic tool in the spirit of [mtr](https://github.com/traviscross/mtr).
It traces the route to a host and keeps probing every hop. You get live packet
loss and latency per router, in an interactive display or as a text, JSON or
CSV report.

```
 btr 0.1.0                                                                      2026-12-18 22:31:10
 myhost -> 1.1.1.1                                                     ICMP (unprivileged)  round 8
 Keys: q quit  p pause  r reset  d display  n DNS  b show IPs  ? help

     Host                                            Loss%   Snt   Last    Avg   Best   Wrst  StDev
  1. _gateway                                         0.0%     9    2.4    3.5    2.4    4.8    1.0
  2. 192.168.1.254                                    0.0%     8    7.5    7.0    6.4    7.5    0.4
  3. 107-205-68-1.lightspeed.stlsmo.sbcglobal.net     0.0%     8   10.5   13.1   10.5   19.1    2.9
  ...
  8. one.one.one.one                                  0.0%     8   12.2   11.8   11.4   12.7    0.4
```

## Why another one

- **No root, no setuid helper.** btr picks the first probe method the system allows:
  1. **Unprivileged ICMP** ("ping sockets"). Open to all users by default on
     current Debian, Ubuntu, Fedora and Arch, through `net.ipv4.ping_group_range`.
  2. **Raw ICMP**, when run as root or with `cap_net_raw`. btr drops all
     privileges right after opening its socket.
  3. **UDP probes**, which work for any user on any Linux. This is the
     automatic fallback, or ask for it with `-u`.

  With `-T`, it sends **TCP SYN probes** instead, like `mtr -T`, again with
  no root needed.
- **No dependencies.** Plain C11, libc and pthreads. No ncurses, no libcap.
  Builds with glibc or musl.
- IPv4 and IPv6, reverse DNS that never stalls probing, load-balanced (ECMP)
  hops shown with every responder, and a latency-history graph view.

## Build and install

Requirements: a C compiler and `make` (`build-essential` on Debian/Ubuntu,
`base-devel` on Arch).

```sh
make
sudo make install            # /usr/local/bin/btr and the btr(8) man page
make check                   # quick tests, loopback only
```

### Packages

- **Arch-based** (Arch, Manjaro, EndeavourOS, Garuda): `cd packaging/arch && makepkg -si`
- **Debian-based** (Debian, Ubuntu, Mint, Pop!_OS):
  `sudo apt install debhelper devscripts && dpkg-buildpackage -us -uc -b && sudo apt install ../btr_*.deb`

### If ICMP is not allowed

Some systems turn off ping sockets, for example older Debian releases or
hardened kernels. btr then uses UDP probes and says so in its header. To get
ICMP back, either:

```sh
sudo setcap cap_net_raw+ep "$(command -v btr)"      # or: sudo make setcap
# or let your group use ping sockets:
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

## Usage

```sh
btr example.com                # interactive display
btr -r -c 20 example.com       # 20 rounds, then a text report
btr -j -c 10 example.com       # JSON, for scripts
btr -6 -u -b example.com       # IPv6, UDP probes, show names and IPs
btr -T -P 443 example.com      # TCP SYN probes to port 443
```

| Option | Meaning |
|---|---|
| `-4` / `-6` | IPv4 / IPv6 only |
| `-u`, `-T`, `--icmp` | UDP probes / TCP SYN probes / insist on ICMP |
| `-i SECS` | seconds per round (default 1) |
| `-c N` | rounds to run (default 10 for reports) |
| `-m N`, `-f N` | max hops (default 30) / first hop |
| `-Z SECS` | probe timeout (default 3) |
| `-s BYTES` | packet size (default 64) |
| `-P PORT` | TCP port (default 80) / UDP base port (default 33434) |
| `-I IFACE`, `-a ADDR` | source interface / address |
| `-r`, `-w`, `-j`, `-C` | report, wide report, JSON, CSV |
| `-n`, `-b` | no DNS / show names and IPs |

Interactive keys: `q` quit, `p` pause, `r` reset, `d` statistics ⇄ history
graph, `n` DNS on/off, `b` IPs on/off, `?` help.

### TCP probes (`-T`)

Each probe is an ordinary TCP connection attempt to one port, so `-T` is the
mode to use when a firewall drops ICMP and UDP but lets web traffic through.
The destination counts as reached whether the port is open (SYN-ACK) or closed
(RST). The connection is reset right away, so no data is sent.

Unlike `mtr -T`, btr doesn't send raw packets, which is why it needs no root.
The cost: the kernel resends an unanswered SYN after about 1 second, and an
answer to the resent SYN can't be timed correctly. So a TCP probe waits at
most 1 second, and slower answers count as lost.

Some routers answer ICMP and UDP probes but not TCP ones, so a hop can show
`???` in TCP mode only.

### Reading the results

- `???` means the hop did not answer. A trailing `!` means the hop replied
  "unreachable", so the path ends there.
- Loss at a middle hop that does not carry on to later hops is almost always
  that router limiting its ICMP replies. It is not real loss. Loss that starts
  at one hop and continues to the destination is real.

## Tests

- `make check`: argument handling and loopback probes in every mode.
- `sh tests/netns.sh ./btr`: builds a private client → router → target network
  in unprivileged user and network namespaces. It checks raw ICMP, ping
  sockets, UDP, TCP (open and closed ports, slow answers), automatic UDP
  fallback, and "unreachable" handling, over IPv4 and IPv6. No root needed.

## Layout

| File | Purpose |
|---|---|
| `src/probe.c` | sockets, sending probes, parsing replies and ICMP errors |
| `src/hops.c` | per-hop statistics |
| `src/dns.c` | threaded reverse-DNS cache |
| `src/tui.c` | interactive display |
| `src/report.c` | text, JSON and CSV output |
| `src/main.c` | options, privilege drop, event loop |

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

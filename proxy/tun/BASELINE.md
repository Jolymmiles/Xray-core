# Userspace TCP through tunnels: performance baseline

What `docs/FORK.md` says of BBR in `proxy/tun`, with the measurements behind
it. The baseline is 7e7afd3d (a window of ten segments that is halved for
every loss), the candidate is the change that adds `tcp_bbr.go`.

## Conditions

- linux/amd64 (WSL2, kernel 6.18), Ryzen 7 5700X, Go 1.27.5, 2026-12-28.
- Server, client and site in two network namespaces with `veth` between them.
  `netem` adds half of the round trip in each direction.
- Losses are made with `nft ... numgen random` behind the path, each packet by
  itself. `netem loss` drops what the kernel has joined for GSO as one packet,
  up to 64 KB at once, which no path does, and `netem limit` counts it as one.
- MTU 1280 inside of WireGuard, 1200 inside of MASQUE. One transfer at a time
  through a tunnel that is already up.

## Test in this repository

`TestWireGuardSpeed` makes the path itself and needs a network of its own,
`ip`, `tc`, `nft` and `nsenter`:

```sh
go build -o /path/to/baseline ./main   # at 7e7afd3d
go build -o /path/to/candidate ./main
XRAY_E2E_BIN=/path/to/candidate XRAY_TUNNEL_BASELINE=/path/to/baseline \
  XRAY_TUNNEL_SAMPLES=5 unshare -rnm go test -tags integration \
  ./testing/tunnelspeed -run '^TestWireGuardSpeed$' -count=1 -timeout 20m -v
```

Xray to Xray, medians of five in Mbit/s with the lowest and the highest:

| Path | Baseline | Candidate |
| --- | --- | --- |
| download, 40 ms | 37 (36 to 50) | 167 (161 to 167) |
| download, 40 ms, 0.3% lost | 5 (5 to 6) | 91 (90 to 94) |
| download, 40 ms, 1% lost | 2 (2 to 3) | 74 (69 to 75) |
| download, 4 ms | 178 (175 to 233) | 1012 (706 to 1021) |
| upload, 40 ms | 63 (48 to 91) | 157 (143 to 168) |
| upload, 40 ms, 0.3% lost | 5 (4 to 6) | 85 (74 to 94) |

## Real clients

With the same path, seven runs in random order, medians in Mbit/s with the
quartiles. Mihomo 1.19.35 and PrizrakCore, both with password login for MASQUE
added locally. Each process had one CPU, so 4 ms are slower than above. These
runs and the ones below were made with scripts that are not in the repository. They
are of a state before what is done after a timeout was changed. Run again with
the last one, 28 times each, two of them had the same speed (MASQUE over HTTP/3
with Mihomo at 40 ms: 119 and 114, mean 116 both; WireGuard with 0.3% lost: 91
and 92).

| Tunnel | Path | Baseline | Candidate |
| --- | --- | --- | --- |
| MASQUE, HTTP/3, Mihomo | 40 ms | 17 (15 to 21) | 121 (108 to 130) |
| MASQUE, HTTP/3, Mihomo | 40 ms, 0.3% lost | 5 (4 to 5) | 81 (76 to 86) |
| MASQUE, HTTP/3, Mihomo | 40 ms, 1% lost | 2 (2 to 2) | 58 (53 to 64) |
| MASQUE, HTTP/3, Mihomo | 4 ms | 144 (134 to 149) | 241 (217 to 252) |
| MASQUE, HTTP/3, PrizrakCore | 40 ms | 17 (15 to 21) | 110 (101 to 121) |
| MASQUE, HTTP/3, PrizrakCore | 40 ms, 0.3% lost | 5 (4 to 5) | 79 (74 to 83) |
| MASQUE, HTTP/2, Mihomo | 40 ms | 64 (63 to 70) | 110 (108 to 118) |
| WireGuard, Xray | 40 ms | 55 (55 to 79) | 160 (142 to 164) |
| WireGuard, Xray | 4 ms | 375 (341 to 528) | 611 (415 to 634) |

Over HTTP/2 the TCP of the kernel around the tunnel sets the speed when packets
are lost: 6 Mbit/s at 0.3% before and after (an earlier state of the change).

Time of a download on a new connection at 40 ms, medians of 35 in ms:

| Size | MASQUE, HTTP/3 (Mihomo) | WireGuard (Xray) |
| --- | --- | --- |
| 30 KB | 161 to 94 | 121 to 87 |
| 300 KB | 289 to 221 | 284 to 215 |
| 3 MB | 1811 to 394 | 532 to 376 |

## Cost

- `go test ./proxy/tun -run '^$' -bench TCPWrite -count=5`, 8 KB: 1.58 us
  without a tunnel, 2.82 us in one, 13 allocations in both.
- 300 MB through WireGuard at 4 ms, five runs: 503 ticks of CPU instead of 600,
  and a peak of 99 to 124 MB of memory instead of 58 to 79, as more is on the
  way at once.
- A narrow path with a queue of 60 packets, WireGuard, 15 s, packets dropped:

  | Path | Baseline | Candidate |
  | --- | --- | --- |
  | 2 Mbit/s, 1 download | 93 | 0 |
  | 2 Mbit/s, 6 downloads | 118 | 385 |
  | 2 Mbit/s, 12 downloads | 281 | 897 |
  | 5 Mbit/s, 6 downloads | 192 | 619 |
  | 5 Mbit/s, 12 downloads | 459 | 1359 |
  | 10 Mbit/s, 6 downloads | 245 | 1001 |

  All of them together are as fast as before. They share less evenly: a Jain
  index of 0.80 to 0.93 instead of 0.97 to 0.99, and one run of an earlier
  state had 0.52.
- Beside a TCP of the kernel on 50 Mbit/s and 40 ms, with a queue of 60 packets
  (a third of what fits the path), three runs: the tunnel gets 39 Mbit/s and
  the other one 6, before 22 to 35 and 10 to 21. With a queue of 170 packets
  there is no difference, both before and after the tunnel gets 40.

## Limits

- Nothing here is a path of the real internet.
- A random path of 500 Mbit/s with a queue of 5 to 30 packets is used less than
  before (about 90 instead of 380 Mbit/s in virtual time): what is sent in a
  millisecond does not fit such a queue. Of 310 random paths with losses,
  outages, reordering, lost acknowledgments and closed windows, 123 were faster
  than before 30 s after the last trouble, 17 slower, eight of them this kind
  or with segments of 48 bytes. None was stuck.
- After an outage in the middle of a download (`TestBBRAwayOnLongWay`, in
  virtual time at 100 Mbit/s) the next 20 MB take 6 s more than the outage at a
  round trip of 200 ms, where they took 10, and about as long as before at 20
  Mbit/s and up to 100 ms (between 10% less and 13% more).
- When the path has become narrower during an outage, what is sent at the rate of
  before is lost until that is noticed: of 3 MB after an outage of a second, from
  100 to 10 Mbit/s with a queue of 30 packets, about 1500 packets, and 1300 to
  2700 on nine such paths.
- What is lost again after a timeout counts, so a path that loses 30% and more for
  good, which has many of them, is used less than if it did not: 3 MB take 1.2 to
  2 times as long, in virtual time. Up to 20% there is no difference, and without
  BBR it takes longer still.
- When the round trip becomes ten times as long just after more was tried, four
  round trips bring less and the rate is found anew. That was so in 6 of 360
  runs, with 13 to 14 of 20 Mbit/s for the next 40 MB instead of 16.
- Without SACK nothing changes, as then BBR is not used.

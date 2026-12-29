# Userspace TCP through tunnels: performance baseline

What `docs/FORK.md` says of BBR in `proxy/tun`, with the measurements behind
it. The baseline is 7e7afd3d (a window of ten segments that is halved for
every loss), the candidate is the change that adds `tcp_bbr.go`.

## Conditions

- linux/amd64 (WSL2, kernel 6.18), Ryzen 7 5700X, Go 1.27.5, 2026-12-28 and 29.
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
| download, 40 ms | 34 (25 to 42) | 164 (155 to 167) |
| download, 40 ms, 0.3% lost | 5 (5 to 5) | 92 (83 to 95) |
| download, 40 ms, 1% lost | 2 (2 to 3) | 73 (72 to 74) |
| download, 4 ms | 144 (138 to 160) | 722 (621 to 797) |
| upload, 40 ms | 43 (42 to 74) | 147 (139 to 166) |
| upload, 40 ms, 0.3% lost | 6 (5 to 7) | 89 (80 to 97) |

At 4 ms the CPU sets the speed and the runs differ a lot: in another series the
candidate had 335 to 763, and a state without the limits below 323 to 821.

## Real clients

With the same path, seven runs in random order, medians in Mbit/s with the
quartiles. Mihomo 1.19.35 and PrizrakCore, both with password login for MASQUE
added locally. Each process had one CPU, so 4 ms are slower than above. These
runs and the ones below were made with scripts that are not in the repository.

| Tunnel | Path | Size | Baseline | Candidate |
| --- | --- | --- | --- | --- |
| MASQUE, HTTP/3, Mihomo | 40 ms | 40 MB | 16 (15 to 20) | 107 (104 to 115) |
| MASQUE, HTTP/3, Mihomo | 40 ms, 0.3% lost | 6 MB | 5 (4 to 6) | 56 (53 to 59) |
| MASQUE, HTTP/3, Mihomo | 40 ms, 1% lost | 3 MB | 2 (2 to 2) | 35 (33 to 38) |
| MASQUE, HTTP/3, Mihomo | 4 ms | 60 MB | 123 (113 to 135) | 218 (208 to 224) |
| MASQUE, HTTP/3, PrizrakCore | 40 ms | 40 MB | 17 (14 to 20) | 108 (103 to 130) |
| MASQUE, HTTP/3, PrizrakCore | 40 ms, 0.3% lost | 6 MB | 5 (5 to 7) | 58 (55 to 61) |
| MASQUE, HTTP/2, Mihomo | 40 ms | 40 MB | 64 (63 to 65) | 139 (122 to 156) |
| WireGuard, Xray | 40 ms | 40 MB | 49 (42 to 73) | 160 (158 to 162) |
| WireGuard, Xray | 4 ms | 100 MB | 295 (264 to 316) | 619 (499 to 668) |

Over HTTP/2 the TCP of the kernel around the tunnel sets the speed when packets
are lost: 6 Mbit/s at 0.3% before and after (an earlier state of the change).

Time of a download on a new connection at 40 ms, medians of 35 in ms, before the
soft startup and the bound for a full queue were added. With them 14 downloads of
3 MB were as fast (56 and 51 Mbit/s with Mihomo, 62 and 63 through WireGuard):

| Size | MASQUE, HTTP/3 (Mihomo) | WireGuard (Xray) |
| --- | --- | --- |
| 30 KB | 161 to 94 | 121 to 87 |
| 300 KB | 289 to 221 | 284 to 215 |
| 3 MB | 1811 to 394 | 532 to 376 |

## Cost

- `go test ./proxy/tun -run '^$' -bench TCPWrite -count=5`, 8 KB: 1.76 us
  without a tunnel, 2.96 us in one, 13 allocations in both.
- Peak memory of the server, WireGuard at 4 ms, four seconds of download, four
  runs: 57 to 75 MB instead of 48 to 66 with one download, and 62 to 73 instead
  of 57 to 120 with six. Before a WireGuard device held 128 packets at most
  (`proxy/wireguard/transit.go`) that was 61 to 81 and 71 to 125.
- A narrow path with a queue of 60 packets, WireGuard, 15 s, packets dropped, mean
  of two runs:

  | Path | Baseline | Candidate | Without the bound and the soft startup |
  | --- | --- | --- | --- |
  | 2 Mbit/s, 1 download | 83 | 0 | 0 |
  | 2 Mbit/s, 6 downloads | 119 | 122 | 385 |
  | 2 Mbit/s, 12 downloads | 293 | 406 | 959 |
  | 5 Mbit/s, 6 downloads | 189 | 164 | 529 |
  | 5 Mbit/s, 12 downloads | 457 | 770 | 1450 |
  | 10 Mbit/s, 6 downloads | 263 | 206 | 827 |

  All of them together are as fast as before. They share a little less evenly: a
  Jain index of 0.78 to 0.96 instead of 0.92 to 0.99.
- Beside a TCP of the kernel on 50 Mbit/s and 40 ms, with a queue of 60 packets
  (a third of what fits the path), 14 runs of 8 s: the tunnel gets 34 Mbit/s and
  the other one 9, before 25 and 17. Without the bound and the soft startup the
  other one got 5. With a queue of 170 packets there is no difference.

## Limits

- Nothing here is a path of the real internet.
- A random path of 500 Mbit/s with a queue of 5 to 30 packets is used less than
  before (about 90 instead of 380 Mbit/s in virtual time): what is sent in a
  millisecond does not fit such a queue. Of 310 random paths with losses,
  outages, reordering, lost acknowledgments and closed windows, 123 were faster
  than before 30 s after the last trouble, 17 slower, eight of them this kind
  or with segments of 48 bytes. None was stuck. The bound and the soft startup
  changed little there: of 196 such paths ten were faster with them in both of
  two runs, or in the one that was made, and two slower.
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

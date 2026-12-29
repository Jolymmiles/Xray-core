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
| download, 40 ms | 34 (25 to 42) | 152 (142 to 161) |
| download, 40 ms, 0.3% lost | 5 (5 to 5) | 90 (86 to 92) |
| download, 40 ms, 1% lost | 2 (2 to 3) | 68 (62 to 73) |
| download, 4 ms | 144 (138 to 160) | 533 (436 to 588) |
| upload, 40 ms | 43 (42 to 74) | 152 (150 to 157) |
| upload, 40 ms, 0.3% lost | 6 (5 to 7) | 90 (86 to 95) |

At 4 ms the CPU sets the speed and the runs differ a lot: in other series the
candidate had 335 to 763 and 482 to 837, and a state without the limits below 323
to 821.

## Real clients

With the same path, seven runs in random order, medians in Mbit/s with the
quartiles. Mihomo 1.19.35 and PrizrakCore, both with password login for MASQUE
added locally. Each process had one CPU, so 4 ms are slower than above. These
runs and the ones below were made with scripts that are not in the repository.

| Tunnel | Path | Size | Baseline | Candidate |
| --- | --- | --- | --- | --- |
| MASQUE, HTTP/3, Mihomo | 40 ms | 40 MB | 16 (15 to 20) | 104 (99 to 117) |
| MASQUE, HTTP/3, Mihomo | 40 ms, 0.3% lost | 6 MB | 5 (4 to 6) | 56 (53 to 65) |
| MASQUE, HTTP/3, Mihomo | 40 ms, 1% lost | 3 MB | 2 (2 to 2) | 42 (37 to 44) |
| MASQUE, HTTP/3, Mihomo | 4 ms | 60 MB | 123 (113 to 135) | 220 (213 to 228) |
| MASQUE, HTTP/3, PrizrakCore | 40 ms | 40 MB | 17 (14 to 20) | 107 (104 to 115) |
| MASQUE, HTTP/3, PrizrakCore | 40 ms, 0.3% lost | 6 MB | 5 (5 to 7) | 57 (47 to 64) |
| MASQUE, HTTP/2, Mihomo | 40 ms | 40 MB | 64 (63 to 65) | 143 (127 to 157) |
| WireGuard, Xray | 40 ms | 40 MB | 49 (42 to 73) | 161 (158 to 162) |
| WireGuard, Xray | 4 ms | 100 MB | 295 (264 to 316) | 519 (500 to 545) |

The same with a delay towards the client that goes up by 20 ms and back every
second, as on mobile paths:

| Tunnel | Lost | Size | Baseline | Candidate |
| --- | --- | --- | --- | --- |
| MASQUE, HTTP/3, Mihomo | 0.3% | 3 MB | 6 (4 to 14) | 36 (32 to 39) |
| MASQUE, HTTP/3, PrizrakCore | none | 10 MB | 13 (11 to 15) | 56 (41 to 62) |
| WireGuard, Xray | 0.3% | 3 MB | 5 (3 to 14) | 42 (40 to 44) |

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

- `go test ./proxy/tun -run '^$' -bench TCPWrite -count=5`, 8 KB: 1.60 us
  without a tunnel and 2.89 us in one, in another series 1.82 and 3.27 us, 13
  allocations in both.
- Peak memory of the server, WireGuard at 4 ms, four seconds of download, four
  runs: 53 to 57 MB instead of 49 to 73 with one download, and 56 to 68 instead
  of 56 to 130 with six. Before a WireGuard device took only about 128 packets at once
  (`proxy/wireguard/transit.go`) that was 61 to 81 and 71 to 125.
- A narrow path with a queue of 60 packets, WireGuard, 8 s, packets dropped, mean
  of 14 runs. The last column is from two runs of 15 s, in which the baseline had
  119, 293, 189, 457 and 263:

  | Path | Baseline | Candidate | Without the bound and the soft startup |
  | --- | --- | --- | --- |
  | 2 Mbit/s, 6 downloads | 90 | 128 | 385 |
  | 2 Mbit/s, 12 downloads | 210 | 324 | 959 |
  | 5 Mbit/s, 6 downloads | 138 | 209 | 529 |
  | 5 Mbit/s, 12 downloads | 301 | 625 | 1450 |
  | 10 Mbit/s, 6 downloads | 184 | 383 | 827 |

  One download at 2 Mbit/s loses none, before 83 in 15 s. All of them together are
  as fast as before. They share a little less evenly: a
  Jain index of 0.80 to 0.94 instead of 0.92 to 0.98.
- Beside a TCP of the kernel on 50 Mbit/s and 40 ms, with a queue of 60 packets
  (a third of what fits the path), 14 runs of 8 s: the tunnel gets 36 Mbit/s and
  the other one 8, before 29 and 14. Without the bound and the soft startup the
  other one got 5. With a queue of 170 packets there is no difference.

## Limits

- One path of the real internet was measured, on 2026-12-29: 35 ms to a rented
  server, 10 MB from a public speed test, Mihomo with MASQUE over HTTP/3, four
  downloads each in turn. XTLS c2a7926c: 9, 11, 14 and 24 Mbit/s. A build with
  this and the other open changes: 91, 91, 91 and 92. The rest is emulated.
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
  2700 on nine such paths. What of that is lost several times is waited for twice
  as long each time, up to two seconds here. That happened in about 2% of 1400
  such runs, more often after some sizes than after others.
- What is lost again after a timeout counts, so a path that loses 30% and more for
  good, which has many of them, is used less than if it did not: 3 MB take 1.2 to
  2 times as long, in virtual time. Up to 20% there is no difference, and without
  BBR it takes longer still.
- Startup sends less while round trips are long, so on a path of 100 Mbit/s and 40
  ms where they jump by up to 20 or 30 ms every 20 to 50 ms, or packets come only
  every 20 ms, the first 5 MB take 0.8 to 1.0 s instead of 0.7, in virtual time.
  When the round trip becomes 20 ms longer for good in the first 170 ms they take
  0.9 to 1.0 s instead of 0.6 to 0.7, and 100 ms longer 2.6 to 7.0 instead of 2.2
  to 5.4.
- The bound for a full queue comes back slowly on a path that becomes ten times
  faster and has a queue of 30 packets: 30 MB take 6.6 s after that instead of
  4.1. With a queue of 60 packets they take 4.8 instead of 4.4.
- The first data of a download can meet the full queue of another TCP. Nothing tells
  that from a longer path, so startup sends for the longer round trip. In virtual
  time, on 5 Mbit/s with a queue of 200 packets and from 2 to 16 s after the start,
  such a pair loses 0.7% and shares the path evenly. When startup sent for the
  round trip of the SYN (8e7134b4) it lost 0.03%, and the download had 1.4 Mbit/s
  and the other TCP 3.6. On 10 Mbit/s it loses 0.25%, before 0.14%.
- Where data takes longer than the SYN did, a short queue can be missed, as it is
  not told from round trips that vary. With 40 ms more, 100 Mbit/s and a queue of 30
  packets another TCP gets 5 of 67 Mbit/s in virtual time. It had 12 of 56 when
  the round trip of the SYN was what counted (8e7134b4).
- With random losses and round trips that jump, the bound can still come by
  mistake: 50 MB at 100 Mbit/s took more than twice as long as the fastest run in
  6 of 450 runs with 0.3% lost and in 11 of 450 with 1%. Without the bound that was
  so in none and in 3 of 270. The medians are the same. When a single segment is
  lost just before the path becomes 20 ms longer, and 0.6% after that, 100 MB have
  40 Mbit/s. They had 45 when such a loss counted for longer (8e7134b4), now it
  does only until less is sent for the first time.
- When the round trip becomes ten times as long just after more was tried, four
  round trips bring less and the rate is found anew. That was so in 6 of 360
  runs, with 13 to 14 of 20 Mbit/s for the next 40 MB instead of 16.
- Without SACK nothing changes, as then BBR is not used.

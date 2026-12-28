# MASQUE inbound: first request and upload

What `docs/FORK.md` says of the size of the segments that the MASQUE inbound
asks for, with the measurements behind it. The baseline is 7e7afd3d.

## Conditions

- linux/amd64 (WSL2, kernel 6.18), Ryzen 7 5700X, Go 1.27.5, 2026-12-28.
- The client in one network namespace, the server and the site (nginx, TLS 1.3)
  in another, with `veth` of MTU 1500 between them. `netem` adds half of the
  round trip in each direction. Losses are made with `nft ... numgen random`.
- Clients: Mihomo and PrizrakCore as of 2026-12-24 with `type: masque`,
  `network: h3`, no `mtu`, and a local patch that lets them log in with a name
  and a password. Requests are made with `curl` through their SOCKS port, each on
  a connection of its own. The scripts are not in the repository.

## First request of a tunnel (HTTPS, seconds)

| Round trip, loss | Client | Baseline | Now | Tunnels each |
| --- | --- | --- | --- | --- |
| 40 ms | Mihomo | 3.38 | 0.29 | 6 |
| 40 ms | PrizrakCore | 3.38 to 3.39 | 0.29 | 6 |
| 300 ms | Mihomo | 14.05 | 2.11 | 6 |
| 300 ms | PrizrakCore | 14.05 | 2.11 | 6 |
| 100 ms, 3% each way | Mihomo | 1.6 to 4.9 | 0.7 to 1.2 | 6 |
| 100 ms, 3% each way | PrizrakCore | 1.3 to 4.8 | 0.7 to 1.5 | 6 |

The requests after it took three round trips and 4 ms, as before, also the first
ones that were asked for 1280 bytes: every 0.7 s, every 1.1 s, together, and
after pauses of 3, 6 and 12 s. With the losses the longest took 1.3 s now and 1.8
before.

## Upload at 300 Mbit/s and 40 ms (Mbit/s)

A queue of 1.5 MB, 75 MB each, four uploads after another in a tunnel that has
had four requests, five tunnels each.

| Client | Baseline | Now |
| --- | --- | --- |
| Mihomo | 77 (44 to 129), mean 81 | 101 (46 to 148), mean 101 |
| PrizrakCore | 101 (46 to 148), mean 104 | 88 (43 to 156), mean 92 |

Both clients together have a mean of 93 and 97, so there is no difference that
this shows. When every connection was asked for 1152 bytes, four tunnels each,
Mihomo had 67 instead of 99 and PrizrakCore 74 instead of 96, and between 0 and 4%
less at 20 to 100 Mbit/s. An upload that begins in the first seconds of a tunnel
still has that.

## Limits

- Nothing here is a path of the real internet, and none has an MTU below 1500.
- What is not TCP inside of the tunnel, such as QUIC, is not asked for anything,
  so its first packets of more than about 1200 bytes are dropped as before.
- When the first four larger packets that a client tries are lost, a connection
  can wait as before.

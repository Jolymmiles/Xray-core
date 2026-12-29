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
| 40 ms | Mihomo | 3.38 | 0.29 | 6 and 9 |
| 40 ms | PrizrakCore | 3.38 to 3.39 | 0.29 | 6 and 9 |
| 300 ms | Mihomo | 14.05 | 2.11 | 6 and 9 |
| 300 ms | PrizrakCore | 14.05 | 2.11 | 6 and 9 |
| 100 ms, 3% each way | Mihomo | 1.6 to 4.9 | 0.7 to 1.2 | 6 and 9 |
| 100 ms, 3% each way | PrizrakCore | 1.3 to 4.8 | 0.7 to 1.5 | 6 and 9 |
| 300 ms, 3% each way | Mihomo | 3.8 to 14.4, 3 not within 15 | 2.1 to 3.4 | 20 |
| 300 ms, 3% each way | PrizrakCore | 4.0 to 15.0, 4 not within 15 | 2.1 to 3.5 | 20 |

The requests after it took three round trips and 4 ms without losses, as before,
also the first ones that were asked for 1280 bytes: every 1.05 s, together, and
after a pause of 6 s, and with four seconds instead of ten also every 0.7 s and
after 12 s. With the losses of 100 ms the longest took 1.7 s now and 1.8 before.
At 300 ms one of 84 had no connection within the 5 s that the client waits, in
the seconds when segments are small. A SYN that is lost twice does that.

Those were measured while ten different seconds were waited for. With three round
trips and 50 ms instead of a second, ten tunnels per client and row:

| Round trip, loss | First request | The 55 after it: mean, longest |
| --- | --- | --- |
| 40 ms, Mihomo | 0.29 | 0.12, 0.13 |
| 40 ms, PrizrakCore | 0.29 | 0.12, 0.13 |
| 300 ms, Mihomo | 2.11 | 0.90, 0.92 |
| 300 ms, PrizrakCore | 2.11 | 0.90, 0.91 |
| 100 ms, 3% each way, Mihomo | 0.7 to 1.9 | 0.41, 0.91 |
| 100 ms, 3% each way, PrizrakCore | 0.7 to 3.1 | 0.43, 1.73 |
| 300 ms, 3% each way, Mihomo | 2.1 to 3.3 | 1.26, 4.12 |
| 300 ms, 3% each way, PrizrakCore | 2.1 to 3.2 | 1.12, 3.31 |

None failed.

## Upload at 300 Mbit/s and 40 ms (Mbit/s)

A queue of 1.5 MB, 75 MB each, four uploads after another in a tunnel that has
had a request in each of ten seconds, five tunnels each.

| Client | Baseline | Now |
| --- | --- | --- |
| Mihomo | 74 (38 to 153), mean 78 | 86 (45 to 143), mean 87 |
| PrizrakCore | 84 (42 to 134), mean 88 | 89 (38 to 137), mean 85 |

When every connection was asked for 1152 bytes, four tunnels each,
Mihomo had 67 instead of 99 and PrizrakCore 74 instead of 96, and between 0 and 4%
less at 20 to 100 Mbit/s. An upload that begins before the tunnel is asked for
`mtu` still has that. Which one that is, seen in the size of most packets of an
upload that begins after some requests of 0.2 s, at 40 ms, both clients:

| Requests before | Baseline | Ten seconds | Now |
| --- | --- | --- | --- |
| 1, 4 and 7 | 1308 | 1180 | 1180 |
| 12 (about 2.5 s) | 1308 | 1180 | 1308 |

## Passive classifier

A random forest over sizes, times and directions of packets, HTTP/3, the same 12
sites loaded ten times each over a tunnel of the baseline, over one whose
connections are all asked for 1152 bytes, and directly from nginx and Caddy.
40 ms, no loss, folds by site.

| Told apart | AUC, whole flow | AUC, packets 21 to 120 |
| --- | --- | --- |
| Baseline and small segments, Mihomo | 1.00 | 1.00 |
| Baseline and small segments, PrizrakCore | 1.00 | 1.00 |
| Baseline and nginx, small segments and nginx | 1.00 each | 1.00 each |
| Baseline and Caddy, small segments and Caddy | 1.00 each | 1.00 each |

What tells the first two apart is the client's packets of 1100 to 1210 bytes. A
tunnel is told from a page mostly by how many packets the client sends (46 to 51%
of all, 21% to nginx) and by the sizes of the server's. After its first seconds a
tunnel is one of the baseline.

## Limits

- Nothing here is a path of the real internet, and none has an MTU below 1500.
- What is not TCP inside of the tunnel, such as QUIC, is not asked for anything,
  so its first packets of more than about 1200 bytes are dropped as before.
- How large the packets are that a client can send is not known here, only for how
  long it had the time to find out. When two or three of its first tries are lost,
  a connection can wait as before.
- With an `mtu` near what the path takes, set at both sides, a client can have
  segments that never fit, as before: at an MTU of 1500 quic-go stops at packets
  that hold 1399 bytes.

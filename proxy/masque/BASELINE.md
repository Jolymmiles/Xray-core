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
  a connection of its own.

## How to repeat the first request

As it is measured in the first table, for 40 ms. It needs `ip`, `tc`, `openssl`
and `curl` with OpenSSL 3.5 or later: with an older one the first message of TLS
is so small that nothing has to wait. Save it as `first.sh` and run
`unshare -rnmpf --kill-child --mount-proc bash first.sh <xray> <client> <directory of its configuration>`:

```sh
set -e
T=$(mktemp -d); unshare -n sleep 60 & N=$!; sleep 0.5
n() { nsenter -t $N -n "$@"; }
ip link set lo up; ip link add v0 type veth peer name v1 netns $N
ip addr add 10.9.0.1/24 dev v0; ip link set v0 up
n ip addr add 10.9.0.2/24 dev v1; n ip addr add 10.9.0.3/24 dev v1
n ip link set v1 up; n ip link set lo up
tc qdisc add dev v0 root netem delay 20ms limit 20000
n tc qdisc add dev v1 root netem delay 20ms limit 20000
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=site.test -keyout $T/k.pem -out $T/c.pem 2> /dev/null
n openssl s_server -accept 10.9.0.3:443 -cert $T/c.pem -key $T/k.pem -www > /dev/null 2>&1 &
cat > $T/s.json <<E
{"inbounds":[{"listen":"10.9.0.2","port":443,"protocol":"masque",
"settings":{"users":[{"email":"u@example.com","pass":"p"}],"address":["10.14.0.1/24"]},
"streamSettings":{"network":"masque","security":"tls","tlsSettings":{"alpn":["h3","h2"],
"certificates":[{"certificateFile":"$T/c.pem","keyFile":"$T/k.pem"}]}}}],
"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
E
n "$1" run -c $T/s.json > $T/s.log 2>&1 &
"$2" -d "$3" > $T/c.log 2>&1 &
sleep 3 # all of them listen, and there is no tunnel before the first request
for i in 1 2; do
  curl -sk -m 20 -x socks5://127.0.0.1:1080 -o /dev/null -w '%{http_code} %{time_total}\n' https://10.9.0.3/
done
```

The directory has this `config.yaml`:

```yaml
socks-port: 1080
mode: rule
proxies:
  - {name: m, type: masque, server: 10.9.0.2, port: 443, username: u@example.com, password: p, sni: site.test, skip-cert-verify: true, network: h3, udp: true}
rules: ["MATCH,m"]
```

The clients were built from Mihomo af0c8cd6 and PrizrakCore v1.19.35-r1. Neither
can log in with a name and a password as released. The patch adds `username` and
`password` to `type: masque`: with them the client sends `Authorization: Basic`
in its CONNECT request, uses the path `/.well-known/masque/ip/*/*/`, takes its
addresses from what the server assigns, and needs no keys. It changes nothing of
QUIC or of the size of packets.

The MASQUE client of Xray needs no patch and does not have the delay, as its QUIC
starts with 1350 bytes and not 1242: 0.29 s with the baseline and with this.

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

- One path of the real internet was measured, on 2026-12-29: 35 ms to a rented
  server, HTTPS to 1.1.1.1, five new tunnels per client and server. XTLS
  c2a7926c: Mihomo 3.33 to 3.71 s, PrizrakCore 3.35 to 3.46. A build with this and
  the other open changes: 0.34 to 0.58 and 0.33 to 0.39. The rest is emulated.
- No path here has an MTU known to be below 1500.
- What is not TCP inside of the tunnel, such as QUIC, is not asked for anything,
  so its first packets of more than about 1200 bytes are dropped as before.
- How large the packets are that a client can send is not known here, only for how
  long it had the time to find out. When two or three of its first tries are lost,
  a connection can wait as before.
- With an `mtu` near what the path takes, set at both sides, a client can have
  segments that never fit, as before: at an MTU of 1500 quic-go stops at packets
  that hold 1399 bytes.

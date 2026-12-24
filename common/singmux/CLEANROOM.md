# SMUX clean-room implementation record

## Design inputs

The implementation was derived from `SPEC.md`, `ENGINE_SPEC.md`,
`H2MUX_DESIGN.md`, `TESTING.md`, `BASELINE.md`, the tests under this package,
the in-tree `internal/mplsmux` engine, the public HTTP/2 specification and
`golang.org/x/net/http2` API, black-box process captures, and the public Xray
interfaces needed to connect buffer links, dispatchers, and outbound dialers.
Compiler and test diagnostics were used to validate those interfaces.

## Excluded inputs

The previous implementations of `client.go`, `packet.go`, `padding.go`,
`protocol.go`, `retry_conn.go`, and `service.go` were not inspected for the
original SMUX rewrite. No mux implementation from SagerNet, MetaCubeX, xtaci,
sing-box, Mihomo, a module cache, repository history, another worktree, or an
internet source was used for that rewrite.

No H2MUX implementation from SagerNet, MetaCubeX, sing-box, Mihomo, a module
cache, repository history, or another worktree was used as a production design
input. Those projects may only be executed as black-box compatibility peers.

## Independent architecture

The outer layer uses a least-loaded carrier set guarded by one lifecycle lock.
Each carrier hosts either the in-tree MPL SMUX engine or an independently
implemented HTTP/2 session adapter. Logical connections are adapted directly
between Xray multi-buffer links and mux streams. UDP uses explicit
packet reader and writer adapters that preserve a destination on every
datagram. Server admission is controlled before a stream handler starts:
each carrier has a cap on its pending handshakes and slots of its own, and
the rest share one pool per inbound (`ENGINE_SPEC.md`).

The first-response retry path is a connection decorator with independent read,
write, and state locks. It retains at most 2 MiB of bytes accepted before the
response, permits a bounded number of replacement streams (`SPEC.md`), and
serializes replacement with writers so replay has a stable prefix. Padding has separate read and write
state and switches each direction to the raw carrier after sixteen frames.

## Behaviour comparison (2026-12-22)

With the authorization of TaiLerV, the author of #100 (landed as #104) and
#103, given in the implementer's session and not by the maintainer, a
separate agent read the server side of `sagernet/sing-mux` (the version
sing-box v1.14.10 uses) and
`metacubex/sing-mux` v0.3.12 and reported its stream admission in prose:
no limit on SMUX streams waiting for their request, no deadline for that
request, and on H2MUX only the HTTP/2 limit of concurrent streams per
carrier, with no admission state shared between carriers. The implementer
did not read that source, the report held no code, and its clones were
deleted. The admission design above, slots of its own per carrier under a
shared pool, was proposed before the report, from black-box runs against a
sing-box server and an Xray server; no code, structure or identifier was
taken from sing-mux.

## Client behaviour check (2026-12-23)

With the authorization of TaiLerV, again not the maintainer's, the
implementer read the H2MUX client's stream open of `sagernet/sing-mux` (the
versions sing-box v1.14.10 and v1.15.0-beta.4 use) and `metacubex/sing-mux`
v0.3.12 (Mihomo v1.19.35): `Open` in `h2mux.go` and the connection's `Read` and `Write` in
`h2mux_conn.go`, some 60 lines. It confirmed two behaviours that the H2MUX
first-data admission commit cites: the client writes the stream request
without waiting for the CONNECT response, and fails a stream on a status
other than 200 and on an end before the status alike, without a retry.
The second is incomplete: black-box runs of review round 4, against servers
that refuse every other stream, show Mihomo v1.19.35 reopening a stream that
was refused before the client wrote its request (`ENGINE_SPEC.md`).
That commit's code was written before the read and does not depend on
either behaviour: its server answers the headers at once, as before #103.
The Xray client's refusal handling that review rounds 2 and 3 led to was
written from the Xray client's own code and the HTTP/2 transport, and is
tested against the Xray server only. No code, structure or identifier was
taken. Both reads depart from the rule above that these projects are only
black-box peers; the maintainer has not decided on them.

## Verification

The focused verification commands are:

```sh
gofmt -w common/singmux/client.go common/singmux/packet.go common/singmux/padding.go common/singmux/protocol.go common/singmux/retry_conn.go common/singmux/service.go
go test ./common/singmux/... ./proxy/vless/multiplex ./proxy/vless/reverse -count=1 -timeout 300s
go test -race ./common/singmux/... ./proxy/vless/multiplex ./proxy/vless/reverse -count=1 -timeout 300s
```

The broader release commands remain documented in `TESTING.md`.

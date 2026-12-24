# VLESS behavior and performance baseline

Baseline ID: `vless-v0-behavior-2026-07-17`

This baseline fixes the observable behavior of the plain VLESS v0 TCP and Mux
paths before production optimization. XTLS/Vision, UDP framing, fallback
routing, and the optional VLESS encryption handshake remain outside this first
measurement and must retain their existing tests and process gates when a
shared code path changes.

## Source and conditions

- Xray commit: `8e3f90260e0887d12bef3b54d38fd18818fd2cfb` plus the
  characterization test in `encoding/behavior_test.go`.
- Host: darwin/arm64, Apple M3 Max, Go 1.26.5.
- Benchmark command:

  ```sh
  go test ./proxy/vless/encoding -run '^$' \
    -bench 'Benchmark(Encode|Decode)(Request|Response)Header' \
    -benchmem -benchtime=2s -count=5
  ```

## Frozen wire behavior

The deterministic user ID is `00112233-4455-6677-8899-aabbccddeeff`.

| Message | Hexadecimal wire representation |
| --- | --- |
| TCP to `example.com:443` | `0000112233445566778899aabbccddeeff000101bb020b6578616d706c652e636f6d` |
| TCP to `192.0.2.1:443` | `0000112233445566778899aabbccddeeff000101bb01c0000201` |
| TCP to `[2001:db8::1]:443` | `0000112233445566778899aabbccddeeff000101bb0320010db8000000000000000000000001` |
| Mux command | `0000112233445566778899aabbccddeeff0003` |
| Empty response | `0000` |

The characterization suite also fixes these stream semantics:

- a valid header decoded from the inbound first buffer is not classified as a
  fallback;
- bytes received after that header remain available as the first payload;
- every split between byte 18 and the end of domain, IPv4, IPv6, and Mux
  headers falls back to the streaming decoder without losing payload bytes;
- plain TCP has no body framing or transformation;
- the outbound buffers the request header and waits up to 500 ms for an
  immediately available first payload before flushing, whether or not the
  dispatcher gave the link reader a timeout; with Vision, a wait that ends
  without a payload sends a padding-only block after the header;
- the inbound buffers the response header and flushes it with the first
  response payload.

## TCP half-close lifecycle

A successful upload EOF on a TCP request is propagated as a write-half close
when the outbound connection supports `CloseWrite`. The download direction
remains open until the peer response and EOF have been delivered. This applies
to plain TCP, TLS, and REALITY VLESS carriers and does not add VLESS bytes. On
TLS and REALITY the write-half close is `CloseWrite` of the TLS connection,
which sends a close_notify alert: a 19-byte application-data record in TLS
1.3, right after the last payload of that direction. Upstream sends the same
alert from the client only when it closes the whole connection, after the
one-second uplink-only/downlink-only timeout; the 2026-10-27 capture saw no
server alert from upstream before the client closed.
Transports without half-close support retain their existing lifecycle. This
baseline covers one VLESS connection per TCP/TLS/REALITY carrier; it does not
establish SMUX logical-stream half-close support.

The Linux process regression covers TLS and REALITY, with and without Vision,
plus SOCKS/Freedom and Dokodemo/Freedom controls:

```sh
GOTOOLCHAIN=auto go test -tags integration ./common/singmux \
  -run '^(TestShortOriginHalfCloseControl|TestShortSOCKSHalfCloseControl|TestDokodemoHalfCloseControl|TestVLESSShortConnectionStability)$' \
  -count=1 -v
GOTOOLCHAIN=auto go test -tags integration ./common/singmux \
  -run '^TestVLESSShortConnectionBurstStress$' -count=5 -v
```

## Header baseline

Medians of five runs:

| Operation | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| Encode TCP/domain request | 113.2 | 172 | 6 |
| Decode TCP/domain request | 190.8 | 248 | 7 |
| Encode empty response | 51.66 | 104 | 2 |
| Decode empty response | 64.08 | 104 | 2 |

The request encoder allocation profile attributes almost all objects to
`EncodeRequestHeader`, address/port serialization, and returning the pooled
stack buffer. The decoder adds the returned request/addons objects, domain
construction, address parsing, and the same buffer return. The benchmark uses
a resettable `bytes.Reader`, so its reader does not contribute an allocation.

The existing shared domain-address benchmark records a 37.82 ns median, 20
B/op, and 3 allocs/op, accounting for half of the request encoder's allocation
count.

The inbound first-buffer A/B benchmark records:

| Variant | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| Current unmanaged `make` | 915.8 | 8,240 | 2 |
| Owned pooled candidate | 40.38 | 72 | 2 |

The pooled candidate reduces allocated bytes by 99.1% and the isolated setup
time by about 95.6%. The object count is unchanged because both variants expose
the buffer object through the benchmark sink; the material difference is the
8 KiB backing store.

## Optimization worklist

1. **Inbound first buffer.** `inbound.Handler.Process` currently creates an
   unmanaged `buf.Size` byte slice for every accepted connection. Replacing it
   with an owned pooled buffer is the clearest connection-rate and GC target,
   provided fallback handoff and coalesced payload ownership stay unchanged.
2. **Plain header fast path.** Empty addons are the dominant VLESS/SMUX case.
   Encoding directly into caller-owned storage can avoid the temporary pooled
   buffer, interface escapes, and the second header copy while preserving the
   exact bytes above.
3. **Contiguous first-buffer decode.** The common path already has the whole
   header in the first read but parses it through several `io.Reader` calls.
   A bounded contiguous parser can reduce calls and temporary objects, with the
   fragmented-reader path retained as the fallback.
4. **Address serialization.** Domain encoding currently creates temporary
   byte slices for the type/length, port, and string conversion. Prefer a
   buffer-aware specialization; changing the shared protocol parser requires
   benchmarks for its other callers.
5. **Per-connection orchestration.** Contexts, activity timers, task closures,
   logging, and the two `buf.Copy` option closures are plausible setup costs.
   They require a process profile before modification.
6. **First-payload wait.** The 500 ms coalescing window trades a syscall for
   startup latency. It must be evaluated with both immediate-payload throughput
   and delayed/empty-payload latency, not changed from a throughput benchmark
   alone.

Header microbenchmarks characterize connection setup. Linux process-level
VLESS throughput and connection-rate tests remain the acceptance gate for any
production optimization.

## Optimized result

The first optimization pass keeps the frozen behavior above and changes only
the common plain-VLESS setup path:

- inbound first reads now use an owned pooled buffer, with explicit cleanup on
  pre-handoff errors and cleanup of any bytes left in `BufferedReader`;
- empty-addons request and response headers use a single exact-sized write;
- domain, IPv4, and IPv6 serialization is specialized in that plain fast path;
- complete plain headers in the first read use a contiguous decoder, while
  fragmented headers, non-empty addons, and unusual inputs keep the original
  streaming decoder.

Five-run medians after optimization:

| Operation | Baseline | Optimized | Allocated bytes | Allocations |
| --- | ---: | ---: | ---: | ---: |
| Encode TCP/domain request | 113.2 ns | 53.26 ns | 172 -> 128 | 6 -> 2 |
| Encode empty response | 51.66 ns | 30.35 ns | 104 -> 80 | 2 -> 1 |
| First-buffer setup | 677.7 ns | 62.49 ns | 8,240 -> 72 | 2 -> 2 |
| Contiguous TCP/domain decode | 334.9 ns | 209.6 ns | 416 -> 344 | 12 -> 10 |

The first-buffer decode row includes construction of the benchmark's
`BufferedReader`; the same harness is used on both sides. The streaming decode
benchmark is deliberately unchanged and remains the fragmentation control.

Linux/arm64 process gates use locally started Xray, sing-box, and mihomo
binaries:

- VLESS interoperability: 16/16 combinations passed (both peers, both Xray
  directions, TCP and UDP, padding off and on);
- VLESS server full-duplex ratios against sing-mux over three complete runs:
  `0.928`, `0.988`, and `0.938`, all below the `1.10` regression limit;
- reconnect/resource stress kept zero loopback error/drop/CRC/carrier deltas.
  One initial `mihomo` to Xray-server stream was reset; the isolated topology
  then passed five independent runs (15/15 cycles), so the reset is recorded
  as a non-reproduced process-test flake rather than hidden.

Worklist items 1-4 are complete. The broader context/task orchestration in item
5 remains deferred, and the 500 ms coalescing window in item 6 is unchanged.

## TCP setup optimization pass (2026-07-18)

This pass measured and optimized three costs on the plain VLESS TCP setup path.
Results are medians on the baseline host; each steady-state benchmark was run
ten times unless noted otherwise.

| Operation | Before | After | Allocated bytes | Allocations |
| --- | ---: | ---: | ---: | ---: |
| Ready first-payload pipe read | 139.0 ns | 18.27 ns | 248 -> 0 | 3 -> 0 |
| Plain-flow traffic-state selection | 26.6 ns | 1.97 ns | 112 -> 0 | 1 -> 0 |
| Header + 1400-byte first payload | 151.4 ns | 131.9 ns | 184 -> 192 | 6 -> 6 |

The pipe fast path checks already-buffered data before allocating a timer. The
timeout duration and timeout/EOF behavior are unchanged. Plain VLESS no longer
creates the Vision-only traffic state; the Vision control benchmark remains at
112 B and one allocation. `BufferedWriter.SetFlushNext` now transfers the first
payload buffers alongside the header rather than copying their bytes into the
header buffer. It still makes one underlying multi-buffer write; the additional
eight bytes are slice metadata, not payload storage. This transfer was
reverted on 2026-10-27: on TLS and REALITY each buffer of that write became
its own record, so the header left in a record of its own (see "Header and
first payload in one TLS record").

TCP lifecycle characterization also found and fixed two resource leaks:
failed TLS/REALITY/header setup now closes the dialed connection, and listener
wrapping or post-listen configuration errors close the bound listener. These
are correctness fixes and are not counted as throughput improvements.

Acceptance gates for this pass:

- race tests passed for TCP transport, pipe, common buffers, and all VLESS
  packages;
- all local `TestVless*` scenarios passed, including plain, TLS, Vision, and
  REALITY variants;
- Linux/amd64 test binaries cross-compiled for TCP transport, pipe, common
  buffers, VLESS encoding, and VLESS inbound;
- `go vet` reports only the four pre-existing Vision `unsafe.Pointer`
  diagnostics in inbound and outbound.

## Header and first payload in one TLS record (2026-10-27)

The 2026-07-18 transfer of the first payload buffers handed the header to
`BufferToBytesWriter` as a separate slice, and the inbound response prefix
writer did the same with the two-byte response header. `net.Buffers` writes
each slice with its own `Write`, and on TLS and REALITY each `Write` is a
record. Right after the handshake the client therefore sent a record holding
only the request header (43 bytes without flow, 61 with Vision, for an IPv4
destination) and the server a 19-byte record holding only the response
header. Stock Xray sends neither: upstream copies the first payload into the
header buffer and writes both at once. Per-flow constant record sizes are
features a passive classifier can use, so this pass restores upstream's
copy: `BufferedWriter` in flush-next mode and `PrefixWriter` copy the first
payload behind the header and pass the result as one buffer, or as
`buf.Size` chunks when it is larger. The prefix methods on
`BufferToBytesWriter` and `SequentialWriter` are gone.

Record sizes after the handshake on loopback, Xray client and server over
REALITY, sniffing enabled on the client's SOCKS inbound, a 517-byte request
echoed back, four connections per binary (`application data` lengths; the
first client record is the encrypted Finished):

| Binary | Client records | Server records after the handshake |
| --- | --- | --- |
| upstream `1b1647cd`, no flow | `53 560` | `536` |
| fork `72ba70ee`, no flow | `53 43 534` | `19 534` |
| this change, no flow | `53 560` | `536` |
| fork `72ba70ee`, Vision | `53 61 565..754` | `19 590..786` |
| this change, Vision | `53 655..827` | `558..697` |

Every Vision record size varies with its random padding. The trailing 19-byte
record each direction still shows in the fork is the close_notify of the
write-half close described above, not a VLESS header. These binaries predate
PR #61, so without sniffing their outbound sent its header before the first
payload arrived; since #61 it waits for the first payload whatever the link
reader, and the integration test below runs without sniffing.

Isolated benchmarks, linux/amd64, AMD Ryzen 9 9950X, Go 1.27.3, CPU governor
`powersave`, host load average 3-4; before and after binaries alternated in
five rounds of two samples, medians of ten:

```sh
go test ./common/buf -run '^$' -benchmem -count=2 \
  -bench 'Benchmark(BufferedWriterHeaderAndFirstPayload|BufferedTCPWriterHeaderAndFirstPayload|PrefixedBufferedTCPWriterHeaderAndFirstPayload|VLESSResponsePrefixWriter|PrefixedBufferedSequentialWriter|IdlePrefixWriter|HeaderAndFirstPayloadOverTLS)$'
```

| Benchmark (1400-byte first payload) | Before | After | Bytes | Allocations |
| --- | ---: | ---: | ---: | ---: |
| Request header over TLS | 3.630 µs | 2.161 µs | 153 -> 160 | 4 -> 5 |
| Response header over TLS | 3.630 µs | 2.203 µs | 104 -> 160 | 3 -> 5 |
| `BufferedWriter` flush-next, recording writer | 75.99 ns | 81.51 ns (~) | 168 -> 160 | 5 -> 5 |
| `PrefixWriter` to `io.Discard` | 69.63 ns | 87.30 ns | 240 -> 273 | 5 -> 6 |
| Prefixed `SequentialWriter` to `io.Discard` | 59.38 ns | 70.75 ns | 168 -> 176 | 5 -> 6 |

The TLS benchmarks write through a real `crypto/tls` client on loopback and
are the path a connection takes: one sealed record and one system call
instead of two. The writer-only benchmarks add the copy of the first payload
and one slice allocation; they write to `io.Discard` and miss the record cost.
The process benchmark (`BenchmarkVLESSTCPProcess`, 50 connections, five
samples each) shows no significant change: TLS no flow 1.263 -> 1.263 ms,
TLS Vision 1.259 -> 1.328 ms (p=0.84), REALITY no flow 1.523 -> 1.491 ms,
REALITY Vision 1.504 -> 1.540 ms (p=0.55). It ran before PR #61: its client
has no sniffing, so only the server side changed there.

Regression tests: `TestHeaderAndFirstPayloadShareOneTLSRecord` and
`TestHeaderWithLargeFirstPayloadKeepsBytesAndLeadsWithPayload`
(`common/buf/writer_tls_record_test.go`) count the records of a real TLS
client, and the integration test
`TestVLESSTCPHeaderSharesTLSRecordWithFirstPayload`
(`common/singmux/vless_tcp_record_integration_test.go`) reads the records
between an Xray client and server over TLS and REALITY, with and without
Vision.

## TLS, REALITY, and Vision process baseline (2026-07-18)

This baseline starts a local Xray VLESS TCP server and a long-lived local Xray
SOCKS/VLESS client. Every measured operation opens a fresh SOCKS connection,
which creates a fresh VLESS transport connection, completes TLS or REALITY,
round-trips an echo payload, and closes the connection. Process startup and
the readiness warm-up are outside the timed region.

The host is darwin/arm64, Apple M3 Max, Go 1.26.5. These are medians of five
fixed 50-connection samples:

| Server mode | Connection round trip |
| --- | ---: |
| TLS, no flow | 3.296 ms/op |
| TLS, Vision | 3.223 ms/op |
| REALITY, no flow | 3.728 ms/op |
| REALITY, Vision | 3.838 ms/op |

The command is deliberately bounded to avoid exhausting the macOS ephemeral
port range during rapid TLS/REALITY connection churn:

```sh
go test -tags integration ./common/singmux -run '^$' \
  -bench '^BenchmarkVLESSTCPProcess$' -benchtime=50x -count=5
```

The corresponding correctness gate covers Xray, sing-box, and Mihomo clients
across all four modes (12 scenarios). Three complete post-change runs passed,
for 36/36 scenario executions.

The first measured Vision optimization replaces two reflection field searches
per connection with checked, per-concrete-type cached offsets shared by the
inbound and outbound paths. Its isolated five-run median changed from 51.97 ns
to 12.34 ns (76.3% lower), with zero allocations before and after. Invalid or
changed TLS layouts are now rejected instead of silently interpreting offset
zero as a `bytes.Reader` or `bytes.Buffer`.

The process numbers are regression baselines, not evidence for a 40 ns change:
cryptographic handshake and scheduling noise dominate their millisecond scale.
Linux runtime measurements remain required before making release-level server
capacity claims; the Darwin gate proves behavior and gives a reproducible local
directional signal only.

## Removed-user connection tracking (2026-10-12)

`Process` now tracks every connection it authenticates for a user with an
email, so `RemoveUser` can close it (`proxy.UserConnections`). The cost is
per connection, at setup and teardown; nothing runs per packet. Linux/amd64
(Debian 13, kernel 6.12, 32 CPUs, `powersave` governor, not changed), Go
1.27.2, `GOFLAGS=-tags=http2legacy`, candidate `0906ebf7` against baseline
`9ce136ea`.

Microbenchmarks, medians of five runs:

```sh
go test ./proxy/vless/inbound -run '^$' -bench 'BenchmarkProcess' -benchmem -count=5
go test ./proxy -run '^$' -bench 'BenchmarkUserConnections' -benchmem -count=5
```

| Operation | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| Worker context alone (control) | 61.0 | 96 | 2 |
| Worker context + tracking, real validator, 1 user | 298.1 | 624 | 8 |
| Worker context + tracking, real validator, 10,000 users | 338.0 | 624 | 8 |
| Same, 32 goroutines, 1,024 users | 727.6 | 624 | 8 |

Tracking adds about 240 ns and 6 allocations per connection. A memory
profile attributes them to the connection's own context and its cancel
function, the tracked entry, and the parent's child map and done channel;
the last two are allocated anyway once downstream code derives a context
from the worker's, which now happens on the tracked one instead.

Process benchmark: one Xray server and one Xray client per mode, a new VLESS
connection per operation; the client binary is the candidate in every run
and only the server changes. Three rounds alternating baseline and candidate
servers, five samples of 200 connections each, so 15 samples per cell:

```sh
XRAY_E2E_BIN=<candidate> XRAY_E2E_SERVER_BIN=<baseline|candidate> \
  go test -tags 'integration http2legacy' ./common/singmux -run '^$' \
  -bench '^BenchmarkVLESSTCPProcessUserEmail$' -benchtime=200x -count=5
```

| Server mode | Baseline median | Candidate median | Change |
| --- | ---: | ---: | ---: |
| TLS, no flow, email | 1.222 ms | 1.227 ms | +0.4% |
| TLS, no flow, no email | 1.224 ms | 1.226 ms | +0.2% |
| TLS, Vision, email | 1.241 ms | 1.252 ms | +0.9% |
| TLS, Vision, no email | 1.247 ms | 1.228 ms | -1.5% |
| REALITY, no flow, email | 1.486 ms | 1.479 ms | -0.5% |
| REALITY, no flow, no email | 1.471 ms | 1.506 ms | +2.3% |
| REALITY, Vision, email | 1.484 ms | 1.505 ms | +1.4% |
| REALITY, Vision, no email | 1.481 ms | 1.485 ms | +0.3% |

The baseline and candidate sample ranges overlap in every cell, and the
cells without an email, which take no tracking path, move as much as those
with one: the process benchmark shows no regression beyond noise. It is a
regression gate, not evidence for the 240 ns figure, which the
microbenchmark measures. Not measured: throughput of established
connections, which tracking does not touch, and contention at connection
rates above what one client process generates.

## Inbound connection tracking for removal (2026-10-12)

Every TCP and Unix socket worker now tracks the connections it serves, so
closing the inbound ends them. Same host and conditions as the section
above; candidate is the branch fix/remove-inbound-closes-connections against
`47108c0d`.

```sh
go test ./app/proxyman/inbound -run '^$' -bench '^BenchmarkTCPWorkerAcceptedConnection$' -benchmem -count=5
```

Two rounds alternating baseline and candidate, ten samples each: median
160.5 ns, 544 B, 3 allocations per accepted connection before; 215.3 ns,
569 B, 4 allocations after. The tracked entry is the added allocation; the
existing budget of 11 allocations (`TestTCPWorkerAcceptedConnectionAllocationBudget`)
holds.

`BenchmarkVLESSTCPProcessUserEmail`, run as above (three rounds, 15 samples
per cell, the candidate client against both servers), moved between -1.4%
and +1.8% per cell with overlapping ranges: no change beyond noise.

## Inbound connection closing through the worker context (2026-12-20)

The sync with XTLS/Xray-core b813aa5f replaces the fork's tracker of live
inbound connections (`liveConnections`, previous section) with upstream's:
each connection's context derives from the worker's, and
`inboundWorker.handle` closes the connection through `context.AfterFunc`.
The worker still serves the connection inline. Host: Linux 6.18 (WSL2)
x86_64, 16 CPUs, no frequency governor exposed, go1.27.5, idle apart from
the benchmark. Baseline `a6a67647`, candidate `2bec34c1`.

```sh
go test ./app/proxyman/inbound -run '^$' \
  -bench '^(BenchmarkTCPWorkerAcceptedConnection|BenchmarkTCPWorkerWithChildCancelContext)$' \
  -benchmem -count=10
```

| Benchmark | Baseline median | Candidate median |
| --- | ---: | ---: |
| Accepted connection | 498.7 ns, 568 B, 4 allocs | 1035 ns, 1081 B, 10 allocs |
| With child cancel context | 972.9 ns, 1033 B, 9 allocs | 1070 ns, 1177 B, 12 allocs |

A memory profile attributes the candidate's 10 allocations to
`context.AfterFunc` and its registration with the parent (4), the
connection's context (2), the parent's done channel (1), the closures of
`handle` (2) and `session.ContextWithConnection` (1). The budget of 11
(`TestTCPWorkerAcceptedConnectionAllocationBudget`) holds. For comparison,
upstream's goroutine per connection on the candidate tree took 2125 ns,
1129 B and 11 allocations.

Process gate: `BenchmarkVLESSTCPProcessUserEmail` as in "Removed-user
connection tracking" with `-tags integration` (the branch has no
`http2legacy`), the candidate client (`027322a2`) against the `a6a67647`
and `027322a2` servers, three rounds alternating, 15 samples per cell:

| Server mode | Baseline median | Candidate median | Change |
| --- | ---: | ---: | ---: |
| TLS, no flow, email | 2.655 ms | 2.364 ms | -11.0% |
| TLS, no flow, no email | 2.528 ms | 2.452 ms | -3.0% |
| TLS, Vision, email | 2.484 ms | 2.383 ms | -4.1% |
| TLS, Vision, no email | 2.668 ms | 2.385 ms | -10.6% |
| REALITY, no flow, email | 2.855 ms | 2.781 ms | -2.6% |
| REALITY, no flow, no email | 2.854 ms | 2.818 ms | -1.3% |
| REALITY, Vision, email | 2.807 ms | 2.866 ms | +2.1% |
| REALITY, Vision, no email | 2.878 ms | 2.769 ms | -3.8% |

Every cell's baseline and candidate ranges overlap, and the spread within
a cell is about 15%: no regression beyond noise, and no evidence of a gain
either. The first round started under load left by the builds (load
average 6.6). The 0.5 us per accepted connection the microbenchmark
measures is about 0.02% of a connection here; the process benchmark cannot
show it. Not measured: contention on the worker context at accept rates
above what one client process generates.

## UDP packet readers and writers: how to measure (2026-12-21)

The fork keeps a UDP datagram whole up to the 65535 bytes the framings allow
and drops, rather than cuts, one a writer or socket cannot take (docs/FORK.md,
UDP datagrams above `buf.Size`). These isolated benchmarks cover the readers
and writers that change made; each reads from or writes to an in-memory
stand-in for the peer, so they measure framing and buffering, not a socket or
a cipher. One op is one datagram. Sizes: 64 and 1200 bytes (a DNS and a QUIC
datagram), 8192 (`buf.Size`) and 9000 (above it).

| Benchmark | Package | Primitive |
| --- | --- | --- |
| `BenchmarkLengthPacketReader` | `proxy/vless/encoding` | VLESS length-prefixed UDP reader |
| `BenchmarkAuthenticationReaderPacket`, `BenchmarkAuthenticationWriterPacket` | `common/crypto` | VMess packet-mode body reader and writer |
| `BenchmarkPacketReader`, `BenchmarkPacketWriter` | `proxy/trojan` | Trojan UDP reader and writer |
| `BenchmarkReadPacket`, `BenchmarkEncodeBatchPacket` | `proxy/vless/multiplex` | Mux.Cool/XUDP packet block reader, UDP session writer |
| `BenchmarkPacketReader`, `BenchmarkPacketWriter` | `common/xudp` | XUDP client reader and writer |
| `BenchmarkPacketWriterWrite` | `proxy/freedom` | connected and unconnected UDP writers |
| `BenchmarkUDPConnClientRead` | `proxy/wireguard` | WireGuard and MASQUE `UDPConnClient` read path |

Two more isolate fixes of the same branch on these paths:
`BenchmarkTimeoutWrapperReaderReadMultiBuffer` (`common/buf`), the abandon
lock a read without a deadline now takes (6401a4cc, 539bbe61),
and `BenchmarkPacketWriterWriteMultiBuffer` (`proxy/dokodemo`), the lock
around the TPROXY reply sockets (b7528f40).

Run baseline and candidate on the same idle Linux host, one package at a
time, and compare medians with `benchstat` (main builds with
`GOFLAGS=-tags=http2legacy`, this branch without):

```sh
go test ./proxy/vless/encoding -run '^$' -bench '^BenchmarkLengthPacketReader$' \
  -benchmem -count=10 -timeout 600s
```

What a baseline at main `e4b6136b`, before this change, can run:

- The 9000-byte cases of the Trojan and XUDP readers, the 8192-byte case of
  the Trojan writer and the `9000+1200` case of `UDPConnClient` fail there
  (refused, or returned cut): they measure the candidate only.
- There the Mux.Cool reader and writer are `common/mux`'s `PacketReader`
  and `Writer` (upstream e17392a9 moved them into `proxy/vless/multiplex`):
  a baseline needs a port of the two benchmarks to that API, and the result
  mixes the datagram change with upstream's rewrite.
- There freedom's `NewPacketWriter` takes no context and a `*FinalRule`: a
  baseline drops the context argument.
- Every other benchmark above runs there unchanged.

### Results, main `e4b6136b` against `f829fc78` (2026-12-22)

Linux 6.18 (WSL2) x86_64, AMD Ryzen 7 5700X, 16 threads, no frequency
governor exposed, go1.27.5, idle host. Main built with
`GOFLAGS=-tags=http2legacy`, the candidate without tags. Each benchmark ran
`-count=5` twice, alternating main and candidate (10 samples each), and
`benchstat` compared the medians. A change in time or memory is listed when
p < 0.05; "~" means no significant difference.

| Benchmark | Size | Main | Candidate |
| --- | --- | ---: | ---: |
| `LengthPacketReader` | 64, 1200 | 60.3, 69.6 ns | +2.5%, ~ |
| | 8192 | 147.1 ns, 64 B | -15%, 56 B |
| | 9000 | 188.9 ns, 3 allocs, 112 B | 389.4 ns, 4 allocs, 153 B |
| `AuthenticationReaderPacket` | 64 | 187.3 ns | +10% |
| | 1200, 8192 | | ~ |
| | 9000 | 599.8 ns, 8 allocs, 362 B | 787.4 ns, 8 allocs, 386 B |
| `AuthenticationWriterPacket` | 64 | 112.4 ns | +11% |
| | 1200, max | | ~ |
| Trojan `PacketReader` | 64 to 8192 | | ~ |
| | 9000 | fails | 527.5 ns, 9 allocs |
| Trojan `PacketWriter` | 64, 1200 | 122.2, 139.1 ns | +8.4%, +4.7% |
| | 8192 | fails | 260.4 ns |
| Mux.Cool `ReadPacket` | 64, 1200 | 162 B | ~; 138 B |
| | 8192 | 352.6 ns, 218 B | +4.9%, 194 B |
| | 9000 | fails | 733.2 ns, 10 allocs |
| Mux.Cool `EncodeBatchPacket` | 64, 1200, 8192 | 209.5, 220.2, 276.8 ns; 8 allocs, 148 B | +2.5%, +3.7%, +13%; 10 allocs, 164 B |
| XUDP `PacketReader` | 64 to 8192 | | ~ |
| | 9000 | fails | 568.9 ns |
| XUDP `PacketWriter` | 64, 1200, max | | +3.1%, +2.0%, ~ |
| freedom `PacketWriterWrite` connected | 64, 1200, 8192 | 70.8, 73.9, 184.6 ns | -13%, ~, -34% |
| | 9000 | 139.8 ns, 4 allocs, 104 B | ~, 3 allocs, 80 B |
| freedom unconnected | 64, 1200, 8192 | 97.7, 106.0, 205.5 ns | +18%, +23%, ~ |
| | 9000 | 176.7 ns, 6 allocs, 156 B | +13%, 5 allocs, 132 B |
| `UDPConnClientRead` | 64, 1200, 8192 | 160.5, 169.0, 224.3 ns | -48%, -42%, -9% |
| | 9000+1200 | returns the 9000 cut | 213.1 ns, 4 allocs, 84 B |
| `TimeoutWrapperReaderReadMultiBuffer` | plain, counted | 5.3, 7.1 ns | 10.9, 12.2 ns; 0 allocs |
| dokodemo `PacketWriterWriteMultiBuffer` | target, no source | 82.8, 46.4 ns; 2, 1 allocs; 72, 48 B | 93.4, 56.9 ns; 3, 2 allocs; 80, 56 B |

Reading: datagrams above `buf.Size` cost about 200 ns more, because they
are read whole instead of cut or refused; the VLESS reader takes one more
allocation for them, VMess 24 more bytes. The timeout wrapper's abandon
lock costs about 5 ns a read, and the TPROXY reply sockets' lock about
10 ns and one 8-byte allocation a reply. The Mux.Cool writer's two extra
allocations come with upstream's engine rewrite: this benchmark, run on
upstream `f964526e`'s code, also makes 10; its time was not compared there.
In `UDPConnClientRead` 9000+1200 the candidate drops the 9000-byte reply
and returns the next; debug log lines split 8 of its 10 result lines, so
benchstat missed them, and its median is taken from all 10 by hand.

Freedom's unconnected writer, which a full-cone session uses, is slower in
every sample at 64, 1200 and 9000 bytes, by 18 to 24 ns a datagram, while
main's samples span 2 to 5%. Its new per-datagram size check is on that
path; no profile has attributed the cost.

The 64-byte VMess reader and writer are slower in both rounds of the run,
by 2 to 17% from round to round, so the size of that cost is not settled.
Both paths changed: the reader reads a chunk with `buf.ReadDatagram`, and
the writer refuses a chunk that may not fit before it takes the padding.

Within the run's spread, not changes: freedom's connected writer at 64 and
8192 bytes and `LengthPacketReader` at 8192 (main's samples span 25 to 89%
there), and Mux.Cool `EncodeBatchPacket` at 8192, whose +13% comes from the
first round only.

Limitations: one op is one datagram through an in-memory peer, with no
socket, syscall or cipher, so these nanosecond costs say nothing by
themselves about a server's throughput; the process gates are the
regression check. The host is WSL2, not the pinned native release host.

## Mux.Cool client downlink with a drainable reader (2026-12-22)

A Mux.Cool client worker whose connection failed hands its sessions what the
server had sent (docs/FORK.md, `carrier.drain`). For that its reader notes,
under a lock of its own, which session it writes to: two uncontended lock
pairs a frame, on the client role only (the VLESS and VMess outbounds, XDRIVE
and a reverse's public endpoint); a server worker does not take them.

`BenchmarkClientWorkerDownlink` (`proxy/vless/multiplex`, ported from
`common/mux`) reads frames of 8192 bytes from an in-memory link for one or
eight sessions whose outputs never wait. One op is one frame.

| Sessions | Old engine `ad7d519b` | Before `6b169c45` | With the drain |
| --- | ---: | ---: | ---: |
| 1 | 439.1 ns, 11 allocs, 293 B | 374.4 ns, 8 allocs, 250 B | 407.2 ns, 8 allocs, 250 B |
| 8 | 433.0 ns, 11 allocs, 293 B | 381.5 ns, 8 allocs, 250 B | 401.6 ns, 8 allocs, 250 B |

Linux 7.2.12 (Debian 13) x86_64, AMD Ryzen 9 9950X, go1.27.5, the test
binaries of the three revisions run in turn ten times on reserved cores
(`bench-run`), medians:

```sh
go test ./proxy/vless/multiplex -run '^$' -bench '^BenchmarkClientWorkerDownlink$' \
  -benchtime 400ms -count=1 -timeout 60s
```

Reading: the lock costs about 20 to 35 ns for 8 KB, with samples that span
20 to 30%, and the reader stays faster than the old engine's. No socket or
cipher is involved, so this says nothing by itself about throughput.

## Splice of accepted connections (2026-12-24)

Since a961e537 and 69ffb935 no download from an accepted TCP connection was
spliced (docs/FORK.md). Baseline `698f219e`; the candidate server has the code
of `3467d09d`, the last commit of #120 that changed it. The follow-ups to #120
came later; see the comparison below.

`TestVLESSDownloadPerformanceAgainstBaseline` (`common/singmux`, which also
writes the configurations) downloads from a TLS 1.3 target through a SOCKS
inbound, or through a VLESS inbound behind the candidate as the client. CPU is
that of the server process for each GiB that reached the clients:

```sh
go test -c -trimpath -tags 'integration stress performance' -o perf.test ./common/singmux
cd common/singmux && bench-run --ccd -- unshare -rn sh -c 'ip link set lo mtu 1500 up
  exec ../../perf.test -test.v -test.timeout 20m \
  -test.run "^TestVLESSDownloadPerformanceAgainstBaseline$"'
```

Host: Linux 7.2.12 (Debian 13) x86_64, AMD Ryzen 9 9950X, `performance`
governor, go1.27.5. Servers, client, target and load share eight reserved
cores; other work ran on the other eight. Medians of nine rounds, the builds
in turn, with the range in brackets:

| Server CPU, ms/GiB | Baseline | Candidate |
| --- | ---: | ---: |
| SOCKS, 1 connection | 282.2 [269-297] | 234.2 [186-254] |
| SOCKS, 64 connections | 1412.4 [1339-1481] | 264.7 [254-278] |
| SOCKS, 200 connections, 2 Gbit/s in all | 1492.9 [1289-1638] | 1043.1 [802-1272] |
| TLS Vision, 1 connection | 289.2 [262-345] | 239.9 [232-246] |
| TLS Vision, 64 connections | 1352.1 [1314-1696] | 269.8 [251-276] |
| TLS Vision, 200 connections, 2 Gbit/s in all | 1494.6 [1359-1713] | 1080.2 [860-1300] |
| REALITY Vision, 1 connection | 303.6 [284-338] | 235.8 [128-251] |
| REALITY Vision, 64 connections | 1636.7 [1239-1702] | 264.1 [246-286] |
| REALITY Vision, 200 connections, 2 Gbit/s in all | 1465.1 [1281-1863] | 1031.4 [848-1137] |

| Other | Baseline | Candidate |
| --- | ---: | ---: |
| Gbit/s, SOCKS, 1 / 64 connections | 32.2 / 37.4 | 30.5 / 71.9 |
| Gbit/s, TLS Vision, 1 / 64 connections | 31.4 / 34.9 | 30.7 / 64.8 |
| Gbit/s, REALITY Vision, 1 / 64 connections | 31.1 / 30.2 | 29.0 / 57.4 |
| Round trip of 64 bytes, SOCKS, p50 / p99 | 11.5 / 19.1 us | 11.4 / 15.1 us |
| Round trip of 64 bytes, TLS Vision, p50 / p99 | 17.2 / 23.5 us | 17.2 / 21.8 us |
| Round trip of 64 bytes, REALITY Vision, p50 / p99 | 17.0 / 22.4 us | 17.2 / 22.1 us |
| Descriptors per idle connection, SOCKS / TLS Vision | 2.00 / 2.00 | 2.18 / 2.00 |

Reading: many connections gain a lot, one gains about a sixth to a quarter and
is not faster. A single TLS source queues about one record at a time, so each
splice moves little for its system calls. Without Vision the server encrypts
and nothing is spliced; there both are equal within the spread (TLS and
REALITY, 1, 64 and 200 connections). The descriptors above two are pipes that
Go keeps for reuse.

Against upstream `f964526e`, whose loop splices a MiB per call with the timers
at 24 h (`XRAY_VLESS_DOWNLOAD_BASELINE=f964526e`, a run of its own), the
candidate costs the same within the spread, except for one Vision connection:
6% more, the price of its smaller parts.

| Server CPU, ms/GiB | Upstream | Candidate |
| --- | ---: | ---: |
| SOCKS, 1 / 64 / 200 connections | 220.9 / 262.4 / 1052.0 | 253.4 / 276.7 / 1144.9 |
| TLS Vision, 1 / 64 / 200 connections | 221.8 / 250.0 / 1159.1 | 236.2 / 260.3 / 956.2 |

An idle Vision connection holds 3.99 descriptors there and 2.00 here.

The follow-ups (`e3730901`: polls again after a signal, watches a slow client,
leaves the first read to the masks) against `105e2750`, the head of #120, in the
same test. This was another host, Linux 6.18 (WSL2) with 16 CPUs, not isolated,
so its numbers do not compare with those above. They are equal within the
spread, as are throughput, round trips and descriptors:

| Server CPU, ms/GiB | #120 | With the follow-ups |
| --- | ---: | ---: |
| SOCKS, 1 connection | 633.1 [594-709] | 629.5 [584-757] |
| SOCKS, 64 connections | 414.0 [234-503] | 405.9 [367-500] |
| SOCKS, 200 connections, 2 Gbit/s in all | 2637.7 [2342-3303] | 2865.3 [2550-3985] |
| TLS Vision, 1 connection | 620.1 [585-732] | 651.7 [598-794] |
| TLS Vision, 64 connections | 663.9 [582-1061] | 704.5 [558-765] |
| TLS Vision, 200 connections, 2 Gbit/s in all | 3189.4 [2429-3920] | 2836.4 [2406-3673] |

Soak: `TestVLESSDownloadStressAndReconnect` with `XRAY_SMUX_STRESS_CYCLES=580`,
the four modes side by side for 36 minutes, one server process per mode.
Every download ended as asked and each cycle left the listener as the only
socket. Median RSS by quarter stayed within 1.4 MiB of the first (46 to 49
MiB), a Vision server kept at most 30 pipe descriptors between cycles, and
about 0.1% of the segments were sent again, with splice as without.

An earlier load, which is not in the repository, sent ready TLS records without
encrypting them to a server on one core, so that its queue was never empty.
That is the best case for splice: 316.9 against 39.9 ms/GiB for one Vision
connection and 259.8 against 43.9 for one SOCKS connection.

The microbenchmark copies 256 KiB per op between two sockets, medians of five:

```sh
go test ./proxy -run '^$' -bench '^BenchmarkCopyRawConn$' -benchmem \
  -benchtime 0.5s -count 5 -timeout 60s
```

| Copy | Time | Allocations |
| --- | ---: | ---: |
| splice | 17.2 us | 0 |
| readv | 30.7 us | 2103 B, 52 |

A user without `CAP_SYS_RESOURCE` and `CAP_SYS_ADMIN` gets pipes of two pages,
8 KiB here, once the user's pipes take `fs.pipe-user-pages-soft` pages: by
default 16384, which is 64 MiB here. An operator can set another number, and 0
for no limit. With the 64 MiB used up the candidate
still cost less than the baseline under that earlier load, the higher of two
rounds each: Vision 121.0, 278.5 and 677.8 ms/GiB against 293.6, 356.1 and
1104.5 for 1, 64 and 200 connections. One Vision connection at full speed is
slower then, 32.6 against 44.3 Gbit/s. Raising the sysctl avoids it.

With a round trip of 50 ms the smaller parts cost more than on loopback. Also
not repeatable from the repository: Vision through Mihomo 1.19.35, netem on
veth pairs, Linux 6.18 (WSL2), the server on two CPUs, medians of five rounds
with the range. The builds are `7e7afd3d`, upstream v26.12.22 (`cb0b20ee`) and
`b5531943`:

| CPU, ms/GiB | Baseline | Upstream | Candidate |
| --- | ---: | ---: | ---: |
| TLS, 20 connections, 50 ms | 1933 [1908-1959] | 156 [151-176] | 244 [224-253] |
| REALITY, 20 connections, 50 ms | 1922 [1910-2036] | 158 [150-159] | 255 [237-314] |
| TLS, 200 connections, 2 Gbit/s in all, 10 ms | 1917 [1864-2035] | 1463 [1446-1705] | 1787 [1733-1998] |

Parts of 128 and 256 KiB (`spliceChunk`) cost 17 and 22% less than 64 KiB there
with 20 connections, but 3 and 6 of 10 rounds without a limit of speed fell
below 10 Gbit/s, none with 64 KiB, and upstream's MiB reached 3.3 to 6.2. So
the part stays at 64 KiB. Why those rounds were slow was not traced; bursts
that overrun the emulated queue would explain it, and a real path may differ.

What the server sends on the wire after the switch to direct copy, captured on
a veth pair with MTU 1500 and no segmentation offload, three connections each:

| Segments from the server | Baseline | Candidate | Upstream f964526e |
| --- | ---: | ---: | ---: |
| 3 x 8 MiB at once: full size / with PSH | 86.1% / 14.3% | 99.8% / 2.4% | 99.5% / 2.6% |
| 40 objects of 1 to 120 KiB: full size / with PSH | 82.2% / 17.8% | 96.1% / 4.4% | 95.8% / 4.7% |
| 200 messages of 50 to 1400 bytes, 5 ms apart | one segment each | the same | the same |

The baseline's short segments are the 952 bytes at the end of each write of
8192. At this speed without a limit the 8 MiB downloads of the candidate and
of upstream show up to 90 fast retransmits, the baseline none. No link or
queue dropped a packet, and with all processes on one CPU both have none: the
veth pair reorders packets when the sender moves to another CPU.

The same with a target that is faster than the client: Vision over TLS, the
client Mihomo 1.19.35, 10 ms of delay each way and 300 Mbit/s towards it
(netem), three downloads in each of three rounds, without the first 300 KiB of
each. Linux 6.18 (WSL2), upstream v26.12.22 (`cb0b20ee`), the range over the
nine connections:

| Segments from the server | Baseline `7e7afd3d` | Candidate | Upstream |
| --- | ---: | ---: | ---: |
| Full size | 93.4-100% | 100% | 99.9-100% |
| With PSH | 0.3-6.8% | 0.4-2.5% | 0.2-0.3% |
| Most common distance between two PSH | 8192 B | 65160 B | 854320 B |

Not measured: a real network card, loss, REALITY's shape (its direct copy is
the same code), MPTCP. The capture tool of these two tables is not in the
repository.

Vision on this baseline misses the switch to direct copy in a stream whose
reads never end with a whole TLS record. A target that sends one large answer
at once, with no small record before it, is such a stream: none of 20
connections switched, over TLS and over REALITY alike, and they gain nothing
here. After a few small answers all did.

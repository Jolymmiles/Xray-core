# Buffer reader baseline

Measurements of the datagram readers of `common/buf`.

## DatagramReader and ReadDatagram (2026-11-12)

`datagram_performance_test.go` keeps three benchmarks of the primitives that
read a UDP datagram whole:

- `BenchmarkDatagramReaderRead`: a steady-state read of one datagram by
  `DatagramReader`, which reads into its scratch of `Size`+1 bytes and copies
  the datagram into a pooled `Buffer`, next to `PacketReader`, which reads into
  the `Buffer` and which the SOCKS, Shadowsocks and DNS outbounds used before.
  One op is one datagram returned and released. In `9000+1200` the reader also
  drops a datagram longer than `Size` before the one it returns;
  `PacketReader` would return that one cut, so the case has no other side.
- `BenchmarkDatagramReaderCreate`: what a session pays for its reader. SOCKS
  and Shadowsocks create one per UDP session, DNS one per handler.
- `BenchmarkReadDatagram`: a read of one framed datagram from a stream that
  holds it, as the VLESS, VMess, Trojan, Mux.Cool and XUDP readers call it.

### Conditions

- Source `40706516` with the benchmark file and the fixes of the second
  review in the worktree; none of them changes `DatagramReader`,
  `PacketReader` or `ReadDatagram`.
- Go 1.27.3 linux/amd64, AMD Ryzen 7 5700X (16 threads), kernel
  6.18.58.1-microsoft-standard-WSL2. WSL2 exposes no CPU governor. No build,
  test or other benchmark ran meanwhile; the load average was 1.95 at the
  start.
- Command, six samples:

  ```sh
  GOFLAGS=-tags=http2legacy go test ./common/buf -run '^$' \
    -bench '^Benchmark(DatagramReader(Read|Create)|ReadDatagram)$' \
    -benchmem -count=6 -timeout 600s
  ```

### Results

Per datagram, `BenchmarkDatagramReaderRead`:

| datagram, bytes | reader | median ns/op | range ns/op | B/op | allocs/op |
| --- | --- | --- | --- | --- | --- |
| 64 | `PacketReader` | 46.31 | 46.12-47.02 | 56 | 2 |
| 64 | `DatagramReader` | 48.70 | 48.51-49.39 | 56 | 2 |
| 1200 | `PacketReader` | 57.09 | 55.83-58.83 | 56 | 2 |
| 1200 | `DatagramReader` | 68.21 | 66.99-72.20 | 56 | 2 |
| 8192 | `PacketReader` | 128.55 | 108.00-192.10 | 56 | 2 |
| 8192 | `DatagramReader` | 172.65 | 168.00-208.10 | 56 | 2 |
| 9000, then 1200 | `DatagramReader` | 188.35 | 180.30-200.20 | 56 | 2 |

Per session, `BenchmarkDatagramReaderCreate`:

| reader | median ns/op | range ns/op | B/op | allocs/op |
| --- | --- | --- | --- | --- |
| `PacketReader` | 13.48 | 12.84-14.25 | 16 | 1 |
| `DatagramReader` | 1389 | 1114-1524 | 9472 | 1 |

Per datagram, `BenchmarkReadDatagram`:

| datagram, bytes | median ns/op | range ns/op | B/op | allocs/op |
| --- | --- | --- | --- | --- |
| 1200 | 53.55 | 51.26-57.47 | 48 | 1 |
| 8192 | 107.00 | 98.68-133.20 | 48 | 1 |
| 8193 | 374.90 | 355.70-390.20 | 169 | 4 |
| 16384 | 717.10 | 683.20-772.10 | 169 | 4 |
| 32768 | 1380.50 | 1368-1475 | 266 | 6 |
| 32769 | 1487 | 1449-1499 | 371-375 | 8 |
| 65535 | 2755 | 2742-2765 | 538-542 | 11 |

`DatagramReader` allocates per datagram what `PacketReader` does, 56 bytes in
2 allocations for the `MultiBuffer` and its `Buffer`; the payload comes from
the pool on both sides. Its copy costs 2 ns for 64 bytes and 11 ns for 1200,
outside the ranges of `PacketReader`. At 8192 bytes the medians are 44 ns
apart, but the ranges overlap, so that row shows no more than the direction.
The reader itself takes one allocation of 9472 bytes per session, the size
class of its 8193-byte scratch, where `PacketReader` takes 16.

`ReadDatagram` up to `Size` reads into one pooled `Buffer`, as the readers
did before. Above it, a datagram costs the regular buffers it arrives in, the
slice that holds them, and the copy into one buffer from `bytespool`: 4
allocations of 169 bytes for two parts, 11 of about 540 for eight.

### Limitations

- The socket of these benchmarks is a copy in memory, so they show the
  reader's own cost, not its share of a `recvfrom` call, which costs more than
  the copy. They are no throughput claim for a UDP session.
- The test binary logs at debug level, so `9000+1200` includes the check of
  `net.DropLog` and one log line a second.
- One host, under WSL2. A comparison on another host needs both sides run
  there.

## Buffers of a silent TCP connection

`ReadVReader` took its buffers before it waited for data. After a download it
expected up to eight of them, so a connection that then fell silent held 64 KiB
for as long as it stayed open. They are now taken when there is something to
read, for each try, and given back if there is not. Every outbound that reads a
plain TCP socket through `buf.NewReader` gains by it, whatever the inbound.

The first read of a connection goes through the connection and does hold one
buffer: behind a PROXY header it has the payload that came with the header, and
a reader that went to the socket at once would lose it. On Windows every read of
a single buffer goes that way, as before: a read there cannot be tried without
blocking a thread.

`TestReadVReaderWaitsWithoutBuffers` and `TestReaderBehindProxyProtocol`
(`transport/internet`) guard this.

### Conditions

2026-12-27 and, for the servers, 2026-12-28; Go 1.27.5, linux/amd64,
`CGO_ENABLED=0`, AMD Ryzen 7 5700X, 16 threads, WSL2 (Linux 6.18.58.1). Before is
`7e7afd3d`, after has the server code of `08ed32c2`, the last commit that changed
it. The client is Mihomo v1.19.35, which the tests build from a checkout next to
this one or take from `MIHOMO_E2E_BIN`; here all binaries were built beforehand.
The measurements took turns with the other work of the host, which was not
isolated otherwise.

### Memory of the server

`TestSilentConnectionsMemoryAgainstBaseline` (`common/singmux`) reads the RSS of
the server with 1000 connections open, each silent after a download of 1000 KiB.
It builds the baseline, writes the configurations, opens the connections of each
server through its own client, waits 2 s, reads the RSS from `/proc` and then has
every connection return a byte. Five rounds, both servers side by side.
`XRAY_SILENT_BASELINE` names another baseline.

```sh
CGO_ENABLED=0 go test -tags 'integration stress performance' ./common/singmux \
  -run '^TestSilentConnectionsMemoryAgainstBaseline$' -count=1 -timeout 10m -v
```

| inbound | before, median (range) | after, median (range) |
| --- | ---: | ---: |
| Hysteria | 166 MB (160-169) | 102 MB (102-103) |
| VLESS, TLS | 161 MB (159-164) | 110 MB (104-111) |
| Trojan, TLS | 196 MB (190-197) | 141 MB (136-144) |

The inbounds were run one at a time, by `/^hysteria$` and so on after the name of
the test. VLESS sniffs and Trojan does not, so the rows do not compare with each
other.

### Throughput of a connection

`TestVLESSConnectionThroughputAgainstBaseline` (`common/singmux`) loads one
connection at a time through VLESS over TLS on loopback. After half a second it
counts for 2 s what arrives and the server's CPU time. Nine alternating rounds.

```sh
CGO_ENABLED=0 go test -tags 'integration stress performance' ./common/singmux \
  -run '^TestVLESSConnectionThroughputAgainstBaseline$' -count=1 -timeout 10m -v
```

| direction | | before, median (range) | after, median (range) |
| --- | --- | ---: | ---: |
| download | Mbit/s | 6763 (6146-6959) | 6647 (6515-6941) |
| | server CPU, ms/GB | 783 (771-873) | 786 (768-804) |
| upload | Mbit/s | 6980 (6746-7225) | 7145 (6886-7367) |
| | server CPU, ms/GB | 1186 (1151-1228) | 1163 (1129-1202) |

All ranges overlap: this shows no regression, and no gain.

### Cost of a read

`go test ./common/buf -run '^$' -bench ReadVReaderRead -benchmem -benchtime 200ms -cpu 1`,
six alternating rounds, medians. `ready` data is there before the read, a
`waiting` read follows a request to the other end and mostly finds nothing at
first. A reader's first reads cost two allocations more, once. The baseline has no
`readv_idle_performance_test.go`: copy it into its checkout.

| case | before, ns/op | after, ns/op | before, allocs | after, allocs |
| --- | ---: | ---: | ---: | ---: |
| ready, 100 B | 9392 | 9510 | 2 | 2 |
| ready, 8 KiB | 10395 | 10061 | 4 | 2 |
| ready, 64 KiB | 22599 | 22614 | 28 | 19 |
| waiting, 100 B | 17129 | 17322 | 2 | 4 |
| waiting, 8 KiB | 19962 | 18939 | 4 | 5 |
| waiting, 64 KiB | 54080 | 51773 | 28 | 21 |

The ranges of all pairs overlap: no case got faster or slower beyond noise. The
two allocations more of a small `waiting` read are the slice and the `Buffer`
of the try that found nothing, 56 bytes.

### Limitations

- RSS depends on when the garbage collector returned memory; the difference is
  what counts, not the sizes.
- WSL2 on a desktop. This is no server capacity figure.

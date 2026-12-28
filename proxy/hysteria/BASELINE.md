# Hysteria baselines

## IPv6 literals parsed from the message bytes

`UDPReader` parses an IPv4 literal straight from the message bytes into a
`[4]byte` and stores it in the packet buffer's slab
(`buf.SetManagedUDPIPv4`), so the address costs no allocation. Before this
change an IPv6 literal went through `parseUDPDestination(string(address))` on
every packet: a string allocation, `net.SplitHostPort` and `net.ParseAddress`,
three allocations in all.

IPv6 now gets the same treatment as IPv4, with its own parser and slab field;
it stays an IPv6 destination:

- `parseIPv6UDPAddress` reads `[h:h::h]:port` from the message bytes into a
  `[16]byte`. It takes hexadecimal groups with at most one `::` and a decimal
  port of up to five digits. A dotted IPv4 tail (`::ffff:1.2.3.4`), a zone
  (`%eth0`), a longer port or anything else is left to `parseUDPDestination`
  as before. An IPv4-mapped result becomes an IPv4 destination, as
  `net.IPAddress` makes it.
- `buf.SetManagedUDPIPv6` stores the address in the buffer slab, next to the
  IPv4 field.

The routing destination of a session's first packet is built from the parsed
bytes and does not alias the slab.

The cost no longer depends on the previous packet's address. Hysteria 2.14.0
(apernet/hysteria `c2b181e0`) instead reuses the address string of the
previous UDP message, one per QUIC connection. An intermediate version of this
change cached the last four general addresses per session. It was faster on a
hit, but it missed on every packet once a session cycled through more than
four targets, and it was dropped (see below).

Guarded by `udp_reader_ipv6_test.go`:

- IPv6 literals, one repeated or sixteen in turn, allocate no more than an
  IPv4 literal on `ReadMultiBuffer` and `readFromPacket`;
- destinations match `parseUDPDestination`, IPv4-mapped hex included, across
  the IPv4, domain and IPv6 paths;
- the routing destination outlives the packet's metadata;
- a malformed address is skipped;
- `FuzzParseIPv6UDPAddressMatchesSlowParser` checks that every address the
  fast parser accepts parses to the same destination on the slow path (60 s,
  2.78 M executions, no mismatch).

`common/buf/writer_test.go` (`TestManagedUDPIPv6Metadata`) covers IPv6
metadata and replacement with IPv4.

### Conditions

- Go 1.27.3, linux/amd64, `GOFLAGS=-tags=http2legacy`.
- AMD Ryzen 7 5700X, 16 logical CPUs, WSL2 kernel 6.18.58.1, no cpufreq
  governor exposed. No builds or tests ran during the measurements.

### Reader microbenchmarks

Four variants of `proxy/hysteria/client.go`:

| Variant | Revision |
| --- | --- |
| Before | `7795bd6c` |
| Cache | `0449b536`, the four-entry cache |
| Parser and cache | `45ef7a59` with the cache of `0449b536` kept for the addresses the parser declines; built from a working tree, never committed |
| Parser (adopted) | `45ef7a59` |

Each variant was built with `go test -c ./proxy/hysteria`. Nine rounds ran
each variant once with:

```sh
"$binary" -test.run '^$' -test.benchtime 1s -test.count 1 -test.benchmem -test.cpu 1 \
  -test.bench '^Benchmark(UDPReaderReadMultiBuffer(IPv6|IPv6Small|Domain)?|UDPReaderReadMultiBufferIPv6Alternating|ZZManyIPv6|UDPReaderReadFrom(IPv6)?)$'
```

`ZZManyIPv6` was a throwaway copy of `BenchmarkUDPReaderReadMultiBufferManyIPv6`
that compiles against every variant; it is not in the tree. On the adopted
tree, `-test.bench` with `UDPReaderReadMultiBufferManyIPv6` in its place runs
the same benchmark. Medians in ns/op with the range, and
allocations per operation:

| Benchmark | Before | Cache | Parser and cache | Parser |
| --- | ---: | ---: | ---: | ---: |
| `ReadMultiBuffer` (IPv4) | 102.8 (102–133), 1 | 103.8 (101–106), 1 | 101.1 (100–103), 1 | 101.9 (100–103), 1 |
| `ReadMultiBufferDomain` | 94.4 (93–108), 1 | 96.0 (93–99), 1 | 97.9 (96–100), 1 | 92.7 (91–97), 1 |
| `ReadMultiBufferIPv6`, 1100 B | 177.2 (175–184), 3 | 89.4 (88–91), 1 | 129.8 (128–135), 1 | 130.7 (129–133), 1 |
| `ReadMultiBufferIPv6Small`, 64 B | 166.4 (166–212), 3 | 80.4 (79–85), 1 | 121.1 (121–125), 1 | 123.0 (122–127), 1 |
| `IPv6Alternating/targets=1` | 185.8 (184–190), 3 | 81.3 (80–86), 1 | 151.3 (150–154), 1 | 149.2 (146–151), 1 |
| `IPv6Alternating/targets=4` | 182.5 (180–218), 3 | 81.3 (80–84), 1 | 140.2 (139–143), 1 | 136.3 (135–139), 1 |
| `IPv6Alternating/targets=8` | 182.6 (181–193), 3 | 193.1 (187–203), 3 | 140.6 (140–143), 1 | 136.5 (136–140), 1 |
| `ManyIPv6`, 16 targets | 181.9 (181–194), 3 | 197.6 (195–202), 3 | 132.9 (132–135), 1 | 131.7 (130–135), 1 |
| `ReadFrom` (IPv4) | 83.8 (83–85), 2 | 85.6 (85–89), 2 | 84.6 (83–87), 2 | 85.7 (85–87), 2 |
| `ReadFromIPv6` | 157.0 (156–160), 3 | 73.0 (71–74), 1 | 130.8 (128–137), 2 | 131.3 (128–133), 2 |

The allocation left in `ReadMultiBuffer` is the packet's `buf.Buffer`, which
IPv4 pays too; the address itself costs no allocation. `ReadFrom` has no
production caller in the package; its second allocation, like IPv4's, is the
returned destination.

Parsing the IPv6 text costs 30–60 ns depending on its length. A cache hit is
cheaper, which makes the cache 55 ns faster per packet for one to four
targets. Past four targets the cache misses and costs 193–198 ns with three
allocations, while the parser stays at 132–140 ns. Kept behind the parser,
the cache never sees IPv6 and only adds code. The process measurements below
show the 55 ns as noise, so the parser alone was kept.

### Process level

`TestHysteriaUDPPerformanceAgainstBaseline` (`common/singmux/TESTING.md`)
runs a baseline and a candidate server behind the same candidate Xray
Hysteria client. The client sends 64-byte packets through one SOCKS UDP
association, at most 32 in flight, to UDP echoes. There were nine
alternating rounds of 200,000 packets after a full-size settling load, with
no losses reported by the original receiver, which counted datagrams without
validating their contents. CPU measurements below used the sum of live thread
counters. The revised harness validates distinct echoes and reads the process
CPU clock. The candidate was the production code of `45ef7a59`. The two
runs, one after the other on an idle host:

```sh
go test -tags 'integration stress performance http2legacy' ./common/singmux \
  -run '^TestHysteriaUDPPerformanceAgainstBaseline$' -count=1 -timeout 40m -v
XRAY_HYSTERIA_UDP_BASELINE=912cf6d8 go test -tags 'integration stress performance http2legacy' ./common/singmux \
  -run '^TestHysteriaUDPPerformanceAgainstBaseline$' -count=1 -timeout 40m -v
```

Server CPU time per packet, medians with the range, in ns, and median
delivered packets per second:

| Targets | Before (`7795bd6c`) | Parser | Change | pps before / after |
| --- | ---: | ---: | ---: | ---: |
| IPv4 (control) | 32513 (32490–32825) | 32223 (32106–32590) | −0.9% | 84816 / 85802 |
| One IPv6 | 33519 (33348–33634) | 32761 (32647–32892) | −2.3% | 83222 / 85264 |
| Four IPv6 in turn | 32498 (32251–32943) | 31474 (31216–31562) | −3.2% | 79865 / 82024 |
| Sixteen IPv6 in turn | 32725 (32656–32915) | 31747 (31557–31936) | −3.0% | 76889 / 78442 |

| Targets | Cache (`912cf6d8`) | Parser | Change | pps before / after |
| --- | ---: | ---: | ---: | ---: |
| IPv4 (control) | 32582 (32464–32777) | 32374 (32132–32510) | −0.6% | 84833 / 85914 |
| One IPv6 | 33015 (32834–33279) | 32730 (32472–32847) | −0.9% | 83733 / 84775 |
| Four IPv6 in turn | 31814 (31712–32150) | 31502 (31263–31754) | −1.0% | 80965 / 81813 |
| Sixteen IPv6 in turn | 32784 (32527–32965) | 31528 (31363–31695) | −3.8% | 77073 / 79163 |


A diagnostic rerun on WSL2 with Go 1.27.3 used the revised receiver and
process CPU clock, comparing `7795bd6c` with the working tree on
`fdf6b1ba` before the initial UDP destination ownership change. The
first command above ran with `CGO_ENABLED=0` and `GOFLAGS=-tags=http2legacy`.
All 14.4 million measured packets returned with matching source, sequence
and payload (four modes, nine rounds per server, 200,000 per sample).
The table gives each baseline median followed by the candidate median.

| Mode | Delivered packets/s | Server CPU ns/packet |
| --- | ---: | ---: |
| ipv4 | 62,541 / 68,670 | 37,284 / 35,859 |
| ipv6-one | 70,914 / 77,149 | 36,393 / 34,704 |
| ipv6-four | 49,324 / 52,827 | 41,991 / 38,688 |
| ipv6-sixteen | 59,136 / 61,908 | 36,564 / 35,688 |

The native Linux release budget was disabled for this WSL2 run.

Server CPU per packet covers the whole round trip: QUIC, the upload reader,
the download writer, the runtime, and its idle spinning in this closed loop.

This is a regression gate, not proof of the reader change; AGENTS.md
"Performance workflow" keeps that role for the microbenchmarks and the
allocation counts above, on which the decision rests.

- Against the original reader, the IPv6 ranges do not overlap, and the
  medians are 760–1020 ns lower. That is far more than the reader's ~50 ns,
  on a metric of about 32 µs per packet that runtime spinning dominates. Two
  fewer allocations per packet mean less garbage collection, but this run
  does not separate that from noise. The unchanged IPv4 control also sits
  0.6–0.9% lower for the candidate, so about a percent of each change is
  drift between the two server processes.
- Against the cache, one or four targets differ by about 1%, the same as
  that drift, so the 55 ns microbenchmark difference does not show. Sixteen
  targets, where the cache misses, sit 3.8% lower with non-overlapping
  ranges.
- No mode regresses. Delivered pps moved within 1–3% in every mode, because
  the closed loop is bounded by the whole path, client included.

### Limitations

- Addresses the parser does not take keep the old cost: a dotted IPv4 tail, a
  zone, a port with more than five digits.
- `TestHysteriaProcessClientMatrix` (plain/Gecko × Xray, sing-box, Mihomo)
  sends UDP to six IPv6 echoes per cell: one repeated, three in turn and all
  six in turn. It checks that each reply comes from its own target. A parser
  that swapped the bytes of each group failed all six cells.
- The process numbers come from WSL2 on a desktop CPU: a Linux kernel, but a
  virtualized one on a host that is not a server. They show the relative
  change; they are not server capacity figures.

## Buffers joined into one stream write

A TCP outbound reads up to eight buffers of 8 KiB at once. The inbound wrote
each to the QUIC stream by itself, and `quic.Stream.Write` waits until its data
is in packets, so eight buffers cost eight waits and wake-ups. The inbound now
copies the buffers it has in hand into a pooled block of up to 64 KiB and writes
it once. A single buffer goes out as before, and nothing waits for more data.
Hysteria 2.14.x itself copies in blocks of 32 KiB.

### Conditions

- Go 1.27.5, linux/amd64, no build tags; base 698f219e.
- AMD Ryzen 7 5700X, 16 logical CPUs, WSL2 kernel 6.18.58.1. No builds or tests
  ran during the measurements.

### Microbenchmark

`BenchmarkServerStreamWriter` (its file also builds on the base): 64 KiB in
eight buffers over a real Hysteria connection on loopback, eight runs of each
binary in turn, compared by benchstat:

```sh
go test ./proxy/hysteria -run '^$' -bench '^BenchmarkServerStreamWriter$' \
  -benchtime 2s -count 8 -timeout 60s
```

| | before | after | change |
| --- | --- | --- | --- |
| time/op | 139.8 us | 100.0 us | -28.5% (p=0.000) |
| B/op | 24.60 Ki | 22.35 Ki | -9.1% |
| allocs/op | 546 | 514 | -5.9% |

The numbers include the client and QUIC on both sides.

### Process level

One server and a stock Mihomo v1.19.35 client in two network namespaces joined
by a veth pair, one download through Mihomo's SOCKS port by a tool that times
it. The servers ran one at a time, in turn, five times each; medians. CPU is
the server's user and system time over the run. Before is 698f219e, after is
that commit with this change alone, both clean builds (`CGO_ENABLED=0
GOAMD64=v1 -trimpath -ldflags '-s -w -buildid='`). The official Hysteria server
(2.14.1, apernet/hysteria `9e09913`) ran as a reference. The harness is not in
the repository.

| | before | after | Hysteria |
| --- | --- | --- | --- |
| 300 Mbit/s, 50 ms RTT (`netem delay 25ms rate 300mbit` each way), 4 s: Mbit/s | 263.2 | 263.7 | 263.3 |
| the same: server CPU, s | 2.61 | 1.35 | 1.65 |
| no limit, 2 s: Mbit/s | 3218 | 4358 | 4207 |

The ranges of before and after do not overlap in the last two rows.

The size of the block was chosen with builds that also held the fork's other
pending Hysteria changes: 32 KiB took 1.30 s of server CPU against 1.09 s for
64 KiB on the 300 Mbit/s link (3 s, the two side by side, five runs, ranges
apart). With 1000 downloads that the client does not read, the server's memory
was 101 MB before, 104 MB with 64 KiB and 99 MB with 32 KiB (medians of three
runs).

### Camouflage

Considered: a passive observer of packet sizes and timing. QUIC cuts the data
into packets either way. Captured at 300 Mbit/s and 50 ms RTT, five runs each,
again with the other pending changes, for a download that is cut off after 500
KB, about 1 MB on the wire: 94.3% of the server's packets had 1200 bytes or
more, against 95.8% before and 94.2% for the official server; the median gap
was 1103 us against 967 and 1092. For short connections the share was 4.6% for
all three and the gap 421, 411 and 469 us. No classifier was tested.

### Limitations

- WSL2 on a desktop CPU: the relative change, not server capacity.
- One download at a time; many busy streams at once were not measured.

## Uploads in blocks

The server read an upload from its QUIC stream 8 KiB at a time and wrote each
piece to the target with a system call of its own. `serverStreamReader` waits for
the first byte without a buffer and then takes what is there, up to 32 KiB, in
one read, and the target gets it in one write. The read itself is not cheaper
(see below); the saving is in the writes. The official server copies with blocks
of the same size. Blocks of 64 KiB were no faster beyond noise and hold more
memory at a slow target.

The tests in `server_block_reads_test.go` guard it.

### Conditions

2026-12-27, Go 1.27.5, linux/amd64, `CGO_ENABLED=0`, AMD Ryzen 7 5700X, 16
threads, WSL2, the official Hysteria 2.14 client, one upload. Before is
c77a67d6, which already joins the writes of downloads. Medians of five rounds,
with the lowest and highest value for the CPU time of the server. The harness is
not in the repository.

| | before | 32 KiB | 64 KiB | Hysteria |
| --- | --- | --- | --- | --- |
| no limit, 2.5 s: Mbit/s | 3265 | 3543 | 3580 | 3532 |
| the same: server CPU, ms | 5624 (4742-6055) | 5389 (5297-5440) | 5248 (5095-5345) | 5248 (4740-5578) |
| 300 Mbit/s, 25 ms each way, 6 s: Mbit/s | 263.9 | 263.7 | 263.8 | 263.8 |
| the same: server CPU, ms | 3561 (3422-3684) | 3412 (3313-3578) | 3417 (3266-3495) | 3413 (3195-3434) |
| the same: peak RSS, MB | 41 | 40 | 41 | 26 |

The versions ran in turn without a limit, and side by side with one.

A later run with more rounds, in turn and in alternating order without a limit
and side by side with one. "Wait only" is this change with blocks of 8 KiB:
server CPU in ms per Mbit/s of the run, median and range.

| | before | wait only | 32 KiB |
| --- | --- | --- | --- |
| no limit, 2 s, 10 rounds | 1.234 (1.220-1.301) | 1.243 (1.231-1.253) | 1.101 (1.039-1.117) |
| 300 Mbit/s, 4 s, 8 rounds | 8.82 (8.59-8.98) | 8.83 (8.71-8.90) | 8.75 (8.35-8.97) |
| the same, 30 uploads at once | 12.21 (12.07-12.31) | 12.42 (12.19-12.48) | 12.35 (12.25-12.52) |

Without a limit the ranges of 32 KiB and of the others do not meet: 11% less.
The server made 135,000 and 137,000 write calls in two runs with 8 KiB, and 70,000
in both with 32 KiB (`syscw` in `/proc/<pid>/io`). On a limited link data comes
in smaller pieces, and nothing changes.

### Cost of a read

`BenchmarkServerStreamReaderRead` reads an upload from memory, and 32 KiB of one
that keeps coming from a QUIC stream over loopback, whose cost includes the
sender. "Buffers" is the reader of before. Six alternating rounds, medians and
ranges in ns:

```sh
CGO_ENABLED=0 go test ./proxy/hysteria -run '^$' -bench ServerStreamReaderRead \
  -benchmem -benchtime 200ms -cpu 1 -timeout 60s
```

| | buffers | blocks | allocations, B |
| --- | ---: | ---: | ---: |
| memory, 100 B | 72 (70-83) | 94 (93-98) | 2 and 2, 56 |
| memory, 8 KiB | 128 (127-129) | 212 (204-300) | 2 and 2, 56 |
| memory, 32 KiB | 538 (530-572) | 1224 (1210-1254) | 8 and 5, 224 |
| QUIC, 32 KiB | 95689 (95004-112738) | 98334 (96227-102979) | 161 and 160, about 7000 |

A block is copied once more, into buffers, which costs 0.7 us for 32 KiB. Against
the cost of receiving them it does not show.

### Memory of uploads to a slow target

RSS of the server with 1000 uploads at once, MB, medians of five rounds, all
servers side by side. TCP buffers were limited to 16 KiB so that the server and
not the kernel holds the data. The slow target reads 8 KB/s of each upload.

| | before | 32 KiB | 64 KiB | Hysteria |
| --- | --- | --- | --- | --- |
| open, nothing sent | 82 | 76 | 77 | 50 |
| the target does not read | 115 | 113 | 112 | 88 |
| slow target, 15 s | 130 | 152 | 159 | 118 |
| slow target, 70 s | 158 | 193 | 206 | 155 |

All four were still growing after 70 s.

### Memory of silent connections

RSS of the server with 1000 streams open, medians of five rounds, all servers
side by side; the values of one server differ by 2 MB at most when idle. The
idle ones echoed one byte, the others are silent after a download of 1000 KiB.
Before is 7e7afd3d. After is this change, measured with blocks of 64 KiB, with the joined writes and a separate
change to `buf.ReadVReader` that holds no buffers while a target is silent: the
client's direction held 8 KiB per stream, the target's up to 64 KiB. The column
"request returned" also gives the parsing storage of the request, 2112 bytes,
back when the request is read and not when the stream ends. All values but those
of the last row are MB.

| | before | after | request returned | Hysteria |
| --- | --- | --- | --- | --- |
| no stream yet | 34 | | 35 | 21 |
| 1000 idle | 82 | 75 | 73 | 59 |
| 1000 after a download | 132 | 77 | 75 | 86 |
| CPU of these downloads, ms | 7215 | 5874 | 5827 | 5881 |

### Camouflage

An upload read in larger steps can announce its credit in other packets, which a
passive observer of sizes and timing could see. Captured from the server to the
client at 300 Mbit/s and 50 ms RTT, 4 s of an upload, five rounds side by side,
medians:

| | before | after | Hysteria |
| --- | --- | --- | --- |
| packets per second | 5046 | 4988 | 5031 |
| size, median / 90% / 99%, bytes | 34 / 34 / 37 | 34 / 34 / 37 | 34 / 34 / 37 |
| gap, median / 90%, us | 168 / 383 | 168 / 389 | 168 / 381 |

The differences are within those between rounds. Nothing changes before a client
has logged in, so for a probe either. No classifier was tested.

### Limitations

- An upload to a slow target holds up to 32 KiB of buffers, where it held 8 KiB:
  35 MB more for 1000 of them.
- The gain needs uploads faster than a common link; on one of 300 Mbit/s neither
  the CPU time nor the speed changes.
- WSL2 on a desktop CPU, one upload at a time.

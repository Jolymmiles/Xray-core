# Intentional fork behavior

Deliberate deviations of this fork from upstream `XTLS/Xray-core`. Keep them
when syncing upstream or fixing nearby code; each bullet names the tests that
guard it.

- REALITY client-version bounds are operator-configurable and carry no built-in
  default. `minClientVer` and `maxClientVer` are parsed and reach the REALITY
  handshake when the operator sets them; when either is omitted it stays nil and
  that side of the gate rejects nobody. Do not reintroduce upstream's implicit
  `26.3.27` minimum. Covered by `infra/conf/reality_clientver_test.go` and
  `transport/internet/reality/clientver_test.go`.
- The REALITY server runs from the in-tree module copy `third_party/reality`
  (a `replace` in `go.mod`). A Client Hello that offers X25519MLKEM768 in
  neither `supported_groups` nor `key_share` authenticates through its single
  X25519 key share; hellos that offer the hybrid group keep upstream's rules.
  A server with `"requireMlkem": true` in `realitySettings` rejects such a
  hello as upstream does and forwards it to the target; it is `false` by
  default. With `true`, clients that send no hybrid key share are answered
  by the target. Seen in the review of the option: sing-box v1.14.3, which
  strips the hybrid group whatever the fingerprint; Mihomo v1.19.32 with
  default options, where by its source only `chrome` with
  `reality-opts.support-x25519mlkem768: true` keeps it (not run); Xray
  `ios`, `qq` and the older `hello*` forms, `helloedge_85` and
  `helloedge_106` among them. Xray `chrome`, `firefox`, `safari`, `edge`,
  their current `hello*` forms, `random`, `randomized` and `randomizednoalpn`
  pass; since b1dfdf25 `random` draws only from fingerprints with the hybrid
  group. `android` and `360` have no TLS 1.3 and work in neither mode. Field 100 (`require_mlkem`) of the REALITY
  `Config` message is fork-owned and outside upstream's blocks (1-13 server,
  21-27 client, 31); if upstream claims it or ships the option under another
  number or type, migrate persisted protobuf configs and API clients rather
  than renumber silently.
  `third_party/reality/FORK.md` lists every fork change and the update
  procedure. Covered by `transport/internet/reality/keyshare_test.go`.
- An inbound whose REALITY private key, ML-DSA-65 seed or a short ID is
  malformed is refused when its handler is built (`NewAlwaysOnInboundHandler`
  calls `reality.Config.CheckServerKeys`). Upstream's `GetREALITYConfig`
  panics on each, and only JSON configs check them first, so a protobuf config
  or a HandlerService `AddInbound` took the whole process down. Covered by
  `TestAddInboundRejectsMalformedREALITYKeys` in
  `app/proxyman/inbound/reality_keys_test.go`.
- Every uTLS client Xray dials with is created in the fork-owned
  `transport/internet/tls/uclient.go`: `NewUClient`, `UClient` and
  `ClientHandshake` build the ClientHello when the client is created and
  return the error, where upstream builds it during the handshake.
  `ClientHandshake`, which the TCP, WebSocket, HTTPUpgrade, XHTTP, gRPC,
  MASQUE and xdrive dialers and the XDNS DoH resolver use, closes the
  connection on any failure.
  `WithHTTP11ALPN` replaces upstream's `WebsocketHandshakeContext` without
  reading uTLS's private config; for a fingerprint without ALPN it adds the
  extension before `pre_shared_key`, where upstream appends it after, which
  breaks a handshake that resumes a session. It also drops the
  fingerprint's ALPS for a protocol the hello no longer offers, and the
  extension with it when none is left: Chromium adds ALPS for the protocols
  it puts in ALPN, so a WebSocket or HTTPUpgrade hello that offers http/1.1
  alone carries no ALPS (`TestHelloOffersALPSOnlyForItsALPN`); upstream
  trims ALPS for that hello as well since 167a1b1a. The `randomized` and
  `randomizednoalpn` presets always offer X25519MLKEM768 with its key share
  and send key shares for X25519MLKEM768 and X25519 only; upstream draws the
  hybrid group and its key share independently, so a process could start
  with a hello that REALITY rejects, that a post-quantum-preferring server
  answers with a HelloRetryRequest uTLS cannot follow, or that breaks RFC
  8446, Section 4.2.8; the P-256 key share upstream may add is dropped, as
  Chrome sends none. The raw `hellorandomized*` forms keep uTLS's behavior.
  With a real ECH config list no fingerprint offers a session ticket: the
  ticket belongs in the inner hello, uTLS cannot put it there for a
  fingerprint, and it refuses to build a hello that offers one. That failed
  the dial when the cache held a ticket from a connection made without
  ECH; a Go server answering ECH issued no ticket in the tests, so two ECH
  connections in a row did not show it. A caller of `NewUClient` that
  brings its own session cache keeps it for `utls.HelloGolang`, Go's own
  client, which can carry the ticket; through Xray's TLS settings
  `hellogolang` did not resume with ECH before and does not now
  (`TestRealECHOffersNoTicket`, `TestRealECHKeepsGoClientSessionCache`). The
  REALITY client builds its hello the same way, returns an error instead of
  panicking for a fingerprint whose hello cannot carry the session ID (the
  `*_psk` forms), reads the server's certificates through `VerifyConnection`
  instead of reflection, and closes the connection on failure except when it
  hands it to the spider. The gRPC dialer completes the uTLS handshake under
  gRPC's connect context instead of on gRPC's first write. Building the
  hello at creation takes a resumption ticket from the cache then, and with
  ECH the hello is built once more. Covered by
  `transport/internet/tls/hello_snapshot_test.go` and
  `transport/internet/reality/hello_snapshot_test.go` (every byte of the
  first ClientHello of every fingerprint on each path, under fixed
  randomness), `transport/internet/tls/uclient_test.go`,
  `transport/internet/tls/randomized_fingerprint_test.go`,
  `transport/internet/tls/fingerprint_health_test.go`,
  `transport/internet/reality/uclient_test.go`,
  `transport/internet/reality/randomized_test.go` and
  `transport/internet/grpc/dial_test.go`.
  Since 881d5abd a standalone full `Close` on an Xray uTLS client,
  including REALITY, closes the underlying socket without sending
  `close_notify`. This does not guarantee a TCP FIN. An earlier
  `CloseWrite` still sends the alert, for example when VLESS finishes
  uploading outside direct copy and keeps the response side open.
  The handshake has a 30 s upper bound. Dynamic record sizing is off
  on these clients and on the REALITY server, so even the first record
  can carry a full payload. Upstream's
  `ChromeClient`, which the DoH and ECH-config resolvers, geodata downloads
  and `xray tls ping` use, is built on `ClientHandshake` here.
- uTLS comes from the fork `github.com/Jolymmiles/utls`, branch
  `fix/keep-secondary-key-shares-a13c59f` at `f03e50a18427` (a `replace` in
  `go.mod`; the module path stays `github.com/refraction-networking/utls`):
  upstream `a13c59ffe98b`, the commit upstream Xray pins since v26.11.9,
  plus the changes listed in the fork's `FORK.md`:
  - It keeps the private keys of the classical key shares after the first
    and uses the one the server selected, so `firefox` and the
    `hellofirefox_*` forms, which send key shares for X25519 and P-256,
    complete a handshake with a server that selects P-256; upstream fails it
    with "tls: invalid server key share" (refraction-networking/utls#402),
    right after the ServerHello and in cleartext, where Firefox goes on.
    This change leaves the ClientHello as it is. It is a backport of
    refraction-networking/utls#416; drop it once upstream ships the fix.
  - `firefox` and `hellofirefox_auto` select `HelloFirefox_156`, and `edge`
    and `helloedge_auto` select `HelloEdge_157`; upstream's are Firefox 148
    and Edge 85. The fork compares both, and `safari`'s preset, with a raw
    ClientHello captured from the browser. Edge 157 sends about 1 800 bytes
    with an X25519MLKEM768 key share, GREASE ECH and ALPS, and offers TLS
    1.2 and 1.3 only; Edge 85 sent 517 bytes and offered TLS 1.0 and 1.1 as
    well. `hellofirefox_148`, `helloedge_85` and `helloedge_106` select the
    older presets as before.
  - The Chrome presets draw every swap of their extension shuffle from
    `crypto/rand`, as BoringSSL does. Upstream seeds one `math/rand` source
    per hello, which reaches at most 2^31-1 of the 17! orders, and leaves
    each extension in its source slot in about 11% of hellos.
  - `firefox` and `hellofirefox_auto` do not send the preset as it is.
    `transport/internet/tls/firefox.go` builds Firefox 156's ClientHello for
    each connection, for the TLS transports and for REALITY alike, by rules
    measured on Firefox 156.0.1 and 160.0 (340 ClientHellos; five are kept
    in `transport/internet/tls/testdata/firefox`):
    - the GREASE ECH payload is 16 bytes more than the sum of 117, the
      server name padded to 100 and the `pre_shared_key` extension, rounded
      up to 32, so the extension grows from 282 bytes once the server name
      passes 107 bytes, where the preset has 282 at any length;
    - its encapsulated key is 32 random bytes, as in NSS, where uTLS puts
      an X25519 public key, whose last byte never has its top bit set;
    - with a TLS 1.3 ticket it leaves `session_ticket` out and offers the
      ticket in a `pre_shared_key` that comes last; with a TLS 1.2 ticket
      the ticket goes into `session_ticket` and nothing else changes.

    So `firefox` resumes sessions where the TLS settings allow it, which
    the preset plus `pre_shared_key` could not do without sending a hello
    Firefox does not send. The ticket is taken from the cache before the
    hello is built, because the hello depends on it. Xray's caches give a
    ticket to one connection, so it is offered once, as Firefox does; a
    session cache a caller of `NewUClient` brings keeps its own policy. In
    the cache behind the TLS settings, for any fingerprint, a connection
    that fails after it offered a ticket leaves the newer ticket another
    connection has stored since, for the next connection to offer: uTLS
    drops the failed handshake's ticket by server name, and that cache had
    given it up already (`TestFailedDialKeepsANewerTicket`). REALITY keeps
    its own rule: a failed offer clears the server's tickets and holds new
    offers back for ten minutes.
    Limits: Firefox also
    sends `early_data` when a ticket allows it, and Xray, which sends no
    early data, does not, as Firefox with `security.tls.enable_0rtt_data`
    off: an observer of a server that allows early data sees neither
    extension 42 nor early records, and at some sizes a GREASE ECH 32 bytes
    shorter; a connection to an IP address, which carries no server name,
    was not measured: over the TLS transports it sends the preset without
    resuming, and in REALITY's browser mode it resumes with the
    approximation of `transport/internet/reality/resumption.go`; a ticket
    too long for the hello to carry is dropped; the older
    `hellofirefox_*` presets keep their templates and the rule of
    `resumptionSpec`.

  Covered by `transport/internet/tls/fingerprint_health_test.go`, the
  ClientHello snapshot tests, `TestFirefoxClientHelloFollowsCaptures`,
  `TestFirefoxGREASEECHFields`, `TestFirefoxGREASEECHCountsTheTicketItOffers`,
  `TestFirefoxOffersATicketOnce`, `TestFirefoxTicketTooLongForTheHello`,
  `TestUClientSessionResumptionFirefox`,
  `TestFirefoxResumptionHelloCountsALongServerName`,
  `TestFirefox156ResumesOnlyWithItsOwnHello`,
  `TestREALITYRequireMlkemAcceptsEdge` and the fork's capture and key-share
  tests.
- REALITY browser mode requires `"browser": "auto"` on the inbound and
  outbound. The default disables the new target probes, session-ticket
  behavior and XHTTP startup shaping. A client with browser mode off
  keeps the legacy server connection path even on an enabled inbound.
  Ticket encryption and the stateful cache are scoped to the server's
  X25519 and configured ML-DSA private keys and to the process: the ticket
  key mixes in a random value drawn at startup. Adding, rotating, or
  removing the ML-DSA key, or restarting the process, invalidates existing
  tickets, and replicas with the same keys do not accept each other's.
  Field 101 (`browser`) is fork-owned. Binary protobuf configurations
  from the review revision that used field 28 must be regenerated from
  their JSON source.
  An authenticated resumed ClientHello is accepted once: the server
  records it before the handshake, and a repeat goes to the destination,
  which answers it with a full handshake. A stock TLS server resumes a
  repeat of its own resumed ClientHello again (crypto/tls and OpenSSL both
  answer `[43 51 41]` twice), so a censor who replays one sees REALITY
  answer `[43 51 41]`, then `[43 51]`. The history is one process-wide
  cache of 40,000 entries and empty after a restart. A ticket it cannot
  vouch for is not resumed, and its ClientHello gets REALITY's full
  handshake, `[43 51]` as from the target. A ticket from before a restart
  or from another replica does not decrypt: it is an unknown ticket, with
  a wrong binder as well. Once the cache evicts an entry, tickets issued
  no later than a minute after that entry's acceptance (the age check
  admits tickets up to a minute in the future, so a clock stepped back
  is covered) are not resumed; they are still REALITY's, so a wrong binder
  on one gets the measured refusal as before. Before this, the restarted
  process resumed the copy (`[43 51 41]`) for the target's ticket
  lifetime, 604,800 s for a Go target. The cost is a full handshake for
  each ticket a client holds after a restart (up to two), no resumption
  across replicas, and, on a server that resumes 40,000 times within a
  ticket lifetime, a shorter effective lifetime.
  Covered by `TestReplayedResumedHelloReachesTheTarget`,
  `TestRestartedServerDoesNotResumeAReplayedHello`
  (`transport/internet/reality/resumption_wire_test.go`,
  `resumption_restart_test.go`), `TestTicketFromAnotherProcessIsUnknown`,
  `TestTicketHelloCacheForgetsOlderTickets`,
  `TestTicketForgottenBeforeTheCopyIsRecorded` and
  `TestRealityResumeSkipsForgottenTickets`
  (`third_party/reality/reality_ticket_replay_test.go`).
  An observer on the server-to-destination path can see the probe
  connections. The probes start when an inbound with browser mode opens
  its listener, before any client connects, the bad-binder refusal
  measurement included; outbound opt-in only decides how each connection
  is answered. Per destination and server name, the baseline starts six
  TLS probes across the three ALPN modes. Browser mode adds two to four
  per viable ALPN, plus a confirmation when a refusal probe sees silence.
  HTTP/2 startup measurement can add up to eleven connections with a
  SETTINGS exchange and, for a named target, a request to `/`. Profiles
  refresh once per hour when used, with one-minute retries for an empty H2
  profile. Counts depend on the destination's TLS and ALPN support.
  The comparisons and passive-observation limits are documented in
  `testing/realitystand/README.md`.
  A ClientHello that offers a ticket this process issued with a wrong
  binder is never authenticated: a sealed ticket, or an id of a session
  this process keeps. A ticket older than seven days, the longest lifetime
  TLS 1.3 allows, is not checked, and the target would not resume it
  either. When the target's profile places the ticket and its refusal was
  measured in the last three hours, REALITY refuses it as the target
  refuses its own; otherwise it goes to the target, which answers its full
  handshake. The profile does not place it while it is probed or unknown
  for the hello's server name and ALPN, once a new probe found that the
  target no longer resumes or has a new prefix, or once the ticket is
  older than the lifetime the profile announces; then, for an
  authenticated hello, an id is looked up whole, and a sealed ticket is
  found by trying each prefix length up to 64 bytes with this process's
  ticket key. Behind a longer prefix REALITY issues ids of sessions kept
  in memory instead. Binders that do not match the identities go to the
  target too: the session id does not cover them, so they can be split
  anew in the same bytes. A ticket from before a restart does not decrypt
  in the new process, so a censor who replays a recorded hello with a
  spoiled binder after a restart sees REALITY's full handshake, as for any
  unknown ticket, where the process that issued the ticket refused it or
  sent it to the target. Covered by
  `TestSpoiledBinderReachesTheTargetWhileTheProfileIsProbed`
  (`transport/internet/reality/resumption_wire_test.go`),
  `TestTicketWithWrongBinderIsRefused` and
  `TestKnownBadBinderReachesCoverWithoutRefusalProfile`
  (`transport/internet/reality/resumption_test.go`), and
  `TestUnprofiledTicketSession`,
  `TestInspectTicketHelloOutsideTheProfile`,
  `TestInspectTicketHelloMismatchedBinders` and
  `TestSealedTicketPrefixBound`
  (`third_party/reality/session_cache_test.go`).
- Vision takes the TLS input buffers through `proxy.VisionBuffers`
  (`proxy/vision_buffers.go`), which checks the field types and caches their
  offsets per connection type and fails closed on any other layout; upstream
  reads them by reflection on every request (`vless.AccessTLSBuffers`, which
  the fork does not carry). The raw input buffer may be held by value
  (crypto/tls up to Go 1.27, uTLS, VLESS encryption) or by pointer (the
  REALITY server since `83f621788ca8`, crypto/tls after Go 1.27, where the
  connection swaps pooled buffers). At the switch to direct copy Vision
  empties that buffer, as upstream did before XTLS/Xray-core#7176, which
  stopped out of caution about the pool Go added in golang/go `0d1836382f`.
  That pool takes a buffer back only while the connection reads and then
  drops the connection's pointer; after the switch nothing reads the TLS
  connection, so the buffer is in no pool. Without the release every Vision
  connection in direct copy keeps a record-sized buffer (about 17 KiB) until
  it closes. Covered by `proxy/vision_buffers_test.go`,
  `proxy/vision_carrier_test.go` and `TestVisionReaderSwitchTakesBufferedTLSInput`
  (`proxy/vision_reader_test.go`).
- The VLESS client checks Vision's outer TLS version before it sends anything,
  as upstream does since e17392a9, but only for a carrier that Vision copies
  directly (`VisionCarrier.HandshakeTLS` and `InvalidTLSVersion`,
  `proxy/vision_carrier.go`), as the server does. With VLESS encryption the
  encrypted layer carries Vision, and the outer TLS may be 1.2; upstream's
  check looks at the outer connection and refuses that, after the encryption
  handshake is on the wire. Without encryption TLS 1.2 stays refused. Covered
  by `TestVisionOverOuterTLS12` (`proxy/vless/encryption`).
- The REALITY client's spider, which browses the site over the connection
  when the server shows a real certificate (the server forwarded the hello to
  its target, or a middlebox redirected or intercepted it), works over TCP as
  over the other transports and in upstream: the TCP dialer no longer closes
  the connection `UClient` hands to the spider, which fork commit d26e94396
  did, cutting the spider off right after the handshake. The spider owns the
  connection for a lease drawn from 660-720 s; then it closes the raw
  connection, without GOAWAY or close_notify as Chrome closes an idle HTTP/2
  connection, ending requests still in flight. Upstream keeps it until the
  peer closes. Servers close an idle HTTP/2 connection sooner by default
  (nginx after 75 s, Cloudflare after 400 s, Google Cloud load balancers after
  610 s), so with them the server still closes first; a peer that keeps the
  connection open sees the client close it after 11-12 minutes. The spider's
  requests and pauses end with the lease, and it uses its one connection only:
  a redirect to another host no longer starts a second HTTP/2 session on it,
  which the site rejected. Covered by
  `transport/internet/reality/spider_test.go` and `spider_lease_test.go`.
- Every shipped and release-tested build uses Go 1.27.5 (`go.mod`) and, as
  upstream's do, no `http2legacy` tag: x/net's `http2.Transport` and
  `http2.Server` wrap net/http (H2MUX and DoH among them; MASQUE uses only
  x/net's framer). The XHTTP client uses neither since 58d5fcd6: it runs on
  `common/http2`, upstream's copy of x/net's own HTTP/2 client (below).
  From b98f8a0a until this sync the fork built with the tag, which keeps
  x/net's own HTTP/2 stack: Go 1.27's wrapped
  client dialed once per waiting request while a TLS handshake hung, which
  defeated XHTTP `xmux.maxConnections` and made the connection burst a
  censor blocks on (XTLS/Xray-core#6797). x/net v0.60.0 coalesces those dials
  again, and `go.mod` requires v0.65.0. XHTTP no longer depends on that
  floor; it holds for the x/net HTTP/2 clients that remain and dial through
  its pool, which wrap net/http: DoH, geodata downloads, REALITY's spider
  and ECH config fetches. H2MUX and the HTTP proxy client pass x/net a
  connection they dialed (`NewClientConn`), so the pool never dials for
  them. No behavioral test covers a dial burst behind a hung handshake on
  the pooled clients; `TestXNetCoalescesHTTP2Dials` checks the
  floor. What changes without the tag:
  - The first SETTINGS frame of every HTTP/2 client that leaves the frame
    size at its default advertises `MAX_FRAME_SIZE` 1048576 instead of
    16384: H2MUX, DoH, geodata downloads, the HTTP proxy client, ECH config
    fetches and REALITY's HTTP/2 client; the XHTTP client on `common/http2`
    advertises the same. The HTTP/2 peer sees it,
    a TLS terminator such as a CDN for XHTTP, even under a uTLS handshake;
    an observer outside the encryption does not. It is what upstream's
    builds send.
  - A net/http pool miss can redial immediately. XHTTP uses the retry
    loop in `common/http2/transport_common.go`. Dial errors and
    `errClientConnNotEstablished` are terminal. An unusable connection,
    a GOAWAY excluding the request or REFUSED_STREAM can allow a retry.
    An empty body or a body with `GetBody` can be replayed. A streaming
    body without `GetBody` can be reused only on the unusable-connection
    path before it is read. The first eligible retry is immediate.
    Further eligible retries wait 1, 2, 4, 8, 16 and 32 seconds unless
    the request context is canceled.
  - H2MUX and DoH run on net/http's HTTP/2 server and client. The XHTTP
    server always ran on net/http and does not change: it advertises
    `MAX_FRAME_SIZE` 1048576, or 16384 with the h2Flow governor
    (`xhttpSettings.extra.h2Flow`). The H2MUX server advertises
    `smux.h2muxMaxReadFrameSize`, 1048576 when unset, with the tag or
    without it. A server's frame size sizes the per-stream upload buffers
    of Go clients, which an iOS network extension's memory limit can hit.
  Before the change, the H2MUX (24/24), SMUX (24/24), VLESS (36/36) and XHTTP
  Mux.Cool (6/6) process matrices, the SMUX 50-cycle stress (300/300) and the
  unit and race tests of DoH, SMUX/H2MUX, XHTTP and MASQUE ran without the
  tag. To return to x/net's own stack, for example if a later x/net brings
  the dial burst back or the fingerprint matters, pass the tag
  to every build and test: the release `go build` lines, `GOFLAGS` in the
  CI, pre-release and test jobs, the Dockerfiles, and every command that
  names its own `-tags` (CI vet, `testing/gates.sh`,
  `testing/release/structural_presence.sh`, AGENTS.md and TESTING.md),
  since an explicit `-tags` replaces the tags in `GOFLAGS`; and turn
  `TestShippedBuildsUseOneHTTP2Stack` around to require the tag.
  The tag does not reach the XHTTP client. Covered by
  `transport/internet/splithttp/http2_dial_test.go` (one dial while a
  handshake hangs), `transport/internet/splithttp/http2_preface_test.go`
  (the XHTTP client's SETTINGS) and `testing/release/build_contract_test.go` (Go
  1.27.5, x/net v0.60.0 or later, no build passes the tag).
  Go's TLS defaults are kept as they are. Since 1.27.5 they rank P-384 and
  P-521 above X25519 and P-256, and `tlsdemote256ecc=0` would restore the old
  order. A client with a browser fingerprint sees no difference, because the
  server prefers a group the client sent a key share for. An active probe
  does: offered X25519 and P-384 with both key shares or with none, a TLS or
  QUIC inbound without `curvePreferences` now takes P-384, like other servers
  built with a current Go, where nginx and OpenSSL take X25519. A client on
  Go's own TLS (`"fingerprint": "unsafe"`, MASQUE, DNS over QUIC, and the
  other QUIC transports with `disableChromeParrot`) sends a P-384 key share
  instead of X25519, as every Go 1.27.5 client does, and needs one more round
  trip to a server that allows only X25519. The old order would give such a
  client the ClientHello of Go 1.27.4, which was current for a few weeks.
  REALITY uses its own TLS code and does not change. Covered by
  `TestDefaultServerTakesTheKeyShareOfAFingerprint`
  (`transport/internet/tls/server_group_test.go`).
- Two modules stay behind their latest version. `lukechampine.com/blake3` is
  held at v1.4.1 (upstream moved to v1.5.3): v1.5 buffers 16 KiB in every
  `Hasher`, which grows from about 3 KiB to 18 KiB, and `New` and `DeriveKey`
  do not pool it. Deriving a key for
  Shadowsocks 2022 (on UDP before the packet is authenticated), VLESS
  encryption or an XUDP Global ID then allocates 5 to 6 times the bytes and
  takes two to three times as long; the longer inputs v1.5 speeds up are not
  hashed here. Covered by `TestKeyDerivationHasherStaysSmall`
  (`proxy/shadowsocks_2022/kdf_test.go`). `github.com/huin/goupnp` is held at
  v1.2.0: v1.3 rounds the search time down to whole seconds, so the realm
  mask's UPnP discovery fails at once with `portMapping.timeout` 1 and asks
  routers to answer within 1 s instead of 2 otherwise. No test covers it.
- Releases publish Linux amd64 and arm64 only (e4280d48): the `build` job
  of `.github/workflows/release.yml` is the fork's, with a `[linux]` ×
  `[amd64, arm64]` matrix, and the fork takes none of upstream's release
  matrix (its `build-release-only` job for Windows, the BSDs and 32-bit or
  MIPS Linux, the Windows and macOS `GOAMD64`/`GOARM64` case, the Wintun
  assets). Every action of `release.yml` and `pre-release-validation.yml`
  is pinned by a full commit SHA, and `build` uploads its files with the
  fork's pinned `actions/upload-artifact` step. A sync that touches
  `release.yml` keeps the fork's file. Covered by
  `TestReleaseWorkflowBuildsLinuxOnly` and
  `TestReleaseWorkflowActionsArePinnedBySHA`
  (`testing/release/release_workflow_test.go`).
- The XHTTP client bounds its TLS and REALITY handshake to 10 s
  (`handshakeTimeout` in `transport/internet/splithttp/dialer.go`), over
  HTTP/1.1 and HTTP/2; HTTP/3 keeps quic-go's own timeouts. Upstream closed
  XTLS/Xray-core#7379 unmerged, so until 58d5fcd6 a handshake blackholed
  after ClientHello held every request queued behind that dial for good;
  58d5fcd6 bounds the handshake to 10 s too, and the fork keeps its dial,
  which closes the socket on any failure and names the bound. The crypto/tls branch
  (`fingerprint: "unsafe"`) now runs its handshake in the dial as the uTLS
  and REALITY branches do, instead of on the first write. A timeout reaches
  the log as `XHTTP: TLS handshake did not finish in 10s`. Keep the bound
  when an upstream sync rewrites `dialContext`. Covered by
  `Test_DialBlackholedHandshake` (one case per branch).
- The XHTTP client runs on upstream's `common/http2` (58d5fcd6), a copy of
  x/net's own HTTP/2 client that holds at most 8 KiB of a streamed request
  body per stream. In TLS auto mode the first connection selects HTTP/2
  or HTTP/1.1 by ALPN. Only negotiated h2 connections get HTTP/2 wrappers
  in this mode. REALITY forces HTTP/2 even without ALPN and applies its
  browser startup shaping when configured. Both HTTP/2 paths use the
  h2Flow governor when enabled. `ownByClient` preserves the TLS state
  needed for negotiation and closes transport sockets with the client.
  Explicit HTTP/1.1 packet uploads use `pooledUploadConn` directly.
  A receive window set in `h2Flow` overrides the client's `h2Params`
  (`clientHTTP2Config`), as on the server. By default, the first connection
  WINDOW_UPDATE adds 1073676289 to 65535 for a total of 1 GiB. Previously
  net/http added 1 GiB. A configured connection window also specifies the
  total. The default SETTINGS are those of net/http's wrapped client; against
  the `http2legacy` builds before this sync `MAX_FRAME_SIZE` grew from 16384 to
  1048576 (above). Explicit
  `h2Params` can now change SETTINGS, including `MAX_FRAME_SIZE`. The
  HTTP/2 peer, such as a terminating CDN, sees these frames inside TLS.
  Covered by `TestHTTP2ClientPrefaceSettings`,
  `TestH2TransportGrantsWindows` and the XHTTP process gates.
- Keep the following changes to upstream's copy of x/net in
  `common/http2/transport.go` when syncing XHTTP. Reader cleanup stops the
  idle timer under the connection lock. The last writer cannot restart it
  after close or extend the separate eviction timer for an unused connection
  (`TestLastStreamDoesNotRearmClosedConn`,
  `TestReaderCleanupStopsIdleTimerUnderLock`). A request rejected before
  stream creation releases its reservation exactly once. Releasing the last
  one restarts the idle timer for what is left of the connection's idle
  timeout, because the request may have stopped the timer and a timer that
  fires during a reservation does nothing. A connection whose timeout has
  passed closes at once (`TestIdleExpiryDuringReservation`); one that has
  recorded no idle spell, such as a new one, starts it then. In x/net
  v0.65.0 the connection stays open until the peer or the client closes it,
  for example after a peer's `SETTINGS_MAX_CONCURRENT_STREAMS` of 0
  (`TestFailedReservationKeepsTheIdleTimeout`). When the
  connection must take no new streams (`doNotReuse` after a peer's protocol
  error, a GOAWAY, single use), releasing the last reservation of a
  rejected request closes it once it has no stream, as `forgetStreamID`
  does; x/net v0.65.0 leaves it open with no idle timer
  (`TestRejectedReservationClosesConnThatMustNotBeReused`).
- In packet-up and stream-up an XHTTP server can poke an
  idle downlink with a Mux.Cool KeepAlive (`xhttpSettings.muxKeepAliveSecs`
  and `muxKeepAliveBytes`, off by default); stream-one is never poked. Fields
  100 and 101 of the splithttp `Config` message are fork-owned: renumber them
  if upstream claims those numbers. Until v26.10.31 they were 30 and 31; upstream
  then gave 30 to `h2Params`, and the fork moved its splithttp fields to the
  100+ block so upstream's next numbers stay free. A protobuf config or API
  client built against the old numbers must be regenerated (JSON configs are
  unaffected). Upstream (e17392a9) moved the Mux.Cool server into the VLESS
  and VMess inbounds (`proxy/vless/multiplex`); the poke is the fork's
  multiplex server's (`proxy/vless/multiplex/keepalive.go`), and upstream's
  engine has none. Mux.Cool TCP sessions over XHTTP, which the fork allowed
  where upstream (XTLS/Xray-core#4128) limited XHTTP to XUDP, are upstream's
  behavior again since 35805f93, which drops that limit; the JSON loader warns
  about `settings.multiplex` of a VLESS outbound over XHTTP instead. Covered
  by `proxy/vless/multiplex/fork_keepalive_test.go` and
  `common/singmux/xhttp_muxcool_integration_test.go`.
- A stream-up response pads its downlink at once and then after an interval
  drawn anew from `scStreamUpServerSecs` for each write
  (`transport/internet/splithttp/stream_up_padding.go`), as the server did
  before upstream's b56ffef3. That commit moved the padding to a
  `task.Periodic`, which draws one interval per request and waits it out
  before the first write: a quiet stream-up response then sent nothing for
  20 to 80 s after its headers, and strictly periodic writes after that, a
  rhythm a passive observer of the response can fingerprint. Covered by
  `transport/internet/splithttp/stream_up_padding_test.go` and
  `TestStreamUpResponsePadsAtOnce` in `hub_stream_up_padding_test.go`.
- The inbound worker serves an accepted connection inline
  (`inboundWorker.handleConnection`, `aa7aaf17`); upstream starts a goroutine
  per connection. Every listener therefore calls the handler from a goroutine
  of the connection's own. XDRIVE's called it from the loop that polls for
  announcements, so a server served one session at a time and read no new
  announcement until it ended; it starts a goroutine now
  (`TestListenerAcceptsWhileAnEarlierSessionIsServed`,
  `transport/internet/xdrive/accept_test.go`). A gRPC or XHTTP stream-one
  connection reads the request that carries it, and on the server a read that
  waits for the client ended only with the RPC method or with `ServeHTTP`. A
  SMUX or H2MUX server returns only after its reader has, so a `Close`, as in
  `RemoveUser`, left the carrier open for as long as the client kept it. The
  gRPC handler runs in a goroutine of its own now, and the RPC returns as soon
  as the connection is closed. An XHTTP `Close` wakes the read with a read
  deadline instead (over HTTP/1.1 it then closes the connection after the end
  of the response, since net/http cancels the later requests on it), and
  `ServeHTTP`
  still returns only after the handler:
  net/http and quic-go count their streams, stop a client that resets them
  quickly (CVE-2023-44487) and recover a panic by that call. The client sees
  the stream end as that of any finished connection, over HTTP/2 with a
  clean end of the response and RST_STREAM NO_ERROR, and its other streams
  go on. Covered by `TestServerCloseEndsAReadThatWaitsForTheClient`
  (`transport/internet/grpc/hub_test.go`),
  `TestStreamOneCloseEndsAReadThatWaitsForTheClient`,
  `TestStreamOneReadAfterCloseEnds`,
  `TestStreamOneHoldsItsRequestUntilTheHandlerReturns`,
  `TestStreamOneRapidResetStaysWithinTheStreamLimit`,
  `TestWokenHTTP1ConnectionCarriesNoOtherRequest`
  (`transport/internet/splithttp/hub_request_close_test.go`) and the smux
  cells of `TestRemovedUserConnectionsTransportProcess` (`common/singmux`,
  integration). The XHTTP handler runs `addConn` itself, so the call returns
  only when the session is over, and its `select` on the request context after
  the call cannot see the GET end.
  The handler closes the session's connection when the request context ends
  (`context.AfterFunc` before `addConn`); upstream needs no such hook.
  Without it a packet-up session whose client went away kept its upload
  queue read blocked, and a Mux.Cool session that held an XUDP flow never
  went idle, so the handler and the session's goroutines stayed until the
  process exited. The blocked read is
  covered by `TestSplitHTTPGetClosesConnWhenRequestContextEnds`; no test runs
  a Mux.Cool session with an XUDP flow through the hook.
- `settings.multiplex.maxReuseTimes` and `xudpMaxReuseTimes` are upstream's
  (7a229698, XTLS/Xray-core#4231, which the fork had ported as
  `mux.maxReuseTimes`): 0 or no key is 1024, and XDRIVE takes 65535. The
  fork applies the 1024 in `NewClient` (`proxy/vless/multiplex/client.go`),
  so a protobuf config or a HandlerService AddOutbound gets it too; upstream
  applies it from JSON only, and a zero budget from protobuf admits sessions
  until the 65535 IDs of a connection run out
  (`TestNewClientAppliesTheDefaultReuseBudget`,
  `proxy/vless/multiplex/fork_reuse_default_test.go`). A value above 65535, the session IDs one connection has, fails the
  config, from JSON and from protobuf or the HandlerService API alike
  (`Multiplex.ValidateConfig`, which the VLESS and VMess outbounds call);
  upstream takes it and admits sessions until the IDs run out. A negative
  value fails in both. A handler that `NewHandler` rejects this way, or for
  any other reason after it registered its traffic counters, unregisters the
  counters it registered (`ClaimTrafficCounters`,
  `app/stats/traffic_claims.go`), as the fork's handler did before the
  check moved into the outbounds, unless a handler built with the same tag
  meanwhile took them and was accepted, and closes the proxy it built; the
  claims that track this end with construction
  (`TestTrafficCounterClaimsEndWithConstruction`). An inbound that
  `NewAlwaysOnInboundHandler` rejects leaves no counters either
  (`TestRejectedInboundLeavesNoCounters`,
  `app/proxyman/inbound/always_counters_test.go`); one that is built but
  cannot start, for a port in use, still does, as upstream's. Upstream
  leaves the counters of every rejected handler, and a failed SMUX client
  left the proxy open (`TestNewHandlerRejectedRegistersNoCounters`,
  `app/proxyman/outbound/handler_counters_test.go`;
  `TestNewHandlersRejectedTogetherRegisterNoCounters`,
  `app/proxyman/outbound/handler_claims_test.go`;
  `TestNewHandlerRejectedKeepsACounterAnotherHandlerTook`,
  `TestNewHandlerClosesTheProxyItRejects` and
  `TestNewHandlerRefusesSMuxNextToTheXDrivePool`,
  `app/proxyman/outbound/handler_rejection_test.go`). A client carrier that has admitted its budget closes
  once its last session and the ENDs it owes are gone (`retireIfSpentLocked`
  in `proxy/vless/multiplex/carrier.go`), where upstream's waits for its idle
  timer, 16 to 32 s, before a new session opens another. Covered by
  `TestOutboundMultiplexConfig` (`infra/conf/xray_test.go`),
  `TestNewRefusesAReuseBudgetAboveTheSessionIDs` (`proxy/vless/outbound`,
  `proxy/vmess/outbound`), `TestForkPoolReplacesAnExhaustedConnection` and
  `TestForkClientWorkerLargestBudgetNeverWrapsIDs`
  (`proxy/vless/multiplex/fork_server_test.go`), and
  `TestMuxCoolMaxReuseTimesProcess` and
  `TestMuxCoolMaxReuseTimesOldServerProcess` (`common/singmux`, integration).
- A UDP datagram above `buf.Size` (8 KiB) stays whole when an inbound reads
  it, up to the 65535 bytes the framing's length allows, and its size never
  ends a session or a mux connection. sing-box clients send such datagrams
  whole, and so does Mihomo over VLESS (XUDP) and VMess; Mihomo's Trojan
  client splits one into packets of 8192 bytes itself. Upstream's VLESS reader
  splits one into buffers of 8192 bytes, which freedom sends as datagrams of
  their own; its VMess reader in packet mode splits one likewise, after
  filling the free space of the buffer before it when it reads both at once;
  its Trojan reader ends the UDP session on a payload above 8192 bytes; its
  Mux.Cool packet reader ends the mux connection, with every session on it, on
  a packet above `buf.Size`, and its XUDP reader fails on one. Here each of
  these readers returns the datagram in one buffer, as the SMUX reader keeps
  its datagrams whole. `buf.ReadDatagram` reads its bytes into regular buffers
  as they arrive and copies them into one buffer of its size from `bytespool`
  once the last has arrived, so a peer that announces a long datagram and
  stalls holds no more memory than it sent and one regular buffer, as with
  upstream's VLESS reader; the XUDP reader keeps its metadata buffer and the
  VMess reader its input buffer meanwhile, a second regular buffer. A
  complete datagram holds a `bytespool` buffer of the next power of two,
  16, 32 or 64 KiB (since upstream's 67756b36; 32 or 128 KiB before), while
  the pipe limit counts bytes: a 512 KiB pipe of 8193-byte datagrams holds
  1 MiB, as upstream's did in pairs of regular buffers, less than one of tiny
  datagrams in regular buffers holds on either. VMess chooses by the encoded
  chunk, whose tag and padding count, so with AES-GCM and no padding a
  payload of 8177 to 8192 bytes takes the copy into a `bytespool` buffer as
  well, where upstream returned a regular one. With sniffing on, the dispatcher
  lends the QUIC sniffer the first buffer of a UDP flow however long
  (`cachedReader.Datagrams`), so that a datagram longer than the 32 KiB its
  payload holds ends sniffing at once, where sniffing waited out its 200 ms
  window.
  The writers send no more than older readers take: the Mux.Cool writer drops
  a packet above `buf.Size`, where upstream's frames it. The frame that opens
  a UDP session names its target, and the server sends that frame's packet
  there: when the Mux.Cool or XUDP writer dropped the session's first packet
  and the next goes to another address, the opening frame takes that
  packet's address, where it went to the dropped packet's target (upstream's
  XUDP writer does so after an empty or oversized first datagram). Without a
  drop, or for a packet to the dropped one's address, the target stays, so a
  domain that sniffing or FakeDNS put there still opens the session. A nil
  buffer, which the VLESS outbound writes to have Vision pad a header without
  a payload, counts as no datagram. The Trojan writer sends up to 8192 bytes, where upstream's fails with
  `ErrBufferFull` from 8182 bytes to an IPv4 address, and drops a longer
  datagram; the Shadowsocks 2022 writer drops a datagram too large for a
  packet, where upstream's ends the session. The VLESS, VMess and XUDP writers already dropped what they
  cannot frame, but with global padding the VMess writer took the chunk's
  padding length from the stream it shares with the size mask before it
  dropped the datagram, and the peer, which takes one per chunk it receives,
  lost the session. It now refuses a datagram that does not fit with
  `MaxPaddingLen` (64) bytes of padding before it takes a length: one above
  8110 bytes with AES-GCM, or 8094 with authenticated length, where upstream
  sent one of up to 8174 bytes (8158) when its padding fit and otherwise lost
  the session.
  Freedom drops a datagram longer than an IP packet holds (65507 bytes over
  IPv4, 65527 over IPv6), and one its socket refuses as too long (`EMSGSIZE`),
  where upstream's freedom ends the session on that error: macOS refuses a
  datagram above `net.inet.udp.maxdgram`, 9216 bytes by default, and a
  connected socket on Linux reports a router's ICMP "fragmentation needed" for
  an earlier datagram on its next write or read; freedom's reader of a
  connected socket skips that error. The other writers to a UDP socket that a
  whole datagram now reaches drop one their socket refuses as too long and go
  on with the session, where upstream's would end it: those of the
  Shadowsocks, Shadowsocks 2022, SOCKS, WireGuard and MASQUE outbounds, the
  last two of which also drop one longer than an IP packet holds before the
  write, of dokodemo-door in both modes (`buf.DatagramWriter` and its TPROXY
  writer, whose source-socket cache is keyed by address value), of the DNS
  outbound's queries, and the Shadowsocks 2022 server's reply loop. The
  Shadowsocks 2022 server packet encoder sizes its plaintext buffer for a reply
  above `buf.Size` instead of truncating the payload into a regular buffer
  (from 8167 bytes with AES-GCM or 8151 bytes with ChaCha20-Poly1305 to an IPv4
  address), so a client with a larger read buffer receives the whole reply
  while an 8 KiB Xray client drops it without advancing its replay window and
  the server's socket drops one longer than an IP packet holds. The Shadowsocks
  2022 UDP reader also skips a socket `EMSGSIZE` read error and continues the
  session.
  SOCKS encodes a datagram that a regular buffer does not hold with its header
  in a buffer of its size, inbound and outbound, where upstream sends an empty
  datagram in its place: from 8183 bytes for an IPv4 address. The TUN,
  WireGuard and MASQUE inbounds, which write replies through the same stack
  (`proxy/tun`, since upstream's #7156), drop a reply longer than an IP
  packet holds and write the next, where upstream's stack fails the write of
  one above 65527 bytes. Hysteria's UDP writer drops a datagram that
  does not fit its 8192-byte buffer with the header, as upstream's does.
  Each drop on a UDP socket or a TUN is logged at debug level by the component
  that drops it (including the SOCKS and legacy Shadowsocks UDP inbound reply
  writes), the first of each session or socket at once and then one a
  second (`net.DropLog`), and freedom logs it with the context of its session;
  a datagram that the Mux.Cool, Trojan, Shadowsocks 2022, VLESS, VMess or XUDP
  writer cannot frame never reaches a socket, and that drop is not logged.
  Reads from a UDP socket take up to 8192 bytes; the next entry covers a
  longer datagram.
  Covered by `TestReadDatagramTakesMemoryAsTheBytesArrive`,
  `TestReadDatagramLeavesTheStreamAtTheNextDatagram`,
  `TestReadDatagramReportsAStreamThatEndsInside` and
  `TestDatagramWriterDropsDatagramsTheSocketRefusesAsTooLong` (`common/buf`),
  `TestLengthPacketReaderKeepsLargeDatagramsWhole` and
  `TestLengthPacketReaderTakesMemoryAsTheDatagramArrives`
  (`proxy/vless/encoding`), `TestAuthenticationReaderKeepsLargeDatagramsWhole`,
  `TestAuthenticationReaderTakesMemoryAsTheDatagramArrives` and
  `TestAuthenticationReaderStreamKeepsLargeChunksInOrder` (`common/crypto`),
  `TestAuthenticationWriterDropsWithoutDesyncingPadding`
  (`proxy/vmess/encoding`), `TestPacketReaderKeepsLargeDatagramsWhole`,
  `TestPacketReaderTakesMemoryAsTheDatagramArrives` and
  `TestPacketWriterSendsWhatReadersTake` (`proxy/trojan`),
  `TestForkPacketReaderKeepsLargePacketsWhole`,
  `TestForkPacketReaderTakesMemoryAsThePacketArrives`,
  `TestForkServerWorkerKeepsLargePacketsWhole`,
  `TestForkWriterDropsPacketsOlderReadersRefuse`,
  `TestForkWriterSendsThePacketAfterADroppedFirstOneToItsDestination` and
  `TestForkWriterKeepsTheSessionTargetForThePacketsOfItsAddress`
  (`proxy/vless/multiplex`),
  `TestPacketReaderKeepsLargePacketsWhole`,
  `TestPacketReaderTakesMemoryAsThePacketArrives`,
  `TestPacketWriterSendsTheDatagramAfterASkippedFirstOneToItsDestination`,
  `TestPacketWriterKeepsTheSessionTargetForTheDatagramsOfItsAddress` and
  `TestPacketWriterTakesANilBufferForNoDatagram` (`common/xudp`),
  `TestVisionUDPRequestOutlivesAMissingFirstDatagram`
  (`proxy/vless/outbound`),
  `TestCachedReaderLendsAFirstDatagramLongerThanThePayload` and
  `TestSniffJudgesAFirstDatagramLongerThanThePayload` (`app/dispatcher`),
  `TestUDPWriterDropsDatagramsTooLargeForAPacket`,
  `TestUDPWriterDropsDatagramsTheSocketRefusesAsTooLong`,
  `TestUDPReaderSkipsSocketTooLongError`,
  `TestEncodeServerPacketKeepsLargeRepliesWhole` and
  `TestUDPReplyLoopDropsRepliesTheSocketRefusesAsTooLong`
  (`proxy/shadowsocks_2022`),
  `TestUDPWriterDropsDatagramsTheSocketRefusesAsTooLong` (`proxy/shadowsocks`),
  `TestEncodeUDPPacketKeepsLargeDatagramsWhole` and
  `TestUDPWriterSendsLargeDatagramsWhole` (`proxy/socks`),
  `TestUDPConnClientDropsDatagramsTooLongForIP`,
  `TestUDPConnClientDropsDatagramsTooLongForIPBeforeTheWrite`,
  `TestUDPConnClientDropsDatagramsTheSocketRefusesAsTooLong` and
  `TestUDPConnDropsRepliesTooLongForIP` (`proxy/wireguard`),
  `TestUDPConnDropsRepliesTooLongForIP` (`proxy/tun`),
  `TestProcessDropsRepliesTheSocketRefusesAsTooLong`,
  `TestPacketWriterDropsRepliesTheSocketRefusesAsTooLong`,
  `TestPacketWriterReusesTargetSocketForSlabAddresses` and
  `TestPacketWriterClosesUnkeyedSocket` (`proxy/dokodemo`),
  `TestDNSOutboundDropsQueriesTheSocketRefusesAsTooLong` (`proxy/dns`),
  `TestMaxUDPPayload` and `TestDropLogLetsTheFirstDropThenOneASecond`
  (`common/net`), `TestPacketWriterDropsDatagramsTooLongForIP`,
  `TestPacketWriterDropsDatagramsTheSocketRefusesAsTooLong`,
  `TestPacketReaderSkipsTooLongErrorsOfAConnectedSocket` and
  `TestPacketWriterLogsTheDropsOfItsSession` (`proxy/freedom`), and
  `TestLargeUDPDatagramProcessMatrix` (`common/singmux`, integration: sing-box,
  Mihomo and Xray clients over VLESS, XUDP, Trojan and VMess with and without
  global padding).
- A read from a UDP socket takes up to `buf.Size` (8192) bytes, and the UDP
  hub, which serves the UDP side of Shadowsocks, dokodemo-door and other
  inbounds, the socket of a SOCKS UDP association (`TempUDPConn`), and
  freedom, which reads the replies, drop a datagram that a read cut short
  instead of passing its start on. Linux, macOS and the BSDs mark such a read
  with `MSG_TRUNC`, and Windows fails it with `WSAEMSGSIZE`. Where the read
  only marks it, upstream passes the first 8192 bytes on as a datagram of
  their own; on Windows the error ends freedom's session, and upstream's hub
  stops serving, so that one long datagram from anyone ends the UDP side of
  the inbound until a restart. The hub on macOS and FreeBSD reads without the
  flags and still passes a cut datagram on. `net.IsMessageTooLong` knows
  `WSAEMSGSIZE`, so on Windows freedom also drops a datagram that its socket
  refuses as too long. The readers of the SOCKS, Shadowsocks, DNS, WireGuard
  and MASQUE outbounds read a reply without those flags, from a socket or the
  userspace stack, so a read takes one byte more than a buffer holds
  (`buf.DatagramReader`, and `wireguard.UDPConnClient`'s own) and a reply that
  does not fit or that the socket fails with `EMSGSIZE`/`WSAEMSGSIZE` is
  dropped, where upstream's readers pass its start on or end the session, and
  the Shadowsocks reader fails the cut packet's authentication and ends the
  session.
  A UDP mask (`finalmask.udp`) hides the socket from the hub and from these
  readers, on every system, and what it takes off a packet hides the cut from
  a spare byte above it: behind Salamander a reply of 9000 bytes comes out as
  8184. So below the masks of the UDP hub and of the UDP dialer, which serves
  freedom and the UDP of the other outbounds, the socket itself drops a
  datagram that its read cut short (`FinalMask.ListenRawPacket` and
  `DialRawUDP`), where upstream's masks decode the start of the packet as a
  whole one. The mKCP listener reads its socket the same way, with masks and
  without (`internet.DropCutDatagrams`), on every system: mKCP has no
  checksum, so upstream's listener takes the segments in the start of a cut
  datagram, and on Windows it stops serving after one. The QUIC transports and
  WireGuard, which reject a damaged packet themselves, and mKCP's dialer keep
  the plain socket (`ListenUDP`, `DialUDP`). The xdns server consumes DNS messages on the hub socket and keeps its
  native read behavior. The xdns client, xicmp and udphop use their own sockets.
  A pass-through mask preserves the hub's socket control messages. A decoded
  header-mask datagram larger than the raw reader's destination is dropped.
  An active sender can observe missing replies where a truncated prefix used
  to draw a response, on both a masked hub and a masked outbound. Passive
  observers may see different packet counts for that traffic. The xdns test
  compares a valid zone-apex reply and oversized out-of-zone probes (512, 513,
  600 and 1232 bytes) through the hub and the ordinary listener and checks
  which socket the server reads. Header masks layered above a mask that
  preserves native server packet reads keep the raw decoded-size drop check.
  The Linux pass-through test checks the original destination and physical peer.
  With `sockopt.dialerProxy` and no mask, freedom's connection is that link,
  which carries buffers and has a TCP address for UDP too. Upstream's freedom
  writes to it and reads it as a stream of bytes, so a datagram of 9000 bytes
  goes on as two, of 8192 and 808, and a reply of 9000 comes back as its
  first 8192. Here freedom hands the link's buffers on, a datagram each,
  without the address of the packet, as before; the noise that the
  configuration gives as a packet crosses the link as a copy, since the link
  takes the buffer and not its bytes. The SOCKS and Shadowsocks outbounds
  write their packets to such a link with `Write`, which upstream splits into
  regular buffers, so that the rest of a packet above 8192 bytes goes on as a
  datagram of its own; a connection for a UDP destination writes each packet
  as one buffer (`cnc.Connection`). Its `Read` drops a datagram longer than
  the buffer and returns the next, where upstream's copies the start of the
  datagram without a sign, so that a UDP mask or a QUIC transport over the
  link (`FakePacketConn`) no longer takes the start of a packet for a whole
  one; `common/net/cnc/BASELINE.md` has its cost. The packet connection of
  `core.DialUDP` (`udpPacketConn`, `core/functions.go`) dispatches a
  datagram above 8192 bytes in one buffer, where upstream's dispatches its
  first 8192 bytes as a whole one and reports a short write without an
  error, and drops a reply longer than the read, where upstream's copies its
  start. Both virtual
  connections wait for the next fitting datagram or closure after a drop.
  Their read deadlines do not interrupt that wait.
  Covered by `TestIsMessageTooLong`, `TestIsTruncated` and, on Windows,
  `TestIsMessageTooLongOnWindows` (`common/net`),
  `TestDatagramConnectionWritesEachPacketAsOneBuffer` and
  `TestDatagramConnectionReadDropsDatagramsLongerThanTheBuffer`
  (`common/net/cnc`),
  `TestDatagramReaderDropsDatagramsLongerThanABuffer` and
  `TestDatagramReaderSkipsSocketTooLongError` (`common/buf`),
  `TestRawListenerPreservesXDNSServerPacketReads`,
  `TestRawHeaderMaskAbovePreservingMaskDropsOversizedDatagram` and
  `TestWholeDatagramConnDropsMessageTooLong` (`transport/internet`; the
  first in `transport/internet/finalmask/xdns`),
  `TestPassthroughFilterPreservesHubPacketMetadata`,
  `TestHubDropsDatagramsLongerThanItsBuffer`,
  `TestMaskedHubDropsDatagramsLongerThanItsBuffer`,
  `TestHubServesOnAfterAReadOfATooLongDatagram` and
  `TestHubStopsServingOnOtherReadErrors` (`app/proxyman/inbound`, whose
  `udpListener` replaced the UDP hub upstream removed in b813aa5f),
  `TestListenerDropsDatagramsLongerThanItsBuffer` and
  `TestListenerServesOnAfterAReadOfATooLongDatagram`
  (`transport/internet/kcp`),
  `TestDispatcherConnWritesDatagramsWhole`,
  `TestDispatcherConnDropsRepliesLongerThanTheRead` and
  `TestDispatcherConnHandlesDomainSourceWithoutPanic` (`core`),
  `TestTempUDPConnDropsDatagramsLongerThanTheRead` and
  `TestUDPReaderDropsPacketsLongerThanARead` (`proxy/socks`),
  `TestUDPReaderDropsPacketsLongerThanARead` (`proxy/shadowsocks`),
  `TestDNSOutboundDropsRepliesLongerThanARead` (`proxy/dns`),
  `TestUDPConnClientDropsRepliesLongerThanARead` and
  `TestUDPConnClientSkipsSocketTooLongReadError` (`proxy/wireguard`),
  `TestPacketReaderDropsDatagramsLongerThanItsBuffer`,
  `TestPacketReaderDropsRepliesCutBelowAMask`,
  `TestDialerProxyLinkKeepsDatagramsWhole`,
  `TestDialerProxyLinkTakesACopyOfConfiguredNoise` and
  `TestPacketReaderSkipsTooLongErrorsOfAPacketConn` (`proxy/freedom`), and,
  in `common/singmux` (integration), `TestLargeUDPDatagramProcessMatrix`,
  whose server drops a reply of 9000 bytes in every cell and whose Xray
  Trojan client drops a datagram above the 8192 bytes its SOCKS association
  reads, and `TestDokodemoTruncatedDatagramProcess`.
- XHTTP over HTTP/2 on TCP has an optional flow-control governor
  (`transport/internet/splithttp/h2flow*.go`), off unless `XRAY_XHTTP_FLOW=on`
  or `xhttpSettings.extra.h2Flow.enabled` turns it on; with it off the HTTP/2
  wiring is stock. Field 102 (`h2Flow`) of the splithttp `Config` message is
  fork-owned (32 until v26.10.31): renumber it if upstream claims that number.
  On the server, upstream's `xhttpSettings.h2Params` is the base HTTP/2
  config; a receive window set in `h2Flow` overrides it, and with the
  governor on the governor's 6 MiB defaults fill only a window neither sets.
  A governed server rejects an `h2Params.MaxConcurrentStreams` above the 4096
  streams the governor tracks; the governor still advertises at most 16 KiB
  frames whatever `MaxReadFrameSize` says. `h2Params` is parsed before the
  listener binds, so a bad value leaves no listener behind (upstream's
  `ListenXH` leaks it). Covered by `transport/internet/splithttp/h2params_test.go`.
  A governed server lets one connection's client hold 4 MiB of its data,
  unread or as window still open; `h2Flow.maxConnectionSendWindow` sets it
  and `-1` lifts that limit, nothing else. The limit does not hold a client
  with a governor of its own, which its own governor bounds; it loses count
  of unread data when a client raises its connection window after the
  start; and a connection whose reader pauses before the client's first
  credit loses the limit for good, even under it.
  `transport/internet/splithttp/BASELINE.md` has all three under "Limits".
  On a connection whose client returns credit in small steps the limit
  stays when downloads get stuck: the guard looks at each stream, and a
  download that returned no credit over a whole guard round is parked out of
  the budget until its own credit comes back. What the client holds stays
  within the budget plus three times the larger of the budget and its stream
  window (16 MiB for Go's 4 MiB window) however many readers stop, but for
  what every stream may hold whatever the limit: one frame, 16 KiB, or 65535
  bytes for a client that announces no more. Responses that end unread keep
  theirs, so 1025 of 16 KiB nobody reads pass that bound. Parked downloads
  are raised in turn towards where their reader returns credit, and
  downloads that ended unread count until the client returns their
  connection credit. Covered by `h2flow_quiet_downloads_test.go`,
  `h2flow_matrix_model_test.go` (Chromium with and without its 5s credit
  timer, Firefox and Go readers over 21 scenarios, on a synctest clock),
  `h2flow_mixed_credit_test.go` and `h2flow_ended_bodies_test.go`.
  The guard sends a PING only when, as it goes, there is credit for its ACK
  to carry, and none if another of the governor's on its way will do. Rounds
  that count silence and park send nothing and back off to 5s, and a
  download the server has window left on does not bring the guard back: a
  reader that paces its download, or an idle stream, draws no PING, and one
  that stopped for good draws 8 at most. Keep it so: a PING per round beats
  beside every slow download, for an observer of a REALITY connection to
  see. Covered by `h2flow_guard_pings_test.go`.
  A client that credits as it reads (four stream credits in a row under
  64 KiB, each within 4s of the last, and none of 256 KiB or more, as
  Go's x/net) holds what it holds unread: its downloads get no raise from
  the guard, before they stop or after, and it holds three budgets at most a
  connection (or the budget and one of its stream windows up to 6 MiB,
  Chromium's, where that is more). Readers keep the whole budget while
  stopped downloads hold up to two, less from two to three, a frame at
  three. Only a download that made such a run itself is taken for one, and
  once stopped it still gets a frame now and then from 5s on, with a limit
  or without: credits are told by when they arrive, and Chromium's 5s timer
  credits delivered together after a stall look like a run, while its timer
  credits again only at a read. A credit of 256 KiB or more brings the
  stopped downloads back to the guard. Covered by
  `h2flow_small_step_test.go` and the batched-timer cases in
  `h2flow_matrix_model_test.go`.
  A stream's WINDOW_UPDATE past what the stream was sent raises its window
  and is no credit: Firefox gives each stream 12 MiB that way as it opens
  it. Its downloads are governed as Chromium's are (`splitCredit`).
  A client that breaks flow control gets the stack's own error: the governor,
  which alone sees the client's windows, hands the stack credit that
  overflows the window it does see (`appendResets`). Covered by
  `h2flow_overflow_test.go` against a stock server.
  `transport/internet/splithttp/BASELINE.md` holds its benchmarks and gates.
  Covered by the `h2flow*_test.go` tests and
  `common/singmux/xhttp_flow_verify_integration_test.go`.
- Hysteria dials through upstream's per-outbound client pool (b813aa5f),
  which replaced the process-wide pool whose cleaner the fork had fixed;
  closing the outbound closes its clients (XTLS/Xray-core#7100). A cleaner
  pass (`dialer.cleanOnce`, upstream's loop body as a method) still releases
  the pool lock before it waits for a client's lock, as the fork's did, and
  only `Close` removes clients, so the fork's rule that a pass keeps a
  replacement client has nothing left to guard. The `cleaning` field is a
  test hook that holds a pass at one client. Covered by
  `transport/internet/hysteria/dialer_pool_test.go`
  (`TestDialerCloseClosesItsClients`,
  `TestClientOfClosedDialerRefusesDialsWithoutPoolLock`,
  `TestCleanerKeepsAndResetsLiveClients`,
  `TestCleanerWaitingForOneClientDoesNotBlockOthers`) and
  `instance_restart_test.go` (no QUIC connection outlives its instance).
- A Hysteria client dial honors its context as in upstream's
  XTLS/Xray-core#7119 (`7c2e05dc`), with two differences. `client.dial`
  checks the context after it takes the client lock: a done context and a
  free lock are both ready in the `select`, so upstream can hand a stream to
  a dial that was already canceled. A rejected authentication closes the
  QUIC connection with H3_GENERAL_PROTOCOL_ERROR (0x101) before it closes
  the response body and the HTTP/3 transport, as the official Hysteria
  client v2.13.0 to v2.14.0 closes it; upstream closes the transport first,
  which ends the connection with code 0, after closing the unread body,
  which can send a stream cancellation first. The official client v2.14.1
  closes the body first too (apernet/hysteria#1697, to release it); the
  fork keeps the connection's close first, which releases the body as well
  and sends no cancellation before the protocol error. These frames are
  inside QUIC's encryption, so only the server sees the order. Covered by
  `TestCanceledDialGetsNoConnection` and
  `TestRejectedAuthenticationClosesWithProtocolError` in
  `transport/internet/hysteria/dial_cancel_test.go`.
- From Hysteria 2.14.1 (apernet/hysteria#1744) the string and file
  masquerades answer CONNECT with 405 Method Not Allowed, as a web server
  that is no forward proxy does; their 200 read as an open tunnel to a
  prober. Upstream Xray answers 200 (`TestMasqueradeRefusesConnect`,
  `transport/internet/hysteria/masquerade_connect_test.go`). The default
  404 masquerade keeps its answer. The proxy masquerade gives the answer
  of the site (see below); in Hysteria 2.14.1 and upstream
  `httputil.ReverseProxy` refuses the method and makes an empty 502. From the same
  release (apernet/hysteria#1746) a `brutalUp` or `brutalDown` whose bytes
  per second exceed a uint64 is a config error; upstream Xray converts the
  overflowing float to an arbitrary rate (`TestBandwidthRejectsOverflow`,
  `infra/conf/bandwidth_overflow_test.go`).
- When copying the answer of the site behind Hysteria's proxy masquerade
  fails after its headers, for example because the site broke off a chunked
  page, the visitor's stream is reset with H3_INTERNAL_ERROR. Upstream Xray
  ends the answer as a whole one, so half a page without `Content-Length`
  reads as complete and may be cached: `httputil.ReverseProxy` aborts an
  answer only when the request context names a `net/http` server, which
  quic-go's does not. A page that the site ends by closing the connection,
  with neither a length nor chunks, still passes as whole, since nothing
  tells it from one. A prober can cause such a failure itself by resetting
  its own upload while it reads a streamed answer, and so tell the fork from
  upstream Xray; the reset is the one quic-go sends for any aborted handler
  (`TestMasqueradeProxyPassesOnABrokenAnswer`,
  `transport/internet/hysteria/masquerade_test.go`).
- The masquerade of Hysteria lets go of a visitor who stops. Who sends nothing
  more of an upload for 60 s, or takes nothing more of an answer, loses the
  stream, and the request to the site behind a `proxy` ends with it. nginx and
  Caddy have the same time; upstream and Hysteria 2.14 have none, so whoever
  kept the connection alive with PINGs could hold streams and requests for
  ever, and told the server from nginx that way. One who is only slow is
  served as long as he lets the server send more within 60 s. A client does so
  in steps that grow with its window: with one of 64 KiB, a visitor who read 205
  bytes a second lost the page after 70 s here and after 60 s at nginx 1.31.11,
  and one who read 512 kept it at both (measured on 2026-12-27). The tunnels of
  users have no limit; a user who asks for the web site has it too, which no
  Hysteria client does. A `string` with a status 1xx,
  which Hysteria refuses in its config, no longer sends that ahead of its 200.
  An unread answer of some KiB that nginx has handed over whole is not reset
  there, and Caddy ends an unread answer with a FIN in the middle; here either
  is reset.
  The reset says H3_INTERNAL_ERROR where nginx says H3_GENERAL_PROTOCOL_ERROR,
  unless no answer has begun. Headers with a body under 4096 bytes have 60 s in
  all. Request headers that are never finished hold their stream while PINGs
  come, as in Caddy 2.11.9; nginx resets it after 60 s. An idle connection that
  the visitor keeps alive stays open, where nginx closes it after 75 s. When
  the site does not say how long its page is, the answer to a HEAD no longer
  says 0. The code is shared with the MASQUE inbound
  (`transport/internet/stall`). Covered by `masquerade_stall_test.go` in
  `transport/internet/hysteria`.
- The MASQUE inbound can answer strangers as a web site: `masqueSettings.masquerade`
  takes the fields of Hysteria's `masquerade` (`type` is `proxy`, `file`,
  `string` or `404`). Without it, as in upstream, a stranger gets empty 404,
  405, 501 and 400 answers, and a 401 with `realm="masque"` for a wrong
  password. With it every request but a CONNECT-IP with a valid password goes
  to the masquerade, a wrong password like any other. The TCP port of an
  inbound with `h2` then also speaks HTTP/1.1.
  - Over HTTP/2 and HTTP/3 the site is asked for each request, not handed
    the connection as a VLESS fallback does: an HTTP/2 client may ask for a
    tunnel only after the server's SETTINGS allow it, and QUIC has no byte
    stream to hand on. No tunnel begins over HTTP/1.1, so such a connection is
    handed to the site as it is (`masquerade_http1.go`), if its `url` has
    no path and query or is a Unix socket and no `HTTP_PROXY` applies to it. The
    site then sees all a visitor sends, and its own answers, times and ends of connections reach
    him, a broken one as broken. What this entry says below about CONNECT
    and time limits then holds for the site and not for Xray. Without `xForwarded` the
    site also gets headers such as `X-Forwarded-For` as the visitor wrote them,
    so it must not trust them from this address: with nginx, set `xForwarded` if
    it has a `set_real_ip_from` for it. With `xForwarded` or `rewriteHost` those
    lines and `Host` are changed in each request on its way, with `rewriteHost` a whole
    URL in the first line as well, and nothing else is
    (`masquerade_http1_edit.go`). When it is not clear where a request ends (two
    different lengths, a folded one, an unknown coding, a length and chunks in
    HTTP/1.0), the site gets its header and
    nothing after it, so that no second request hides in the first. nginx refuses
    these at once; a site in Go takes some of them, and the visitor then waits for its
    answer. With a length and chunks in HTTP/1.1 the chunks count, as RFC 9112 has it:
    nginx answers 400, and Go and Caddy the request. A WebSocket
    works if it is the first request of its connection. An upgrade to `h2c` or TLS, which
    Apache can do, does not work with them: requests would go on unseen. A malformed
    `Host` is mended by `rewriteHost`, where nginx has a 400. A visitor who ends his side of TLS
    but not of TCP has that passed on to a site over TLS. A site without TLS can only be
    told of an end of TCP, which nginx takes for the end of the visitor, so both
    sides are followed to where each message ends (`masquerade_http1_messages.go`),
    and the site is told as soon as it owes no answer: nginx closes such a
    connection at once, and does so here too
    (`TestMasqueradeHTTP1TellsTheSiteWhenItOwesNothing`). Where the messages cannot
    be told apart, it is told when it has said nothing for 200 ms. A site
    known as Caddy is told at once: Caddy gives up its answer on the end of TLS
    as well, with a 499 of its own. Before the first answer the site is taken for
    nginx. With a path or a query in
    the `url`, Go's server speaks
    to him, and passes on whether the site says `Connection: keep-alive` or
    `close`. On 2026-12-27, 53 HTTP/1.1 probes, malformed ones among them,
    got the same from nginx 1.31.11 and through the masquerade; when every
    request was asked for, 1 of them did, since nginx names the connection
    in each answer and Go does not. A site that is not there still makes an
    empty 502. The preface of HTTP/2 becomes a request of HTTP/1.1 on such a
    connection, since Caddy would take it on a port without TLS. The site's
    `Server` and `Via` are read there too, so such an answer can change the idle
    times as one over HTTP/2 or HTTP/3 does. A user and password in the `url` are not
    sent to the site over any version, as in upstream
    (`TestMasqueradeProxyKeepsThePasswordOfTheURL`). Covered by `masquerade_http1_test.go`
    and `masquerade_http1_edit_test.go`.
  - A stranger's CONNECT is sent to the site as CONNECT, so that the refusal
    is the site's own, behind Hysteria as well, where it was an empty 502 as in
    upstream and Hysteria 2.14. Only the
    `User-Agent` goes along, so a mistyped password does not reach the site. A
    2xx of the site becomes 405.
  - For nginx: `set_real_ip_from 127.0.0.1` and
    `real_ip_header X-Forwarded-For` with `xForwarded` give the visitor's
    address, and
    `absolute_redirect off` keeps a plain HTTP port of the site out of its
    redirects. WebSockets of the site work over HTTP/1.1 only. The `url` may
    name a Unix socket (`unix:///run/site.sock` or `/run/site.sock`); nginx
    then needs `set_real_ip_from unix:`.
  - Limits and schemes of the site's plain port apply. nginx takes headers of
    32 KB in all over HTTP/2 and HTTP/3, but over HTTP/1.1 none above 8 KB:
    `large_client_header_buffers 4 32k` keeps a long cookie or path from a 400 or
    414. An application that makes its redirects from the scheme sees `http`:
    set `X-Forwarded-Proto` to `https` for it in the site's config, or
    `xForwarded` here and trust it there (Caddy: `trusted_proxies`, or
    `trusted_proxies_unix`).
  - For Caddy: it announces HTTP/3 in `Alt-Svc` over TLS only, so a plain site
    needs `header Alt-Svc "h3=\":443\"; ma=2592000"` for that. It refuses an
    unknown server name with alert 80 (`internal_error`), which
    `rejectUnknownSni` makes 112, as nginx has it.
  - Camouflage: this is about an active prober that completes TLS and sends
    HTTP requests with no password. It does not hide that the server offers
    tunnels: its SETTINGS carry ENABLE_CONNECT_PROTOCOL and, over HTTP/3,
    datagrams, before any request, and stock clients refuse a server without
    them. Neither is MASQUE's alone: on 2026-12-23 Google, YouTube and Fastly
    announced both over HTTP/3, Facebook, HAProxy and Wikipedia the first over
    HTTP/2, and Caddy v2.11.9 the first over HTTP/3. nginx announces neither
    over HTTP/2, so SETTINGS that carry them contradict a `Server: nginx`
    header. The HTTP/2 and HTTP/3 frames are those of Xray and Go, not of the site's
    server, so a prober that sends broken frames can tell this listener from
    nginx. A malformed request gets the site's own 400 page if the site is nginx
    (see "answers in the way of the site" below), and a reset otherwise, as Caddy
    does it. In front of
    Caddy v2.11.9, which uses quic-go as well, 59 of 68 HTTP/3 and QUIC probes
    got the same result, against 22 of 68 with nginx. Plain HTTP on the TLS
    port gets a 400 page from nginx and no answer here: Go's own 400 text for
    plain HTTP is not sent, as it would name Go. With `alpn` `h3` alone the
    site's own server can keep TCP 443. The TCP port accepts the ALPN
    `http/1.1` and keeps such connections open, which it did not before.
  - A passive observer (measured on 2026-12-23 on loopback with 10 ms each way,
    the same quic-go client for every server, 10 handshakes each) sees neither
    the path nor the user and password, which TLS encrypts, and the same
    handshake with and without a masquerade. The ServerHello equals that of
    nginx 1.31.11 and Caddy v2.11.9. The first flight does not: it starts with
    an Initial of 1350 bytes, where nginx and Caddy send two of 1200, and the
    server's connection ID has 4 bytes, as Caddy's, against nginx's 20. The
    masquerade does not change the traffic of a tunnel, which a classifier of
    packet sizes can tell from page loads: each packet inside makes one
    datagram, so during a download 43% of the client's packets had 60 to 199
    bytes (acknowledgements of the inner TCP), against less than 1% for a page
    of 3 MB from nginx or Caddy over HTTP/3. An idle tunnel of upstream Xray
    exchanges a keep-alive every 10 s.
  - Classifiers, on 2026-12-26: Chromium 156 loaded 12 synthetic sites on 120
    emulated paths (10 to 80 ms RTT, 30 to 300 Mbit/s, up to 0.3% loss), each
    time over a new connection, straight from nginx, Caddy and this listener's
    masquerade and through tunnels of Mihomo and PrizrakCore builds with
    user and password added. nDPI 6.0 took all 600 tunnels for plain QUIC or TLS web
    traffic, with no risk noted. A random forest that saw only sizes, directions
    and times, tested on sites it was not trained on, told every tunnel from
    every page load, from 100 packets after the handshake as well: the packets
    inside have few sizes (over HTTP/3 69% of the server's packets had 1322
    bytes and 62% of the client's 79), which is MASQUE's own and the masquerade
    cannot hide. Whether a tunnel's server has a masquerade it could not tell
    (AUC 0.51). It also told pages of this listener from those of nginx and
    Caddy, whose QUIC packets start at 1200 bytes instead of 1350.
  - Real network, on 2026-12-27: one server, one home connection, 29 ms RTT.
    The masquerade answered, tunnels of Mihomo and PrizrakCore worked over
    HTTP/3 and HTTP/2, and one of each lived through 200 s of silence. With the
    clients' default `mtu` of 1280 the first request over HTTP/3 took 3.4 to
    3.6 s in 4 of 6 tunnels. Their QUIC packets start at 1242 bytes, which
    leaves 1203 for a packet inside, and the client's connect-ip-go tells its
    TCP that 1280 fit whatever the real limit is. So a segment of 1280, such as
    the first of a long ClientHello, is only sent again after 1 and 2 s, until
    path MTU discovery has raised the limit. With the real limit in that ICMP
    message the same request took 0.34 s instead of 3.38 (6 of 6, 40 ms RTT).
    `mtu: 1200` in the client avoids it (0.4 s). A tunnel over
    HTTP/3 was slower than over HTTP/2 (28 to 35 against 75 Mbit/s down), as on
    an emulated path without loss; the cause is not known. No network with a
    censor was tested.
  - Both again on 2026-12-28, with the answers in the way of the site: 120
    loads each of the same sites from nginx, Caddy and the masquerades of this
    listener and of Hysteria before either. nDPI took all of them and the 600
    tunnels for QUIC or TLS, and named for a page from the masquerade the one
    risk it named for a page straight from the site (over HTTP/2 for all but one
    or two of 240 connections). With the same three features the random forest
    still told the pages of every masquerade from those of nginx and Caddy, over
    HTTP/3 and HTTP/2 alike (AUC 0.997 to 1.0), and the tunnels from the pages,
    also after the change of the congestion control below. The sizes of the
    packets differ (those of nginx start at 1200 bytes, those of Hysteria at
    1280), but which feature told them was not measured. Two runs of the same
    server it could not tell apart (AUC 0.44 to 0.56). Packets of 60 to 200
    bytes, which the headers of an answer without its body make, were 0.3% of
    what this listener sent before nginx, against 2.2% before the change and 0.2%
    from nginx; they were 1.6% from Hysteria before nginx (3.4% before the
    change) and 1.6% from this listener before Caddy, which itself has 2.3%. Over
    the internet (one server with nginx 1.31.11, Caddy and the inbounds, 40 ms),
    127 of 128 requests over HTTP/1.1, 118 over HTTP/2 and 107 over HTTP/3 were
    answered as by nginx, the order of the headers over HTTP/1.1 and HTTP/2
    included, as on the bench (127, 118, 106), and the tunnels of both clients
    worked over MASQUE and Hysteria. No
    network with a censor was tested.
  - The congestion control of the inbound (BBR unless `quicParams` names `reno`
    or `force-brutal`) is given to a connection when its first tunnel opens, as
    Hysteria does after the authentication
    (`TestCongestionControlIsForTunnels`). Until then it has the one of quic-go,
    as Caddy. With BBR for everyone a visitor had in the median 2.8 MB of a page
    of 4 MB after 0.8 s, against 0.9 from nginx and 1.1 from Caddy, on 20
    emulated paths; without it 1.0 MB from a site in Caddy and 2.4 from one in
    nginx, with a spread as wide as that of Caddy. On a path without loss there
    is no such difference between BBR, quic-go's own and Caddy, and nginx is
    several times slower than all of them.
  - BBR and Brutal learn the size of the packets from those that arrive, for
    MASQUE, Hysteria and XHTTP. quic-go tells it only while path MTU discovery
    goes on, and a control given after that kept 1280 bytes for packets of 1439:
    Brutal then sent one packet at a time on a path with a very short round trip,
    64 datagrams of 1280 bytes in 1.6 s instead of 0.04 to 0.08 s (2 MB/s
    configured, loopback on linux/amd64, five runs of each in turn, 2026-12-28; on
    a longer path the window is larger than a packet anyway). The code of the
    original Hysteria does the same after a late authentication (read, not run)
    (`TestSenderLearnsThePacketSize`).
  - Over HTTP/2 the site's trailers follow the body, as over HTTP/1.1 and
    HTTP/3 (nginx drops them unless `proxy_pass_trailers` is on, Caddy passes
    them), an answer without a body (HEAD, 204, 304) ends with its headers, as
    nginx's and Go's do, where an empty DATA frame followed before, and what the
    site sent before it broke off reaches the visitor, as with nginx.
    A header or trailer of the site with a space in its name, which Go's client
    accepts, is left out: over HTTP/2 and HTTP/3 it would cost the visitor the
    answer. Covered by `masquerade_trailer_test.go` and `masquerade_wire_test.go`.
  - Trailers of a visitor's request do not reach a site that is asked for each
    request: Go's `ReverseProxy` leaves them out.
  - A request for `*`, such as `OPTIONS *`, reaches the site as it is, and nginx
    answers it with its 400 page. Before, the site was asked for `/%2A`. Over
    HTTP/1.1 Go's server does not answer it itself with an empty 200, as it
    does in Caddy. A site in Go answers `OPTIONS *` with that empty 200 before it
    gets there; over HTTP/3, where Caddy has its own answer, the site is then
    asked for `/%2A` (`TestMasqueradeProxyOptionsAsteriskOfAGoSite`). Over HTTP/3 quic-go refuses `*` with a method other than
    OPTIONS as malformed; behind nginx the visitor gets its 400 page all the same
    (`TestMasqueradeLeavesTheAsteriskToTheSite`).
  - Preliminary answers of the site (103, over HTTP/2 and HTTP/3 also 100) are
    not passed on, as by nginx, where `early_hints` can turn on a 103. Caddy
    passes them. Go's HTTP/2 client would write them
    to the visitor from the loop that reads the site's connection, so that one
    visitor who does not take his holds up all others. When the site hangs up on
    a request without a body, Go's client may send it again: a GET, but no POST
    that has gone out. An HTTP/3 visitor always got a 502, since HTTP/3 does not
    say beforehand that there is no body. Both hold for the masquerade of Hysteria too.
  - The site is asked for what the visitor asked for, here and behind Hysteria
    (`masquerade_site_test.go` in `transport/internet/hysteria`). Go's client
    asked for gzip on its own and unpacked the answer: from a site that
    compresses, whoever did not ask for it got a page without its length and
    `Accept-Ranges` and with another `ETag`. `ReverseProxy` sorted a query and
    left out parameters with `;` or a wrong `%`, which a redirect shows. Both are
    so in upstream and in Hysteria 2.14. A type is no longer guessed for an
    answer without one.
  - A GET, HEAD, OPTIONS, MKCOL, MOVE or COPY over HTTP/2 or HTTP/3 that does not say
    how long its body is goes to
    the site without one, as soon as its header is there. Go would wait 200 ms
    for a body, and Caddy behind it answered only when the visitor had ended the
    stream; both answer at once themselves. A POST without its body still waits
    for a site in Go. A site that reads such bodies does not get them. nginx 1.31.11
    itself (2026-12-28) answers for a file at once as well, but gives an application
    the body, and refuses MKCOL, MOVE and COPY of `dav_methods` with 415. Whether a body
    follows shows only when it comes, and to wait for it, however shortly, would tell
    this server from nginx for every site. A body in chunks over HTTP/1.1 is passed on
    (`TestMasqueradeProxyKeepsChunkedBodies`).
  - An upload that breaks off or is malformed after its header resets the stream;
    it was answered with an empty 502, which the site never gives. nginx and Caddy
    often answer it with a page. Over HTTP/1.1 a body whose chunks are malformed gets
    an empty 400 and the end of the connection, where nginx has a page with its 400
    (`TestMasqueradeProxyRefusesMalformedChunks`).
  - A site that hangs up without an answer (`return 444` of nginx, `abort` of
    Caddy) resets the stream, or ends the connection over HTTP/1.1, for the
    visitor as well (`TestMasqueradeProxyHangsUpAsTheSite`). He got an empty 502,
    as from upstream and Hysteria 2.14. A site that is not there still makes one.
  - A visitor who names no host (over HTTP/2, or with an empty `Host`) is taken to
    mean the name of his TLS handshake. Go named the host of the `url`, and a
    redirect of the site told him that.
  - On 2026-12-28 some 55 requests over HTTP/1.1 whose visitor ends TLS but not TCP
    got the answers and ends of nginx 1.31.11 and of Caddy v2.11.9, but for these:
    before nginx with `xForwarded`, a request with a length and chunks has its
    400 at once and the end of the connection after 5 s. Before Caddy the end comes
    at once where Caddy waits for 0.5 s (a body it leaves unread, a line that is
    too long), the preface of HTTP/2 gets a 400 in place of a 404, and garbage of
    less than 24 bytes nothing if the site has no TLS, in place of a 400. nginx
    mostly ends TCP alone, where Go ends TLS first.
  - An `https` site is asked over HTTP/1.1, whose header has an order that Go tells
    (`TestMasqueradeOfASiteOverTLS`). Over HTTP/2 is asked only one that
    refuses it or, as one in Go does, names no protocol for it (`masquerade_dial.go`) (`TestMasqueradeOfAnHTTP2Site`), and for a line of 8 to 15 KB, which nginx
    takes over HTTP/2 only (`TestMasqueradeProxyAsksASiteOverTLSWithHTTP1`): there all visitors share a connection, which nginx
    ends for a header above its limits (16 KB for a field, 32 KB in all), so that one
    visitor could break off the answers of the others, and the order of an nginx site
    is guessed from what it sends first.
    That a site speaks HTTP/2 only, or names no protocol, is remembered for a
    minute, so for as long after a change of the site its HTTP/1.1 visitors can
    get Go's own answers, or none (`TestHTTP1DialerForgetsTheProtocolOfTheSite`).
  - The path reaches the site as the visitor wrote it: Go made `%7C` of a `|`,
    which a redirect shows. Behind an `HTTP_PROXY` it still does.
  - What Go refuses in a request over HTTP/1.1 and web servers over HTTP/3 do not is
    not asked of the site, or the visitor would get an error of Go: a `Trailer` that
    names `Content-Length` (an empty 502), an `Expect` other than `100-continue` (a
    417 of a site in Go), a space in the path, which goes as `%20`
    (`TestMasqueradeProxyAsksNothingGoRefuses`).
  - A site over `https` sends up to 128 KiB over HTTP/2, and 256 KiB over HTTP/1.1,
    ahead of a visitor, not the 4 MiB of Go or Linux, which one visitor with a thousand streams that he hardly reads
    could make gigabytes. The `file` type needs a `dir`: without one it showed the
    directory that Xray was started in.
  - Over HTTP/2 and HTTP/3 the masquerade answers in the way of the site, here and
    behind Hysteria (`masquerade_order.go`, `masquerade_refusal.go` and
    `masquerade_http3.go` in `transport/internet/hysteria`):
    - The header keeps the order in which the site sent it. Go sorted it by name,
      and over HTTP/3 it came at random, as no nginx sends it. A site known as
      Caddy, or whose header Go has written, gets the order of Go, which is
      Caddy's own. The `Vary` that nginx writes for `gzip_vary` is in lower case
      over HTTP/3, as nginx takes it from the table of QPACK.
    - A malformed request gets the 400 page of an nginx site, which is asked for it
      with `GET *`. A GET or HEAD with the headers of HTTP/1.1 connections gets its
      page without them if the site says it is nginx before 1.31.0, as those serve it
      (a request with a body over HTTP/3 still gets the 400). Behind Caddy, and all others, the stream is reset.
      The answer to a malformed HEAD over HTTP/2 carries the page if the request has
      a field that the framer of golang.org/x/net refuses, such as a name in upper
      case: it does not tell the method then, and nginx sends the header only.
    - A site that hangs up resets the stream with the code of nginx's
      `return 444`, or of Caddy's `abort`. nginx's own 408 and 499 say another.
    - After nginx's 405 for an upload over HTTP/2 the stream is reset with NO_ERROR,
      as nginx does it. It does so too after other answers it gives before it has
      read the upload (`limit_except`, `deny`), which is not done here: whether
      the site has read it is not known.
    - Behind Caddy over HTTP/3 an answer without a body names the length 0, and
      `Alt-Svc` is left out.
    - What a slow site has sent is passed on after 10 ms at most.
  - What still tells the masquerade from the site: broken HTTP/2 and HTTP/3 frames;
    no end of a connection after nginx's 1000 requests, nor after each answer with
    `keepalive_timeout 0`; an answer with `add_trailer` without its Content-Length
    from a plain port, as HTTP/1.1 chunks it; and behind Hysteria its QUIC transport
    parameters. An inbound also takes every
    server name unless `rejectUnknownSni` is set, where nginx may refuse them
    (`ssl_reject_handshake`).
  - Compared on 2026-12-28 on loopback, each request once to the site itself and once
    through both masquerades: nginx 1.31.11 with 28 settings (compression, error
    pages, security headers, redirects, `auth_basic`, `return 444`, `sub_filter`,
    proxied applications and others), nginx 1.30.9, 1.28.3 and 1.26.3 with one, and
    Caddy v2.11.9 with some 40 Caddyfiles, over plain, Unix and `https` urls. Tunnels of
    Mihomo and PrizrakCore ran beside 124 kinds of malformed HTTP/3 requests.
  - The HTTP/2 server drops the headers of HTTP/1.1 connections (`Connection`,
    `Upgrade`, `Transfer-Encoding` and the like) and answers, as nginx did before
    1.31.0. Behind a later nginx, or one that hides its version, they get its 400
    page. It resets a request whose
    body does not match its Content-Length or whose headers exceed the
    announced limit; upstream answers those.
  - A visitor over HTTP/1.1 who stops for 60 s in the middle of an upload, or
    takes no data for 60 s, is disconnected, as by nginx. An upload that the
    site leaves unread has 60 s in all, after which the connection closes. Where
    the connection is handed to the site this is up to the site, but if it
    neither takes more of an upload nor says anything for 5 minutes, both
    connections are broken off: nobody reads from the visitor then, who may be
    gone (`TestMasqueradeHTTP1StuckUploadEnds`). That is looked at every 5 s, so it
    can take 10 s more. A site that is only slow gets all of it
    (`TestMasqueradeHTTP1SlowUploadGoesOn`,
    `TestMasqueradeHTTP1SlowUploadCountsTheLastWrite`). What it reads shows only when the
    buffers of TCP have room again: on Linux one that read 1000 bytes a second was
    kept, and one that read 200 was not.
  - With a masquerade an idle visitor is left as a web server leaves one. The
    TLS handshake and the first request have 60 s each (over HTTP/3 the first
    request 75 s; quic-go gives the handshake 10 s at most), and after an answer
    the connection closes in 75 s, as with nginx without a
    `keepalive_timeout` (the nginx.conf of its own packages has 65 s, which
    HTTP/1.1 connections handed to it keep). If the site's last `Server`
    header (or the one configured for a `string`) or its `Via` says Caddy, its
    times apply (an answer with neither changes nothing; Caddy with
    `header -Server` is known over TLS only, by its `Alt-Svc`):
    10 s for the HTTP/2 preface, then 5 minutes, also after an answer and over
    HTTP/3. Until the site has answered once after a start, it is taken for
    nginx; connections that are open then change over within 10 s, those over
    HTTP/1.1 with their next answer. HTTP/2
    connections end with a GOAWAY (a missing or wrong preface: only as nginx;
    Caddy also sends its WINDOW_UPDATE only after the preface), HTTP/3 with the
    reason that either gives. HTTP/3 visitors who also send no PINGs meet the
    QUIC idle timeout first, 30 s by default, and are dropped without a word: so
    are Caddy's, and nginx's after 75 s. HTTP/2 SETTINGS go out before the
    client speaks and connection errors are named in a GOAWAY. PINGs are for
    users only: without a masquerade the HTTP/2 server still sends everyone a
    PING in silence and keeps whoever answers for ever, which neither nginx nor
    Caddy does. A connection that has carried a tunnel is kept alive as before.
    Covered by `masquerade_idle_test.go` and `masquerade_http3_test.go`.
  - A visitor who sends nothing of an upload for 60 s, or takes nothing of an
    answer for 60 s, loses the stream over HTTP/2 and HTTP/3 and the connection
    over HTTP/1.1; one who is only slow does not, unless the headers of an
    HTTP/3 answer, with a body under 4096 bytes, take that long, or one TLS
    record under a TCP mask of `finalmask`, which cannot say how much was taken.
    HTTP/3 answers that fit into what quic-go buffers, and trailers that do not
    fit, end without a reset. Over HTTP/2 the reset says PROTOCOL_ERROR and over
    HTTP/3 H3_GENERAL_PROTOCOL_ERROR, as with nginx, except for an HTTP/3 answer
    already begun, which ends with H3_INTERNAL_ERROR. Caddy v2.11.9 has the same
    60 s but answers a stopped HTTP/3 upload with 504. Whoever takes nothing
    from the TCP connection for 60 to 65 s loses it. A tunnel has no such limits.
  - Covered by `transport/internet/masque/masquerade_test.go`,
    `http2_server_test.go` there, `TestMasqueServerMasquerade` in
    `testing/scenarios/masque_test.go` and `TestMasqueMasqueradeConfig` in
    `infra/conf/masque_test.go`.
- The Hysteria proxy keeps the fork's UDP path (`proxy/hysteria/client.go`
  and `protocol.go`, #85, Hysteria 2.14) instead of upstream 9576662b
  (XTLS/Xray-core#7487), which ports the same Hysteria 2.14.0 forwarding
  optimizations. Upstream's caches the last address in the reader and the
  writer and reuses one 1500-byte read buffer per reader. The fork's reader
  caches the last address (`lastAddress`), its writer reuses one buffer and
  the header it encoded, and its addresses live in pooled slabs (below).
  Both split a datagram that QUIC refuses as too large
  (`quic.DatagramTooLargeError`, wrapped or not) into at most 255
  fragments. Upstream's tests run on the fork's code:
  `TestUDPReaderFragments`, `TestUDPReaderDestinations`,
  `TestUDPWriterAddress` and `TestUDPWriterFragmentation`
  (`proxy/hysteria/client_test.go`, the reader's defragger held by value),
  `TestParseUDPMessage` and `TestParseUDPMessageInvalid`
  (`protocol_test.go`; `ParseUDPMessage` takes no last address, so the
  cached-address cases of upstream's first test are not run) and
  `TestFragUDPMessageFragCountBoundary` (moved to `frag_count_test.go`).
  A sync that touches these files keeps the fork's and reruns those tests.
- dokodemo-door's TPROXY reply writer (`PacketWriter`) guards its map of
  per-source sockets with a mutex that no socket write holds: the SMUX
  client ends the link when one copy is done while the other may still
  write a reply, so `Close` ranged over the map as a failed write changed
  it, and closed that socket twice. Each socket is closed once, and a write
  after `Close` ends with `io.ErrClosedPipe`; upstream has the same race
  (`TestPacketWriterClosesWhileAReplyIsWritten`,
  `proxy/dokodemo/packet_writer_close_test.go`).
- Packet buffers keep a UDP packet's address in their own pooled slab
  (`buf.SetManagedUDPIPv4`, `SetManagedUDPIPv6`, `SetManagedUDPDomain`; since
  `5e7bb42e`). Only the Hysteria UDP reader stores them, which saves an
  allocation per packet. Upstream has no such types. A slab address is a
  pointer into memory the next packet reuses, so code handling `b.UDP` must:
  - compare addresses with `net.AddressEqual`, not `==`
    (`buf.EndpointOverrideReader`/`Writer`);
  - key maps by value, such as `netip.AddrPort`, not by `net.Destination`
    (dokodemo's TPROXY `PacketWriter`);
  - copy an address that outlives the packet with `net.OwnedAddress`
    (the UDP dispatcher's `dest`, `app/routing/udp.go`).

  `ManagedUDPIPv4` and `ManagedUDPDomain` answer only while `b.UDP` still
  points at the slab. Keep this when syncing upstream code that touches
  `b.UDP`. Covered by:
  - `TestEndpointOverrideMatchesManagedAddresses` (`common/buf/override_test.go`);
  - `TestManagedUDPAccessorsFollowReplacedDestination` (`common/buf/writer_test.go`);
  - `TestPacketWriterReusesTargetSocketForSlabAddresses` (`proxy/dokodemo`);
  - `TestDispatcherSourceOutlivesPacketBuffer` (`app/routing`);
  - `TestUDPReaderPacketsFollowSniffedTargetOverride` and
    `TestUDPWriterSendsSniffedTargetOverride` (`proxy/hysteria`).
- The dispatcher gives an outbound link's reader a timeout
  (`buf.TimeoutWrapperReader`) only where sniffing or user uplink stats need
  one (`aa7aaf17`); upstream's `WrapLink` always does. Upstream code that
  asserts `buf.TimeoutReader` on `link.Reader` has to wrap the reader itself
  when the assertion fails, and read through the wrapper from then on, as the
  HTTP outbound does to wait at most 500 ms for a first payload that a
  server-first protocol never sends (XTLS/Xray-core#7193), and the VLESS
  outbound does so the request header waits up to 500 ms for the first
  payload with sniffing on or off; upstream sends the header alone when the
  reader has no timeout. The wrapper reports a timeout as
  `buf.ErrReadTimeout`, as a pipe does (upstream XTLS/Xray-core#7327; an
  empty read before v26.11.9), and Vision then follows the header with its
  padding-only block, as in upstream. A wrapper the
  outbound creates is abandoned when the request ends
  (`TimeoutWrapperReader.Abandon`, fork-only), so a read an early return left
  pending releases its buffers when it ends. The
  Shadowsocks 2022 outbound does not wrap: its zero timeout takes only data a
  pipe already holds, and a wrapper started with a zero timeout almost never
  has the first read done, as in upstream. Callers of `buf.CopyFirstTimeout`
  (Trojan, VMess, Shadowsocks, Mux.Cool) still skip their 100 ms wait on a
  plain reader. Covered by `TestHTTPOutboundServerFirst`
  (`testing/scenarios/http_test.go`) and
  `proxy/vless/outbound/first_payload_test.go`.
- The dispatcher stops sniffing a flow when a sniffer asks for more data
  (`protocol.ErrProtoNeedMoreData`) while the cache already holds bytes past
  the 32 KiB it shows a sniffer: further reads cannot change its answer.
  Upstream reads on for the whole 200 ms sniffing budget, and since each read
  drains the link, it caches everything the client uploads meanwhile, past
  the pipe's limit: from a crafted TLS ClientHello, about a gigabyte of
  cache per connection in-process, and hundreds of megabytes of peak memory
  on a loopback server with 16 such connections. The flow is routed as after
  a sniffing timeout, without waiting it out. Covered by
  `app/dispatcher/sniff_cache_bound_test.go`.
- The TLS sniffer reads a ClientHello that the client fragments across
  handshake records (RFC 8446, Section 5.1), as Xray's fragment mask does,
  up to `MaxClientHelloLength`; upstream reads the first record only and
  takes a fragmented hello for something else. Since upstream's 57134e75 the
  sniffer refuses a record longer than 16384 bytes or of another TLS version
  and asks for more data while the first record is incomplete, as upstream
  does; the fork applies the length bound to every record it reassembles
  (`TestSniffTLSRefusesAnOverlongContinuationRecord`); upstream also checks the message type and the handshake version in
  the first record, which the fork checks on the reassembled message, where
  the first record of a fragmented hello may hold less than its header.
  Covered by `TestSniffTLSClientHelloAcrossRecords`
  (`common/protocol/tls/sniff_records_test.go`) and
  `TestSniffStopsCachingOnceTheSnifferSeesNoMore`
  (`app/dispatcher/sniff_cache_bound_test.go`).
- The routing view of a TCP connection from an inbound worker is the fork's
  per-connection context (`session.ContextWithConnection`), not upstream's
  `routing/session.Context`. Both expose `GetOriginalTarget`, and the
  `process` rule and the script's process lookup read the original target
  through it; upstream's 43b357a1 asserts `routing/session.Context`, which
  gave the finder no destination here
  (`TestProcessLookupSeesTheOriginalTargetOfEveryRoutingView` and
  `TestProcessRuleSeesTheOriginalTargetOfEveryRoutingView`,
  `app/router/process_original_target_test.go`).
  The rule webhook reads the inbound name, user level and original and
  route targets from either view too: the connection view is also the
  connection's context, so the event takes them from its inbound and
  outbound, where upstream's assertion left them out
  (`TestWebhookEventCarriesSessionFieldsOnEveryRoutingView`,
  `app/router/webhook_routing_view_test.go`).
- The dispatcher routes through `Router.PickRouteTag`, the fork's
  allocation-free picker, not `PickRoute`. A routing `script` (upstream
  XTLS/Xray-core#6823) decides in both, and `NeedsSniffingAttributes` reports
  true while a script is loaded because a script can read HTTP attributes.
  Mirror any new hook upstream adds to `PickRoute` in `PickRouteTag`. Covered
  by `app/router/script_fastpath_test.go` and upstream's
  `TestRouterScriptDNSDispatcherReentry`.
  The scripts ship enabled, as upstream does, in upstream's sandbox of
  whitelisted functions (XTLS/Xray-core#7136, which also refuses inline
  scripts for now), with two known risks the maintainer accepted on
  2026-10-10 (PR #33 review findings R1-1, R1-3).
  `Pool` in `common/lua/pool.go` creates one state, about 177 KiB plus the
  script's data, per concurrent call with no bound; a plain bound would
  deadlock a routing script whose DNS lookup re-enters routing, and an
  acquisition error sends the connection to the default outbound. Scripts
  compile when the config loads but run only from `Start`. A JSON-built
  config registers the inbound manager after DNS and the router
  (XTLS/Xray-core#7284), so their `Start` activates the scripts before
  any inbound listener opens, and the TUN DNS takeover probe, which runs
  from the inbound's `Start`, sees them too. Anything that routes or resolves before
  `Start` sees only the JSON rules, and its DNS lookups go to the servers;
  upstream routes through the compiled script before its pool exists and panics there.
  Covered by `TestRouterRoutesByRulesBeforeScriptStarts` and
  `TestDNSQueriesServersBeforeScriptStarts`. Do not gate the scripts again
  without the maintainer.
- The XDNS client's `WriteTo` sends without the client mutex; upstream's
  synchronous upload (XTLS/Xray-core#7095) holds it, so `Close`, which needs
  that mutex to close the resolvers, waits forever behind a resolver write
  that blocks until close. Covered by `TestClientCloseReleasesStalledWrite`
  in `transport/internet/finalmask/xdns/hardening_test.go`.
- The XDNS TCP resolver keeps upstream's pool of `worker` connections
  (`14df0738`, 32 by default), each sending a query and reading its answer.
  Upstream's `Close` only signals the workers, so a worker stalled on a DNS
  server that stops reading or answering kept its connection and goroutine,
  and readers of the resolver waited forever. Here the resolver tracks each
  worker's live connection, `Close` closes them and returns once every
  worker has returned, and a redial publishes its address atomically.
  Covered by `TestTCPResolverCloseInterruptsStalledSend`,
  `TestTCPResolverRedialPublishesAddressSafely` and
  `TestTCPResolverFramesMessagesWithLength` in
  `transport/internet/finalmask/xdns/hardening_test.go`.
- The XDNS client, its resolvers (TCP, UDP and DoH) and `udphop` dial their
  sockets themselves, and close them when their outbound is removed or the
  instance
  closes, as `Close` does; a blocked read then returns. Upstream (b813aa5f)
  only ends their context, so the DoH resolver kept its reader and the socket
  of an idle h3 connection, and udphop its sockets, until the connection
  above closed them. Covered by `TestClientClosesWithItsOwner`
  (`transport/internet/finalmask/xdns/hardening_test.go`),
  `TestDOHResolverClosesWithItsOwner`
  (`transport/internet/finalmask/xdns/resolver_doh_test.go`) and
  `TestUDPHopConnClosesWithItsOwner`
  (`transport/internet/finalmask/udphop/conn_test.go`).
- The XDNS server reassembles upload fragments by client ID, fragment ID
  and the 3-byte nonce the client repeats in every fragment of one packet;
  upstream keys by client ID and fragment ID only. That one-byte ID repeats
  every 256 packets, so after a lost fragment a later packet completed the
  earlier entry and the server delivered a packet spliced from two. mKCP
  without a mask has no integrity check and passed the splice into the TCP
  stream (on loopback with 14 % receive-buffer drops, a 1 MiB echo through
  VLESS over mKCP over XDNS came back corrupted in 5 of 5 runs). Clients keep
  the nonce constant within a packet since fragmentation was added upstream
  (`fc8f8a45`), so the wire format is unchanged. Covered by
  `TestServerKeepsFragmentsOfDifferentPacketsApart` in
  `transport/internet/finalmask/xdns/hardening_test.go`.
- The XDNS DoH resolver over h3 closes the UDP socket and `quic.Transport`
  of a dial that fails or is canceled; upstream (XTLS/Xray-core#7140) closes
  them only once a dial succeeds. It refuses `"congestion": "brutal"`, which
  upstream's dial meets with a panic in a goroutine nothing recovers. Covered
  by `TestDOHResolverH3ClosesTheSocketOfAFailedDial` and
  `TestNewDOHResolverRejectsBrutalCongestion` in
  `transport/internet/finalmask/xdns/resolver_doh_test.go`. Its TLS config
  names the host of its URL unless `serverName` names another. Upstream left
  the name empty: over h1 and h2 a resolver without `serverName` verified its
  server only with a pinned leaf certificate or `verifyPeerCertByName`, and
  then sent no SNI; over h3, http3 put the name in the ClientHello but a
  pinned CA was checked against the empty one and refused. The ClientHello
  over h1 and h2 now carries the URL's host as SNI, as from Go's net/http,
  curl or a browser and as over h3 already: a passive observer sees the DoH
  host name where it saw a hello without SNI, active probing meets the same
  server. A URL with an IP address still sends no SNI. The TLS config is built
  once per resolver, after its QUIC settings are checked. Covered by
  `TestDOHResolverTLSNamesTheServerOfItsURL`,
  `TestDOHResolverH3PinnedCAWithoutServerName` and
  `TestDOHResolverBuildsItsTLSConfigOnce`.
- The XDNS DoH resolver follows no HTTP redirect, over h1, h2 or h3: a 3xx
  answer is a failed query. Upstream (XTLS/Xray-core#7140) keeps Go's default
  policy, which follows up to 10 redirects to any host and turns a 301, 302
  or 303 into a GET without the query, whose page was then read as the DNS
  answer. RFC 8484 allows a DoH server to redirect; refusing is this fork's
  policy, and a server that moved needs its new URL in the configuration.
  Only a party that holds the server's TLS identity, or a certificate from a
  CA the client trusts, can send the redirect. Refused, it can no longer make
  the client connect to a host or fetch a path it names: an observer sees
  only connections to the configured server, and the query fails with a
  logged error. Covered by `TestDOHResolverRefusesRedirects` in
  `transport/internet/finalmask/xdns/resolver_doh_test.go`.
- TLS dialers build their configs with `GetClientTLSConfig`, which is
  `GetTLSConfig` without the certificate refresh workers: upstream starts one
  per certificate read from files (`encipherment` or `issue`) each time it
  builds a config, and dialers build one per connection, so an outbound with
  such a certificate in `tlsSettings` gained a goroutine per dial that ran
  until the files could no longer be read. A client never selects one of
  those certificates, as `GetCertificate` is a server's callback, and the
  config, and with it the ClientHello, is otherwise the same. Listeners keep
  `GetTLSConfig` and refresh from the start. This covers the TCP, WebSocket,
  HTTPUpgrade, gRPC, mKCP, XHTTP, MASQUE, Hysteria and xdrive dialers, the
  realm client and the XDNS DoH resolver. Covered by
  `transport/internet/tls/client_config_test.go` (no workers, and the same
  first ClientHello byte for byte for every fingerprint and crypto/tls),
  `TestDialersStartNoCertificateRefreshWorkers` in
  `transport/internet/tls/refreshtest/dialers_test.go`,
  `TestServiceClientDialsStartNoCertificateRefreshWorkers` (xdrive),
  `TestNewClientStartsNoCertificateRefreshWorkers` (realm) and
  `TestDOHResolverBuildsItsTLSConfigOnce`.
- The TUN stack copies a TCP segment that was put together from IP fragments,
  or joined because its checksum is looked at, instead of keeping the buffers
  it was read into: upstream (XTLS/Xray-core#7179) kept the buffer of the last
  piece, so the connection read other bytes than were sent or waited for
  bytes it had acknowledged. Covered by
  `TestTCPSegmentPutTogetherWithSegments` in
  `proxy/tun/fragment_kept_test.go`.
- The server side of the `proxy-protocol` TCP mask (upstream's 7daa8e4b)
  reads the PROXY header with the fork's wrapper, the one behind sockopt
  `acceptProxyProtocol` (`internet.AcceptProxyProtocol`), where upstream
  returns a bare `proxyproto.Conn`. That type has no `CloseWrite`, so under
  another mask (`fragment`, `custom`, `xmc`, `sudoku`) REALITY's half-close
  of a failed probe sent no FIN, and no accepted peer, so the inbound
  counted the user online at the reverse proxy's address. The mask listener
  carries the header's source past the masks wrapped around it, and the
  inbound trusts that source when a mask reads the header as it does for
  sockopt `acceptProxyProtocol`. With two headers, by the sockopt and a mask
  or by two masks, the accepted peer is the source of the innermost header
  that has one, as `RemoteAddr` is. Covered by
  `TestProxyProtocolMaskKeepsProvenanceAndHalfClose`,
  `TestInnermostProxyHeaderNamesThePeer`
  (`transport/internet/proxy_protocol_mask_test.go`) and
  `TestPhysicalPeerFromConnTrustsTheProxyProtocolMask`
  (`app/proxyman/inbound/worker_presence_test.go`).
- Upstream's 7daa8e4b moved freedom's `proxyProtocol` to the
  `proxy-protocol` TCP mask and reserved `proxy_protocol` (field 6 of its
  `Config`). The JSON loader adds the mask and logs a warning, as upstream's
  does. A saved protobuf config or a HandlerService AddOutbound that sets the
  field to 1 or 2 is refused with an error that names the mask, where
  upstream ignores the field: the backend behind such an outbound would get
  no PROXY header and take the proxy's address for every client's
  (`proxy/freedom/legacy_proxy_protocol.go`,
  `TestNewRefusesTheRemovedProxyProtocol`,
  `TestFreedomProxyProtocolBecomesTheMask` in `infra/conf`). The mask covers
  TCP only; the old setting also put the header in front of UDP as a
  datagram of its own.
- An outbound that names its server in flat `settings` (VLESS, VMess,
  Trojan, Shadowsocks, SOCKS, HTTP, MASQUE, Hysteria) fails the config when
  `address` is missing or null. Since 5d3b40fc upstream builds such an
  outbound with `0.0.0.0`, which Linux dials as loopback, so a misspelled key
  passed `xray run -test` and only the connections failed. The address stays
  mandatory with a transport or mask that dials elsewhere (XDRIVE's `local`
  and `template` services, `realm`), as it was before 5d3b40fc. Covered by
  `TestOutboundNeedsAServerAddress` and
  `TestOutboundWithoutAServerNeedsNoAddress`
  (`infra/conf/server_address_test.go`).
- A connection that freedom or the `blackhole` protocol blocks is held for
  upstream's 30 to 90 s (or the rule's `delay`), so that a probe cannot tell
  a blocked target from a slow one by the time to the close. Here the hold,
  and the second that follows a `reply`, end with the connection's context:
  upstream's 7daa8e4b looks at the timer only, so removing the outbound left
  a connection whose reader ignores `Interrupt` open for the rest of the
  hold. Only a removed outbound or a connection that has ended cuts it
  short (`TestBlockedConnectionEndsWithItsContext`, `proxy/freedom`). A
  UDP/443 flow that VLESS refuses is drained until it was idle for 30 to
  89 s, as upstream's; when the flow ends earlier, the timer stops with it
  (`TestDropUDPLeavesAnEndedFlowAlone`,
  `TestDropUDPReleasesTheContextOfAnEndedFlow`, `proxy/drop_test.go`).
- The `filter` TCP mask above a PROXY header, whether sockopt
  `acceptProxyProtocol` or the `proxy-protocol` mask reads it, judges the
  source that the header names, so it has to wait for the header. Upstream's
  filter waits in the accept loop, where one connection that sends nothing
  holds up every other client of the port for 10 s; and after a malformed or
  missing header it judges the socket's address, the reverse proxy's, which an
  allowlist may hold. Here each connection waits for its own header, up to 1024
  at once (`transport/internet/finalmask/filter/proxied.go`; the next ones stay
  in the kernel's backlog), and one without a valid header is refused whatever
  the lists say. A valid header without a source (`UNKNOWN`, `LOCAL`) still
  stands for the socket's address. A filter below the header, or without one,
  is upstream's. A peer that reaches the port past the reverse proxy gets no
  byte: the connection closes after 10 s of silence, and at once after a
  malformed header or a refused source, as before for the first two. The gRPC
  server had the same stall without a filter: the fork carries each
  connection's peers in its address (`net.CarryPhysicalPeerInRemoteAddr`) and
  read the address in the accept loop. It now reads it when gRPC asks for it,
  in the connection's goroutine. The peers of an abstract Unix socket have no
  address, and an accept loop that looked for one asked the PROXY header again;
  `net.CapturePhysicalPeer` leaves a connection with a header alone now.
  Covered by
  `TestFilterAboveProxyHeaderServesPastASilentConnection`,
  `TestFilterAboveProxyHeaderJudgesTheHeader` and
  `TestFilterBelowProxyHeaderJudgesTheSocket`,
  `TestProxiedAbstractUnixSocketServesPastASilentConnection`
  (`transport/internet/proxy_protocol_filter_test.go`), the
  `TestProxiedListener*` tests
  (`transport/internet/finalmask/filter/proxied_test.go`) and
  `TestListenerServesPastASilentProxiedConnection`
  (`transport/internet/grpc/hub_test.go`).
- The XHTTP server captures each connection's physical peer in its HTTP
  server's `ConnContext` (`internet.ContextWithPhysicalPeer`), which presence
  counts instead of a trusted `X-Forwarded-For` address. With sockopt
  `receiveOriginalDestAddress` upstream (b813aa5f) sets a `ConnContext` of its
  own, to capture the original destination; replacing the fork's left every
  session on such a listener without a physical peer. The server composes
  both (`transport/internet/splithttp/hub.go`). Covered by
  `TestXHTTPKeepsThePhysicalPeerWithOriginalDestination`
  (`transport/internet/splithttp/hub_conn_context_test.go`).
- The XMC server mask passes REALITY's half-close on (`serverConn.CloseWrite`),
  which upstream's mask does not have. After login the mask's `Write` only
  queues proxy data for the next game tick (upstream's 919d0ae8), so the
  half-close first writes the queued data, under the tick stream's write
  lock, then shuts the write side; no tick, keep-alive or answer goes out
  after the FIN, and reading goes on; a failed write of the queued data is
  the half-close's error. A tick that failed to write the data it took is
  not reported, as upstream's mask reports none: REALITY, the only caller,
  discards the half-close's error. Forwarding the half-close alone sent the
  FIN before the last record REALITY had written
  (`TestServerConnKeepsCloseWrite`, `conn_closewrite_test.go`, and
  `TestCloseWriteSendsTheQueuedDataBeforeTheFIN` and
  `TestCloseWriteReportsAFailedDrain`, `closewrite_drain_test.go`, in
  `transport/internet/finalmask/xmc`).
- The XMC server mask with a Yggdrasil session server stops asking it about a
  player once the client's connection ends. Upstream (5225121a) asks again
  for 10 s, about 53 requests, for any peer that sent a login and left, which
  takes no account. The login reads ahead while it waits
  (`transport/internet/finalmask/xmc/read_ahead.go`) and takes what it read as
  its next packets; a peer that sends more than 16 KiB meanwhile is closed,
  since a client that follows the protocol sends nothing. A connected client
  sees no difference; one that only shuts its write side is closed at once, as
  vanilla's server closes it,
  instead of getting a Login Disconnect up to 10 s later. Covered by
  `TestSessionCheckEndsWithTheClient` and
  `TestSessionCheckKeepsWhatTheClientSends` (`login_wait_test.go`).
- Gecko (`transport/internet/finalmask/salamander/conn.go`) quarantines a
  message ID that received chunks of two messages: a repeated index must
  carry the same bytes and chunk lengths must match the split every sender
  uses, and an entry that receives a chunk that does not fit drops every
  chunk until its original deadline, or until the global cap
  (`geckoMaxReassembly`) evicts it as the oldest entry. Upstream keys
  reassembly by remote address and a one-byte, sequential message ID only,
  so after a lost chunk a later message completed the earlier one. Do not
  restart an entry from the conflicting chunk: arrival order does not tell
  which message is newer.
  The wire format has no message identity, so a mix that stays consistent
  until it completes is still delivered and only whole-datagram integrity
  above Gecko rejects it. Gecko therefore needs an `mkcp-legacy` mask
  without a header (FNV checksum or AES-128-GCM) listed before it, except
  under a QUIC transport (hysteria, xhttp, masque); upstream accepts it
  anywhere. `CheckDatagramIntegrity` in
  `transport/internet/finalmask_integrity.go` applies the rule to
  the stream (JSON config build and `ToMemoryStreamConfig`, which also
  serves protobuf configs and the HandlerService API). The UDP dialer, the
  UDP hub and WireGuard use the masks whatever the stream network is, with
  no QUIC above them, so they call `FinalMask.CheckRawUDP`, which grants no
  QUIC exemption. Plain salamander does not fragment and stays allowed
  everywhere. Covered by `gecko_reassembly_test.go` in that package, the
  gecko cells of `TestHysteriaProcessClientMatrix`
  (`common/singmux/hysteria_integration_test.go`),
  `TestGeckoRequiresDatagramIntegrity`
  (`infra/conf/transport_finalmask_gecko_test.go`),
  `TestToMemoryStreamConfigRequiresDatagramIntegrityForGecko`
  (`transport/internet/gecko_integrity_test.go`),
  `TestRawUDPRefusesGeckoWithoutIntegrity`
  (`transport/internet/raw_udp_gecko_test.go`) and
  `TestRawUDPInboundsRefuseGeckoUnderNominalQUIC`.
- `ToMemoryStreamConfig` (`transport/internet/config.go`) returns an error
  for a mask it cannot build (14484191): an unknown `tcpmasks` or
  `udpmasks` type ("invalid TCP mask"), or a mask in the list of the other
  network ("does not mask TCP" or "UDP"). Upstream builds each mask with
  `common.Must2` and asserts its kind, so such a mask from a protobuf
  config or the HandlerService API panics the process. Keep the error
  returns when a sync moves or rewrites the mask loop. Covered by
  `TestToMemoryStreamConfigRejectsInvalidMasks`
  (`transport/internet/config_masks_test.go`).
- WireGuard's kernel TUN wrapper (`proxy/wireguard/tun_linux.go`) closes
  once: wireguard-go closes the device itself when it shuts down after a
  failed bind, and the owner closes it again. Upstream's repeats its teardown
  and closes its netlink handle concurrently. The netstack TUN
  (`proxy/wireguard/netstack.go`), which upstream rebuilt on Xray's own
  TCP/IP stack in XTLS/Xray-core#7156, closes once in upstream too. Covered by
  `TestKernelTunCloseTearsDownOnce` and `TestNetTUNCloseIsIdempotent`.
- `outbound.Manager.RemoveHandler`, which HandlerService `RemoveOutbound`
  calls, closes the handler it removes, after unpublishing it and without the
  manager lock: a port of upstream XTLS/Xray-core#7112 at `29885292ca`, open
  when ported. Removal closes the handler's SMUX sessions. For VLESS reverse,
  the fork now uses upstream's `reverse.StartIntranet` in
  `proxy/vless/reverse/intranet.go`. The outbound's `Close` calls the
  cancellation it returns (`h.closeReverse`) and does not wait: a dial in
  progress and each carrier's worker end on the cancelled context after
  `Close` returns.
  Cancellation stops the dial loop, cancels pending dials and interrupts
  established connections through `context.AfterFunc` in
  `proxy/vless/outbound/outbound.go`. The old `TestReverseStartRejectsAfterClose`
  tested restarting a closed monitor. It was dropped because
  `StartIntranet` exposes no `Reverse.Start` method to call after cancellation.
  `TestReverseCloseCancelsDelayedStart` and
  `TestReverseStopsDialingAfterClose` check cancellation before the first
  dial and after dialing has begun, respectively. VLESS `testpre`
  pre-connects stop on `Close`, which may run more than once, and a request
  waiting for a pre-connection returns on `Close` or its own cancellation.
  That is the lifecycle part of upstream XTLS/Xray-core#7113, which upstream
  closed unmerged; its backoff and its 2 s fallback to a direct dial are not
  ported, so while the handler is open its pre-connects still redial an
  unreachable server without pause. Covered by `TestRemoveHandlerClosesHandler`
  and `TestRemoveHandlerClosesAfterUnpublishingWithoutTheLock`
  (`app/proxyman/outbound/handler_test.go`),
  `TestRemovedOutboundClosesTUNOnce` (`proxy/wireguard`), and the
  `TestRemovedReverse*`, `TestReverseCloseAborts*` and `TestTestpre*` tests in
  `proxy/vless/outbound`.
- HandlerService `RemoveUser` (`xray api rmu`) on a VLESS, Trojan or VMess
  inbound closes the removed user's live connections; upstream only deletes
  the user from the validator, so its plain, UDP, Mux.Cool, XUDP, SMUX and
  reverse connections kept running (XTLS/Xray-core#5844, open, proposes a
  tracker in every inbound and the dispatcher instead). `Process` tracks each
  connection it has authenticated for a user with an email
  (`proxy.UserConnections`, `proxy/user_connections.go`); `RemoveUser`
  deletes the user, cancels each tracked connection's context and closes the
  connection the worker passed to `Process`, the one the worker closes when
  `Process` returns. The closes run in their own goroutines and `RemoveUser`
  does not wait for them. `AddUser` and `RemoveUser` are serialized per
  inbound and `AddUser` stores a copy of the user, so a connection that
  authenticated before a removal and registers after it is refused, also when
  the same email is added again. A VLESS reverse of a removed user is not
  published after the removal, and `RemoveUser` keeps the reverse of a tag
  another user of the same inbound still uses (upstream closes it). An
  inbound holds one share of each reverse endpoint it published or joined
  (upstream's `Retain`/`Release`), gives it up in `RemoveUser` and `Close`,
  and the last share removes the endpoint (`RemoveHandlerIfCurrent`): an
  outbound of the tag that the inbound did not publish stays, as when the
  inbound manager closes an inbound it refused for a duplicate tag
  (`TestAddInboundHandlerRefusingADuplicateKeepsTheOutbounds` in `core`,
  `TestRemoveUserKeepsAReverseAnotherInboundShares` and
  `TestCloseKeepsAnOutboundTheInboundDidNotPublish`). The VLESS
  inbound holds the outbound manager as an interface (`outbound.Manager` of
  `app/outbound` and `RemoveHandlerIfCurrent`), where upstream's (b813aa5f)
  holds the concrete manager of `app/proxyman/outbound`, so that the reverse
  lifecycle tests can stand in for it. Users without an email cannot
  be removed and are not tracked. Upstream closes a removed user's
  connections too since 760df396, by a context on the user's
  account that `Process` derives its own from; the fork keeps its tracker for
  VLESS, Trojan and VMess, which also closes the connection itself, and does
  not wire upstream's context there (the VLESS validator is the fork's and
  sets none). Shadowsocks, Shadowsocks 2022, Hysteria, WireGuard and MASQUE
  take upstream's: their connections end with the context. Hysteria
  authenticates once per QUIC connection, so the fork also closes that
  connection when its user's context ends, with application error 0x107
  (H3_EXCESSIVE_LOAD), the code apernet/hysteria closes a kicked client
  with (`transport/internet/hysteria/hub.go`). The CONNECTION_CLOSE frame
  travels in encrypted 1-RTT packets: a passive observer sees no code, only
  the client that held the user's auth does. A stream or UDP session opened
  between the removal and that close is dispatched as upstream's are, under
  the user's context, which is already done. Upstream's left the connection
  open and served every new stream
  (`TestRemoveUserClosesTheUsersQUICConnection`,
  `proxy/hysteria/remove_user_quic_test.go`). A Shadowsocks UDP session
  checks its user's context at each packet and ends at the first one after
  the removal; upstream's session context ends with the user's since
  b813aa5f, but that cancel reaches the outbound asynchronously, so a
  packet after the removal can still be forwarded (in repeated runs of
  the test with the check removed), and the session keeps reading and
  decoding packets until its connection ends. The
  Shadowsocks validator accepts an email twice, as upstream's does, and
  `RemoveUser` removes and cancels every entry with it, where upstream's
  took the first only (`TestRemoveUserEndsTheUsersTraffic`,
  `proxy/shadowsocks/remove_user_traffic_test.go`). A Shadowsocks 2022
  inbound with several users checks the user of each UDP packet too and drops
  a removed user's; its connection may carry other users' sessions, which go
  on (`TestRemoveUserStopsTheUsersUDPPackets`). Hysteria and
  WireGuard replace a user whose auth or key is already in use instead of
  refusing it, as a panel sync re-adds its users; the replacement keeps the
  displaced entry's context, where upstream's gets one of its own, so the
  displaced entry's connections kept running after a later removal. Both
  also accept one email under several auths or keys, as upstream's do, and
  `RemoveUser` removes and cancels every one of them, where upstream's
  removed the first it found and left the others authenticating. An empty
  email is refused, as by every other inbound: users without an email share
  it, and the removal would take them all
  (`TestValidatorRefusesToRemoveAnEmptyEmail`,
  `TestRemoveUserRefusesAnEmptyEmail`). The
  fork's Hysteria validator also keeps an email index, which upstream's
  does not have (its `GetByEmail` ranges over the users): when one auth
  moves to another email, the index stays on an auth that keeps the old
  one, and replaces its entry in one store, so a concurrent lookup never
  misses it
  (`TestValidatorKeepsTheEmailOfARemainingAuth`,
  `TestValidatorRemovesEveryAuthOfAnEmail`,
  `TestRemoveUserRemovesEveryPeerOfAnEmail`).
  Covered by `TestValidatorReplacementSharesTheRemovalLifetime`
  (`proxy/hysteria/account/lifetime_test.go`),
  `TestAddUserUpdateSharesTheRemovalLifetime`
  (`proxy/wireguard/user_lifetime_test.go`), `proxy/user_connections_test.go`,
  `revoke_test.go` in `proxy/vless/inbound`, `proxy/trojan` and
  `proxy/vmess/inbound`, the `TestRemovedUser*` process tests in
  `common/singmux` and `TestCommanderRemoveUserClosesItsConnections`
  (`testing/scenarios`).
- HandlerService `RemoveInbound` (`xray api rmi`) and closing the instance
  end the inbound's live connections. The fork did so first, with a tracker
  of its own (`liveConnections`); upstream does it since b813aa5f through
  the worker's context, and the fork took that mechanism.
  `inboundWorker.handle` registers each connection's close
  (`context.AfterFunc`) before anything reads the connection, so one whose
  PROXY protocol header is still being read ends as well (the fork reads it
  in the worker); `Close` cancels the worker before it closes the listener,
  whose `Close` may wait for the handlers it started, and the closes run in
  their own goroutines. A connection a closed worker receives is closed
  without being served. The UDP listener closes its sessions on `Close`,
  opens none afterwards, and an ended session does not remove a newer
  session of the same source; the XHTTP listener over HTTP/1.1 and HTTP/2
  closes its HTTP server as well, so the connections a client reuses for its
  next sessions end with it. Upstream now does all of this too; keep the
  fork's tests when syncing this code. Not covered: REALITY authentication
  and the cover forwarding of a failed one, which the REALITY listener runs
  before a worker sees the connection, and inbounds without workers (TUN,
  WireGuard), which close through their own `Close`. Covered by
  `app/proxyman/inbound/close_connections_test.go`,
  `TestListenerCloseEndsServedConnections`
  (`transport/internet/splithttp`) and
  `TestRemovedInboundConnectionsProcess` (`common/singmux`).
- An instance that is closed or closing refuses a new handler
  (`AddInboundHandler`, `AddOutboundHandler`, HandlerService `AddInbound`
  and `AddOutbound`) with an error and registers neither the handler nor
  its counters. Upstream returns success and keeps a handler that never
  serves. The inbound and outbound managers refuse a handler too once the
  context it is added with has ended; the counters of such a handler, built
  just before the instance closed, stay in the statistics of the closed
  instance. Covered by
  `TestAddHandlerRefusedByAClosedInstance` and
  `TestManagersRefuseAHandlerAfterTheInstanceClosed`
  (`core/add_handler_closed_test.go`).
- A server connection with the `http` TCP header
  (`transport/internet/headers/http`) orders its first `Write` against
  `Close`, which removing a user now calls from another goroutine: the peer
  gets the configured response header or the error header, never both;
  upstream's unsynchronized `Conn` can send both. Covered by
  `TestServerCloseRacingFirstWriteSendsOneResponse`.
- The WebSocket client connection with early data
  (`delayDialConn` in `transport/internet/websocket/dialer.go`), which dials on
  its first write, may be read from one goroutine, written from another and
  closed from any, as a proxy does with every carrier; upstream's reads and
  writes its connection and closed flag unsynchronized. Concurrent writers or
  readers after the dial keep Gorilla's one-reader, one-writer limit. A dial
  that completes after `Close` closes the connection it dialed instead of
  publishing it, `Close` runs once, and a deadline set before the first write
  returns an error. Upstream rewrote this connection in 9e4260f6 and applies
  such a deadline once the dial completes; the fork keeps its own. The
  handshake and early-data bytes are upstream's. Covered by
  `TestEarlyDataConnConcurrentReadWriteClose`,
  `TestEarlyDataCloseDuringDialClosesTheDialedConnection` and
  `TestEarlyDataDeadlines` (`transport/internet/websocket/early_data_test.go`)
  and `TestReverseCloseOverWebSocketEarlyData` (`proxy/vless/outbound`).
- A WebSocket connection with `heartbeatPeriod` stops its heartbeat only
  after it has sent its close frame and closed the socket
  (`connection.Close` in `transport/internet/websocket/connection.go`).
  Upstream's b56ffef3 moved the ping to a `task.Periodic` and stops it
  first; the fork's `task.Periodic.Close` joins a callback in progress, and a
  ping that a peer which stopped reading holds in its write ends only when
  the socket closes, so `Close` waited until something else closed the
  socket, through shutdown and outbound removal too. Covered by
  `TestCloseDoesNotWaitForAHeldHeartbeat`
  (`transport/internet/websocket/close_heartbeat_test.go`).
- `xray run` bounds its shutdown: after SIGINT or SIGTERM it waits at most
  10 s (`closeTimeout` in `main/run.go`) for `Instance.Close`, then prints
  `Timed out while closing Xray.` and exits 1; a `Close` error prints
  `Failed to close:` and exits 1. This ports XTLS/Xray-core#6164 (head
  `09e5e23c24`), open upstream, where the CLI waits for `Close` without a
  bound and ignores its error. Unlike that head, the exit waits for the
  message at most 1 s (`exitMessageTimeout`), so a stdout nobody reads does
  not hold the process. A feature whose `Close` never returns otherwise
  kept the process relaying established connections and swallowing further
  SIGTERMs until SIGKILL, as `app/geodata` did while a download nothing
  canceled ran (since b813aa5f the download runs under the instance's
  context, which `Close` cancels). The fork also subscribes to the signals
  before `Start` (`23b5ebbb`); keep both when syncing `main/run.go`. Covered
  by
  `TestShutdownAfterSignalIsBounded` (`main/run_shutdown_test.go`),
  `TestShutdownSignalDuringStartup` and, on Linux,
  `TestShutdownAfterSignalIsBoundedWhileStdoutIsBlocked`
  (`main/run_shutdown_linux_test.go`),
  `TestShutdownSignalEndsAGeodataDownload` and
  `TestShutdownSignalClosesRelayingXray`
  (`testing/scenarios/shutdown_test.go`).
- Upstream replaced common/mux and app/reverse with the multiplex engine
  of `proxy/vless/multiplex` and the VLESS reverse of `proxy/vless/reverse`
  (e17392a9). The fork's Mux.Cool behavior is ported onto that engine; its
  old engine's tests are ported where the property survives and listed below
  where it does not. A worker that ends interrupts its link's reader and
  writer before `WaitClosed` returns (`carrier.shutdown`) and does not touch
  them afterwards, so when the end of the link was what ended the worker, a
  caller that waited may release what the link reads; upstream's `WaitClosed` returned on the context
  while the interrupt ran after it, and a VLESS inbound that returned its
  pooled body reader then had it interrupted after the release. `WaitClosed`
  does not wait for the worker's reader: after `Close`, a canceled context
  or the idle timeout it can still be in a read that the interrupt does not
  wake, and a join would then last as long as the connection, which closes
  only after the caller returns. The VLESS inbound leaves the reader to the
  worker for that reason. A NEW frame
  for a session ID in use neither dispatches nor replaces the session that
  has it, and its payload is skipped; upstream's closes the owner and opens
  the newcomer. A NEW whose dispatch fails ends only its own session,
  with an END that carries the error option (a clean one when the
  dispatch closed the session's writer before it failed, as an embedded
  SMUX service does); upstream's also cancels the connection and every
  other session on it. The reachable trigger is an embedded SMUX carrier's
  error, which the always-on dispatcher forwards (TCP only); a routing
  reject is not one, since `DispatchLink` returns nil once it has routed,
  and a NEW frame's target always has a network. The same branch ends an
  XUDP binding that `bindXUDP` does not admit with its own session instead
  of returning an error to the reader: a fresh flow whose dispatch failed
  and was removed before the binding was admitted (the test's trigger, a
  UDP dispatch error, has no production source today), and a rebind whose
  flow failed while it started when another flow holds the key by then:
  it is not retried, and it sends its END
  (`TestXUDPRebindReplacedDuringItsRestartSendsItsEND`). Covered by
  `TestRejectedChildEndsOnlyItsOwnSession`
  (`proxy/vless/multiplex/fork_rejected_child_test.go`) and
  `TestRejectedXUDPChildEndsOnlyItsOwnSession`
  (`fork_rejected_xudp_child_test.go`). A client
  worker cancels its connection, which starts ending its sessions, before
  it logs what ended its reader, so a slow log handler does not hold them
  open; a server worker logs first and then ends its sessions in
  `carrier.shutdown`, as upstream does. With a fork log output in
  `backpressure` `"block"` mode and its queue full (up to its block timeout,
  1 s by default) or in `"sync"` mode (one inline write), that report holds
  a failed server carrier's sessions open for as long; the server accepts
  that bounded delay to keep upstream's order. The client keeps its own
  order because its `Dispatch` waits for its sessions to end
  (`TestForkClientEndsItsSessionsBeforeItReportsWhatEndedItsReader`).
  `Close` does not wait for a response write stuck on a link it cannot
  interrupt. Covered by
  `TestForkWorkerIsClosedOnlyAfterItInterruptedItsLink`,
  `TestForkServerWorkerDoneMeansLinkIsFullyReleased`,
  `TestForkWorkerEndInterruptsItsWriter`,
  `TestForkServerDuplicateSessionDoesNotDispatchOrReplaceItsOwner`,
  `TestForkServerWorkerCloseDoesNotWaitForAStuckResponseWrite` and
  `TestForkClientSkipsKeepAlivePadding`
  (`proxy/vless/multiplex/fork_server_test.go`,
  `proxy/vless/multiplex/fork_link_interrupt_test.go`),
  `TestForkClientEndsItsSessionsBeforeItReportsWhatEndedItsReader` and
  `TestForkClientClosesASessionBeforeItReportsItsFailedUpload`
  (`proxy/vless/multiplex/fork_client_lifecycle_test.go`), and
  `TestRemoveUserEndsAMuxCarrierWithoutRacingItsReader`
  (`proxy/vless/inbound/reader_lifetime_test.go`).
- An XUDP flow belongs to its user's ID and its global ID: a session of
  another user, of the same or another inbound, that names the same global
  ID gets a flow of its own, and the same user's session rebinds the flow
  through any inbound. Without a user, a flow belongs to its connection.
  Upstream keys the flow table by the global ID alone, so any client that
  learns or guesses one takes the flow and its replies over; its fix for
  that (XTLS/Xray-core#7642, the fork's port) was closed. A rebind that
  names another target than the flow's is refused and leaves the flow and
  its binding alone, where upstream rebinds the flow and keeps sending to
  its first target. The refused session, and one that finds the flow's
  binding still starting, gets an END with the error option, as a session
  whose dispatch fails does; upstream drops the second kind in silence, and
  its client waits for a reply until its own timeout. Covered by
  `TestForkXUDPIsolatesTheFlowsOfDifferentUsers`,
  `TestForkXUDPRebindsTheFlowOfTheSameUserThroughAnotherInbound`,
  `TestForkXUDPIsolatesTheFlowsOfConnectionsWithoutAUser`,
  `TestForkXUDPRefusesARebindToAnotherTarget` and
  `TestXUDPRebindOfAStartingBindingIsRefusedWithAnEND`
  (`proxy/vless/multiplex/fork_xudp_test.go`).
- An XUDP flow's dispatch does not end with the connection that opened the
  flow, which its client can move to another connection: the worker detaches
  the flow's context from that connection as it dispatches the flow
  (`ServerWorker.dispatchFlow`), and the context ends with the dispatch. The
  end of a connection, a removed user's and a removed inbound's included,
  unbinds the flow, and a flow nobody binds again expires after a minute, as
  upstream's does. Upstream detaches the context in the outbound handler
  only, so a client that closed its connection early enough kept the flow
  from being sniffed and its domain from being resolved for an IP rule
  (`IPIfNonMatch`, `IPOnDemand`), which sent it past a block rule through
  the default outbound, and a VLESS reverse refused it. The handler's own
  detach stays as upstream has it. Covered by
  `TestXUDPFlowContextEndsWithItsDispatch`
  (`proxy/vless/multiplex/fork_xudp_test.go`),
  `TestXUDPFlowIsSniffedAfterItsConnectionClosed` and
  `TestXUDPFlowMeetsIPRulesAfterItsConnectionClosed`
  (`app/dispatcher/xudp_flow_lifetime_test.go`) and
  `TestPublicEndpointTakesAnXUDPFlowAfterItsConnectionClosed`
  (`proxy/vless/reverse/xudp_flow_lifetime_test.go`).
- A Mux.Cool session that its client has ended outlasts its connection on the
  server. Upstream (cb0b20ee) and the fork before ran a plain session on the
  connection's context, so a client that closed the connection right behind
  the session's END, as the Xray client does with `maxReuseTimes` 1, lost the
  part of the upload that the outbound had not written yet, often all of it.
  Now `ServerWorker.dispatchFlow` detaches a plain session's context, which
  ends with its dispatch, and decides at the end of the connection
  (`finishUpload`):
  - A session that got an END without the error option has its whole upload.
    It goes on for at most five minutes after the connection (`tailTimeout`,
    as a client's session that still gets its reply), which a target that
    does not read uses up. It accepts nothing more, its reply is refused, as
    on a live connection, and its user counts as online only until the END.
    `RemoveUser` ends it (`proxy.UserConnections.Tracker`), and so do its
    outbound's removal and the instance's end; `RemoveInbound` does not.
  - Every other session ends with the connection, as before: one still open,
    one whose END reports a failed upload, and one that the server ended
    first, since that one refused what its client sent afterwards. The
    outbound of one still open now reads an error behind the bytes that had
    come. It read EOF, upstream's too, and could close a cut upload to the
    next proxy as a whole one before the cancel reached it. Freedom closes
    its socket in both cases, so a TCP target sees a FIN then as well.
    The END and the end of the connection settle a session once, under its
    lock, and whichever comes first counts. Neither waits for the
    connection's `Close`, which can block.
  - The sessions of a connection get their own copy of its addresses, since
    the inbound takes the lent ones back into a pool at its end
    (`net.TCPConnectionAddresses`), and a session, or an XUDP flow, that goes
    on would be routed and logged with another client's.
  - A reverse connection's sessions keep upstream's behavior, and XUDP flows
    theirs (above).

  Still lost, with sing-box's server too: the rest of an upload whose target
  sends a reply after the END, which fails the outbound, also on a live
  connection; and an END not yet read when a write of another session's reply
  to the closed connection fails, which ends the connection.
  The client sees no difference: no frame changes, and the connection closes
  when it did. Covered by
  `TestForkServerDeliversAnEndedUploadAfterItsConnectionClosed`,
  `TestForkServerCutsASessionThatItsClientDidNotEndWell`,
  `TestForkServerEndsItsSessionsWithoutWaitingForItsConnection`,
  `TestForkServerSealsACutUploadWithAnError`,
  `TestForkServerEndAndClosedConnectionDecideOnce`,
  `TestForkServerEndsReverseSessionsWithTheirConnection`,
  `TestForkServerBoundsAnEndedUpload`,
  `TestForkServerTracksAnEndedUploadForItsUser` and
  `TestForkServerSessionsOwnTheAddressesOfTheirConnection`
  (`proxy/vless/multiplex/fork_ended_session_test.go`),
  `TestForkXUDPFlowOutlivesTheEndsOfItsSessions`
  (`proxy/vless/multiplex/fork_xudp_test.go`),
  `TestRemoveUserEndsAnUploadThatOutlastsItsConnection`
  (`proxy/vless/inbound` and `proxy/vmess/inbound`),
  `TestUserConnectionsTrackerFollowsWorkWithoutAConnection` (`proxy`) and
  `TestMuxCoolEndedUploadProcess` (`common/singmux`, integration).
- Structural presence (`testing/presence`) on the multiplex engine: the
  VLESS and VMess inbounds give the server worker the connection user's scope
  (`NewServerWorkerWithPresence`, `session.SnapshotPresenceOf`). A plain
  session counts its user online while it lasts and an XUDP flow while a
  session is bound to it, at the IP of that session's connection: a rebind
  hands the lease over without a gap as it installs its binding (a binding
  counts from its admission, like a plain session), and a flow kept for
  its client's return counts no one. A plain session counts from its
  admission, not from an accepted dispatch: `DispatchLink` returns only
  when the session's outbound ends, so no earlier acceptance exists to
  wait for.
  A session that the dispatcher rejects at once (an invalid destination, an
  embedded SMUX service error) counts its already authenticated user until
  its END, which follows at once; the old engine, whose dispatch returned
  on acceptance, activated after it (`TestLegacyMuxPresenceDoesNotActivateFailedDispatch`,
  dropped). Both are dispatched with external presence. Left to
  the dispatcher, a plain session's lease would last as long as the
  connection's context, one for each session the connection ever carried. A
  reverse data session counts the bridge's user at the IP of the connection
  that carries it; the control session counts no one. `XUDPManager` is the
  upstream flow table and owns no presence, so the source audit no longer
  bans the name. Covered by `TestForkXUDPPresenceFollowsTheBindingOfItsFlow`,
  `TestForkPlainSessionsCountTheirUserWhileTheyLast`,
  `TestForkUntrackedSessionsLeavePresenceToTheDispatcher`,
  `TestForkXUDPConcurrentRebindsLeaveOneBinding` and
  `TestXUDPThousandRebindsEndAtZero`
  (`proxy/vless/multiplex/fork_presence_test.go`),
  `TestVLESSMuxXUDPFlowTakesPresenceFromTheDispatcher`
  (`proxy/vless/inbound/mux_presence_test.go`),
  `TestVMessMuxXUDPFlowTakesPresenceFromTheDispatcher`
  (`proxy/vmess/inbound/mux_presence_test.go`),
  `TestRVSThousandSlotsEndAtZero` and `TestRVSSlotCountsTheIPOfItsCarrier`
  (`proxy/vless/reverse/presence_test.go`) and
  `TestRVSDataSlotIsVisibleThroughStatsService` (`app/stats/command`).
- A client worker (the reverse's public endpoint on the server, and the
  VLESS and VMess outbounds) ends its sessions when its connection ends and
  delivers first what the server had sent for them; the end of an upload
  ends its session, Mux.Cool having no half-close, and a failed upload marks
  its END as an error after the last batch is sent. Upstream's worker ends
  its sessions the moment a write to its connection fails or the
  connection's context ends, and drops the frames that came in one read with
  the one it is delivering and the replies still queued on the connection.
  Here (`carrier.drain` in `proxy/vless/multiplex/downlink.go`) a worker
  whose connection failed admits no session, refuses uploads and reads on,
  until the connection ends, for at most one second and 64 KB, and the pool
  keeps the connection's context until then. Once that context has ended, as
  at the outbound's idle timeout, nothing more can be read of a real
  connection, and what had been read is delivered. The frames are sorted by
  session; if the reader is held on a write to a session whose application
  does not read, another goroutine reads on from the middle of that frame.
  A session with something left gets it from a goroutine of its own, after
  the write that was under way if that was its own, and is closed after it;
  every other session is closed. So neither the connection nor another
  session waits for an application, which has five minutes, the default idle
  timeout, to read its rest; a bridge's user counts as online no longer than
  the connection lasts. Reading on also ends with the last session it is
  for. An upload that the failed connection refuses
  does not end its session, since the application ended nothing: it is read
  on and dropped while the session lasts, as left unread it would hold an
  application that sends before it reads and hide one that goes away. A session
  whose opening frame the connection refused has no reply to wait for and ends
  at once. So does one whose application leaves or ends its upload, and every
  session at `Close`, also one that already gets its rest, and when the pool's
  context ends, as with its outbound. A reverse's public endpoint closes its
  worker when the
  context of the bridge's connection ends: when the bridge's user or inbound is
  removed, and with XHTTP or gRPC also when the request that carries the
  connection ends. It also leaves a reply that it has written to its
  application, where upstream's interrupts the application's writer once the
  bridge's connection has ended, which empties a pipe the application has
  not read yet. The old engine read the connection through a pipe and so did
  one thing more: it noticed that a connection had died while the reader was
  held on a session's write. This engine reads the connection itself, as
  upstream's does, and in that state notices it by a write or at the
  outbound's idle timeout, which then ends the siblings.
  Covered by `TestForkPoolEndsSessionsWhenCarrierFails`,
  `TestForkPoolDeliversWhatItsCarrierWroteBeforeEnding`
  (`proxy/vless/multiplex/fork_carrier_failure_test.go`),
  `TestForkClientKeepsQueuedReplyWhenUploadIsRefusedAfterCarrierFails`,
  `TestForkClientKeepsQueuedReplyWhenFirstUploadIsCutShort`,
  `TestForkClientDealsWithARefusedLastBatch`,
  `TestForkClientStopsReadingARefusedInputOnceItsSessionEnded`,
  `TestForkClientEndsAnAbandonedSessionWhileItsReplyWaits`,
  `TestForkClientHandsOutRepliesPastASessionThatDoesNotRead`,
  `TestForkClientDeliversTheRestOfAFrameItWasWriting`,
  `TestForkClientSortsWhatItsFailedCarrierLeft`,
  `TestForkClientKeepsDatagramsApartBehindASessionThatDoesNotRead`,
  `TestForkClientDropsWhatFollowsAWriteThatFailed`,
  `TestForkClientBoundsWhatItDoesForAFailedCarrier`,
  `TestForkClientCloseEndsItsSessionsWhileItDrains`,
  `TestForkClientCloseEndsASessionThatStillGetsItsReply`,
  `TestForkClientReadsNothingInPlaceOfAHeldReaderAfterClose`,
  `TestForkClientEndsASessionWhoseOpeningFrameIsRefused`,
  `TestForkPoolEndsItsSessionsWithItsContext`,
  `TestForkClientDrainsOnPastTheEndOfASessionThatHadEnded`,
  `TestForkClientReportsAFrameThatItsClosedConnectionDrops`
  (`proxy/vless/multiplex/fork_failed_carrier_test.go`),
  `TestReplyOutlivesTheConnectionOfItsBridge`,
  `TestBridgeConnectionEndsAtOnceWithItsContext`,
  `TestRemovedBridgeUserEndsASessionThatStillGetsItsReply`,
  `TestBridgeUserIsOfflineOnceTheConnectionEnded`
  (`proxy/vless/reverse/bridge_end_test.go`),
  `TestForkClientDropsARefusedUploadBeforeItReportsIt`,
  `TestForkClientKeepsTheDownlinkInOrderWhileItsCarrierLives`,
  `TestForkClientEndsSiblingsOfASessionThatDoesNotRead`,
  `TestForkClientClosesASessionWhoseOutputFailsAndGoesOn`,
  `TestForkClientEndsASessionWithItsUpload`,
  `TestForkClientSendsTheLastBatchAndMarksAFailedUpload` and
  `TestForkClientEndsItsSessionsPastAFullUplink`
  (`proxy/vless/multiplex/fork_client_lifecycle_test.go`). The first,
  timed read keeps that guarantee at the end of input: `buf.CopyFirstTimeout`,
  which the Mux.Cool, Trojan, Shadowsocks and VMess clients use instead of
  upstream's `buf.CopyOnceTimeout`, writes a batch that a read returns with
  EOF, and releases a batch of empty buffers, where upstream's drops either
  unreleased; a batch read with another error is released unwritten (see
  below). `buf.Copy` releases an empty batch read with an error too
  (`TestCopyReleasesAnEmptyBatchReadWithAnError`). An empty batch read
  without an error is released as well, where upstream's writes it: for the
  VMess and Shadowsocks chunk writers that is the chunk that ends the
  request, so the server dropped the rest of the upload. The client sends its
  header alone then, as after the 100 ms without data, and goes on
  (`TestClientSendsWhatFollowsAnEmptyFirstRead` in `proxy/trojan`,
  `proxy/shadowsocks` and `proxy/vmess/outbound`). A first read that ends
  with EOF ends the request normally, its last batch sent: in the Mux.Cool
  client (a clean END, after a NEW frame alone if the input was empty:
  `TestForkClientOpensTheSessionAfterAnEmptyFirstRead`) and in the Trojan,
  Shadowsocks and VMess clients,
  which flush their header and that batch, where upstream's return the EOF
  as an error before flushing; the copy that follows meets the end again,
  as upstream's does. `buf.CopyFirstTimeout`, which these clients use,
  returns nil at the end of input and a write error as it is, so a first
  write that fails, also with an error wrapping EOF, still fails the
  request
  (`TestClientEndsWithAFirstPayloadReadWithEOF` in `proxy/trojan`,
  `proxy/shadowsocks` and `proxy/vmess/outbound`). A first read that fails
  with another error writes nothing, as in upstream and sing-box
  (`../sing-box/route/conn.go`, `kickWriteHandshake`), when the link's
  reader takes a timeout, as the dispatcher gives one where it sniffs or
  counts user stats; behind a plain reader these clients, as upstream's,
  send the header and then what the copy reads before its error:
  `buf.CopyFirstTimeout` releases the batch read with it and returns the
  error as a read error (`buf.IsReadError`), the Trojan, Shadowsocks and
  VMess clients return it
  after `BufferedWriter.Discard` gives their buffered header back to the
  pool, where upstream's leave that buffer to the garbage collector, and
  Mux.Cool sends only the failed END, as upstream's does; a buffered
  writer also releases an empty buffer when it flushes
  (`TestCopyFirstTimeoutWritesNothingOnAReadError`,
  `TestBufferedWriterDiscardsWhatItHolds`,
  `TestBufferedWriterReleasesAnEmptyBufferOnFlush`,
  `TestClientWritesNothingWhenTheFirstReadFails` in the three client
  packages, `TestForkClientSendsNothingOfAFailedFirstRead` in
  `proxy/vless/multiplex`). Wire shape, for a censor that watches record
  sizes, timing and the connection's lifecycle after the handshake
  (passive classification; an active probe does not reach these client
  paths): a request whose input ends empty within the first 100 ms, the
  common case of a pipe closed without data, sends its header alone right
  after the handshake, then half-closes (Trojan and Shadowsocks
  `CloseWrite`, VMess its termination chunk) and waits for the reply,
  where upstream's sent nothing and dropped the reply of a server-first
  flow; a batch that came with the EOF shares the header's write. sing-box
  writes the header alone and half-closes on the same source EOF
  (`../sing-box/route/conn.go`, `kickWriteHandshake`), Mihomo writes the
  Trojan header at dial (`../mihomo/adapter/outbound/trojan.go`), and
  upstream Xray sends the header alone once the 100 ms pass without data,
  so common clients already send this shape; no classifier was run against
  it. A request whose first read fails otherwise, as when the inbound's
  client resets, sends no application data: the connection carries the
  handshake and then the close, as with upstream and sing-box, and the
  server dials no target for it
  (`TestClientSendsTheHeaderAloneWhenTheInputEndsEmpty` and
  `TestClientWritesNothingWhenTheFirstReadFails/interrupt` in the three
  client packages, both on a real pipe). The direct VLESS client reads its
  first payload itself and ends the same way: a batch read with EOF goes
  with the header (`TestDirectRequestEndsWithAFirstPayloadReadWithEOF` in
  `proxy/vless/outbound`), and a read that fails otherwise writes nothing
  and releases its data, behind either reader, since the client wraps a
  plain one in a timeout wrapper (`TestFirstReadErrorWritesNothing`); its
  buffered header goes back to the pool, as in the Trojan, Shadowsocks and
  VMess clients (`TestBufferedWriterDiscardsWhatItHolds` in `common/buf`).
  The Shadowsocks 2022 and HTTP clients also read their first payload
  themselves and end the same way at EOF, but a failed first read still
  sends, as upstream's do, the Shadowsocks 2022 request header without
  the data that came with the error
  (`TestClientFirstReadEndsTheRequest/reset`) or the HTTP CONNECT
  request with that data, before the error ends the request. The
  Shadowsocks 2022 client also releases an empty remainder
  (`TestClientFirstReadEndsTheRequest`) and puts a first buffer in the
  request header as early data only up to what the header's 16-bit length
  leaves after the address and padding length, about 65 KB, sending the
  rest as body data, where upstream's put it all in the header and the
  length wrapped past 65535 bytes, so the server refused the request;
  sing-shadowsocks splits a long first buffer the same way, at a bound a
  few dozen bytes lower. A first buffer that fits still goes whole in the
  header, so the first flight keeps upstream's size
  (`TestClientSendsALongFirstPayload`). The HTTP client sends a batch its
  first read returns with EOF with the request header and then reads EOF
  again, as upstream's (`TestClientEndsWithAFirstPayloadReadWithEOF` in
  `proxy/http`), and abandons its timeout wrapper when Process returns,
  not before its copy starts: the read the timeout left pending goes to the
  copy, a request that fails before its copy releases that read, and a copy
  still waiting on it when Process returns ends then
  (`TestClientSettlesItsFirstRead`,
  `TestClientHandsTheTimeoutWrapperToItsCopy`,
  `TestClientProcessReturnEndsTheCopyOfAPendingRead`). The dispatcher's
  sniffing keeps a batch it
  reads with EOF for the outbound instead of dropping it, then the error
  that ended the input, which a read returns once the cached bytes are read
  instead of reading past it (not with them: the DNS proxy's reader and the
  UDP endpoint override drop a batch that comes with an error), and
  releases an empty batch
  (`TestSniffCacheKeepsABatchReadWithEOF`,
  `app/dispatcher/sniff_terminal_batch_test.go`;
  `TestSniffCacheKeepsTheErrorThatEndedTheInput` and
  `TestSniffCacheReleasesAnEmptyBatch`,
  `app/dispatcher/sniff_terminal_state_test.go`;
  `TestSniffCacheHandsOverADatagramBeforeTheEnd`,
  `app/dispatcher/sniff_terminal_udp_test.go`) (also
  `TestCopyFirstTimeoutOutcomes`, `common/buf/copy_once_timeout_test.go`;
  `TestForkClientSendsAFirstBatchReadWithEOF`,
  `proxy/vless/multiplex/fork_first_batch_eof_test.go`).
- The VMess server ends a response as it did before upstream's 5e861653 moved
  the inbound to `DispatchLink`, whose chunk writer has nothing to close
  (`responseWriter`, `proxy/vmess/inbound/response.go`):
  - A finished response, one whose writer the outbound closes, ends with the
    termination chunk at once, also while the client keeps its upload open, if
    the request uses chunks and the account does not set
    `NoTerminationSignal`. Without data it is the response header and the end
    of the connection. Upstream's sends no chunk, so the client learns the end
    from the connection's, a second later (the outbound's `uplinkOnly`) or not
    at all while it keeps uploading, and drops the header of an empty
    response, so that the client fails with `Unable to Read Header Len`.
  - A broken response, one whose writer the outbound interrupts, also for a
    refused target, ends the connection without a chunk, after the header if
    no data went before. So does the end of a Mux.Cool connection.
  - The inbound has an idle timer again, with the timeouts of the user's
    level, on SMUX and Mux.Cool connections too; upstream leaves the timeout
    to the outbound and its level. At its expiry (`connIdle`, or `downlinkOnly`
    after the upload, which ends most UDP sessions) the connection ends
    without a chunk and, without data, without a header. The outbound's timer
    mostly expires at the same moment and closes the writer, so the writer asks
    the inbound's first (`idleTimer.check`); before the sync the two raced,
    and on one CPU the chunk always went out. An outbound of a level with a
    shorter timeout ends the response like a finished one.
  - The signals an outbound gives do not tell a response it gave up from a
    finished one: Mux.Cool sessions, for one, end the same way in both cases.
    The inbound therefore judges by its own timer only. A response cut for
    another reason, such as a removed user or a broken SMUX session, can still
    end with the chunk, as before the sync.
  - Closing or interrupting the writer does not wait for the client. The write
    under way, or a goroutine, ends the response, and the inbound keeps the
    connection until that is done or its idle timer expires. A Mux.Cool
    session ends with its client's upload and lets its outbound return with a
    write under way, which cut the chunk in the middle. The VLESS and Trojan
    inbounds lose the rest of such a write, as they did before the sync.
  - A batch of empty buffers, which the chunk writer would encode as the end,
    is dropped.

  A passive observer sees the sizes the fork always sent: a last record with
  the empty chunk (18 bytes, 34 with an authenticated length, and the
  padding), and a header record on a connection without data. Two differences
  to the old inbound stay, as on VLESS, which has always dispatched this way,
  because only the outbound reads the upload. A connection that ends before
  the outbound has read it, as for a refused target, is closed with upload
  bytes unread and the kernel resets it, where the old inbound had read them
  into its pipe and closed with FIN. And an outbound that returns with a
  finished response while the client still uploads, as a Mux.Cool session, an
  SMUX stream without half-close or a DNS server's closed TCP connection
  makes it, ends the connection right after the chunk, where the old inbound
  waited `uplinkOnly` for the upload. Covered by `TestResponseEnd`,
  `TestResponseEndThroughOutbounds`, `TestResponseEndThroughTheDNSOutbound`,
  `TestResponseEndForASlowClientOfMuxCool` and the tests of
  `response_test.go` (`proxy/vmess/inbound`) and, with processes,
  `TestTCPHalfCloseProcessMatrix/vmess` (`common/singmux`).
- Data read for a link and left unread returns to the buffer pool when the
  link ends early; upstream leaves it to the garbage collector.
  `buf.TimeoutWrapperReader` abandons a read its timeout left pending on
  `Interrupt` too, so the sniff cache's and the outbound handler's
  `common.Interrupt` reach it, without interrupting the inbound's reader;
  `Abandon` may run while another goroutine reads, and every read after it,
  also one already waiting on the pending read, ends with an error instead
  of skipping the abandoned batch (`TestSniffCacheInterruptAbandonsAPendingRead`,
  `app/dispatcher/sniff_pending_interrupt_test.go`;
  `TestTimeoutWrapperAbandonsWhileItIsRead`,
  `TestTimeoutWrapperEndsTheReadsAfterAbandon`,
  `TestTimeoutWrapperReadsStartedAfterAbandonEndAtOnce`,
  `TestTimeoutWrapperEndsAWaitingReadOnAbandon`,
  `TestTimeoutWrapperTakesNoReleasedReadAfterAbandon`,
  `TestTimeoutWrapperReadsAfterAnIdleAbandonEndAtOnce` and
  `TestTimeoutWrapperInterruptAbandonsAPendingRead`, `common/buf/io_test.go`). After
  SMUX, the outbound handler ends the reader and writer it was given, also
  when the open failed, which left the sniff cache's batch out of the pool
  and the writer open. The writer ends as after `Process`:
  an error, a failed open included, interrupts it, so the inbound sees its
  downlink aborted rather than a clean end, and a clean end closes it, so
  the replies still queued are kept. The UDP endpoint override wrappers pass
  `Interrupt` and `Close` on, where upstream's end them: a response to an
  address that the outbound replaced ended only when the outbound returned,
  after its `uplinkOnly`, and nothing could interrupt a reader behind one
  (`TestEndpointOverridePassesTheEndOn`, `common/buf/override_test.go`;
  `TestResponseEndWithAReplacedUDPAddress`, `proxy/vmess/inbound`). Toward the SMUX carrier
  nothing changes. Toward the inbound's peer, which a passive observer
  sees when the inbound is a remote proxy connection, a failed SMUX open
  now ends the connection as any failed outbound does in upstream's
  handler, instead of as a clean end with no reply
  (`TestSMUXFailedOpenEndsTheLinkBehindTheEndpointOverride` and
  `TestSMUXCleanEndKeepsAQueuedReplyBehindTheEndpointOverride`,
  `app/proxyman/outbound/smux_endpoint_override_test.go`). The singmux
  client itself closes the link's writer on a clean end, on UDP and on TCP
  with or without half-close, and interrupts it only on an error or a
  cancellation; it interrupted it on every end, which dropped the replies
  the link still held (`TestDispatchCleanEndKeepsTheAcceptedReplies`,
  `common/singmux/clean_end_replies_test.go`). A DNS proxy request that ends on
  a refused reply or a failed write releases the queries it had read and not
  answered, and its response the replies read with the last one; a TCP DNS
  message shorter than its length releases its buffer, a TCP writer an
  empty message it skips, and a UDP reader a batch it reads with an error,
  which no reader the proxy has today returns
  (`TestRequestReleasesQueriesReadWithAFailedOne`,
  `proxy/dns/unread_release_test.go`;
  `TestRelayRepliesReleasesTheRepliesReadAhead`,
  `proxy/dns/relay_replies_test.go`; `TestTCPReaderReleasesAShortMessage`
  and `TestTCPWriterReleasesAnEmptyMessage`,
  `common/protocol/dns/short_message_test.go`;
  `TestUDPReaderReleasesABatchReadWithAnError`,
  `common/protocol/dns/udp_reader_release_test.go`).
- SMUX carriers reach an inbound as a dispatch to singmux's destination.
  Upstream dropped the inbound-level mux server that intercepted Mux.Cool
  and SMUX this way, so the fork wraps every always-on inbound's dispatcher
  in `smuxDispatcher` (`app/proxyman/inbound/smux_dispatcher.go`), which
  serves SMUX, passes the dispatcher's presence provider on, and closes the
  inbound's SMUX carriers on `Close`. A Mux.Cool carrier is served only by a
  VLESS or VMess inbound, from its own request command, so a UDP packet to
  `v1.mux.cool`, for example over Hysteria, is an ordinary destination and
  Mux.Cool over Hysteria, Trojan or Shadowsocks no longer exists. Covered by
  `app/proxyman/inbound/smux_dispatcher_test.go` and the SMUX process
  matrices in `common/singmux`.
- A Brutal SMUX carrier of an outbound sets its rate on the socket dialed
  for it. Every outbound hands the connection it dialed to the carrier whose
  context asks for one (`physicalConnPublisher` in
  `app/proxyman/outbound/handler.go`), except one with
  `sockopt.dialerProxy`: there the last outbound of the chain dials the
  socket and hands it over, though it has no SMUX itself. An outbound that
  dials for no carrier does one context lookup per dial for this. Covered by
  `TestHandlerTransportPublishesOnlyLatestSuccessfulPhysicalConnection` and
  `TestBrutalSMUXGetsTheSocketBehindDialerProxy`
  (`app/proxyman/outbound/singmux_dialer_test.go`).
- An outbound with the legacy `mux` block enabled fails the config and names
  `settings.multiplex` of the VLESS or VMess outbound, its upstream
  replacement; a disabled block only logs a warning, and an unparsable one
  fails. Upstream ignores the block. The fork runs on servers, where a
  client config that silently lost its multiplexing is the worse outcome.
  A saved protobuf sender or a HandlerService AddOutbound gets the same
  answer: `NewHandler` reads the removed `SenderConfig.multiplex_settings`
  (field 4, now reserved) from the message's unknown fields and refuses it
  when enabled, warns when disabled
  (`app/proxyman/outbound/legacy_mux.go`,
  `TestNewHandlerRefusesAnEnabledLegacyMultiplexSender`); upstream builds
  such a sender without multiplexing. Enabling `smux` alongside `settings.multiplex` would multiplex the same
  connections twice. Both the JSON builder and `NewHandler` reject this
  combination, including protobuf and HandlerService configs
  (`TestNewHandlerRefusesSMuxWithMultiplex` in
  `app/proxyman/outbound/handler_test.go`). The JSON builder also rejects
  `concurrency` and `xudpConcurrency` in `settings.multiplex`, which upstream
  renamed to `maxInnerConns` and
  `xudpMaxInnerConns` (7a229698) and ignores, leaving the pools off. Covered by `TestOutboundMultiplexConfig`
  and `TestOutboundRefusesSMuxWithMultiplex` (`infra/conf/xray_test.go`)
  and the legacy-mux cases in `infra/conf/masque_test.go` and
  `infra/conf/transport_test.go`.
- Old-engine tests whose checks moved or changed in the rewrite.
  - `TestClientWorkerDoneMeansLinkIsFullyReleased` shared its invariant with
    the server test. Both workers now use the same `carrier.shutdown`, covered
    by `TestForkServerWorkerDoneMeansLinkIsFullyReleased`.
  - `TestLegacyMuxPresenceDoesNotActivateFailedDispatch` assumed synchronous
    dispatch before activation. The worker now activates the lease on
    admission, then dispatches asynchronously. A dispatch error ends only
    that session and its flow, which releases the lease; the carrier stays
    up (`TestRejectedChildEndsOnlyItsOwnSession`).
  - `TestLegacyMuxPresenceOwnsOnlyPublishedDataSessions` is covered for TCP
    and UDP by `TestForkPlainSessionsCountTheirUserWhileTheyLast`, which
    checks external presence and lease release while the carrier stays open.
  - `TestDialingWorkerClosesBeforeItReportsItsCarrier` also checked the old
    pipe handoff, which no longer exists.
    `TestForkClientEndsItsSessionsBeforeItReportsWhatEndedItsReader` checks
    that a blocked error log does not hold sessions open.
  - `TestNewHandlerAppliesMuxMaxReuseTimes` inspected pools that the outbound
    handler no longer owns. The `maxReuseTimes=1` cases of
    `TestMuxCoolMaxReuseTimesProcess` count the TCP connections the client
    opens over TLS and REALITY to verify the budget reaches the pool.
- Old-engine tests with no counterpart on the multiplex engine, by reason.
  The old engine's internals, whose properties the tests of the client
  worker above check through the new ones:
  `TestDialingWorkerSortsTheFramesItHandsNothingOutOf`,
  `TestDialingWorkerLeavesTheDownlinkAloneAfterItWasTaken`,
  `TestTakeoverReleasesTheDownlinkAndKeepsALateReaderOut`,
  `TestTakeoverLeavesAReaderThatStoppedAlone`,
  `TestClientWorkerReleasesWhatItsReaderHeldWhenItEnds`,
  `TestDialingWorkerIsNotIdleWhileASessionWaitsForItsReply`,
  `TestDialingWorkerEndsAnUnansweredSessionWhenCarrierFails`,
  `TestDialingWorkerEndsASessionWhoseRefusalReturnsAfterItsCarrier`,
  `TestClientWorkerMarksTheEndAfterAFailedFirstRead` and
  `TestDialingWorkerHandsOutTheRestBeforeItClosesTheOthers`; there is no
  finished worker left to close under a session that still gets its reply.
  Reports of a failed write to a session, which the engine does not log:
  `TestDialingWorkerHandsTheDownlinkOutWhileAFailedWriteIsReported`,
  `TestDialingWorkerHandsTheDownlinkOutBeforeItReportsItsCarrier`,
  `TestDialingWorkerReportsAFailedWriteAtItsFramesEnd` and
  `TestTailReportsAFailedWriteAfterItsSessionCloses`. A write that meets the
  end of its output, which closes the session here as any failed write does:
  `TestClientWorkerLeavesASessionWhoseOutputEnded`. Uploads refused while
  the connection lives, a state the engine does not have, since it writes to
  the connection itself and a refused write is the connection's failure:
  `TestDialingWorkerEndsASessionRefusedWhileOpenThoughItsCarrierReturnsMeanwhile`,
  `TestClientWorkerEndsASessionWhoseUploadIsRefusedWhileOpen` and
  `TestDialingWorkerEndsASessionWhoseFirstPayloadIsRefusedWhileOpen`. The old session
  registry, XUDP runtime and response sink, which the engine replaces with
  its carrier and flow table: the `registry_test.go`, `runtime_test.go`,
  `response_sink_shutdown_test.go` and `xudp_runtime_test.go` tests not named
  above, `TestClientSessionManagerLargestBudgetNeverWrapsIDs` excepted, and
  `TestRVSClientWorkerOwnsOnlyDataSessions`, whose property
  `TestRVSDataSlotIsVisibleThroughStatsService` checks. `MutexWriter`, which
  the engine does not have: `TestWorkerEndInterruptsWrappedWriter`, whose
  property `TestForkWorkerEndInterruptsItsWriter` checks. Mux.Cool started
  by the dispatcher, which the engine does not do:
  `TestServerDoesNotStartMuxCoolOverUDP`,
  `TestServerCloseStartsBothOwnersBeforeWaiting`,
  `TestServerCloseShutsDownSMUXServiceAndLegacyRuntime` and the process test
  `TestHysteriaMuxCoolServerSurvivesCarrierTeardown`. The old server's
  benchmarks: `BenchmarkServerWorkerFinishLifecycle`,
  `BenchmarkServerWorkerCloseIdempotent` and
  `BenchmarkServerWorkerKeepAliveFrames` with its baseline. The legacy
  reverse (app/reverse, the `reverse` config's bridges and portals), which
  upstream removed: its `bridge_internal_test.go`, `portal_internal_test.go`
  and `portal_test.go` tests and the process test `TestReverseVersionSkew`.
  `TestLegacyMuxVersionSkew` and `TestXUDPVersionSkew` stay: a current client
  takes Mux.Cool from `settings.multiplex`, an old one from its legacy sender
  field, so they check the Mux.Cool and XUDP wire both ways. They, with
  `TestDirectVersionSkew` and `TestWireGuardVersionSkew`, run against the
  fork's v26.8.15 and v26.11.10-1249 and upstream's v26.11.9, the last
  releases before the rewrite (`versionSkewReleases` in
  `testing/scenarios/version_skew_process_test.go`).
- Upstream rewrote the XDRIVE client (c932fd8f) and removed its tests. The
  fork's dial over TLS goes through `ClientHandshake` with a client config, as
  every other dialer's (see the uTLS and certificate refresh entries above),
  and `TestServiceClientDialsStartNoCertificateRefreshWorkers` keeps the
  servers it dials from the removed tests. Upstream now reserves the XMUX
  connection under the pool lock (`AddRunning` in `client.go`), as 8713d6a4
  did; `TestSessionsReserveTheirConnection` (`session_reserve_test.go`) is
  ported to the rewritten client and catches a reservation made after the
  lock in about half its runs. The retry delay that 62cbb7a6 copied per
  template storage is a constant now.
- `Close` on an XDRIVE Google Drive connection ends at the latest one minute
  (`slotStallTimeout`) after the last progress of this side's own data.
  Upstream restarted that minute with every credit it wrote for the peer's
  frames, so a peer that kept sending, also one whose UUID the server had
  refused, kept the connection, its goroutines and its session open for as
  long as it liked. A peer that still takes our last data has the full minute
  for each step. Covered by
  `TestSlotConnCloseDoesNotWaitForAPeerThatKeepsSending` and
  `TestSlotConnCloseDeliversItsLastDataToASlowPeer`
  (`transport/internet/xdrive/close_test.go`).
- An XDRIVE template expands its placeholders in one pass, and `{name}` and
  `{prefix}` are percent-encoded in a URL except for their `/`. Upstream
  expanded the values again and put names in as they were. With `flatten` the
  server's `Delete` takes names from a listing, so anyone who can write to the
  storage could name an object `streams~id~{secret0}` and find the server's
  secret in the URL of the DELETE, or add a query or a path to it. XDRIVE's own
  names go out unchanged. A listed name with `/`, `\`, `%`, `&`, `"` or a
  control character is not deleted: the template does not say whether its
  listing has the escapes of a WebDAV href, of XML or of JSON, so the name
  could mean another object. `Delete` removes the rest of the session and
  reports the name, and the operator deletes such an object by hand. Covered
  by `TestTemplateDeletePlacesListedNamesAsData`,
  `TestTemplateDeleteRefusesAmbiguousListedNames`,
  `TestTemplateKeepsTheTargetsOfItsOwnNames` and
  `TestSubstExpandsTheTemplateOnce`
  (`transport/internet/xdrive/template_test.go`).
- XDRIVE follows a `Retry-After` of Google Drive for at most 8 s
  (`driveMaxBackoff`), as it does for S3. Every session of a storage profile
  shares that cooldown, and upstream took any value, so one answer could stop
  them all until the restart; the cooldown that XDRIVE doubles by itself still
  goes up to 30 s. A Drive announcement that is not Base64, describes no slot
  ring or exceeds 1 MiB is reported once and then left alone, where upstream
  downloaded it again at every poll until the session TTL. Covered by
  `TestDriveCooldownCapsRetryAfter` and
  `TestListenerReadsABadDriveAnnouncementOnce`
  (`transport/internet/xdrive/drive_test.go`).
- Closing an XDRIVE S3 or template storage closes the connections of its root
  client, which serves the listener and the token requests, as Drive's does.
  Upstream closed only the idle ones, so a request in flight kept its
  connection. Covered by `TestStorageCloseEndsTheRootConnections`
  (`transport/internet/xdrive/root_client_test.go`).
- XDRIVE template requests keep the template's secrets with the host they were
  configured for. The OAuth form follows no redirect to another host or from
  https to http. Other requests follow one, since a service can keep its
  objects on another host, but without the template's headers and the Referer,
  and not at all with a body made from `put.body`. Upstream follows them all
  as Go does, which drops only `Authorization` and cookies, so a header such
  as `X-API-Key`, the form with the refresh token and, through the Referer, a
  secret in the URL reached the other host. A template whose service redirects
  to another host that needs its headers does not work; name that host in the
  template. The errors of a request do not contain its URL. Covered by
  `TestTemplateTokenRequestStaysWithItsHost`,
  `TestTemplateRedirectLeavesSecretsBehind` and `TestTemplateErrorsHoldNoURL`
  (`transport/internet/xdrive/template_test.go`).
- XDRIVE repeats an S3 request whose HTTP/2 connection was closed for an
  unanswered PING. Upstream took `http2: client connection lost` for a final
  error, and the first final error of a read ends the session's WAL reader.
  Covered by `TestS3RepeatsARequestOfASilentlyLostConnection`
  (`transport/internet/xdrive/s3_test.go`).
- XDRIVE takes upstream's HTTP/2 PING periods (c932fd8f), and they cost
  camouflage. The client sends a PING after 1.5 s without a frame on a
  connection to S3 or template storage and after 10 s on one to Google Drive,
  where the fork waited 45 s before, as Chrome does. It does so on a connection
  without a request too, so an observer of the path sees a pair of small
  records at that fixed period until the connection has been idle for 300 s,
  which no browser shows. The short periods stay because only an unanswered
  PING shows that a connection died without a sign, and the other side of a
  session does not wait for 45 s and the 15 s of an answer: it gives up a
  missing segment after 30 s and Drive's full slot ring after a minute. A
  positive `xmux.hKeepAlivePeriod` sets another period and a negative one turns
  the PINGs off, for a client that would rather lose such a session. A PING
  only while a request waits for its answer would serve both, but net/http
  offers none. Covered by `TestSessionSurvivesASilentlyCutConnection`
  (`transport/internet/xdrive/silent_cut_test.go`).
- XDRIVE over HTTP/3 has Chrome's ClientHello and transport parameters and its
  zero-length source connection ID (ChromeParrot) for S3 and template storage,
  unless `quicParams.disableChromeParrot` is set. Upstream (ea4ba94d) turned
  this off for every service, because Google's server sends a client with
  Chrome's ClientHello no intermediate certificates. That holds for Google
  Drive only, so only Drive goes without it: its HTTP/3 connections have
  quic-go's own ClientHello, transport parameters and 4-byte connection ID,
  and an observer can tell them from a browser's. HTTP/2, the default, is not
  affected. Covered by
  `TestServiceClientParrotsChromeOverH3ExceptForDrive`
  (`transport/internet/xdrive/client_test.go`).
- XDRIVE puts native multiplex on every non-reverse VLESS client connection,
  and the fork checks the config it ends up with. A `settings.multiplex`
  block that sets only `xudpProxyUDP443` is kept, and XDRIVE adds its pool
  of 128 to it, so `"allow"` stays allowed and `"skip"` fails as it does
  with a pool size; upstream drops a block without a pool size before
  XDRIVE adds its pool, losing the policy. `smux`, which only the fork
  has, fails next to the pool XDRIVE adds, from JSON and in `NewHandler`;
  the fork's own check used to run before that pool existed. A protobuf
  config or a HandlerService call without a multiplex gets the pool too
  (`proxy/vless/outbound/outbound.go`), where upstream's dials without
  multiplexing; that path refuses `"skip"` too. Covered by
  `TestXDriveChecksItsEffectiveMultiplex` (`infra/conf/xdrive_multiplex_test.go`)
  and `TestNewGivesXDriveAPoolWithoutAMultiplexConfig`
  (`proxy/vless/outbound/multiplex_config_test.go`).
- Upstream removed the feature registry (78275015): core builds every
  component from fixed tables (`core/creators.go`, `core/transports.go`); since
  b813aa5f proxies read their dependencies from the instance in their
  context (`runtime.Instance` of `core/runtime`, `runtime.MustFromContext`)
  and an outbound its handler (`FromContext` of `app/proxyman/outbound`),
  where `proxy.Dependencies` carried them before. The fork follows it. Its
  exact online map is `stats.ExactOnlineMap`, since upstream's interface took
  the name `OnlineMap`. The dispatcher keeps its own fields
  and takes its router through `routeSource`, and its presence tracker takes
  the policy and stats through interfaces of the methods it calls, so that
  tests give their own. `xray run` builds its server through
  `startXrayServer`, which the shutdown tests replace, as they can no longer
  register a feature that hangs in `Close`. The release stamp lives in
  `common/version` with upstream's version numbers: `HHMM` next to `Major`,
  `Minor` and `Patch` (`.claude/skills/release/SKILL.md`). Tests of packages
  that core's tables import can no longer import core, so they wire the
  components they need themselves (`proxy/vless/outbound/instance_test.go`)
  and set `internet.Transports`; `outbound.ContextWithHandler` gives a test
  the handler an outbound reads, as `inbound.ContextWithHandler` does for
  inbounds; `TestInstanceAddFeatureSynchronizesWithClose`
  went with `AddFeature`, and `TestTimeoutOnlySessionEndsOnItsIdleTimeout`
  waits for an idle timeout of 1 s, since a policy holds whole seconds.
- Fixes to code that b813aa5f and 88227214 brought, from review round 8 of
  the sync. `core.DialUDP`'s packet conn (`core/functions.go`) closes from
  its context without calling the stop function being assigned, and admits a
  reply under a mutex against `Close`'s final drain; upstream's races on a
  context already done and can keep up to 16 pooled replies after `Close`
  (`TestUDPPacketConnClosesOnAnAlreadyCanceledContext`, run under `-race`,
  `TestUDPPacketConnReleasesRepliesArrivingAfterClose` and
  `TestUDPPacketConnAdmitsNoReplyAfterTheFinalDrain`). XHTTP's HTTP/1.1
  uploads register the client's lifetime once per pooled socket
  (`dialPooledUploadConn`), closing the client closes the socket, a socket
  the pool drops at a GC closes once nothing holds it, and a post after
  `Close` fails; upstream registers it once per post and leaves pooled
  sockets open (`TestHTTP11UploadSocketsLiveWithTheClient`,
  `TestHTTP11UploadSocketDroppedByThePoolCloses`,
  `TestHTTP11UploadSocketClosesOnce`,
  `TestHTTP11UploadSocketOfADialOvertakenByCloseClosesOnce`, under `-race`
  for its callback; the post after `Close` in the "HTTP/1.1 after Close"
  case of `TestPostPacketReleasesAPayloadItDoesNotSend`). HTTP/1.1
  posts, explicit or after ALPN picked http/1.1, stay pipelined as
  upstream's: a post returns once its request is written and never waits for
  an earlier answer (`TestHTTP11UploadsDoNotWaitForResponses`). Upstream
  never reads the responses, and that stalls an upload: the server writes
  each answer before it reads the next post, so once the unread answers fill
  the client's receive window and the server's send buffer the server stops
  reading and no later post on the socket arrives. Measured with the real
  client and server on loopback (`GOMAXPROCS=1`, so the pool keeps one
  socket; default `xPaddingBytes`, about 660 bytes an answer): an `xmux`
  without `hMaxRequestTimes` stalled after 4216 posts with 373 KB unread at
  the client and 2.4 MB queued at the server; infra/conf's default `xmux`
  (600 to 900 requests a client) did not stall on loopback, but a WAN path
  with smaller buffers fits fewer answers, and that was not measured. Here a
  drain per socket (`H1Conn`) reads and discards the answers, parses none,
  and closes the socket once the server ends it or the read fails
  (`TestHTTP11UploadDrainsResponses`). As upstream's, a refused or lost post
  goes unnoticed, and a refusal of one session's post fails no other
  session's post on the shared socket
  (`TestHTTP11UploadRefusalDoesNotFailAnotherSession`); a socket the server
  closed leaves the pool and the next post takes another, for answers with
  or without a body (`TestHTTP11UploadMovesOnFromASocketTheServerClosed`,
  POST and HEAD). Camouflage: a passive observer of the TCP flow (or of the
  CDN's view of it) sees the client ACK the answers and keep its window open,
  as any client that reads its responses does, where upstream's window
  closes and the server's segments end in zero-window probes; and the client
  closes a socket right after the server's FIN (over TLS a close_notify
  alert, then its own FIN), instead of leaving it half-closed until its next
  post, which the server answers with a reset, or a GC. The requests and their
  timing are unchanged. Active probing does not apply to a client. Limits:
  measured on loopback only; no browser-side capture was compared, so a
  browser's reading pattern (record sizes, delayed ACKs) and whether it
  sends close_notify before its FIN may differ.
  A post that fails before it builds its request releases its
  payload (`TestPostPacketReleasesAPayloadItDoesNotSend`). A client's `Close` closes
  every connection of its HTTP/1.1 or HTTP/2 transport, not only those idle
  at that moment. Cancellation is asynchronous. The idle sweep can see an
  active stream before the HTTP/2 writer sends its reset and removes the
  stream. A pending reset acknowledgement uses an admission slot but does
  not prevent `common/http2` from closing an idle connection
  (`TestXMUXDrainClosesTheRetiredConnections`). XMUX counts each packet-up
  POST in its client until the POST ends, apart from the running count that
  `maxConcurrency` reads, and closes a client it retires only after its last
  POST, or once its dials have ended and `xmuxRetiredUploadTimeout` (30 s)
  has passed, so a peer withholding the responses cannot keep a connection
  open per rotation; the dialer's `Close` cancels the context of every
  client it made, retired ones included, and a drain timer never outlives
  its client. Upstream closes a retired client at
  once, which ends an HTTP/2 or HTTP/3 POST awaiting its response, and, with
  the fork's HTTP/1.1 sockets closing with their client, would end an
  HTTP/1.1 POST still writing its request
  (`TestXMUXRetirementKeepsAnHTTP11UploadInFlight`,
  `TestXMUXRetirementKeepsAnHTTP2UploadAwaitingItsResponse`,
  `TestXMUXRetiredClientClosesAfterItsLastUpload`,
  `TestXMUXRetiredClientClosesWhenItsUploadsOutlastTheDrain`,
  `TestXMUXDrainKeepsARetiredClientWithARunningDial`,
  `TestXMUXDialerCloseEndsUploadsOfARetiredClient`,
  `TestXMUXDrainTimerStopsOnAClosedClient`). The HTTP proxy client ends
  only the refused stream of a shared HTTP/2 connection, and its `Close`
  closes every HTTP/2 connection it dialed, not only the cached one. A dial
  still in its TLS handshake, HTTP/2 preface or CONNECT ends with its
  context, which the outbound handler cancels before it closes the client,
  as upstream's does, also when the proxy reads nothing after the TLS
  handshake: the HTTP/2 preface, written with no context, fits in the
  socket's buffers. The same holds when the proxy accepts a CONNECT but
  never takes the payload that came with it, where upstream waits until the
  connection ends. A CONNECT that the proxy refuses fails with the proxy's
  answer at once, whether or not the proxy takes the payload. A CONNECT that
  fails returns only once the HTTP/2 body
  writer has let go of that payload, whose buffer is pooled; upstream's does
  not wait, and the next user of the buffer could write into the request.
  The client counts the tunnels of each HTTP/2
  connection, a CONNECT in flight included, and closes one that has had none for
  `net.ConnIdleTimeout` (300 s), as the XHTTP client's connections close, so
  one replaced in the cache does not stay open. Pruning a peer-closed
  connection stops its idle timer and prevents a later tunnel release from
  starting another (`TestHTTP2PruningStopsIdleClose`).
  The client counts tunnels in place of
  net/http's idle timeout: RoundTrip stops that timer, then refuses a
  connection idle past the timeout without starting it again, and the
  stream counts that net/http reports include a reset awaiting its
  acknowledgement and a full connection that frees up again, so neither can
  tell a connection free to close. A refused application protocol closes
  the socket. Upstream's
  `Close` closes only the cached connection, so one replaced in the cache
  stays open until the proxy ends it
  (`TestHTTPHandlerCloseEndsAPendingConnect`,
  `TestHTTP2ReplacedConnectionClosesWhenIdle`,
  `TestHTTP2CachedConnectAcrossTheIdleCloseLeavesNoConnection`,
  `TestHTTP2DialEndsWithItsCallerWhenTheProxyReadsNothing`,
  `TestHTTP2ConnectEndsWithItsCallerWhenTheProxyTakesNoPayload`,
  `TestHTTP2RefusedConnectReportsTheAnswerOfTheProxy`,
  `TestHTTP2CanceledConnectLeavesTheFirstPayloadAlone` (with `-race`),
  `TestHTTP2ConnectionClosesAfterAResetAndAnIdleTimeout`,
  `TestHTTP2IdleCloseSparesAConnectionWithATunnel`,
  `TestHTTPClientClosesASocketOfAnUnsupportedProtocol`,
  `TestHTTP2RefusedConnectKeepsTheOtherTunnel`,
  `TestHTTP2ClientCloseClosesEveryConnectionItDialed`). A Hysteria dial also
  ends with its dialer's context, so the dialer's `Close` does not wait for a
  dial whose caller never gives up
  (`TestDialerCloseEndsADialItsCallerNeverCancels`). A failed readv ends the
  read with its error instead of another readiness wait, as upstream's
  88227214 made the POSIX reader do (`TestReadVReaderReturnsTheReadError`;
  the Windows reader stays upstream's). The raw `ListenTCP` closes its
  listener once after a bad header, as upstream does
  (`TestListenTCPClosesTheListenerOnceOnABadHeader`).
  Tests that upstream deleted with the old TCP and UDP transport packages
  stay next to the moved code:
  `TestGetOriginalDestination`
  (`transport/internet/original_destination_linux_test.go`) and the three
  `TestRetrieveOriginalDest*` OpenBSD cases
  (`transport/internet/original_destination_openbsd_test.go`).
  `TestSpliceCopyCountsTrafficBeforeTheEnd` (`proxy`) guards 300ad019.
  Upstream's `TestVMessGCMMux` starts each wave of three connections once
  the target closed the previous wave's: the client frees a session's slot of
  `maxInnerConns: 4` only when it reads the connection's EOF, and then sends
  the END that ends the target's connection (`tcp.Server.ConnClosed`).
  Started as the test's connections returned, a wave could find the slots
  taken under load and open a second carrier.
- The maintained SMUX implementation is the in-tree stack under
  `common/singmux`. Mux-related production code must not directly import
  SagerNet, MetaCubeX, Hashicorp, or another mux implementation.
- Preserve MPL-2.0 notices and provenance for MPL-derived code. Do not copy GPL
  files into this repository. A rewrite must be behavior-driven and must not
  silently change the wire protocol.
- SMUX is the active mux scope. Do not add YAMUX or H2MUX work unless the
  maintainer explicitly requests it.

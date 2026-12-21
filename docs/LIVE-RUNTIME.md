# Live runtime (Phase 1–2 milestone)

`ghosts_i2p::live::LiveNode` is the first live socket runtime around `RouterEngine`:

- `mio` event loop with nonblocking NTCP2 TCP listener/connector and optional
  Unix control listener on the same poll loop.
- Local RouterInfo address provisioning (`ensure_ntcp2_address`) publishes an
  NTCP2 address with the router's static X25519 key, persistent IV and
  configured public host/port; `Router::update` persists it atomically.
- NTCP2 handshake adapter buffers fragmented SessionRequest/Created and
  SessionConfirmed bytes, computes expected frame lengths from encrypted
  padding options, uses `ReplayCache`, and enforces timeout/size caps.
- After handshake, connections register with `RouterEngine`'s transport
  manager; outbound I2NP messages are sealed through `Session::seal_queued` and
  inbound blocks are parsed/decoded (verified Data messages surface via
  `take_received`; RouterInfo blocks are admitted to the validated store).
- Control socket JSON-RPC (`RouterInfo`, `RouterManager Shutdown`) is served
  nonblocking in the same loop and remains bounded. Startup removes a stale
  `control.sock` left by an unclean exit when no listener accepts connections,
  while refusing to replace a socket with a live listener.

## CLI

```bash
ghosts-i2p
ghosts-i2p --daemon-init-live /abs/store \
  --listen 0.0.0.0:51777 --advertise PUBLIC_IP:51777 \
  [--ssu2-listen 0.0.0.0:51777 --ssu2-advertise PUBLIC_IP:51777] [--config main.conf]
ghosts-i2p --daemon-live /abs/store --listen 0.0.0.0:51777 \
  [--reseed signed.su3 | --reseed-url https://reseed.example/i2pseeds.su3] \
  [--certs /path/to/reseed-certs] [--dial-peers 32] \
  [--socks 127.0.0.1:14447] [--http 127.0.0.1:14444] \
  [--sam 127.0.0.1:17656] [--i2cp 127.0.0.1:17654]
```

`--advertise` or `host=` publishes a public NTCP2/SSU2 endpoint on first init
(RouterInfo address validation rejects private/loopback addresses). The default
external and internal port is the same `51777`. When `host=IP:PORT` is set and
`port` is unset, the local listeners also adopt that port; an explicit `port`
(or `ntcp2.port`/`ssu2.port`) still allows translating a different external
port. With `upnp.enabled=true` and `nat=true`, first init may also start
unpublished and let UPnP discovery supply the public IPv4. Tests dial a real
loopback listener while publishing a synthetic public address. Config files use
the existing bounded `RouterConfig` parser. Built-in i2pd defaults provide 19
HTTPS reseed mirror
URLs and bundled SU3 signer certificates when no override is set; `certsdir`,
`reseed.file`, `reseed.urls` and `reseed.followredirect` override them, and CLI
`--reseed`/`--reseed-url` take precedence. Mirror base URLs get
`i2pseeds.su3` appended like i2pd, explicit `.su3` URLs are kept as-is, and
failed URL bootstrap logs a warning while the daemon continues locally.
`reseed.urls=` disables default URL attempts. Default `loglevel=info`;
`logfile`/`logclftime` optionally append redacted daemon log entries to a
private regular file, while an unset `log`/`logfile` writes timestamped logs to
stdout. `pidfile` optionally writes and cleans up the live daemon PID file.
Running `ghosts-i2p` with no arguments starts the live router with default
configuration/store, real-network reseed/bootstrap, new non-conflicting local
ports (HTTP proxy 14444, SOCKS 14447, web console 17070, SAM 17656, I2CP 17654,
I2PControl 17650, BOB 12827, NTCP2/SSU2 51777), and live terminal logs. Web
console, SAM and UPnP are disabled by default; enable them in config when needed.

## Development and installed runtime paths

Runtime defaults depend on where the executable lives:

- **Development binaries** launched directly from a Cargo `target/<profile>/`
  directory (including cross-target `target/<triple>/<profile>/` directories)
  use persistent XDG locations when any `ghosts-i2p` directory already exists
  under `~/.config`, `~/.local/share` or `~/.local/state` (or the corresponding
  `XDG_*_HOME` overrides). Creating e.g. `~/.config/ghosts-i2p` is an explicit
  opt-in to persistent XDG state. Without such a directory they use the private
  per-user tree `$TMPDIR/ghosts-i2p-dev-<uid>/` (normally
  `/tmp/ghosts-i2p-dev-<uid>/`, mode `0700`):
  - `config/ghosts-i2p/ghosts-i2p.conf`
  - `data/ghosts-i2p/router`
  - `state/ghosts-i2p/ui-window.conf` and `ui-preferences.conf` (plus UI diagnostics exports)
  - `run/ghosts-i2p/control.sock`
  Because the temporary root is under `/tmp`, a system reboot clears it.
  `TMPDIR` selects another temporary base, and `GHOSTS_I2P_DEV_ROOT` selects a
  custom absolute development root while forcing development mode.
- **Installed binaries** (`/usr/bin/ghosts-i2p`, `/usr/bin/ghosts-i2p-ui`,
  `~/.local/bin/...`, extracted tarball/package staging paths) always use
  normal XDG locations:
  - `$XDG_CONFIG_HOME/ghosts-i2p/ghosts-i2p.conf` (default `~/.config/...`)
  - `$XDG_DATA_HOME/ghosts-i2p/router` (default `~/.local/share/...`)
  - `$XDG_STATE_HOME/ghosts-i2p/ui-window.conf` and `ui-preferences.conf`
    (default `~/.local/state/...`)
  - `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock`
- `--prepare-live` / `--daemon-live` / `--daemon-init-live` accept an optional
  store `DIR`; when omitted, development binaries use the temporary tree and
  installed binaries use XDG data paths. `--prepare-live` and default-path
  daemon starts create the default config/store on demand. `--config` can still
  select an explicit file anywhere.
- `GHOSTS_I2P_CONTROL_SOCKET` overrides the control-socket base directory in
  both modes (the `ghosts-i2p/control.sock` suffix is still appended).
- `--install-user` is an explicit normal per-user installation and always writes
  normal XDG/home locations, regardless of the source binary location.

## Evidence

`tests/live.rs` runs two distinct persisted Ghosts-I2P identities through a real
TCP loopback connection, completes the full NTCP2 XK handshake, exchanges a
verified I2NP Data message in both directions, rejects a tampered RouterInfo,
and serves bounded Unix control requests inside the poll loop.

## Live daemon resilience

- Duplicate NTCP2 sessions for one peer resolve deterministically by router
  hash: the lower hash keeps the outbound connection and the higher hash keeps
  the inbound one, so simultaneous cross-dials converge on a single link.
  Connection close only disconnects the transport supervisor session when that
  connection still owns the `by_peer` mapping; stale manager handles from
  closed/replaced sessions map to `NotConnected` and deferred delivery instead
  of terminating the live daemon.
- Destination messages and stream packets rotate across all advertised remote
  leases, and tunneled lookup replies rotate across established inbound reply
  leases so one stale lease or tunnel does not stall a stream or lookup.

## Cache and refresh

- `RouterEngine::save_cache`/`restore_cache` persist and revalidate the public
  RouterInfo cache in the router's existing bounded M05 `router-cache` record;
  `LiveNode` restores on startup and saves on shutdown.
- `Router::refresh` now preserves published addresses/properties and rebuilds a
  fresh signed RouterInfo instead of reverting to an unpublished record.
- `LiveNode::refresh_local_info` and a configurable periodic refresh timer
  re-sign the descriptor and publish DatabaseStore updates to connected peers.

## Explicit trust restrictions

- `trust.enabled=true` plus `trust.routers` (canonical Base64 RouterHashes)
  activates `LiveNode` trusted-router routing: outbound NTCP2/SSU2 connections,
  inbound NTCP2 handshakes after SessionConfirmed, inbound SSU2 handshakes after
  SessionConfirmed, direct `send_i2np` targets, control peer-connect requests
  and tunnel/endpoint candidate selection all reject or skip untrusted routers.
  Existing NetDb records are retained; trust policy changes require restart.
  Loopback tests cover trusted NTCP2 and SSU2 sessions plus outbound rejection,
  inbound rejection and dropped data from an untrusted SSU2 initiator.
- `trust.hidden=true` requires enabled trust. Local RouterInfo refresh still
  signs the descriptor for authenticated transport handshakes, so trusted
  neighbors see it. The daemon skips advertisements, refuses tracked and
  direct self-stores, and answers self-lookups with a search reply instead of
  a RouterInfo. `trust.family` accepts a validated comma-separated family list
  and accepts routers whose verified `family`/`family.sig` claim matches a
  trusted family (M55); configured family names must have loaded certificates
  under `<certsdir>/family` or startup fails closed. Family trust participates
  in the same connection/send/lookup/floodfill/candidate restriction paths and
  requires restart.

## Outbound tunnel build and data path

- Added `ghosts-i2p-tunnel::build::relay_short_build`: decrypts the local
  ShortTunnelBuild slot with the router X25519 key, parses next/receive/reply
  fields, admits transit/endpoint state into `transit::Registry`, re-encrypts
  all response records and returns `Forward` or `Reply` actions.
- `transit::Registry` now supports endpoint tunnels and returns
  `Forwarded::Transit` (next-hop full frame) or `Forwarded::Endpoint` (final
  decrypted cell).
- `LiveNode` can run an outbound `Pool` (`tunnel_quantity`/`tunnel_hops`
  settings), sends ShortTunnelBuild requests, finishes ShortTunnelBuildReply
  into active tunnel paths, and `send_via_tunnel` packs I2NP messages into
  leading-fragment cells and sends TunnelData to the first hop.
- Incoming TunnelData is forwarded hop-by-hop through `Registry`; endpoint
  cells are reassembled with `data::Endpoint` and delivered by instruction
  (`Delivery::Router` sends over NTCP2; `Delivery::Local` surfaces locally).
- Pending internal messages are deferred for a bounded 10 s while the next hop
  connection is being established.
- Added inbound tunnel build: `ghosts-i2p-tunnel::build::Inbound::request` creates
  gateway-flagged ShortTunnelBuild records with local endpoint next target;
  `InboundPending::finish` consumes the forwarded ShortTunnelBuild response;
  `InboundEstablished::open_cell` decrypts all hop layers in reverse.
- Added `Registry::admit_relay` gateway flag and `Registry::gateway_message` to
  pack a received TunnelGateway inner I2NP message into tunnel cells at an
  inbound gateway. `LiveNode` builds local inbound tunnels
  (`inbound_quantity`/`tunnel_hops`), exposes `inbound_lease()` for the
  gateway/tunnel ID pairing, accepts inbound TunnelData at the local endpoint,
  and delivers `Delivery::Local` messages locally.
- Endpoint ShortTunnelBuildReply now carries the reply tunnel target from the
  build request: when an inbound lease exists, outbound builds advertise that
  gateway/tunnel as reply target, endpoints wrap the transformed reply in
  `TunnelGateway` (or inject locally for a same-router gateway), and the
  receiving router dispatches the reply from its inbound endpoint to the
  outbound pool (`finish`). Existing direct reply routing remains for the
  no-reply-tunnel fallback. Inbound tunnels are pruned/rebuildable after their
  600-second validity window (`InboundEstablished::expired`).
- Test: A builds an inbound tunnel through gateway X, enables an outbound
  tunnel through Y with reply target X, and verifies the build completes through
  X's injected inbound tunnel. Garlic-wrapped general tunnel data/build reply
  interoperability with Java I2P/i2pd remains an external gate.

## Local destinations and LeaseSet lookup/publication

- `LiveNode::create_local_destination` creates an in-memory destination
  (Ed25519/X25519 key record) keyed by destination hash.
- `build_local_leaseset` signs a standard LeaseSet2 from established inbound
  tunnel gateway leases (up to 16, 300 s lease lifetime, public flag), or wraps
  it in an encrypted LeaseSet2 outer (store type 5) when the destination policy
  selects `i2cp.leaseSetType=5`, using auth type 0/1/2 and bounded client DH/PSK
  keys. `i2cp.leaseSetPrivKey` supplies the raw DH/PSK secret used to decrypt
  remote encrypted LeaseSets; `inbound.nickname`/`outbound.nickname` set the
  destination alias used in status and action resolution.
  `publish_local_leaseset`/`withdraw_local_leaseset` select up to 8 closest
  trusted stored floodfills (`caps=f`, XOR distance to the destination hash)
  and send signed DatabaseStore messages through the active outbound tunnel,
  falling back to direct connected peers when no floodfill path is available.
  Explicit `*_via_tunnel` APIs target supplied router hashes. Withdrawals use
  a strictly newer published second than the last local publication so
  same-second updates do not conflict. A periodic tick
  (`LiveSettings.lease_set_publish_interval`, default 120 s) refreshes public
  LeaseSets before their 300 s lease lifetime expires and skips unpublished
  destinations. Incoming tunnel `Delivery::Router(self)` messages are
  processed for DatabaseStore/DatabaseLookup/Garlic as well as surfaced.
- Verified encrypted LeaseSet2 records are cached by blinded store hash and
  served for LeaseSet lookups. Direct, inbound and tunneled encrypted lookup
  replies are outer-verified then decrypted with the configured blinded key and
  raw DH/PSK secret; the inner signed standard LeaseSet2 is admitted to NetDb
  and remembered as a remote destination. `lookup_encrypted_leaseset` returns
  the current-day store hash; `lookup_encrypted_leaseset_for` reads the
  destination policy's `leaseSetPrivKey`. Direct `.b33.i2p` resolution and the
  M68 client option matrices are wired through the live listeners (see M65/M68).
- Test: loopback outbound-tunnel publication/withdrawal reaches a router
  target and updates its NetDb LeaseSet store; a periodic-refresh loopback test
  publishes to a connected peer; encrypted LeaseSet2 PSK/DH build/decrypt,
  wrong-secret rejection, publication/cache and lookup/NetDb admission are
  covered by `live_encrypted_leaseset_publication_and_psk_lookup`; unit tests
  verify XOR/cap filtering and encrypted one-way lookup answers.
- Incoming standard LeaseSet DatabaseStore records are admitted to the
  validated NetDb store via `RouterEngine::admit_lease_set` (raw body accessor
  added to `LeaseSet`); private/expired/invalid records fail closed.
- Added `Requests::direct_lease_set_query` and `LiveNode::lookup_leaseset`:
  direct DatabaseLookup LeaseSet queries are answered from the live store or a
  bounded SearchReply, and DatabaseStore LeaseSet replies complete the lookup.
- Live destination `Kind::Data` dispatch now uses the shared M40 gzip Data
  envelope: streaming packets carry protocol 6, datagram protocols 17–20 route
  to signed/raw/SAM/UDP-forward handlers, malformed gzip envelopes and unknown
  selectors are dropped, and raw I2CP-style payloads remain supported. Streaming
  SYN/data/ACK and NSR replies all use the envelope.
- Added `LiveNode::lookup_router_tunneled`: each RouterInfo query is sealed
  with `ratchet::oneway::lookup::Query` (fresh ECIES session key/tag in the
  lookup plus a router-addressed one-way Noise N Garlic envelope) and sent
  through an active outbound tunnel using `Requests::router_query` with the
  local inbound lease as reply gateway/tunnel. Incoming router Garlic queries
  open through `RouterReceiver`; responders wrap signed DatabaseStore or
  SearchReply replies in `ReplyKey` Garlic and route them through `TunnelGateway`
  (directly if connected, otherwise through an active outbound tunnel).
  Replies correlate through the bounded one-way lookup `Registry`, authenticating
  SearchReply hints and validating signed RouterInfo stores before NetDb
  admission; untrusted reply gateways and unauthenticated tunnel hints are
  dropped.
- NetDb exploration similar to i2pd's `NetDbRequests::Explore`: the live tick
  periodically sends exploratory RouterInfo lookups to connected floodfill
  peers (falling back to other connected peers), captures authenticated
  `DatabaseSearchReply` hints from direct transport or encrypted tunneled
  replies, and queues up to 4096 undiscovered router hashes. Background
  RouterInfo lookups query the hinting peer first and then connected floodfills
  for queued hashes, admitting signed `DatabaseStore` RouterInfos into NetDb
  without emitting user lookup results. Background lookups are bounded to 16
  concurrent jobs with 4 starts every 750 ms; default `--dial-peers` is 32 and
  the live daemon accepts up to 128 total connections, with floodfill peers
  preferred for half of each new dial batch.
- Local destination key records (PrivateKeys + LeaseSet X25519 encryption key)
  are persisted in the router's bounded M05 private `destinations` record on
  creation and shutdown, and restored/validated on startup. The local LeaseSet
  is not auto-admitted by the publisher; encrypted LeaseSet live publication
  and garlic destination delivery are future work.

## Publication acknowledgement, peer dialing, config and NAT lifecycle

- `publish_router_info_tracked(peer)` sends a DatabaseStore with a direct
  StoreReply token; peers answer with direct DeliveryStatus, acknowledged by
  the bounded `Publication` state machine (`publication_pending`,
  `take_publish_results`; timed-out flights report failure after 10 s).
- `LiveSettings.auto_dial` enables bounded periodic `connect_known_peers`
  attempts from the validated RouterInfo cache; the live CLI maps
  `--dial-peers` (default 32, maximum 64) to this value so transient
  disconnects can recover while other connections remain available for
  inbound peers up to the 128-connection live limit.
- RouterConfig bandwidth is applied to RouterEngine transport policy
  (global/peer/burst rates); share=0 or `notransit=true` disables transit
  acceptance even when requested. `limits.transittunnels` (2..=25000, default
  3500) sizes the live transit registry and splits its 1,048,576 replay-cell
  budget across the tunnel cap; both settings hot-apply/drain on config reload.
  Listen/network/config parsing flow through the live CLI.
- NAT-PMP runtime: `UdpNatPmpTransport` (port 5351), `enable_nat_pmp`/
  `enable_nat_pmp_udp` discover the gateway, map the live listener TCP port,
  renew on the poll loop, rediscover the external address every 300 s and
  delete the mapping on shutdown; CLI accepts `--nat-pmp GATEWAY_IPV4`.
- UPnP runtime: `enable_upnp` consumes a validated SSDP response, probes the
  IGD description via the injected transport, refreshes the external address,
  adds the listener TCP and SSU2 UDP mappings, renews on the poll loop and
  deletes cleanup mappings on shutdown. `discover_upnp` provides bounded UDP SSDP discovery and
  `enable_upnp_discovered` (enabled by `upnp.enabled`, description `upnp.name`)
  selects the local gateway-facing IPv4 address and uses `TcpUpnpTransport`.
  Startup discovery/mapping errors warn and continue without UPnP.
- NAT external-address publication: both NAT-PMP and UPnP feed
  `apply_nat_external_ip`; when `nat=true` and no explicit `--advertise`/`host`
  is set, a discovered public IPv4 is published as both the local NTCP2 and
  SSU2 RouterInfo hosts (preserving persistent IV/intro keys, mesh/other
  addresses and properties), changes refresh and republish the record to
  established peers, and private or reserved external addresses are ignored
  under `reservedrange=true`. Explicit advertised endpoints take precedence.
  UPnP and NAT-PMP map both the NTCP2 TCP and SSU2 UDP listener ports;
  `upnp.enabled` defaults false; when enabled, automatic NAT-PMP fallback uses
  the private default-route gateway from `/proc/net/route` when UPnP is
  unavailable (explicit `--nat-pmp` also works independently). Without UPnP or
  `--advertise`/`host=`/the Settings UI endpoint, the daemon still starts
  unpublished/local.
- Unpublished/NAT descriptors match i2pd by retaining transport stubs rather
  than dropping all addresses: router caps stay `U`/`Uf` unless an address has
  both `host` and `port`, while non-published NTCP2 advertises `caps`/`s`/`v`
  and SSU2 advertises `caps`/`i`/`s`/`v`. Peers can therefore authenticate
  outbound handshakes from NATed routers without the descriptor claiming a
  reachable endpoint; `apply_nat_external_ip` converts the stubs in place and
  preserves the persistent NTCP2 IV and SSU2 intro key.

## Live SSU2 UDP loopback adapter

- Added `ghosts_i2p::ssu2_live::Ssu2Node` on `mio` UDP sockets with a published
  SSU2 RouterInfo address (static X25519 key, random intro key, public host/port).
- Full token/Retry handshake flow: first request token zero triggers Retry,
  initiator resends with token, responder Created, initiator Confirmed and
  directional packet data phases.
- Data phase uses SSU2 packet Sender/Receiver, I2NP block and fragment
  reassembly, and bounded datagram limits; `send_data` fragments Data messages
  and delivers verified received events.
- Test: two live SSU2 UDP loopback nodes complete token/retry handshake and
  exchange a verified I2NP Data message.
- Data phase now uses the offline bounded `recovery::Window` send window:
  outgoing I2NP fragments consume packet numbers through the window, incoming
  ACK blocks update RTT/window credits, ACK-only control packets are emitted
  untracked for received payload packets, and poll ticks retry unacknowledged
  packets with bounded attempts. `outstanding_packets(peer)` exposes pending
  packet count for tests/diagnostics.
- Test extended to assert A's send window clears after B's ACK and to exchange
  a B→A reply with its own ACK clearing.
- Integrated reachability tables into the live SSU2 node: per-address Retry
  tokens use `TokenTable::token_for/accept` with expiry/use bounds; established
  data sessions handle RelayTagRequest by reserving in `RelayTable` and replying
  with a RelayTag block; remote RelayTag values are remembered per peer
  (`relay_tag(peer)`); PathChallenge blocks echo PathResponse. `request_relay_tag`,
  `relay_reservations` and `token_count` expose live diagnostics.
- Test extended to request a relay tag across the loopback SSU2 session and
  verify a nonzero tag plus a server reservation.
- Embedded SSU2 runtime (`src/live/ssu2.rs`) also tracks PathChallenge/PathResponse
  liveness probes with PeerTests/Reachability (`send_ssu2_path_challenge`,
  `ssu2_reachability`, `ssu2_active_peer_tests`). It shares the LiveNode Poll,
  RouterEngine session manager, descriptor and I2NP dispatch. Enabling
  `ssu2_listen`/`ssu2_advertised` publishes validated NTCP2 + SSU2 addresses in
  the same signed RouterInfo (preserving per-transport IV/intro keys across
  restarts), handles token/retry handshake, data Window/ACK/retries and
  RelayTag/PathChallenge control blocks, and routes queued engine frames by
  `Mode::Ssu2`; `connect_ssu2`, `ssu2_listener_addr` and SSU2 fallback in
  `connect_known_peers` expose live operation. SSU2 received I2NP messages use
  the same transport dispatch path as NTCP2.
- Test: two LiveNode instances publish valid NTCP2 + SSU2 addresses, complete
  SSU2 UDP handshake through their shared engines, and exchange verified Data
  in both directions.
- Bounded local web console (`http.*` config, M60): GET/HEAD-only event-loop
  server with optional Basic auth, strict Host checking, configurable webroot,
  light/dark theme, optional outbound tunnel-creation success-rate counter and
  static built-in translations (english/german/spanish/french/italian/russian,
  unknown names fail closed). Pages cover `/` status, `/tunnels` and
  `/services` client services/tunnel details, `/peers`, `/logs` with validated
  `limit`/`level` query filters and `/config` read-only redacted configuration;
  dynamic content is HTML-escaped and passwords never render.
- Network/address configuration: `host` (bare IP or `IP:PORT`; the host port is
  advertised and, when `port` is unset, also used for local listeners so
  external and internal ports match by default), `address4`, `address6`, `nat` and
  `stan` derive advertised endpoints in the absence of CLI `--advertise`, bind
  the configured local address (IPv4 or IPv6-only), fall back to address hosts
  when `nat=false`, and suppress publication for limited-connectivity mode.
  `ifname`/`ifname4`/`ifname6` resolve an unset bind address from Linux
  interfaces at live startup through reviewed `nix::ifaddrs` wrappers; a missing
  family address fails startup. Platform-compatibility keys (`service`,
  `insomnia`, `close`, `openbsd.*`, `conf`) are validated/preserved but do not
  apply foreign-platform behavior on Linux. `reservedrange=true` enforces
  reserved/public endpoints across RouterInfo construction, NetDB
  admission/restore, NTCP2/SSU2 handshakes and live dial/tunnel selection;
  `reservedrange=false` admits loopback/private/link-local/reserved endpoints
  for controlled local networks while still rejecting unspecified/broadcast/
  multicast addresses. `floodfill=true` activates the bounded floodfill NetDb
  service and nonempty `family` activates signed router-family claims (see
  below); `socksproxy.outproxy.enabled=true` has
  a bounded live
  upstream relay: non-I2P SOCKS4a/5 CONNECT requests connect to the configured
  local SOCKS5 outproxy (`socksproxy.outproxy`/`outproxyport`), perform the
  no-auth greeting and target CONNECT, map failures to client replies and relay
  bytes through bounded client/upstream buffers; `.i2p` targets remain direct.
  With `unix.handle_sigtstp=true`, reviewed `signal-hook`
  flags catch SIGTSTP/SIGCONT: the poll loop calls `set_online(false)` to close
  NTCP2 connections, clear SSU2 sessions/pending state and reset tunnel pools,
  then `set_online(true)` on SIGCONT to restore pools and auto-dial stored peers
  while local client/control listeners remain bound (`is_online`/`set_online`
  expose the state).
- `daemon=true` detaches the live daemon after config/limit validation and
  before opening the router store; the packaged systemd unit stays foreground.
- Periodic NetDb cleanup honors `limits.zombies`: below the configured outbound
  tunnel-build success percentage, expired RouterInfo/LeaseSet cleanup pauses.
- Proxy destination keys: `httpproxy.keys`/`socksproxy.keys` select `shareddest`,
  transient service destinations (not persisted), or bounded raw/Base64
  destination key files loaded/reused into the private destination record.
- Proxy/shared destination policies: validated proxy and shared-destination
  tunnel/streaming options configure live stream packet window, interactive SYN
  profile, bounded outbound/inbound one-second token-budget rate caps,
  `maxConcurrentStreams`, `maxConnsPerMinute` and per-connection `maxResends`
  for streams on that local destination; `answerPings` enables echo pong
  replies. Incoming duplicate SYNs reuse the existing stream/SYN-ACK, inbound
  buffers are capped at 1 MiB, and idle/non-established/closed streams expire. Each configured service/destination also
  gets an isolated tunnel pool with its configured inbound/outbound hop count,
  quantity, variance and latency min/max bounds; explicit/trusted/ordering
  policy applies to that pool. `i2cp.closeIdleTime` stops destination tunnel
  building and LeaseSet refresh after inactivity with no active streams/client
  connections; service activity resumes it, and `i2cp.newDestOnResume=true`
  rotates the destination key/encryption and migrates listeners, forwarders,
  subscriptions and client bindings to the new hash (persistent keys saved).
  `newDestOnResume=false` preserves identity. Multi-section tunnel configs get
  dedicated destinations/pools, with client idle policy applied per section.
- NTCP2 outbound proxy: `ntcp2.proxy` validates HTTP CONNECT or
  unauthenticated SOCKS5 URLs and tunnels outbound NTCP2 TCP connections while
  suppressing publication.
- SSU2 outbound proxy: `ssu2.proxy` accepts empty or unauthenticated
  `socks://`/`socks5://` URLs. The live runtime performs a nonblocking SOCKS5
  greeting and UDP ASSOCIATE handshake, wraps outgoing SSU2 datagrams with the
  SOCKS5 UDP request header, accepts only relay-origin replies, validates and
  strips reply headers, reduces the SSU2 datagram budget by the proxy header
  allowance, and reconnects with bounded retry on association loss. Proxied
  SSU2 disables direct-only Relay/PeerTest probes and exposes
  `ssu2_proxy_ready()` state.
- Transport configuration: `ntcp2.enabled`/`published`/`port`/`addressv6`/
  `version` and `ssu2.enabled`/`published`/`port`/`mtu4`/`mtu6`/`firewalled4`/
  `firewalled6`/`version` control listener startup, local RouterInfo address
  publication, SSU2 MTU limits/advertisements and forced-firewalled reporting;
  disabled or unpublished transports are omitted from the signed descriptor.
- CLI `--ssu2-listen` / `--ssu2-advertise` configure SSU2 in the live daemon
  (advertise requires listen); SSU2 is enabled by default via `ssu2.enabled`
  matching i2pd. PeerTest/Relay NAT flows are implemented and loopback-tested
  (see live SSU2 section); public-network probing remains an external validation
  gate.

## Per-destination tunnel pools and idle rebuild

- `DestinationTunnelPool` maintains an isolated outbound `Pool`, inbound
  pending/established tunnels, next-build timer and lease cursor per local
  destination. `set_destination_policy` creates/reconfigures it; destination
  lease building/publication/withdrawal, destination sends, scoped LeaseSet
  lookups, ratchet NS leases and reply-tunnel selection use that pool, while
  exploratory/global lookups remain on the router pool. Build replies and
  inbound cell IDs are correlated across all pools.
- `Pool` records authenticated build round-trip latency in milliseconds and
  `InboundEstablished` records the same for inbound builds. Configured
  `latency.min`/`latency.max` filter outbound selection and inbound
  leases/reply selection; outbound candidate counts and live inbound builds
  ignore unfitting tunnels so bounded replacement builds can recover. Latency
  status is optional (`pending` builds have none). There is no separate
  periodic tunnel-test probe yet.
- Hop variance is sampled per build within 1..=8 hops, bounded by explicit peer
  list length; explicit peers also cap outbound selection in `Pool`. Per-pool
  quantities are enforced by build cadence/timeout/lifetime limits.
- `configure_destination_idle(destination, close_idle_ms, new_dest_on_resume)`:
  the idle tick marks a destination idle once the timeout passes with no active
  snippets for that destination; idling stops new destination builds and
  periodic publication while existing tunnels expire normally. Activity from
  fixed services, TCP/UDP forwarders, SAM datagrams, streams or the public
  `note_destination_activity` hook clears idle. With `newDestOnResume=true`,
  new destination keys/encryption are generated, persistent keys saved, old
  sessions/streams/pool path state cleared and service/forwarder/client bindings
  rewritten to the new destination hash; nickname/policy/pool config moves too.
  `false` keeps the same identity. Per-destination inbound leases are capped at
  64.

## Router family policy

- Nonempty `family` (normalized lowercase, 1–68 chars `[a-z0-9._-]`) requires
  a matching P-256 certificate in `<certsdir>/family/*.crt` (default
  `<datadir>/certificates/family`) and a matching SEC1/PKCS#8 private key at
  `<datadir>/family/<family>.key`; missing/mismatched material fails startup
  with `LiveError::Family`. `Router::ensure_family_claim` adds/removes
  `family` and `family.sig` while preserving addresses/caps; `family.sig` is
  canonical I2P Base64 of ECDSA P-256/SHA-256 over `lowercase(family) ||
  ident_hash`. Refresh/resume preserve the claim; clearing `family` removes it.
- Family certificates are X.509 PEM with issuer CN `<family>.family...` and a
  P-256 SPKI; up to 128 unique names, malformed/duplicate/oversized `.crt`
  files fail closed. `trust.family` is a trimmed comma list of up to 64 unique
  names; each must have a loaded certificate at startup. `trust.enabled` now
  requires at least one trusted router or trusted family.
- Admission verifies family claims through one path: invalid signatures for a
  loaded family reject the RouterInfo before store/membership updates; unknown
  or partial claims are admitted without membership. Restored cache records
  are revalidated and invalid family claims removed. Verified membership is
  exposed via `LiveNode::peer_family`/`family_certificate_count`.
- Trust/selection treats explicitly listed `trust.routers` and verified members
  of trusted families as allowed. Outbound NTCP2/SSU2 connection attempts
  validate the supplied record's family claim; inbound NTCP2 SessionConfirmed
  validates the peer record; inbound SSU2 relies on previously verified stored
  membership. Direct sends, lookup replies/seeds/search hints, floodfill
  closest-target selection, tunnel/endpoint candidates and `connect_known_peers`
  filter through the same check. `trust.family` changes are restart-required.

## Floodfill NetDb service

- `floodfill=true` is restart-required, sets RouterInfo `caps=Uf`/`Rf` and is
  preserved across `Router::refresh`/updates and startup capability sync.
- Validated DatabaseStore records (RouterInfo, standard LeaseSet2,
  EncryptedLeaseSet2, MetaLeaseSet2) are admitted through one direct/tunneled
  handler. Encrypted/meta records use a bounded metadata lease cache (1024
  entries / 4 MiB) enforcing public flags, freshness, newer-published updates,
  stale/conflict rejection, expiry cleanup and capacity drops.
- Store reply tokens are acknowledged with direct or tunneled DeliveryStatus.
  Updated tokenized stores received by a floodfill are re-framed without the
  token and replicated to up to 3 closest trusted floodfills by current routing
  key (excluding self, stored target, source and reply gateway), adding up to 2
  next-day targets near UTC midnight; sends use direct connections or the
  exploratory outbound tunnel.
- Lookups serve standard/encrypted/meta records; Normal falls back from
  RouterInfo to LeaseSet. Floodfill misses return SearchReply hints with up to
  3 closest floodfills; exploratory lookups return up to 16 closest
  non-floodfill hints. Direct/tunneled/ECIES replies share the same answer
  path.
- Fixed-window per-second limits bound lookup replies (64/s), store forwarding
  (32 target sends/s) and reply/forward bytes (512 KiB/s). `FloodfillMetrics`
  and `RuntimeStatus`/`RouterInfo`/web status expose enabled state, metadata
  lease count, stores received/accepted/forwarded/rejected, served lookups,
  hints, rate-limited and capacity-drop counters. Transit policy is unchanged
  and loopback-tested alongside floodfill.

## Outbound-to-inbound lease delivery

- `Delivery::Tunnel(Target)` at an outbound endpoint is now dispatched:
  - same-router gateway target injects the inner I2NP message through the
    local inbound gateway registry (`gateway_message`),
  - remote gateway target wraps the message in a TunnelGateway frame and sends
    it to the gateway router.
- Added `send_to_lease(gateway, lease_tunnel, message)` to pack messages with
  `Delivery::Tunnel` through the active outbound tunnel.
- Test: A outbound tunnel through B delivers an inner Data message addressed
  to C's inbound lease at gateway B; B injects it into C's inbound tunnel and C
  receives the verified message locally.

## Live garlic/ratchet destination delivery

- Local destinations now own an IK ratchet handshake `Listener` and an
  established-session `Table`. Incoming standard LeaseSets remembered from
  NetDb supply the remote X25519 encryption key and per-lease expiry; expired
  leases are never selected, cached NetDb LeaseSets are re-adopted on lookup,
  and the remembered remote map is bounded to 4096 entries.
- `start_destination_message(local, remote, message)` initiates the NS
  handshake through the active outbound tunnel to the remote destination's
  currently unexpired leases (`Delivery::Tunnel`); `send_destination_message`
  seals a local clove in an established existing session and delivers it
  through a rotating unexpired remote inbound lease. Unconfirmed handshakes
  retry fresh NS/ephemeral/tags on the 3 s default timer until the 60 s
  deadline; inbound NS acceptance uses `ReplyFlight` for byte-identical NSR
  retransmission until established traffic confirms or the flight expires.
  Retried NS application payloads are deduplicated, and
  `destination_handshake_attempts`/`destination_reply_attempts` expose bounded
  retry counts.
- Local endpoint delivery of `Kind::Garlic` dispatches in order:
  established existing-session open, NSR reply completion/adopt, then new NS
  initiation acceptance/response. Replies and encrypted messages travel through
  outbound→gateway→inbound tunnel paths; received cloves surface via
  `take_destination_received()`.
- Test: A and B publish/fetch LeaseSets via X, complete IK handshake through
  their outbound/inbound tunnels, deliver the initiation clove, then exchange a
  second AES-ChaCha encrypted destination message (no plaintext Data forwarded).
- M58 completes the live established-session lifecycle: periodic/explicit ACK
  requests and automatic ACK-only responses, generation-bound DeliveryStatus
  token confirmation, NextKey forward/reverse rotation (explicit API plus
  proactive 7680-tag threshold/retry), termination control send/receive with
  table/mapping cleanup and fresh-handshake restart, and `Delivery::Tunnel`
  garlic cloves forwarded through the local outbound tunnel instead of being
  delivered locally. `send_destination_clove`, `request_destination_ack`,
  `request_destination_status`, `send_destination_status`,
  `terminate_destination_session` and `destination_session_status` expose the
  lifecycle; internal local DeliveryStatus cloves are consumed by receipts and
  session expiry maintenance prunes dead mappings each poll.
- M59 hardens LeaseSet lifecycle edges: withdrawn destinations are skipped by
  periodic refresh/NS attachment until explicitly republished, and withdrawal/
  republish publication timestamps advance strictly even within the same second
  while ordinary same-second refresh is not future-dated. The opt-in
  `tests/public_interop.rs` harness exercises public peer/tunnel setup, local
  LeaseSet floodfill publication, optional remote floodfill verification and a
  fresh ratchet/streaming HTTP probe (`GHOSTS_I2P_RUN_PUBLIC_TESTS=1`).

## Live streaming over encrypted destination sessions

- `LiveNode` now owns per-stream `streaming::Connection` state keyed by local
  stream ID and indexed by `(local destination, remote destination, local ID)`.
- Incoming clove `Kind::Data` payloads are decoded as streaming packets and
  routed to existing connections or accepted as new SYN connections. Non-packet
  Data cloves still surface through `take_destination_received()`.
- `stream_connect(local, remote)` carries the streaming SYN inside the initial
  ratchet handshake clove; the responder places SYN-ACK in the ratchet NSR
  reply clove, so session adoption and stream establishment share one round
  trip. `take_stream_accepted()` reports incoming connection IDs.
- `stream_write` buffers application bytes and emits MTU-sized packets as the
  sender window permits; received bytes drain through `stream_read`;
  `stream_close` / `stream_reset` propagate control packets; `stream_peer` and
  `stream_state` expose lifecycle metadata.
- Incoming packets generate gap ACK replies (highest seen sequence in
  `ackThrough` plus bounded NACK lists for missing packets) while seqn-0 pure
  ACKs do not loop or consume sequence space. Out-of-order packets are bounded
  and reassembled in order; duplicate close packets are re-ACKed; the stream
  tick retries unacknowledged packets with a 9-second RTO and bounded attempts,
  fast-retransmits NACKed packets, and resumes buffered writes when ACKs reopen
  the window.
- Test: A and B establish an encrypted destination session through X, complete
  the streaming SYN/SYN-ACK/ACK handshake, transfer a 5000-byte multi-packet
  stream A→B, send B→A bytes on the same connection, propagate CLOSE, and
  recover a deliberately dropped packet through NACK retransmission. Live
  validation against local i2pd 3.0.0 and public `blossom.i2p` is recorded in
  the latest progress-ledger entry.
- Client-service depth (M68): SAM option validation, transient destinations and
  process-wide master/subsession sharing; I2CP Mapping/Destination.h option
  matrix, HOST/DEST lookup and expires messages; HTTP/SOCKS edge matrices and
  expanded control detail are complete. Remaining limitations are SAM `STREAM
  FORWARD` and public client interoperability validation.

## Live local client service listeners

- `enable_socks_proxy(listen, local_destination)` binds a real nonblocking TCP
  listener for SOCKS5 and SOCKS4a requests. Greeting/request parsing reuses the
  offline codecs and I2P-only policy, `.i2p`/`.b32.i2p` names resolve through
  the node address book, and successful connects become raw byte relays over
  live destination streaming connections.
- `enable_http_proxy(listen, local_destination)` implements CONNECT tunnels and
  HTTP request forwarding (absolute-form and Host-based), strips hop-by-hop
  headers through the offline parser, sends bounded error pages, and relays
  bytes over streaming.
- `enable_sam(listen, local_destination)` exposes SAM v3 line commands
  HELLO/SESSION CREATE/NAMING/DEST plus live STREAM CONNECT and STREAM ACCEPT,
  mapping SAM session DESTINATIONs to local destinations and relaying stream
  bytes on the same connection after `STREAM STATUS RESULT=OK`.
- Proxy stream opens wait for a stored remote LeaseSet, trigger a bounded
  `lookup_leaseset` when needed, retry/timeout through the client tick, and
  close/reset failed streams. Client writes/reads are flushed through the mio
  poll loop with bounded buffers and cleanup on EOF/close.
- Tests: real local TCP clients through A's listeners relay bytes to B's live
  destination stream and back for SOCKS5, SOCKS4a, HTTP CONNECT plus GET
  request forwarding, and SAM v3 STREAM CONNECT/ACCEPT echo.

## Live I2CP, TCP and UDP client adapters

- `enable_i2cp(listen, local_destination)` runs the bounded I2CP framer and
  session engine on a real local TCP listener. GET_DATE, signed CREATE_SESSION,
  RECONFIGURE_SESSION, DESTROY_SESSION, HOST_LOOKUP, bandwidth limits and
  SEND_MESSAGE are handled; CREATE_SESSION only accepts identities imported as
  local destinations via `import_local_destination`. Accepted SEND_MESSAGE
  payloads are forwarded over the live encrypted destination path; inbound
  destination Data messages for a live I2CP session are encoded as bounded
  MessagePayload frame type 6 (session/message ID/length/payload) to the
  interface client.
- `enable_tcp_client_forwarder(...)` binds a real local TCP listener registered
  with the offline TcpForwarder quota/ACL engine and opens a destination stream
  for each accepted client connection. `enable_tcp_server_forwarder(...)` maps
  newly accepted destination streams to a local TCP target and relays bytes
  bidirectionally.
- `enable_udp_forwarder(...)` binds a nonblocking mio UDP socket and routes
  local datagrams through the offline UdpForwarder flow table using signed
  repliable Datagram1 payloads wrapped in the M40 Data message envelope.
  Incoming verified datagrams are decoded and returned only to matching live
  listener/remote/port flows. `send_destination_datagram(...)` exposes direct
  signed datagram send.
- Tests: real local TCP I2CP framing/session/GET_DATE/SEND_MESSAGE delivering
  an encrypted destination clove; TCP client forwarder -> server forwarder ->
  local TCP echo target round trip; UDP local client -> signed datagram ->
  remote destination -> signed reply -> local UDP client.
- Limits: encrypted/offline datagram options remain follow-up; M68 completes
  the I2CP option/lookup matrix and SAM cross-connection/option coverage (see
  the M68 section).

## Live runtime checkpoints and control uptime

- `LiveSettings::cache_save_interval` (default 300 s, zero disables; the daemon
  maps `persist.netdbinterval`, default 60 s and bounded 15..1800 s) checkpoints
  the validated NetDb RouterInfo cache through `engine.save_cache` during
  `poll_once`, in addition to the graceful-shutdown save.
- With `persist.profiles` (default true) `LiveNode` restores the bounded M24
  profile record on startup and saves it on each checkpoint and shutdown.
- With `persist.addressbook` (default true) `LiveNode` restores the M41
  address-book record on startup and saves after hosts-file loading, local
  alias removal, subscription updates, checkpoints and shutdown. Disabled
  persistence neither restores nor writes these records; corrupt existing
  records fail startup closed.
- Configured `addressbook.defaulturl`/`addressbook.subscriptions` schedule
  bounded I2P-streaming HTTP fetches on the live loop (`Content-Length`,
  chunked or close framing, gzip/`x-i2p-gzip`, 1 MiB host text/2 MiB raw cap),
  apply untrusted hosts entries transactionally, retry failed attempts after 5
  minutes and refresh successes hourly; config changes require restart.
- Config reload hot-applies `persist.profiles`, `persist.addressbook` and
  `persist.netdbinterval`; `ConfigGet` reports all three values.
- `LiveNode` now updates the Unix control `RouterInfo` response with live
  process uptime each poll while keeping the existing `live` status contract.

## Daemon client-service CLI flags

- `--socks ADDR`, `--http ADDR`, `--sam ADDR` and `--i2cp ADDR` bind the live
  client listeners from `--daemon-live` / `--daemon-init-live`; the daemon uses
  the first persisted local destination or creates one via
  `ensure_local_destination()`. Duplicate/invalid address flags fail closed.

## Live control metrics and Slint dashboard

- Added `Control::RuntimeStats` and the bounded `RuntimeStatus` JSON-RPC method
  returning version/status/uptime plus network, descriptor size, peer count,
  NTCP2 connection count, outbound/inbound tunnels, NetDb routers, streams,
  client connections and client listener count. M54 adds floodfill enabled,
  NetDb floodfill/LeaseSet counts, metadata records, forwarded stores, lookups
  and rate-limit counters to RuntimeStatus and RouterInfo.
- `LiveNode::poll_once` publishes these updated metrics to the attached control
  socket each tick.
- `ghosts_i2p_client::daemon_client::DaemonClient::runtime_status()` parses the
  response with the same bounded Unix-socket client rules.
- The Slint dashboard (`ui/dashboard.slint`, `ghosts-i2p-ui`) now displays live
  daemon state, peers, tunnel counts, NetDb routers and uptime; offline snapshots
  retain their read-only display fields and disconnected states stay explicit.

## Local i2pd reference interop and pure-Rust HTTPS reseed

- `tests/reference_i2pd.rs` is an opt-in local reference test against installed
  `/usr/bin/i2pd` (v3.0.0) inside an isolated network namespace with `8.8.8.8/32`
  assigned to loopback (`GHOSTS_I2P_RUN_REFERENCE_TESTS=1`); no public network is
  used. It validates i2pd RouterInfo parsing, NTCP2 XK handshake plus data
  decryption, and SSU2 token/Retry/Created/Confirmed handshake plus data
  decryption. i2pd config disables reseed URLs and client services and sets
  `netid=2`, `host=8.8.8.8`, `address4=8.8.8.8`, `nat=true`,
  `reservedrange=false`.
- Fixed i2pd RouterInfo rejection by publishing `router.version=0.9.71` in
  generated RouterInfo properties, and fixed the SSU2 Noise transcript order so
  `MixHash` receives the packet header concatenated with the first 16 bytes of
  decrypted `headerX` before the ephemeral key, matching i2pd.
- Added pure-Rust TLS 1.3/1.2 reseed transport (`src/reseed_tls.rs`): `rustls`
  0.23.43 with a local `CryptoProvider` (X25519, ChaCha20-Poly1305/SHA-256,
  SHA-256/HMAC/HKDF from reviewed RustCrypto/dalek crates), `rustls-webpki` +
  `webpki-roots` for X.509 chain/hostname/validity verification, and
  public-key-only RSA PKCS#1/PSS, Ed25519 and NIST P-256/P-384/P-521 ECDSA
  certificate verification. TLS 1.2 uses RFC 7905 ECDHE-RSA/ECDSA
  ChaCha20-Poly1305/SHA-256 suites. No `ring`, AWS-LC or native TLS backend is
  enabled; unsupported curves/suites fail closed.
- `LiveNode::import_reseed_url` and CLI `--reseed-url` fetch an HTTPS SU3 archive
  through `fetch_https_su3_verified` (URL/SSRF/redirect policies and bounded
  attempts/sizes preserved), verify it with the `--certs` SU3 trust store, admit
  routers and then dial stored peers. `tests/reseed_tls.rs` adds opt-in local
  OpenSSL TLS 1.3 RSA/Ed25519/ECDSA and TLS 1.2 RSA/ChaCha20-Poly1305 interop
  tests, including untrusted-root rejection. Known-answer RSA PKCS#1/PSS,
  Ed25519 and provider metadata tests run in the default suite.

## Remaining work

- Local loopback i2pd interop is automated. An explicitly authorized public
  live pilot reached public NTCP2 peers, 3+3 two-hop tunnels, completed
  destination streaming to a local i2pd 3.0.0 server and public `blossom.i2p`,
  and fetched full HTTP bodies through both HTTP and SOCKS5 proxies. It also
  showed remaining public gaps: fresh ratchet NS to `stats.i2p` received no
  NSR within 30 s; M59 now adds automatic fresh NS/NSR retry, payload
  deduplication and an opt-in public probe, but that public validation pass has
  not yet been rerun, and older DSA/SHA1 sites and broad SSU2/Java I2P
  interoperability remain unvalidated.
  Local destination LeaseSets now publish to closest stored floodfills via
  outbound tunnels and refresh periodically, with loopback coverage; live
  remote floodfill storage/lookup verification remains open. Ghosts-I2P now
  implements the floodfill router service (M54, `floodfill=true`) with loopback
  store/serve/forward/hint coverage; public remote-floodfill calibration remains
  external. Offline tests still never contact the public network. M56 encrypted LeaseSet authorization,
  `leaseSetPrivKey` remote decryption and nicknames are implemented and
  loopback-tested; M57 isolated per-destination tunnel pools, variance/latency
  filters and idle/newDestOnResume rebuild are also implemented and
  loopback-tested. Direct `.b33.i2p` blinded-name resolution and encrypted
  LeaseSet lookup are implemented under M65 (see below); M68 completes the
  SAM/I2CP/HTTP/SOCKS option maps and control detail.
- Public-network HTTPS reseed validation, real controlled UPnP/NAT-PMP gateway
  tests, actual systemd/KDE user-session installation and remaining
  public-network deployment checks remain external gates. TLS 1.3/1.2 local
  interop covers RSA, Ed25519 and ECDSA chains; TLS 1.2 local interop covers
  RSA ChaCha20-Poly1305.
- Full-parity router/daemon features are complete: legacy DSA/ECDSA/RSA
  identities and offline signing (M63), GOST Streebog/R 34.10 and ML-KEM with
  PQ Noise/NTCP2/SSU2/ratchet integration (M67), legacy ElGamal/ECIES-P256
  precomputation (M64), B33 offline keys/blinded-name runtime (M65), client
  option matrices/I2PControl detail (M68), BOB (M62), Yggdrasil mesh
  transport/reseed (M66), torrent service (M61) and the other M54–M68 modules.
  Configurable `ntcp2.version=2..5`/`ssu2.version=2..4` select ML-KEM hybrid
  transports (defaults remain 2; SSU2 ML-KEM-768 needs >=1258 MTU budget) and
  a live loopback test exercises both PQ transports. Public PQ peer
  interoperability, public-network/security/install validation and remaining
  M69 Slint UI polish remain external or partial gates.
- Configuration catalog classification is complete (177 supported / 0 deferred
  / 16 rejected aliases); remaining runtime activation is intentionally
  fail-closed only where not yet implemented. Floodfill (M54), router-family policy (M55),
  per-service tunnel pools (M57), live ratchet rotation/ACK/status/reply-tunnel
  lifecycle (M58), live destination/handshake/streaming/lease hardening (M59),
  web console/i18n (M60), legacy ElGamal precomputation/ECIES-P256 blocks (M64),
  B33 offline keys/blinded naming (M65), client option matrices/I2PControl
  detail (M68), BOB command/tunnel service (M62), Yggdrasil mesh
  transport/reseed (M66), legacy identity/GOST/PQ (M63/M67) and Slint polish
  (M69 partial) are tracked per module.


## M62 BOB command service and bridges

- `LiveNode::enable_bob(listen)` exposes the `BOB 00.00.10` command listener
  with bounded sessions backed by live destinations and the `BobBackend`
  implementation. `bob.enabled`/`bob.address`/`bob.port` are restored in the
  main config catalog (193 names / 177 supported) and daemon startup.
- Standard BOB tunnels create persistent named local destinations and bridge
  local TCP clients (destination address line then payload) through encrypted
  destination streams to remote BOB outbound local targets (optional remote
  destination preamble unless `quiet=true`). SOCKS/HTTP proxy tunnel types use
  per-destination listeners over the existing bounded proxy engines. Lookup
  resolves address-book/direct/cached LeaseSets and status/list/stop/clear
  lifecycle is retained across command connections; service snapshots report
  BOB and BOB proxy listeners.
- Tests cover offline BOB command/option matrices, live standard tunnel relay
  with LeaseSet exchange and live SOCKS proxy lifecycle. See [M62](M62.md).

## M66 Yggdrasil mesh transport and reseed

- `meshnets.yggdrasil=true` activates Yggdrasil mesh support. Live startup uses
  explicit `meshnets.yggaddress` or auto-detects a local `0x02xx`/`0x03xx`
  IPv6 mesh address. Published NTCP2 RouterInfo entries carry a validated mesh
  address alongside clearnet NTCP2 (or as the mesh-only NTCP2 endpoint), and
  protocol address validation accepts the mesh IPv6 range while continuing to
  reject private/loopback/test/translation ranges.
- `reseed.yggurls` uses bounded mesh-only plain-HTTP fetching with the same
  redirect/retry/body limits and SU3 signer verification as HTTPS reseed; the
  daemon live reseed path wires configured mesh URLs and certificates.
- Tests cover config activation/validation, mesh address protocol validation,
  fake-transport mesh URL/redirect policy, plaintext transport host restrictions
  and live clearnet+mesh RouterInfo coexistence/publication. See [M66](M66.md).

## M68 client matrices and I2PControl detail

- SAM sessions are tracked in a process-wide `sam_sessions` registry: a
  master connection owns its master/subsession IDs, and any other SAM TCP
  connection can connect/accept/send datagrams by ID. Closing the owner removes
  its sessions. `SESSION CREATE` with a missing/`TRANSIENT` destination creates
  a transient local destination; `SILENT=true` suppresses successful stream
  status replies. Offline/live option validation enforces SAM 3.3 gating for
  MASTER/ADD, bounded known values and modern `DEST GENERATE` key material.
- I2CP parses bounded standard Mapping options into retained session options,
  validates the pinned Destination.h inventory (plus message reliability,
  leaseSetEncType, closeIdleTime/newDestOnResume), applies live destination
  policy/idle on create/reconfigure and implements reference-format
  HOST_LOOKUP/DEST_LOOKUP replies from registered local identities and the
  connection-time address book.
- HTTP validates Host/URI agreement, fragments/targets/labels and dynamic
  Connection header tokens; SOCKS maps parse/policy errors to proper SOCKS5
  reply codes. `ClientServicesInfo` includes `SAMUDP`/`ServiceCount`/
  `ServiceList`, destination/service `info` actions return bounded details, and
  `ConfigGet` adds read-only service/addressbook/NTP/legacy/floodfill flags.

## SAM UDP forwarding, master sessions, CLI stop and SNTP/UI controls

- SAM live listener now supports `STYLE=MASTER` plus destination-inheriting
  `SESSION ADD`, and optional UDP forwarding (`--sam-udp`,
  `LiveNode::enable_sam_udp`). Datagram/raw sessions with `HOST`/`PORT` send and
  receive UDP frames to/from their local target; client-to-SAM UDP frames use
  `<sessionID> <destination> [FROM_PORT=.. TO_PORT=..]\n<payload>`. Live test
  covers MASTER/ADD and UDP datagram round trip both ways.
- NTP servers enabled through `nettime.enabled` and at least three
  `nettime.ntpservers` now run the M03 SNTP supervisor inside the live poll
  loop and adjust protocol wall timestamps within bounded consensus.
- `ghosts-i2p --stop` sends an authenticated/local `RouterManager Shutdown` request
  to the default daemon socket; `contrib/ghosts-i2p.service` uses it as `ExecStop`.
- Control RuntimeStatus now reports client-service/forwarder/SSU2/address-book
  metrics and the Slint Commands tab shows them with a shutdown control.
- HTTPS I2PControl listener: `--i2pcontrol-tls ADDR --i2pcontrol-cert FILE
  --i2pcontrol-key FILE`, configured via `i2pcontrol.*` (relative cert/key paths
  resolve against the live data directory), or `LiveNode::enable_control_tls`
  serves bounded
  HTTP POST JSON-RPC over the pure-Rust TLS 1.3 provider. Certificates can be
  Ed25519 or RSA PEM chains; RSA-PSS signing is implemented with `num-bigint`.
  Local loopback tests verify Ed25519 and RSA chains with authenticated
  `Authenticate` + `RouterInfo` requests and wrong-password rejection.
- I2PControl `LocalDestinationInfo` now returns live local-destination b32/
  alias addresses, LeaseSet type/encryption metadata and stream sent/received
  counters; the Slint Commands tab displays the live bandwidth limit and applies
  new KiB/s settings through `NetworkSetting`/`DaemonClient::network_setting`.
- `ConfigGet`/`RouterManager Reload` let the daemon expose a redacted config
  snapshot and re-read its `--config` file. Restart-safe changes apply live:
  bandwidth updates the engine/token bucket, log level updates the control log
  threshold, SNTP enable/servers/interval rebuilds and re-registers the live
  supervisor (disabling resets the protocol offset), and transit share
  disables/enables the live transit registry. Restart-required changes are
  rejected atomically. `RouterManager Restart`/`DaemonClient::restart` and
  `ghosts-i2p --restart` request a managed restart (daemon exits 75 for systemd
  `Restart=on-failure`). Slint wiring for config editing remains UI-04.
- UI-01 control core: monotonic `StateSnapshot` revisions with bounded router/
  stats/config/destination/peer/service/tunnel/log sections, `Since` unchanged
  replies, and a bounded `LogsTail` ring fed by control actions plus startup,
  bandwidth, reload and NTCP2 session events. Live peer/service status lists
  feed the snapshot (peer country stays `Unknown` pending offline GeoIP).
- Service status snapshots now include full listener address, local destination,
  target, ACL summary and connection cap for SOCKS/HTTP/SAM/SAM-UDP/I2CP and
  TCP client/server/UDP forwarders.
- Local deployment validation now checks the systemd unit/desktop contract and
  runs the binary lifecycle across init-live, restart (exit 75), resume and stop
  with control-socket cleanup; actual systemd/KDE user-session installation
  remains environment-specific.
- Live SSU2 NAT support: `start_ssu2_relay` sends RelayRequest through Bob,
  Bob forwards RelayIntro with Alice RouterInfo to Charlie, Charlie verifies the
  Alice signature and returns RelayResponse plus HolePunch, Bob forwards the
  response to Alice, and Alice verifies Charlie's `RelayAgreementOK` signature
  and connects after introduction with the returned token. `start_ssu2_peer_test`
  sends PeerTest msg1 to Bob, which relays msg2 to a Charlie session; Charlie
  signs msg3/msg5, Alice verifies msg4/msg5 and exchanges msg6/msg7 through
  intro-key-encrypted out-of-session packets, marking Reachable on completion.
  Loopback tests cover both flows including relayed I2NP data after introduction.
  Published SSU2 addresses now advertise i2pd-compatible `caps=BC` (peer-testing
  and introducer) and published RouterInfo entries carry global `caps=R` rather
  than unreachable `U`; relay tag requests require transit share > 0 and Charlie
  selection checks the remote SSU2 testing capability. The opt-in local i2pd
  loopback reference test additionally validates PeerTest msg1/msg4 NoCharlie
  and RelayRequest/RelayResponse code 5 against `/usr/bin/i2pd`.
- Tunnel detail/actions: snapshot `TunnelEntries` exposes outbound active/
  building and inbound ready/building entries (direction, state, first-hop hash,
  hops, age, tunnel ID); `Tunnels rebuild` drains/recreates the outbound pool
  and clears inbound pools, with outcomes logged. Slint Tunnels page shows the
  list and a Rebuild pools action.
- Peer control: `Peers` actions `list`/`disconnect`/`connect`/`reconnect`
  validate full 64-hex router hashes, close matching NTCP2/SSU2 sessions, or
  dial stored RouterInfo endpoints, logging outcomes. Peer snapshots include
  RouterInfo `caps`, `version` and address count for the filtered Slint peer
  view. `Lookup` actions (`Kind` router/leaseset, 64-hex `Key`, bounded queue)
  start iterative RouterInfo or LeaseSet lookups and log outcomes; the Network
  page exposes a Lookup action beside peer controls. `Reseed` `Path` actions
  import an operator-selected daemon-local signed SU3 archive using the
  `--certs` trust directory, logging imported router counts or failures; the
  Settings page exposes a confirmed Import SU3 action.

- Service lifecycle: ClientServices stop/start/update actions keep stopped
  service specs (SOCKS/HTTP/SAM/I2CP/SAM-UDP/TCP/UDP) visible in snapshots as
  disabled, restart them on start, and update active/dormant services by
  rebuilding with the same local destination and rolling back on bind failure.
  Slint Services page exposes Stop/Start/Update controls.
- Destination control: `Destinations` actions create persisted local
  destinations, publish LeaseSets to connected peers, and remove unused local
  destinations (rejecting active streams or bound services and cleaning local
  host aliases). Snapshot destination records include aliases, LeaseSet
  metadata and stream byte counters; Slint Destinations page lists them with
  Create/Publish/Withdraw/Remove/Import controls. Import accepts an explicit
  daemon-local bounded key file (455-byte binary record or I2P Base64) and logs
  only the public address; withdraw publishes a zero-lease immediate-expiry
  standard LeaseSet2.
- Peer-derived time: SSU2 handshakes expose authenticated remote DateTime
  seconds; with `nettime.frompeers` enabled (default true), offsets >15s from
  distinct peers feed a bounded quorum-3 `TimeAdjuster` (handshake skew limit
  remains 60s) and apply when no NTP offset is active.
- Exploratory tunnel pool config: the daemon reads
  `exploratory.inbound.length`, `exploratory.outbound.length`,
  `exploratory.inbound.quantity` and `exploratory.outbound.quantity` (defaults
  2/2/3/3) and applies separate inbound/outbound hop counts and pool quantities
  when constructing `LiveNode`; changes are restart-required in reload/config
  apply classification. `LiveSettings::inbound_hops` defaults to reusing the
  outbound hop count for compatibility.
- Config editor API: `ConfigValidate` previews valid/diff/restart status for
  log level, bandwidth, transit share, SNTP fields and listener
  `Port`/`Ipv4`/`Ipv6` (the latter three are restart-required and rejected by
  `ConfigApply` without queueing); `ConfigApply` queues a live-only proposal
  applied in the poll loop through the atomic live-apply path, writes the
  config file atomically when configured (rolling back the previous file on
  failure) or applies in-memory otherwise. Restart-required proposals with a
  configured path are written atomically for the next restart and report
  `configuration saved; restart required` without mutating live listeners. Slint Settings exposes Validate,
  Apply and Reload with separate feedback lines and Port/IPv4/IPv6 fields.
- Dynamic client-service control: `ClientServices` add/remove actions are
  queued through `Control` and applied in the live poll loop. Fixed proxies
  (SOCKS/HTTP/SAM/I2CP/SAM-UDP) and TCP client/server or UDP forwarders can be
  added with validated listen/target parameters or removed (deregistering their
  listener/socket cleanly); live StateSnapshot service entries and log events
  update automatically.
- Offline GeoIP country attribution: the daemon embeds a local DB-IP Lite
  country range database (CC BY 4.0) by default, so peer and NetDb country flags
  work with no network lookup or setup. `--geoip DIR` (or Settings `GeoIp`
  load/clear) can override it at runtime with an operator-supplied MaxMind
  GeoLite2 Country CSV directory (locations + IPv4/IPv6 blocks) using bounded
  parsing and longest-prefix lookup. Private/loopback/reserved addresses always
  report `Unknown`; no DNS/HTTP lookup occurs. Peer snapshots
  carry `country` (ISO) and `countryName`; `GeoIPStatus` reports configured/
  loaded/prefix/country counts and unavailability never blocks routing. The UI
  parses peers and shows a country badge plus aggregate country summary on the
  Network page.
- Remaining: UI-03..07 full-control/rich-presentation desktop slices (service/
  destination actions, config editor, peer/tunnel tables and map polish,
  accessibility/log filtering, perf/packaging), actual systemd/KDE user-session
  installation, and public-network validation.

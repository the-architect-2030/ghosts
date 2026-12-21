# Configuration

Ghosts-I2P uses a bounded configuration parser rather than silently accepting every
upstream i2pd option. The supported schema is documented in [M04](../M04.md);
the raw catalog is tracked in `crates/ghosts-i2p-core/src/config/catalog.txt`.

## File format and precedence

Main configuration uses INI-like sections and `key=value` entries. CLI options
such as `--listen`, `--advertise`, `--config` and `--dial-peers` select startup
behavior and override defaults for the live operation. All 193 catalog names
are classified: **177 supported**, **0 deferred**, and **16 rejected legacy
aliases**. Unknown keys, rejected aliases, compatibility settings whose runtime
is not activated, and invalid values fail closed with a diagnostic instead of
being ignored. Secret values are not echoed in status/diagnostic responses.

Validate a config file before starting:

```bash
./target/release/ghosts-i2p --check-config < ghosts-i2p.conf
```

## Supported main options

The current supported set (177 keys) is grouped by purpose:

| Group | Keys |
| --- | --- |
| Router identity/network | `datadir`, `conf`, `host`, `address4`, `address6`, `ifname`, `ifname4`, `ifname6`, `family`, `service`, `reservedrange`, `nat`, `stan`, `daemon`, `netid`, `ipv4`, `ipv6`, `port`, `floodfill`, `unix.handle_sigtstp` |
| Tunnel config | `tunconf`, `tunnelsdir` |
| Transports | `ntcp2.enabled`, `ntcp2.published`, `ntcp2.port`, `ntcp2.addressv6`, `ntcp2.proxy`, `ntcp2.version`, `ssu2.enabled`, `ssu2.published`, `ssu2.port`, `ssu2.mtu4`, `ssu2.mtu6`, `ssu2.proxy`, `ssu2.firewalled4`, `ssu2.firewalled6`, `ssu2.version` |
| Logging/process | `loglevel`, `log`, `logfile`, `logclftime`, `pidfile` |
| NAT | `upnp.enabled`, `upnp.name` |
| Address book | `addressbook.enabled`, `addressbook.defaulturl`, `addressbook.subscriptions`, `addressbook.hostsfile` |
| Client listeners | `sam.enabled`, `sam.address`, `sam.port`, `sam.portudp`, `sam.singlethread`, `bob.enabled`, `bob.address`, `bob.port`, `i2cp.enabled`, `i2cp.address`, `i2cp.port`, `i2cp.singlethread`, `i2cp.inboundlimit`, `i2cp.outboundlimit` |
| I2PControl | `i2pcontrol.enabled`, `i2pcontrol.address`, `i2pcontrol.port`, `i2pcontrol.password`, `i2pcontrol.cert`, `i2pcontrol.key` |
| Proxy listeners | `httpproxy.enabled`, `httpproxy.address`, `httpproxy.port`, `socksproxy.enabled`, `socksproxy.address`, `socksproxy.port` |
| Proxy destination policy | `httpproxy.keys`, `socksproxy.keys`, `httpproxy.outproxy`, `socksproxy.outproxy.enabled`/`outproxy`/`outproxyport`, `httpproxy.addresshelper`, `httpproxy.senduseragent`, `httpproxy.signaturetype`, `socksproxy.signaturetype`, proxy/shared `i2cp.leaseSetType`/`leaseSetEncType`/`leaseSetPrivKey`, `httpproxy.*`/`socksproxy.*` `inbound`/`outbound` length/quantity/variance, `latency.min`/`max`, `i2p.streaming.maxOutboundSpeed`/`maxInboundSpeed`/`profile`/`maxWindowSize`, `i2cp.closeIdleTime`/`newDestOnResume`, and `shareddest.inbound`/`outbound` length/quantity, `i2cp.leaseSetType`/`leaseSetEncType`, `i2p.streaming.profile` |
| Local web console | `http.enabled`, `http.address`, `http.port`, `http.auth`, `http.user`, `http.pass`, `http.strictheaders`, `http.hostname`, `http.webroot`, `http.lang`, `http.showTotalTCSR`, `http.theme` |
| Operation | `bandwidth`, `share`, `notransit`, `limits.coresize`, `limits.openfiles`, `limits.zombies`, `limits.transittunnels` |
| Reseed | `reseed.verify`, `reseed.threshold`, `certsdir`, `reseed.file`, `reseed.zipfile`, `reseed.proxy`, `reseed.urls`, `reseed.yggurls`, `reseed.followredirect` |
| Time/SNTP | `nettime.enabled`, `nettime.frompeers`, `nettime.ntpsyncinterval`, `nettime.ntpservers` |
| Persistence | `persist.profiles`, `persist.addressbook`, `persist.netdbinterval` |
| Trust policy | `trust.enabled`, `trust.routers`, `trust.hidden`, `trust.family` |
| Compatibility/mesh | `precomputation.elgamal`, `meshnets.yggdrasil`, `meshnets.yggaddress`, `insomnia`, `close`, `openbsd.pledge_file`, `openbsd.unveil_file`, `openbsd.unveil_enabled`, `openbsd.pledge_enabled` |
| Exploratory tunnels | `exploratory.inbound.length`, `exploratory.outbound.length`, `exploratory.inbound.quantity`, `exploratory.outbound.quantity` |

Key behavior:

- `http.enabled=true` (default false) starts the bounded local status console
  at `http.address:http.port` (default `127.0.0.1:17070`). `http.auth=true`
  requires a nonempty `http.pass` and enables Basic authentication with
  `http.user`. `http.strictheaders`/`http.hostname` enforce Host checking, and
  `http.webroot` mounts the status page prefix (default `/`).
  `http.lang` accepts bounded built-in languages `english`, `german`,
  `spanish`, `french`, `italian` and `russian` (unknown names fail closed;
  `http.showTotalTCSR=true` adds outbound tunnel-build success totals to the
  status page; `http.theme` accepts `light`/`dark`). Only GET/HEAD are served;
  pages cover status, client tunnels/services, peers, logs and read-only
  configuration.
- `httpproxy.outproxy=http://outproxy.i2p[:port]` routes clearnet HTTP targets
  through that I2P destination with absolute-URI requests; I2P targets remain
  direct and outproxy CONNECT requests are passed through.
- `httpproxy.keys`/`socksproxy.keys` (default `transient-proxy`) choose a
  non-persisted transient destination for configured proxy services, use the
  shared persistent destination for `shareddest`, or load a bounded raw/Base64
  destination key file and reuse its persisted destination.
- Proxy and shared-destination tunnel/streaming keys select destination policy
  defaults (proxies 3 hops/5 tunnels/profile 1; shared destination 3 hops/3
  tunnels/profile 2, window 512). The streaming window/profile and
  maxOutboundSpeed/maxInboundSpeed byte caps are applied to live streams on that
  destination; hop/quantity/variance/latency values configure an isolated
  destination tunnel pool, and closeIdleTime/newDestOnResume stop/resume builds
  and optionally rotate the destination identity on resume.
  `i2cp.dontPublishLeaseSet=true` builds unpublished LeaseSet2 records and causes
  publication attempts to fail closed.
  `newDestOnResume=true` requires nonzero `i2cp.closeIdleTime`; lease-set crypto
  accepts standard LS2 `3` and ECIES X25519 `4` only.
- `httpproxy.addresshelper` (default true) supports `?i2paddresshelper=` host
  registration for `.i2p` requests (the helper parameter is removed before
  forwarding); `httpproxy.senduseragent` (default false) strips client
  User-Agent headers unless enabled.
- Proxy crypto compatibility keys validate the fixed Ed25519/LS2/ECIES model:
  `signaturetype=7`, `i2cp.leaseSetType=3`, `i2cp.leaseSetEncType` containing
  only `0`/`4` and at least `4`, and empty `i2cp.leaseSetPrivKey`; other values
  fail with `UnsupportedOption`.
- `httpproxy.enabled=true` / `socksproxy.enabled=true` (default true, matching i2pd) start the
  local HTTP/SOCKS proxy listeners at the configured address/port; CLI
  `--http`/`--socks` override these endpoints. `socksproxy.outproxy.enabled=true`
  relays clearnet SOCKS4a/5 CONNECT requests through the configured local
  SOCKS5 upstream proxy (`socksproxy.outproxy`, default `127.0.0.1`, and
  `socksproxy.outproxyport`, default 9050) with mapped replies while
  `.i2p`/`.b32.i2p` targets continue direct routing; `false` keeps I2P-only
  policy.
- Compatibility-gated settings are parsed and validated but fail closed on
  activation where noted below (for example `meshnets.yggdrasil=true`).
  `precomputation.elgamal=true` activates the bounded fixed-base ElGamal
  precomputation API (restart-required), `floodfill=true` (default true)
  activates the bounded floodfill NetDb service and nonempty `family` activates
  signed router-family claims (M55).
- `reservedrange=true` is default and rejects reserved/private/loopback
  RouterInfo endpoints. `reservedrange=false` admits loopback/private/link-local
  reserved endpoints for controlled local networks (still rejecting unspecified,
  broadcast and multicast addresses) across local record construction, NetDB
  admission/restore, NTCP2/SSU2 handshakes and live dialing/tunnel selection;
  use it only for local/private deployments and restart after changing it.
  `conf` preserves an optional config-path string; `family=` accepts empty or
  a lowercase family name (1–68 bytes `[a-z0-9._-]`) and requires matching
  P-256 certificate/key material at startup for signed RouterInfo claims.
  `service`, Windows-only `insomnia`/`close` (`ask`/`minimize`/`exit`)
  and OpenBSD `openbsd.*` keys are validated and preserved as platform
  compatibility settings without applying foreign-platform behavior on Linux.
  `floodfill=true` (default true) advertises `caps=f`, stores/serves/forwards
  RouterInfo, standard/encrypted/meta LeaseSets and bounded lookup hints with
  storage and per-second rate budgets and metrics (restart-required). `unix.handle_sigtstp=true`
  enables reviewed SIGTSTP/SIGCONT
  handling: SIGTSTP disconnects router transports and SIGCONT restores tunnel
  pools/auto-dial while local control/client listeners stay bound; default
  `false` leaves normal OS signal behavior.
- `daemon=true` backgrounds the live daemon after configuration and process
  limits are validated; systemd/foreground service operation keeps the default
  `false`.
- `host` sets the external public IP used to derive advertised NTCP2/SSU2
  endpoints when `--advertise` is absent; `IP:PORT` (or `[IPv6]:PORT`) sets
  the external advertised port for both transports. When `port` is unset, local
  listeners also adopt that port so external and internal ports match (default
  `51777` both ways); an explicit `port`/`ntcp2.port`/`ssu2.port` can still
  translate a different external port. `nat=false` falls back to
  `address4`/`address6`. `address4` binds the IPv4 listener; `address6` is for
  IPv6-only binding (`ipv4=true` with `address6` is rejected). NAT-discovered
  UPnP/NAT-PMP IPv4 addresses are auto-published only when `nat=true` and no
  explicit advertised endpoint is configured. `ifname` derives
  an unset `address4`/`address6` from a Linux interface at startup, with
  `ifname4`/`ifname6` per-family overrides; failure to find the interface
  address fails startup. `stan=true` suppresses local address publication and
  allows first init without `--advertise`.
- `tunconf` names a bounded client/tunnel config file and `tunnelsdir` loads
  sorted `*.conf` regular files from a directory (up to 128 files, 512 KiB
  combined). CLI `--clients-config` overrides `tunconf`; directory files still
  load. Cross-file duplicate sections/conflicts and symlinks fail closed.
  Client/server sections accept all 34 Destination.h parameter names (with bare
  or numeric `.nnn` DH/PSK client groups); streaming/tunnel policy,
  `i2cp.dontPublishLeaseSet`, `crypto.ratchet.inboundTags` (24–800 receive tag
  window), explicit/trusted peers, inbound/outbound ordering keys, nicknames,
  encrypted LeaseSet2 type 5 with auth type 0/1/2 and client DH/PSK keys, and
  `i2cp.leaseSetPrivKey` remote decryption are applied with isolated
  per-section destination tunnel pools; client idle/newDestOnResume policy is
  applied per section, with `i2p.streaming.maxConcurrentStreams`,
  `maxConnsPerMinute`, `maxResends` and `answerPings` active in live streams.
  Legacy `crypto.tagsToSend` and unused `crypto.ratchet.outboundTags` are
  validated compatibility policy; `i2p.streaming.initialAckDelay` is retained
  without a delayed-ACK timer.
- `loglevel` defaults to `info`. `log` selects `stdout`, `file` (requires
  `logfile`) or `syslog` (`/dev/log`); default/empty uses `logfile` when set and
  otherwise writes logs to stdout so foreground development runs show live
  activity in the terminal. `stdout`/`syslog` with `logfile` are rejected
  instead of silently ignoring one setting.
- `logfile` appends redacted daemon logs to a private regular file (0600);
  symlink/non-regular targets are rejected. `logclftime` selects UTC CLF-style
  full date/time lines instead of `HH:MM:SS`. `pidfile` writes the live daemon
  PID to a private 0600 regular file and cleans it up on exit (symlink/non-
  regular targets rejected).
- `ntcp2.enabled=false` disables the NTCP2 TCP listener; `ntcp2.proxy` routes
  outbound NTCP2 through a validated HTTP CONNECT or unauthenticated SOCKS5
  proxy and suppresses publication; `ntcp2.published=false` removes NTCP2 from
  the local RouterInfo; `ntcp2.port` overrides `port` for NTCP2.
  `ntcp2.addressv6` replaces the advertised IPv6 host literal, and
  `ntcp2.version` accepts only standard version 2 (PQ 3–5 fail closed).
- `ssu2.enabled=true` (default true, matching i2pd) starts SSU2 UDP using
  `ssu2.port` or the standard port fallback. `ssu2.published=false` suppresses
  its advertised address. `ssu2.mtu4`/`ssu2.mtu6` accept 0 (built-in 1200) or
  1280–1500 and are advertised/used for datagram limits.
  `ssu2.firewalled4`/`ssu2.firewalled6` force reported reachability to
  firewalled. `ssu2.version` accepts only standard version 2. `ssu2.proxy=`
  accepts empty or an unauthenticated SOCKS5 `socks://`/`socks5://` URL; the
  live runtime performs SOCKS5 UDP ASSOCIATE and relays SSU2 datagrams through
  the proxy, reconnecting the association on loss. HTTP and other schemes fail
  validation.
- `sam.enabled=true` (default false) configures the SAM
  TCP/UDP listener; `i2cp.enabled=true` (default false) configures I2CP.
  `sam.singlethread`/`i2cp.singlethread` accept only `true` in Ghosts-I2P'
  single-event-loop runtime; `false` fails closed. `i2cp.inboundlimit` and
  `i2cp.outboundlimit` (KB/s, 0 = router bandwidth) are returned in I2CP
  `BandwidthLimitsMessage`.
- `i2pcontrol.enabled=true` (default false) starts the HTTPS I2PControl listener
  at `i2pcontrol.address:i2pcontrol.port` using certificate/key files (default
  names `i2pcontrol.crt.pem`/`i2pcontrol.key.pem`, relative to the live data
  directory). The default password is the i2pd-compatible `itoopie`; change it
  before binding beyond loopback. CLI TLS flags override address/cert/key and
  `GHOSTS_I2P_CONTROL_PASSWORD` overrides the password.
- `addressbook.enabled=false` keeps the local address book empty (b32/literal
  destinations still work); `addressbook.hostsfile` loads a bounded local hosts
  file at live startup unless `--hosts` is given. `addressbook.defaulturl`
  and `addressbook.subscriptions` (up to 16 unique comma-separated
  `http://*.i2p[:port]/path` URLs) default to the i2pd b32 hosts URL and
  `http://reg.i2p/hosts.txt` (explicit empty values clear them) and schedule
  bounded I2P-streaming HTTP fetches over the shared persistent destination;
  responses are parsed as untrusted hosts updates (1 MiB host text max,
  gzip/chunked supported), persist when `persist.addressbook=true`, retry after
  failed attempts and refresh hourly.
- `upnp.enabled=true` (default false) runs bounded SSDP discovery, maps the NTCP2 TCP and SSU2 UDP
  listeners through a validated private UPnP gateway and, when `nat=true` with
  no explicit `--advertise`/`host`, publishes the discovered public IPv4 for
  both NTCP2 and SSU2 (refreshing/republishing when it changes; explicit
  advertised endpoints take precedence and non-public addresses are ignored).
  `upnp.name` sets the mapping description (default `Ghosts-I2P`). If UPnP discovery
  fails, Ghosts-I2P attempts NAT-PMP automatically on a private IPv4 default-route
  gateway; failures log a warning and startup continues unpublished/local.
- `limits.coresize` (KB) and `limits.openfiles` set daemon process soft
  limits when nonzero; values above the existing hard limit fail startup instead
  of being silently clamped. `limits.zombies` accepts 0..=100 percent (up to six
  decimal places) and pauses periodic NetDb expired-entry cleanup while the
  outbound tunnel-build success rate is below that threshold; 0 disables the
  pause.
- `share` controls transit participation; `share=0` or `notransit=true`
  disables transit. `limits.transittunnels` bounds active transit tunnels
  (default 3500, range `2..=25000`).
- `nettime.ntpservers` defaults to i2pd's `0..3.pool.ntp.org` list; an explicit
  empty value clears it. `nettime.enabled=true` requires at least three servers.
- `reseed.verify=false` is rejected as an unsafe security downgrade (stricter
  than i2pd's raw `Config.cpp` default).
- `certsdir` optionally overrides trusted SU3 signer certificates; when unset
  the bundled 19 i2pd signer certificates are used. `reseed.file` may be a local
  signed SU3 path or an `https://` URL and is imported during live startup when
  CLI `--reseed`/`--reseed-url` is absent. Non-HTTPS URL schemes are rejected;
  explicit `--certs`/`certsdir` overrides bundled trust rather than being
  required.
- `reseed.zipfile` loads a bounded local ZIP of individually self-signed
  RouterInfos when `reseed.file` is absent; every record is checked for
  signature/network/age and archive limits. It has no SU3 bundle signature or
  network fetch; URL values are rejected. If both local file keys are set,
  `reseed.file` takes precedence.
- `reseed.proxy` routes HTTPS reseed downloads through an HTTP CONNECT proxy
  (`http://[user:pass@]host[:port]`, default 80) or unauthenticated SOCKS5 proxy
  (`socks://`/`socks5://host[:port]`, default 1080). TLS certificate/hostname
  verification still applies end-to-end; SOCKS credentials and malformed proxy
  URLs are rejected.
- `reseed.threshold` (default 25) skips startup reseed when the store already has
  at least that many validated routers; known-peer dialing still runs.
- `reseed.urls` supplies up to 32 unique comma-separated `https://` URLs tried
  in order when no CLI/file source is configured, defaulting to the 19 i2pd
  mirror bases (base mirrors get `i2pseeds.su3` appended; explicit `.su3` URLs
  are used as-is). All share explicit or bundled i2pd certificate trust; an
  explicit empty `reseed.urls=` disables URL reseed attempts. If all attempts
  fail, startup logs a warning and continues with the local database.
  `reseed.followredirect` defaults `false` (reject redirects); `true` permits up
  to three HTTPS hops with redirect targets revalidated.
- `persist.*` flags default to enabled where documented; `persist.netdbinterval`
  is bounded to `15..=1800` seconds (default 60).
- `nettime.frompeers` enables bounded SSU2 peer-derived time consensus when
  authenticated handshake timestamps have sufficient distinct-peer agreement;
  SNTP takes precedence when active.
- `trust.routers` is a nonempty list of unique canonical Base64 RouterHashes
  (up to 64, nonzero). `trust.enabled=true` requires at least one trusted
  router or trusted family.
- `trust.hidden=true` requires enabled trust; hidden mode suppresses local
  RouterInfo publication and lookup stores.
- `trust.family=` accepts a comma-separated list of up to 64 unique family
  names (normalized lowercase); each needs a loaded certificate under
  `<certsdir>/family/*.crt` and grants trust to routers with verified family
  claims. `family=<name>` needs `<datadir>/family/<name>.key` matching the
  loaded certificate; missing/mismatched material fails startup.
- `precomputation.elgamal=false` is accepted and `true` activates the bounded
  legacy fixed-base table (restart-required); `meshnets.yggdrasil=false` is
  accepted and `true` fails closed;
  `meshnets.yggaddress` validates an optional Yggdrasil `200::/7` IPv6 literal.
  `reseed.yggurls` validates up to 32 unique Yggdrasil IPv6 HTTP URLs (defaulting
  to the four i2pd mesh mirrors until explicitly cleared) and is
  stored without fetching while mesh transport is disabled.
- `exploratory.*` lengths/hops and quantities are bounded; default exploratory
  pools use two hops and three tunnels per direction.

## Configuring through the UI

The Slint Settings editor validates and applies the daemon-owned main config
through `ConfigValidate`/`ConfigApply`, with rollback, a diff preview and
write-only passwords. It covers log/bandwidth/share, NTP, persistence and
transit limits, trust/family, I2PControl/TLS/certsdir/GeoIP, proxy and web
console listeners (including web-console address/port), NAT/UPnP and manual
public host, NTCP2/SSU2 enable/publish/port settings, client-listener
enable/address/port for SAM/BOB/I2CP, address-book enable, write-only
credentials, tunnel/client policy and managed `tunconf` sections. Live-editable
fields apply immediately; network, NAT, transport, listener, trust, password
and tunnel-policy changes are persisted atomically for restart and reported as
restart-required. The initial `/etc`/XDG config template is commented so
i2pd-aligned built-in defaults remain active until explicitly overridden.

## Reload versus restart

The running daemon can reload live-editable settings through
`ConfigGet`/`ConfigValidate`/`ConfigApply` or `RouterManager Reload`:

- log level, bandwidth, share,
- `notransit` and `limits.transittunnels` (drains/rebuilds transit),
- SNTP settings,
- `persist.profiles`, `persist.addressbook`, `persist.netdbinterval`.

Changing the data directory, network id, listen ports/address families, trust
policy, `nettime.frompeers`, `certsdir`, `reseed.file`, `reseed.urls`,
`reseed.threshold`, `reseed.zipfile`, `reseed.proxy`, `reseed.yggurls`,
`reseed.followredirect`, `ifname`, `ifname4`, `ifname6`,
`conf`, `family`, `service`, `reservedrange`, `insomnia`, `close`, `floodfill`,
`unix.handle_sigtstp`, `precomputation.elgamal`, `meshnets.*`, `trust.family`,
`openbsd.*`, `socksproxy.outproxy*`, `addressbook.defaulturl`,
`addressbook.subscriptions`, `host`, `address4`, `address6`, `nat`, `stan`,
`tunconf`, `tunnelsdir`, `limits.coresize`, `limits.openfiles`, `log`,
`logfile`, `logclftime`, `pidfile`, `upnp.enabled`, `upnp.name`,
`addressbook.enabled`, `addressbook.hostsfile`, `sam.*`, `i2cp.*`,
`i2pcontrol.*`, `httpproxy.*`, `socksproxy.*`, `shareddest.*`, `http.*`,
`ntcp2.*` or `ssu2.*` requires a restart. Validation reports
`RestartRequired` and changed field names before applying; invalid proposals
never mutate runtime state.

## Store path permissions

The data store must live under a parent directory that is not group- or
world-writable. `/tmp` itself is rejected for store creation; use a private
subdirectory:

```bash
install -d -m 700 /tmp/ghosts-i2p-dev
```

The final store directory is created with mode `0700` and records use
restricted file permissions.

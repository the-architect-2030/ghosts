# Configuration and persistence

## The problem

Router configuration and private state are both safety-critical:

- Accepting an unknown or unsupported option silently could make an operator
  believe a security control is active when it is not.
- Private keys, destination identities and profiles must not be world-readable
  or placed under a writable shared directory.
- A crash or concurrent daemon must not corrupt identity files or allow two
  processes to manage the same router.
- Some settings can be changed while running, while others alter sockets or
  trust boundaries and must require a restart.
- Operators need diagnostics and a validated preview without leaking secrets.

## How Ghosts-I2P solves it

### Fail-closed bounded configuration

`RouterConfig` in `ghosts-i2p-core::config` parses INI-like sections and typed
values with explicit bounds. The option inventory classifies every baseline key:

- **177 supported keys** currently cover identity/network and public/bind host
  settings, proxy listener and local web-console endpoints, process limits, tunnel config
  files/directories, NTCP2/SSU2 transport
  publication/listening/MTU/reachability settings, log/level/file/format, PID
  file, UPnP, address book, SAM/I2CP listener endpoints and I2CP limit/thread
  compatibility settings, I2PControl HTTPS settings, local ZIP and HTTPS-proxy
  reseed, log sink selection, bandwidth, share,
  `notransit`, `limits.transittunnels`, reseed verification/path/URLs/certs
  directory/redirect policy, SNTP, persistence, trust, address-book subscription
  scheduling/fetching, proxy/shared-destination keys and tunnel/streaming
  policies, Linux interface-address selection and exploratory tunnel pool
  settings. Cross-platform compatibility keys (`conf`, `service`, `insomnia`,
  `close`, `openbsd.*`) are validated/preserved on Linux while unavailable
  activation paths fail closed.
- **0 deferred keys:** every non-rejected catalog name is supported; unknown
  names fail with `UnknownOption` rather than being ignored.
- **16 rejected/aliases keys** are explicitly rejected, including retired web
  console, out-of-scope platform-specific options and
  CLI-only names.
- Unknown keys fail with `UnknownOption`; security downgrades such as
  `reseed.verify=false` return an unsafe-setting error.
- Diagnostics/snapshots redact values and never echo secrets.

Validation rejects invalid combinations before runtime mutation: empty trust
lists while trust is enabled, `trust.hidden` without trust, out-of-range
transit limits/checkpoint intervals, invalid ports/network IDs and malformed
canonical Base64 trusted RouterHashes.

### Live reload vs restart

`ConfigValidate` parses a proposed update against the current snapshot and
returns `Valid`, changed field names, `RestartRequired` and a bounded message.
`ConfigApply`/`RouterManager Reload` apply only live-editable settings:

- log level, bandwidth, share,
- `notransit` and `limits.transittunnels` (drain/rebuild transit),
- SNTP schedule/servers/from-peer flag where safe,
- `persist.profiles`, `persist.addressbook`, `persist.netdbinterval`.

Data directory, `conf`, daemon mode, host/address/interface/NAT/STAN policy
(`host`, `address4`, `address6`, `ifname*`, `family`, `reservedrange`), process
limits, tunnel config paths, network id, listen endpoints, `nettime.frompeers`,
`certsdir`, `reseed.file`, `reseed.zipfile`, `reseed.proxy`, `reseed.urls`,
`reseed.yggurls`, `reseed.threshold`, `reseed.followredirect`, `log`, `logfile`,
`logclftime`, `pidfile`, `upnp.enabled`, `upnp.name`, `addressbook.enabled`,
`addressbook.defaulturl`, `addressbook.subscriptions`,
`addressbook.hostsfile`, `sam.*`, `i2cp.*`, `i2pcontrol.*`, `httpproxy.*`,
`socksproxy.*` (including `socksproxy.outproxy*`), `shareddest.*`,
`addressbook.*`, `http.*`, `ntcp2.*`, `ssu2.*`, `precomputation.elgamal`,
`meshnets.*`, platform-compatibility keys (`service`, `insomnia`, `close`,
`openbsd.*`), `floodfill`, `unix.handle_sigtstp` and trust policy
(`trust.*`) require a restart. `persist.addressbook` updates are saved after
hosts-file and subscription updates. Restart-required config can be stored for
the next start without pretending the live runtime changed. Failed validation
never mutates the running state.

### Private store and persistence records

The M05 Linux backend requires:

- a parent directory that is not group/world-writable (so `/tmp` itself cannot
  be used for store creation),
- a new store root with exact mode `0700` and current-user ownership,
- regular single-link files with exact mode `0600` and `O_NOFOLLOW` access,
- a persistent lock file so only one daemon owns the store,
- a versioned format marker and bounded record payloads,
- atomic temporary-file replace plus sync for durable updates.

The daemon persists its router identity, NetDb cache, peer profiles, address
book, local destination keys and config/state records as appropriate.
`persist.profiles` and `persist.addressbook` default enabled; periodic and
shutdown checkpoints use `persist.netdbinterval` (default 60 s, bounded
15–1800 s). Corrupt, oversized or wrong-kind records fail closed instead of
silently resetting keys.

## Failure modes and limits

- Wrong permissions produce `InsecurePermissions`; the daemon refuses to adopt
  or `chmod` an existing insecure directory.
- A second process fails with `Locked`; stale/partial directories are not
  automatically deleted because they may contain keys.
- Invalid config reload returns a validation error and leaves live state
  unchanged.
- All 177 supported catalog keys have explicit parsing/validation and runtime or
  compatibility handling; `reservedrange=false` explicitly relaxes endpoint
  safety to allow loopback/private RouterInfo endpoints while still rejecting
  unspecified/broadcast/multicast IPs. Compatibility-gated settings whose
  activation is not implemented fail closed (`UnsupportedOption` or
  `UnsafeSetting`) rather than silently relaxing policy. Platform-compatibility keys are preserved without
  applying foreign-platform behavior on Linux.
- Persistence tests are offline and cover corruption, concurrency/lock,
  permission and restart round-trips. Full systemd/distribution deployment is
  validated separately.

See [M04](../M04.md), [M05](../M05.md), [Guide: configuration](../guide/configuration.md)
and [Troubleshooting](../guide/troubleshooting.md).

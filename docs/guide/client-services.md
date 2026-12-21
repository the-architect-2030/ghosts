# Client services

Client services expose local applications to the I2P network through the
daemon. They are optional, validated and owned by the daemon; the UI can list,
add, update, start/stop and remove them through the control API.

## Supported service kinds

- **SOCKS** (`--socks ADDR` or `socksproxy.*` config): SOCKS4a/SOCKS5 local
  proxy with bounded handshakes and reply codes. Destination key selection,
  tunnel/streaming policy and shared-destination options are validated and
  applied as destination policy; `.i2p`/`.b32.i2p` targets route directly and
  clearnet targets are rejected unless `socksproxy.outproxy.enabled=true`
  routes them through the configured local upstream SOCKS5 proxy
  (`socksproxy.outproxy`/`outproxyport`).
- **HTTP proxy** (`--http ADDR` or `httpproxy.*` config): local HTTP CONNECT
  proxy with privacy filtering and explicit error responses; non-I2P targets are
  rejected unless an I2P HTTP outproxy is configured. Destination key selection,
  tunnel/streaming policy, outproxy, address-helper and User-Agent controls are
  supported.
- **SAM v3** (`--sam ADDR`, `--sam-udp ADDR`): local session protocol for
  naming, stream, datagram and master subsession flows.
- **I2CP** (`--i2cp ADDR`): bounded I2CP framing and session/message control.
- **TCP forwarders**: local listen address forwarded to an I2P destination or
  local target, configured with ACL/quotas/idle expiry.
- **UDP forwarders** (`--udp-forwarder LISTEN,DESTINATION,PORT`): local UDP
  listener with bounded flow table, reply routing, ACL/quotas and expiry.

Each service uses an established local destination; services can be created
and managed after daemon startup, and dormant services can be retained while
stopped. Configured proxy services may use transient destinations, a bounded
key file, or `shareddest`; their destination streaming policy controls live
stream window, profile and per-stream outbound/inbound byte budgets. Each
configured service/destination has an isolated tunnel pool for hop/quantity/
variance/latency policy; `i2cp.closeIdleTime` stops destination building after
inactivity and service activity resumes it, with `i2cp.newDestOnResume=true`
rotating destination identity and migrating service/forwarder bindings.

## CLI examples

```bash
./target/release/ghosts-i2p --daemon-live /abs/store \
  --listen 0.0.0.0:14567 --advertise PUBLIC_IP:14567 \
  --socks 127.0.0.1:14447 \
  --http 127.0.0.1:14444 \
  --sam 127.0.0.1:17656 \
  --sam-udp 127.0.0.1:17657 \
  --i2cp 127.0.0.1:17654 \
  --hosts /path/to/hosts.txt \
  --clients-config /path/to/tunnels.conf
```

`--clients-config`, `tunconf`, and `tunnelsdir` are optional and use the bounded
client/tunnel schema with all 34 Destination.h parameters validated; duplicate
sections across sources, invalid entries, unsupported advanced destination
policy and symlinked/non-regular files fail validation rather than creating
partial services. Streaming/tunnel destination policy,
`i2cp.dontPublishLeaseSet`, `crypto.ratchet.inboundTags`, explicit/trusted peer
selection, ordering keys and nicknames are applied per section; multi-section
configs receive isolated destination tunnel pools (single-section configs keep
the existing first destination for compatibility) and client sections apply
idle/newDestOnResume policy. Legacy/unused tag-count fields are preserved as
compatibility policy. CLI `--clients-config` overrides `tunconf`, while
`tunnelsdir` files are loaded in deterministic sorted order.

## Address book and hostnames

`--hosts FILE` supplies local `.i2p` hostname mappings. The address book also
persists learned aliases inside the private router store when
`persist.addressbook=true`. Resolution succeeds only for explicitly known
local entries; Ghosts-I2P does not perform external DNS lookups or silently query
public name services. Direct `.b33.i2p` blinded names resolve through M65
encrypted-LeaseSet lookup/decryption and live SOCKS/HTTP/SAM resolution.

`addressbook.defaulturl` and `addressbook.subscriptions` configure
`http://*.i2p[:port]/path` hosts subscription URLs (up to 16 unique
subscriptions; defaults follow i2pd: its b32 hosts URL and
`http://reg.i2p/hosts.txt`; explicit empty values clear them). The live loop fetches them
sequentially over the shared persistent local destination using I2P streaming,
accepts only HTTP 200/304, supports Content-Length/chunked/close framing and
gzip/`x-i2p-gzip`, caps raw responses at 2 MiB and host text at 1 MiB, and
applies updates transactionally as untrusted entries that cannot override
trusted local hosts. Updates persist when `persist.addressbook=true`; failed
attempts retry after 5 minutes and successful refreshes run hourly. Changing
these settings requires restart.

## Service lifecycle

In the UI, the Services page creates/updates/removes services and toggles
stopped/started states. Through JSON-RPC use `ClientServices` with the
`list`, `add`, `update`, `remove` and lifecycle actions supported by
[M52.md](../M52.md). All actions validate addresses, destination hashes, ports
and limits before touching runtime listeners.

## Control and diagnostics

`ClientServicesInfo` and `StateSnapshot` expose redacted service/status data,
active connection counts and listener addresses for the dashboard. Logs are
bounded and filtered through the UI or `LogsTail`; private keys and config
secrets are never included.

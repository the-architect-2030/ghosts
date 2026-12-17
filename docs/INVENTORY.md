# Source inventory and rewrite coverage

> **Scope update 2026-12-16 (user decision):** Linux-only modern I2P. Windows
> (`Win32/`) and `Haiku/` platform units are out of scope; legacy crypto modules
> M11/M12/M15 and legacy features (B33 offline/B33/ElGamal/encrypted-meta) are
> retired/unupported. Passing tests are the acceptance bar; no specialist review
> gate.


Baseline: local i2pd 2.61.0, commit
`95ef8d1692f9c95b12757ba9851d955ec6689755`, inspected 2026-10-16.

This inventory is derived from filenames, physical line counts, build files,
configuration, representative headers/implementations and tests. It is not a
claim that every source line or protocol branch has been audited.

## Counting rules

Count immediate regular files in the named directories with suffix `.cpp`, `.h`,
`.hpp`, `.c`, `.go`, or `.swigcxx`. Physical lines count blank/comment/preprocessor
lines too. No recursive/generated/build/vendor counting and no equivalence of
lines to effort. The main router/client/platform rows here contain only C++
source and headers. Implementation counts include mutually exclusive platform
files, not a list linked into every binary.

| Directory | Implementation units | Source/header files | Physical lines |
| --- | ---: | ---: | ---: |
| `libi2pd/` | 47 C++ | 102 | 49,972 |
| `libi2pd_client/` | 15 C++ | 31 | 20,873 |
| `daemon/` | 8 C++ | 14 | 5,288 |
| `Win32/` | 4 C++ | 9 | 1,096 |
| **Main implementation total** | **74 C++** | **156** | **77,229** |
| `i18n/` | 24 C++ | 26 | 4,978 |
| `libi2pd_wrapper/` | 1 C++ + 1 Go + 1 SWIG | 4 | 102 |
| `tests/` | 13 C++ | 13 | 915 |

The SAM shell test, makefiles, CMake, resource files, assets, configs and packaging
are not included in these line/file totals. There are **99 product C++ `.cpp`
files** if the 74 main + 24 localization + one C API wrapper are counted, or
**112** with the 13 C++ tests. "56 modules" is a separate rewrite work breakdown,
not a discovered C++ file count.

## `libi2pd/`: all 47 implementation units

Companion `.h`/`.hpp` files are included in the same responsibility.

| C++ file | Planned module(s) |
| --- | --- |
| `api.cpp` | M42 Rust embedding API; no C++ ABI compatibility |
| `Base.cpp` | M02 I2P encodings |
| `Blinding.cpp` | M13 blinding; M18/M41 consumers |
| `Config.cpp` | M04 option/schema compatibility |
| `Crypto.cpp` | M09 symmetric/Noise, M10 modern keys, M11 signatures, M12 legacy encryption, M31 tunnel crypto |
| `CryptoKey.cpp` | M10/M12 key adapters, M16 key formats |
| `Datagram.cpp` | M40 datagrams |
| `Destination.cpp` | M38 local destinations |
| `ECIESX25519AEADRatchetSession.cpp` | M37 ratchets, M14 PQ extension integration |
| `Ed25519.cpp` | M10 modern signatures, M13 special curve/blinding operations |
| `Elligator.cpp` | M13 Elligator |
| `Family.cpp` | M24 family trust/selection metadata |
| `FS.cpp` | M05 storage |
| `Garlic.cpp` | M36 garlic/legacy sessions, M37 modern session integration |
| `Gost.cpp` | M15 GOST |
| `Gzip.cpp` | M08 compression |
| `HTTP.cpp` | M08 HTTP helpers; M25/M44/M51/M52 consumers |
| `I2NPProtocol.cpp` | M19 I2NP, M32 build helpers |
| `I2PEndian.cpp` | M01 wire primitives |
| `IdentMetrics.cpp` | M21 routing keys/XOR distance, M24 peer ordering, M09 SHA256/SipHash primitives; not telemetry |
| `Identity.cpp` | M16 identity/key/offline formats |
| `KadDHT.cpp` | M21 DHT |
| `LeaseSet.cpp` | M18 LeaseSets |
| `Log.cpp` | M06 logging |
| `NetDb.cpp` | M22 NetDb |
| `NetDbRequests.cpp` | M23 lookup/publication requests |
| `NTCP2.cpp` | M27 NTCP2, M14 PQ extension integration |
| `PostQuantum.cpp` | M14 ML-KEM/hybrid primitives |
| `Profiling.cpp` | M24 peer profiles |
| `Reseed.cpp` | M25 bootstrap/SU3/HTTPS |
| `RouterContext.cpp` | M20 router context |
| `RouterInfo.cpp` | M17 RouterInfo |
| `Signature.cpp` | M10/M11/M13/M15 signature dispatch |
| `SSU2.cpp` | M28 SSU2 transport/handshake, M30 reachability |
| `SSU2OutOfSession.cpp` | M30 out-of-session/NAT |
| `SSU2Session.cpp` | M28 handshake, M29 reliability, M30 NAT/relay, M14 PQ integration |
| `Streaming.cpp` | M39 streaming |
| `Timestamp.cpp` | M03 clocks and synchronization |
| `TransitTunnel.cpp` | M35 transit, M32 build admission |
| `Transports.cpp` | M26 transport manager, M53 environment/proxy/mesh adapters |
| `Tunnel.cpp` | M32 build, M34 pools/management, M35 transit dispatch |
| `TunnelBase.cpp` | M31 tunnel types |
| `TunnelConfig.cpp` | M31 tunnel config, M32 short build record encryption/key derivation, M36/M37 OTBRM garlic key consumer |
| `TunnelEndpoint.cpp` | M33 endpoint/reassembly |
| `TunnelGateway.cpp` | M33 gateway/fragmentation |
| `TunnelPool.cpp` | M34 pool lifecycle |
| `util.cpp` | M03 time/seed helpers, M05 storage, M07/M50 runtime services/thread names, M04/M17/M18/M36/M43 mapping wire codec, M08 helpers, M53 interface/MTU/Yggdrasil environment policy; split by responsibility |

Header-only/non-paired surfaces: `CPU.h` (M09 backend policy),
`LittleBigEndian.h` (M01), `Queue.h` (M07), `Siphash.h` (M09),
`Socks5.h` (M26/M45), `Tag.h` (M01/M02), `TransportSession.h` (M26),
`version.h` (M04/M19/M50 version/network constants). `NetDb.hpp` is the
companion of `NetDb.cpp`; it is not a missing implementation unit.

## `libi2pd_client/`: all 15 implementation units

| C++ file | Planned module(s) |
| --- | --- |
| `AddressBook.cpp` | M41 naming/subscriptions |
| `BOB.cpp` | M49 BOB |
| `ClientContext.cpp` | M04 tunnel/client schema, M42 service registry, M56 torrent registry |
| `HTTPProxy.cpp` | M44 HTTP proxy |
| `I2CP.cpp` | M48 I2CP |
| `I2PService.cpp` | M42 service handles/lifecycle |
| `I2PTunnel.cpp` | M46 TCP forwarding |
| `MatchedDestination.cpp` | M42 matched destination selection |
| `SAM.cpp` | M43 SAM |
| `SOCKS.cpp` | M45 SOCKS |
| `Torrents.cpp` | M54 torrent engine/storage |
| `TorrentsDHT.cpp` | M55 I2P torrent DHT |
| `TorrentsRPC.cpp` | M56 torrent RPC/management |
| `TorrentsTunnel.cpp` | M55 torrent networking/tunnels |
| `UDPTunnel.cpp` | M47 UDP forwarding |

`BoostStream.h` becomes Rust async stream adapters (M39/M42), not a Boost
binding. The torrent files are conditional under `NO_TORRENTS`; optional does
not mean excluded from the full-parity estimate.

## Daemon and platform units: all 12

| Path | Planned module(s) |
| --- | --- |
| `daemon/Daemon.cpp` | M50 lifecycle, M20 composition |
| `Haiku/HaikuDaemon.cpp` | M50 Haiku integration (moved from `daemon/` in upstream 5c11f1ad) |
| `daemon/HTTPServer.cpp` | M51 console |
| `daemon/I2PControl.cpp` | M52 control protocol |
| `daemon/I2PControlHandlers.cpp` | M52 handlers |
| `daemon/i2pd.cpp` | M50 entry point |
| `daemon/UnixDaemon.cpp` | M50 Unix services/signals |
| `daemon/UPnP.cpp` | M53 UPnP |
| `Win32/DaemonWin32.cpp` | M50 Windows daemon integration |
| `Win32/Win32App.cpp` | M50 native app controls, using Rust OS interfaces |
| `Win32/Win32NetState.cpp` | M50 network-change handling |
| `Win32/Win32Service.cpp` | M50 Windows service |

`HTTPServerResources.h` and webconsole resources map to M51. Windows
`resource.h`, `winres.h`, `.rc`/`.rc2` and icon assets require adaptation or a
documented equivalent; they do not authorize adding C++ to ghosts. The Rust
release process and target checks replace the role of CMake/Make/platform build
files, not their source language or exact build command interface.

## Localization and user interfaces

`i18n/I18N.cpp`, `I18N.h`, `I18N_langs.h` supply the catalog machinery; the
other 23 `.cpp` files supply catalogs: Afrikaans, Armenian, Chinese, Czech,
English, Esperanto, Filipino, Finnish, French, German, Hebrew, Hindi, Italian,
Persian, Polish, Portuguese, Russian, Spanish, Swedish, Turkish, Turkmen,
Ukrainian and Uzbek. M51 converts these into attributed Rust-consumed data and
tests keys/plurals/fallbacks. Catalog completeness differs by language.

Inspect `contrib/webconsole/` for asset behavior and `contrib/i18n/` for
translation workflow. Existing non-Rust translation automation is not copied.

`contrib/torrents/web/` contains a JavaScript-backed management interface,
including `torrent-rpc.js` and inline scripts in `index.html`. Under the user's
Rust-only rule, **do not ship those scripts**. M56 must provide equivalent
management actions via Rust-rendered HTML/forms or document a deliberate UI
difference while preserving the in-scope RPC behavior. Exact JavaScript UI
appearance/interactivity is not a parity requirement.

## Existing tests to port as evidence, not as the whole test plan

| Existing test files | Rust coverage |
| --- | --- |
| `test-base-64.cpp` | M02 encoding examples |
| `test-aes.cpp`, `test-aeadchacha20poly1305.cpp` | M09 and M31 vectors |
| `test-eddsa.cpp` | M10 signature examples |
| `test-blinding.cpp`, `test-elligator.cpp` | M13 vectors |
| `test-gost.cpp`, `test-gost-sig.cpp` | M15 vectors |
| `test-http-req.cpp`, `test-http-res.cpp`, `test-http-url.cpp`, `test-http-url_decode.cpp`, `test-http-merge_chunked.cpp` | M08 helpers |
| `test-sam-version.sh` | M43 version behavior, rewritten as Rust tests |

Preserve fixture licenses/provenance. Tests currently present do not establish
coverage of NTCP2, SSU2, ratchets, tunnel construction or streaming under hostile
conditions. The rewrite must add those tests rather than extrapolating safety
from the small upstream test directory.

## Wrappers: intentional replacement, not a foreign-language rewrite

`libi2pd_wrapper/capi.cpp`, `capi.h`, `api.go`, and `api.swigcxx` expose foreign
interfaces. **Do not copy/rewrite the Go/SWIG/C ABI surfaces.** M42 supplies a
Rust library API, with M50 lifecycle integration. This is an explicit difference
from complete API/ABI parity and is part of the scoped-parity definition.

## Other checkout material

- `contrib/certificates/`: reseed/family trust material; audit source, validity,
  rotations and allowed usage in M24/M25. No blind trust-store copying.
- `contrib/i2pd.conf`, `tunnels.conf`, `tunnels.d/`, `subscriptions.txt` and torrent
  configs: M04/M41/M46/M47/M54–M56 compatibility inventory.
- `.github/`, `build/`, `Makefile*`, `filelist.mk`: reference feature/target/build
  behavior; ghosts uses Cargo and future Rust tooling, not the C++ build.
- `debian/`, `contrib/debian/`, `rpm/`, `docker/`, service/AppArmor materials and
  platform installers: M50 release/deployment equivalents as needed. Existing
  scripts are not copied; distribution store accounts/infrastructure are outside
  scope. YAML/service manifests/configuration are data, not foreign algorithms.
- `docs/`, `README.md`, `ChangeLog`, licenses: behavior history, documentation
  and attribution; reconcile claims with specs instead of assuming all prose is
  current. The pinned baseline avoids an unbounded moving target.

## Reference specifications to pin during implementation

Start at <https://geti2p.net/spec> (the URL linked by upstream README). Record the
exact accessed revision/section for common structures, cryptography, RouterInfo,
LeaseSet2/encrypted LeaseSets, I2NP, NTCP2, SSU2, tunnel creation/messages,
ECIES-X25519 ratchets, streaming, datagrams, SAM, I2CP, reseed/SU3 and relevant
PQ proposals. Pin torrent wire/RPC extensions separately. These URLs have not
been fetched as part of this local-source planning task; their current contents
are not claimed verified here.

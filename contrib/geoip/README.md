# Bundled offline GeoIP country data

`ghosts-i2p` embeds a compact country-only IP range database in the daemon
binary so peer/NetDb country flags and country summaries work out of the box
without any network lookup or operator-supplied files.

## Dataset

- File: `dbip-country-lite-2026-12.csv.gz` (unmodified official download)
- Columns: `ip_start,ip_end,country_code` for IPv4 and IPv6 ranges
- Source: DB-IP **IP to Country Lite** free database, December 2026 release
  - Download URL:
    <https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz>
  - Product page: <https://db-ip.com/db/download/ip-to-country-lite>
  - Downloaded: 2026-12-21
  - Server `Last-Modified`: 2026-12-01
  - SHA-256:
    `903c1c7f052b5a42683c5b81190b4017a1f6356de6950fe7ef6218960684792d`
  - License: [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/)
  - Attribution: **IP Geolocation by DB-IP** (<https://db-ip.com/>)
- `ZZ` ranges (no country assigned) are treated as `Unknown` by the loader.
- The bundled loader validates that ranges are contiguous, sorted and cover the
  complete IPv4 and IPv6 address spaces; malformed data fails closed.

## Country display names

`countries.tsv` maps the two-letter ISO codes in the dataset to English display
names. Names come from the MIT-licensed
[umpirsky/country-list](https://github.com/umpirsky/country-list) English
(CLDR) data, with non-ASCII diacritics folded to ASCII for the existing
ASCII-only UI/control text contract; `XK` (Kosovo) is added manually.

## Privacy

- The dataset is compiled into the daemon with `include_bytes!`; there are no
  update checks, downloads, DNS requests, HTTP requests or third-party GeoIP
  APIs at runtime.
- Lookups run locally against the embedded ranges and only use the public
  router/peer endpoints already known to the local daemon. Private, loopback,
  link-local and reserved addresses always remain `Unknown`.
- Operators can still override the dataset with a local MaxMind GeoLite2
  Country CSV directory (`--geoip DIR` or Settings), or clear it for the current
  daemon run from Settings. Nothing is persisted or sent off the machine.

## Updating the dataset

Replace `dbip-country-lite-YYYY-MM.csv.gz` (and the `include_bytes!` path plus
`BUNDLED_LABEL` in `src/geoip.rs`), update the SHA-256/date above and any
attribution notice, then run the workspace tests. Only monthly DB-IP Lite
releases with the same `ip_start,ip_end,country_code` format are supported by
the bundled loader.

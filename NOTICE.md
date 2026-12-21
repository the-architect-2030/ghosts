# Attribution and project boundaries

`ghosts-i2p` is an independent Rust rewrite project, not an official PurpleI2P release
or an endorsed replacement for i2pd. The i2pd checkout is a behavioral reference.

Reference baseline: i2pd 2.61.0, commit
`95ef8d1692f9c95b12757ba9851d955ec6689755`.

Ghosts-I2P original work is licensed under the MIT License in `LICENSE`. Certain
source-derived or adapted upstream PurpleI2P/i2pd material retains its
BSD-3-Clause terms; see `THIRD_PARTY_LICENSES.md`. Preserve applicable
copyrights, license terms and attribution when adapting code, test vectors,
translations, assets or documentation. Track dependency licenses separately as
dependencies are introduced. Do not imply that upstream endorses this project.

Upstream's `README.md` states that it does not accept AI-generated code in pull
requests or AI-generated issue text. Work here is for this separate project;
do not submit it upstream in violation of that policy.

Bundled default SU3 reseed signer certificates under
`contrib/certificates/reseed/` and the built-in reseed mirror, NTP server, and
AddressBook URL defaults are copied from PurpleI2P/i2pd commit
`5cfd8d67ccc10b28e2455fa5601c0f72ec31f4e0` and retain upstream BSD-3-Clause
attribution.

Bundled offline country data under `contrib/geoip/` is derived from the DB-IP
IP to Country Lite database (<https://db-ip.com/>), licensed under Creative
Commons Attribution 4.0 International
(<https://creativecommons.org/licenses/by/4.0/>) — **IP Geolocation by
DB-IP**. English country display names come from the MIT-licensed
umpirsky/country-list project. See `contrib/geoip/README.md` and
`THIRD_PARTY_LICENSES.md` for source/version/checksum details.

No existing C++ source files or build rules are replaced by this scaffold.
No foreign-language wrapper or implementation will be included in ghosts-i2p.

## Development assistance

Ghosts-I2P was made with the help of **DeepSeek 4.1 Flash 1214**. See
`CREDITS.md`.

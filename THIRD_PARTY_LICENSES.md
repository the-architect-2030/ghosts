# Third-party licenses and attribution

Ghosts-I2P original code and documentation are licensed under the MIT License in
[LICENSE](LICENSE). That MIT license does not replace the terms of material
adapted from upstream PurpleI2P/i2pd sources, tests, fixtures, option
inventories or documentation: those portions retain the upstream BSD-3-Clause
terms and attribution below.

This applies in particular to source-derived configuration inventories
(`crates/ghosts-i2p-core/src/config/catalog.txt`,
`crates/ghosts-i2p-core/src/config/destination-options.txt`), bundled SU3 reseed
signer certificates (`contrib/certificates/reseed/`) and built-in reseed
mirror/NTP/AddressBook defaults from i2pd commit
`5cfd8d67ccc10b28e2455fa5601c0f72ec31f4e0`, ported/reference
tests and fixtures (for example `crates/ghosts-i2p-core/tests/http.rs`,
`crates/ghosts-i2p-core/tests/config_extended.rs`,
`crates/ghosts-i2p-core/tests/support/base64_vectors.rs`,
`crates/ghosts-i2p-crypto/tests/elligator.rs` and referenced documentation
attributions). Preserve applicable copyrights, license terms and attribution
when reusing or modifying those materials.

Dependency crates remain under their own licenses as declared in `Cargo.lock`
and reviewed in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

## The PurpleI2P Project BSD-3-Clause license

Reference baseline: i2pd 2.61.0, commit `95ef8d1692f9c95b12757ba9851d955ec6689755`.

```text
Copyright (c) 2013-2026, The PurpleI2P Project

All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are
permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of
conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of
conditions and the following disclaimer in the documentation and/or other materials
provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors may be used
to endorse or promote products derived from this software without specific prior written
permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

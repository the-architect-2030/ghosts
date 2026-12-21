# M02 / D09 — I2P Base64 fixture and policy contract

**D09 contract retained; D10/D11 production codecs are now implemented.** The
fixture-only tests still only validate data; separate production-code tests now
exercise all literal vectors and malformed rejections. Full M02 implementation
and Base32/hostname evidence are documented in [M02.md](M02.md). Independent
human review remains pending.

## Reference and attribution

Pinned i2pd 2.61.0 commit `95ef8d1692f9c95b12757ba9851d955ec6689755`:

| Source | Evidence inspected |
| --- | --- |
| `libi2pd/Base.cpp:41–67` | Alphabet and `=` padding character. |
| `libi2pd/Base.cpp:77–139` | Three-byte encoding groups and padded one/two-byte tails. |
| `libi2pd/Base.cpp:151–220` | Multiple-of-four input length, output count/capacity, reverse table and incomplete malformed-input validation. |
| `libi2pd/Base.h:26–29, 38–50` | Alphabet predicate and padded encoding buffer-size helper. |
| `tests/test-base-64.cpp:14–42` | Empty/test/size examples; short padding rejection; disabled invalid-character assertion documenting the baseline defect. |

Alphabet and baseline compatibility examples are attributed to The PurpleI2P
Project, copyright 2013–2026, BSD-3-Clause (retained in `ghosts-i2p/THIRD_PARTY_LICENSES.md`). No C++
code is copied or compiled. Other fixtures are hand-derived synthetic examples.
No current external specification content or runtime reference execution is
claimed; this is a pinned-source contract. The reference's comment about a
"negative length" is not an API model to copy: its return type is `size_t`, and
zero does not distinguish empty success from failure.

## Alphabet and canonical format

```text
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~
```

Indices 62 and 63 are **`-` and `~`**. This is neither standard Base64 (`+`/`/`)
nor Base64URL (`-`/`_`). Alphabet case is significant. Padding is not an alphabet
symbol, but `=` is permitted in the final quartet as described below.

- Three input bytes become four characters, most-significant bits first.
- A one-byte final block emits two symbols and `==`.
- A two-byte final block emits three symbols and `=`.
- Complete blocks emit no padding. Empty bytes encode to empty text.
- No line wrapping, whitespace, NUL terminator or Unicode normalization.

### Decoder's strict acceptance policy

1. Empty text succeeds with zero output; other failures use structured errors.
2. Nonempty text must have a length divisible by four. Unpadded short tails and
   partially padded input are rejected rather than inferred or repaired.
3. Data symbols must belong to the exact I2P alphabet. Reject `+`, `/`, `_`,
   punctuation, whitespace, embedded NUL, high bytes and invalid UTF-8 bytes.
   Decode from bytes; do not require a UTF-8 conversion just to reject invalid data.
4. `=` may appear only as one or two final padding characters, with a matching
   final-quartet shape. Leading/interior padding, all-padding strings, excessive
   padding and data following padding are errors.
5. Unused bits must be zero: with `==`, the second symbol's low four bits are
   zero; with `=`, the third symbol's low two bits are zero. `Zh==` and `Zm9=`
   are rejected instead of being aliases of `Zg==` and `Zm8=`.
6. No silent truncation or partial success, and no normalization of invalid input.
   Padding/character/limit failures leave caller-owned output unchanged.

Valid output of the baseline encoder is preserved. Strict character, padding
and unused-bit checks are **deliberate malformed-input compatibility differences**
from the baseline decoder, not claims that its implementation already rejects
all of those cases. The disabled test for `dG/z.A==` makes one deficiency explicit;
the reverse lookup's invalid sentinel is not comprehensively checked. Do not port
that permissiveness, mutable reverse-table initialization, or unchecked count
arithmetic. Multi-fault fixtures specify rejection, not error-priority ordering.

## Fixtures and independent derivation

Reusable literals:
`crates/ghosts-i2p-core/tests/support/base64_vectors.rs`.
Fixture-only tests:
`crates/ghosts-i2p-core/tests/base64_fixture_contract.rs`.

- **20 valid vectors:** empty; 1/2/3-byte and multi-block ASCII; upstream's
  `test` → `dGVzdA==`; zero/high bytes; `-`/`~` substitution cases; all 64 sextets.
- **28 rejection vectors:** wrong alphabet/whitespace/NUL/high bytes; short input;
  malformed padding; nonzero unused bits. The D09 fixture-only tests validate
  the data; separate D11 production-code tests now verify actual rejection.
- **16 size vectors:** small group boundaries and usize representation edges,
  including the largest encodable size and the immediately unrepresentable one.

For example `0xfb, 0xff, 0xff` groups as `111110 111111 111111 111111`, giving
indices `62, 63, 63, 63`, hence **`-~~~`**, not `+///` or `-___`. For `0xff`,
the data sextets are 63 and 48 (`~w`), then `==`.

The all-sextet vector packs consecutive indices 0..63 into 48 literal bytes,
with literal expected text equal to the alphabet. Fixture tests compare complete
bit sequences directly and check zero tail bits/padding; they do not generate
expected text with the future production encoder. Wider u128 arithmetic checks
the size table without allocating payloads or overflowing host usize.

## Size, resource and API constraints for D10/D11

These D09 design constraints are now enforced by the production codec; fixture
checks alone were not sufficient evidence. The public API is summarized in M02.md:

- Padded encoded size is `4 * ceil(input_bytes / 3)`. Check every rounding and
  multiplication step; do not blindly calculate `(len + 2) * 4 / 3` in usize.
- The largest representable source length is `3 * floor(usize::MAX / 4)`.
  Its padded output is `4 * floor(usize::MAX / 4)`. One more input byte must
  produce a size-overflow error, without allocation or output mutation.
- For valid encoded text of length `m`, decoded size is `3 * (m / 4) - padding`.
  The helper must inspect/validate the actual padding; length alone is not enough
  for exact decoded size. Never underflow on an all-padding/malformed string.
- Require explicit per-call **input and output limits**. Check input length before
  scanning, check exact computed output against the caller's output limit and
  buffer capacity, and do not allocate based on unvalidated wire lengths. Input
  limits bound the work for malformed strings with little/no decoded output.
- Use borrowed slices and caller-owned output storage for the initial APIs.
  Encoding writes ASCII bytes and returns the written length. An oversized buffer
  does not authorize writing beyond the encoded result; its unused tail remains
  unchanged. No partial writes on input, size, policy or capacity errors.
- Validate the whole decoding input, canonical bits and exact output size before
  writing any decoded bytes. Success returns exactly the written byte count.
- Error diagnostics contain categories, offsets/lengths/limits, not source data,
  encoded destinations, keys or decoded bytes. Codec errors are not silent empty
  output. `EncodingError` now provides metadata-only categories/offsets; multi-
  fault error priority is not a compatibility promise.
- Only Rust's standard library, inherited unsafe-code prohibition, no runtime
  global mutable lookup tables, FFI, scripts, dependencies, I/O or network access.

Limits are caller-specific policy, not hard-coded router-wide maximum identity
sizes. Protocol consumers will set their own caps when those modules are added.
Base32, hash text formatting, entropy and crypto remain outside D09.

## Implementation evidence

D10–D14 now implement checked encoder/decoder sizing, both encodings, classic
hostnames and negative/boundary tests. The codec performs no allocation. See
[M02.md](M02.md) and `PROGRESS.md`; this document preserves the earlier D09
reference/fixture design, not a claim that fixture-only tests exercise the codec.

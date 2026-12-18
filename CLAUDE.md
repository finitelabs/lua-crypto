# lua-crypto Development Guide

## Project Structure

```
lua-crypto/
├── src/crypto/
│   ├── init.lua              # Module aggregator; exports primitives, use_openssl(), version()
│   ├── sha256.lua            # SHA-256 + HMAC-SHA256
│   ├── sha512.lua            # SHA-512 + HMAC-SHA512
│   ├── md5.lua               # MD5 + HMAC-MD5, RFC 1321 / RFC 2104 (always pure Lua; interoperability only)
│   ├── sha1.lua              # SHA-1 + HMAC-SHA1 (collision-broken; interoperability only)
│   ├── blake2.lua            # BLAKE2s / BLAKE2b + HMAC
│   ├── chacha20.lua          # ChaCha20 stream cipher (RFC 8439)
│   ├── chacha20_poly1305.lua # ChaCha20-Poly1305 AEAD (RFC 8439)
│   ├── poly1305.lua          # Poly1305 MAC
│   ├── aes_gcm.lua           # AES-GCM AEAD
│   ├── aes_ccm.lua           # AES-CCM AEAD, RFC 3610 / NIST SP 800-38C
│   ├── aes_core.lua          # AES block cipher + ECB encryptor shared by the AES modes (internal, not exported)
│   ├── x25519.lua            # Curve25519 Diffie-Hellman (always pure Lua)
│   ├── x448.lua              # Curve448 Diffie-Hellman (always pure Lua)
│   ├── ed25519.lua           # Ed25519 signatures, RFC 8032 (always pure Lua)
│   ├── hkdf.lua              # HKDF-Extract/Expand, RFC 5869 (SHA-256/512)
│   ├── pbkdf2.lua            # PBKDF2-HMAC, RFC 8018 (SHA-256/512)
│   ├── random.lua            # CSPRNG bytes; raises rather than returning weak ones
│   ├── bignum.lua            # Arbitrary-precision integers; OpenSSL-preferred modexp, mul, divmod
│   ├── srp.lua               # SRP-6a client, RFC 5054 group 15 + SHA-512 (HAP)
│   ├── p256.lua              # NIST P-256 points and scalar multiplication; OpenSSL bn field
│   ├── ecdsa.lua             # ECDSA P-256 + SHA-256, RFC 6979 nonces, raw and DER signatures
│   ├── pkcs10.lua            # PKCS #10 CSR parse + self-signature verify for P-256, RFC 2986 / RFC 5480 SPKI
│   ├── spake2plus.lua        # SPAKE2+, RFC 9383 P-256 suite, prover and verifier
│   ├── rsa.lua               # RSA keygen, DER encode/decode, PKCS #1 v1.5 decryption and RSASSA-PKCS1-v1_5 signatures; arithmetic via bignum
│   ├── openssl_wrapper.lua   # Optional lua-openssl acceleration + graceful fallback
│   ├── annotations.lua       # Shared LuaCATS aliases (workspace-wide; not require'd)
│   └── utils/
│       ├── init.lua          # Utils aggregator (bytes)
│       └── bytes.lua         # Byte/hex helpers
├── test/
│   ├── test_<module>.lua     # Each module's known-answer tests; returns the test function
│   ├── lpack_stub.lua        # Control4's lpack-shaped string.pack, for the lpack run
│   └── with_tests.lua        # Main chunk of the with-tests build; selftest() and benchmark()
├── bench/
│   ├── bench_<module>.lua    # Each module's benchmarks; returns the benchmark function
│   └── benchmark.lua         # Benchmarking helper
├── vendor/
│   └── bitn.lua              # Vendored lua-bitn (bundled into the single-file build)
├── tools/
│   └── generate_srp_vectors.py  # Regenerates the SRP vectors in srp.lua
├── .github/workflows/
│   ├── build.yml             # CI: check, test matrix, openssl-matrix, build
│   └── release.yml           # Release automation
├── .luarc-typecheck.json     # Hardened config for `make typecheck` (see below)
├── .luacheckrc
├── run_tests.sh              # Main test runner
├── run_tests_matrix.sh       # Multi-version test runner
├── run_benchmarks.sh         # Benchmark runner
├── run_benchmarks_matrix.sh
└── Makefile                  # Build automation
```

## Key Commands

```bash
make test              # Run every module's tests
make test-sha512       # Run a specific module's tests
make test-matrix       # Run across Lua versions
make test-bundle       # Run the tests against the built files (after make build)
make bench             # Run benchmarks
make format            # Format code with stylua
make format-check      # Verify formatting without rewriting
make lint              # Lint with luacheck
make typecheck         # Check LuaCATS annotations with lua-language-server
make check             # Full gate: format-check + lint + typecheck
make build             # Build crypto.lua, crypto-portable.lua and crypto-tests.lua
```

`make check` is the gate CI runs. `make all` is `format lint test build`, which
rewrites `src/` in place and runs neither `format-check` nor `typecheck` — it is
not a substitute for `check`.

### typecheck

`make typecheck` runs lua-language-server against the committed
`.luarc-typecheck.json`. It catches what luacheck does not: undefined or duplicate
`@alias`, returns that disagree with `@return`, fields missing from a `@class`.

It checks the whole repo rather than `src/` alone. `@alias` resolves
workspace-wide — which is why `src/crypto/annotations.lua` is never `require`d by
anything and still matters — so a narrower scope gives *different* findings, not
fewer.

`--configpath` displaces each individual setting the committed config declares,
not each table, so a knob is only closed if it is named. Suppression keys can be
enumerated from the diagnostics read sites — the paths below are inside a
lua-language-server source checkout, not this repo:

    grep -rhoE "config\.get\([^,]*, *'Lua\.[A-Za-z.]+'" \
      script/core/diagnostics/*.lua script/provider/diagnostic.lua

Treat that as a floor, not a ceiling: its file scope is the shape of its blind
spot. Anything that gates file loading or rewrites source before analysis is read
elsewhere, and has to be enumerated separately from `script/plugin.lua` and
`script/workspace.lua`. `runtime.plugin` is the case that matters, and the grep
cannot surface it by construction. `check_worker.lua` does `require 'plugin'`, so
an `OnSetText` returning an empty edit blanks every file in the repo and the check
passes having analysed nothing.

Two traps decide how a key gets declared, and neither is answered by the key's
type:

Empty is not always inert, so read the read site. `neededFileStatus` and
`groupFileStatus` are per-key lookups that fall back to the built-in default, so
`{}` leaves behaviour untouched. `enableScheme` defaults to `["file"]`, which makes
`[]` silence the whole check exactly as a local `["git"]` would. It is declared as
`["file"]` for that reason.

Immunity is per-code, so one planted probe does not measure a key.
`check_worker.lua`'s `downgrade_checks_to_opened` force-overwrites only codes whose
default status is `Any`, leaving everything defaulting to `Opened` under local
control, which is precisely the type-check group this gate exists for. An
`undefined-global` probe therefore reports `neededFileStatus` as inert while a
`return-type-mismatch` probe shows it silencing the check. Probe with a type-check
code.

Any setting `.luarc-typecheck.json` does not name, under any table, is still
reachable from a local `.luarc.json`. Re-run both enumerations when upgrading the
server rather than assuming the list stayed complete.

`vendor/` is both a `library` and an `ignoreDir`: `ignoreDir` keeps the vendored
code from being diagnosed here, `library` keeps its definitions resolvable.
`runtime.version` is pinned to LuaJIT because that is what Control4 runs.

The server version is not pinned locally. `install-deps` takes whatever Homebrew
has while CI pins 3.19.2, so compare the version the target prints if a local
result disagrees with CI.

Part of `check`, so CI enforces it.

## Architecture

### Module design

`require("crypto")` returns an aggregator exposing each primitive plus:

- `crypto.use_openssl(bool)` — opt in to OpenSSL acceleration (see below)
- `crypto.version()` — build-injected version string

Nothing under `src/` is test code: tests live in `test/`, benchmarks in `bench/`,
and `make build` fails if `build/crypto.lua` mentions `selftest` or `benchmark`.
A test that needs a private function or value reads it from that module's
`_internal` table (bignum, chacha20, chacha20_poly1305, ed25519,
openssl_wrapper, p256, rsa, spake2plus, srp); keep those tables to what the tests
use.

### OpenSSL acceleration and fallback

`openssl_wrapper` centralizes optional acceleration via the host `lua-openssl`
binding. It is **opt-in and degrades gracefully**: `use(true)` enables it, but
every accelerated primitive falls back to its pure-Lua implementation when the
binding is unavailable or lacks the required feature. Enable via
`crypto.use_openssl(true)` or the `CRYPTO_USE_OPENSSL=1` environment variable.

Routing is deliberate and hardwired, not runtime-probed:

- **Hashing and AEAD** (SHA-256/512, SHA-1, BLAKE2, ChaCha20, ChaCha20-Poly1305,
  AES-GCM) → OpenSSL-preferred, pure-Lua fallback. Standalone `poly1305` is not
  among them and is never accelerated.
- **aes_ccm** → the mode is always Lua; only the AES block is routed, through
  `crypto.aes_core.ecb_encryptor`, to `cipher:encrypt(blocks, key, nil, false)`
  behind `Feature.ECB`, whose probe checks FIPS-197 blocks for all three key
  sizes. The counter-mode keystream is one call; the CBC-MAC is a chain, so one
  call per block. The binding's own `aes-128-ccm` is not used: on 0.8.5 it cannot
  set the message length, and without AAD it returns no tag (measured on a
  controller 2026-11-03).
- **md5** → **always pure Lua.** SHA-256/512 route through `openssl.digest`, but
  md5 has no route because it has not been verified against a real lua-openssl
  binding (including whether a FIPS-configured OpenSSL refuses MD5). MD5 is
  collision-broken and kept for interoperability, so speed is not a goal.
- **x25519 / x448** → **always pure Lua.** The shipped `lua-openssl` builds
  (e.g. Control4 DriverWorks, lua-openssl 0.8.x) can import Curve25519/448 keys
  but cannot perform the raw scalar-multiplication/derive operations — a naive
  "use OpenSSL if present" path would silently fail, so these never route to it.
- **ed25519** → **always pure Lua**, same policy and for the same reason.
  Verified on a Control4 controller (2026-08-07, lua-openssl 0.8.5):
  `pkey.new("ed25519")` fails outright, and while `pkey.read()` of an RFC 8410
  DER succeeds, `sign()` on the resulting key returns nil. `Feature.OKP` exists
  and probes for a completed sign/verify round-trip; ed25519 does not consult it
  because the answer is "never route" on every build we ship to. This is not an
  artefact of Control4's old binding: lua-openssl 0.11.1 over OpenSSL 3.6.3
  rejects `pkey.new("ed25519")` with `not support ed25519!!!!` as well
  (measured 2026-08-08), so the pure-Lua route is the current state of the
  binding rather than a workaround for one embedded build.
- **hkdf** → no route of its own. It is a thin layer over `hmac_sha256` /
  `hmac_sha512`, which already prefer OpenSSL, so it inherits acceleration
  transitively. `Feature.KDF` is declared but unused; see the rationale comment
  in `hkdf.lua`.
- **pbkdf2** → no route of its own either, for the same reason: one HMAC per
  iteration per block, each already OpenSSL-preferred. Its tests run RFC
  7914's 80000-iteration vector only where it projects to finish within 10 s
  (LuaJIT, or HMAC through OpenSSL) and prints a SKIP elsewhere.
- **bignum** → per operation, behind `Feature.BN` and that operation's own
  multi-limb known-answer check; `bignum.is_accelerated(op)` reports each.
  `mod_exp` routes at every size; `divmod`, `mod` and `mod_mul` once estimated
  pure-Lua work reaches `ROUTE_MIN_RATIO` (4) limb products per limb converted,
  `mul` at `MUL_ROUTE_MIN_RATIO` (12), so linear-cost calls stay pure Lua. Both
  ratios were measured on a Control4 controller with LuaJIT's JIT on (a driver
  enables it with `jit="1"` on its `<script>` in `driver.xml`); see `bignum.lua`'s
  OpenSSL section.
- **p256** → its own field interface with two implementations, chosen per
  operation. Behind `Feature.BN` *and* a known-answer check (the published 2G
  and 3G through p256's own doubling and addition, plus a square root), field
  elements stay `openssl.bn` handles for the whole scalar multiplication
  (`addmod`, `submod`, `mulmod`, `sqrmod`, `invmod`, `powmod`) and convert only
  where a point enters or leaves. Otherwise `crypto.bignum`. Points are affine
  byte strings, so toggling the flag never strands one. `p256.is_accelerated()`
  reports which, with reasons in bignum's terms.
- **rsa** → nothing of its own: every modular exponentiation goes through
  `bignum.mod_exp`, so it runs on OpenSSL when that is accelerated.
  `rsa.is_accelerated()` delegates to `bignum.is_accelerated("mod_exp")`. Key
  generation calls `opts.step` after each Miller-Rabin exponentiation, for a
  driver to spread it over timer ticks. Signing runs the private exponentiation
  through the CRT values and verification the public one, both through
  `bignum.mod_exp`; message hashing goes through `sha256`/`sha512`. Signing is
  not constant-time, and there is no separate OpenSSL signing route. DER
  decoding does no modular exponentiation; checking the CRT values against the
  primes goes through `bignum.mul`, `mod` and `mod_mul`, which route by
  bignum's own thresholds.
- **ecdsa** → nothing of its own: scalar multiplication through `p256`, SHA-256
  and HMAC through their modules, the group-order arithmetic through `bignum`.
  `ecdsa.is_accelerated()` delegates to `p256`. Signing is one scalar
  multiplication and verifying is two, so `verify` calls `opts.step` between them.
- **pkcs10** → nothing of its own and always pure Lua in itself: DER parsing is
  byte-string work with nothing to accelerate. The signature check is
  `ecdsa.verify` and the key check is `p256.decode_point`, so the two scalar
  multiplications run on OpenSSL exactly when `p256` does.
- **spake2plus** → nothing of its own: P-256 through `p256`, SHA-256, HKDF and
  HMAC through their modules. `spake2plus.is_accelerated()` delegates to `p256`.
  A full exchange is five scalar multiplications per side, so `opts.step` is
  called between them for a driver to spread them over timer ticks.

### Feature gating

`openssl_wrapper.get(Feature.X)` returns the module only when the binding
satisfies feature X. Features declare `{ min_version, probe? }` and resolve
lazily, once. A version floor alone cannot answer "was this build compiled with
`openssl.bn`?", so capabilities that vary between builds of the same version
carry a probe that exercises the real call and checks the answer.

Known Control4 DriverWorks facts (measured 2026-08-07, lua-openssl 0.8.5 over
OpenSSL 3.1.4). These are regression-tested by the `openssl-matrix` CI job, which
installs the real `0.8.5-1`, `0.9.2-2` and `0.11.1-1` rocks and asserts the feature
map against each. `test/test_openssl_wrapper.lua` also covers this ground, but it
drives *injected stand-in bindings* rather than a real one, so it pins the gate's
verdict for a version string rather than the binding's behaviour:

| Feature | Supported | Note |
|---|---|---|
| `AAD` | no | 0.8.5 < 0.9.2 floor. On 0.8.5 `cipher:update(aad, true)` ignores the flag and encrypts the AAD as plaintext, so ChaCha20-Poly1305 correctly stays pure Lua there. |
| `BN` | yes | Modular exponentiation is spelled `powmod` on this build. The wrapper accepts either spelling (`bn.powmod` or `bn.mod_exp`) and both are pinned. `mul`, `divmod`, `mod` and `mulmod` are present too. A zero divisor or modulus answers 0 rather than raising, and `tohex` signs negatives; `bignum` guards both (0.8.5, 0.9.2 and 0.11.1 rocks, 2026-10-17). |
| `ECB` | yes | `cipher.get("aes-128-ecb"):encrypt(block, key, nil, false)` returns the raw block, no padding (measured 2026-11-03). |
| `KDF` | yes | `kdf.derive` present, currently unused. |
| `OKP` | no | `pkey.new("ed25519")` fails. |
| `RANDOM` | yes | `random` and `rand_status` both present, `rand_status()` true, `random(n, true)` returns n distinct bytes (measured 2026-08-08). `random(0)` and negative lengths raise. |

For P-256 (measured on a controller 2026-11-03, OS 4.3, lua-openssl 0.8.5): `bn`
also has `addmod`, `submod`, `mulmod`, `sqrmod`, `invmod`, `sqrtmod`, `iszero` and
`compare`. A Jacobian double-and-add on these, with the values kept as `bn`
handles throughout, takes 53 ms per 256-bit scalar multiplication and matches the
published 2G and 3G. Converting to and from `crypto.bignum` per field operation
would be far slower, so `p256` converts only at its edges.

### Nothing is accelerated until `crypto.use_openssl(true)` is called

`CRYPTO_USE_OPENSSL` is not set in the DriverWorks environment, so on Control4
an explicit call is the only thing that turns acceleration on. **Call
`crypto.use_openssl(true)` during driver init, before any crypto work and
before any feature query.**

A driver that skips the call runs pure Lua everywhere -- measured on the dev
controller (2026-08-08), SHA-512 over 1 KiB goes from 0.016 ms to
82.05 ms, a factor of about 5,100. `openssl_wrapper.features()` reports every
feature false on hardware where four of the five are true, because it reports
what `get` would return rather than what the binding can do. And
`srp.is_accelerated()` returns false, so a HAP caller following the guidance
below fails closed on a controller that was perfectly capable.

Both readings produce the same `false` and need opposite responses, so
`bignum.is_accelerated()` and `srp.is_accelerated()` return a second value
naming which one it is:

```lua
local ok, why = crypto.srp.is_accelerated()
if not ok then
  -- "OpenSSL acceleration is not enabled: call crypto.use_openssl(true) ..."
  -- "the lua-openssl binding is not available on this host"
  -- "the lua-openssl binding does not support BN"
  -- "the lua-openssl binding failed bignum's multi-limb known-answer check ..."
  -- "OpenSSL modular exponentiation is unavailable"  (fallback when the
  --   wrapper has no more specific reason; do not match only the four above)
  error("SRP unusable: " .. why)
end
```

Fail closed on the boolean, log the reason. The first string is a one-line fix;
the rest are not.

### Why bignum must use OpenSSL on Control4

Measured on the dev controller (2026-10-18: arm64, LuaJIT 2.1.1700206165,
lua-openssl 0.8.5), pure-Lua `mod_exp` over RFC 5054 group 15, fitted across
small exponents:

| driver | pure-Lua `mod_exp` | 256-bit exponent | full width |
|---|---|---|---|
| JIT on (`jit="1"` in `driver.xml`) | 21 ms + 1.34 ms/bit | ~0.36 s | ~4.1 s |
| JIT off | 65 ms + 15.5 ms/bit | ~4.0 s | ~48 s |
| `bn.powmod` | | 5.13 ms | 60.97 ms |

A Pair-Setup client raises to 256-, 512- and about 1024-bit exponents: about
2.5 s in pure Lua with the JIT (1.4 s for the largest call), about 28 s without,
and about 0.04 s through OpenSSL. Lua execution is effectively serialised across
drivers there, so a pure-Lua exchange stalls every driver for that long.

So on Control4 the pure-Lua path is a **correctness reference and a portability
fallback, not a shippable code path**. `Feature.BN` resolving true is effectively
a precondition for HAP pairing on this hardware. Anything built on `crypto.srp`
should check **`crypto.srp.is_accelerated()`** and fail loudly rather than
silently falling back to something that stalls the controller for seconds.

That accessor delegates to `bignum.is_accelerated()`, which applies both of the
conditions `mod_exp` applies: the feature gate *and* the multi-limb known-answer
check on the binding. `openssl_wrapper.features().BN` is not a substitute — it
reports true for a binding `bignum` has already decided not to trust.

### What the asymmetric primitives cost on Control4

X25519 and Ed25519 are always pure Lua (see the routing list above), so unlike
SRP their cost does not move with the acceleration flag. These are what HAP
Pair-Verify is built out of, measured with `build/crypto-portable.lua` on the
dev controller (2026-08-08, OS 4.2.1.757028-res, lua-openssl 0.8.5). Every
figure was taken in the same call as its RFC vector check, so they time a
correct implementation rather than a fast wrong one.

| operation | per op | vector |
|---|---|---|
| X25519 scalar multiplication | 0.459 s | RFC 7748 6.1 |
| Ed25519 sign, cold from seed | 1.602 s | RFC 8032 7.1 |
| Ed25519 sign, pre-expanded | 0.786 s | RFC 8032 7.1 |
| Ed25519 `expand_private_key` | < 0.001 s | |
| Ed25519 verify | 1.583 s | |

Loading the 519 KB portable build costs 0.065 s to parse plus 0.009 s to
execute, which lands in driver startup and is cheap enough to ignore.

Two consequences for anything building HAP on top of this:

- **Cache the expanded key _and_ the public key.** `sign_expanded` is 2.04x faster
  than `sign`, but `expand_private_key` is free at this resolution, so the 0.816 s
  difference is not the expansion. `ed25519.sign` also derives the public key on
  every call — `pt_scalarbase` + `pt_pack` — before delegating to
  `sign_expanded(expanded, public_key, message)`. A caller that holds only the
  expanded form still pays that scalar multiplication and sees none of the 2.04x.
  Hold both. A full Pair-Verify is two scalar multiplications, one sign and one
  verify: `2(0.459) + 0.786 + 1.583 = 3.29 s`, which is workable only with a
  persistent session.
- **Do not run the chain synchronously.** A single 1.583 s verify holds the Lua
  thread long enough to starve other drivers, the same failure the unaccelerated
  `mod_exp` produces above. Pair-Verify needs its steps spread across timer
  callbacks.

### Randomness is a capability, not an optimisation

`crypto.random` returns cryptographically secure bytes or raises. There is no
weak fallback anywhere in the library: the `math.randomseed(os.time() +
os.clock() * 1000000)` idiom was worth roughly 20 bits at driver startup, and on
5.4+ it actively downgrades a generator the runtime had already seeded well.

Sources in order: `openssl.random(n, true)` behind `Feature.RANDOM`, then
`/dev/urandom`, then failure. Both are live on a Control4 controller -- the
0.8.5 binding's RNG works, and `/dev/urandom` is readable from inside the driver
sandbox (measured 2026-08-08).

It resolves through `openssl_wrapper.get_ungated`, not `get`, so the acceleration
flag does not gate it: everywhere else the flag picks between two correct
implementations, here it would pick between a correct one and a broken one.

Callers holding their own entropy are unaffected -- `ed25519.sign(seed, ...)`,
`x25519.diffie_hellman(priv, ...)` and the SRP `Session:set_private(a)`
(`src/crypto/srp.lua`) all take key material directly. Hosts with neither source
can install one with `random.set_source(draw, name)`.

### bitn dependency

The pure-Lua primitives use `bitn` (portable bitwise ops) for cross-version
support. It is vendored under `vendor/` and bundled into the single-file build.

## Testing

`test/test_<module>.lua` returns a function that runs that module's known-answer
tests (RFC/spec vectors), prints each result and returns false on a failure. The
runner calls each one:

```bash
./run_tests.sh              # all modules
./run_tests.sh sha512       # one module
make test-matrix            # across Lua 5.1–5.5 + LuaJIT 2.1 (CI adds LuaJIT 2.0, no arm64 port)
make build test-bundle      # the same tests against the built files
```

`TEST_BUNDLE=build/crypto.lua ./run_tests.sh` loads that file first and takes
`src/` off the path, so a module missing from the bundle fails instead of
loading from source. CI runs the suite on `src/` and on the build job's files,
in every interpreter and every `openssl-matrix` leg.

`test/with_tests.lua`'s `selftest()` runs every module's tests and fails any
whose tests leave the acceleration flag changed: a driver that enabled
acceleration and then ran them would be left unaccelerated, which on Control4
makes SRP unusable. A test that toggles the flag restores what
`openssl_wrapper.enabled()` returned, not the `CRYPTO_USE_OPENSSL` default. The
runner's lpack pass runs it with the flag flipped, so every run covers both
settings.

## Building

`amalg` produces two single-file distributions from `src/crypto/init.lua`:

```bash
make build          # Output: build/crypto.lua          (core; bitn excluded via `-i bitn`)
                    #         build/crypto-portable.lua  (all dependencies bundled)
                    #         build/crypto-tests.lua     (portable plus test/ and bench/)
```

`crypto.lua` is the **canonical core build**: it excludes `bitn` and expects it
on the Lua path, so it composes with other libraries that share `bitn` without
duplicating it (e.g. lua-noiseprotocol vendors this as `vendor/crypto.lua`
alongside its own `vendor/bitn.lua`). `crypto-portable.lua` bundles every
dependency for a single drop-in file with zero external requires.
`crypto-tests.lua` is built from `test/with_tests.lua`: `dofile` returns the
library with `selftest()` and `benchmark()` added, for running them on a
controller against its own lua-openssl. Version is injected from git tags into
all three.

## CI/CD

- **build.yml**: on push/PR to `main` or `master`.
  - `check` — `make check` (format-check, luacheck, typecheck against
    lua-language-server 3.19.2).
  - `build` — the three single files, uploaded as the `crypto` artifact.
  - `test` — `make test-all test-bundle` across Lua 5.1–5.5 and LuaJIT 2.0/2.1,
    on the build job's files.
  - `openssl-matrix` — installs the real `lua-openssl` rocks `0.8.5-1`, `0.9.2-2`
    and `0.11.1-1` and runs the suite against each with acceleration both on and
    off. This is the only place the DriverWorks feature table above is checked
    against a real binding rather than a stand-in, so a change to
    `openssl_wrapper` that passes `check` and `test` can still fail here. It also
    asserts `bignum.is_accelerated(op)` for every routed bignum operation and
    `p256.is_accelerated()`, since both modules' tests accept a binding they
    decline.
- **release.yml**: on version tags (`v*`) — runs `make test-bundle`, then
  publishes `build/crypto.lua`, `build/crypto-portable.lua` and
  `build/crypto-tests.lua`.

## Code Style

- 2-space indentation
- 120 column width
- Double quotes preferred
- LuaCATS annotations on public functions

stylua and luacheck are invoked with these as CLI flags from the Makefile and
cover `src/` only; there is no `.stylua.toml`. `.luacheckrc` sets
`max_line_length = false`, so the 120-column limit is enforced by stylua alone.
`typecheck` deliberately runs over the whole repo instead — see above.
Annotations are validated where they exist but are nowhere required.

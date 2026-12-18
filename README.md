# lua-crypto

A pure Lua implementation of common cryptographic primitives with **zero external
dependencies** and **optional OpenSSL acceleration**. Runs on Lua 5.1, 5.2, 5.3,
5.4, 5.5, and LuaJIT.

Hashing (SHA-256/512, BLAKE2, and MD5 for interoperability), AEAD ciphers
(ChaCha20-Poly1305, AES-GCM, AES-CCM), the Poly1305 MAC, the ChaCha20 stream
cipher, and Curve25519/448 Diffie-Hellman — portable enough to run inside
sandboxed Lua hosts such as Control4 DriverWorks.

## Features

- **Zero Dependencies**: Pure Lua implementation, no C extensions required
- **Portable**: Runs on any Lua interpreter (5.1+) and LuaJIT
- **Optional OpenSSL acceleration**: Transparently prefers the host `lua-openssl`
  binding for hashing, AEAD and big-number arithmetic when available, and falls
  back to pure Lua automatically
- **Well-tested**: Known-answer tests (RFC vectors) for every module, run against
  the source and the built files

## Supported Algorithms

| Category | Algorithms | Module |
| --- | --- | --- |
| Hash | SHA-256, SHA-512 (+ HMAC) | `crypto.sha256`, `crypto.sha512` |
| Hash | SHA-1 (+ HMAC), collision-broken: interoperability only | `crypto.sha1` |
| Hash | BLAKE2s, BLAKE2b (+ HMAC) | `crypto.blake2` |
| Hash | MD5 (RFC 1321) + HMAC-MD5 (RFC 2104); for interoperability only, collision-broken | `crypto.md5` |
| AEAD | ChaCha20-Poly1305 | `crypto.chacha20_poly1305` |
| AEAD | AES-GCM | `crypto.aes_gcm` |
| AEAD | AES-CCM (RFC 3610, NIST SP 800-38C) | `crypto.aes_ccm` |
| Stream cipher | ChaCha20 | `crypto.chacha20` |
| MAC | Poly1305 | `crypto.poly1305` |
| Diffie-Hellman | X25519 | `crypto.x25519` |
| Diffie-Hellman | X448 | `crypto.x448` |
| Signature | Ed25519 (RFC 8032) | `crypto.ed25519` |
| Signature | ECDSA P-256 with SHA-256, RFC 6979 nonces, raw and DER signatures | `crypto.ecdsa` |
| Signature | RSASSA-PKCS1-v1_5 signing and verification with SHA-256/SHA-512, or a SHA-1 digest (RFC 8017) | `crypto.rsa` |
| Public key | PKCS #10 certification requests for P-256: parse and verify (RFC 2986), SubjectPublicKeyInfo (RFC 5480) | `crypto.pkcs10` |
| Key derivation | HKDF over SHA-256/SHA-512 (RFC 5869) | `crypto.hkdf` |
| Key derivation | PBKDF2-HMAC-SHA256/SHA512 (RFC 8018) | `crypto.pbkdf2` |
| PAKE | SRP-6a client, RFC 5054 group 15 + SHA-512 | `crypto.srp` |
| PAKE | SPAKE2+ (RFC 9383), P256-SHA256-HKDF-SHA256-HMAC-SHA256, both roles | `crypto.spake2plus` |
| Public key | RSA key generation, strict DER export and import (RSAPrivateKey, RSAPublicKey, SubjectPublicKeyInfo, PKCS #8), PKCS #1 v1.5 decryption (RFC 8017) | `crypto.rsa` |
| Big integers | Arbitrary precision, OpenSSL-preferred modexp, mul and divmod | `crypto.bignum` |
| Elliptic curve | NIST P-256 points, scalar multiplication, SEC 1 encoding | `crypto.p256` |
| Randomness | CSPRNG bytes, or a hard failure | `crypto.random` |

## Randomness

Every private key this library generates comes from `crypto.random`, which draws
from `openssl.random(n, true)` or `/dev/urandom` and **raises when it can find
neither**. It will not fall back to `math.random`, which is not a CSPRNG on any
Lua implementation: on 5.1 and LuaJIT it is C `rand()`, and on 5.4+ seeding it
from the clock actively downgrades a generator the runtime had already seeded
well. A driver that fails to pair is a bug report; a driver that pairs with a
guessable long-term identity is a compromised device that looks healthy.

Unlike the accelerated primitives, this is not gated on `crypto.use_openssl()` —
that flag chooses between two correct implementations elsewhere, and it must not
be able to select a weaker source of entropy here.

```lua
local random = require("crypto.random")

if not random.available() then
  -- Neither source exists on this host; supply one rather than pairing weakly.
  random.set_source(function(n) return my_platform_csprng(n) end, "platform")
end

local seed = random.bytes(32)
```

Callers that already have entropy can keep bypassing generation entirely:
`ed25519.sign(seed, ...)`, `x25519.diffie_hellman(priv, ...)` and
`session:set_private(a)` all take key material directly and are unchanged.

## OpenSSL acceleration

The pure-Lua implementations are the baseline and always work. When the host
provides the [`lua-openssl`](https://github.com/zhaozg/lua-openssl) binding —
for example, Control4 DriverWorks exposes it beginning with OS 3.4.1 — you can
opt in to hardware-accelerated hashing, AEAD and big-number arithmetic:

```lua
local crypto = require("crypto")
crypto.use_openssl(true) -- safe: falls back to pure Lua when unavailable
```

Acceleration is applied per primitive and degrades gracefully: if the binding is
missing, or a particular operation is not supported by it, the pure-Lua path is
used instead. **The Curve25519/448 Diffie-Hellman functions and Ed25519 signing
always use the pure-Lua implementations** regardless of this flag: the shipped
`lua-openssl` builds cannot perform the raw X25519/X448 operations, and no
tested build can sign with an Ed25519 key (0.11.1 over OpenSSL 3.6.3 raises
`not support ed25519`).

Capability is resolved per feature rather than assumed from a version number,
because builds of the same version differ. You can inspect what the current host
actually supports:

```lua
crypto.use_openssl(true)
local features = crypto.openssl_wrapper.features()
-- { AAD = false, BN = true, ECB = true, KDF = true, OKP = false, RANDOM = true }  -- e.g. Control4
```

For SRP the difference is not a matter of taste, so `crypto.srp` exposes its own
precondition instead of making callers read another module's feature map:

```lua
if not crypto.srp.is_accelerated() then
  -- Pure Lua takes ~2.5 s per exchange on a Control4 controller (~28 s without
  -- the JIT) against ~0.04 s via bn.powmod, stalling every driver. Refuse.
end
```

Measured behaviour of the bindings covered by CI:

| Binding | AAD | BN | ECB | KDF | OKP | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 0.8.5 (Control4 DriverWorks) | no | yes | yes | yes | no | `cipher:update(aad, true)` ignores the flag and encrypts the AAD as plaintext, so AEAD stays pure Lua here |
| 0.9.2 | yes | yes | yes | yes | no | first version where AAD works |
| 0.11.1 (current upstream) | yes | yes | yes | yes | no | |

`RANDOM` is true on all three. It is resolved outside the `use_openssl` flag,
since entropy is a capability rather than an optimisation.

Note that `bn`'s modular exponentiation is named `powmod`, not `mod_exp`, on
every build tested.

AES-CCM is built in Lua over single AES blocks rather than on the binding's
`aes-128-ccm`, which cannot set the message length on 0.8.5 and returns no tag
without associated data. With `ECB` available those blocks go through
`cipher:encrypt(blocks, key, nil, false)`, and the counter-mode keystream is a
single call.

With `BN` available, `crypto.bignum` routes `mod_exp` through `bn` at any size,
and `mul`, `divmod`, `mod` and `mod_mul` once the work outweighs converting the
operands (5-30x faster at 3072 bits); cheaper calls stay in pure Lua. Each
operation must first reproduce a known answer, results are identical either
way, and `crypto.bignum.is_accelerated(op)` reports per operation.

`crypto.p256` keeps its field elements as `bn` handles for a whole scalar
multiplication (`addmod`, `submod`, `mulmod`, `sqrmod`, `invmod`), converting
only where a point enters or leaves, once the binding has reproduced the
published 2G and 3G. That is about 53 ms per multiplication on a Control4
controller. The pure-Lua fallback takes about 30 ms on a desktop under LuaJIT
and 75-100 ms under PUC Lua; it has not been timed on a controller.
`crypto.p256.is_accelerated()` reports which runs, with a reason when it is
not OpenSSL, and `crypto.spake2plus.is_accelerated()` asks the same question.

## Installation

### Option 1: Single-file Distribution (Recommended)

Download a pre-built single-file module from the
[Releases](https://github.com/finitelabs/lua-crypto/releases) page:

- **`crypto.lua`** — the canonical **core** build. Requires `bitn`
  ([lua-bitn](https://github.com/finitelabs/lua-bitn)) on the Lua path. Use this
  when composing with other libraries that already provide `bitn`, so the shared
  dependency is vendored only once.
- **`crypto-portable.lua`** — **portable** build with every dependency bundled
  in (zero external dependencies). Use this when you want a single drop-in file.
- **`crypto-tests.lua`** — the portable build plus every test and benchmark, for
  running them where the library runs. `dofile("crypto-tests.lua")` returns the
  library with `selftest()` and `benchmark()` added. The other two files carry
  no test code.

### Option 2: From Source

```bash
git clone https://github.com/finitelabs/lua-crypto.git
cd lua-crypto
```

Add the `src` and `vendor` directories to your Lua path, or copy the files into
your project.

## Usage

```lua
local crypto = require("crypto")
print(crypto.version())

-- Optionally enable OpenSSL acceleration if available
-- crypto.use_openssl(true)

-- Hashing
local digest = crypto.sha512.sha512_hex("hello world")

-- HMAC
local tag = crypto.sha256.hmac_sha256_hex(key, message)

-- MD5 is collision-broken: use it only where an existing protocol or format requires it
local legacy = crypto.md5.md5_hex("hello world")
local legacy_tag = crypto.md5.hmac_md5_hex(key, message)

-- SHA-1 is collision-broken; use it only where a format or protocol fixes it
local id = crypto.sha1.sha1_hex(public_key_der)
local mac = crypto.sha1.hmac_sha1(key, message)

-- AEAD: encrypt returns ciphertext..tag; decrypt returns plaintext or nil
local sealed = crypto.chacha20_poly1305.encrypt(key, nonce, plaintext, aad)
local opened = crypto.chacha20_poly1305.decrypt(key, nonce, sealed, aad)

-- AES-CCM takes a 7-13 byte nonce and an even tag length from 4 to 16 (default 16)
local ccm_sealed = crypto.aes_ccm.encrypt(key, nonce12, plaintext, aad, 16)
local ccm_opened = crypto.aes_ccm.decrypt(key, nonce12, ccm_sealed, aad, 16)

-- Diffie-Hellman (X25519); generate_keypair() returns private, public
local alice_priv, alice_pub = crypto.x25519.generate_keypair()
local bob_priv, bob_pub = crypto.x25519.generate_keypair()
local shared_a = crypto.x25519.diffie_hellman(alice_priv, bob_pub)
local shared_b = crypto.x25519.diffie_hellman(bob_priv, alice_pub)
```

```lua
-- Ed25519 signatures
local seed, public_key = crypto.ed25519.generate_keypair()
local signature = crypto.ed25519.sign(seed, "message")
assert(crypto.ed25519.verify(public_key, "message", signature))

-- When signing repeatedly with one long-term key, expand it once. This skips
-- both the SHA-512 of the seed and the public-key scalar multiplication.
local expanded = crypto.ed25519.expand_private_key(seed)
local sig2 = crypto.ed25519.sign_expanded(expanded, public_key, "message")
```

```lua
-- ECDSA P-256 with SHA-256; signatures are raw 64-byte r || s
local private, public = crypto.ecdsa.generate_keypair()
local signature = crypto.ecdsa.sign(private, "message")
assert(crypto.ecdsa.verify(public, "message", signature))

-- DER, for OpenSSL and X.509
local der = crypto.ecdsa.signature_to_der(signature)
assert(crypto.ecdsa.signature_from_der(der) == signature)
```

```lua
-- RSA keys from DER (PEM armor is the caller's); each decoder returns nil, err on malformed input
local key = assert(crypto.rsa.private_key_from_der(pkcs1_der))   -- "BEGIN RSA PRIVATE KEY"
local same = assert(crypto.rsa.private_key_from_pkcs8_der(pkcs8_der)) -- "BEGIN PRIVATE KEY"
local public = assert(crypto.rsa.public_key_from_der(spki_der))  -- "BEGIN PUBLIC KEY"; .n and .e
```

```lua
-- PKCS #10 certification request (ECDSA P-256, ecdsa-with-SHA256): parse, then check the self-signature
local request, err = crypto.pkcs10.parse(der) -- nil plus a reason when malformed
assert(request and crypto.pkcs10.verify(request))
local public = request.public_key -- 65-byte uncompressed point
assert(crypto.pkcs10.decode_spki(crypto.pkcs10.encode_spki(public)) == public)
```

```lua
-- SPAKE2+ prover (RFC 9383, P-256). w0 and w1 come from the application's PBKDF,
-- each half reduced with crypto.p256.reduce.
local x = crypto.p256.random_scalar()
local X = crypto.spake2plus.prover_share(w0, x) -- 65 bytes, send to the verifier
local result, err = crypto.spake2plus.prover_finish(w0, w1, x, X, Y, context, id_prover, id_verifier, {
  step = coroutine.yield, -- optional: called between the scalar multiplications
})
-- Compare the verifier's confirmV with result.verifier_confirm in constant
-- time, then send result.prover_confirm; result.shared_key is K_shared.
```

```lua
-- HKDF key derivation
local prk = crypto.hkdf.extract("sha512", "Control-Salt", shared_secret)
local read_key = crypto.hkdf.expand("sha512", prk, "ClientEncrypt-main", 32)
local write_key = crypto.hkdf.expand("sha512", prk, "ServerEncrypt-main", 32)

-- or in one call
local key = crypto.hkdf.hkdf_sha512(salt, shared_secret, info, 32)
assert(shared_a == shared_b)

-- PBKDF2: hash, password, salt, iterations, output length
local derived = crypto.pbkdf2.derive("sha256", password, salt, 10000, 32)
```

## Development

### Setup

```bash
# Install development dependencies (stylua, luacheck, lua-language-server, amalg)
make install-deps
```

### Testing

```bash
make test                # Run every module's tests
make test-sha512         # Run a specific module's tests
make test-matrix         # Run tests across all Lua versions
make test-matrix-x25519  # Run a specific module across all Lua versions
make build test-bundle   # Run the tests against the built files

# Or use the script directly with a custom Lua binary
LUA_BINARY=lua5.1 ./run_tests.sh
```

### Benchmarking

```bash
make bench               # Run all benchmarks
make bench-x25519        # Run a specific module benchmark

LUA_BINARY=luajit ./run_benchmarks.sh
```

### Code Quality

```bash
make check               # Run format check, lint, and typecheck
make format              # Format code with stylua
make format-check        # Check formatting without modifying
make lint                # Run luacheck
make typecheck           # Check annotations with lua-language-server
```

### Building

```bash
make build               # Build crypto.lua, crypto-portable.lua and crypto-tests.lua
make clean               # Remove generated files
```

## Security Warning

This is a pure Lua implementation intended for portability and ease of use.
While the algorithms are implemented correctly and pass their test vectors, the
implementation:

- Cannot guarantee constant-time operations
- Has not been independently audited
- Is significantly slower than native implementations (enable OpenSSL
  acceleration where available)

For production use in security-critical applications, prefer native
cryptographic libraries or the OpenSSL-accelerated path.

## License

GNU Affero General Public License v3.0 — see LICENSE file for details.

## Contributing

Contributions are welcome! Please ensure all tests pass and add new tests for
any new functionality.

---

<a href="https://www.buymeacoffee.com/derek.miller" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>

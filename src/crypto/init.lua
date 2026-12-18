--- @module "crypto"
--- Portable cryptographic primitives for Lua with optional OpenSSL acceleration.
--- Pure-Lua implementations of hashing (SHA-256/512, BLAKE2, and MD5 for interoperability), AEAD ciphers
--- (ChaCha20-Poly1305, AES-GCM, AES-CCM), the Poly1305 MAC, HKDF and PBKDF2 key
--- derivation, Curve25519/448 Diffie-Hellman, Ed25519 signatures, SRP-6a, NIST
--- P-256 group arithmetic, ECDSA, SPAKE2+ and RSA key generation, decryption and signatures. Runs on Lua 5.1, 5.2, 5.3, 5.4, 5.5, and
--- LuaJIT with zero C dependencies.
---
--- Key generation draws from `crypto.random`, which uses the host CSPRNG and
--- raises when there is not one. It never falls back to `math.random`.
---
--- When the host provides the lua-openssl binding (e.g. Control4 DriverWorks OS
--- >= 3.4.1), hashing, AEAD, big-number and P-256 arithmetic transparently prefer it
--- for speed and fall back to the pure-Lua implementations otherwise. The
--- elliptic-curve Diffie-Hellman functions (x25519/x448) and Ed25519 signing
--- always use the portable implementations regardless of the OpenSSL flag --
--- the shipped lua-openssl builds cannot perform the raw Curve25519/448
--- operations, and cannot sign with an Ed25519 key even when they can import
--- one.
---
--- @usage
--- local crypto = require("crypto")
--- print(crypto.version())
---
--- -- opt-in OpenSSL acceleration; automatically falls back to pure Lua
--- crypto.use_openssl(true)
---
--- local digest = crypto.sha512.sha512_hex("hello")
--- local ct = crypto.chacha20_poly1305.encrypt(key, nonce, plaintext, aad)
--- local shared = crypto.x25519.diffie_hellman(my_private, their_public)
---
--- @class crypto
local crypto = {
  -- Hash functions
  --- @type crypto.sha256
  sha256 = require("crypto.sha256"),
  --- @type crypto.sha512
  sha512 = require("crypto.sha512"),
  --- @type crypto.md5
  md5 = require("crypto.md5"),
  --- @type crypto.sha1
  sha1 = require("crypto.sha1"),
  --- @type crypto.blake2
  blake2 = require("crypto.blake2"),

  -- AEAD ciphers
  --- @type crypto.chacha20_poly1305
  chacha20_poly1305 = require("crypto.chacha20_poly1305"),
  --- @type crypto.aes_gcm
  aes_gcm = require("crypto.aes_gcm"),
  --- @type crypto.aes_ccm
  aes_ccm = require("crypto.aes_ccm"),

  -- Stream ciphers
  --- @type crypto.chacha20
  chacha20 = require("crypto.chacha20"),

  -- MAC
  --- @type crypto.poly1305
  poly1305 = require("crypto.poly1305"),

  -- Key derivation
  --- @type crypto.hkdf
  hkdf = require("crypto.hkdf"),
  --- @type crypto.pbkdf2
  pbkdf2 = require("crypto.pbkdf2"),

  -- Cryptographically secure randomness (raises rather than returning weak bytes)
  --- @type crypto.random
  random = require("crypto.random"),

  -- Arbitrary-precision integers (OpenSSL-preferred)
  --- @type crypto.bignum
  bignum = require("crypto.bignum"),

  -- Password-authenticated key exchange (client side)
  --- @type crypto.srp
  srp = require("crypto.srp"),

  -- NIST P-256 group arithmetic (OpenSSL-preferred)
  --- @type crypto.p256
  p256 = require("crypto.p256"),

  -- ECDSA over P-256 with SHA-256 (OpenSSL-preferred arithmetic)
  --- @type crypto.ecdsa
  ecdsa = require("crypto.ecdsa"),

  -- PKCS #10 certification requests for P-256 (pure Lua over ecdsa and p256)
  --- @type crypto.pkcs10
  pkcs10 = require("crypto.pkcs10"),

  -- Password-authenticated key exchange over P-256 (both roles)
  --- @type crypto.spake2plus
  spake2plus = require("crypto.spake2plus"),

  -- RSA key generation, PKCS #1 v1.5 decryption and signatures (OpenSSL-preferred arithmetic)
  --- @type crypto.rsa
  rsa = require("crypto.rsa"),

  -- Diffie-Hellman (always pure Lua)
  --- @type crypto.x25519
  x25519 = require("crypto.x25519"),
  --- @type crypto.x448
  x448 = require("crypto.x448"),

  -- Digital signatures (always pure Lua)
  --- @type crypto.ed25519
  ed25519 = require("crypto.ed25519"),

  -- Optional OpenSSL acceleration (exposed for diagnostics and feature queries)
  --- @type crypto.openssl_wrapper
  openssl_wrapper = require("crypto.openssl_wrapper"),
}

local openssl_wrapper = crypto.openssl_wrapper

--- Library version (injected at build time for releases).
local VERSION = "dev"

--- Enable or disable OpenSSL acceleration for the primitives that support it
--- (hashing, AEAD, big-number and P-256 arithmetic). Opt-in and safe: when the lua-openssl binding is
--- unavailable, or a given primitive is not accelerated, the pure-Lua
--- implementation is used automatically. Curve25519/448 always use pure Lua.
--- @param use boolean
function crypto.use_openssl(use)
  openssl_wrapper.use(use)
end

--- Get the library version string.
--- @return string version Version string (e.g., "v1.0.0" or "dev")
function crypto.version()
  return VERSION
end

return crypto

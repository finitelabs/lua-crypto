--- @module "crypto.ecdsa"
--- ECDSA over NIST P-256 with SHA-256 (FIPS 186-5), on `crypto.p256`.
---
--- Signatures are the raw 64-byte `r || s` form that JOSE and IEEE P1363 use.
--- `signature_to_der` and `signature_from_der` convert to and from the
--- DER `SEQUENCE { r INTEGER, s INTEGER }` that OpenSSL and X.509 use.
---
--- Signing is deterministic: the nonce comes from HMAC-DRBG over the private key
--- and the message hash (RFC 6979), so it needs no entropy at signing time and a
--- bad random source cannot leak the key through a repeated nonce. `s` is not
--- reduced to the lower half of its range, and `verify` accepts either half.
---
--- Signing is one scalar multiplication and verifying is two, so it runs on
--- OpenSSL exactly when `crypto.p256` does. On a host where Lua runs one driver
--- at a time, `opts.step` is called between the two multiplications in `verify`
--- so the caller can spread them over timer ticks. Like the rest of this
--- library, none of it is constant time.
---
--- @usage
--- local ecdsa = require("crypto.ecdsa")
--- local private, public = ecdsa.generate_keypair()
--- local signature = ecdsa.sign(private, "message") -- 64 bytes, r || s
--- assert(ecdsa.verify(public, "message", signature))
--- local der = ecdsa.signature_to_der(signature) -- for OpenSSL and X.509
---
--- @class crypto.ecdsa
local ecdsa = {}

local bignum = require("crypto.bignum")
local p256 = require("crypto.p256")
local sha256 = require("crypto.sha256")

-- Local references for performance
local string_byte = string.byte
local string_char = string.char
local string_rep = string.rep
local string_sub = string.sub

--- @class crypto.ecdsa.Options
--- @field step? fun() Called between the two scalar multiplications of `verify`

-- ============================================================================
-- CONSTANTS
-- ============================================================================

local N_BN = bignum.from_bytes(p256.n)
local N_MINUS_2_BN = bignum.sub(N_BN, bignum.from_hex("02"))

-- ============================================================================
-- INTERNAL HELPERS
-- ============================================================================

--- Raise unless `private` is a scalar in [1, n-1].
--- @param private any
local function check_private_key(private)
  if type(private) ~= "string" or #private ~= 32 then
    error("ECDSA: a private key must be a 32-byte big-endian scalar", 3)
  end
  local d = bignum.from_bytes(private)
  if bignum.is_zero(d) or bignum.compare(d, N_BN) >= 0 then
    error("ECDSA: a private key must be in [1, n-1]", 3)
  end
end

--- The step callback from `opts`, or a no-op.
--- @param opts crypto.ecdsa.Options?
--- @return fun() step
local function stepper(opts)
  if opts == nil then
    return function() end
  end
  if type(opts) ~= "table" then
    error("ECDSA: opts must be a table", 3)
  end
  local step = opts.step
  if step == nil then
    return function() end
  end
  if type(step) ~= "function" then
    error("ECDSA: opts.step must be a function", 3)
  end
  return step
end

--- Whether a big number is in [1, n-1].
--- @param value BigNum
--- @return boolean
local function is_valid_scalar(value)
  return not bignum.is_zero(value) and bignum.compare(value, N_BN) < 0
end

--- Modular inverse mod n by Fermat's little theorem.
--- @param value BigNum In [1, n-1]
--- @return BigNum inverse
local function invert(value)
  return bignum.mod_exp(value, N_MINUS_2_BN, N_BN)
end

--- Candidate nonces from HMAC-DRBG over SHA-256 (RFC 6979 3.2). Each call
--- returns the next 32-byte candidate; the caller rejects any outside [1, n-1].
--- @param private string 32-byte private key
--- @param digest string SHA-256 of the message
--- @return fun(): string next
local function nonce_candidates(private, digest)
  local hmac = sha256.hmac_sha256
  -- bits2octets: the digest reduced mod n
  local h1 = bignum.to_bytes(bignum.mod(bignum.from_bytes(digest), N_BN), 32)
  local v = string_rep("\1", 32)
  local k = string_rep("\0", 32)
  k = hmac(k, v .. "\0" .. private .. h1)
  v = hmac(k, v)
  k = hmac(k, v .. "\1" .. private .. h1)
  v = hmac(k, v)

  local first = true
  return function()
    if not first then
      k = hmac(k, v .. "\0")
      v = hmac(k, v)
    end
    first = false
    v = hmac(k, v)
    return v
  end
end

--- DER INTEGER for a 32-byte unsigned value.
--- @param value string 32 big-endian bytes
--- @return string der
local function der_integer(value)
  local start = 1
  while start < 32 and string_byte(value, start) == 0 do
    start = start + 1
  end
  local body = string_sub(value, start)
  if string_byte(body, 1) >= 0x80 then
    body = "\0" .. body
  end
  return "\2" .. string_char(#body) .. body
end

--- Read a DER INTEGER at `pos` as 32 unsigned big-endian bytes.
--- @param der string
--- @param pos integer
--- @return string? value
--- @return integer|string pos_or_err Position after the integer, or the reason
local function read_der_integer(der, pos)
  if string_byte(der, pos) ~= 2 then
    return nil, "ecdsa: expected a DER INTEGER"
  end
  local len = string_byte(der, pos + 1)
  if len == nil or len == 0 or len > 33 or pos + 1 + len > #der then
    return nil, "ecdsa: bad DER INTEGER length"
  end
  local body = string_sub(der, pos + 2, pos + 1 + len)
  local first = string_byte(body, 1)
  if first >= 0x80 then
    return nil, "ecdsa: a signature integer cannot be negative"
  end
  if len > 1 and first == 0 then
    if string_byte(body, 2) < 0x80 then
      return nil, "ecdsa: DER INTEGER is not minimally encoded"
    end
    body = string_sub(body, 2)
  end
  if #body > 32 then
    return nil, "ecdsa: a signature integer is longer than 32 bytes"
  end
  return string_rep("\0", 32 - #body) .. body, pos + 2 + len
end

-- ============================================================================
-- PUBLIC INTERFACE
-- ============================================================================

--- Derive the public key for a private key.
--- @param private string 32-byte big-endian scalar in [1, n-1]
--- @return string public 65-byte uncompressed SEC 1 point
function ecdsa.derive_public_key(private)
  check_private_key(private)
  return p256.encode_point(p256.mul_base(private))
end

--- Generate a key pair from `crypto.random`.
--- @return string private 32-byte big-endian scalar
--- @return string public 65-byte uncompressed SEC 1 point
function ecdsa.generate_keypair()
  local private = p256.random_scalar()
  return private, p256.encode_point(p256.mul_base(private))
end

--- Sign a message with SHA-256.
--- @param private string 32-byte big-endian scalar in [1, n-1]
--- @param message string
--- @return string signature 64 bytes, r || s
function ecdsa.sign(private, message)
  check_private_key(private)
  if type(message) ~= "string" then
    error("ECDSA: the message must be a string", 2)
  end
  local digest = sha256.sha256(message)
  local e = bignum.from_bytes(digest)
  local d = bignum.from_bytes(private)
  local next_candidate = nonce_candidates(private, digest)

  while true do
    local candidate = next_candidate()
    local k = bignum.from_bytes(candidate)
    if is_valid_scalar(k) then
      local point = p256.mul_base(candidate)
      local r = bignum.mod(bignum.from_bytes(string_sub(p256.encode_point(point), 2, 33)), N_BN)
      if not bignum.is_zero(r) then
        local s = bignum.mod_mul(invert(k), bignum.mod_add(e, bignum.mod_mul(r, d, N_BN), N_BN), N_BN)
        if not bignum.is_zero(s) then
          return bignum.to_bytes(r, 32) .. bignum.to_bytes(s, 32)
        end
      end
    end
  end
end

--- Verify a signature over a message with SHA-256.
---
--- Returns false rather than raising for a malformed key or signature, or a
--- non-string argument, since those come from a peer.
--- @param public string SEC 1 point, 65 bytes uncompressed or 33 compressed
--- @param message string
--- @param signature string 64 bytes, r || s
--- @param opts? crypto.ecdsa.Options
--- @return boolean valid
function ecdsa.verify(public, message, signature, opts)
  local step = stepper(opts)
  if type(message) ~= "string" or type(signature) ~= "string" or #signature ~= 64 then
    return false
  end
  local q = p256.decode_point(public)
  if q == nil then
    return false
  end
  local r = bignum.from_bytes(string_sub(signature, 1, 32))
  local s = bignum.from_bytes(string_sub(signature, 33, 64))
  if not is_valid_scalar(r) or not is_valid_scalar(s) then
    return false
  end

  local e = bignum.from_bytes(sha256.sha256(message))
  local w = invert(s)
  local u1 = bignum.to_bytes(bignum.mod_mul(e, w, N_BN), 32)
  local u2 = bignum.to_bytes(bignum.mod_mul(r, w, N_BN), 32)
  local a = p256.mul_base(u1)
  step()
  local b = p256.mul(u2, q)
  local point = p256.add(a, b)
  if p256.is_identity(point) then
    return false
  end
  local x = bignum.mod(bignum.from_bytes(string_sub(p256.encode_point(point), 2, 33)), N_BN)
  return bignum.equals(x, r)
end

--- Convert a raw signature to DER.
--- @param signature string 64 bytes, r || s
--- @return string der SEQUENCE { INTEGER r, INTEGER s }
function ecdsa.signature_to_der(signature)
  if type(signature) ~= "string" or #signature ~= 64 then
    error("ECDSA: a raw signature must be 64 bytes", 2)
  end
  local body = der_integer(string_sub(signature, 1, 32)) .. der_integer(string_sub(signature, 33, 64))
  return "\48" .. string_char(#body) .. body
end

--- Convert a DER signature to raw `r || s`.
---
--- Strict DER: minimal lengths, positive integers and no trailing bytes.
--- Returns nil and a reason rather than raising, since the input is normally a
--- peer's.
--- @param der string
--- @return string? signature 64 bytes, r || s
--- @return string? err Why it is invalid
function ecdsa.signature_from_der(der)
  if type(der) ~= "string" or string_byte(der, 1) ~= 0x30 then
    return nil, "ecdsa: expected a DER SEQUENCE"
  end
  -- Two 33-byte integers fit in a one-byte length, so the long form is never valid.
  if string_byte(der, 2) ~= #der - 2 or #der > 72 then
    return nil, "ecdsa: bad DER SEQUENCE length"
  end
  local r, pos = read_der_integer(der, 3)
  if r == nil then
    return nil, pos --[[@as string]]
  end
  local s
  s, pos = read_der_integer(der, pos --[[@as integer]])
  if s == nil then
    return nil, pos --[[@as string]]
  end
  if pos ~= #der + 1 then
    return nil, "ecdsa: trailing bytes after the signature"
  end
  return r .. s
end

--- Whether the scalar multiplications run on OpenSSL; see `crypto.p256.is_accelerated`.
--- @return boolean accelerated
--- @return string|nil reason Why not, when not
function ecdsa.is_accelerated()
  return p256.is_accelerated()
end

return ecdsa

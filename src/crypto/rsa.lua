--- @module "crypto.rsa"
--- RSA key generation, DER encoding and PKCS #1 v1.5 decryption (RFC 8017).
---
--- Enough RSA for a client that hands a device its public key and decrypts what
--- the device sends back: TP-Link's AES transport is the case it was written for.
--- It also signs and verifies with RSASSA-PKCS1-v1_5. There is no encryption.
---
--- The arithmetic is `crypto.bignum`, so modular exponentiation runs on OpenSSL
--- when acceleration is enabled and in pure Lua otherwise. Primes are drawn from
--- `crypto.random`, which raises rather than return weak bytes.
---
--- Key generation is many modular exponentiations. On a host where Lua runs one
--- driver at a time, `opts.step` is called between them so the caller can spread
--- the work over timer ticks (yield from a coroutine, for instance).
---
--- PKCS #1 v1.5 decryption is open to padding-oracle attacks when its failures
--- can be told apart by a party that chooses ciphertexts. Every failure here
--- returns the same message; a caller must not reveal more than that either.
---
--- @usage
--- local rsa = require("crypto.rsa")
--- local key = rsa.generate(1024)
--- send(rsa.public_key_der(key))
--- local secret = assert(rsa.decrypt_pkcs1(key, reply))
--- save(rsa.private_key_der(key)) -- rsa.private_key_from_der reads it back
---
--- @class crypto.rsa
local rsa = {}

local bignum = require("crypto.bignum")
local random = require("crypto.random")
local sha256 = require("crypto.sha256")
local sha512 = require("crypto.sha512")

local floor = math.floor
local string_byte = string.byte
local string_char = string.char
local string_find = string.find
local string_rep = string.rep
local string_sub = string.sub
local table_concat = table.concat

--- An RSA public key as `crypto.bignum` values.
--- @class RsaPublicKey
--- @field n BigNum Modulus
--- @field e BigNum Public exponent

--- An RSA private key with its CRT values, all as `crypto.bignum` values.
--- @class RsaPrivateKey: RsaPublicKey
--- @field d BigNum Private exponent
--- @field p BigNum First prime
--- @field q BigNum Second prime
--- @field dp BigNum d mod (p - 1)
--- @field dq BigNum d mod (q - 1)
--- @field qinv BigNum q^-1 mod p

--- @class RsaGenerateOptions
--- @field step? fun() Called between modular exponentiations

local E = 65537
local LIMB_RADIX = 2 ^ 24
local DECRYPT_ERROR = "rsa: decryption error"

-- Odd primes below 2048, for trial division before Miller-Rabin.
local SMALL_PRIMES = {}
do
  local composite = {}
  for i = 3, 2047, 2 do
    if not composite[i] then
      SMALL_PRIMES[#SMALL_PRIMES + 1] = i
      for j = i * i, 2047, 2 * i do
        composite[j] = true
      end
    end
  end
end

--- Remainder of a big number by a small one (below 2^24), from its limbs.
--- @param a BigNum
--- @param m integer
--- @return integer
local function small_mod(a, m)
  local r = 0
  for k = #a, 1, -1 do
    r = (r * LIMB_RADIX + a[k]) % m
  end
  return r
end

--- Modular inverse by the extended Euclidean algorithm, with every coefficient
--- kept in [0, m) since big numbers are unsigned.
--- @param a BigNum
--- @param m BigNum
--- @return BigNum|nil inverse nil when a and m share a factor
local function mod_inverse(a, m)
  local r0, r1 = m, bignum.mod(a, m)
  local t0, t1 = bignum.zero(), bignum.one()
  while not bignum.is_zero(r1) do
    local q, r = bignum.divmod(r0, r1)
    r0, r1 = r1, r
    t0, t1 = t1, bignum.mod_sub(t0, bignum.mod_mul(q, t1, m), m)
  end
  if not bignum.equals(r0, bignum.one()) then
    return nil
  end
  return t0
end

--- Miller-Rabin rounds for a random candidate of this many bits: the
--- average-case bounds of HAC Table 4.4 (OpenSSL 1.0's BN_prime_checks_for_size),
--- an error below 2^-80.
--- @param bits integer
--- @return integer
local function rounds_for(bits)
  if bits >= 1300 then
    return 2
  elseif bits >= 850 then
    return 3
  elseif bits >= 650 then
    return 4
  elseif bits >= 550 then
    return 5
  elseif bits >= 450 then
    return 6
  elseif bits >= 400 then
    return 7
  elseif bits >= 350 then
    return 8
  elseif bits >= 300 then
    return 9
  end
  return 12
end

--- Miller-Rabin with random bases. `n` is odd and above every small prime.
--- @param n BigNum
--- @param rounds integer
--- @param step fun()
--- @return boolean probably_prime
local function miller_rabin(n, rounds, step)
  local one = bignum.one()
  local two = bignum.from_number(2)
  local n1 = bignum.sub(n, one)
  local d, s = n1, 0
  while d[1] % 2 == 0 do
    d = bignum.divmod(d, two)
    s = s + 1
  end
  local width = bignum.byte_length(n)
  local span = bignum.sub(n, bignum.from_number(3))
  for _ = 1, rounds do
    local a = bignum.add(bignum.mod(bignum.from_bytes(random.bytes(width)), span), two)
    local x = bignum.mod_exp(a, d, n)
    step()
    if not bignum.equals(x, one) and not bignum.equals(x, n1) then
      local witness = true
      for _ = 1, s - 1 do
        x = bignum.mod_mul(x, x, n)
        if bignum.equals(x, n1) then
          witness = false
          break
        end
      end
      if witness then
        return false
      end
    end
  end
  return true
end

--- A random prime of exactly `bits` bits with its top two bits set, so the
--- product of two is exactly twice as long, and with p - 1 coprime to E.
--- @param bits integer A multiple of 8
--- @param step fun()
--- @return BigNum
local function random_prime(bits, step)
  local width = bits / 8
  local rounds = rounds_for(bits)
  while true do
    local raw = random.bytes(width)
    raw = string_char(192 + string_byte(raw, 1) % 64)
      .. string_sub(raw, 2, width - 1)
      .. string_char(string_byte(raw, width) - string_byte(raw, width) % 2 + 1)
    local base = bignum.from_bytes(raw)
    local residues = {}
    for i, p in ipairs(SMALL_PRIMES) do
      residues[i] = small_mod(base, p)
    end
    -- Walk odd offsets from the random start, trial-dividing by the residues.
    for delta = 0, 65534, 2 do
      local clear = true
      for i, p in ipairs(SMALL_PRIMES) do
        if (residues[i] + delta) % p == 0 then
          clear = false
          break
        end
      end
      if clear then
        local candidate = bignum.add(base, bignum.from_number(delta))
        if bignum.bit_length(candidate) ~= bits then
          break
        end
        if small_mod(candidate, E) ~= 1 and miller_rabin(candidate, rounds, step) then
          return candidate
        end
      end
    end
  end
end

--- The step callback from `opts`, or a no-op.
--- @param opts? RsaGenerateOptions
--- @return fun()
local function stepper(opts)
  if opts == nil or opts.step == nil then
    return function() end
  end
  if type(opts.step) ~= "function" then
    error("rsa: opts.step must be a function", 3)
  end
  return opts.step
end

--- Fills in d and the CRT values from the primes.
--- @param p BigNum
--- @param q BigNum
--- @param e BigNum
--- @return RsaPrivateKey|nil key nil when e is not invertible
local function from_primes(p, q, e)
  local one = bignum.one()
  local p1, q1 = bignum.sub(p, one), bignum.sub(q, one)
  local d = mod_inverse(e, bignum.mul(p1, q1))
  local qinv = mod_inverse(q, p)
  if d == nil or qinv == nil then
    return nil
  end
  return {
    n = bignum.mul(p, q),
    e = e,
    d = d,
    p = p,
    q = q,
    dp = bignum.mod(d, p1),
    dq = bignum.mod(d, q1),
    qinv = qinv,
  }
end

--- Generates an RSA key with public exponent 65537.
--- @param bits? integer Modulus length, a multiple of 16 from 512; 2048 when omitted
--- @param opts? RsaGenerateOptions
--- @return RsaPrivateKey key
function rsa.generate(bits, opts)
  bits = bits or 2048
  if type(bits) ~= "number" or bits < 512 or bits % 16 ~= 0 then
    error("rsa: key length must be a multiple of 16 from 512, got " .. tostring(bits), 2)
  end
  local step = stepper(opts)
  local e = bignum.from_number(E)
  while true do
    local p = random_prime(bits / 2, step)
    local q = random_prime(bits / 2, step)
    if not bignum.equals(p, q) then
      local key = from_primes(p, q, e)
      if key then
        return key
      end
    end
  end
end

--- Whether the modular exponentiations run on OpenSSL; see `crypto.bignum.is_accelerated`.
--- @return boolean accelerated
--- @return string|nil reason Why not, when not
function rsa.is_accelerated()
  return bignum.is_accelerated("mod_exp")
end

--- RSADP (RFC 8017 section 5.1.2) and RSASP1 (section 5.2.1) are the same
--- computation, x^d mod n, done through the CRT values (Garner's recombination).
--- @param key RsaPrivateKey
--- @param x BigNum Below the modulus
--- @return BigNum
local function crt_private_op(key, x)
  local m1 = bignum.mod_exp(bignum.mod(x, key.p), key.dp, key.p)
  local m2 = bignum.mod_exp(bignum.mod(x, key.q), key.dq, key.q)
  local h = bignum.mod_mul(key.qinv, bignum.mod_sub(m1, bignum.mod(m2, key.p), key.p), key.p)
  return bignum.add(m2, bignum.mul(h, key.q))
end

--- Decrypts an RSAES-PKCS1-v1_5 ciphertext (RFC 8017 section 7.2.2).
--- @param key RsaPrivateKey
--- @param ciphertext string Exactly the modulus length in bytes
--- @return string|nil plaintext
--- @return string|nil err The same message for every failure
function rsa.decrypt_pkcs1(key, ciphertext)
  local k = bignum.byte_length(key.n)
  if type(ciphertext) ~= "string" or #ciphertext ~= k or k < 11 then
    return nil, DECRYPT_ERROR
  end
  local c = bignum.from_bytes(ciphertext)
  if bignum.compare(c, key.n) >= 0 then
    return nil, DECRYPT_ERROR
  end
  local em = bignum.to_bytes(crt_private_op(key, c), k)
  local separator = string_find(em, "\0", 3, true)
  if string_byte(em, 1) ~= 0 or string_byte(em, 2) ~= 2 or separator == nil or separator < 11 then
    return nil, DECRYPT_ERROR
  end
  return string_sub(em, separator + 1)
end

-- RSASSA-PKCS1-v1_5 signatures (RFC 8017 sections 8.2 and 9.2)

-- DigestInfo prefixes, RFC 8017 section 9.2 note 1: the DER of everything in
-- DigestInfo before the digest itself.
local DIGEST_INFO = {
  sha1 = { prefix = "\48\33\48\9\6\5\43\14\3\2\26\5\0\4\20", length = 20 },
  sha256 = { prefix = "\48\49\48\13\6\9\96\134\72\1\101\3\4\2\1\5\0\4\32", length = 32 },
  sha512 = { prefix = "\48\81\48\13\6\9\96\134\72\1\101\3\4\2\3\5\0\4\64", length = 64 },
}

local HASHES = {
  sha256 = sha256.sha256,
  sha512 = sha512.sha512,
}

local VERIFY_ERROR_LENGTH = "rsa: signature length is not the modulus length"
local VERIFY_ERROR_RANGE = "rsa: signature representative is not below the modulus"
local VERIFY_ERROR_MISMATCH = "rsa: invalid signature"

--- EMSA-PKCS1-v1_5 with the encoded `t` as given (RFC 8017 section 9.2 steps 3-5):
--- 0x00 || 0x01 || PS || 0x00 || T, PS being at least 8 bytes of 0xFF.
--- @param t string
--- @param k integer Modulus length in bytes
--- @return string|nil em
--- @return string|nil err
local function emsa_pkcs1_encode(t, k)
  if k < #t + 11 then
    return nil, "rsa: modulus too short for this signature block"
  end
  return "\0\1" .. string_rep("\255", k - #t - 3) .. "\0" .. t
end

--- The DigestInfo for `digest`, which must be what `hash` produces.
--- @param hash string
--- @param digest string
--- @return string|nil t
--- @return string|nil err
local function digest_info(hash, digest)
  local info = type(hash) == "string" and DIGEST_INFO[hash] or nil
  if info == nil then
    return nil, "rsa: unsupported hash " .. tostring(hash)
  end
  if type(digest) ~= "string" or #digest ~= info.length then
    return nil, "rsa: digest is not " .. info.length .. " bytes"
  end
  return info.prefix .. digest
end

--- The digest of `message` and its DigestInfo, for the hashes this module can compute.
--- @param hash string
--- @param message string
--- @return string|nil t
--- @return string|nil err
local function message_info(hash, message)
  local compute = type(hash) == "string" and HASHES[hash] or nil
  if compute == nil then
    return nil, "rsa: unsupported hash " .. tostring(hash)
  end
  if type(message) ~= "string" then
    return nil, "rsa: message must be a string"
  end
  return digest_info(hash, compute(message))
end

--- Signs an encoded block T (RSASSA-PKCS1-V1_5-SIGN, RFC 8017 section 8.2.1).
--- @param key RsaPrivateKey
--- @param t string
--- @return string|nil signature
--- @return string|nil err
local function sign_block(key, t)
  local k = bignum.byte_length(key.n)
  local em, err = emsa_pkcs1_encode(t, k)
  if em == nil then
    return nil, err
  end
  return bignum.to_bytes(crt_private_op(key, bignum.from_bytes(em)), k)
end

--- Verifies a signature over an encoded block T (RSASSA-PKCS1-V1_5-VERIFY,
--- RFC 8017 section 8.2.2). EM is recomputed and compared whole rather than
--- parsed, so no padding or DigestInfo variant that was not produced by the
--- encoding is accepted.
--- @param key RsaPublicKey
--- @param t string
--- @param signature string
--- @return boolean|nil ok
--- @return string|nil err
local function verify_block(key, t, signature)
  local k = bignum.byte_length(key.n)
  if type(signature) ~= "string" or #signature ~= k then
    return nil, VERIFY_ERROR_LENGTH
  end
  local s = bignum.from_bytes(signature)
  if bignum.compare(s, key.n) >= 0 then
    return nil, VERIFY_ERROR_RANGE
  end
  local expected, err = emsa_pkcs1_encode(t, k)
  if expected == nil then
    return nil, err
  end
  if bignum.to_bytes(bignum.mod_exp(s, key.e, key.n), k) ~= expected then
    return nil, VERIFY_ERROR_MISMATCH
  end
  return true
end

--- Signs `message` with RSASSA-PKCS1-v1_5 (RFC 8017 section 8.2.1), hashing it
--- with `crypto.sha256` or `crypto.sha512`.
---
--- Signing is not constant-time: the modular exponentiations take time that
--- depends on the private key, so it is not safe against an attacker who can
--- time it. The signature is deterministic.
--- @param key RsaPrivateKey
--- @param message string
--- @param hash "sha256"|"sha512"
--- @return string|nil signature As long as the modulus
--- @return string|nil err
function rsa.sign_pkcs1(key, message, hash)
  local t, err = message_info(hash, message)
  if t == nil then
    return nil, err
  end
  return sign_block(key, t)
end

--- Signs a digest computed elsewhere, which is how a SHA-1 signature is made.
--- Same as `sign_pkcs1`, and not constant-time either.
--- @param key RsaPrivateKey
--- @param hash "sha1"|"sha256"|"sha512" The algorithm that produced `digest`
--- @param digest string
--- @return string|nil signature
--- @return string|nil err
function rsa.sign_digest_pkcs1(key, hash, digest)
  local t, err = digest_info(hash, digest)
  if t == nil then
    return nil, err
  end
  return sign_block(key, t)
end

--- Verifies an RSASSA-PKCS1-v1_5 signature over `message` (RFC 8017 section 8.2.2).
--- @param key RsaPublicKey A public or private key
--- @param message string
--- @param signature string
--- @param hash "sha256"|"sha512"
--- @return boolean|nil ok true when valid, nil otherwise
--- @return string|nil err
function rsa.verify_pkcs1(key, message, signature, hash)
  local t, err = message_info(hash, message)
  if t == nil then
    return nil, err
  end
  return verify_block(key, t, signature)
end

--- Verifies a signature over a digest computed elsewhere.
--- @param key RsaPublicKey
--- @param hash "sha1"|"sha256"|"sha512" The algorithm that produced `digest`
--- @param digest string
--- @param signature string
--- @return boolean|nil ok
--- @return string|nil err
function rsa.verify_digest_pkcs1(key, hash, digest, signature)
  local t, err = digest_info(hash, digest)
  if t == nil then
    return nil, err
  end
  return verify_block(key, t, signature)
end

-- DER

--- @param n integer
--- @return string
local function der_length(n)
  if n < 128 then
    return string_char(n)
  elseif n < 256 then
    return string_char(0x81, n)
  end
  return string_char(0x82, floor(n / 256), n % 256)
end

--- @param tag integer
--- @param body string
--- @return string
local function der(tag, body)
  return string_char(tag) .. der_length(#body) .. body
end

--- @param value BigNum
--- @return string
local function der_integer(value)
  local body = bignum.to_bytes(value)
  if body == "" or string_byte(body, 1) >= 0x80 then
    body = "\0" .. body
  end
  return der(0x02, body)
end

--- @param items string[]
--- @return string
local function der_sequence(items)
  return der(0x30, table_concat(items))
end

-- rsaEncryption (1.2.840.113549.1.1.1), whose AlgorithmIdentifier carries NULL parameters.
local RSA_ENCRYPTION_OID = "\42\134\72\134\247\13\1\1\1"
local RSA_ENCRYPTION = der_sequence({ der(0x06, RSA_ENCRYPTION_OID), "\5\0" })

--- The public key as a DER SubjectPublicKeyInfo (RFC 5280), the body of a
--- "BEGIN PUBLIC KEY" PEM.
--- @param key RsaPublicKey|RsaPrivateKey
--- @return string der
function rsa.public_key_der(key)
  local public = der_sequence({ der_integer(key.n), der_integer(key.e) })
  return der_sequence({ RSA_ENCRYPTION, der(0x03, "\0" .. public) })
end

--- The private key as a DER RSAPrivateKey (RFC 8017 appendix A.1.2), the body
--- of a "BEGIN RSA PRIVATE KEY" PEM.
--- @param key RsaPrivateKey
--- @return string der
function rsa.private_key_der(key)
  return der_sequence({
    der_integer(bignum.zero()),
    der_integer(key.n),
    der_integer(key.e),
    der_integer(key.d),
    der_integer(key.p),
    der_integer(key.q),
    der_integer(key.dp),
    der_integer(key.dq),
    der_integer(key.qinv),
  })
end

--- Reads one DER element at `pos` under X.690 section 10.1: a definite length in
--- its shortest form. Only single-byte tags are used by the structures here, so a
--- high-tag-number first byte is left to the caller's tag comparison to reject.
--- @param s string
--- @param pos integer
--- @return integer|nil tag
--- @return string|nil body
--- @return integer|nil next_pos
--- @return string|nil err
local function der_read(s, pos)
  local tag, first = string_byte(s, pos, pos + 1)
  if tag == nil or first == nil then
    return nil, nil, nil, "rsa: DER is truncated"
  end
  local length, start = first, pos + 2
  if first >= 0x80 then
    local count = first - 0x80
    if count == 0 then
      return nil, nil, nil, "rsa: DER length is indefinite"
    elseif count > 4 then
      return nil, nil, nil, "rsa: DER length is too long"
    end
    length = 0
    for i = 1, count do
      local b = string_byte(s, pos + 1 + i)
      if b == nil then
        return nil, nil, nil, "rsa: DER is truncated"
      end
      if i == 1 and b == 0 then
        return nil, nil, nil, "rsa: DER length has a leading zero byte"
      end
      length = length * 256 + b
    end
    if length < 128 then
      return nil, nil, nil, "rsa: DER length is not minimal"
    end
    start = pos + 2 + count
  end
  local stop = start + length - 1
  if stop > #s then
    return nil, nil, nil, "rsa: DER is truncated"
  end
  return tag, string_sub(s, start, stop), stop + 1
end

--- Reads the one element that makes up all of `s`.
--- @param s string
--- @param expected integer The required tag
--- @return string|nil body
--- @return string|nil err
local function der_only(s, expected)
  if type(s) ~= "string" then
    return nil, "rsa: DER must be a string"
  end
  local tag, body, after, err = der_read(s, 1)
  if tag == nil then
    return nil, err
  elseif tag ~= expected then
    return nil, "rsa: unexpected DER tag"
  elseif after ~= #s + 1 then
    return nil, "rsa: trailing bytes after the DER element"
  end
  return body
end

--- Reads an element of a constructed body and requires its tag.
--- @param body string
--- @param pos integer
--- @param expected integer
--- @return string|nil contents
--- @return integer|nil next_pos
--- @return string|nil err
local function der_next(body, pos, expected)
  local tag, contents, after, err = der_read(body, pos)
  if tag == nil then
    return nil, nil, err
  elseif tag ~= expected then
    return nil, nil, "rsa: unexpected DER tag"
  end
  return contents, after
end

--- Reads a non-negative INTEGER in its minimal encoding (X.690 section 8.3.2).
--- @param body string
--- @param pos integer
--- @return BigNum|nil value
--- @return integer|nil next_pos
--- @return string|nil err
local function der_next_integer(body, pos)
  local contents, after, err = der_next(body, pos, 0x02)
  if contents == nil then
    return nil, nil, err
  elseif contents == "" then
    return nil, nil, "rsa: INTEGER is empty"
  end
  local first, second = string_byte(contents, 1, 2)
  if first >= 0x80 then
    return nil, nil, "rsa: INTEGER is negative"
  elseif first == 0 and second ~= nil and second < 0x80 then
    return nil, nil, "rsa: INTEGER is not minimal"
  end
  return bignum.from_bytes(contents), after
end

--- Reads `count` consecutive INTEGERs that fill `body`.
--- @param body string
--- @param count integer
--- @return BigNum[]|nil values
--- @return string|nil err
local function der_integers(body, count)
  local values = {}
  local pos = 1
  for i = 1, count do
    local value, after, err = der_next_integer(body, pos)
    if value == nil then
      return nil, err
    end
    --- @cast after integer
    values[i] = value
    pos = after
  end
  if pos ~= #body + 1 then
    return nil, "rsa: unexpected data after the last field"
  end
  return values
end

--- Requires the contents of an AlgorithmIdentifier to be rsaEncryption with
--- NULL parameters (RFC 3279 section 2.3.1 says the parameters must be NULL).
--- @param algorithm string
--- @return string|nil err
local function check_rsa_algorithm(algorithm)
  local oid, after, err = der_next(algorithm, 1, 0x06)
  if oid == nil then
    return err
  elseif oid ~= RSA_ENCRYPTION_OID then
    return "rsa: the algorithm is not rsaEncryption"
  end
  --- @cast after integer
  local parameters, stop = der_next(algorithm, after, 0x05)
  if parameters ~= "" or stop ~= #algorithm + 1 then
    return "rsa: the algorithm parameters are not NULL"
  end
  return nil
end

--- The checks RFC 8017 section 3.1 puts on a public key.
--- @param n BigNum
--- @param e BigNum
--- @return string|nil err
local function check_public(n, e)
  -- Checked first: 3 <= e < n forces n >= 4, so n has a limb for the parity test.
  if bignum.compare(e, bignum.from_number(3)) < 0 or bignum.compare(e, n) >= 0 then
    return "rsa: the public exponent is outside [3, n - 1]"
  elseif n[1] % 2 == 0 then
    return "rsa: the modulus is even"
  end
  return nil
end

--- An RSA public key, as `crypto.bignum` values.
--- @class RsaPublicKey
--- @field n BigNum Modulus
--- @field e BigNum Public exponent

--- Reads a DER RSAPublicKey (RFC 8017 appendix A.1.1), the body of a
--- "BEGIN RSA PUBLIC KEY" PEM.
--- @param s string
--- @return RsaPublicKey|nil key
--- @return string|nil err
function rsa.public_key_from_pkcs1_der(s)
  local body, err = der_only(s, 0x30)
  if body == nil then
    return nil, err
  end
  local values
  values, err = der_integers(body, 2)
  if values == nil then
    return nil, err
  end
  err = check_public(values[1], values[2])
  if err then
    return nil, err
  end
  return { n = values[1], e = values[2] }
end

--- Reads a DER SubjectPublicKeyInfo for rsaEncryption (RFC 5280 section 4.1.2.7,
--- RFC 3279 section 2.3.1), the body of a "BEGIN PUBLIC KEY" PEM.
--- @param s string
--- @return RsaPublicKey|nil key
--- @return string|nil err
function rsa.public_key_from_der(s)
  local body, err = der_only(s, 0x30)
  if body == nil then
    return nil, err
  end
  local algorithm, pos
  algorithm, pos, err = der_next(body, 1, 0x30)
  if algorithm == nil then
    return nil, err
  end
  --- @cast pos integer
  err = check_rsa_algorithm(algorithm)
  if err then
    return nil, err
  end
  local bits
  bits, pos, err = der_next(body, pos, 0x03)
  if bits == nil then
    return nil, err
  end
  --- @cast pos integer
  if pos ~= #body + 1 then
    return nil, "rsa: unexpected data after the public key"
  elseif string_byte(bits, 1) ~= 0 then
    return nil, "rsa: the BIT STRING has unused bits"
  end
  return rsa.public_key_from_pkcs1_der(string_sub(bits, 2))
end

--- Reads a DER RSAPrivateKey (RFC 8017 appendix A.1.2), as written by
--- `private_key_der` or `openssl rsa -traditional -outform DER`. Only version 0
--- (two primes) is read, and the CRT values are checked against the primes
--- rather than trusted.
--- @param s string
--- @return RsaPrivateKey|nil key
--- @return string|nil err
function rsa.private_key_from_der(s)
  local body, err = der_only(s, 0x30)
  if body == nil then
    return nil, err
  end
  local version, pos
  version, pos, err = der_next_integer(body, 1)
  if version == nil then
    return nil, err
  elseif not bignum.is_zero(version) then
    return nil, "rsa: only version 0 (two-prime) RSAPrivateKey is supported"
  end
  --- @cast pos integer
  local values
  values, err = der_integers(string_sub(body, pos), 8)
  if values == nil then
    return nil, err
  end
  local key = {
    n = values[1],
    e = values[2],
    d = values[3],
    p = values[4],
    q = values[5],
    dp = values[6],
    dq = values[7],
    qinv = values[8],
  }
  local three = bignum.from_number(3)
  if bignum.compare(key.p, three) < 0 or bignum.compare(key.q, three) < 0 then
    return nil, "rsa: a prime is below 3"
  elseif not bignum.equals(bignum.mul(key.p, key.q), key.n) then
    return nil, "rsa: n is not p * q"
  end
  err = check_public(key.n, key.e)
  if err then
    return nil, err
  end
  local one = bignum.one()
  local p1, q1 = bignum.sub(key.p, one), bignum.sub(key.q, one)
  if not bignum.equals(bignum.mod(key.d, p1), key.dp) then
    return nil, "rsa: dp is not d mod (p - 1)"
  elseif not bignum.equals(bignum.mod(key.d, q1), key.dq) then
    return nil, "rsa: dq is not d mod (q - 1)"
  elseif bignum.compare(key.qinv, key.p) >= 0 then
    return nil, "rsa: qinv is not below p"
  elseif not bignum.equals(bignum.mod_mul(key.q, key.qinv, key.p), one) then
    return nil, "rsa: qinv is not the inverse of q modulo p"
  end
  -- e*d = 1 modulo lcm(p - 1, q - 1) is exactly these two congruences.
  local ed = bignum.mul(key.e, key.d)
  if not bignum.equals(bignum.mod(ed, p1), one) then
    return nil, "rsa: e * d is not 1 modulo p - 1"
  elseif not bignum.equals(bignum.mod(ed, q1), one) then
    return nil, "rsa: e * d is not 1 modulo q - 1"
  end
  return key
end

--- Reads a DER PKCS #8 PrivateKeyInfo (RFC 5208, RFC 5958) wrapping an
--- RSAPrivateKey, the body of a "BEGIN PRIVATE KEY" PEM. Version 0 only, and
--- neither the optional attributes [0] nor the RFC 5958 publicKey [1] is read: a
--- key carrying either is rejected as trailing data.
--- @param s string
--- @return RsaPrivateKey|nil key
--- @return string|nil err
function rsa.private_key_from_pkcs8_der(s)
  local body, err = der_only(s, 0x30)
  if body == nil then
    return nil, err
  end
  local version, pos
  version, pos, err = der_next_integer(body, 1)
  if version == nil then
    return nil, err
  elseif not bignum.is_zero(version) then
    return nil, "rsa: only version 0 PrivateKeyInfo is supported"
  end
  --- @cast pos integer
  local algorithm
  algorithm, pos, err = der_next(body, pos, 0x30)
  if algorithm == nil then
    return nil, err
  end
  --- @cast pos integer
  err = check_rsa_algorithm(algorithm)
  if err then
    return nil, err
  end
  local key
  key, pos, err = der_next(body, pos, 0x04)
  if key == nil then
    return nil, err
  end
  --- @cast pos integer
  if pos ~= #body + 1 then
    return nil, "rsa: unexpected data after the private key"
  end
  return rsa.private_key_from_der(key)
end

-- Private functions the tests in test/ check directly.
rsa._internal = {
  der = der,
  der_integer = der_integer,
  der_sequence = der_sequence,
  mod_inverse = mod_inverse,
  small_mod = small_mod,
}

return rsa

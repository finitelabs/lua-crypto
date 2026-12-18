--- @module "crypto.sha1"
--- Pure Lua SHA-1 (FIPS 180-4 section 6.1) and HMAC-SHA1 (RFC 2104).
---
--- SHA-1 is collision-broken: practical collisions have been demonstrated, so it
--- must not be used for new signatures, certificates or any design that relies on
--- collision resistance. It is provided for interoperability only, such as key
--- identifiers and legacy signature formats that fix the hash. HMAC-SHA1 does not
--- depend on collision resistance and is not known to be broken, but new designs
--- should still prefer `crypto.sha256`.
---
--- There is no OpenSSL route: `openssl_wrapper` has no digest feature probe, so
--- unlike SHA-256 and SHA-512 there is nothing that verifies the binding's SHA-1
--- before it would be used. Both entry points always run the portable code.
---
--- @usage
--- local sha1 = require("crypto.sha1")
--- local digest = sha1.sha1_hex("abc") -- a9993e364706816aba3e25717850c26c9cd0d89d
--- local tag = sha1.hmac_sha1(key, message)
---
--- @class crypto.sha1
local sha1 = {}

local bit32 = require("bitn").bit32

local utils = require("crypto.utils")
local bytes = utils.bytes

-- Local references for performance
local bit32_raw_bxor = bit32.raw_bxor
local bit32_raw_band = bit32.raw_band
local bit32_raw_bnot = bit32.raw_bnot
local bit32_raw_rol = bit32.raw_rol
local bit32_raw_add = bit32.raw_add
local bytes_be_bytes_to_u32 = bytes.be_bytes_to_u32
local bytes_u32_to_be_bytes = bytes.u32_to_be_bytes
local string_char = string.char
local string_rep = string.rep
local table_concat = table.concat

local BLOCK_SIZE = 64

-- Round constants K_t, FIPS 180-4 section 4.2.1: one per 20-round group.
local K1 = 0x5a827999
local K2 = 0x6ed9eba1
local K3 = 0x8f1bbcdc
local K4 = 0xca62c1d6

--- @alias Sha1State [integer, integer, integer, integer, integer]

-- Initial hash value H(0), FIPS 180-4 section 5.3.1.
--- @type Sha1State
local H0 = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 }

-- Message schedule reused across blocks to avoid a table allocation per block.
--- @type integer[]
local W = {}
for i = 1, 80 do
  W[i] = 0
end

--- Process one 64-byte block (FIPS 180-4 section 6.1.2).
--- @param block string 64-byte block
--- @param H Sha1State Hash state, updated in place
local function sha1_block(block, H)
  for i = 1, 16 do
    W[i] = bytes_be_bytes_to_u32(block, (i - 1) * 4 + 1)
  end
  for i = 17, 80 do
    W[i] = bit32_raw_rol(bit32_raw_bxor(bit32_raw_bxor(W[i - 3], W[i - 8]), bit32_raw_bxor(W[i - 14], W[i - 16])), 1)
  end

  local a, b, c, d, e = H[1], H[2], H[3], H[4], H[5]

  for t = 1, 80 do
    local f, k
    if t <= 20 then
      -- Ch(b, c, d)
      f = bit32_raw_bxor(bit32_raw_band(b, c), bit32_raw_band(bit32_raw_bnot(b), d))
      k = K1
    elseif t <= 40 then
      -- Parity(b, c, d)
      f = bit32_raw_bxor(b, bit32_raw_bxor(c, d))
      k = K2
    elseif t <= 60 then
      -- Maj(b, c, d)
      f = bit32_raw_bxor(bit32_raw_band(b, c), bit32_raw_bxor(bit32_raw_band(b, d), bit32_raw_band(c, d)))
      k = K3
    else
      f = bit32_raw_bxor(b, bit32_raw_bxor(c, d))
      k = K4
    end
    local temp = bit32_raw_add(bit32_raw_add(bit32_raw_add(bit32_raw_rol(a, 5), f), bit32_raw_add(e, k)), W[t])
    e = d
    d = c
    c = bit32_raw_rol(b, 30)
    b = a
    a = temp
  end

  H[1] = bit32_raw_add(H[1], a)
  H[2] = bit32_raw_add(H[2], b)
  H[3] = bit32_raw_add(H[3], c)
  H[4] = bit32_raw_add(H[4], d)
  H[5] = bit32_raw_add(H[5], e)
end

--- Compute the SHA-1 digest of input data
--- @param data string Input data to hash
--- @return string hash 20-byte binary digest
function sha1.sha1(data)
  --- @type Sha1State
  local H = { H0[1], H0[2], H0[3], H0[4], H0[5] }

  local msg_len = #data
  local msg_len_bits = msg_len * 8

  -- Padding (FIPS 180-4 section 5.1.1): a 1 bit, zeros up to 56 mod 64 bytes, then the
  -- message length in bits as a 64-bit big-endian integer.
  local padding_len = (BLOCK_SIZE - 9 - msg_len) % BLOCK_SIZE
  data = data
    .. string_char(0x80)
    .. string_rep("\0", padding_len)
    .. bytes_u32_to_be_bytes(math.floor(msg_len_bits / 4294967296))
    .. bytes_u32_to_be_bytes(msg_len_bits % 4294967296)

  for i = 1, #data, BLOCK_SIZE do
    sha1_block(data:sub(i, i + BLOCK_SIZE - 1), H)
  end

  local result = {}
  for i = 1, 5 do
    result[i] = bytes_u32_to_be_bytes(H[i])
  end
  return table_concat(result)
end

--- Compute the SHA-1 digest and return it as a hex string
--- @param data string Input data to hash
--- @return string hex 40-character lowercase hex string
function sha1.sha1_hex(data)
  return bytes.to_hex(sha1.sha1(data))
end

--- Compute HMAC-SHA1 (RFC 2104)
--- @param key string Secret key of any length
--- @param data string Data to authenticate
--- @return string hmac 20-byte HMAC value
function sha1.hmac_sha1(key, data)
  -- Keys longer than the block size are hashed first; shorter ones are zero-padded.
  if #key > BLOCK_SIZE then
    key = sha1.sha1(key)
  end
  key = key .. string_rep("\0", BLOCK_SIZE - #key)

  local ipad = bytes.xor_bytes(key, string_rep(string_char(0x36), BLOCK_SIZE))
  local opad = bytes.xor_bytes(key, string_rep(string_char(0x5c), BLOCK_SIZE))
  return sha1.sha1(opad .. sha1.sha1(ipad .. data))
end

--- Compute HMAC-SHA1 and return it as a hex string
--- @param key string Secret key of any length
--- @param data string Data to authenticate
--- @return string hex 40-character lowercase hex string
function sha1.hmac_sha1_hex(key, data)
  return bytes.to_hex(sha1.hmac_sha1(key, data))
end

return sha1

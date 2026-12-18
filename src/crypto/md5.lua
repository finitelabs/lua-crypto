--- @module "crypto.md5"
--- MD5 (RFC 1321) and HMAC-MD5 (RFC 2104). Always pure Lua.
---
--- MD5 is broken for collision resistance: colliding messages can be produced
--- cheaply, so it must not be used for signatures, certificates, integrity checks
--- against an attacker or anywhere else that relies on collision resistance. It is
--- provided for interoperability with existing protocols and file formats that
--- mandate it. Prefer `crypto.sha256` for anything new.
---
--- HMAC-MD5 does not depend on collision resistance and is not known to be
--- practically broken, but new designs should still use HMAC-SHA-256.
---
--- @class crypto.md5
local md5 = {}

local bit32 = require("bitn").bit32

local utils = require("crypto.utils")
local bytes = utils.bytes

-- Local references for performance
local bit32_raw_bxor = bit32.raw_bxor
local bit32_raw_band = bit32.raw_band
local bit32_raw_bor = bit32.raw_bor
local bit32_raw_bnot = bit32.raw_bnot
local bit32_raw_rol = bit32.raw_rol
local bit32_raw_add = bit32.raw_add
local bytes_le_bytes_to_u32 = bytes.le_bytes_to_u32
local bytes_u32_to_le_bytes = bytes.u32_to_le_bytes
local bytes_u64_to_le_bytes = bytes.u64_to_le_bytes
local string_char = string.char
local string_rep = string.rep
local string_byte = string.byte
local table_concat = table.concat

local BLOCK_SIZE = 64

-- T[i] = floor(2^32 * abs(sin(i))), RFC 1321 section 3.4. Written out rather than
-- computed because the table must not depend on the host's floating-point sin.
--- @type integer[64]
local K = {
  0xd76aa478,
  0xe8c7b756,
  0x242070db,
  0xc1bdceee,
  0xf57c0faf,
  0x4787c62a,
  0xa8304613,
  0xfd469501,
  0x698098d8,
  0x8b44f7af,
  0xffff5bb1,
  0x895cd7be,
  0x6b901122,
  0xfd987193,
  0xa679438e,
  0x49b40821,
  0xf61e2562,
  0xc040b340,
  0x265e5a51,
  0xe9b6c7aa,
  0xd62f105d,
  0x02441453,
  0xd8a1e681,
  0xe7d3fbc8,
  0x21e1cde6,
  0xc33707d6,
  0xf4d50d87,
  0x455a14ed,
  0xa9e3e905,
  0xfcefa3f8,
  0x676f02d9,
  0x8d2a4c8a,
  0xfffa3942,
  0x8771f681,
  0x6d9d6122,
  0xfde5380c,
  0xa4beea44,
  0x4bdecfa9,
  0xf6bb4b60,
  0xbebfbc70,
  0x289b7ec6,
  0xeaa127fa,
  0xd4ef3085,
  0x04881d05,
  0xd9d4d039,
  0xe6db99e5,
  0x1fa27cf8,
  0xc4ac5665,
  0xf4292244,
  0x432aff97,
  0xab9423a7,
  0xfc93a039,
  0x655b59c3,
  0x8f0ccc92,
  0xffeff47d,
  0x85845dd1,
  0x6fa87e4f,
  0xfe2ce6e0,
  0xa3014314,
  0x4e0811a1,
  0xf7537e82,
  0xbd3af235,
  0x2ad7d2bb,
  0xeb86d391,
}

-- Per-step left-rotation amounts, one row of four per round (RFC 1321 section 3.4).
--- @type integer[]
local S = {}
for round, shifts in ipairs({ { 7, 12, 17, 22 }, { 5, 9, 14, 20 }, { 4, 11, 16, 23 }, { 6, 10, 15, 21 } }) do
  for i = 1, 16 do
    S[(round - 1) * 16 + i] = shifts[(i - 1) % 4 + 1]
  end
end

--- @alias Md5State [integer, integer, integer, integer]

-- Initial chaining value, RFC 1321 section 3.3 (words A, B, C, D).
--- @type Md5State
local H0 = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 }

-- Pre-allocated message words for md5_chunk()
--- @type integer[]
local chunk_X = {}

--- MD5 compression function over one 64-byte block.
--- @param chunk string 64-byte block
--- @param H Md5State Chaining value, updated in place
local function md5_chunk(chunk, H)
  local X = chunk_X
  for i = 1, 16 do
    X[i] = bytes_le_bytes_to_u32(chunk, (i - 1) * 4 + 1)
  end

  local a, b, c, d = H[1], H[2], H[3], H[4]

  for i = 0, 63 do
    local f, g
    if i < 16 then
      -- F = (b and c) or (not b and d), written with one fewer operation
      f = bit32_raw_bxor(d, bit32_raw_band(b, bit32_raw_bxor(c, d)))
      g = i
    elseif i < 32 then
      -- G = (b and d) or (c and not d)
      f = bit32_raw_bxor(c, bit32_raw_band(d, bit32_raw_bxor(b, c)))
      g = (5 * i + 1) % 16
    elseif i < 48 then
      f = bit32_raw_bxor(b, bit32_raw_bxor(c, d))
      g = (3 * i + 5) % 16
    else
      f = bit32_raw_bxor(c, bit32_raw_bor(b, bit32_raw_bnot(d)))
      g = (7 * i) % 16
    end

    local sum = bit32_raw_add(bit32_raw_add(bit32_raw_add(a, f), K[i + 1]), X[g + 1])
    a = d
    d = c
    c = b
    b = bit32_raw_add(b, bit32_raw_rol(sum, S[i + 1]))
  end

  H[1] = bit32_raw_add(H[1], a)
  H[2] = bit32_raw_add(H[2], b)
  H[3] = bit32_raw_add(H[3], c)
  H[4] = bit32_raw_add(H[4], d)
end

-- ============================================================================
-- MD5 PUBLIC INTERFACE
-- ============================================================================

--- Compute the MD5 digest of input data (RFC 1321).
--- @param data string Input data to hash
--- @return string hash 16-byte binary digest
function md5.md5(data)
  --- @type Md5State
  local H = { H0[1], H0[2], H0[3], H0[4] }

  local msg_len = #data

  -- Padding (RFC 1321 sections 3.1 and 3.2): a 0x80 byte, zeros up to 56 mod 64, then
  -- the message length in bits as a 64-bit little-endian integer.
  local padding_len = (BLOCK_SIZE - 9 - msg_len) % BLOCK_SIZE
  data = data .. string_char(0x80) .. string_rep("\0", padding_len) .. bytes_u64_to_le_bytes(msg_len * 8)

  for i = 1, #data, BLOCK_SIZE do
    md5_chunk(data:sub(i, i + BLOCK_SIZE - 1), H)
  end

  local result = {}
  for i = 1, 4 do
    result[i] = bytes_u32_to_le_bytes(H[i])
  end
  return table_concat(result)
end

--- Compute the MD5 digest and return it as a hex string.
--- @param data string Input data to hash
--- @return string hex 32-character lowercase hex string
function md5.md5_hex(data)
  return bytes.to_hex(md5.md5(data))
end

--- Compute HMAC-MD5 (RFC 2104).
--- @param key string Secret key
--- @param data string Data to authenticate
--- @return string hmac 16-byte HMAC value
function md5.hmac_md5(key, data)
  -- Keys longer than the block size are hashed first; shorter ones are zero-padded.
  if #key > BLOCK_SIZE then
    key = md5.md5(key)
  end
  if #key < BLOCK_SIZE then
    key = key .. string_rep("\0", BLOCK_SIZE - #key)
  end

  local ipad_bytes = {}
  local opad_bytes = {}
  for i = 1, BLOCK_SIZE do
    local byte = string_byte(key, i)
    ipad_bytes[i] = string_char(bit32_raw_bxor(byte, 0x36))
    opad_bytes[i] = string_char(bit32_raw_bxor(byte, 0x5C))
  end

  return md5.md5(table_concat(opad_bytes) .. md5.md5(table_concat(ipad_bytes) .. data))
end

--- Compute HMAC-MD5 and return it as a hex string.
--- @param key string Secret key
--- @param data string Data to authenticate
--- @return string hex 32-character lowercase hex string
function md5.hmac_md5_hex(key, data)
  return bytes.to_hex(md5.hmac_md5(key, data))
end

return md5

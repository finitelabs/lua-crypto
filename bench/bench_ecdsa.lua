local ecdsa = require("crypto.ecdsa")
local p256 = require("crypto.p256")
local utils = require("crypto.utils")
local bytes = utils.bytes

local benchmark_op = require("benchmark").benchmark_op

-- RFC 6979 A.2.5 key pair and its signature over "sample".
local RFC6979_D = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
local RFC6979_U = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
  .. "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
local SAMPLE_SIGNATURE = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
  .. "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"

--- Run performance benchmarks for ECDSA.
local function benchmark()
  local private = bytes.from_hex(RFC6979_D)
  local public = bytes.from_hex(RFC6979_U)
  local signature = bytes.from_hex(SAMPLE_SIGNATURE)
  local der = ecdsa.signature_to_der(signature)

  print("ECDSA P-256 (" .. (p256.is_accelerated() and "OpenSSL" or "pure Lua") .. "):")
  benchmark_op("sign (1 multiplication)", function()
    ecdsa.sign(private, "sample")
  end, 5)
  benchmark_op("verify (2 multiplications)", function()
    ecdsa.verify(public, "sample", signature)
  end, 5)
  benchmark_op("signature_to_der", function()
    ecdsa.signature_to_der(signature)
  end, 200)
  benchmark_op("signature_from_der", function()
    ecdsa.signature_from_der(der)
  end, 200)
end

return benchmark

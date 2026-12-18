local pkcs10 = require("crypto.pkcs10")
local p256 = require("crypto.p256")
local utils = require("crypto.utils")
local bytes = utils.bytes

local benchmark_op = require("benchmark").benchmark_op

-- A prime256v1 request from `openssl req -new -subj /CN=test -outform DER`.
local CSR = "3081ca3071020100300f310d300b06035504030c04746573743059301306072a8648ce3d02010608"
  .. "2a8648ce3d03010703420004458e38c73dd8bbb4a3c3a0765e7e89cc0a2dcb0e72c4e1f4c18795ab"
  .. "43c2a1781416813440ad194c3af65b2aacb0160c2f41f4906290cf953bff4b34569adbd8a000300a"
  .. "06082a8648ce3d0403020349003046022100a9efbe9a8584073feddc1860f7d9a48405aa1fed436d"
  .. "d7322c44b59462d0a1d70221008c85aeb0a9633b0ce1d7c0d57d63f723833013aea10e367b7f80da"
  .. "8b23b9b5e3"

--- Run performance benchmarks for PKCS #10 parsing and verification.
local function benchmark()
  local der = bytes.from_hex(CSR)
  local request = assert(pkcs10.parse(der))
  local spki = request.spki

  print("PKCS #10 (verify on " .. (p256.is_accelerated() and "OpenSSL" or "pure Lua") .. "):")
  benchmark_op("parse", function()
    pkcs10.parse(der)
  end, 200)
  benchmark_op("verify (parse + 2 multiplications)", function()
    pkcs10.verify(der)
  end, 5)
  benchmark_op("decode_spki", function()
    pkcs10.decode_spki(spki)
  end, 50)
end

return benchmark

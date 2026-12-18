local rsa = require("crypto.rsa")
local sha256 = require("crypto.sha256")

local benchmark_op = require("benchmark").benchmark_op

local MESSAGE = "0123456789abcdefFEDCBA9876543210"

--- Run performance benchmarks for RSA signatures.
local function benchmark()
  local key = rsa.generate(1024)
  local digest = sha256.sha256(MESSAGE)
  local signature = assert(rsa.sign_pkcs1(key, MESSAGE, "sha256"))

  print("RSA-1024 PKCS #1 v1.5 (" .. (rsa.is_accelerated() and "OpenSSL" or "pure Lua") .. " mod_exp):")
  benchmark_op("sign_pkcs1 SHA-256 (2 CRT exponentiations)", function()
    rsa.sign_pkcs1(key, MESSAGE, "sha256")
  end, 5)
  benchmark_op("sign_digest_pkcs1 SHA-256", function()
    rsa.sign_digest_pkcs1(key, "sha256", digest)
  end, 5)
  benchmark_op("verify_pkcs1 SHA-256 (e = 65537)", function()
    rsa.verify_pkcs1(key, MESSAGE, signature, "sha256")
  end, 20)
end

return benchmark

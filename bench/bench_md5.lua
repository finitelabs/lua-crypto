local md5 = require("crypto.md5")
local string_rep = string.rep

local benchmark_op = require("benchmark").benchmark_op

--- Run performance benchmarks
---
--- This function runs performance benchmarks for MD5 operations including hash
--- computation and HMAC for various message sizes.
local function benchmark()
  -- Test data
  local message_64 = string_rep("a", 64)
  local message_1k = string_rep("a", 1024)
  local message_8k = string_rep("a", 8192)
  local hmac_key = "benchmark_key"

  print("Hash Operations:")
  benchmark_op("hash_64_bytes", function()
    md5.md5(message_64)
  end, 1000)

  benchmark_op("hash_1k", function()
    md5.md5(message_1k)
  end, 200)

  benchmark_op("hash_8k", function()
    md5.md5(message_8k)
  end, 50)

  print("\nHMAC Operations:")
  benchmark_op("hmac_64_bytes", function()
    md5.hmac_md5(hmac_key, message_64)
  end, 500)

  benchmark_op("hmac_1k", function()
    md5.hmac_md5(hmac_key, message_1k)
  end, 100)

  benchmark_op("hmac_8k", function()
    md5.hmac_md5(hmac_key, message_8k)
  end, 25)
end

return benchmark

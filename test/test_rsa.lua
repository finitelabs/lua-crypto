local rsa = require("crypto.rsa")
local bignum = require("crypto.bignum")
local utils = require("crypto.utils")
local bytes = utils.bytes
local string_rep = string.rep

--- A 1024-bit key, its SubjectPublicKeyInfo and a PKCS #1 v1.5 ciphertext of
--- MESSAGE, all from OpenSSL 4.1.0:
---   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out k.pem
---   openssl rsa -in k.pem -traditional -outform DER     (PRIVATE_DER)
---   openssl pkey -in k.pem -pubout -outform DER         (PUBLIC_DER)
---   openssl pkeyutl -encrypt -pubin -inkey pub.der -keyform DER
---     -pkeyopt rsa_padding_mode:pkcs1 -in msg           (CIPHERTEXT)
local PRIVATE_DER = bytes.from_hex(
  "3082025d02010002818100c6e5cedaaea97b79f3432bc39d7e2da935f3d0b171a8e892e685d8fcf7b07fafa85b873b16"
    .. "7c5beb5cfb2d1c292e664b44346e3f4474a729c87d2a6d86bafab8471f8a04d922fdb38513e640bf1f57c33cfb011421"
    .. "16a327a5763006a691a85567e10471de532fa2472b97183f25c8970da73ce76d9bd41d5fc15f5c8bc112b50203010001"
    .. "02818100888bbc36e531f553036e59dd31822e56bc7366126bb549f58fccd3ead7209488434c92ca3de5a23532e03d57"
    .. "d7edc2cc6946956959d5bbed3376ba69f6d4e6c9e4b3acecd0f0c91a95117779ac5bef0090d1f6080526a90f2ede7d28"
    .. "591c158892f1820f98d339b33bf84b0114a1142314e2701bf3abc33422bbf71340d8bd01024100f90d18535c60c58fdc"
    .. "27eb99c6fb1fafb348dd67f45f0403a65253199712dd022508bba9fff8289708e7ea6fad4db642874ae4c347685ed716"
    .. "626a0f76e154f3024100cc727af9f74f5cdaa84e97e73879467af561421d16f77322c49d9a9c74b46c6fcc87529b49f2"
    .. "68f6e8ce035d5fc2b7ff14596714a6b40e66d835a978763783b70241008bf2d2d78d128811d5f9ccc7a5ebd99b66d8ac"
    .. "29cd45534125c61f1243358361c023cf28b140e6b63077f9e1f575b4d45fa8333294bece8478fca672b82fd90702406b"
    .. "7db14ca58bb37d3f4a7b31558ee5d0961cf99ec3c97c5e86537acbd1cc5ecaf5151d088a7b8a566f1689cc5921ce8dad"
    .. "8c47d722c2be63b23f9c87ba57fbc702403d45af5077f4264dbcc3f32d5e10e84ecb02208faf7533e550a7f92179f3ec"
    .. "fa4920be31925410a48b769cfc9558280507f8b50da58dcc56e7be0606248ecc40"
)
local PUBLIC_DER = bytes.from_hex(
  "30819f300d06092a864886f70d010101050003818d0030818902818100c6e5cedaaea97b79f3432bc39d7e2da935f3d0"
    .. "b171a8e892e685d8fcf7b07fafa85b873b167c5beb5cfb2d1c292e664b44346e3f4474a729c87d2a6d86bafab8471f8a"
    .. "04d922fdb38513e640bf1f57c33cfb01142116a327a5763006a691a85567e10471de532fa2472b97183f25c8970da73c"
    .. "e76d9bd41d5fc15f5c8bc112b50203010001"
)
local CIPHERTEXT = bytes.from_hex(
  "ba95f036a76655b36813453924193f630a0a43597a4cffef5214b509ef2ba7f2cbae3bec93dc15c1e1321f0a493655c5"
    .. "4d955033bcf3f7ada7c72d1c3ee042a3917141e1db8b316d88278efb50b2739cef85549cea472f1f98bfbf707151c6e2"
    .. "04ccc50d1664159b5a527e1e15499a07439f20a728731ba49e66db831b9d9b3c"
)
local MESSAGE = "0123456789abcdefFEDCBA9876543210"

--- Raw RSA on an encoded message block, for blocks OpenSSL would not make.
--- @param key RsaPrivateKey
--- @param block string
--- @return string
local function raw_encrypt(key, block)
  local k = bignum.byte_length(key.n)
  return bignum.to_bytes(bignum.mod_exp(bignum.from_bytes(block), key.e, key.n), k)
end

--- A PKCS #1 v1.5 type 2 block around `message`, with a fixed nonzero padding.
--- @param key RsaPrivateKey
--- @param message string
--- @param padding? string
--- @return string
local function pad(key, message, padding)
  local k = bignum.byte_length(key.n)
  padding = padding or string_rep("\171", k - 3 - #message)
  return "\0\2" .. padding .. "\0" .. message
end

--- Run the RSA self-test.
--- @return boolean result True if all tests pass, false otherwise
local function selftest()
  local passed = 0
  local total = 0

  --- Record one result; a function that raises counts as a failure.
  --- @param name string
  --- @param result boolean|fun(): boolean
  local function check(name, result)
    total = total + 1
    if type(result) == "function" then
      local ok, value = pcall(result)
      result = ok and value == true
    end
    if result == true then
      print("  ✅ PASS: " .. name)
      passed = passed + 1
    else
      print("  ❌ FAIL: " .. name)
    end
  end

  print("Running RSA known-answer tests (mod_exp via " .. (rsa.is_accelerated() and "OpenSSL" or "pure Lua") .. ")...")
  local key = rsa.private_key_from_der(PRIVATE_DER)
  check("reads OpenSSL's RSAPrivateKey", key ~= nil)
  if key == nil then
    print(string.format("\nRSA: %d/%d tests passed", passed, total))
    return false
  end
  check("writes it back byte for byte", rsa.private_key_der(key) == PRIVATE_DER)
  check("its SubjectPublicKeyInfo matches OpenSSL's", rsa.public_key_der(key) == PUBLIC_DER)
  check("decrypts OpenSSL's PKCS #1 v1.5 ciphertext", rsa.decrypt_pkcs1(key, CIPHERTEXT) == MESSAGE)

  print("\nRunning RSA decryption failure tests...")
  check("an empty message decrypts", function()
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, pad(key, ""))) == ""
  end)
  check("a ciphertext of the wrong length is refused", function()
    local plain, err = rsa.decrypt_pkcs1(key, CIPHERTEXT:sub(2))
    return plain == nil and err == "rsa: decryption error"
  end)
  check("a ciphertext not below the modulus is refused", function()
    return rsa.decrypt_pkcs1(key, string_rep("\255", 128)) == nil
  end)
  check("a block type other than 2 is refused", function()
    local block = "\0\1" .. pad(key, MESSAGE):sub(3)
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, block)) == nil
  end)
  check("padding shorter than 8 bytes is refused", function()
    local message = string_rep("m", 128 - 3 - 7)
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, pad(key, message, string_rep("\171", 7)))) == nil
  end)
  check("a block with no separator is refused", function()
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, "\0\2" .. string_rep("\171", 126))) == nil
  end)
  check("a malformed private key is refused", function()
    return rsa.private_key_from_der(PRIVATE_DER:sub(1, -2)) == nil
      and rsa.private_key_from_der(PUBLIC_DER) == nil
      and rsa.private_key_from_der("") == nil
  end)

  print("\nRunning RSA key generation tests...")
  local steps = 0
  local started = os.clock()
  local generated = rsa.generate(1024, {
    step = function()
      steps = steps + 1
    end,
  })
  print(string.format("  (a 1024-bit key in %.2f s)", os.clock() - started))
  local one = bignum.one()
  check("the modulus is 1024 bits", bignum.bit_length(generated.n) == 1024)
  check("the primes multiply to it", bignum.equals(bignum.mul(generated.p, generated.q), generated.n))
  check("the public exponent is 65537", bignum.equals(generated.e, bignum.from_number(65537)))
  check("e * d is 1 modulo p - 1 and q - 1", function()
    local ed = bignum.mul(generated.e, generated.d)
    return bignum.equals(bignum.mod(ed, bignum.sub(generated.p, one)), one)
      and bignum.equals(bignum.mod(ed, bignum.sub(generated.q, one)), one)
  end)
  check("qinv is the inverse of q modulo p", function()
    return bignum.equals(bignum.mod_mul(generated.q, generated.qinv, generated.p), one)
  end)
  check("a message encrypted to it decrypts", function()
    return rsa.decrypt_pkcs1(generated, raw_encrypt(generated, pad(generated, MESSAGE))) == MESSAGE
  end)
  check("it survives a DER round trip", function()
    local again = rsa.private_key_from_der(rsa.private_key_der(generated))
    return again ~= nil and rsa.public_key_der(again) == rsa.public_key_der(generated)
  end)
  check("the step callback ran", steps > 0)
  check("two keys differ", function()
    return not bignum.equals(rsa.generate(512).n, rsa.generate(512).n)
  end)
  check("a bad key length raises", function()
    return pcall(rsa.generate, 1000) == false and pcall(rsa.generate, 256) == false
  end)
  check("a step that is not a function raises", function()
    --- @diagnostic disable-next-line: assign-type-mismatch -- the wrong type is the test
    return pcall(rsa.generate, 512, { step = 1 }) == false
  end)

  print("\nRunning RSA internal tests...")
  local internal = rsa._internal
  check("modular inverse", function()
    local inv = internal.mod_inverse(bignum.from_number(3), bignum.from_number(11))
    return inv ~= nil and bignum.equals(inv, bignum.from_number(4))
  end)
  check("no inverse when not coprime", internal.mod_inverse(bignum.from_number(6), bignum.from_number(9)) == nil)
  check("small remainder across limbs", function()
    local n = bignum.from_hex("123456789abcdef0123456789")
    return internal.small_mod(n, 2039) == tonumber(bignum.to_hex(bignum.mod(n, bignum.from_number(2039))), 16)
  end)

  print(string.format("\nRSA: %d/%d tests passed", passed, total))
  return passed == total
end

return selftest

local rsa = require("crypto.rsa")
local bignum = require("crypto.bignum")
local utils = require("crypto.utils")
local bytes = utils.bytes
local string_rep = string.rep
local sha256 = require("crypto.sha256")
local sha512 = require("crypto.sha512")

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

--- Signature vectors for PRIVATE_DER over MESSAGE, from OpenSSL 4.1.1 with the
--- same key (PKCS #1 v1.5 signing is deterministic):
---   openssl dgst -sha256 -sign k.pem msg                                  (SIGNATURE_SHA256)
---   openssl dgst -sha512 -sign k.pem msg                                  (SIGNATURE_SHA512)
---   openssl dgst -sha1 -binary msg > digest                               (SHA1_DIGEST)
---   openssl pkeyutl -sign -inkey k.pem -pkeyopt rsa_padding_mode:pkcs1
---     -pkeyopt digest:sha1 -in digest                                     (SIGNATURE_SHA1)
--- and from a 512-bit key (SMALL_DER) over MESSAGE with SHA-256. SIGNATURE_EMPTY
--- and SIGNATURE_111 are `openssl dgst -sha256`/`-sha512 -sign` over the empty
--- message and 111 bytes of "a".
local SHA1_DIGEST = bytes.from_hex("9cf1e746e4db964e3dfa5d7a0c38842e780764bb")
local SIGNATURE_SHA256 = bytes.from_hex(
  "53c20f6e8d9848b2c2c9bfa540ba6cbca4ea24646a2182fe3e5fe97026db1d1289e12df8043049997cf6d3b235092efa3886ac46d257f20b49"
    .. "c369e2d859abe66d97d48af488bc8abdc0a1ca39274e17de01181373a8500533a03faadd39c40f5b127006f0d652dfaa99aa723a8e81d55e"
    .. "6b90e1cba42c3a49e154f36ba3d869"
)
local SIGNATURE_SHA512 = bytes.from_hex(
  "b0ebdb2010b2bc37a87b8e808271ecf9bd7a107a26de2375beb24511009dd81b61c889bb9acac55d4c7dcd29c7f9becbabb9acd5e5208df548"
    .. "b2337116539ec145ae83200ba5dfe773a0b72463aba672a45b604cf0f2d1056091f95f1aa05bab856d0adcc761f06e5484dc772aa78c9923"
    .. "2ede8f0b85c0bab009aa9bcddc6014"
)
local SIGNATURE_SHA1 = bytes.from_hex(
  "b80cdba652c57637c283e5dcbd699967a13517422b24e0da20f4242e5d7574667d50584f2653a79e86ef189b4d601cd4f53a3969cc07959043"
    .. "bda39d0b423175b26d80effc91f6c42e09f014f45a6c809b11e2bf05472998d03681f2645f76add7f6478b3d3805dd15e07c1afb469550bf"
    .. "d8dfb8dfb3d40cdb4f9c7472983162"
)
local SIGNATURE_EMPTY = bytes.from_hex(
  "0947744f8c078f555e618ff1d628865ce2568d5e228014b72e6dafc62a6e29ee6748b0b726dca917e6104559be5de6d1558bbf1371baeb6d0b"
    .. "f3ff6f127fc0cf573f9b6663f94016203847b27f85bcdf6a4c783d045cb1de415d25dae3579f10d547965651219187f83de8a5a9c4cbc05"
    .. "19e018a0150540a3244e74d6ed0406b"
)
local SIGNATURE_111 = bytes.from_hex(
  "13ef97f7fddec57da85979c5c2c19ecbe4adc9c7ef9e32713a6ca9efd2f16f3daefba99daee1c518be2d7222444f33bcceacec53b6e2aa2adc"
    .. "58fa9024886b41b70ee5b7cc84bdf4180340eebd02b5121b5c5670d7a48b480503cdcc68f342cc0868d74c9b40f8be8c1b3996a90e64e992"
    .. "8f9cbece9441847f4fe0d4a8591139"
)
local SMALL_DER = bytes.from_hex(
  "3082013b020100024100e708ed2a95c84eba210d52c8ae80a107829f0cae40b69793249b32eecbefedc09d74ec82aee34dae7c720ac007463"
    .. "957b969f9e1aa10d67e24cbca84ff2cab4f0203010001024100a78b82aafa5a7c356118cf6b379992ade69d3f4df3223783feed0a1fc107"
    .. "ab4b3e6456753ff286a8b584a6667ad7aad3177c397e297d7991dfa3919321ed52d9022100f59768ba261545ca0c6d9c3b4c78b5903723"
    .. "1ee1cface17cb331c99035c8f195022100f0d395425309f22dae58d0d07cff912d3805fcadb73d9dc2928ae0a66d86f853022100c852bd"
    .. "6101895e88c5846ee84ba3366e311b5ba8536eafeab87c06eeb38079d50220135518dd4b27383ebc893ab211e6be33c01492f52b09923985"
    .. "640aa6b1922d2b02201c447018d3a0e3adf317a76169b8092713f4dfaf288fb843e0e96f5e997e30c1"
)
local SIGNATURE_SMALL = bytes.from_hex(
  "993cff40fb029f34580bb052d5cadccd9ad8c0b47d09caa1558582a7cde75f3d792e9eaaf4149c96557eb7841936ff4c43d2a71009730eb840"
    .. "fcb9f0ca92a1ff"
)

-- Measured on a controller 2026-12-18 (OS 4.3.x, lua-openssl 0.8.5, OpenSSL 3.1.4)
-- with a throwaway 1024-bit key (TOKEN_DER, `openssl rsa -traditional -outform DER`):
-- `C4:PKEYSign` over TOKEN_DIGEST as an already-computed SHA-1 digest gave
-- SIGNATURE_TOKEN_DIGEST, and `key:sign(TOKEN_DIGEST, "sha1")`, which hashes its
-- input first, gave SIGNATURE_TOKEN_HASHED. `openssl rsautl -verify -raw` shows the
-- DigestInfo around the raw TOKEN_DIGEST in the first and around its SHA-1
-- (a8b93257fea90bba13ede78f0db2d81ae4173c19) in the second.
local TOKEN_DIGEST = bytes.from_hex("0102030405060708090a0102030405060708090a")
local TOKEN_DER = bytes.from_hex(
  "3082025c02010002818100da380d722cf4f396edd22b4137033cebd08a670e4ccfbeb6e38f5c214996d0a6555cfb958488eb"
    .. "9dee6a1bb3ab7eceacb5cbf88d6e938ddfd10c59a43d5e23790ef05605303e1b0ca26626510bbde26e71137fc2757c62ef9e"
    .. "68c6d78d9765a9daeebf4763eae14cbb362f079615054e19f35d6c2a1a98ef7ef6cc0cb463c1e1020301000102818033c0ed"
    .. "7771b01a81661fdd405742be55131d6ff9954003f42e1e16f49216619fc1490f25d3cc014d7078dbdf0dc24253f5bdcd5205"
    .. "b29b0844f50fe182e86bb2df07649bf266e82dcfcc9daa96e0368cff9cf9502e78ac9629c365a5a2324933be82738981a686"
    .. "1bc88ffaaab3c433686bad91658147840412a41efd1354434d024100fae466fafe381345bf75e346318126d1220e80f9079e"
    .. "a274f1e00d920e1646a0381009b4381ea77e484c0fc126dbcc16297dd3540533f5359ca2cc2d2885ec53024100dea95d38b0"
    .. "f6afd453a38081b5f08cd188a230b8fec68710e0ead4d375972b28cd9317bd486c41ac9b88d80fed3955ffa4553d5b7b0a7d"
    .. "a73a8e9b7fc831327b024100d233a2840f91f3b3b02198f52a6cc694d92fc5a6df576d4d05896e553c3035a3eed4a10cb928"
    .. "15b49be5fe1d19ed7523ec475b533db8b66ce07b150d90b203b9024074e5c80a6665ece3f55146bb52b0cacd8b0553bd1c0d"
    .. "5085dcff8ce2c3beacab0c5aa840f8cfd51ef0bd446a002a74eaf4f4c774cac1343ce2b2521321202b1702405cb697df74ac"
    .. "7f37172b60f31a085863a4c0eaf55c7e75a49807a0e4d60c2407c370e6273c4283a7eb93259a8d42342f101f3a92e5a743e0"
    .. "bb5365595d671a4d"
)
local SIGNATURE_TOKEN_DIGEST = bytes.from_hex(
  "6937a5d8b4074e6370f1454b9a8d1fb87b92476df581e0c2dc2e985cb759170a2ce4cc6e691f55c383a29c5b2a02e5e8ba07"
    .. "d5e8e0f2f0ff6a02545765164575c3ac3bb938f05375d4a7df8b47e759d157187ffebec0ce1cf0b57a574b1865a7ce26373d"
    .. "9d418d3b59e33f6c65ce92366205fb948dec6c8e11318deb83b0196d"
)
local SIGNATURE_TOKEN_HASHED = bytes.from_hex(
  "01eb907ad0894b9509fb5184d855626349bba3e075f2525ff3296382afce48214463545f1b0b34173085597e7027adf20a9a"
    .. "db29c0dfeadd38319403ff1bc1e976bc4fcc88a6dc239f97ed65deb09760e166e9b452d5247f1829feab6dc8334d28d8ebeb"
    .. "e1267fa46f3b965060b9268e5ba0bddb96d0e3b36144d4786eed4f96"
)

-- DigestInfo prefix for SHA-256 (RFC 8017 section 9.2 note 1), for the forgeries below.
local SHA256_PREFIX = bytes.from_hex("3031300d060960864801650304020105000420")

--- Raw RSA on an encoded message block, for blocks OpenSSL would not make.
--- @param key RsaPrivateKey
--- @param block string
--- @return string
local function raw_encrypt(key, block)
  local k = bignum.byte_length(key.n)
  return bignum.to_bytes(bignum.mod_exp(bignum.from_bytes(block), key.e, key.n), k)
end

--- Raw RSA with the private exponent on a block of the modulus length: how a
--- signature is made over an EM that `sign_*` would never produce.
--- @param key RsaPrivateKey
--- @param block string
--- @return string
local function raw_sign(key, block)
  local k = bignum.byte_length(key.n)
  return bignum.to_bytes(bignum.mod_exp(bignum.from_bytes(block), key.d, key.n), k)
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

  print("\nRunning RSA PKCS #1 v1.5 signature tests (RFC 8017 sections 8.2, 9.2)...")
  check("signs SHA-256 like OpenSSL", rsa.sign_pkcs1(key, MESSAGE, "sha256") == SIGNATURE_SHA256)
  check("signs SHA-512 like OpenSSL", rsa.sign_pkcs1(key, MESSAGE, "sha512") == SIGNATURE_SHA512)
  check("signs a SHA-1 digest like OpenSSL", rsa.sign_digest_pkcs1(key, "sha1", SHA1_DIGEST) == SIGNATURE_SHA1)
  check("signs the empty message like OpenSSL", rsa.sign_pkcs1(key, "", "sha256") == SIGNATURE_EMPTY)
  check(
    "signs 111 bytes with SHA-512 like OpenSSL",
    rsa.sign_pkcs1(key, string_rep("a", 111), "sha512") == SIGNATURE_111
  )
  check("a digest signs the same as its message", function()
    return rsa.sign_digest_pkcs1(key, "sha256", sha256.sha256(MESSAGE)) == SIGNATURE_SHA256
      and rsa.sign_digest_pkcs1(key, "sha512", sha512.sha512(MESSAGE)) == SIGNATURE_SHA512
  end)
  check("verifies SHA-256", rsa.verify_pkcs1(key, MESSAGE, SIGNATURE_SHA256, "sha256") == true)
  check("verifies SHA-512", rsa.verify_pkcs1(key, MESSAGE, SIGNATURE_SHA512, "sha512") == true)
  check("verifies a SHA-1 digest", rsa.verify_digest_pkcs1(key, "sha1", SHA1_DIGEST, SIGNATURE_SHA1) == true)
  check("verifies the empty message and 111 bytes", function()
    return rsa.verify_pkcs1(key, "", SIGNATURE_EMPTY, "sha256") == true
      and rsa.verify_pkcs1(key, string_rep("a", 111), SIGNATURE_111, "sha512") == true
  end)
  check("verifies with the public half of the key alone", function()
    return rsa.verify_pkcs1({ n = key.n, e = key.e }, MESSAGE, SIGNATURE_SHA256, "sha256") == true
  end)
  local small = rsa.private_key_from_der(SMALL_DER)
  check("a 512-bit key signs and verifies SHA-256", function()
    return small ~= nil
      and rsa.sign_pkcs1(small, MESSAGE, "sha256") == SIGNATURE_SMALL
      and rsa.verify_pkcs1(small, MESSAGE, SIGNATURE_SMALL, "sha256") == true
  end)
  local token = rsa.private_key_from_der(TOKEN_DER)
  check("signs a SHA-1 digest like a controller's own signing call", function()
    return token ~= nil and rsa.sign_digest_pkcs1(token, "sha1", TOKEN_DIGEST) == SIGNATURE_TOKEN_DIGEST
  end)
  check("verifies the controller's signature over a SHA-1 digest", function()
    return rsa.verify_digest_pkcs1(assert(token), "sha1", TOKEN_DIGEST, SIGNATURE_TOKEN_DIGEST) == true
  end)
  check("signing the SHA-1 of a digest differs from signing the digest", function()
    local hashed = bytes.from_hex("a8b93257fea90bba13ede78f0db2d81ae4173c19")
    return SIGNATURE_TOKEN_HASHED ~= SIGNATURE_TOKEN_DIGEST
      and rsa.sign_digest_pkcs1(assert(token), "sha1", hashed) == SIGNATURE_TOKEN_HASHED
      and rsa.verify_digest_pkcs1(assert(token), "sha1", TOKEN_DIGEST, SIGNATURE_TOKEN_HASHED) == nil
  end)
  check("a generated key signs and verifies", function()
    local signature = rsa.sign_pkcs1(generated, MESSAGE, "sha256")
    return signature ~= nil and rsa.verify_pkcs1(generated, MESSAGE, signature, "sha256") == true
  end)

  print("\nRunning RSA signature rejection tests...")
  local digest = sha256.sha256(MESSAGE)
  local info = SHA256_PREFIX .. digest

  --- Signs the EM 00 01 FF*ps 00 t without checking its shape.
  --- @param t string
  --- @param ps integer
  --- @return string
  local function forged(t, ps)
    return raw_sign(key, "\0\1" .. string_rep("\255", ps) .. "\0" .. t)
  end

  --- Whether SHA-256 verification of `signature` fails with a message containing `err_text`.
  --- @param signature string
  --- @param err_text string
  --- @return boolean
  local function rejected(signature, err_text)
    local ok, err = rsa.verify_pkcs1(key, MESSAGE, signature, "sha256")
    return ok == nil and err ~= nil and err:find(err_text, 1, true) ~= nil
  end

  check("the forgery helper makes a good signature when nothing is wrong", function()
    return rsa.verify_pkcs1(key, MESSAGE, forged(info, 128 - 3 - #info), "sha256") == true
  end)
  check("a signature of the wrong length is rejected", function()
    return rejected(SIGNATURE_SHA256:sub(2), "length") and rejected(SIGNATURE_SHA256 .. "\0", "length")
  end)
  check("a signature representative of at least n is rejected", function()
    return rejected(string_rep("\255", 128), "below the modulus")
      and rejected(bignum.to_bytes(key.n, 128), "below the modulus")
  end)
  check("a flipped message is rejected", function()
    return rejected(SIGNATURE_SHA256, "invalid signature") == false
      and select(2, rsa.verify_pkcs1(key, MESSAGE .. "x", SIGNATURE_SHA256, "sha256")) == "rsa: invalid signature"
  end)
  check("a changed signature is rejected", function()
    local last = SIGNATURE_SHA256:byte(128)
    return rejected(SIGNATURE_SHA256:sub(1, 127) .. string.char((last + 1) % 256), "invalid signature")
  end)
  check("a signature from another hash is rejected", function()
    return rejected(SIGNATURE_SHA512, "invalid signature")
  end)
  check("a first byte other than 0x00 is rejected", function()
    return rejected(raw_sign(key, "\1\1" .. string_rep("\255", 74) .. "\0" .. info), "invalid signature")
  end)
  check("a block type other than 1 is rejected", function()
    return rejected(raw_sign(key, "\0\2" .. string_rep("\255", 74) .. "\0" .. info), "invalid signature")
  end)
  check("a padding byte other than 0xFF is rejected", function()
    local padding = string_rep("\255", 30) .. "\254" .. string_rep("\255", 43)
    return rejected(raw_sign(key, "\0\1" .. padding .. "\0" .. info), "invalid signature")
  end)
  check("fewer than 8 padding bytes are rejected", function()
    return rejected(forged(info .. string_rep("\0", 128 - 10 - #info), 7), "invalid signature")
  end)
  check("a DigestInfo with another hash's OID is rejected", function()
    local other = SHA256_PREFIX:sub(1, 12) .. "\3" .. SHA256_PREFIX:sub(14) .. digest
    return #other == #info and rejected(forged(other, 74), "invalid signature")
  end)
  check("bytes after the DigestInfo are rejected", function()
    return rejected(forged(info .. "\0", 73), "invalid signature")
      and rejected(forged(info .. "\255", 73), "invalid signature")
  end)
  check("a bare digest without its DigestInfo is rejected", function()
    return rejected(forged(digest, 128 - 3 - 32), "invalid signature")
  end)
  check("a key too small for the DigestInfo is refused when signing", function()
    local signature, err = rsa.sign_pkcs1(assert(small), MESSAGE, "sha512")
    return signature == nil and err == "rsa: modulus too short for this signature block"
  end)
  check("a key too small for the DigestInfo is refused when verifying", function()
    local ok, err = rsa.verify_pkcs1(assert(small), MESSAGE, "\0" .. string_rep("\1", 63), "sha512")
    return ok == nil and err == "rsa: modulus too short for this signature block"
  end)
  check("an unsupported hash is refused", function()
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e1 = rsa.sign_pkcs1(key, MESSAGE, "md5")
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e2 = rsa.sign_pkcs1(key, MESSAGE, "sha1")
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e3 = rsa.sign_digest_pkcs1(key, "sha384", string_rep("d", 48))
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e4 = rsa.verify_pkcs1(key, MESSAGE, SIGNATURE_SHA256, "md5")
    return e1 == "rsa: unsupported hash md5"
      and e2 == "rsa: unsupported hash sha1"
      and e3 == "rsa: unsupported hash sha384"
      and e4 == "rsa: unsupported hash md5"
  end)
  check("a digest of the wrong length is refused", function()
    local signature, err = rsa.sign_digest_pkcs1(key, "sha256", SHA1_DIGEST)
    local ok, verr = rsa.verify_digest_pkcs1(key, "sha1", string_rep("d", 32), SIGNATURE_SHA1)
    return signature == nil
      and err == "rsa: digest is not 32 bytes"
      and ok == nil
      and verr == "rsa: digest is not 20 bytes"
  end)
  check("a message that is not a string is refused", function()
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong type is the test
    local signature, err = rsa.sign_pkcs1(key, 1, "sha256")
    return signature == nil and err == "rsa: message must be a string"
  end)
  check("a signature that is not a string is rejected", function()
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong type is the test
    return rejected(nil, "length")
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

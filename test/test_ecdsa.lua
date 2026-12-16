local ecdsa = require("crypto.ecdsa")
local p256 = require("crypto.p256")
local utils = require("crypto.utils")
local bytes = utils.bytes
local string_rep = string.rep
local string_sub = string.sub

--- RFC 6979 A.2.5, ECDSA P-256 with SHA-256.
local RFC6979_D = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
local RFC6979_U = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
  .. "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"

local test_vectors = {
  {
    name = "RFC 6979 A.2.5 sample",
    message = "sample",
    signature = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
      .. "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
  },
  {
    name = "RFC 6979 A.2.5 test",
    message = "test",
    signature = "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
      .. "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
  },
}

--- A key, message and signature from OpenSSL 4.1.1 (random nonce, high s):
---   openssl ecparam -name prime256v1 -genkey -noout -out k.pem
---   openssl dgst -sha256 -sign k.pem -out sig.der msg
local OPENSSL_PUBLIC = "0462219685adb16c9f003dc45455dac983a67d6d0b1a4a38ab5252f246af27ae85"
  .. "b04a637469fd0c86226d59e44af9d86d5c0a2c780c03aeafc79894755572f894"
local OPENSSL_MESSAGE = "openssl signed vector"
local OPENSSL_DER = "304502207898f18c515fc58030ca53d4afc598ef4175f205ce5c631ab664766e3ab2b8a0"
  .. "022100fc36d916336ce4e302483b016b8aa7a565b314cab68facacef1862ea0955c539"

--- Signatures from this module's own sign() under the RFC 6979 key, checked with
--- `openssl dgst -sha256 -verify`, whose r or s is shorter than 32 bytes in DER.
local SHORT_INTEGERS = {
  {
    name = "31-byte s",
    message = "short r 82",
    der = "3043022013eb2354247d705281b4a1aa2d8c7620a75b488789c4c9d16bb6f21d3656ef62021f48a598bb365ef8"
      .. "2b5932693cd99151eb6d7c20a69cd6e7514b99fa89282fda",
  },
  {
    name = "31-byte r",
    message = "short r 130",
    der = "3043021f78f57a9cb8873685b018d6bfda41b4155bdecf431a1c29921372a2a6b569c9022009631b4513a6b48289"
      .. "2861d37e75d55da762411788b9a8147661fa9d523de55e",
  },
}

--- The group order n, and n - 1, as 32-byte strings.
local N = p256.n
local N_MINUS_1 = string_sub(N, 1, 31) .. string.char(N:byte(32) - 1)

--- Flip the low bit of the byte at `index`.
--- @param s string
--- @param index integer
--- @return string
local function flip_bit(s, index)
  local b = s:byte(index)
  return string_sub(s, 1, index - 1) .. string.char(b % 2 == 1 and b - 1 or b + 1) .. string_sub(s, index + 1)
end

--- Run known-answer and functional tests.
--- @return boolean result True if all tests pass, false otherwise
local function selftest()
  local function test_vectors_suite()
    print("Running ECDSA test vectors...")
    local passed = 0
    local total = 0
    local private = bytes.from_hex(RFC6979_D)
    local public = bytes.from_hex(RFC6979_U)

    for i, test in ipairs(test_vectors) do
      print(string.format("Test %d: %s", i, test.name))
      local want = bytes.from_hex(test.signature)
      local got = ecdsa.sign(private, test.message)
      local checks = {
        { name = "sign", ok = got == want, got = got, want = want },
        { name = "verify accepts the signature", ok = ecdsa.verify(public, test.message, want) == true },
        {
          name = "verify rejects a flipped message bit",
          ok = ecdsa.verify(public, flip_bit(test.message, 1), want) == false,
        },
        {
          name = "verify rejects a flipped signature bit",
          ok = ecdsa.verify(public, test.message, flip_bit(want, 40)) == false,
        },
      }
      for _, check in ipairs(checks) do
        total = total + 1
        if check.ok then
          print("  ✅ PASS: " .. check.name)
          passed = passed + 1
        else
          print("  ❌ FAIL: " .. check.name)
          if check.want then
            print("  Expected: " .. bytes.to_hex(check.want))
            print("  Got:      " .. bytes.to_hex(check.got))
          end
        end
      end
      print()
    end

    total = total + 1
    if ecdsa.derive_public_key(private) == public then
      print("  ✅ PASS: derive_public_key")
      passed = passed + 1
    else
      print("  ❌ FAIL: derive_public_key")
    end

    print(string.format("Test vectors result: %d/%d tests passed", passed, total))
    print()
    return passed == total
  end

  local function functional_tests()
    print("Running ECDSA functional tests...")
    local passed = 0
    local total = 0

    local private = bytes.from_hex(RFC6979_D)
    local public = bytes.from_hex(RFC6979_U)
    local sample = bytes.from_hex(test_vectors[1].signature)

    local cases = {
      {
        name = "Key generation",
        test = function()
          local d1, q1 = ecdsa.generate_keypair()
          local d2, q2 = ecdsa.generate_keypair()
          assert(#d1 == 32 and #q1 == 65, "Private key is 32 bytes and public key 65")
          assert(d1 ~= d2 and q1 ~= q2, "Different generations should differ")
          assert(ecdsa.derive_public_key(d1) == q1, "Public key must match the private key")
        end,
      },
      {
        name = "Sign/verify roundtrip with a generated key",
        test = function()
          local d, q = ecdsa.generate_keypair()
          for _, msg in ipairs({ "", "a", string_rep("z", 300) }) do
            local sig = ecdsa.sign(d, msg)
            assert(#sig == 64, "Signature should be 64 bytes")
            assert(sig == ecdsa.sign(d, msg), "Signing must be deterministic")
            assert(ecdsa.verify(q, msg, sig) == true, "Signature should verify")
            assert(ecdsa.verify(q, msg .. "!", sig) == false, "Modified message must not verify")
          end
        end,
      },
      {
        name = "verify accepts a compressed public key",
        test = function()
          local compressed = p256.encode_point(assert(p256.decode_point(public)), true)
          assert(ecdsa.verify(compressed, "sample", sample) == true, "Compressed key should verify")
        end,
      },
      {
        name = "verify accepts an OpenSSL signature with a high s",
        test = function()
          local raw = assert(ecdsa.signature_from_der(bytes.from_hex(OPENSSL_DER)))
          assert(raw:byte(33) >= 0x80, "The vector's s should be in the upper half")
          assert(ecdsa.verify(bytes.from_hex(OPENSSL_PUBLIC), OPENSSL_MESSAGE, raw) == true, "Should verify")
        end,
      },
      {
        name = "verify rejects a signature from another key",
        test = function()
          local _, other = ecdsa.generate_keypair()
          assert(ecdsa.verify(other, "sample", sample) == false, "Wrong key must not verify")
        end,
      },
      {
        name = "verify rejects r or s outside [1, n-1]",
        test = function()
          local zero = string_rep("\0", 32)
          local r, s = string_sub(sample, 1, 32), string_sub(sample, 33, 64)
          assert(ecdsa.verify(public, "sample", zero .. s) == false, "r = 0")
          assert(ecdsa.verify(public, "sample", r .. zero) == false, "s = 0")
          assert(ecdsa.verify(public, "sample", N .. s) == false, "r = n")
          assert(ecdsa.verify(public, "sample", r .. N) == false, "s = n")
          assert(ecdsa.verify(public, "sample", string_rep("\255", 32) .. s) == false, "r > n")
          assert(ecdsa.verify(public, "sample", N_MINUS_1 .. s) == false, "r = n - 1 is a different signature")
        end,
      },
      {
        name = "verify returns false for a wrong-length signature",
        test = function()
          assert(ecdsa.verify(public, "sample", "") == false, "Empty signature")
          assert(ecdsa.verify(public, "sample", string_sub(sample, 1, 63)) == false, "Short signature")
          assert(ecdsa.verify(public, "sample", sample .. "\0") == false, "Long signature")
        end,
      },
      {
        name = "verify returns false for a bad public key",
        test = function()
          assert(ecdsa.verify("", "sample", sample) == false, "Empty key")
          assert(ecdsa.verify(string_sub(public, 1, 64), "sample", sample) == false, "Truncated key")
          assert(ecdsa.verify(flip_bit(public, 65), "sample", sample) == false, "Point off the curve")
          assert(ecdsa.verify("\0", "sample", sample) == false, "Identity")
        end,
      },
      {
        name = "verify returns false for non-string arguments",
        test = function()
          --- @diagnostic disable: param-type-mismatch -- the wrong types are the test
          assert(ecdsa.verify(nil, "sample", sample) == false, "nil public key")
          assert(ecdsa.verify(public, nil, sample) == false, "nil message")
          assert(ecdsa.verify(public, "sample", 42) == false, "non-string signature")
          --- @diagnostic enable: param-type-mismatch
        end,
      },
      {
        name = "verify calls opts.step between the multiplications",
        test = function()
          local steps = 0
          local ok = ecdsa.verify(public, "sample", sample, {
            step = function()
              steps = steps + 1
            end,
          })
          assert(ok == true and steps == 1, "step should run once")
          --- @diagnostic disable-next-line: assign-type-mismatch -- the wrong type is the test
          assert(not pcall(ecdsa.verify, public, "sample", sample, { step = 1 }), "step must be a function")
        end,
      },
      {
        name = "sign rejects an invalid private key",
        test = function()
          assert(not pcall(ecdsa.sign, string_rep("\0", 32), "m"), "zero")
          assert(not pcall(ecdsa.sign, N, "m"), "n")
          assert(not pcall(ecdsa.sign, string_sub(private, 1, 31), "m"), "short")
          assert(not pcall(ecdsa.sign, private, nil), "nil message")
          assert(pcall(ecdsa.sign, N_MINUS_1, "m"), "n - 1 is a valid key")
        end,
      },
      {
        name = "DER roundtrip, including integers shorter than 32 bytes",
        test = function()
          local cases = { sample, bytes.from_hex(test_vectors[2].signature) }
          for _, c in ipairs(SHORT_INTEGERS) do
            local raw = assert(ecdsa.signature_from_der(bytes.from_hex(c.der)))
            assert(ecdsa.verify(public, c.message, raw) == true, c.name .. " should verify")
            cases[#cases + 1] = raw
          end
          cases[#cases + 1] = string_rep("\0", 31) .. "\1" .. string_rep("\0", 31) .. "\1"
          for _, raw in ipairs(cases) do
            local der = ecdsa.signature_to_der(raw)
            assert(ecdsa.signature_from_der(der) == raw, "DER must round-trip")
          end
          for _, c in ipairs(SHORT_INTEGERS) do
            assert(
              ecdsa.signature_to_der(assert(ecdsa.signature_from_der(bytes.from_hex(c.der)))) == bytes.from_hex(c.der)
            )
          end
          assert(
            ecdsa.signature_to_der(sample)
              == bytes.from_hex(
                "30460221"
                  .. "00"
                  .. test_vectors[1].signature:sub(1, 64)
                  .. "0221"
                  .. "00"
                  .. test_vectors[1].signature:sub(65)
              ),
            "High-bit integers get a zero pad"
          )
        end,
      },
      {
        name = "signature_from_der rejects malformed input",
        test = function()
          local good = ecdsa.signature_to_der(sample)
          local function bad(label, der)
            local raw, err = ecdsa.signature_from_der(der)
            assert(raw == nil and type(err) == "string", label .. " must be rejected")
          end
          bad("empty", "")
          bad("not a sequence", "\49" .. string_sub(good, 2))
          bad("trailing byte", good .. "\0")
          bad("truncated", string_sub(good, 1, #good - 1))
          bad("wrong sequence length", "\48\8\2\1\1\2\1\1")
          bad("long-form length", "\48\129" .. string.char(#good - 2) .. string_sub(good, 3))
          bad("negative integer", "\48\6\2\1\128\2\1\1")
          bad("padded integer", "\48\7\2\2\0\1\2\1\1")
          bad("empty integer", "\48\5\2\0\2\1\1")
          bad("integer too long", "\48\38\2\33" .. string_rep("\1", 33) .. "\2\1\1")
          bad("trailing byte inside the sequence", "\48\7\2\1\1\2\1\1\0")
          bad("sequence longer than any signature", good .. good)
          bad("not an integer", "\48\6\4\1\1\2\1\1")
          assert(not pcall(ecdsa.signature_to_der, "short"), "to_der needs 64 bytes")
        end,
      },
    }

    for _, case in ipairs(cases) do
      total = total + 1
      local success, err = pcall(case.test)
      if success then
        print("  ✅ PASS: " .. case.name)
        passed = passed + 1
      else
        print("  ❌ FAIL: " .. case.name .. " - " .. tostring(err))
      end
    end

    print(string.format("\nFunctional tests result: %d/%d tests passed", passed, total))
    print()
    return passed == total
  end

  local vectors_passed = test_vectors_suite()
  local functional_passed = functional_tests()

  return vectors_passed and functional_passed
end

return selftest

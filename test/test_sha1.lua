local sha1 = require("crypto.sha1")
local utils = require("crypto.utils")
local bytes = utils.bytes
local string_char = string.char
local string_rep = string.rep

--- Message of `n` bytes whose content depends on the position, so a block that is
--- hashed out of order or truncated changes the digest. Digests below come from
--- python3 hashlib.
--- @param n integer
--- @return string
local function pattern(n)
  local out = {}
  for i = 0, n - 1 do
    out[#out + 1] = string_char((i * 7 + 3) % 256)
  end
  return table.concat(out)
end

--- HMAC key of `n` bytes, position-dependent like `pattern`.
--- @param n integer
--- @return string
local function key_pattern(n)
  local out = {}
  for i = 0, n - 1 do
    out[#out + 1] = string_char((i * 5 + 1) % 256)
  end
  return table.concat(out)
end

--- Known-answer vectors. The first four are the FIPS 180-4 / NIST SHA-1 examples
--- (https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values),
--- which RFC 3174 section 7.3 restates.
local test_vectors = {
  { name = "Empty string", input = "", expected = "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
  { name = "FIPS 180-4 'abc' (24 bits)", input = "abc", expected = "a9993e364706816aba3e25717850c26c9cd0d89d" },
  {
    name = "FIPS 180-4 448-bit message",
    input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    expected = "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
  },
  {
    name = "NIST 896-bit message",
    input = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
    expected = "a49b2446a02c645bf419f995b67091253a04a259",
  },
  {
    name = "FIPS 180-4 one million 'a'",
    input = string_rep("a", 1000000),
    expected = "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
  },
  {
    name = "Quick brown fox",
    input = "The quick brown fox jumps over the lazy dog",
    expected = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
  },
  -- Lengths around the padding boundaries: 55 is the longest message whose padding fits
  -- the block, 56 forces a second block, 64 is exactly one block.
  { name = "Pattern 55 bytes", input = pattern(55), expected = "ddf57317ef34bfee3b6df83d359098930eb278bc" },
  { name = "Pattern 56 bytes", input = pattern(56), expected = "a0d492bb0fc889d0eca3bc137066ab6f4f74f369" },
  { name = "Pattern 63 bytes", input = pattern(63), expected = "c55856749bef509bdfe6bfebfc7bf4e793e82132" },
  { name = "Pattern 64 bytes", input = pattern(64), expected = "bede92be29c3874e1b54ddc77988d606fc857a8e" },
  { name = "Pattern 65 bytes", input = pattern(65), expected = "b05a80522b053d6dc7e0a517d0e70212c7dad11f" },
  { name = "Pattern 119 bytes", input = pattern(119), expected = "504e27376a6e0f0dba8295b85cb25dc4dfa17d23" },
  { name = "Pattern 120 bytes", input = pattern(120), expected = "82134b02fb3f702491be9bed581eeab59334acb2" },
  { name = "Pattern 127 bytes", input = pattern(127), expected = "34d5e582029e9b9b85b2febe31da3db7cdabaaea" },
  { name = "Pattern 128 bytes", input = pattern(128), expected = "a09133e6730ffe899efb70204cb5646cd5dc24ee" },
  { name = "Pattern 129 bytes", input = pattern(129), expected = "808aea332ce367541d37adae7f94e59c5c1a934e" },
  {
    name = "Random 200 bytes",
    input = bytes.from_hex(
      "a975eaea51443b019f9b1b790962358ee79cb059cf88499b0b81315d341347816a3daf487b11e9d1212a3d6af9ca8fea3da2e488f6535b"
        .. "572841857351205204e70e1f67e6a4fc49f220ca7aa0b6939acb7cf901c0cf405a3e8b04d53a454f7102da5e8fe9ed44ca49fe729aa2"
        .. "834127cb70a6f9b0a1796ca6d4b79f850372aa4624db226e147a179997cd01153be96ec9f7c64d0ee88b738bd2a593caeeb417a932d0"
        .. "7badcccd340563a1dbffb5c99fe0506c83b9a53789eb4c1445fe3ab3931d03654d46b29534"
    ),
    expected = "ab276140a07ad7329772d5df3fe2e4018d52a7ba",
  },
}

--- HMAC-SHA1 vectors: RFC 2202 section 3 test cases 1-7 (expected values are the full
--- 20-byte MACs; case 5 is listed there truncated to 96 bits), then keys one byte
--- either side of the 64-byte block size, whose digests come from python3 hmac.
local hmac_test_vectors = {
  {
    name = "RFC 2202 test case 1",
    key = string_rep(string_char(0x0b), 20),
    data = "Hi There",
    expected = "b617318655057264e28bc0b6fb378c8ef146be00",
  },
  {
    name = "RFC 2202 test case 2",
    key = "Jefe",
    data = "what do ya want for nothing?",
    expected = "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
  },
  {
    name = "RFC 2202 test case 3",
    key = string_rep(string_char(0xaa), 20),
    data = string_rep(string_char(0xdd), 50),
    expected = "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
  },
  {
    name = "RFC 2202 test case 4",
    key = bytes.from_hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
    data = string_rep(string_char(0xcd), 50),
    expected = "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
  },
  {
    name = "RFC 2202 test case 5",
    key = string_rep(string_char(0x0c), 20),
    data = "Test With Truncation",
    expected = "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
  },
  {
    name = "RFC 2202 test case 6 (80-byte key)",
    key = string_rep(string_char(0xaa), 80),
    data = "Test Using Larger Than Block-Size Key - Hash Key First",
    expected = "aa4ae5e15272d00e95705637ce8a3b55ed402112",
  },
  {
    name = "RFC 2202 test case 7 (80-byte key, long data)",
    key = string_rep(string_char(0xaa), 80),
    data = "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
    expected = "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
  },
  {
    name = "63-byte key",
    key = key_pattern(63),
    data = "block boundary key",
    expected = "3e722cc9f9e0355d42335e680eef501ced724190",
  },
  {
    name = "64-byte key",
    key = key_pattern(64),
    data = "block boundary key",
    expected = "11a032d60ae1bab7466c54826259a6104c1cf5b5",
  },
  {
    name = "65-byte key",
    key = key_pattern(65),
    data = "block boundary key",
    expected = "82958bf2e1270cfa35686b69b5d17804227d341c",
  },
}

--- Run self-test with known-answer vectors and functional tests
--- @return boolean result True if all tests pass, false otherwise
local function selftest()
  print("Running SHA-1 test vectors...")
  local all_passed = true
  local passed = 0

  for _, test in ipairs(test_vectors) do
    local result = sha1.sha1_hex(test.input)
    if result == test.expected then
      print(string.format("  ✅ PASS: %s", test.name))
      passed = passed + 1
    else
      print(string.format("  ❌ FAIL: %s", test.name))
      print(string.format("    Expected: %s", test.expected))
      print(string.format("    Got:      %s", result))
    end
  end

  print(string.format("\nTest vectors result: %d/%d tests passed\n", passed, #test_vectors))
  all_passed = all_passed and (passed == #test_vectors)

  print("Running HMAC-SHA1 test vectors...")
  local hmac_passed = 0

  for _, test in ipairs(hmac_test_vectors) do
    local result = sha1.hmac_sha1_hex(test.key, test.data)
    if result == test.expected then
      print(string.format("  ✅ PASS: %s", test.name))
      hmac_passed = hmac_passed + 1
    else
      print(string.format("  ❌ FAIL: %s", test.name))
      print(string.format("    Expected: %s", test.expected))
      print(string.format("    Got:      %s", result))
    end
  end

  print(string.format("\nHMAC test vectors result: %d/%d tests passed\n", hmac_passed, #hmac_test_vectors))
  all_passed = all_passed and (hmac_passed == #hmac_test_vectors)

  print("Running SHA-1 functional tests...")

  local func_passed = 0
  local func_total = 0

  local function check(name, ok)
    func_total = func_total + 1
    if ok then
      print(string.format("  ✅ PASS: %s", name))
      func_passed = func_passed + 1
    else
      print(string.format("  ❌ FAIL: %s", name))
    end
  end

  check("Digest is 20 bytes", #sha1.sha1("abc") == 20)
  check("Binary and hex outputs consistent", sha1.sha1_hex("abc") == bytes.to_hex(sha1.sha1("abc")))
  check("HMAC is 20 bytes", #sha1.hmac_sha1("key", "data") == 20)
  check(
    "HMAC binary and hex outputs consistent",
    sha1.hmac_sha1_hex("key", "data") == bytes.to_hex(sha1.hmac_sha1("key", "data"))
  )
  check("HMAC key sensitivity", sha1.hmac_sha1_hex("key1", "data") ~= sha1.hmac_sha1_hex("key2", "data"))
  check("HMAC with empty key and data", sha1.hmac_sha1_hex("", "") == "fbdb1d1b18aa6c08324b7d64b71fb76370690e1d")

  print(string.format("\nFunctional tests result: %d/%d tests passed", func_passed, func_total))

  return all_passed and (func_passed == func_total)
end

return selftest

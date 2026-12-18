local md5 = require("crypto.md5")
local utils = require("crypto.utils")
local bytes = utils.bytes
local string_char = string.char
local string_rep = string.rep

--- Deterministic input of `n` bytes: byte i (from 0) is (i * mul + add) mod 256.
--- @param n integer
--- @param mul integer
--- @param add integer
--- @return string
local function pattern(n, mul, add)
  local out = {}
  for i = 0, n - 1 do
    out[i + 1] = string_char((i * mul + add) % 256)
  end
  return table.concat(out)
end

--- RFC 1321 appendix A.5 test suite.
local rfc1321_vectors = {
  { name = "A.5 empty string", input = "", expected = "d41d8cd98f00b204e9800998ecf8427e" },
  { name = "A.5 'a'", input = "a", expected = "0cc175b9c0f1b6a831c399e269772661" },
  { name = "A.5 'abc'", input = "abc", expected = "900150983cd24fb0d6963f7d28e17f72" },
  { name = "A.5 'message digest'", input = "message digest", expected = "f96b697d7cb7938d525a2f31aaf161d0" },
  {
    name = "A.5 lowercase alphabet",
    input = "abcdefghijklmnopqrstuvwxyz",
    expected = "c3fcd3d76192e4007dfb496cca67e13b",
  },
  {
    name = "A.5 alphanumerics",
    input = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    expected = "d174ab98d277d9f5a5611c2c9f419d9f",
  },
  {
    name = "A.5 eight repetitions of '1234567890'",
    input = string_rep("1234567890", 8),
    expected = "57edf4a22be3c955ac49da2e2107b67a",
  },
}

if os.getenv("INCLUDE_SLOW_TESTS") == "1" then
  table.insert(rfc1321_vectors, {
    name = "Million 'a' characters",
    input = string_rep("a", 1000000),
    expected = "7707d6ae4e027c70eea2a935c2296f21",
  })
end

--- Digests of pattern(n, 31, 7) computed with python3 hashlib.md5. The lengths straddle the
--- padding edges: 55/56 (length field no longer fits in the block), 63/64 (block boundary),
--- 119/120 and 127/128 (the same edges one and two blocks later).
local length_boundary_vectors = {
  { 0, "d41d8cd98f00b204e9800998ecf8427e" },
  { 1, "89e74e640b8c46257a29de0616794d5d" },
  { 2, "e2cbbc39f325521a3fb6c4b370a40fe1" },
  { 3, "3b704fb2660febf62921a0caaa8de56b" },
  { 54, "3c600df998dc0e0610dc12c670346fce" },
  { 55, "c9e512626618c9980ef21a96597af94c" },
  { 56, "ecde7caa08e9f5657c863df107cac60a" },
  { 57, "b17b1a018dd6a4d1edda8aca15f17846" },
  { 58, "e2b55badc05ef280542b7a8a4043feaf" },
  { 62, "aaea5cebb2697f566c44424804472f5b" },
  { 63, "2f0301069e1c40af7f6c8f843b1b13f2" },
  { 64, "b6bf87c24b1bc334e2541387a92b981b" },
  { 65, "f168246f08b6134d66bd2a10343fa9f1" },
  { 66, "06aad6eea2e5092f51acbb93e1579b1d" },
  { 118, "6ca80a941ae49648eeb7a3fca0e617d2" },
  { 119, "d5dc3d8264de3aa24dee105910ee27fe" },
  { 120, "bcc139b3848923904860d1eefd6e5923" },
  { 121, "10aac7fe9e1def45870b0aa1c3a2faf0" },
  { 127, "27670172396247fa5f68637f13f8933d" },
  { 128, "3e85b70ffc8df5c735ecf2a8f14f1bee" },
  { 129, "e45ecac9930fe93de302f98ba673ba36" },
  { 191, "f54fee284efd89eecc6136b0d931d172" },
  { 192, "97ff8c2c469166fdfef87c190eccba0e" },
  { 193, "183158f8a08682162a3462117eb65629" },
  { 1000, "2b1e78d5765de9e10495a01412a1cf22" },
}

--- RFC 2202 section 2, HMAC-MD5 test cases 1-7. Case 5 is listed there with the output
--- also truncated to 96 bits; the full 128-bit value is checked here.
local rfc2202_vectors = {
  {
    name = "RFC 2202 test case 1",
    key = string_rep(string_char(0x0b), 16),
    data = "Hi There",
    expected = "9294727a3638bb1c13f48ef8158bfc9d",
  },
  {
    name = "RFC 2202 test case 2",
    key = "Jefe",
    data = "what do ya want for nothing?",
    expected = "750c783e6ab0b503eaa86e310a5db738",
  },
  {
    name = "RFC 2202 test case 3",
    key = string_rep(string_char(0xaa), 16),
    data = string_rep(string_char(0xdd), 50),
    expected = "56be34521d144c88dbb8c733f0e8b3f6",
  },
  {
    name = "RFC 2202 test case 4",
    key = pattern(25, 1, 1),
    data = string_rep(string_char(0xcd), 50),
    expected = "697eaf0aca3a3aea3a75164746ffaa79",
  },
  {
    name = "RFC 2202 test case 5",
    key = string_rep(string_char(0x0c), 16),
    data = "Test With Truncation",
    expected = "56461ef2342edc00f9bab995690efd4c",
  },
  {
    name = "RFC 2202 test case 6 (key longer than the block)",
    key = string_rep(string_char(0xaa), 80),
    data = "Test Using Larger Than Block-Size Key - Hash Key First",
    expected = "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
  },
  {
    name = "RFC 2202 test case 7 (key and data longer than the block)",
    key = string_rep(string_char(0xaa), 80),
    data = "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
    expected = "6f630fad67cda0ee1fb1f562db3aa53e",
  },
}

--- HMAC-MD5 of pattern(key_len, 13, 5) over pattern(data_len, 17, 3), computed with python3
--- hmac.new(..., "md5"). Key lengths 63/64/65 cover the zero-padding, exact-block and
--- hash-the-key paths.
local hmac_boundary_vectors = {
  { 0, 0, "74e6f7298a9c2d168935f58c001bad88" },
  { 0, 1, "ee6914beae017eb398cb1848e475c619" },
  { 0, 64, "1c0e2140feb4a837caacd7fbe7838fbe" },
  { 0, 200, "f3d7cd507db8f9e4deb131c9b1ef0d63" },
  { 1, 0, "9d9b963fd8f1364ea5beceaf8521749f" },
  { 1, 1, "e810ba5bf213780655ffeba6ef108687" },
  { 1, 64, "c84bac8172570aca6f5eda57901aa5d0" },
  { 1, 200, "0cf67a6b62d6ddc2584c0dd1407ea10d" },
  { 63, 0, "6f9c075991172e74de326b6475fa7135" },
  { 63, 1, "cd46be497afa8152d9e4b505a845d724" },
  { 63, 64, "c9d383514e9564d0429d692a31437feb" },
  { 63, 200, "06cd1b3b57a9b8087fa186af3516d0c5" },
  { 64, 0, "861b11154939f1bc6d90c94e02decadf" },
  { 64, 1, "14868ae1d133fd4efd15355920ea0cd0" },
  { 64, 64, "e71f97227c66b90a611eb7fa250323c5" },
  { 64, 200, "a4e8bec0d8b6a560e122712e59158db3" },
  { 65, 0, "cf990f95b161073d6bd9da82c1ac8c0f" },
  { 65, 1, "27aa4ff276a0f77fa3a661caf16709d0" },
  { 65, 64, "a4f26bbe394585dd0609b24dc4094651" },
  { 65, 200, "554f3e26ad561f4f77eb416485795184" },
  { 100, 0, "4e53c9c1f88ded731d657c1f899e1250" },
  { 100, 1, "3ea9398ba28460fb6e9b0f975b6e1b8f" },
  { 100, 64, "95c87659309a95d12f1b8993be62797d" },
  { 100, 200, "6b4eaa7540b9b73ed847809cf1e221fc" },
}

--- Run known-answer tests and functional checks
--- @return boolean result True if all tests pass, false otherwise
local function selftest()
  local all_passed = true

  --- Compare one result with its expected value and print the outcome.
  --- @param name string
  --- @param got string
  --- @param expected string
  --- @return boolean
  local function check(name, got, expected)
    if got == expected then
      print(string.format("  ✅ PASS: %s", name))
      return true
    end
    print(string.format("  ❌ FAIL: %s", name))
    print(string.format("    Expected: %s", expected))
    print(string.format("    Got:      %s", got))
    return false
  end

  --- Run a list of checks and report the tally.
  --- @param title string
  --- @param cases { [1]: string, [2]: string, [3]: string }[] name, got, expected
  local function run_group(title, cases)
    print(title)
    local passed = 0
    for _, case in ipairs(cases) do
      if check(case[1], case[2], case[3]) then
        passed = passed + 1
      end
    end
    print(string.format("\n%d/%d tests passed\n", passed, #cases))
    all_passed = all_passed and passed == #cases
  end

  local cases = {}
  for _, t in ipairs(rfc1321_vectors) do
    cases[#cases + 1] = { t.name, md5.md5_hex(t.input), t.expected }
  end
  run_group("Running MD5 test vectors (RFC 1321 appendix A.5)...", cases)

  cases = {}
  for _, t in ipairs(length_boundary_vectors) do
    cases[#cases + 1] = { string.format("%d-byte input", t[1]), md5.md5_hex(pattern(t[1], 31, 7)), t[2] }
  end
  run_group("Running MD5 padding-boundary vectors (cross-checked against python3 hashlib)...", cases)

  cases = {}
  for _, t in ipairs(rfc2202_vectors) do
    cases[#cases + 1] = { t.name, md5.hmac_md5_hex(t.key, t.data), t.expected }
  end
  run_group("Running HMAC-MD5 test vectors (RFC 2202 section 2)...", cases)

  cases = {}
  for _, t in ipairs(hmac_boundary_vectors) do
    local key, data = pattern(t[1], 13, 5), pattern(t[2], 17, 3)
    cases[#cases + 1] = { string.format("key %d bytes, data %d bytes", t[1], t[2]), md5.hmac_md5_hex(key, data), t[3] }
  end
  run_group("Running HMAC-MD5 key/data length vectors (cross-checked against python3 hmac)...", cases)

  print("Running MD5 functional tests...")
  local func_cases = {
    {
      "Binary digest is 16 bytes and matches the hex form",
      bytes.to_hex(md5.md5("test message")),
      md5.md5_hex("test message"),
    },
    { "Binary digest length", tostring(#md5.md5("abc")), "16" },
    { "Binary HMAC length", tostring(#md5.hmac_md5("key", "data")), "16" },
    {
      "Binary HMAC matches the hex form",
      bytes.to_hex(md5.hmac_md5("key", "data")),
      md5.hmac_md5_hex("key", "data"),
    },
    {
      "Input containing NUL and high bytes",
      md5.md5_hex("\0\255\0\128"),
      "531b613244b6d9b6ddd75bc3fecd2c59",
    },
  }
  local func_passed = 0
  for _, case in ipairs(func_cases) do
    if check(case[1], case[2], case[3]) then
      func_passed = func_passed + 1
    end
  end
  print(string.format("\nFunctional tests result: %d/%d tests passed", func_passed, #func_cases))
  all_passed = all_passed and func_passed == #func_cases

  return all_passed
end

return selftest

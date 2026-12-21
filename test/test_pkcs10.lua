local ecdsa = require("crypto.ecdsa")
local p256 = require("crypto.p256")
local pkcs10 = require("crypto.pkcs10")
local utils = require("crypto.utils")
local bytes = utils.bytes
local string_char = string.char
local string_rep = string.rep
local string_sub = string.sub

--- Certification requests made with `openssl req -new -key k.pem -subj ... -outform DER -sha256`
--- (OpenSSL 4.1.1) over `openssl ecparam -name prime256v1 -genkey`, with the key, subject Name and
--- signature validity read back by python-cryptography 51.0.1 (`x509.load_der_x509_csr`:
--- `public_key()`, `subject.public_bytes()`, `is_signature_valid`, true for every one).
local CSRS = {
  {
    name = "subject CN only, empty attributes",
    der = "3081ca3071020100300f310d300b06035504030c04746573743059301306072a8648ce3d02010608"
      .. "2a8648ce3d03010703420004458e38c73dd8bbb4a3c3a0765e7e89cc0a2dcb0e72c4e1f4c18795ab"
      .. "43c2a1781416813440ad194c3af65b2aacb0160c2f41f4906290cf953bff4b34569adbd8a000300a"
      .. "06082a8648ce3d0403020349003046022100a9efbe9a8584073feddc1860f7d9a48405aa1fed436d"
      .. "d7322c44b59462d0a1d70221008c85aeb0a9633b0ce1d7c0d57d63f723833013aea10e367b7f80da"
      .. "8b23b9b5e3",
    public_key = "04458e38c73dd8bbb4a3c3a0765e7e89cc0a2dcb0e72c4e1f4c18795ab43c2a1781416813440ad19"
      .. "4c3af65b2aacb0160c2f41f4906290cf953bff4b34569adbd8",
    subject = "300f310d300b06035504030c0474657374",
    attributes = false,
  },
  {
    name = "empty subject Name",
    der = "3081bb306202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004de0a97"
      .. "bdfe9d241fdbac45136dbab1415333d2254e91bc36193b5d2fd36e31b257ac99e19e01c09665a258"
      .. "4b8e23cc5f94e553dd022c0d7537d027bd95858877a000300a06082a8648ce3d0403020349003046"
      .. "02210080aa2f71599a87128957df8fba3afb34a7263f8c4f1f352adf9f7287ecbbe611022100ab33"
      .. "2745d48c0bae1e8ec2bd0304532660efe583195037a46a0a21f51f0a9d42",
    public_key = "04de0a97bdfe9d241fdbac45136dbab1415333d2254e91bc36193b5d2fd36e31b257ac99e19e01c0"
      .. "9665a2584b8e23cc5f94e553dd022c0d7537d027bd95858877",
    subject = "3000",
    attributes = false,
  },
  {
    name = "extensionRequest attribute",
    der = "308201453081ed020100303a310b30090603550406130255533110300e060355040a0c074578616d"
      .. "706c653119301706035504030c10686f73742e6578616d706c652e636f6d3059301306072a8648ce"
      .. "3d020106082a8648ce3d03010703420004901e12dd90330371ae70dd099244b9a6e8999377941610"
      .. "3270d2bffcc37698249f673470111a7753ab29d4f77ef89384342992aa95782d87a1bb9acaecc90c"
      .. "82a051304f06092a864886f70d01090e3142304030300603551d11042930278210686f73742e6578"
      .. "616d706c652e636f6d820d612e6578616d706c652e636f6d8704c0000201300c0603551d130101ff"
      .. "04023000300a06082a8648ce3d040302034700304402206fca4c2c8c78d5810f985612101ebb610b"
      .. "d8f2131b72daf0a11cc85970b37dd00220245eb3a0e268260cbf90522b0e13be3a78c17ebd75d952"
      .. "fc8aa4bf5727ff5b93",
    public_key = "04901e12dd90330371ae70dd099244b9a6e89993779416103270d2bffcc37698249f673470111a77"
      .. "53ab29d4f77ef89384342992aa95782d87a1bb9acaecc90c82",
    subject = "303a310b30090603550406130255533110300e060355040a0c074578616d706c6531193017060355"
      .. "04030c10686f73742e6578616d706c652e636f6d",
    attributes = true,
  },
  {
    name = "subject longer than 255 bytes, two-byte DER lengths",
    der = "308202773082021d020100308201b931453043060355040b0c3c4141414141414141414141414141"
      .. "41414141414141414141414141414141414141414141414141414141414141414141414141414141"
      .. "41414141414131453043060355040b0c3c4242424242424242424242424242424242424242424242"
      .. "42424242424242424242424242424242424242424242424242424242424242424242424242314530"
      .. "43060355040b0c3c4343434343434343434343434343434343434343434343434343434343434343"
      .. "4343434343434343434343434343434343434343434343434343434331453043060355040b0c3c44"
      .. "44444444444444444444444444444444444444444444444444444444444444444444444444444444"
      .. "4444444444444444444444444444444444444431453043060355040b0c3c45454545454545454545"
      .. "45454545454545454545454545454545454545454545454545454545454545454545454545454545"
      .. "4545454545454545454531453043060355040b0c3c46464646464646464646464646464646464646"
      .. "46464646464646464646464646464646464646464646464646464646464646464646464646464646"
      .. "46310d300b06035504030c046c6f6e673059301306072a8648ce3d020106082a8648ce3d03010703"
      .. "42000467cb8d31011a84afc9ebb38c7b1136faf6ab943393f54fa9b0779b3b7dc0152dca4d2c60a2"
      .. "696c420c32bd026536d1e5e4a19b183f46b6ea2f6175539a4ba263a000300a06082a8648ce3d0403"
      .. "020348003045022031e259939772189511178bb1c5f02bd44b6cf409dc3844f963bb82d618069530"
      .. "022100f467960530d6d646e3be4975e05b6da1d7279de5d183be377ce14931b1c5a4a1",
    public_key = "0467cb8d31011a84afc9ebb38c7b1136faf6ab943393f54fa9b0779b3b7dc0152dca4d2c60a2696c"
      .. "420c32bd026536d1e5e4a19b183f46b6ea2f6175539a4ba263",
    subject = "308201b931453043060355040b0c3c41414141414141414141414141414141414141414141414141"
      .. "41414141414141414141414141414141414141414141414141414141414141414141413145304306"
      .. "0355040b0c3c42424242424242424242424242424242424242424242424242424242424242424242"
      .. "424242424242424242424242424242424242424242424242424231453043060355040b0c3c434343"
      .. "43434343434343434343434343434343434343434343434343434343434343434343434343434343"
      .. "434343434343434343434343434343434331453043060355040b0c3c444444444444444444444444"
      .. "44444444444444444444444444444444444444444444444444444444444444444444444444444444"
      .. "444444444444444431453043060355040b0c3c454545454545454545454545454545454545454545"
      .. "45454545454545454545454545454545454545454545454545454545454545454545454545454531"
      .. "453043060355040b0c3c464646464646464646464646464646464646464646464646464646464646"
      .. "464646464646464646464646464646464646464646464646464646464646310d300b06035504030c"
      .. "046c6f6e67",
    attributes = false,
  },
  {
    name = "random subject, empty attributes",
    der = "3081bb306202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004830992"
      .. "56c121a3228f94741a24e0294ac0698cae6f468e26e4e20cafd2b0d62bf83dd3060cb080723b889e"
      .. "ff1dc276a2bb93449e0cd9d9f1e6498d201763a24da000300a06082a8648ce3d0403020349003046"
      .. "022100e562b63c23fdf13538286f86899a9ef21a807b22d6350a7813ec161b3e1079d6022100b99f"
      .. "29f0008bfa6101c41dbe50fb65c7b3c644ef28cfe9f11db9aa6f9b7cdb36",
    public_key = "0483099256c121a3228f94741a24e0294ac0698cae6f468e26e4e20cafd2b0d62bf83dd3060cb080"
      .. "723b889eff1dc276a2bb93449e0cd9d9f1e6498d201763a24d",
    subject = "3000",
    attributes = false,
  },
  {
    name = "random subject, extensionRequest attribute",
    der = "3082010d3081b3020100300e310c300a06035504030c0346666b3059301306072a8648ce3d020106"
      .. "082a8648ce3d03010703420004066de6c27a9b36534bb5755c1c78a03fbaafff4d1f2d26ca23e833"
      .. "005628240190e7f1a42d18a45296b916650f2a2db9cb3cc904ba12687b9aa4f1acd32aafb6a04330"
      .. "4106092a864886f70d01090e3134303230300603551d110429302782256161616161616161616161"
      .. "6161616161616161616161616161616161612e6578616d706c65300a06082a8648ce3d0403020349"
      .. "0030460221008b5631ca79704d0f9de38ed4862cbc120d8a4330d9b26991ae40cd38264217e70221"
      .. "00def7d1bd5b05e01806dc9b31b3f44a172b548cfd969f80079a5bc5c15cef260a",
    public_key = "04066de6c27a9b36534bb5755c1c78a03fbaafff4d1f2d26ca23e833005628240190e7f1a42d18a4"
      .. "5296b916650f2a2db9cb3cc904ba12687b9aa4f1acd32aafb6",
    subject = "300e310c300a06035504030c0346666b",
    attributes = true,
  },
}

--- RFC 6979 A.2.5 key pair, used to sign requests built here, and an unrelated second key.
local KEY_D = bytes.from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
local KEY_U = bytes.from_hex(
  "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    .. "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
local OTHER_D = string_rep("\1", 32)

-- DER bodies of object identifiers, X.690 8.19.
local OID_EC_PUBLIC_KEY = "\42\134\72\206\61\2\1" -- 1.2.840.10045.2.1
local OID_PRIME256V1 = "\42\134\72\206\61\3\1\7" -- 1.2.840.10045.3.1.7
local OID_SECP384R1 = "\43\129\4\0\34" -- 1.3.132.0.34
local OID_RSA_ENCRYPTION = "\42\134\72\134\247\13\1\1\1" -- 1.2.840.113549.1.1.1
local OID_ECDSA_SHA256 = "\42\134\72\206\61\4\3\2" -- 1.2.840.10045.4.3.2
local OID_ECDSA_SHA384 = "\42\134\72\206\61\4\3\3" -- 1.2.840.10045.4.3.3
local OID_SHA256_RSA = "\42\134\72\134\247\13\1\1\11" -- 1.2.840.113549.1.1.11

--- DER TLV with the minimal length encoding.
--- @param tag integer
--- @param body string
--- @return string
local function tlv(tag, body)
  local len = #body
  local encoded
  if len < 0x80 then
    encoded = string_char(len)
  else
    local digits = ""
    while len > 0 do
      digits = string_char(len % 256) .. digits
      len = math.floor(len / 256)
    end
    encoded = string_char(0x80 + #digits) .. digits
  end
  return string_char(tag) .. encoded .. body
end

--- @param text any
--- @param fragment string
--- @return boolean
local function contains(text, fragment)
  return type(text) == "string" and text:find(fragment, 1, true) ~= nil
end

--- @param body string
--- @return string
local function seq(body)
  return tlv(0x30, body)
end

--- @param oid string DER body
--- @return string
local function oid_tlv(oid)
  return tlv(0x06, oid)
end

local NULL = "\5\0"
local NAME = seq(tlv(0x31, seq(oid_tlv("\85\4\3") .. tlv(0x0C, "test")))) -- CN=test
local EC_ALG = seq(oid_tlv(OID_EC_PUBLIC_KEY) .. oid_tlv(OID_PRIME256V1))
local SIGNATURE_ALG = seq(oid_tlv(OID_ECDSA_SHA256))
local EMPTY_ATTRIBUTES = "\160\0"

--- @param point string
--- @return string
local function spki_of(point)
  return seq(EC_ALG .. tlv(0x03, "\0" .. point))
end

--- Assemble a request from parts, each overridable; signs the info with `private` unless `signature` is given.
--- @param parts table
--- @return string der
local function build(parts)
  local info = parts.info
    or seq(
      (parts.version or tlv(0x02, "\0"))
        .. (parts.subject or NAME)
        .. (parts.spki or spki_of(KEY_U))
        .. (parts.attributes or EMPTY_ATTRIBUTES)
        .. (parts.info_tail or "")
    )
  local signature = parts.signature
  if signature == nil then
    signature = tlv(0x03, "\0" .. ecdsa.signature_to_der(ecdsa.sign(parts.private or KEY_D, info)))
  end
  return (parts.outer or seq)(info .. (parts.algorithm or SIGNATURE_ALG) .. signature .. (parts.tail or ""))
end

--- Flip the low bit of the byte at `index`.
--- @param s string
--- @param index integer
--- @return string
local function flip_bit(s, index)
  local b = s:byte(index)
  return string_sub(s, 1, index - 1) .. string_char(b % 2 == 1 and b - 1 or b + 1) .. string_sub(s, index + 1)
end

--- Run known-answer and functional tests.
--- @return boolean result True if all tests pass, false otherwise
local function selftest()
  local function test_vectors_suite()
    print("Running PKCS #10 test vectors...")
    local passed = 0
    local total = 0

    for i, vector in ipairs(CSRS) do
      print(string.format("Test %d: %s", i, vector.name))
      local der = bytes.from_hex(vector.der)
      local request, err = pkcs10.parse(der)
      request = request or {}
      local info_start = request.info and der:find(request.info, 1, true)
      local checks = {
        { name = "parse " .. tostring(err), ok = pkcs10.parse(der) ~= nil },
        { name = "version", ok = request.version == 0 },
        { name = "subject is the DER Name", ok = request.subject == bytes.from_hex(vector.subject) },
        { name = "public key", ok = request.public_key == bytes.from_hex(vector.public_key) },
        {
          name = "spki is RFC 5480 SubjectPublicKeyInfo",
          ok = request.spki == pkcs10.encode_spki(bytes.from_hex(vector.public_key)),
        },
        { name = "signature algorithm", ok = request.signature_algorithm == "1.2.840.10045.4.3.2" },
        { name = "signature parameters absent", ok = request.signature_parameters == "" },
        { name = "info is the signed span", ok = info_start ~= nil and info_start <= 8 },
        { name = "signature is a DER ECDSA-Sig-Value", ok = ecdsa.signature_from_der(request.signature or "") ~= nil },
        { name = "attributes", ok = (request.attributes ~= "") == vector.attributes },
        { name = "verify accepts the DER", ok = pkcs10.verify(der) == true },
        { name = "verify accepts the parse result", ok = pkcs10.verify(request) == true },
        {
          name = "verify rejects a flipped signature bit",
          ok = pkcs10.verify(flip_bit(der, #der - 10)) == false,
        },
      }
      for _, check in ipairs(checks) do
        total = total + 1
        if check.ok then
          print("  ✅ PASS: " .. check.name)
          passed = passed + 1
        else
          print("  ❌ FAIL: " .. check.name)
        end
      end
      print()
    end

    print(string.format("Vector tests result: %d/%d tests passed", passed, total))
    print()
    return passed == total
  end

  local function functional_tests()
    print("Running PKCS #10 functional tests...")
    local passed = 0
    local total = 0

    --- @param name string
    --- @param der any
    --- @param fragment string Expected in the error
    --- @return table
    local function rejects(name, der, fragment)
      return {
        name = name,
        test = function()
          local request, err = pkcs10.parse(der)
          assert(request == nil, "parse accepted it")
          assert(type(err) == "string" and err:find(fragment, 1, true), "error was: " .. tostring(err))
          local valid, verify_err = pkcs10.verify(der)
          assert(valid == nil and (type(der) ~= "string" or verify_err == err), "verify must report the same error")
        end,
      }
    end

    --- @param name string
    --- @param spki any
    --- @param fragment string
    --- @param standalone? boolean True when parse would fail earlier, on the SubjectPublicKeyInfo's own framing
    --- @return table
    local function rejects_spki(name, spki, fragment, standalone)
      return {
        name = name,
        test = function()
          local point, err = pkcs10.decode_spki(spki)
          assert(point == nil, "decode_spki accepted it")
          assert(type(err) == "string" and err:find(fragment, 1, true), "error was: " .. tostring(err))
          if not standalone and type(spki) == "string" and #spki > 0 then
            local request, parse_err = pkcs10.parse(build({ spki = spki }))
            assert(request == nil and parse_err == err, "parse must report the same error: " .. tostring(parse_err))
          end
        end,
      }
    end

    local good = bytes.from_hex(CSRS[1].der)
    local good_spki = spki_of(KEY_U)
    local point_off_curve = flip_bit(KEY_U, 65)

    local cases = {
      {
        name = "a request built here verifies and parses back",
        test = function()
          local der = build({})
          local request = assert(pkcs10.parse(der))
          assert(request.public_key == KEY_U and request.subject == NAME and request.attributes == "")
          assert(request.spki == good_spki and request.signature_parameters == "")
          assert(pkcs10.verify(request) == true)
        end,
      },
      {
        name = "attributes are returned as the concatenated Attribute DER",
        test = function()
          local attribute = seq(oid_tlv("\42\134\72\134\247\13\1\9\7") .. tlv(0x31, tlv(0x0C, "x")))
          local request = assert(pkcs10.parse(build({ attributes = tlv(0xA0, attribute .. attribute) })))
          assert(request.attributes == attribute .. attribute)
        end,
      },
      {
        name = "encode_spki and decode_spki round trip",
        test = function()
          assert(pkcs10.decode_spki(pkcs10.encode_spki(KEY_U)) == KEY_U)
          assert(#pkcs10.encode_spki(KEY_U) == 91)
        end,
      },
      {
        name = "encode_spki raises on a bad key",
        test = function()
          --- @diagnostic disable-next-line: assign-type-mismatch -- the wrong type is the test
          assert(not pcall(pkcs10.encode_spki, 5), "not a string")
          assert(not pcall(pkcs10.encode_spki, string_sub(KEY_U, 1, 64)), "short")
          assert(not pcall(pkcs10.encode_spki, p256.encode_point(p256.mul_base(OTHER_D), true)), "compressed")
          assert(not pcall(pkcs10.encode_spki, point_off_curve), "off the curve")
        end,
      },
      {
        name = "parse accepts a two-byte DER length for a long subject",
        test = function()
          local long_name = seq(tlv(0x31, seq(oid_tlv("\85\4\3") .. tlv(0x0C, string_rep("a", 300)))))
          local request = assert(pkcs10.parse(build({ subject = long_name })))
          assert(request.subject == long_name)
          assert(pkcs10.verify(request) == true)
        end,
      },
      {
        name = "parse keeps the signature algorithm parameters it is given",
        test = function()
          local request = assert(pkcs10.parse(build({ algorithm = seq(oid_tlv(OID_SHA256_RSA) .. NULL) })))
          assert(request.signature_algorithm == "1.2.840.113549.1.1.11" and request.signature_parameters == NULL)
        end,
      },

      -- Outer structure
      rejects("reject a non-string request", 5, "must be a byte string"),
      rejects("malformed: empty input is truncated", "", "truncated"),
      rejects("malformed: a lone tag byte is truncated", "\48", "truncated"),
      rejects("reject a wrong outer tag", "\49" .. string_sub(good, 2), "CertificationRequest SEQUENCE"),
      rejects("reject trailing bytes after the request", good .. "\0", "trailing bytes after the CertificationRequest"),
      rejects("malformed: input cut short", string_sub(good, 1, #good - 5), "past the end"),
      rejects("malformed: long-form length cut short", "\48\130\1", "truncated"),
      rejects("reject an indefinite length", "\48\128" .. string_sub(good, 5) .. "\0\0", "indefinite"),
      rejects(
        "reject a long-form length that fits the short form",
        "\48\129\100" .. string_rep("\0", 100),
        "minimally"
      ),
      rejects("reject a long-form length with a leading zero", "\48\130\0\200" .. string_rep("\0", 200), "minimally"),
      rejects("reject a length of more than four bytes", "\48\133\0\0\0\0\1\0", "too long"),
      rejects("reject a multi-byte tag", "\31\129\1\0", "multi-byte"),

      -- certificationRequestInfo
      rejects("reject an info that is not a SEQUENCE", build({ info = tlv(0x31, "") }), "certificationRequestInfo"),
      rejects("reject a version that is not an INTEGER", build({ version = tlv(0x04, "\0") }), "version INTEGER"),
      rejects("reject version 1", build({ version = tlv(0x02, "\1") }), "only version 0"),
      rejects("reject a two-byte version", build({ version = tlv(0x02, "\0\0") }), "only version 0"),
      rejects("reject an empty version", build({ version = tlv(0x02, "") }), "only version 0"),
      rejects("reject a subject that is not a SEQUENCE", build({ subject = tlv(0x31, "") }), "subject Name"),
      rejects(
        "reject a SubjectPublicKeyInfo that is not a SEQUENCE",
        build({ spki = tlv(0x31, "") }),
        "SubjectPublicKeyInfo SEQUENCE"
      ),
      rejects("reject attributes with the wrong tag", build({ attributes = "\161\0" }), "[0] attributes"),
      rejects("malformed: attributes missing", build({ attributes = "" }), "truncated"),
      rejects(
        "reject bytes after the attributes",
        build({ info_tail = "\0" }),
        "trailing bytes in certificationRequestInfo"
      ),
      rejects(
        "reject an attribute that is not a SEQUENCE",
        build({ attributes = tlv(0xA0, tlv(0x31, "")) }),
        "attribute must be a SEQUENCE"
      ),
      rejects(
        "malformed: an attribute runs past the attributes",
        build({ attributes = tlv(0xA0, "\48\5\0") }),
        "past the end"
      ),

      -- SubjectPublicKeyInfo (RFC 5480 2.1.1), each through decode_spki and through parse
      rejects_spki("reject a non-string SubjectPublicKeyInfo", 5, "must be a byte string"),
      rejects_spki("malformed: empty SubjectPublicKeyInfo", "", "truncated"),
      rejects_spki(
        "reject a SubjectPublicKeyInfo with the wrong tag",
        tlv(0x31, string_sub(good_spki, 3)),
        "SubjectPublicKeyInfo SEQUENCE",
        true
      ),
      rejects_spki(
        "reject bytes after the SubjectPublicKeyInfo",
        good_spki .. "\0",
        "trailing bytes after the SubjectPublicKeyInfo",
        true
      ),
      rejects_spki(
        "reject an AlgorithmIdentifier that is not a SEQUENCE",
        seq(tlv(0x31, "") .. tlv(0x03, "\0" .. KEY_U)),
        "AlgorithmIdentifier SEQUENCE"
      ),
      rejects_spki(
        "reject a key algorithm that is not an OID",
        seq(seq(NULL) .. tlv(0x03, "\0" .. KEY_U)),
        "key algorithm OBJECT IDENTIFIER"
      ),
      rejects_spki(
        "reject a key algorithm that is not id-ecPublicKey",
        seq(seq(oid_tlv(OID_RSA_ENCRYPTION) .. NULL) .. tlv(0x03, "\0" .. KEY_U)),
        "not id-ecPublicKey"
      ),
      rejects_spki(
        "malformed: curve parameters missing",
        seq(seq(oid_tlv(OID_EC_PUBLIC_KEY)) .. tlv(0x03, "\0" .. KEY_U)),
        "truncated"
      ),
      rejects_spki(
        "reject explicit curve parameters",
        seq(seq(oid_tlv(OID_EC_PUBLIC_KEY) .. seq(tlv(0x02, "\1"))) .. tlv(0x03, "\0" .. KEY_U)),
        "named curve"
      ),
      rejects_spki(
        "reject a curve other than prime256v1",
        seq(seq(oid_tlv(OID_EC_PUBLIC_KEY) .. oid_tlv(OID_SECP384R1)) .. tlv(0x03, "\0" .. KEY_U)),
        "not prime256v1"
      ),
      rejects_spki(
        "reject bytes after the curve",
        seq(seq(oid_tlv(OID_EC_PUBLIC_KEY) .. oid_tlv(OID_PRIME256V1) .. NULL) .. tlv(0x03, "\0" .. KEY_U)),
        "trailing bytes in the AlgorithmIdentifier"
      ),
      rejects_spki(
        "reject a public key that is not a BIT STRING",
        seq(EC_ALG .. tlv(0x04, "\0" .. KEY_U)),
        "subjectPublicKey BIT STRING"
      ),
      rejects_spki(
        "reject bytes after the public key",
        seq(EC_ALG .. tlv(0x03, "\0" .. KEY_U) .. "\0"),
        "trailing bytes after the subjectPublicKey"
      ),
      rejects_spki("reject an empty public key BIT STRING", seq(EC_ALG .. tlv(0x03, "")), "no unused bits"),
      rejects_spki("reject a public key with unused bits", seq(EC_ALG .. tlv(0x03, "\1" .. KEY_U)), "no unused bits"),
      rejects_spki("reject an empty point", seq(EC_ALG .. tlv(0x03, "\0")), "uncompressed 65-byte"),
      rejects_spki(
        "reject a compressed point",
        seq(EC_ALG .. tlv(0x03, "\0" .. p256.encode_point(p256.mul_base(OTHER_D), true))),
        "uncompressed 65-byte"
      ),
      rejects_spki(
        "reject an uncompressed point of the wrong length",
        seq(EC_ALG .. tlv(0x03, "\0" .. string_sub(KEY_U, 1, 64))),
        "uncompressed 65-byte"
      ),
      rejects_spki(
        "reject a point with a hybrid prefix",
        seq(EC_ALG .. tlv(0x03, "\0\6" .. string_sub(KEY_U, 2))),
        "uncompressed 65-byte"
      ),
      rejects_spki(
        "reject a point that is not on the curve",
        seq(EC_ALG .. tlv(0x03, "\0" .. point_off_curve)),
        "not on the curve"
      ),
      rejects_spki(
        "reject a coordinate not below the field prime",
        seq(EC_ALG .. tlv(0x03, "\0\4" .. string_rep("\255", 64))),
        "field prime"
      ),

      -- signatureAlgorithm and signature
      rejects(
        "reject a signatureAlgorithm that is not a SEQUENCE",
        build({ algorithm = tlv(0x31, "") }),
        "signatureAlgorithm SEQUENCE"
      ),
      rejects(
        "reject a signatureAlgorithm without an OID",
        build({ algorithm = seq(NULL) }),
        "signature algorithm OBJECT IDENTIFIER"
      ),
      rejects("reject an empty OID", build({ algorithm = seq(oid_tlv("")) }), "empty OBJECT IDENTIFIER"),
      rejects(
        "reject an OID arc with a padded first byte",
        build({ algorithm = seq(oid_tlv("\42\128\1")) }),
        "not minimally encoded"
      ),
      rejects(
        "reject an OID arc that is too large",
        build({ algorithm = seq(oid_tlv("\42\129\128\128\128\128\1")) }),
        "too large"
      ),
      rejects(
        "malformed: an OID ends inside an arc",
        build({ algorithm = seq(oid_tlv("\42\134")) }),
        "truncated OBJECT IDENTIFIER"
      ),
      rejects(
        "malformed: algorithm parameters cut short",
        build({ algorithm = seq(oid_tlv(OID_ECDSA_SHA256) .. "\5\5") }),
        "past the end"
      ),
      rejects(
        "reject bytes after the algorithm parameters",
        build({ algorithm = seq(oid_tlv(OID_SHA256_RSA) .. NULL .. NULL) }),
        "trailing bytes in the signatureAlgorithm"
      ),
      rejects(
        "reject a signature that is not a BIT STRING",
        build({ signature = tlv(0x04, "\0\1") }),
        "signature BIT STRING"
      ),
      rejects(
        "reject bytes inside the request after the signature",
        build({ tail = "\0" }),
        "trailing bytes after the signature"
      ),
      rejects("reject an empty signature BIT STRING", build({ signature = tlv(0x03, "") }), "no unused bits"),
      rejects(
        "reject a signature BIT STRING with unused bits",
        build({ signature = tlv(0x03, "\1" .. string_rep("\0", 8)) }),
        "no unused bits"
      ),

      -- verify
      {
        name = "OID decoding: a first arc under 2 and the 2.x joint arc",
        test = function()
          local one = assert(pkcs10.parse(build({ algorithm = seq(oid_tlv("\42\3")) })))
          assert(one.signature_algorithm == "1.2.3")
          local zero = assert(pkcs10.parse(build({ algorithm = seq(oid_tlv("\7")) })))
          assert(zero.signature_algorithm == "0.7")
          local joint = assert(pkcs10.parse(build({ algorithm = seq(oid_tlv("\136\55\3")) })))
          assert(joint.signature_algorithm == "2.999.3")
        end,
      },
      {
        name = "verify refuses ecdsa-with-SHA384",
        test = function()
          local valid, err = pkcs10.verify(build({ algorithm = seq(oid_tlv(OID_ECDSA_SHA384)) }))
          assert(valid == nil and contains(err, "unsupported signature algorithm 1.2.840.10045.4.3.3"), tostring(err))
        end,
      },
      {
        name = "verify refuses sha256WithRSAEncryption",
        test = function()
          local request = assert(pkcs10.parse(build({ algorithm = seq(oid_tlv(OID_SHA256_RSA) .. NULL) })))
          local valid, err = pkcs10.verify(request)
          assert(valid == nil and contains(err, "unsupported signature algorithm 1.2.840.113549.1.1.11"), tostring(err))
        end,
      },
      {
        name = "verify accepts ecdsa-with-SHA256 with an explicit NULL parameter",
        test = function()
          assert(pkcs10.verify(build({ algorithm = seq(oid_tlv(OID_ECDSA_SHA256) .. NULL) })) == true)
        end,
      },
      {
        name = "verify refuses ecdsa-with-SHA256 carrying parameters other than NULL",
        test = function()
          local valid, err = pkcs10.verify(build({ algorithm = seq(oid_tlv(OID_ECDSA_SHA256) .. tlv(0x04, "")) }))
          assert(valid == nil and contains(err, "parameters must be absent or NULL"), tostring(err))
        end,
      },
      {
        name = "verify returns false when the info was modified after signing",
        test = function()
          local altered = good:gsub("test", "tesu")
          assert(altered ~= good)
          assert(pkcs10.parse(altered) ~= nil, "the modified request must still parse")
          assert(pkcs10.verify(altered) == false)
        end,
      },
      {
        name = "verify returns false for a signature by another key",
        test = function()
          assert(pkcs10.verify(build({ private = OTHER_D })) == false)
        end,
      },
      {
        name = "verify returns false for a signature of the wrong message",
        test = function()
          local signature = tlv(0x03, "\0" .. ecdsa.signature_to_der(ecdsa.sign(KEY_D, "not the info")))
          assert(pkcs10.verify(build({ signature = signature })) == false)
        end,
      },
      {
        name = "malformed: verify reports a signature that is not a DER ECDSA-Sig-Value",
        test = function()
          local valid, err = pkcs10.verify(build({ signature = tlv(0x03, "\0\1\2\3") }))
          assert(valid == nil and contains(err, "ecdsa:"), tostring(err))
        end,
      },
      {
        name = "malformed: verify reports a signature with trailing bytes",
        test = function()
          local der_signature = ecdsa.signature_to_der(ecdsa.sign(KEY_D, "info")) .. "\0"
          local valid, err = pkcs10.verify(build({ signature = tlv(0x03, "\0" .. der_signature) }))
          assert(valid == nil and contains(err, "ecdsa:"), tostring(err))
        end,
      },
      {
        name = "verify calls opts.step between the two multiplications and works without opts",
        test = function()
          local calls = 0
          local function step()
            calls = calls + 1
          end
          assert(pkcs10.verify(good, { step = step }) == true)
          assert(calls == 1, "step calls: " .. calls)
          assert(pkcs10.verify(assert(pkcs10.parse(good)), { step = step }) == true)
          assert(calls == 2, "step calls: " .. calls)
          assert(pkcs10.verify(good) == true)
        end,
      },
      {
        name = "verify reports malformed DER",
        test = function()
          local valid, err = pkcs10.verify(good .. "\0")
          assert(valid == nil and contains(err, "trailing bytes"), tostring(err))
        end,
      },
      {
        name = "verify refuses a parse result that is not a table of fields",
        test = function()
          --- @diagnostic disable-next-line: param-type-mismatch -- the wrong type is the test
          local valid, err = pkcs10.verify(5)
          assert(valid == nil and contains(err, "expected DER"), tostring(err))
          --- @diagnostic disable-next-line: missing-fields -- the missing fields are the test
          valid = pkcs10.verify({})
          assert(valid == nil)
        end,
      },
      {
        name = "verify refuses a parse result whose key was swapped for a compressed point",
        test = function()
          local request = assert(pkcs10.parse(good))
          request.public_key = p256.encode_point(assert(p256.decode_point(request.public_key)), true)
          local valid, err = pkcs10.verify(request)
          assert(valid == nil and contains(err, "uncompressed 65-byte"), tostring(err))
        end,
      },
      {
        name = "verify returns false for a parse result with a swapped key",
        test = function()
          local request = assert(pkcs10.parse(good))
          request.public_key = ecdsa.derive_public_key(OTHER_D)
          assert(pkcs10.verify(request) == false)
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

--- @module "crypto.pkcs10"
--- PKCS #10 certification requests (RFC 2986) for ECDSA P-256 keys, and the
--- RFC 5480 SubjectPublicKeyInfo that carries such a key.
---
--- `parse` reads a DER CertificationRequest, and `verify` checks the requester's
--- signature over the exact certificationRequestInfo bytes, which proves they
--- hold the private key. Only `id-ecPublicKey` on the `prime256v1` named curve,
--- as an uncompressed point, and `ecdsa-with-SHA256` are understood; anything else
--- is rejected rather than guessed at.
---
--- DER is read strictly (X.690): single-byte tags, definite and minimal lengths,
--- and nothing after the outer SEQUENCE. The Name, attributes and every other
--- field this module does not interpret are returned as raw DER and are only
--- checked to be well-formed TLVs where noted. Nothing here is constant time.
---
--- @usage
--- local pkcs10 = require("crypto.pkcs10")
--- local request, err = pkcs10.parse(der)
--- if request and pkcs10.verify(request) then
---   local public = request.public_key -- 65-byte uncompressed P-256 point
--- end
---
--- @class crypto.pkcs10
local pkcs10 = {}

local ecdsa = require("crypto.ecdsa")
local p256 = require("crypto.p256")

-- Local references for performance
local string_byte = string.byte
local string_sub = string.sub
local table_concat = table.concat

--- @class crypto.pkcs10.Request
--- @field version integer certificationRequestInfo version; always 0 (v1)
--- @field subject string DER of the subject Name SEQUENCE, uninterpreted
--- @field public_key string 65-byte uncompressed P-256 point
--- @field spki string DER of the SubjectPublicKeyInfo
--- @field signature_algorithm string Dotted OID of the signatureAlgorithm
--- @field signature_parameters string DER of the algorithm parameters, or "" when absent
--- @field signature string The signature BIT STRING contents: the DER ECDSA-Sig-Value
--- @field info string DER of certificationRequestInfo, the bytes that were signed
--- @field attributes string Contents of the [0] attributes, concatenated Attribute DER; "" when empty

-- ============================================================================
-- CONSTANTS
-- ============================================================================

local TAG_INTEGER = 0x02
local TAG_BIT_STRING = 0x03
local TAG_OID = 0x06
local TAG_SEQUENCE = 0x30
local TAG_ATTRIBUTES = 0xA0

-- DER bodies of the object identifiers this module accepts.
local OID_EC_PUBLIC_KEY = "\42\134\72\206\61\2\1" -- 1.2.840.10045.2.1 (RFC 5480 2.1.1)
local OID_PRIME256V1 = "\42\134\72\206\61\3\1\7" -- 1.2.840.10045.3.1.7 (RFC 5480 2.1.1.1)
local DOTTED_ECDSA_SHA256 = "1.2.840.10045.4.3.2" -- RFC 5758 3.2
local DER_NULL = "\5\0" -- X.690 8.8, an explicit NULL

-- The AlgorithmIdentifier and BIT STRING header that precede the point in every
-- RFC 5480 P-256 SubjectPublicKeyInfo; the 0x00 is the unused-bits count.
local SPKI_PREFIX = "\48\89\48\19\6\7" .. OID_EC_PUBLIC_KEY .. "\6\8" .. OID_PRIME256V1 .. "\3\66\0"

-- ============================================================================
-- DER READER
-- ============================================================================

--- Read one TLV from `der` at `pos`, bounded by `limit` (the last readable byte).
--- @param der string
--- @param pos integer
--- @param limit integer
--- @return integer? tag
--- @return any content_start_or_err Integer, or the reason when `tag` is nil
--- @return integer? content_end Last byte of the contents
local function read_tlv(der, pos, limit)
  local tag, first = string_byte(der, pos, pos + 1)
  if pos + 1 > limit then
    return nil, "pkcs10: truncated DER"
  end
  --- @cast tag integer
  --- @cast first integer
  if tag % 32 == 31 then
    return nil, "pkcs10: multi-byte DER tags are not supported"
  end
  local len, start = first, pos + 2
  if first >= 0x80 then
    local count = first - 0x80
    if count == 0 then
      return nil, "pkcs10: indefinite lengths are not DER"
    end
    if count > 4 then
      return nil, "pkcs10: DER length is too long"
    end
    if start + count - 1 > limit then
      return nil, "pkcs10: truncated DER"
    end
    if string_byte(der, start) == 0 then
      return nil, "pkcs10: DER length is not minimally encoded"
    end
    len = 0
    for i = start, start + count - 1 do
      len = len * 256 + string_byte(der, i)
    end
    if len < 0x80 then
      return nil, "pkcs10: DER length is not minimally encoded"
    end
    start = start + count
  end
  if start + len - 1 > limit then
    return nil, "pkcs10: DER length runs past the end of its container"
  end
  return tag, start, start + len - 1
end

--- Read a TLV that must have `want` as its tag.
--- @param der string
--- @param pos integer
--- @param limit integer
--- @param want integer
--- @param what string Name used in the error
--- @return integer? content_start
--- @return any content_end_or_err Integer, or the reason when `content_start` is nil
local function read_expected(der, pos, limit, want, what)
  local tag, start, stop = read_tlv(der, pos, limit)
  if tag == nil then
    return nil, start --[[@as string]]
  end
  if tag ~= want then
    return nil, "pkcs10: expected " .. what
  end
  return start, --[[@as integer]]
    stop
end

--- Dotted form of a DER OBJECT IDENTIFIER body.
--- @param body string
--- @return string? dotted
--- @return string? err
local function decode_oid(body)
  if #body == 0 then
    return nil, "pkcs10: empty OBJECT IDENTIFIER"
  end
  local arcs = {}
  local value, run = 0, 0
  for i = 1, #body do
    local byte = string_byte(body, i)
    if run == 0 and byte == 0x80 then
      return nil, "pkcs10: OBJECT IDENTIFIER arc is not minimally encoded"
    end
    run = run + 1
    -- Five groups of 7 bits keep an arc exact in a double.
    if run > 5 then
      return nil, "pkcs10: OBJECT IDENTIFIER arc is too large"
    end
    value = value * 128 + (byte % 128)
    if byte < 0x80 then
      if #arcs == 0 then
        -- The first sub-identifier packs two arcs: 40 * first + second.
        local first = value < 80 and math.floor(value / 40) or 2
        arcs[1] = tostring(first)
        arcs[2] = tostring(value - 40 * first)
      else
        arcs[#arcs + 1] = tostring(value)
      end
      value, run = 0, 0
    end
  end
  if run ~= 0 then
    return nil, "pkcs10: truncated OBJECT IDENTIFIER"
  end
  return table_concat(arcs, ".")
end

-- ============================================================================
-- SUBJECT PUBLIC KEY INFO
-- ============================================================================

--- Encode a P-256 public key as a SubjectPublicKeyInfo (RFC 5480 2.1.1).
---
--- Raises when `point` is not a valid uncompressed P-256 point: this is the
--- caller's own key, unlike the input to `decode_spki`.
--- @param point string 65-byte uncompressed SEC 1 point
--- @return string der
function pkcs10.encode_spki(point)
  if type(point) ~= "string" or #point ~= 65 or string_byte(point, 1) ~= 4 then
    error("PKCS10: a public key must be a 65-byte uncompressed point", 2)
  end
  local decoded, err = p256.decode_point(point)
  if decoded == nil then
    error("PKCS10: " .. tostring(err), 2)
  end
  return SPKI_PREFIX .. point
end

--- Decode a SubjectPublicKeyInfo holding a P-256 key (RFC 5480 2.1.1).
---
--- Accepts only `id-ecPublicKey` with the `prime256v1` namedCurve and an
--- uncompressed point that lies on the curve; compressed points, other curves
--- and explicit curve parameters are rejected (RFC 5480 2.1.1.1 requires a named
--- curve). Returns nil and a reason rather than raising.
--- @param der string
--- @return string? point 65-byte uncompressed SEC 1 point
--- @return string? err Why it is invalid
function pkcs10.decode_spki(der)
  if type(der) ~= "string" then
    return nil, "pkcs10: a SubjectPublicKeyInfo must be a byte string"
  end
  local stop = #der
  local start, spki_end = read_expected(der, 1, stop, TAG_SEQUENCE, "a SubjectPublicKeyInfo SEQUENCE")
  if start == nil then
    return nil, spki_end --[[@as string]]
  end
  if spki_end ~= stop then
    return nil, "pkcs10: trailing bytes after the SubjectPublicKeyInfo"
  end

  local alg_start, alg_end = read_expected(der, start, stop, TAG_SEQUENCE, "an AlgorithmIdentifier SEQUENCE")
  if alg_start == nil then
    return nil, alg_end --[[@as string]]
  end
  local oid_start, oid_end = read_expected(der, alg_start, alg_end, TAG_OID, "the key algorithm OBJECT IDENTIFIER")
  if oid_start == nil then
    return nil, oid_end --[[@as string]]
  end
  if string_sub(der, oid_start, oid_end) ~= OID_EC_PUBLIC_KEY then
    return nil, "pkcs10: the key algorithm is not id-ecPublicKey"
  end
  -- A SEQUENCE here would be explicit ECParameters, an OID would be a named curve.
  local curve_tag, curve_start, curve_end = read_tlv(der, oid_end + 1, alg_end)
  if curve_tag == nil then
    return nil, curve_start --[[@as string]]
  end
  if curve_tag ~= TAG_OID then
    return nil, "pkcs10: the curve must be a named curve, not explicit parameters"
  end
  if
    string_sub(der, curve_start --[[@as integer]], curve_end) ~= OID_PRIME256V1
  then
    return nil, "pkcs10: the curve is not prime256v1"
  end
  if curve_end ~= alg_end then
    return nil, "pkcs10: trailing bytes in the AlgorithmIdentifier"
  end

  local key_start, key_end = read_expected(der, alg_end + 1, stop, TAG_BIT_STRING, "the subjectPublicKey BIT STRING")
  if key_start == nil then
    return nil, key_end --[[@as string]]
  end
  if key_end ~= stop then
    return nil, "pkcs10: trailing bytes after the subjectPublicKey"
  end
  if key_end < key_start or string_byte(der, key_start) ~= 0 then
    return nil, "pkcs10: the subjectPublicKey must use no unused bits"
  end
  local point = string_sub(der, key_start + 1, key_end --[[@as integer]])
  if string_byte(point, 1) ~= 4 or #point ~= 65 then
    return nil, "pkcs10: the public key must be an uncompressed 65-byte point"
  end
  local decoded, err = p256.decode_point(point)
  if decoded == nil then
    return nil, err
  end
  return point
end

-- ============================================================================
-- CERTIFICATION REQUEST
-- ============================================================================

--- Check that `der[start..stop]` is a run of well-formed Attribute SEQUENCEs.
--- @param der string
--- @param start integer
--- @param stop integer
--- @return boolean? ok
--- @return string? err
local function check_attributes(der, start, stop)
  local pos = start
  while pos <= stop do
    local tag, content_start, content_end = read_tlv(der, pos, stop)
    if tag == nil then
      return nil, content_start --[[@as string]]
    end
    if tag ~= TAG_SEQUENCE then
      return nil, "pkcs10: an attribute must be a SEQUENCE"
    end
    pos = content_end + 1
  end
  return true
end

--- Parse a DER CertificationRequest (RFC 2986 4.1).
---
--- Returns nil and a reason, never raises, since the input comes from a peer.
--- Checks structure only; call `verify` for the signature. The signature
--- algorithm is reported, not restricted, so a request signed with another
--- algorithm parses and is refused by `verify`.
--- @param der string
--- @return crypto.pkcs10.Request? request
--- @return string? err Why it is invalid
function pkcs10.parse(der)
  if type(der) ~= "string" then
    return nil, "pkcs10: a certification request must be a byte string"
  end
  local stop = #der
  local body, outer_end = read_expected(der, 1, stop, TAG_SEQUENCE, "a CertificationRequest SEQUENCE")
  if body == nil then
    return nil, outer_end --[[@as string]]
  end
  if outer_end ~= stop then
    return nil, "pkcs10: trailing bytes after the CertificationRequest"
  end

  -- certificationRequestInfo
  local info_start, info_end = read_expected(der, body, stop, TAG_SEQUENCE, "the certificationRequestInfo SEQUENCE")
  if info_start == nil then
    return nil, info_end --[[@as string]]
  end
  local info = string_sub(der, body, info_end --[[@as integer]])

  local version_start, version_end = read_expected(der, info_start, info_end, TAG_INTEGER, "the version INTEGER")
  if version_start == nil then
    return nil, version_end --[[@as string]]
  end
  if version_end ~= version_start or string_byte(der, version_start) ~= 0 then
    return nil, "pkcs10: only version 0 (v1) is defined"
  end

  local subject_pos = version_end + 1
  local subject_start, subject_end =
    read_expected(der, subject_pos, info_end, TAG_SEQUENCE, "the subject Name SEQUENCE")
  if subject_start == nil then
    return nil, subject_end --[[@as string]]
  end
  local subject = string_sub(der, subject_pos, subject_end --[[@as integer]])

  local spki_pos = subject_end + 1
  local spki_start, spki_end = read_expected(der, spki_pos, info_end, TAG_SEQUENCE, "the SubjectPublicKeyInfo SEQUENCE")
  if spki_start == nil then
    return nil, spki_end --[[@as string]]
  end
  local spki = string_sub(der, spki_pos, spki_end --[[@as integer]])
  local public_key, spki_err = pkcs10.decode_spki(spki)
  if public_key == nil then
    return nil, spki_err
  end

  local attr_start, attr_end = read_expected(der, spki_end + 1, info_end, TAG_ATTRIBUTES, "the [0] attributes")
  if attr_start == nil then
    return nil, attr_end --[[@as string]]
  end
  if attr_end ~= info_end then
    return nil, "pkcs10: trailing bytes in certificationRequestInfo"
  end
  local attributes_ok, attributes_err = check_attributes(der, attr_start, attr_end --[[@as integer]])
  if not attributes_ok then
    return nil, attributes_err
  end

  -- signatureAlgorithm
  local alg_pos = info_end + 1
  local alg_start, alg_end = read_expected(der, alg_pos, stop, TAG_SEQUENCE, "the signatureAlgorithm SEQUENCE")
  if alg_start == nil then
    return nil, alg_end --[[@as string]]
  end
  local oid_start, oid_end =
    read_expected(der, alg_start, alg_end, TAG_OID, "the signature algorithm OBJECT IDENTIFIER")
  if oid_start == nil then
    return nil, oid_end --[[@as string]]
  end
  local algorithm, oid_err = decode_oid(string_sub(der, oid_start, oid_end --[[@as integer]]))
  if algorithm == nil then
    return nil, oid_err
  end
  -- Parameters are one element of any type (NULL for RSA); whether they may be
  -- present is up to the algorithm, so `verify` decides.
  local parameters = ""
  if oid_end < alg_end then
    local tag, parameters_start, parameters_end = read_tlv(der, oid_end + 1, alg_end)
    if tag == nil then
      return nil, parameters_start --[[@as string]]
    end
    if parameters_end ~= alg_end then
      return nil, "pkcs10: trailing bytes in the signatureAlgorithm"
    end
    parameters = string_sub(der, oid_end + 1, alg_end)
  end

  -- signature
  local sig_start, sig_end = read_expected(der, alg_end + 1, stop, TAG_BIT_STRING, "the signature BIT STRING")
  if sig_start == nil then
    return nil, sig_end --[[@as string]]
  end
  if sig_end ~= stop then
    return nil, "pkcs10: trailing bytes after the signature"
  end
  if sig_end < sig_start or string_byte(der, sig_start) ~= 0 then
    return nil, "pkcs10: the signature must use no unused bits"
  end

  --- @type crypto.pkcs10.Request
  return {
    version = 0,
    subject = subject,
    public_key = public_key,
    spki = spki,
    signature_algorithm = algorithm,
    signature_parameters = parameters,
    signature = string_sub(der, sig_start + 1, sig_end),
    info = info,
    attributes = string_sub(der, attr_start, attr_end --[[@as integer]]),
  }
end

--- Check a request's algorithm and self-signature (RFC 2986 3: proof of possession).
---
--- Returns true for a valid signature, false for a well-formed signature that
--- does not match the key and info, and nil plus a reason when the request is
--- malformed or uses an algorithm other than `ecdsa-with-SHA256` (RFC 5758 3.2,
--- whose parameters must be absent; an explicit NULL is accepted, as OpenSSL
--- does). Never raises.
--- @param request string|crypto.pkcs10.Request DER, or the result of `parse`
--- @param opts? crypto.ecdsa.Options `opts.step` is called between the two scalar multiplications
--- @return boolean? valid
--- @return string? err
function pkcs10.verify(request, opts)
  if type(request) == "string" then
    local parsed, err = pkcs10.parse(request)
    if parsed == nil then
      return nil, err
    end
    request = parsed
  end
  if
    type(request) ~= "table"
    or type(request.info) ~= "string"
    or type(request.signature) ~= "string"
    or type(request.public_key) ~= "string"
    or type(request.signature_algorithm) ~= "string"
  then
    return nil, "pkcs10: expected DER or the result of parse"
  end
  if request.signature_algorithm ~= DOTTED_ECDSA_SHA256 then
    return nil, "pkcs10: unsupported signature algorithm " .. request.signature_algorithm
  end
  local parameters = request.signature_parameters or ""
  if parameters ~= "" and parameters ~= DER_NULL then
    return nil, "pkcs10: ecdsa-with-SHA256 must not carry parameters"
  end
  -- ecdsa.verify also takes compressed points, which this module does not.
  if #request.public_key ~= 65 or string_byte(request.public_key, 1) ~= 4 then
    return nil, "pkcs10: the public key must be an uncompressed 65-byte point"
  end
  local raw, err = ecdsa.signature_from_der(request.signature)
  if raw == nil then
    return nil, err
  end
  return ecdsa.verify(request.public_key, request.info, raw, opts)
end

return pkcs10

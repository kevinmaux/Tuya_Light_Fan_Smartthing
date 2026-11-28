-- Pure Lua (5.3+) AES-128-GCM (NIST SP 800-38D), for Tuya protocol 3.5 framing.
-- Only supports the case Tuya actually uses: 12-byte (96-bit) IV, 16-byte tag.
--
-- Performance notes (this runs on the hub for every 3.5 message):
--  * 128-bit GHASH values are held as two native 64-bit integers instead of
--    16-element byte tables.
--  * GF(2^128) multiplication uses the 4-bit table method (Shoup / as in
--    mbedTLS): 32 table steps instead of 128 bit-by-bit steps.
--  * The AES key schedule and the GHASH table only depend on the key, so they
--    are computed once per key and cached (the local key and the session key
--    are reused for every message on a connection).
local aes = require("aes")

local gcm = {}

local encrypt_words = aes.encrypt_words
local spack, sunpack, srep = string.pack, string.unpack, string.rep

-- Reduction constants for shifting a 128-bit value right by 4 bits.
local LAST4 = {
  [0]=0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
  0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0
}
for i = 0, 15 do LAST4[i] = LAST4[i] << 48 end

local R = 0xE100000000000000 -- wraps to a negative int64; only used bitwise

-- Precompute HH[i], HL[i] = H * i  (i = 4-bit value, GCM bit order).
local function build_htable(hh, hl)
  local HH, HL = { [0] = 0 }, { [0] = 0 }
  HH[8], HL[8] = hh, hl
  local vh, vl = hh, hl
  local i = 4
  while i > 0 do
    local carry = vl & 1
    vl = (vh << 63) | (vl >> 1)
    vh = vh >> 1
    if carry ~= 0 then vh = vh ~ R end
    HH[i], HL[i] = vh, vl
    i = i >> 1
  end
  i = 2
  while i <= 8 do
    vh, vl = HH[i], HL[i]
    for j = 1, i - 1 do
      HH[i + j] = vh ~ HH[j]
      HL[i + j] = vl ~ HL[j]
    end
    i = i * 2
  end
  return HH, HL
end

-- Z = X * H in GF(2^128). X given as (xh, xl) 64-bit halves.
local function gmul(xh, xl, HH, HL)
  local zh, zl = 0, 0
  local rem
  -- process the 16 bytes of X from last (byte 15) to first (byte 0)
  for half = 1, 2 do
    local w = (half == 1) and xl or xh
    for shift = 0, 56, 8 do
      local byte = (w >> shift) & 0xFF
      local lo, hi = byte & 0xF, byte >> 4
      if not (half == 1 and shift == 0) then
        rem = zl & 0xF
        zl = (zh << 60) | (zl >> 4)
        zh = (zh >> 4) ~ LAST4[rem]
        zh = zh ~ HH[lo]; zl = zl ~ HL[lo]
      else
        zh, zl = HH[lo], HL[lo]
      end
      rem = zl & 0xF
      zl = (zh << 60) | (zl >> 4)
      zh = (zh >> 4) ~ LAST4[rem]
      zh = zh ~ HH[hi]; zl = zl ~ HL[hi]
    end
  end
  return zh, zl
end

-- Per-key context cache: { rk = AES schedule, HH = ..., HL = ... }
local ctx_cache, ctx_count = {}, 0
local function get_ctx(key)
  local ctx = ctx_cache[key]
  if ctx then return ctx end
  if #key ~= 16 then error("GCM key must be 16 bytes") end
  local rk = aes.expand_key(key)
  local h0, h1, h2, h3 = encrypt_words(0, 0, 0, 0, rk)
  local HH, HL = build_htable((h0 << 32) | h1, (h2 << 32) | h3)
  ctx = { rk = rk, HH = HH, HL = HL }
  if ctx_count >= 8 then ctx_cache, ctx_count = {}, 0 end -- keep it tiny
  ctx_cache[key] = ctx
  ctx_count = ctx_count + 1
  return ctx
end

local function pad16(s)
  local rem = #s % 16
  if rem == 0 then return s end
  return s .. srep("\0", 16 - rem)
end

-- GHASH over (already zero-padded) data, continuing from (yh, yl).
local function ghash(ctx, yh, yl, data)
  local HH, HL = ctx.HH, ctx.HL
  for pos = 1, #data, 16 do
    local bh, bl = sunpack(">i8i8", data, pos)
    yh, yl = gmul(yh ~ bh, yl ~ bl, HH, HL)
  end
  return yh, yl
end

-- CTR-mode keystream starting at counter value `ctr` for prefix iv words.
local function gctr(ctx, i0, i1, i2, ctr, data)
  local n = #data
  if n == 0 then return "" end
  local rk = ctx.rk
  local out = {}
  local pos = 1
  local padded = pad16(data)
  while pos <= n do
    local k0, k1, k2, k3 = encrypt_words(i0, i1, i2, ctr, rk)
    local d0, d1, d2, d3 = sunpack(">I4I4I4I4", padded, pos)
    out[#out + 1] = spack(">I4I4I4I4", d0 ~ k0, d1 ~ k1, d2 ~ k2, d3 ~ k3)
    ctr = (ctr + 1) & 0xFFFFFFFF
    pos = pos + 16
  end
  local result = table.concat(out)
  if #result ~= n then result = result:sub(1, n) end
  return result
end

local function compute_tag(ctx, i0, i1, i2, aad, ciphertext)
  local yh, yl = ghash(ctx, 0, 0, pad16(aad))
  yh, yl = ghash(ctx, yh, yl, pad16(ciphertext))
  yh, yl = gmul(yh ~ (#aad * 8), yl ~ (#ciphertext * 8), ctx.HH, ctx.HL)
  local s = spack(">i8i8", yh, yl)
  return gctr(ctx, i0, i1, i2, 1, s) -- E(K, J0) xor S, with J0 = IV || 0^31 || 1
end

local function check_iv(iv)
  if #iv ~= 12 then error("only 96-bit IVs are supported") end
  return sunpack(">I4I4I4", iv)
end

-- Returns ciphertext, 16-byte tag
function gcm.encrypt(key, iv, plaintext, aad)
  aad = aad or ""
  local ctx = get_ctx(key)
  local i0, i1, i2 = check_iv(iv)
  local ciphertext = gctr(ctx, i0, i1, i2, 2, plaintext)
  return ciphertext, compute_tag(ctx, i0, i1, i2, aad, ciphertext)
end

-- Returns plaintext or nil, "auth failed"
function gcm.decrypt(key, iv, ciphertext, aad, tag)
  aad = aad or ""
  local ctx = get_ctx(key)
  local i0, i1, i2 = check_iv(iv)
  if compute_tag(ctx, i0, i1, i2, aad, ciphertext) ~= tag then
    return nil, "auth failed"
  end
  return gctr(ctx, i0, i1, i2, 2, ciphertext)
end

return gcm

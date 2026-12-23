// XChaCha20-Poly1305 — vendored from @noble/ciphers v2.5.0 by Paul Miller
// License: MIT — https://github.com/paulmillr/noble-ciphers
// Bundled with esbuild. Exports: xchacha20poly1305
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// _entry.mjs
var entry_exports = {};
__export(entry_exports, {
  xchacha20poly1305: () => xchacha20poly1305
});
module.exports = __toCommonJS(entry_exports);

// node_modules/@noble/ciphers/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function u32(arr) {
  return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
function overlapBytes(a, b) {
  if (!a.byteLength || !b.byteLength)
    return false;
  return a.buffer === b.buffer && // best we can do, may fail with an obscure Proxy
  a.byteOffset < b.byteOffset + b.byteLength && // a starts before b end
  b.byteOffset < a.byteOffset + a.byteLength;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function _checkExtraAAD(args, withAAD, start = 0) {
  for (let i = start; i < args.length; i++) {
    if (isBytes(args[i]))
      throw new TypeError(withAAD ? "AAD expected as a single argument" : "AAD not supported");
  }
}
function _consumeEncryption(consumed) {
  if (!consumed)
    return true;
  const error = new Error("cannot encrypt() twice with same key + nonce");
  Object.defineProperty(error, "code", { value: "ERR_CIPHER_ENCRYPT_TWICE" });
  throw error;
}
var wrapCipher = /* @__NO_SIDE_EFFECTS__ */ (params, constructor) => {
  function wrappedCipher(key, ...args) {
    abytes(key, void 0, "key");
    if (params.nonceLength !== void 0) {
      const nonce = args[0];
      abytes(nonce, params.varSizeNonce ? void 0 : params.nonceLength, "nonce");
      args[0] = copyBytes(nonce);
    }
    const tagl = params.tagLength;
    const aadStart = params.nonceLength !== void 0 ? 1 : 0;
    if (!params.withAAD)
      _checkExtraAAD(args, false, aadStart);
    if (params.withAAD && args[aadStart] !== void 0)
      abytes(args[aadStart], void 0, "AAD");
    const cipher = constructor(key, ...args);
    const checkOutput = (fnLength, output) => {
      if (output !== void 0) {
        if (fnLength !== 2)
          throw new TypeError("cipher output not supported");
        abytes(output, void 0, "output");
      }
    };
    let consumed = false;
    const wrCipher = {
      encrypt(data, output) {
        consumed = _consumeEncryption(consumed);
        abytes(data, void 0, "data");
        checkOutput(cipher.encrypt.length, output);
        return cipher.encrypt(data, output);
      },
      decrypt(data, output) {
        abytes(data, void 0, "data");
        if (tagl && data.length < tagl)
          throw new Error('"ciphertext" expected length >= tagLength=' + tagl);
        checkOutput(cipher.decrypt.length, output);
        return cipher.decrypt(data, output);
      }
    };
    return wrCipher;
  }
  Object.assign(wrappedCipher, params);
  return wrappedCipher;
};
function getOutput(expectedLength, out, onlyAligned = true) {
  anumber(expectedLength, "expectedLength");
  abool(onlyAligned, "onlyAligned");
  if (out === void 0)
    return new Uint8Array(expectedLength);
  abytes(out, expectedLength, "output");
  if (onlyAligned && !isAligned32(out))
    throw new Error("invalid output, must be aligned");
  return out;
}
function isAligned32(bytes) {
  return bytes.byteOffset % 4 === 0;
}
function copyBytes(bytes) {
  abytes(bytes);
  const res = new Uint8Array(bytes.length);
  res.set(bytes);
  return res;
}

// node_modules/@noble/ciphers/_arx.js
function rotl(a, b) {
  return a << b | a >>> 32 - b;
}
function _getPoly1305Output(length, output, key, nonce, AAD) {
  const out = getOutput(length, output, false);
  if (output && (overlapBytes(out, key) || overlapBytes(out, nonce)))
    throw new RangeError("output overlapping key or nonce is not supported");
  if (output && AAD && overlapBytes(out, AAD))
    throw new RangeError("output overlapping AAD is not supported");
  return out;
}

// node_modules/@noble/ciphers/_poly1305.js
var TWO_22 = 4194304;
var INV_22 = 1 / 4194304;
var INV_32 = 1 / 4294967296;
function polyCarryFold(st, off) {
  let c = 0;
  for (let i = 0; i < 5; i++) {
    const v = st[off + i] + c;
    c = Math.floor(v * INV_22);
    st[off + i] = v - c * TWO_22;
  }
  let h5 = st[off + 5] + c;
  c = Math.floor(h5 / 1048576);
  st[off + 5] = h5 - c * 1048576;
  let h0 = st[off] + c * 5;
  c = Math.floor(h0 * INV_22);
  st[off] = h0 - c * TWO_22;
  for (let i = 1; i < 5; i++) {
    const v = st[off + i] + c;
    c = v >>> 22;
    st[off + i] = v & 4194303;
  }
  h5 = st[off + 5] + c;
  c = h5 >>> 20;
  st[off + 5] = h5 & 1048575;
  h0 = st[off] + c * 5;
  c = h0 >>> 22;
  st[off] = h0 & 4194303;
  st[off + 1] += c;
}
function _polyInitR2(st) {
  const r0 = st[6];
  const r1 = st[7];
  const r2 = st[8];
  const r3 = st[9];
  const r4 = st[10];
  const r5 = st[11];
  const s1 = 20 * r1;
  const s2 = 20 * r2;
  const s3 = 20 * r3;
  const s4 = 20 * r4;
  const s5 = 20 * r5;
  st[12] = r0 * r0 + r1 * s5 + r2 * s4 + r3 * s3 + r4 * s2 + r5 * s1;
  st[13] = r0 * r1 + r1 * r0 + r2 * s5 + r3 * s4 + r4 * s3 + r5 * s2;
  st[14] = r0 * r2 + r1 * r1 + r2 * r0 + r3 * s5 + r4 * s4 + r5 * s3;
  st[15] = r0 * r3 + r1 * r2 + r2 * r1 + r3 * r0 + r4 * s5 + r5 * s4;
  st[16] = r0 * r4 + r1 * r3 + r2 * r2 + r3 * r1 + r4 * r0 + r5 * s5;
  st[17] = r0 * r5 + r1 * r4 + r2 * r3 + r3 * r2 + r4 * r1 + r5 * r0;
  polyCarryFold(st, 12);
}
function _polyBlocks2Way(st, m32, n32) {
  let h0 = st[0];
  let h1 = st[1];
  let h2 = st[2];
  let h3 = st[3];
  let h4 = st[4];
  let h5 = st[5];
  const r0 = st[6];
  const r1 = st[7];
  const r2 = st[8];
  const r3 = st[9];
  const r4 = st[10];
  const r5 = st[11];
  const q0 = st[12];
  const q1 = st[13];
  const q2 = st[14];
  const q3 = st[15];
  const q4 = st[16];
  const q5 = st[17];
  const s1 = 20 * r1;
  const s2 = 20 * r2;
  const s3 = 20 * r3;
  const s4 = 20 * r4;
  const s5 = 20 * r5;
  const p1 = 20 * q1;
  const p2 = 20 * q2;
  const p3 = 20 * q3;
  const p4 = 20 * q4;
  const p5 = 20 * q5;
  for (let i = 0; i < n32; i += 8) {
    const a0 = m32[i];
    const a1 = m32[i + 1];
    const a2 = m32[i + 2];
    const a3 = m32[i + 3];
    const b0 = m32[i + 4];
    const b1 = m32[i + 5];
    const b2 = m32[i + 6];
    const b3 = m32[i + 7];
    h0 += a0 & 4194303;
    h1 += (a0 >>> 22 | a1 << 10) & 4194303;
    h2 += (a1 >>> 12 | a2 << 20) & 4194303;
    h3 += a2 >>> 2 & 4194303;
    h4 += (a2 >>> 24 | a3 << 8) & 4194303;
    h5 += a3 >>> 14 | 262144;
    const m0 = b0 & 4194303;
    const m1 = (b0 >>> 22 | b1 << 10) & 4194303;
    const m2 = (b1 >>> 12 | b2 << 20) & 4194303;
    const m3 = b2 >>> 2 & 4194303;
    const m4 = (b2 >>> 24 | b3 << 8) & 4194303;
    const m5 = b3 >>> 14 | 262144;
    const d0 = h0 * q0 + h1 * p5 + h2 * p4 + h3 * p3 + h4 * p2 + h5 * p1 + m0 * r0 + m1 * s5 + m2 * s4 + m3 * s3 + m4 * s2 + m5 * s1;
    const d1 = h0 * q1 + h1 * q0 + h2 * p5 + h3 * p4 + h4 * p3 + h5 * p2 + m0 * r1 + m1 * r0 + m2 * s5 + m3 * s4 + m4 * s3 + m5 * s2;
    const d2 = h0 * q2 + h1 * q1 + h2 * q0 + h3 * p5 + h4 * p4 + h5 * p3 + m0 * r2 + m1 * r1 + m2 * r0 + m3 * s5 + m4 * s4 + m5 * s3;
    const d3 = h0 * q3 + h1 * q2 + h2 * q1 + h3 * q0 + h4 * p5 + h5 * p4 + m0 * r3 + m1 * r2 + m2 * r1 + m3 * r0 + m4 * s5 + m5 * s4;
    const d4 = h0 * q4 + h1 * q3 + h2 * q2 + h3 * q1 + h4 * q0 + h5 * p5 + m0 * r4 + m1 * r3 + m2 * r2 + m3 * r1 + m4 * r0 + m5 * s5;
    const d5 = h0 * q5 + h1 * q4 + h2 * q3 + h3 * q2 + h4 * q1 + h5 * q0 + m0 * r5 + m1 * r4 + m2 * r3 + m3 * r2 + m4 * r1 + m5 * r0;
    const c0 = d0 * INV_22 | 0;
    const c1 = d1 * INV_22 | 0;
    const c2 = d2 * INV_22 | 0;
    const c3 = d3 * INV_22 | 0;
    const c4 = d4 * INV_22 | 0;
    const c5 = d5 * INV_22 | 0;
    const t0 = (d0 & 4194303) + c5 * 20;
    const t1 = (d1 & 4194303) + c0;
    const t2 = (d2 & 4194303) + c1;
    const t3 = (d3 & 4194303) + c2;
    const t4 = (d4 & 4194303) + c3;
    const t5 = (d5 & 4194303) + c4;
    h0 = (t0 & 4194303) + (t5 >>> 22) * 20;
    h1 = (t1 & 4194303) + (t0 >>> 22);
    h2 = (t2 & 4194303) + (t1 >>> 22);
    h3 = (t3 & 4194303) + (t2 >>> 22);
    h4 = (t4 & 4194303) + (t3 >>> 22);
    h5 = (t5 & 4194303) + (t4 >>> 22);
  }
  st[0] = h0;
  st[1] = h1;
  st[2] = h2;
  st[3] = h3;
  st[4] = h4;
  st[5] = h5;
}
function _polyStep1(st, w0, w1, w2, w3, hibit = 262144) {
  const r0 = st[6];
  const r1 = st[7];
  const r2 = st[8];
  const r3 = st[9];
  const r4 = st[10];
  const r5 = st[11];
  const s1 = 20 * r1;
  const s2 = 20 * r2;
  const s3 = 20 * r3;
  const s4 = 20 * r4;
  const s5 = 20 * r5;
  const h0 = st[0] + (w0 & 4194303);
  const h1 = st[1] + ((w0 >>> 22 | w1 << 10) & 4194303);
  const h2 = st[2] + ((w1 >>> 12 | w2 << 20) & 4194303);
  const h3 = st[3] + (w2 >>> 2 & 4194303);
  const h4 = st[4] + ((w2 >>> 24 | w3 << 8) & 4194303);
  const h5 = st[5] + (w3 >>> 14 | hibit);
  const d0 = h0 * r0 + h1 * s5 + h2 * s4 + h3 * s3 + h4 * s2 + h5 * s1;
  const d1 = h0 * r1 + h1 * r0 + h2 * s5 + h3 * s4 + h4 * s3 + h5 * s2;
  const d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s5 + h4 * s4 + h5 * s3;
  const d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s5 + h5 * s4;
  const d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + h5 * s5;
  const d5 = h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1 + h5 * r0;
  const c0 = d0 * INV_22 | 0;
  const c1 = d1 * INV_22 | 0;
  const c2 = d2 * INV_22 | 0;
  const c3 = d3 * INV_22 | 0;
  const c4 = d4 * INV_22 | 0;
  const c5 = d5 * INV_22 | 0;
  const t0 = (d0 & 4194303) + c5 * 20;
  const t1 = (d1 & 4194303) + c0;
  const t2 = (d2 & 4194303) + c1;
  const t3 = (d3 & 4194303) + c2;
  const t4 = (d4 & 4194303) + c3;
  const t5 = (d5 & 4194303) + c4;
  st[0] = (t0 & 4194303) + (t5 >>> 22) * 20;
  st[1] = (t1 & 4194303) + (t0 >>> 22);
  st[2] = (t2 & 4194303) + (t1 >>> 22);
  st[3] = (t3 & 4194303) + (t2 >>> 22);
  st[4] = (t4 & 4194303) + (t3 >>> 22);
  st[5] = (t5 & 4194303) + (t4 >>> 22);
}
function _polyInitKey(st, k0, k1, k2, k3, wantR2) {
  k0 &= 268435455;
  k1 &= 268435452;
  k2 &= 268435452;
  k3 &= 268435452;
  st.fill(0, 0, 6);
  st[6] = k0 & 4194303;
  st[7] = (k0 >>> 22 | k1 << 10) & 4194303;
  st[8] = (k1 >>> 12 | k2 << 20) & 4194303;
  st[9] = k2 >>> 2 & 4194303;
  st[10] = (k2 >>> 24 | k3 << 8) & 4194303;
  st[11] = k3 >>> 14;
  if (wantR2)
    _polyInitR2(st);
}
function _polyFinalize(st, pad, out, off) {
  polyCarryFold(st, 0);
  let h0 = st[0];
  let h1 = st[1];
  let h2 = st[2];
  let h3 = st[3];
  let h4 = st[4];
  let h5 = st[5];
  let g0 = h0 + 5;
  let c = g0 >>> 22;
  g0 &= 4194303;
  let g1 = h1 + c;
  c = g1 >>> 22;
  g1 &= 4194303;
  let g2 = h2 + c;
  c = g2 >>> 22;
  g2 &= 4194303;
  let g3 = h3 + c;
  c = g3 >>> 22;
  g3 &= 4194303;
  let g4 = h4 + c;
  c = g4 >>> 22;
  g4 &= 4194303;
  let g5 = h5 + c;
  c = g5 >>> 20;
  g5 &= 1048575;
  const mask = -c;
  const nmask = ~mask;
  h0 = h0 & nmask | g0 & mask;
  h1 = h1 & nmask | g1 & mask;
  h2 = h2 & nmask | g2 & mask;
  h3 = h3 & nmask | g3 & mask;
  h4 = h4 & nmask | g4 & mask;
  h5 = h5 & nmask | g5 & mask;
  let f = 0;
  for (let i = 0; i < 4; i++) {
    const oi = i === 0 ? (h0 | h1 << 22) >>> 0 : i === 1 ? (h1 >>> 10 | h2 << 12) >>> 0 : i === 2 ? (h2 >>> 20 | h3 << 2 | h4 << 24) >>> 0 : (h4 >>> 8 | h5 << 14) >>> 0;
    f = oi + pad[i] + Math.floor(f * INV_32);
    const w = f | 0;
    out[off + i * 4] = w;
    out[off + i * 4 + 1] = w >>> 8;
    out[off + i * 4 + 2] = w >>> 16;
    out[off + i * 4 + 3] = w >>> 24;
  }
}

// node_modules/@noble/ciphers/chacha.js
function chachaCore(s, k, n, out, cnt, rounds = 20) {
  let y00 = s[0], y01 = s[1], y02 = s[2], y03 = s[3], y04 = k[0], y05 = k[1], y06 = k[2], y07 = k[3], y08 = k[4], y09 = k[5], y10 = k[6], y11 = k[7], y12 = cnt, y13 = n[0], y14 = n[1], y15 = n[2];
  let x00 = y00, x01 = y01, x02 = y02, x03 = y03, x04 = y04, x05 = y05, x06 = y06, x07 = y07, x08 = y08, x09 = y09, x10 = y10, x11 = y11, x12 = y12, x13 = y13, x14 = y14, x15 = y15;
  for (let r = 0; r < rounds; r += 2) {
    x00 = x00 + x04 | 0;
    x12 = rotl(x12 ^ x00, 16);
    x08 = x08 + x12 | 0;
    x04 = rotl(x04 ^ x08, 12);
    x00 = x00 + x04 | 0;
    x12 = rotl(x12 ^ x00, 8);
    x08 = x08 + x12 | 0;
    x04 = rotl(x04 ^ x08, 7);
    x01 = x01 + x05 | 0;
    x13 = rotl(x13 ^ x01, 16);
    x09 = x09 + x13 | 0;
    x05 = rotl(x05 ^ x09, 12);
    x01 = x01 + x05 | 0;
    x13 = rotl(x13 ^ x01, 8);
    x09 = x09 + x13 | 0;
    x05 = rotl(x05 ^ x09, 7);
    x02 = x02 + x06 | 0;
    x14 = rotl(x14 ^ x02, 16);
    x10 = x10 + x14 | 0;
    x06 = rotl(x06 ^ x10, 12);
    x02 = x02 + x06 | 0;
    x14 = rotl(x14 ^ x02, 8);
    x10 = x10 + x14 | 0;
    x06 = rotl(x06 ^ x10, 7);
    x03 = x03 + x07 | 0;
    x15 = rotl(x15 ^ x03, 16);
    x11 = x11 + x15 | 0;
    x07 = rotl(x07 ^ x11, 12);
    x03 = x03 + x07 | 0;
    x15 = rotl(x15 ^ x03, 8);
    x11 = x11 + x15 | 0;
    x07 = rotl(x07 ^ x11, 7);
    x00 = x00 + x05 | 0;
    x15 = rotl(x15 ^ x00, 16);
    x10 = x10 + x15 | 0;
    x05 = rotl(x05 ^ x10, 12);
    x00 = x00 + x05 | 0;
    x15 = rotl(x15 ^ x00, 8);
    x10 = x10 + x15 | 0;
    x05 = rotl(x05 ^ x10, 7);
    x01 = x01 + x06 | 0;
    x12 = rotl(x12 ^ x01, 16);
    x11 = x11 + x12 | 0;
    x06 = rotl(x06 ^ x11, 12);
    x01 = x01 + x06 | 0;
    x12 = rotl(x12 ^ x01, 8);
    x11 = x11 + x12 | 0;
    x06 = rotl(x06 ^ x11, 7);
    x02 = x02 + x07 | 0;
    x13 = rotl(x13 ^ x02, 16);
    x08 = x08 + x13 | 0;
    x07 = rotl(x07 ^ x08, 12);
    x02 = x02 + x07 | 0;
    x13 = rotl(x13 ^ x02, 8);
    x08 = x08 + x13 | 0;
    x07 = rotl(x07 ^ x08, 7);
    x03 = x03 + x04 | 0;
    x14 = rotl(x14 ^ x03, 16);
    x09 = x09 + x14 | 0;
    x04 = rotl(x04 ^ x09, 12);
    x03 = x03 + x04 | 0;
    x14 = rotl(x14 ^ x03, 8);
    x09 = x09 + x14 | 0;
    x04 = rotl(x04 ^ x09, 7);
  }
  let oi = 0;
  out[oi++] = y00 + x00 | 0;
  out[oi++] = y01 + x01 | 0;
  out[oi++] = y02 + x02 | 0;
  out[oi++] = y03 + x03 | 0;
  out[oi++] = y04 + x04 | 0;
  out[oi++] = y05 + x05 | 0;
  out[oi++] = y06 + x06 | 0;
  out[oi++] = y07 + x07 | 0;
  out[oi++] = y08 + x08 | 0;
  out[oi++] = y09 + x09 | 0;
  out[oi++] = y10 + x10 | 0;
  out[oi++] = y11 + x11 | 0;
  out[oi++] = y12 + x12 | 0;
  out[oi++] = y13 + x13 | 0;
  out[oi++] = y14 + x14 | 0;
  out[oi++] = y15 + x15 | 0;
}
var SIGMA32 = /* @__PURE__ */ Uint32Array.of(1634760805, 857760878, 2036477234, 1797285236);
var AEAD_K = /* @__PURE__ */ new Uint32Array(8);
var AEAD_N = /* @__PURE__ */ new Uint32Array(3);
var AEAD_I = /* @__PURE__ */ new Uint32Array(4);
var AEAD_I1 = /* @__PURE__ */ (() => AEAD_I.subarray(1))();
var BLK_U8 = /* @__PURE__ */ new Uint8Array(64);
var BLK_U32 = /* @__PURE__ */ (() => new Uint32Array(BLK_U8.buffer))();
var CHUNK_U8 = /* @__PURE__ */ new Uint8Array(4096);
var CHUNK_I32 = /* @__PURE__ */ (() => new Int32Array(CHUNK_U8.buffer))();
var POLY_ST = /* @__PURE__ */ new Float64Array(18);
var POLY_PAD = /* @__PURE__ */ new Uint32Array(4);
var TAG_BUF = /* @__PURE__ */ new Uint8Array(16);
function i32le(b, i) {
  return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24;
}
var MAX_AEAD_LENGTH = 4294967294 * 64;
function checkAeadLength(len) {
  if (len > MAX_AEAD_LENGTH)
    throw new Error("arx: counter overflow");
}
function loadAeadKeyNonce(key, nonce, isX) {
  if (key.length !== 32)
    abytes(key, 32, "arx key");
  for (let i = 0; i < 8; i++)
    AEAD_K[i] = i32le(key, i * 4);
  if (isX) {
    if (nonce.length !== 24)
      throw new Error("arx: extended nonce must be 24 bytes");
    for (let i = 0; i < 4; i++)
      AEAD_I[i] = i32le(nonce, i * 4);
    chachaCore(SIGMA32, AEAD_K, AEAD_I1, BLK_U32, AEAD_I[0]);
    AEAD_K[0] = BLK_U32[0] - SIGMA32[0] | 0;
    AEAD_K[1] = BLK_U32[1] - SIGMA32[1] | 0;
    AEAD_K[2] = BLK_U32[2] - SIGMA32[2] | 0;
    AEAD_K[3] = BLK_U32[3] - SIGMA32[3] | 0;
    AEAD_K[4] = BLK_U32[12] - AEAD_I[0] | 0;
    AEAD_K[5] = BLK_U32[13] - AEAD_I[1] | 0;
    AEAD_K[6] = BLK_U32[14] - AEAD_I[2] | 0;
    AEAD_K[7] = BLK_U32[15] - AEAD_I[3] | 0;
    AEAD_N[0] = 0;
    AEAD_N[1] = i32le(nonce, 16);
    AEAD_N[2] = i32le(nonce, 20);
  } else {
    if (nonce.length !== 12)
      throw new Error("arx: nonce must be 12 or 16 bytes");
    AEAD_N[0] = i32le(nonce, 0);
    AEAD_N[1] = i32le(nonce, 4);
    AEAD_N[2] = i32le(nonce, 8);
  }
}
function xorAeadPayload(src, dst) {
  const len = src.length;
  const fullBytes = len - len % 64;
  let cnt = 1;
  if (fullBytes > 0) {
    if (isLE && ((src.byteOffset | dst.byteOffset) & 3) === 0) {
      const d32 = u32(src);
      const o32 = u32(dst);
      const fullWords = fullBytes / 4;
      for (let p = 0; p < fullWords; p += 16, cnt++) {
        chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
        for (let j = 0; j < 16; j++)
          o32[p + j] = d32[p + j] ^ BLK_U32[j];
      }
    } else {
      for (let pos = 0; pos < fullBytes; pos += 64, cnt++) {
        chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
        if (!isLE)
          swap32IfBE(BLK_U32);
        for (let j = 0; j < 64; j++)
          dst[pos + j] = src[pos + j] ^ BLK_U8[j];
      }
    }
  }
  const rem = len - fullBytes;
  if (rem > 0) {
    chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
    if (!isLE)
      swap32IfBE(BLK_U32);
    for (let j = 0; j < rem; j++)
      dst[fullBytes + j] = src[fullBytes + j] ^ BLK_U8[j];
  }
}
function absorbPadded(buf) {
  const len = buf.length;
  let pos = 0;
  if (len >= 128 && isLE) {
    const full32 = len - len % 32;
    if ((buf.byteOffset & 3) === 0) {
      _polyBlocks2Way(POLY_ST, new Int32Array(buf.buffer, buf.byteOffset, full32 / 4), full32 / 4);
      pos = full32;
    } else {
      for (; pos < full32; ) {
        const take = Math.min(4096, full32 - pos);
        CHUNK_U8.set(buf.subarray(pos, pos + take));
        _polyBlocks2Way(POLY_ST, CHUNK_I32, take >>> 2);
        pos += take;
      }
      CHUNK_I32.fill(0);
    }
  }
  const full16 = len - len % 16;
  for (; pos < full16; pos += 16) {
    _polyStep1(POLY_ST, i32le(buf, pos), i32le(buf, pos + 4), i32le(buf, pos + 8), i32le(buf, pos + 12));
  }
  const rem = len - full16;
  if (rem > 0) {
    BLK_U32.fill(0, 0, 4);
    for (let j = 0; j < rem; j++)
      BLK_U8[j] = buf[full16 + j];
    _polyStep1(POLY_ST, i32le(BLK_U8, 0), i32le(BLK_U8, 4), i32le(BLK_U8, 8), i32le(BLK_U8, 12));
  }
}
function computeTag(ct, aad, tagOut, off, authKey) {
  const aadLen = aad ? aad.length : 0;
  const wantR2 = isLE && (ct.length >= 128 || aadLen >= 128);
  if (authKey) {
    for (let i = 0; i < 4; i++)
      POLY_PAD[i] = i32le(authKey, 16 + i * 4) >>> 0;
    _polyInitKey(POLY_ST, i32le(authKey, 0), i32le(authKey, 4), i32le(authKey, 8), i32le(authKey, 12), wantR2);
  } else {
    chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, 0);
    POLY_PAD[0] = BLK_U32[4];
    POLY_PAD[1] = BLK_U32[5];
    POLY_PAD[2] = BLK_U32[6];
    POLY_PAD[3] = BLK_U32[7];
    _polyInitKey(POLY_ST, BLK_U32[0] | 0, BLK_U32[1] | 0, BLK_U32[2] | 0, BLK_U32[3] | 0, wantR2);
  }
  if (aadLen > 0)
    absorbPadded(aad);
  if (ct.length > 0)
    absorbPadded(ct);
  _polyStep1(POLY_ST, aadLen | 0, Math.floor(aadLen / 4294967296) | 0, ct.length | 0, Math.floor(ct.length / 4294967296) | 0);
  _polyFinalize(POLY_ST, POLY_PAD, tagOut, off);
}
function wipeAead(clearTag) {
  AEAD_K.fill(0);
  AEAD_N.fill(0);
  AEAD_I.fill(0);
  BLK_U32.fill(0);
  POLY_ST.fill(0);
  POLY_PAD.fill(0);
  if (clearTag)
    TAG_BUF.fill(0);
}
function pinAAD(AAD) {
  return AAD === void 0 ? void 0 : abytes(AAD, void 0, "AAD").subarray(0, AAD.length);
}
function makeAead(isX) {
  return (key, nonce, AAD, ...extra) => {
    _checkExtraAAD(extra, true);
    return {
      encrypt(plaintext, output) {
        const aad = pinAAD(AAD);
        const plength = plaintext.length;
        checkAeadLength(plength);
        const out = _getPoly1305Output(plength + 16, output, key, nonce, aad);
        const oPlain = out.subarray(0, plength);
        try {
          loadAeadKeyNonce(key, nonce, isX);
          let src = plaintext;
          if (output && overlapBytes(plaintext, oPlain) && plaintext.byteOffset < oPlain.byteOffset) {
            oPlain.set(plaintext);
            src = oPlain;
          }
          xorAeadPayload(src, oPlain);
          computeTag(oPlain, aad, out, plength);
          return out;
        } finally {
          wipeAead(false);
        }
      },
      decrypt(ciphertext, output) {
        const aad = pinAAD(AAD);
        const plength = ciphertext.length - 16;
        checkAeadLength(plength);
        const out = _getPoly1305Output(plength, output, key, nonce);
        const data = ciphertext.subarray(0, plength);
        const passedTag = ciphertext.subarray(plength);
        try {
          loadAeadKeyNonce(key, nonce, isX);
          computeTag(data, aad, TAG_BUF, 0);
          if (!equalBytes(passedTag, TAG_BUF))
            throw new Error("invalid tag");
          let src = data;
          if (output && overlapBytes(data, out) && data.byteOffset < out.byteOffset) {
            out.set(data);
            src = out;
          }
          xorAeadPayload(src, out);
          return out;
        } finally {
          wipeAead(true);
        }
      }
    };
  };
}
var xchacha20poly1305 = /* @__PURE__ */ wrapCipher(
  { blockSize: 64, nonceLength: 24, tagLength: 16, withAAD: true },
  /* @__PURE__ */ makeAead(true)
);
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  xchacha20poly1305
});
/*! Bundled license information:

@noble/ciphers/utils.js:
  (*! noble-ciphers - MIT License (c) 2023 Paul Miller (paulmillr.com) *)
*/

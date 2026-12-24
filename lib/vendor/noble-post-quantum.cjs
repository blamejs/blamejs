// @noble/post-quantum v0.8.1 — vendored from Paul Miller
// License: MIT — https://github.com/paulmillr/noble-post-quantum
// Bundled with esbuild. Exports: ml_kem512 / ml_kem768 / ml_kem1024 (FIPS 203 KEM),
//   ml_dsa44 / ml_dsa65 / ml_dsa87 (FIPS 204 lattice signatures),
//   slh_dsa_sha2_*f / slh_dsa_shake_*f (FIPS 205 hash signatures).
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
  ml_dsa44: () => ml_dsa44,
  ml_dsa65: () => ml_dsa65,
  ml_dsa87: () => ml_dsa87,
  ml_kem1024: () => ml_kem1024,
  ml_kem512: () => ml_kem512,
  ml_kem768: () => ml_kem768,
  slh_dsa_sha2_128f: () => slh_dsa_sha2_128f,
  slh_dsa_sha2_192f: () => slh_dsa_sha2_192f,
  slh_dsa_sha2_256f: () => slh_dsa_sha2_256f,
  slh_dsa_shake_128f: () => slh_dsa_shake_128f,
  slh_dsa_shake_192f: () => slh_dsa_shake_192f,
  slh_dsa_shake_256f: () => slh_dsa_shake_256f
});
module.exports = __toCommonJS(entry_exports);

// node_modules/@noble/hashes/_u64.js
var fromNumH = (n) => n / 2 ** 32 | 0;
var fromNumL = (n) => n >>> 0;
function setU64FromNum(view, byteOffset, n, isLE2) {
  const h = fromNumH(n);
  const l = fromNumL(n);
  view.setUint32(byteOffset, isLE2 ? l : h, isLE2);
  view.setUint32(byteOffset + 4, isLE2 ? h : l, isLE2);
}

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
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
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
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
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts) => {
    const h = hashCons(opts);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/_md.js
var HashMD = class {
  blockLen;
  outputLen;
  canXOF = false;
  padOffset;
  isLE;
  // For partial updates less than block size
  buffer;
  view;
  finished = false;
  length = 0;
  pos = 0;
  destroyed = false;
  constructor(blockLen, outputLen, padOffset, isLE2) {
    anumber(blockLen, "blockLen");
    anumber(outputLen, "outputLen");
    anumber(padOffset, "padOffset");
    abool(isLE2, "isLE");
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE2;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    let processed = false;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
          buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
          this.process(view, 0);
          buffer.fill(0);
          pos += blockLen;
          processed = true;
          continue;
        }
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        processed = true;
        continue;
      }
      buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
        processed = true;
      }
    }
    this.length += data.length;
    if (processed)
      this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE: isLE2 } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    buffer.fill(0, pos);
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      buffer.fill(0);
    }
    setU64FromNum(view, blockLen - 8, this.length * 8, isLE2);
    this.process(view, 0);
    this.roundClean();
    const len = this.outputLen;
    const outLen = len / 4;
    const state = this.get();
    if (len % 4 || outLen > state.length)
      throw new Error("invalid outputLen");
    for (let i = 0, p = 0; i < outLen; i++, p += 4) {
      const w = state[i];
      if (isLE2) {
        out[p] = w;
        out[p + 1] = w >>> 8;
        out[p + 2] = w >>> 16;
        out[p + 3] = w >>> 24;
      } else {
        out[p] = w >>> 24;
        out[p + 1] = w >>> 16;
        out[p + 2] = w >>> 8;
        out[p + 3] = w;
      }
    }
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneIntoMeta(to) {
    const { buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (pos)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
function _primeRoots(out, fn, check) {
  let h = 0;
  for (let p = 2, i = 0; i < out.length; p++) {
    let d = 2;
    while (p % d)
      d++;
    if (d === p) {
      const w = fn(p) % 1 * 2 ** 32 | 0;
      out[i++] = w;
      h = (h << 5) - h + w | 0;
    }
  }
  if (h !== check)
    throw new Error("invalid SHA2 constants");
  return out;
}
var SHA256_IV = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Uint32Array(8),
  Math.sqrt,
  -1516613119
);
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var rotl = (x, s) => x << s | x >>> 32 - s;
function _keccakP1600BI(s, t, rounds = 24) {
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  _keccakP1600BI(s, SHA3_SCRATCH, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    _keccakP1600BI(s, SHA3_SCRATCH, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/_hashes.js
var KECCAK_LC_MASK = 4342146;
function unshuffle322(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle322(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function initLCState(s) {
  s.fill(0);
  s[2] = -1;
  s[3] = -1;
  s[14] = -1;
  s[15] = -1;
  s[16] = -1;
  s[17] = -1;
  s[28] = -1;
  s[29] = -1;
  s[34] = -1;
  s[35] = -1;
  s[44] = -1;
  s[45] = -1;
}
function xorBytesBI(s, dstWord, src, srcOff, lanes) {
  for (let i = 0; i < lanes; i++, dstWord += 2, srcOff += 8) {
    const lo = unshuffle322(src[srcOff] | src[srcOff + 1] << 8 | src[srcOff + 2] << 16 | src[srcOff + 3] << 24);
    const hi = unshuffle322(src[srcOff + 4] | src[srcOff + 5] << 8 | src[srcOff + 6] << 16 | src[srcOff + 7] << 24);
    s[dstWord] ^= lo & 65535 | hi << 16;
    s[dstWord + 1] ^= lo >>> 16 | hi & 4294901760;
  }
}
function writeBILane(dst, dstOff, ev, od) {
  const lo = shuffle322(ev & 65535 | od << 16);
  const hi = shuffle322(ev >>> 16 | od & 4294901760);
  dst[dstOff] = lo;
  dst[dstOff + 1] = lo >>> 8;
  dst[dstOff + 2] = lo >>> 16;
  dst[dstOff + 3] = lo >>> 24;
  dst[dstOff + 4] = hi;
  dst[dstOff + 5] = hi >>> 8;
  dst[dstOff + 6] = hi >>> 16;
  dst[dstOff + 7] = hi >>> 24;
}
function writeBIState(dst, dstOff, s, nLanes) {
  writeBILane(dst, dstOff, s[0], s[1]);
  writeBILane(dst, dstOff + 8, ~s[2], ~s[3]);
  if (nLanes >= 3)
    writeBILane(dst, dstOff + 16, s[4], s[5]);
  if (nLanes === 4)
    writeBILane(dst, dstOff + 24, s[6], s[7]);
}
function unpackBILanes(dst, dstOff, s, lanes) {
  for (let lane = 0; lane < lanes; lane++) {
    const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
    writeBILane(dst, dstOff + (lane << 3), s[lane << 1] ^ m, s[(lane << 1) + 1] ^ m);
  }
}
function keccakAbsorbBI(s, t, buf, rate, ds, in1, in2 = null, in3 = null) {
  const rateLanes = rate >>> 3;
  initLCState(s);
  let pos = 0;
  const absorb = (src) => {
    let off = 0;
    const len = src.length;
    if (pos > 0) {
      const need = rate - pos;
      if (len < need) {
        buf.set(src, pos);
        pos += len;
        return;
      }
      buf.set(src.subarray(0, need), pos);
      xorBytesBI(s, 0, buf, 0, rateLanes);
      _keccakP1600BI(s, t);
      off = need;
      pos = 0;
    }
    while (off + rate <= len) {
      xorBytesBI(s, 0, src, off, rateLanes);
      _keccakP1600BI(s, t);
      off += rate;
    }
    if (off < len) {
      buf.set(src.subarray(off), 0);
      pos = len - off;
    }
  };
  absorb(in1);
  if (in2 !== null)
    absorb(in2);
  if (in3 !== null)
    absorb(in3);
  const tailLanes = pos + 8 >>> 3;
  buf.fill(0, pos, tailLanes << 3);
  buf[pos] = pos === rate - 1 ? ds | 128 : ds;
  xorBytesBI(s, 0, buf, 0, tailLanes);
  if (pos < rate - 1)
    s[(rateLanes << 1) - 1] ^= 2147483648 | 0;
  _keccakP1600BI(s, t);
}
function keccakSqueezeBytesBI(s, t, rateLanes, out) {
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      _keccakP1600BI(s, t);
    for (let lane = 0; lane < rateLanes && pos < len; lane++) {
      const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const ev = s[lane << 1] ^ m;
      const od = s[(lane << 1) + 1] ^ m;
      if (len - pos >= 8) {
        writeBILane(out, pos, ev, od);
        pos += 8;
      } else {
        const lo = shuffle322(ev & 65535 | od << 16);
        const hi = shuffle322(ev >>> 16 | od & 4294901760);
        for (let b = 0; pos < len; b++, pos++) {
          out[pos] = b < 4 ? lo >>> (b << 3) : hi >>> (b - 4 << 3);
        }
      }
    }
  }
}
var SHA256_K = /* @__PURE__ */ _primeRoots(/* @__PURE__ */ new Int32Array(64), Math.cbrt, -366505483);
function sha256Compress(S, W) {
  let A = S[0], B = S[1], C = S[2], D2 = S[3], E = S[4], F3 = S[5], G = S[6], H = S[7];
  let m0 = W[0], m1 = W[1], m2 = W[2], m3 = W[3], m4 = W[4], m5 = W[5], m6 = W[6], m7 = W[7];
  let m8 = W[8], m9 = W[9], m10 = W[10], m11 = W[11], m12 = W[12], m13 = W[13], m14 = W[14], m15 = W[15];
  const K = SHA256_K;
  let t, u;
  for (let r = 0; r < 64; r += 16) {
    if (r > 0) {
      m0 = (m0 + ((m1 >>> 7 | m1 << 25) ^ (m1 >>> 18 | m1 << 14) ^ m1 >>> 3) | 0) + (m9 + ((m14 >>> 17 | m14 << 15) ^ (m14 >>> 19 | m14 << 13) ^ m14 >>> 10) | 0) | 0;
      m1 = (m1 + ((m2 >>> 7 | m2 << 25) ^ (m2 >>> 18 | m2 << 14) ^ m2 >>> 3) | 0) + (m10 + ((m15 >>> 17 | m15 << 15) ^ (m15 >>> 19 | m15 << 13) ^ m15 >>> 10) | 0) | 0;
      m2 = (m2 + ((m3 >>> 7 | m3 << 25) ^ (m3 >>> 18 | m3 << 14) ^ m3 >>> 3) | 0) + (m11 + ((m0 >>> 17 | m0 << 15) ^ (m0 >>> 19 | m0 << 13) ^ m0 >>> 10) | 0) | 0;
      m3 = (m3 + ((m4 >>> 7 | m4 << 25) ^ (m4 >>> 18 | m4 << 14) ^ m4 >>> 3) | 0) + (m12 + ((m1 >>> 17 | m1 << 15) ^ (m1 >>> 19 | m1 << 13) ^ m1 >>> 10) | 0) | 0;
      m4 = (m4 + ((m5 >>> 7 | m5 << 25) ^ (m5 >>> 18 | m5 << 14) ^ m5 >>> 3) | 0) + (m13 + ((m2 >>> 17 | m2 << 15) ^ (m2 >>> 19 | m2 << 13) ^ m2 >>> 10) | 0) | 0;
      m5 = (m5 + ((m6 >>> 7 | m6 << 25) ^ (m6 >>> 18 | m6 << 14) ^ m6 >>> 3) | 0) + (m14 + ((m3 >>> 17 | m3 << 15) ^ (m3 >>> 19 | m3 << 13) ^ m3 >>> 10) | 0) | 0;
      m6 = (m6 + ((m7 >>> 7 | m7 << 25) ^ (m7 >>> 18 | m7 << 14) ^ m7 >>> 3) | 0) + (m15 + ((m4 >>> 17 | m4 << 15) ^ (m4 >>> 19 | m4 << 13) ^ m4 >>> 10) | 0) | 0;
      m7 = (m7 + ((m8 >>> 7 | m8 << 25) ^ (m8 >>> 18 | m8 << 14) ^ m8 >>> 3) | 0) + (m0 + ((m5 >>> 17 | m5 << 15) ^ (m5 >>> 19 | m5 << 13) ^ m5 >>> 10) | 0) | 0;
      m8 = (m8 + ((m9 >>> 7 | m9 << 25) ^ (m9 >>> 18 | m9 << 14) ^ m9 >>> 3) | 0) + (m1 + ((m6 >>> 17 | m6 << 15) ^ (m6 >>> 19 | m6 << 13) ^ m6 >>> 10) | 0) | 0;
      m9 = (m9 + ((m10 >>> 7 | m10 << 25) ^ (m10 >>> 18 | m10 << 14) ^ m10 >>> 3) | 0) + (m2 + ((m7 >>> 17 | m7 << 15) ^ (m7 >>> 19 | m7 << 13) ^ m7 >>> 10) | 0) | 0;
      m10 = (m10 + ((m11 >>> 7 | m11 << 25) ^ (m11 >>> 18 | m11 << 14) ^ m11 >>> 3) | 0) + (m3 + ((m8 >>> 17 | m8 << 15) ^ (m8 >>> 19 | m8 << 13) ^ m8 >>> 10) | 0) | 0;
      m11 = (m11 + ((m12 >>> 7 | m12 << 25) ^ (m12 >>> 18 | m12 << 14) ^ m12 >>> 3) | 0) + (m4 + ((m9 >>> 17 | m9 << 15) ^ (m9 >>> 19 | m9 << 13) ^ m9 >>> 10) | 0) | 0;
      m12 = (m12 + ((m13 >>> 7 | m13 << 25) ^ (m13 >>> 18 | m13 << 14) ^ m13 >>> 3) | 0) + (m5 + ((m10 >>> 17 | m10 << 15) ^ (m10 >>> 19 | m10 << 13) ^ m10 >>> 10) | 0) | 0;
      m13 = (m13 + ((m14 >>> 7 | m14 << 25) ^ (m14 >>> 18 | m14 << 14) ^ m14 >>> 3) | 0) + (m6 + ((m11 >>> 17 | m11 << 15) ^ (m11 >>> 19 | m11 << 13) ^ m11 >>> 10) | 0) | 0;
      m14 = (m14 + ((m15 >>> 7 | m15 << 25) ^ (m15 >>> 18 | m15 << 14) ^ m15 >>> 3) | 0) + (m7 + ((m12 >>> 17 | m12 << 15) ^ (m12 >>> 19 | m12 << 13) ^ m12 >>> 10) | 0) | 0;
      m15 = (m15 + ((m0 >>> 7 | m0 << 25) ^ (m0 >>> 18 | m0 << 14) ^ m0 >>> 3) | 0) + (m8 + ((m13 >>> 17 | m13 << 15) ^ (m13 >>> 19 | m13 << 13) ^ m13 >>> 10) | 0) | 0;
    }
    t = ((H + K[r + 0] | 0) + m0 | 0) + (G ^ E & (F3 ^ G)) | 0;
    t = t + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    u = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    D2 = D2 + t | 0;
    H = t + u | 0;
    t = ((G + K[r + 1] | 0) + m1 | 0) + (F3 ^ D2 & (E ^ F3)) | 0;
    t = t + ((D2 >>> 6 | D2 << 26) ^ (D2 >>> 11 | D2 << 21) ^ (D2 >>> 25 | D2 << 7)) | 0;
    u = ((H >>> 2 | H << 30) ^ (H >>> 13 | H << 19) ^ (H >>> 22 | H << 10)) + (H & A ^ B & (H ^ A)) | 0;
    C = C + t | 0;
    G = t + u | 0;
    t = ((F3 + K[r + 2] | 0) + m2 | 0) + (E ^ C & (D2 ^ E)) | 0;
    t = t + ((C >>> 6 | C << 26) ^ (C >>> 11 | C << 21) ^ (C >>> 25 | C << 7)) | 0;
    u = ((G >>> 2 | G << 30) ^ (G >>> 13 | G << 19) ^ (G >>> 22 | G << 10)) + (G & H ^ A & (G ^ H)) | 0;
    B = B + t | 0;
    F3 = t + u | 0;
    t = ((E + K[r + 3] | 0) + m3 | 0) + (D2 ^ B & (C ^ D2)) | 0;
    t = t + ((B >>> 6 | B << 26) ^ (B >>> 11 | B << 21) ^ (B >>> 25 | B << 7)) | 0;
    u = ((F3 >>> 2 | F3 << 30) ^ (F3 >>> 13 | F3 << 19) ^ (F3 >>> 22 | F3 << 10)) + (F3 & G ^ H & (F3 ^ G)) | 0;
    A = A + t | 0;
    E = t + u | 0;
    t = ((D2 + K[r + 4] | 0) + m4 | 0) + (C ^ A & (B ^ C)) | 0;
    t = t + ((A >>> 6 | A << 26) ^ (A >>> 11 | A << 21) ^ (A >>> 25 | A << 7)) | 0;
    u = ((E >>> 2 | E << 30) ^ (E >>> 13 | E << 19) ^ (E >>> 22 | E << 10)) + (E & F3 ^ G & (E ^ F3)) | 0;
    H = H + t | 0;
    D2 = t + u | 0;
    t = ((C + K[r + 5] | 0) + m5 | 0) + (B ^ H & (A ^ B)) | 0;
    t = t + ((H >>> 6 | H << 26) ^ (H >>> 11 | H << 21) ^ (H >>> 25 | H << 7)) | 0;
    u = ((D2 >>> 2 | D2 << 30) ^ (D2 >>> 13 | D2 << 19) ^ (D2 >>> 22 | D2 << 10)) + (D2 & E ^ F3 & (D2 ^ E)) | 0;
    G = G + t | 0;
    C = t + u | 0;
    t = ((B + K[r + 6] | 0) + m6 | 0) + (A ^ G & (H ^ A)) | 0;
    t = t + ((G >>> 6 | G << 26) ^ (G >>> 11 | G << 21) ^ (G >>> 25 | G << 7)) | 0;
    u = ((C >>> 2 | C << 30) ^ (C >>> 13 | C << 19) ^ (C >>> 22 | C << 10)) + (C & D2 ^ E & (C ^ D2)) | 0;
    F3 = F3 + t | 0;
    B = t + u | 0;
    t = ((A + K[r + 7] | 0) + m7 | 0) + (H ^ F3 & (G ^ H)) | 0;
    t = t + ((F3 >>> 6 | F3 << 26) ^ (F3 >>> 11 | F3 << 21) ^ (F3 >>> 25 | F3 << 7)) | 0;
    u = ((B >>> 2 | B << 30) ^ (B >>> 13 | B << 19) ^ (B >>> 22 | B << 10)) + (B & C ^ D2 & (B ^ C)) | 0;
    E = E + t | 0;
    A = t + u | 0;
    t = ((H + K[r + 8] | 0) + m8 | 0) + (G ^ E & (F3 ^ G)) | 0;
    t = t + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    u = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    D2 = D2 + t | 0;
    H = t + u | 0;
    t = ((G + K[r + 9] | 0) + m9 | 0) + (F3 ^ D2 & (E ^ F3)) | 0;
    t = t + ((D2 >>> 6 | D2 << 26) ^ (D2 >>> 11 | D2 << 21) ^ (D2 >>> 25 | D2 << 7)) | 0;
    u = ((H >>> 2 | H << 30) ^ (H >>> 13 | H << 19) ^ (H >>> 22 | H << 10)) + (H & A ^ B & (H ^ A)) | 0;
    C = C + t | 0;
    G = t + u | 0;
    t = ((F3 + K[r + 10] | 0) + m10 | 0) + (E ^ C & (D2 ^ E)) | 0;
    t = t + ((C >>> 6 | C << 26) ^ (C >>> 11 | C << 21) ^ (C >>> 25 | C << 7)) | 0;
    u = ((G >>> 2 | G << 30) ^ (G >>> 13 | G << 19) ^ (G >>> 22 | G << 10)) + (G & H ^ A & (G ^ H)) | 0;
    B = B + t | 0;
    F3 = t + u | 0;
    t = ((E + K[r + 11] | 0) + m11 | 0) + (D2 ^ B & (C ^ D2)) | 0;
    t = t + ((B >>> 6 | B << 26) ^ (B >>> 11 | B << 21) ^ (B >>> 25 | B << 7)) | 0;
    u = ((F3 >>> 2 | F3 << 30) ^ (F3 >>> 13 | F3 << 19) ^ (F3 >>> 22 | F3 << 10)) + (F3 & G ^ H & (F3 ^ G)) | 0;
    A = A + t | 0;
    E = t + u | 0;
    t = ((D2 + K[r + 12] | 0) + m12 | 0) + (C ^ A & (B ^ C)) | 0;
    t = t + ((A >>> 6 | A << 26) ^ (A >>> 11 | A << 21) ^ (A >>> 25 | A << 7)) | 0;
    u = ((E >>> 2 | E << 30) ^ (E >>> 13 | E << 19) ^ (E >>> 22 | E << 10)) + (E & F3 ^ G & (E ^ F3)) | 0;
    H = H + t | 0;
    D2 = t + u | 0;
    t = ((C + K[r + 13] | 0) + m13 | 0) + (B ^ H & (A ^ B)) | 0;
    t = t + ((H >>> 6 | H << 26) ^ (H >>> 11 | H << 21) ^ (H >>> 25 | H << 7)) | 0;
    u = ((D2 >>> 2 | D2 << 30) ^ (D2 >>> 13 | D2 << 19) ^ (D2 >>> 22 | D2 << 10)) + (D2 & E ^ F3 & (D2 ^ E)) | 0;
    G = G + t | 0;
    C = t + u | 0;
    t = ((B + K[r + 14] | 0) + m14 | 0) + (A ^ G & (H ^ A)) | 0;
    t = t + ((G >>> 6 | G << 26) ^ (G >>> 11 | G << 21) ^ (G >>> 25 | G << 7)) | 0;
    u = ((C >>> 2 | C << 30) ^ (C >>> 13 | C << 19) ^ (C >>> 22 | C << 10)) + (C & D2 ^ E & (C ^ D2)) | 0;
    F3 = F3 + t | 0;
    B = t + u | 0;
    t = ((A + K[r + 15] | 0) + m15 | 0) + (H ^ F3 & (G ^ H)) | 0;
    t = t + ((F3 >>> 6 | F3 << 26) ^ (F3 >>> 11 | F3 << 21) ^ (F3 >>> 25 | F3 << 7)) | 0;
    u = ((B >>> 2 | B << 30) ^ (B >>> 13 | B << 19) ^ (B >>> 22 | B << 10)) + (B & C ^ D2 & (B ^ C)) | 0;
    E = E + t | 0;
    A = t + u | 0;
  }
  S[0] = A + S[0] | 0;
  S[1] = B + S[1] | 0;
  S[2] = C + S[2] | 0;
  S[3] = D2 + S[3] | 0;
  S[4] = E + S[4] | 0;
  S[5] = F3 + S[5] | 0;
  S[6] = G + S[6] | 0;
  S[7] = H + S[7] | 0;
}
function copyN(dst, dstOff, src, srcOff, n) {
  for (let i = 0; i < n; i++)
    dst[dstOff + i] = src[srcOff + i];
}
function readWordBE(src, off) {
  return src[off] << 24 | src[off + 1] << 16 | src[off + 2] << 8 | src[off + 3];
}
function writeWordBE(dst, off, w) {
  dst[off] = w >>> 24;
  dst[off + 1] = w >>> 16;
  dst[off + 2] = w >>> 8;
  dst[off + 3] = w;
}
function writeWordsBE(dst, dstOff, S, words) {
  for (let i = 0, p = dstOff; i < words; i++, p += 4)
    writeWordBE(dst, p, S[i]);
}
function copyState8(dst, src) {
  for (let i = 0; i < 8; i++)
    dst[i] = src[i];
}
function sha256Midstate(seed, words) {
  const S = new Int32Array(SHA256_IV);
  const W = new Int32Array(16);
  for (let i = 0; i < words; i++)
    W[i] = readWordBE(seed, i << 2);
  sha256Compress(S, W);
  W.fill(0);
  return S;
}
function packAdrs22Words(W, addr, S, words, bits) {
  W[0] = readWordBE(addr, 0);
  W[1] = readWordBE(addr, 4);
  W[2] = readWordBE(addr, 8);
  W[3] = readWordBE(addr, 12);
  W[4] = readWordBE(addr, 16);
  let prev = addr[20] << 24 | addr[21] << 16;
  for (let i = 0; i < words; i++) {
    const w = S[i];
    W[5 + i] = prev | w >>> 16;
    prev = w << 16;
  }
  W[5 + words] = prev | 32768;
  for (let i = 6 + words; i < 15; i++)
    W[i] = 0;
  W[15] = bits;
}
function packAdrs22Bytes(W, addr, inp, inpOff, words, bits) {
  let prev = 0;
  if (addr !== null) {
    W[0] = readWordBE(addr, 0);
    W[1] = readWordBE(addr, 4);
    W[2] = readWordBE(addr, 8);
    W[3] = readWordBE(addr, 12);
    W[4] = readWordBE(addr, 16);
    prev = addr[20] << 24 | addr[21] << 16;
  }
  for (let i = 0; i < words; i++) {
    const w = readWordBE(inp, inpOff + (i << 2));
    W[5 + i] = prev | w >>> 16;
    prev = w << 16;
  }
  W[5 + words] = prev | 32768;
  for (let i = 6 + words; i < 15; i++)
    W[i] = 0;
  W[15] = bits;
}

// node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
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
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject2(opts, "opts");
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn2(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else if (t)
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// node_modules/@noble/post-quantum/ml-kem.js
var N = 256;
var Q = 3329;
var Q_HALF = 1664;
var F = 3303;
var ROOT_OF_UNITY = 17;
var QINV = -3327;
var F_MONT = 512;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
  768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
  1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const cmodQ = (x) => {
    const r = (x % Q + Q) % Q;
    return r > Q_HALF ? r - Q : r;
  };
  const pows = new Uint16Array(128);
  let p = 1;
  for (let i = 0; i < 128; i++) {
    pows[i] = p;
    p = p * ROOT_OF_UNITY % Q;
  }
  const zetasMont = new Int16Array(128);
  let z1 = 0;
  for (let i = 0; i < 128; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 7; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    if (i === 1)
      z1 = z;
    zetasMont[i] = cmodQ(z * 65536);
  }
  const gammasMont = new Int16Array(128);
  for (let i = 0; i < 128; i++) {
    const zm = zetasMont[64 + (i >> 1)];
    gammasMont[i] = i & 1 ? -zm : zm;
  }
  const z1fMont = cmodQ(z1 * F * 65536);
  return { zetasMont, gammasMont, z1fMont };
})();
function nttForward(a, off) {
  const { zetasMont } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 8; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasMont[++k], k1 = k << 1;
      const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const p2 = Math.imul(x2, z0);
        const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        const p3 = Math.imul(x3, z0);
        const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const q1 = Math.imul(y1, z1);
        const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
        const q3 = Math.imul(y3, z2);
        const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[++k], j = off + start;
    const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
    const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    a[j] = x0 + t0 | 0;
    a[j + 2] = x0 - t0 | 0;
    const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    a[j + 1] = x1 + t1 | 0;
    a[j + 3] = x1 - t1 | 0;
  }
}
function nttInverse(a, off) {
  const { zetasMont, z1fMont } = NTT_TABLES;
  let k = 127;
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[k--], j = off + start;
    const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
    a[j] = x0 + x2 | 0;
    a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
    a[j + 1] = x1 + x3 | 0;
    a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
  }
  for (let len = 4; len <= 16; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
        const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
        const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
        a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
        a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  const zL = zetasMont[3], zR = zetasMont[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
    const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
    const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
    a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
    const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
    a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
    const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
    a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
    const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
    a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
  }
}
function pack12(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 3;
    const t0 = p[j], t1 = p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 4;
    out[o + 2] = t1 >> 4;
  }
}
function unpack12(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
    out[j] = d0 + (d0 >> 31 & Q);
    out[j + 1] = d1 + (d1 >> 31 & Q);
  }
}
function unpack12Checked(out, outOff, src, srcOff, fn) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
    if (t0 >= Q || t1 >= Q)
      throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
    out[j] = t0;
    out[j + 1] = t1;
  }
}
function compressPack1(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i;
    const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
    out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
  }
}
function unpackDecompress1(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i;
    const b0 = src[o];
    out[j] = -(b0 & 1) & 1665;
    out[j + 1] = -(b0 >> 1 & 1) & 1665;
    out[j + 2] = -(b0 >> 2 & 1) & 1665;
    out[j + 3] = -(b0 >> 3 & 1) & 1665;
    out[j + 4] = -(b0 >> 4 & 1) & 1665;
    out[j + 5] = -(b0 >> 5 & 1) & 1665;
    out[j + 6] = -(b0 >> 6 & 1) & 1665;
    out[j + 7] = -(b0 >> 7) & 1665;
  }
}
function compressPack4(out, outOff, p) {
  for (let i = 0; i < 128; i++) {
    const j = i << 1, o = outOff + i;
    const t0 = Math.imul(p[j], 1260) + 131068 >>> 18 & 15, t1 = Math.imul(p[j + 1], 1260) + 131068 >>> 18 & 15;
    out[o] = t0 | t1 << 4;
  }
}
function unpackDecompress4(out, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = i << 1, o = srcOff + i;
    const b0 = src[o];
    out[j] = Math.imul(b0 & 15, Q) + 8 >>> 4;
    out[j + 1] = Math.imul(b0 >> 4, Q) + 8 >>> 4;
  }
}
function compressPack5(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 5;
    const t0 = Math.imul(p[j], 2520) + 131068 >>> 18 & 31, t1 = Math.imul(p[j + 1], 2520) + 131068 >>> 18 & 31, t2 = Math.imul(p[j + 2], 2520) + 131068 >>> 18 & 31, t3 = Math.imul(p[j + 3], 2520) + 131068 >>> 18 & 31, t4 = Math.imul(p[j + 4], 2520) + 131068 >>> 18 & 31, t5 = Math.imul(p[j + 5], 2520) + 131068 >>> 18 & 31, t6 = Math.imul(p[j + 6], 2520) + 131068 >>> 18 & 31, t7 = Math.imul(p[j + 7], 2520) + 131068 >>> 18 & 31;
    out[o] = t0 | t1 << 5;
    out[o + 1] = t1 >> 3 | t2 << 2 | t3 << 7;
    out[o + 2] = t3 >> 1 | t4 << 4;
    out[o + 3] = t4 >> 4 | t5 << 1 | t6 << 6;
    out[o + 4] = t6 >> 2 | t7 << 3;
  }
}
function unpackDecompress5(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = Math.imul(b0 & 31, Q) + 16 >>> 5;
    out[j + 1] = Math.imul(b0 >> 5 | (b1 & 3) << 3, Q) + 16 >>> 5;
    out[j + 2] = Math.imul(b1 >> 2 & 31, Q) + 16 >>> 5;
    out[j + 3] = Math.imul(b1 >> 7 | (b2 & 15) << 1, Q) + 16 >>> 5;
    out[j + 4] = Math.imul(b2 >> 4 | (b3 & 1) << 4, Q) + 16 >>> 5;
    out[j + 5] = Math.imul(b3 >> 1 & 31, Q) + 16 >>> 5;
    out[j + 6] = Math.imul(b3 >> 6 | (b4 & 7) << 2, Q) + 16 >>> 5;
    out[j + 7] = Math.imul(b4 >> 3, Q) + 16 >>> 5;
  }
}
function compress10(x) {
  const u = (x << 10) + 1664, q = Math.imul(u >> 7, 20158) >> 19;
  return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 1023;
}
function compressPack10(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = compress10(p[j]), t1 = compress10(p[j + 1]), t2 = compress10(p[j + 2]), t3 = compress10(p[j + 3]);
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackDecompress10(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = Math.imul(b0 | (b1 & 3) << 8, Q) + 512 >>> 10;
    out[j + 1] = Math.imul(b1 >> 2 | (b2 & 15) << 6, Q) + 512 >>> 10;
    out[j + 2] = Math.imul(b2 >> 4 | (b3 & 63) << 4, Q) + 512 >>> 10;
    out[j + 3] = Math.imul(b3 >> 6 | b4 << 2, Q) + 512 >>> 10;
  }
}
function compress11(x) {
  const u = (x << 11) + 1664, q = Math.imul(u >> 8, 20158) >> 18;
  return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 2047;
}
function compressPack11(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 11;
    const t0 = compress11(p[j]), t1 = compress11(p[j + 1]), t2 = compress11(p[j + 2]), t3 = compress11(p[j + 3]), t4 = compress11(p[j + 4]), t5 = compress11(p[j + 5]), t6 = compress11(p[j + 6]), t7 = compress11(p[j + 7]);
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 3;
    out[o + 2] = t1 >> 5 | t2 << 6;
    out[o + 3] = t2 >> 2;
    out[o + 4] = t2 >> 10 | t3 << 1;
    out[o + 5] = t3 >> 7 | t4 << 4;
    out[o + 6] = t4 >> 4 | t5 << 7;
    out[o + 7] = t5 >> 1;
    out[o + 8] = t5 >> 9 | t6 << 2;
    out[o + 9] = t6 >> 6 | t7 << 5;
    out[o + 10] = t7 >> 3;
  }
}
function unpackDecompress11(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 11;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10];
    out[j] = Math.imul(b0 | (b1 & 7) << 8, Q) + 1024 >>> 11;
    out[j + 1] = Math.imul(b1 >> 3 | (b2 & 63) << 5, Q) + 1024 >>> 11;
    out[j + 2] = Math.imul(b2 >> 6 | b3 << 2 | (b4 & 1) << 10, Q) + 1024 >>> 11;
    out[j + 3] = Math.imul(b4 >> 1 | (b5 & 15) << 7, Q) + 1024 >>> 11;
    out[j + 4] = Math.imul(b5 >> 4 | (b6 & 127) << 4, Q) + 1024 >>> 11;
    out[j + 5] = Math.imul(b6 >> 7 | b7 << 1 | (b8 & 3) << 9, Q) + 1024 >>> 11;
    out[j + 6] = Math.imul(b8 >> 2 | (b9 & 31) << 6, Q) + 1024 >>> 11;
    out[j + 7] = Math.imul(b9 >> 5 | b10 << 3, Q) + 1024 >>> 11;
  }
}
function barrettCanon(v) {
  const q = Math.imul(v, 20159) + 33554432 >> 26;
  const r = v - Math.imul(q, Q) | 0;
  return r + (r >> 31 & Q) | 0;
}
function barrettLarge(v) {
  const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
  const r1 = v - Math.imul(q1, Q) | 0;
  const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
  return r1 - Math.imul(q2, Q) | 0;
}
function canonModQ(v) {
  const r = barrettLarge(v);
  return r + (r >> 31 & Q) | 0;
}
function baseMulAccum(acc, a, aOff, b, bOff) {
  const { gammasMont } = NTT_TABLES;
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[aOff + i2];
    const a1 = a[aOff + i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    const p1 = Math.imul(a1, b1);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function precomputeBaseMulG(vec, outG, K) {
  const { gammasMont } = NTT_TABLES;
  for (let j = 0; j < K; j++) {
    const vOff = j * N;
    const gOff = j * 128;
    for (let i = 0; i < 128; i++) {
      const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
      outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
    }
  }
}
function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[i2];
    const a1 = a[i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function baseMulDotG(out, a, aBase, b, bG, K) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    let c0 = 0;
    let c1 = 0;
    for (let j = 0; j < K; j++) {
      const aj = aBase + j * N + i2;
      const bj = j * N + i2;
      const a0 = a[aj];
      const a1 = a[aj + 1];
      const b0 = b[bj];
      const b1 = b[bj + 1];
      c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
      c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
    out[i2] = barrettLarge(c0);
    out[i2 + 1] = barrettLarge(c1);
  }
}
function reducePolyForINTT(acc) {
  for (let i = 0; i < N; i++)
    acc[i] = barrettLarge(acc[i]);
}
function newSponge() {
  return {
    s: new Int32Array(50),
    t: new Int32Array(50),
    tpl: new Int32Array(50),
    b: new Uint8Array(192)
  };
}
function cleanSponge(sp) {
  cleanBytes(sp.s, sp.t, sp.tpl, sp.b);
}
function writeBIState64(dst, s) {
  writeBILane(dst, 0, s[0], s[1]);
  writeBILane(dst, 8, ~s[2], ~s[3]);
  writeBILane(dst, 16, s[4], s[5]);
  writeBILane(dst, 24, s[6], s[7]);
  writeBILane(dst, 32, s[8], s[9]);
  writeBILane(dst, 40, s[10], s[11]);
  writeBILane(dst, 48, s[12], s[13]);
  writeBILane(dst, 56, ~s[14], ~s[15]);
}
function hashG33(sp, seed, k, out) {
  const { s, t } = sp;
  initLCState(s);
  xorBytesBI(s, 0, seed, 0, 4);
  const lo4 = unshuffle322(k | 1536);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  s[17] ^= 2147483648 | 0;
  _keccakP1600BI(s, t);
  writeBIState64(out, s);
}
function hashG64(sp, m, h, out) {
  const { s, t } = sp;
  initLCState(s);
  xorBytesBI(s, 0, m, 0, 4);
  xorBytesBI(s, 8, h, 0, 4);
  s[16] ^= 2;
  s[17] ^= 2147483649 | 0;
  _keccakP1600BI(s, t);
  writeBIState64(out, s);
}
function hashH(sp, ek, out) {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 6, ek);
  writeBIState(out, 0, sp.s, 4);
}
function hashJ(sp, z, ct, out) {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 31, z, ct);
  writeBIState(out, 0, sp.s, 4);
}
function initTpl32(tpl, seed, endWord) {
  initLCState(tpl);
  xorBytesBI(tpl, 0, seed, 0, 4);
  tpl[endWord] ^= 2147483648 | 0;
}
function sampleNTTFromTpl(sp, tpl, out, off, x, y) {
  const { s, t } = sp;
  s.set(tpl);
  const lo4 = unshuffle322(x | y << 8 | 2031616);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  let j = 0;
  while (j < N) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 21 && j < N; lane += 3) {
      const i0 = lane << 1;
      const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
      const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
      const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
      const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
      const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
      if (j <= 240) {
        const w0 = shuffle322(e0 & 65535 | o0 << 16);
        const w1 = shuffle322(e0 >>> 16 | o0 & 4294901760);
        const w2 = shuffle322(e1 & 65535 | o1 << 16);
        const w3 = shuffle322(e1 >>> 16 | o1 & 4294901760);
        const w4 = shuffle322(e2 & 65535 | o2 << 16);
        const w5 = shuffle322(e2 >>> 16 | o2 & 4294901760);
        let d;
        d = w0 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w0 >>> 12 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w0 >>> 24 | w1 << 8) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w1 >>> 4 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w1 >>> 16 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w1 >>> 28 | w2 << 4) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w2 >>> 8 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w2 >>> 20;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w3 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w3 >>> 12 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w3 >>> 24 | w4 << 8) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w4 >>> 4 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w4 >>> 16 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w4 >>> 28 | w5 << 4) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w5 >>> 8 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w5 >>> 20;
        out[off + j] = d;
        j += d - Q >>> 31;
      } else {
        const b = sp.b;
        writeBILane(b, 0, e0, o0);
        writeBILane(b, 8, e1, o1);
        writeBILane(b, 16, e2, o2);
        for (let p = 0; p < 24 && j < N; p += 3) {
          const d1 = b[p] | (b[p + 1] & 15) << 8;
          if (d1 < Q)
            out[off + j++] = d1;
          const d2 = b[p + 1] >> 4 | b[p + 2] << 4;
          if (d2 < Q && j < N)
            out[off + j++] = d2;
        }
      }
    }
  }
}
function cbd2(out, off, buf) {
  for (let i = 0; i < 32; i++) {
    const o = i << 2, j = off + (i << 3);
    const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
    const d = (t & 1431655765) + (t >>> 1 & 1431655765);
    out[j] = (d & 3) - (d >>> 2 & 3);
    out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
    out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
    out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
    out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
    out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
    out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
    out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
  }
}
function cbd3(out, off, buf) {
  for (let i = 0; i < 64; i++) {
    const o = i * 3, j = off + (i << 2);
    const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16;
    const d = (t & 2396745) + (t >>> 1 & 2396745) + (t >>> 2 & 2396745);
    out[j] = (d & 7) - (d >>> 3 & 7);
    out[j + 1] = (d >>> 6 & 7) - (d >>> 9 & 7);
    out[j + 2] = (d >>> 12 & 7) - (d >>> 15 & 7);
    out[j + 3] = (d >>> 18 & 7) - (d >>> 21 & 7);
  }
}
function sampleCBD2(sp, tpl, out, off, nonce) {
  const { s, t, b } = sp;
  s.set(tpl);
  const lo4 = unshuffle322(nonce | 7936);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  _keccakP1600BI(s, t);
  unpackBILanes(b, 0, s, 16);
  cbd2(out, off, b);
}
function sampleCBD3(sp, tpl, out, off, nonce) {
  const { s, t, b } = sp;
  s.set(tpl);
  const lo4 = unshuffle322(nonce | 7936);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  _keccakP1600BI(s, t);
  unpackBILanes(b, 0, s, 17);
  _keccakP1600BI(s, t);
  unpackBILanes(b, 136, s, 7);
  cbd3(out, off, b);
}
function selectKey(cipherText, cipherText2, Khat, Kbar) {
  let diff = 0;
  for (let i = 0; i < cipherText.length; i++)
    diff |= cipherText[i] ^ cipherText2[i];
  const mask = diff - 1 >> 31 & 255;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++)
    out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
  return out;
}
function createKyber(params, coders) {
  const { K, du, dv } = params;
  const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
  const dkPkeLen = 384 * K;
  const pkLen = dkPkeLen + 32;
  const skLen = 2 * dkPkeLen + 96;
  const duBytes = 32 * du;
  const dvBytes = 32 * dv;
  const ctLen = K * duBytes + dvBytes;
  const msgLen = 32;
  const seedLen = 64;
  const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
    const rHatLen = K * N;
    const rHatGLen = K * 128;
    const baseTmp = rHatLen + rHatGLen;
    const basePolyE = baseTmp + N;
    const baseTplSeed = basePolyE + N;
    const slabLen = A === null ? baseTplSeed + 50 + N + 50 : baseTplSeed + 50;
    const slab = new Int32Array(slabLen);
    const rHat = slab.subarray(0, rHatLen);
    const rHatG = slab.subarray(rHatLen, baseTmp);
    const tmp = slab.subarray(baseTmp, basePolyE);
    const polyE = slab.subarray(basePolyE, baseTplSeed);
    const tplSeed = slab.subarray(baseTplSeed, baseTplSeed + 50);
    const polyA = A === null ? slab.subarray(baseTplSeed + 50, baseTplSeed + 50 + N) : null;
    const tplA = A === null ? slab.subarray(baseTplSeed + 50 + N, slabLen) : null;
    try {
      initTpl32(tplSeed, seed, 33);
      if (tplA !== null)
        initTpl32(tplA, rho, 41);
      for (let i = 0; i < K; i++) {
        cbd1(sponge, tplSeed, rHat, i * N, i);
        nttForward(rHat, i * N);
      }
      precomputeBaseMulG(rHat, rHatG, K);
      const cipherText = new Uint8Array(ctLen);
      for (let i = 0; i < K; i++) {
        if (A !== null) {
          baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
        } else {
          tmp.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTTFromTpl(sponge, tplA, polyA, 0, i, j);
            baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
          }
          reducePolyForINTT(tmp);
        }
        nttInverse(tmp, 0);
        sampleCBD2(sponge, tplSeed, polyE, 0, K + i);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackU(cipherText, i * duBytes, tmp);
      }
      baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
      nttInverse(tmp, 0);
      sampleCBD2(sponge, tplSeed, polyE, 0, 2 * K);
      for (let m = 0; m < N; m++)
        tmp[m] = tmp[m] + polyE[m] | 0;
      unpackDecompress1(polyE, msg, 0);
      for (let m = 0; m < N; m++)
        tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
      cPackV(cipherText, K * duBytes, tmp);
      return cipherText;
    } finally {
      slab.fill(0);
    }
  };
  const decryptCore = (cipherText, privateKey) => {
    const slab = new Int32Array(3 * N);
    const tmp = slab.subarray(0, N);
    const polyU = slab.subarray(N, 2 * N);
    const polyS = slab.subarray(2 * N, 3 * N);
    try {
      for (let i = 0; i < K; i++) {
        uDecompU(polyU, cipherText, i * duBytes);
        nttForward(polyU, 0);
        unpack12(polyS, 0, privateKey, i * 384);
        baseMulAccum(tmp, polyS, 0, polyU, 0);
      }
      reducePolyForINTT(tmp);
      nttInverse(tmp, 0);
      uDecompV(polyU, cipherText, K * duBytes);
      for (let m = 0; m < N; m++)
        polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
      const msg = new Uint8Array(msgLen);
      compressPack1(msg, 0, polyU);
      return msg;
    } finally {
      slab.fill(0);
    }
  };
  const decapsCore = (cipherText, secretKey, tHat, A, rho, pkHash, sponge) => {
    const z = secretKey.subarray(skLen - 32, skLen);
    const kr = new Uint8Array(64);
    const Kbar = new Uint8Array(32);
    let msg;
    let cipherText2;
    try {
      msg = decryptCore(cipherText, secretKey);
      hashG64(sponge, msg, pkHash, kr);
      cipherText2 = encryptCore(tHat, A, rho, msg, kr.subarray(32, 64), sponge);
      hashJ(sponge, z, cipherText, Kbar);
      return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
    } finally {
      cleanBytes(kr, Kbar, msg, cipherText2);
    }
  };
  const kemLengths = Object.freeze({
    secretKey: skLen,
    publicKey: pkLen,
    cipherText: ctLen,
    seed: seedLen,
    msg: msgLen,
    msgRand: msgLen
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-kem" }),
    lengths: kemLengths,
    keygen: (seed) => {
      const ownSeed = seed === void 0;
      const s = ownSeed ? randomBytes2(seedLen) : seed;
      const sponge = newSponge();
      const seedHash = new Uint8Array(64);
      const sHatLen = K * N;
      const sHatGLen = K * 128;
      const slab = new Int32Array(sHatLen + sHatGLen + 3 * N + 100);
      const sHat = slab.subarray(0, sHatLen);
      const sHatG = slab.subarray(sHatLen, sHatLen + sHatGLen);
      const polyE = slab.subarray(sHatLen + sHatGLen, sHatLen + sHatGLen + N);
      const polyA = slab.subarray(sHatLen + sHatGLen + N, sHatLen + sHatGLen + 2 * N);
      const acc = slab.subarray(sHatLen + sHatGLen + 2 * N, sHatLen + sHatGLen + 3 * N);
      const tplSigma = slab.subarray(sHatLen + sHatGLen + 3 * N, sHatLen + sHatGLen + 3 * N + 50);
      const tplRho = slab.subarray(sHatLen + sHatGLen + 3 * N + 50);
      const publicKeyHash = new Uint8Array(32);
      try {
        abytesDoc(s, seedLen, "seed");
        hashG33(sponge, s.subarray(0, 32), K, seedHash);
        const rho = seedHash.subarray(0, 32);
        const sigma = seedHash.subarray(32, 64);
        initTpl32(tplSigma, sigma, 33);
        initTpl32(tplRho, rho, 41);
        const publicKey = new Uint8Array(pkLen);
        const secretKey = new Uint8Array(skLen);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, tplSigma, sHat, i * N, i);
          nttForward(sHat, i * N);
          const base = i * N;
          for (let m = 0; m < N; m++)
            sHat[base + m] = barrettCanon(sHat[base + m]);
          pack12(secretKey, i * 384, sHat, base);
        }
        precomputeBaseMulG(sHat, sHatG, K);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, tplSigma, polyE, 0, K + i);
          nttForward(polyE, 0);
          acc.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTTFromTpl(sponge, tplRho, polyA, 0, j, i);
            baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
          }
          for (let m = 0; m < N; m++)
            acc[m] = canonModQ(acc[m] + polyE[m] | 0);
          pack12(publicKey, i * 384, acc, 0);
        }
        publicKey.set(rho, dkPkeLen);
        hashH(sponge, publicKey, publicKeyHash);
        secretKey.set(publicKey, dkPkeLen);
        secretKey.set(publicKeyHash, dkPkeLen + pkLen);
        secretKey.set(s.subarray(32, 64), skLen - 32);
        return { publicKey, secretKey };
      } finally {
        cleanSponge(sponge);
        cleanBytes(seedHash, slab, publicKeyHash);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
    },
    encapsulate: (publicKey, msg) => {
      const ownMsg = msg === void 0;
      const m = ownMsg ? randomBytes2(msgLen) : msg;
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const pkHash = new Uint8Array(32);
      const tHat = new Int32Array(K * N);
      try {
        publicKey = copyBytes(abytesDoc(publicKey, pkLen, "publicKey"));
        abytesDoc(m, msgLen, "message");
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
        hashH(sponge, publicKey, pkHash);
        hashG64(sponge, m, pkHash, kr);
        const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
        return {
          cipherText,
          sharedSecret: copyBytes(kr.subarray(0, 32))
        };
      } finally {
        cleanSponge(sponge);
        cleanBytes(kr, pkHash, tHat);
        if (ownMsg)
          m.fill(0);
      }
    },
    decapsulate: (cipherText, secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
      const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
      const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
      const sponge = newSponge();
      const ekHash = new Uint8Array(32);
      const tHat = new Int32Array(K * N);
      try {
        hashH(sponge, ek, ekHash);
        if (!equalBytes(ekHash, storedHash))
          throw new Error("invalid secretKey: hash check failed");
        for (let i = 0; i < K; i++)
          unpack12(tHat, i * N, ek, i * 384);
        return decapsCore(cipherText, secretKey, tHat, null, ek.subarray(dkPkeLen), storedHash, sponge);
      } finally {
        cleanSponge(sponge);
        cleanBytes(ekHash, tHat);
      }
    },
    /**
     * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
     * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
     * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
     */
    prepare: (publicKey) => {
      abytesDoc(publicKey, pkLen, "publicKey");
      const ek = copyBytes(publicKey);
      const tHat = new Int32Array(K * N);
      for (let i = 0; i < K; i++)
        unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
      const publicKeyHash = new Uint8Array(32);
      const A = new Int32Array(K * K * N);
      const rho = ek.subarray(dkPkeLen);
      const prepSponge = newSponge();
      try {
        hashH(prepSponge, ek, publicKeyHash);
        initTpl32(prepSponge.tpl, rho, 41);
        for (let i = 0; i < K; i++)
          for (let j = 0; j < K; j++)
            sampleNTTFromTpl(prepSponge, prepSponge.tpl, A, (i * K + j) * N, i, j);
      } finally {
        cleanSponge(prepSponge);
      }
      let cleaned = false;
      return Object.freeze({
        publicKey: ek,
        encapsulate: (msg) => {
          if (cleaned)
            throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
          const ownMsg = msg === void 0;
          const m = ownMsg ? randomBytes2(msgLen) : msg;
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          try {
            abytesDoc(m, msgLen, "message");
            hashG64(sponge, m, publicKeyHash, kr);
            const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
            return {
              cipherText,
              sharedSecret: copyBytes(kr.subarray(0, 32))
            };
          } finally {
            cleanSponge(sponge);
            kr.fill(0);
            if (ownMsg)
              m.fill(0);
          }
        },
        decapsulate: (cipherText, secretKey) => {
          if (cleaned)
            throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
          abytesDoc(secretKey, skLen, "secretKey");
          cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
          const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
          const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
          if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
            throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
          const sponge = newSponge();
          try {
            return decapsCore(cipherText, secretKey, tHat, A, null, publicKeyHash, sponge);
          } finally {
            cleanSponge(sponge);
          }
        },
        clean: () => {
          if (!cleaned) {
            cleanBytes(tHat, A);
            cleaned = true;
          }
        }
      });
    }
  });
}
var ml_kem512 = /* @__PURE__ */ (() => createKyber(PARAMS[512], {
  cPackU: compressPack10,
  uDecompU: unpackDecompress10,
  cPackV: compressPack4,
  uDecompV: unpackDecompress4,
  cbd1: sampleCBD3
}))();
var ml_kem768 = /* @__PURE__ */ (() => createKyber(PARAMS[768], {
  cPackU: compressPack10,
  uDecompU: unpackDecompress10,
  cPackV: compressPack4,
  uDecompV: unpackDecompress4,
  cbd1: sampleCBD2
}))();
var ml_kem1024 = /* @__PURE__ */ (() => createKyber(PARAMS[1024], {
  cPackU: compressPack11,
  uDecompU: unpackDecompress11,
  cPackV: compressPack5,
  uDecompV: unpackDecompress5,
  cbd1: sampleCBD2
}))();

// node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N2 = 256;
var Q2 = 8380417;
var Q_HALF2 = 4190208;
var ROOT_OF_UNITY2 = 1753;
var F2 = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES2 = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N2);
  pows[0] = 1;
  for (let i = 1; i < N2; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY2 % Q2;
  const zetasS = new Int32Array(N2);
  const zetasF = new Float64Array(N2);
  for (let i = 0; i < N2; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF2 ? z - Q2 : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q2;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F2 % Q2;
  const z1fS = z1fRaw > Q_HALF2 ? z1fRaw - Q2 : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q2, invQ: 1 / Q2, fF: F_S / Q2 };
})();
function nttForward2(a, off) {
  const { zetasS, zetasF } = NTT_TABLES2;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N2; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q2) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q2) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q2) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q2) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N2 / len;
  }
}
function nttInverse2(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES2;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N2; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q2) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q2) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q2) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q2) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q2) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q2) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q2) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q2) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q2) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q2) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES2;
  for (let i = 0; i < N2; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q2) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N2; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function centerQ(v) {
  v = v + (v >> 31 & Q2) | 0;
  return v - (Q_HALF2 - v >> 31 & Q2) | 0;
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N2; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packEta4(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | t1 << 4;
  }
}
function unpackEta4(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 15, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8)
      throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}
function packZ18(out, outOff, p, pOff) {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 2;
    out[o + 3] = t1 >> 6;
    out[o + 4] = t1 >> 14 | t2 << 4;
    out[o + 5] = t2 >> 4;
    out[o + 6] = t2 >> 12 | t3 << 6;
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}
function unpackZ18(out, outOff, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
    out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
    out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
    out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge2() {
  return {
    s: new Int32Array(50),
    t: new Int32Array(50),
    tpl: new Int32Array(50),
    buf: new Uint8Array(136)
  };
}
function cleanSponge2(sp) {
  cleanBytes(sp.s, sp.t, sp.tpl, sp.buf);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  keccakAbsorbBI(sp.s, sp.t, sp.buf, 136, 31, in1, in2, in3);
  keccakSqueezeBytesBI(sp.s, sp.t, 17, out);
}
function initRhoTpl(tpl, rho) {
  initLCState(tpl);
  xorBytesBI(tpl, 0, rho, 0, 4);
  tpl[41] ^= 2147483648 | 0;
}
function initRhoPrimeTpl(tpl, rhoPrime) {
  initLCState(tpl);
  xorBytesBI(tpl, 0, rhoPrime, 0, 8);
  tpl[33] ^= 2147483648 | 0;
}
function expandPolyA(sp, tpl, j, i, out, outOff) {
  const { s, t } = sp;
  s.set(tpl);
  const lo4 = unshuffle322(j | i << 8 | 2031616);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  let cnt = 0;
  while (cnt < N2) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 21 && cnt < N2; lane += 3) {
      const i0 = lane << 1;
      const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
      const w0 = shuffle322(e0 & 65535 | o0 << 16);
      const w1 = shuffle322(e0 >>> 16 | o0 & 4294901760);
      const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
      const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
      const w2 = shuffle322(e1 & 65535 | o1 << 16);
      const w3 = shuffle322(e1 >>> 16 | o1 & 4294901760);
      const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
      const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
      const w4 = shuffle322(e2 & 65535 | o2 << 16);
      const w5 = shuffle322(e2 >>> 16 | o2 & 4294901760);
      let v;
      v = w0 & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
      if (cnt >= N2)
        break;
      v = (w0 >>> 24 | w1 << 8) & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
      if (cnt >= N2)
        break;
      v = (w1 >>> 16 | w2 << 16) & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
      if (cnt >= N2)
        break;
      v = w2 >>> 8 & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
      if (cnt >= N2)
        break;
      v = w3 & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
      if (cnt >= N2)
        break;
      v = (w3 >>> 24 | w4 << 8) & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
      if (cnt >= N2)
        break;
      v = (w4 >>> 16 | w5 << 16) & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
      if (cnt >= N2)
        break;
      v = w5 >>> 8 & 8388607;
      if (v < Q2)
        out[outOff + cnt++] = v;
    }
  }
}
function expandPolyAMAC(sp, tpl, j, i, acc, sHat, sOff) {
  const { s, t } = sp;
  s.set(tpl);
  const lo4 = unshuffle322(j | i << 8 | 2031616);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  let cnt = 0;
  while (cnt < N2) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 21 && cnt < N2; lane += 3) {
      const i0 = lane << 1;
      const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
      const w0 = shuffle322(e0 & 65535 | o0 << 16);
      const w1 = shuffle322(e0 >>> 16 | o0 & 4294901760);
      const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
      const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
      const w2 = shuffle322(e1 & 65535 | o1 << 16);
      const w3 = shuffle322(e1 >>> 16 | o1 & 4294901760);
      const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
      const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
      const w4 = shuffle322(e2 & 65535 | o2 << 16);
      const w5 = shuffle322(e2 >>> 16 | o2 & 4294901760);
      let v;
      v = w0 & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N2)
        break;
      v = (w0 >>> 24 | w1 << 8) & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N2)
        break;
      v = (w1 >>> 16 | w2 << 16) & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N2)
        break;
      v = w2 >>> 8 & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N2)
        break;
      v = w3 & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N2)
        break;
      v = (w3 >>> 24 | w4 << 8) & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N2)
        break;
      v = (w4 >>> 16 | w5 << 16) & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N2)
        break;
      v = w5 >>> 8 & 8388607;
      if (v < Q2) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta2(sp, tpl, nonce, out, outOff) {
  const { s, t } = sp;
  s.set(tpl);
  const lo8 = unshuffle322(nonce & 65535 | 2031616);
  s[16] ^= lo8 & 65535;
  s[17] ^= lo8 >>> 16;
  let cnt = 0;
  while (cnt < N2) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 17 && cnt < N2; lane++) {
      const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const ev = s[lane << 1] ^ m;
      const od = s[(lane << 1) + 1] ^ m;
      let w = shuffle322(ev & 65535 | od << 16);
      for (let k = 0; k < 8 && cnt < N2; k++, w >>>= 4) {
        const nib = w & 15;
        if (nib < 15)
          out[outOff + cnt++] = 2 - (nib - (205 * nib >> 10) * 5);
      }
      if (cnt >= N2)
        break;
      w = shuffle322(ev >>> 16 | od & 4294901760);
      for (let k = 0; k < 8 && cnt < N2; k++, w >>>= 4) {
        const nib = w & 15;
        if (nib < 15)
          out[outOff + cnt++] = 2 - (nib - (205 * nib >> 10) * 5);
      }
    }
  }
}
function expandEta4(sp, tpl, nonce, out, outOff) {
  const { s, t } = sp;
  s.set(tpl);
  const lo8 = unshuffle322(nonce & 65535 | 2031616);
  s[16] ^= lo8 & 65535;
  s[17] ^= lo8 >>> 16;
  let cnt = 0;
  while (cnt < N2) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 17 && cnt < N2; lane++) {
      const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const ev = s[lane << 1] ^ m;
      const od = s[(lane << 1) + 1] ^ m;
      let w = shuffle322(ev & 65535 | od << 16);
      for (let k = 0; k < 8 && cnt < N2; k++, w >>>= 4) {
        const nib = w & 15;
        if (nib < 9)
          out[outOff + cnt++] = 4 - nib;
      }
      if (cnt >= N2)
        break;
      w = shuffle322(ev >>> 16 | od & 4294901760);
      for (let k = 0; k < 8 && cnt < N2; k++, w >>>= 4) {
        const nib = w & 15;
        if (nib < 9)
          out[outOff + cnt++] = 4 - nib;
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  const { s, t, buf } = sp;
  keccakAbsorbBI(s, t, buf, 136, 31, seed);
  unpackBILanes(buf, 0, s, 17);
  let signsLo = (buf[0] | buf[1] << 8 | buf[2] << 16 | buf[3] << 24) >>> 0;
  let signsHi = (buf[4] | buf[5] << 8 | buf[6] << 16 | buf[7] << 24) >>> 0;
  let pos = 8;
  const start = N2 - tau;
  for (let i = start; i < N2; i++) {
    let b;
    do {
      if (pos >= 136) {
        _keccakP1600BI(s, t);
        unpackBILanes(buf, 0, s, 17);
        pos = 0;
      }
      b = buf[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
var ALPHA_1 = 2 * GAMMA2_1;
var ROUNDING_1 = /* @__PURE__ */ (() => ({
  highBitsAndPackW1(w, wOff, w1, w1Out, w1PackOff) {
    for (let c = 0; c < N2; c += 4) {
      let v0 = w[wOff + c];
      v0 = v0 + (v0 >> 31 & Q2) | 0;
      v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
      w[wOff + c] = v0;
      let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
      h0 ^= 43 - h0 >> 31 & h0;
      w1[wOff + c] = h0;
      let v1 = w[wOff + c + 1];
      v1 = v1 + (v1 >> 31 & Q2) | 0;
      v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
      w[wOff + c + 1] = v1;
      let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
      h1 ^= 43 - h1 >> 31 & h1;
      w1[wOff + c + 1] = h1;
      let v2 = w[wOff + c + 2];
      v2 = v2 + (v2 >> 31 & Q2) | 0;
      v2 = v2 - (Q2 - 1 - v2 >> 31 & Q2) | 0;
      w[wOff + c + 2] = v2;
      let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
      h2 ^= 43 - h2 >> 31 & h2;
      w1[wOff + c + 2] = h2;
      let v3 = w[wOff + c + 3];
      v3 = v3 + (v3 >> 31 & Q2) | 0;
      v3 = v3 - (Q2 - 1 - v3 >> 31 & Q2) | 0;
      w[wOff + c + 3] = v3;
      let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
      h3 ^= 43 - h3 >> 31 & h3;
      w1[wOff + c + 3] = h3;
      w1Out[w1PackOff++] = h0 | h1 << 6;
      w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
      w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
    }
  },
  useHintAndPackW1(wApprox, hRow, w1Out, w1PackOff) {
    const useOne = (idx) => {
      let v = wApprox[idx];
      v = v + (v >> 31 & Q2) | 0;
      v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
      let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
      a1 ^= 43 - a1 >> 31 & a1;
      if (hRow[idx]) {
        let a0 = v - Math.imul(a1, ALPHA_1) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
      }
      return a1;
    };
    for (let c = 0; c < N2; c += 4) {
      const a0 = useOne(c);
      const a1 = useOne(c + 1);
      const a2 = useOne(c + 2);
      const a3 = useOne(c + 3);
      w1Out[w1PackOff++] = a0 | a1 << 6;
      w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
      w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
    }
  },
  lowBitsSubCheck(r0All, rOff, w, cs2, bound) {
    const b1 = bound - 1;
    let bad = 0;
    for (let c = 0; c < N2; c++) {
      let v = w[rOff + c] - centerQ(cs2[c]) | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
      let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
      a1 ^= 43 - a1 >> 31 & a1;
      let a0 = v - Math.imul(a1, ALPHA_1) | 0;
      a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
      bad |= b1 - a0 | b1 + a0;
      r0All[rOff + c] = a0;
    }
    return bad < 0;
  }
}))();
var ALPHA_2 = 2 * GAMMA2_2;
var ROUNDING_2 = /* @__PURE__ */ (() => ({
  highBitsAndPackW1(w, wOff, w1, w1Out, w1PackOff) {
    for (let c = 0; c < N2; c += 2) {
      let v0 = w[wOff + c];
      v0 = v0 + (v0 >> 31 & Q2) | 0;
      v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
      w[wOff + c] = v0;
      const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      w1[wOff + c] = h0;
      let v1 = w[wOff + c + 1];
      v1 = v1 + (v1 >> 31 & Q2) | 0;
      v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
      w[wOff + c + 1] = v1;
      const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      w1[wOff + c + 1] = h1;
      w1Out[w1PackOff++] = h0 | h1 << 4;
    }
  },
  useHintAndPackW1(wApprox, hRow, w1Out, w1PackOff) {
    for (let c = 0; c < N2; c += 2) {
      let v0 = wApprox[c];
      v0 = v0 + (v0 >> 31 & Q2) | 0;
      v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
      let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      if (hRow[c]) {
        let a00 = v0 - Math.imul(a10, ALPHA_2) | 0;
        a00 = a00 - (Q_HALF2 - a00 >> 31 & Q2) | 0;
        a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
      }
      let v1 = wApprox[c + 1];
      v1 = v1 + (v1 >> 31 & Q2) | 0;
      v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
      let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      if (hRow[c + 1]) {
        let a01 = v1 - Math.imul(a11, ALPHA_2) | 0;
        a01 = a01 - (Q_HALF2 - a01 >> 31 & Q2) | 0;
        a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
      }
      w1Out[w1PackOff++] = a10 | a11 << 4;
    }
  },
  lowBitsSubCheck(r0All, rOff, w, cs2, bound) {
    const b1 = bound - 1;
    let bad = 0;
    for (let c = 0; c < N2; c++) {
      let v = w[rOff + c] - centerQ(cs2[c]) | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
      const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      let a0 = v - Math.imul(a1, ALPHA_2) | 0;
      a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
      bad |= b1 - a0 | b1 + a0;
      r0All[rOff + c] = a0;
    }
    return bad < 0;
  }
}))();
var INV_Q = 1 / Q2;
function matRowMul4(w, wOff, A, aRow, z) {
  const a0 = aRow, a1 = aRow + 256, a2 = aRow + 512, a3 = aRow + 768;
  for (let c = 0; c < N2; c++) {
    const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
    w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
  }
}
function matRowMul5(w, wOff, A, aRow, z) {
  const a0 = aRow, a1 = aRow + 256, a2 = aRow + 512, a3 = aRow + 768, a4 = aRow + 1024;
  for (let c = 0; c < N2; c++) {
    const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
    w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
  }
}
function matRowMul7(w, wOff, A, aRow, z) {
  const a0 = aRow, a1 = aRow + 256, a2 = aRow + 512, a3 = aRow + 768, a4 = aRow + 1024, a5 = aRow + 1280, a6 = aRow + 1536;
  for (let c = 0; c < N2; c++) {
    const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
    w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
  }
}
function getDilithium(opts_, coders) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  const { packEta, unpackEta, expandEta, packZ, unpackZ, rounding, matRowMul } = coders;
  const { highBitsAndPackW1, lowBitsSubCheck, useHintAndPackW1 } = rounding;
  const BETA = TAU * ETA;
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = GAMMA2 === GAMMA2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const tailMaskLanes = Z_POLY_BYTES - 544 >>> 3;
  const expandMask = (sp, tpl, kappa, maskBuf, out, outOff) => {
    const { s, t } = sp;
    s.set(tpl);
    const lo8 = unshuffle322(kappa & 65535 | 2031616);
    s[16] ^= lo8 & 65535;
    s[17] ^= lo8 >>> 16;
    let off = 0;
    for (let b = 0; b < 5; b++) {
      _keccakP1600BI(s, t);
      const nLanes = b < 4 ? 17 : tailMaskLanes;
      unpackBILanes(maskBuf, off, s, nLanes);
      off += nLanes << 3;
    }
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge2();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const s1Hat = new Int32Array(L * N2);
      const acc = new Float64Array(N2);
      const t = new Int32Array(N2);
      const t0 = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        initRhoPrimeTpl(sp.tpl, rhoPrime);
        for (let i = 0; i < L; i++)
          expandEta(sp, sp.tpl, i, s1, i * N2);
        for (let i = 0; i < K; i++)
          expandEta(sp, sp.tpl, L + i, s2, i * N2);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward2(s1Hat, i * N2);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N2);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N2);
        initRhoTpl(sp.tpl, rho);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, sp.tpl, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N2);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanSponge2(sp);
        cleanBytes(seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1, acc);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge2();
      const s1Hat = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const acc = new Float64Array(N2);
      const tmp = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N2, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        initRhoTpl(sp.tpl, rho);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, sp.tpl, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N2);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanSponge2(sp);
        cleanBytes(s1Hat, s2, tmp, t1, acc);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N2);
      const s2Hat = new Int32Array(K * N2);
      const t0Hat = new Int32Array(K * N2);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N2, secretKey, off);
          nttForward2(s2Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N2, secretKey, off);
          nttForward2(t0Hat, i * N2);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge2();
      const aLen = K * L * N2;
      const lLen = L * N2;
      const kLen = K * N2;
      const slab = new Int32Array(aLen + 3 * lLen + 2 * kLen + 2 * N2);
      let sOff = 0;
      const A = slab.subarray(sOff, sOff += aLen);
      const y = slab.subarray(sOff, sOff += lLen);
      const zNtt = slab.subarray(sOff, sOff += lLen);
      const w = slab.subarray(sOff, sOff += kLen);
      const cHat = slab.subarray(sOff, sOff += N2);
      const zOut = slab.subarray(sOff, sOff += lLen);
      const tmp = slab.subarray(sOff, sOff += N2);
      const r0All = slab.subarray(sOff, sOff += kLen);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const w1 = new Uint8Array(kLen);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const hintBuf = new Uint8Array(OMEGA + K);
      const zBound1 = GAMMA1 - BETA - 1;
      const r0Bound = GAMMA2 - BETA;
      const gamma2_1 = GAMMA2 - 1;
      try {
        initRhoTpl(sp.tpl, rho);
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, sp.tpl, j, i, A, (i * L + j) * N2);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        initRhoPrimeTpl(sp.tpl, rhoprime);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, sp.tpl, kappa, maskBuf, y, i * N2);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward2(zNtt, i * N2);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N2;
            matRowMul(w, wOff, A, i * L * N2, zNtt);
            nttInverse2(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward2(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N2;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse2(tmp, 0);
            let bad = 0;
            for (let c = 0; c < N2; c++) {
              const zc = centerQ(tmp[c]) + y[zOff + c] | 0;
              bad |= zBound1 - zc | zBound1 + zc;
              zOut[zOff + c] = zc;
            }
            if (bad < 0)
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N2;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse2(tmp, 0);
            if (lowBitsSubCheck(r0All, rOff, w, tmp, r0Bound))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N2;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse2(tmp, 0);
            let bad = 0;
            for (let c = 0; c < N2; c++) {
              const v = centerQ(tmp[c]);
              bad |= gamma2_1 - v | gamma2_1 + v;
              const zSigned = r0All[hOff + c] + v | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  bad = -1;
                else
                  hintBuf[cnt++] = c;
              }
            }
            if (bad < 0)
              continue main_loop;
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N2);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanSponge2(sp);
        cleanBytes(slab, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, w1, cTildeIn, cTilde, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N2);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N2, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N2, GAMMA1 - BETA))
          return false;
        nttForward2(z, i * N2);
      }
      const sp = newSponge2();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N2);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward2(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N2);
      const wApprox = new Int32Array(N2);
      const t1Poly = new Int32Array(N2);
      const hRow = new Uint8Array(N2);
      initRhoTpl(sp.tpl, rho);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N2; c++)
          t1Poly[c] <<= D;
        nttForward2(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, sp.tpl, j, i, acc, z, j * N2);
        for (let c = 0; c < N2; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q2) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
        nttInverse2(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa44 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS2[2],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 32,
  securityLevel: 128
}, {
  packEta: packEta2,
  unpackEta: unpackEta2,
  expandEta: expandEta2,
  packZ: packZ18,
  unpackZ: unpackZ18,
  rounding: ROUNDING_1,
  matRowMul: matRowMul4
}))();
var ml_dsa65 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS2[3],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 48,
  securityLevel: 192
}, {
  packEta: packEta4,
  unpackEta: unpackEta4,
  expandEta: expandEta4,
  packZ: packZ20,
  unpackZ: unpackZ20,
  rounding: ROUNDING_2,
  matRowMul: matRowMul5
}))();
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS2[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}, {
  packEta: packEta2,
  unpackEta: unpackEta2,
  expandEta: expandEta2,
  packZ: packZ20,
  unpackZ: unpackZ20,
  rounding: ROUNDING_2,
  matRowMul: matRowMul7
}))();

// node_modules/@noble/hashes/hmac.js
var _HMAC = class {
  oHash;
  iHash;
  blockLen;
  outputLen;
  canXOF = false;
  finished = false;
  destroyed = false;
  constructor(hash, key) {
    ahash(hash);
    abytes(key, void 0, "key");
    this.iHash = hash.create();
    if (typeof this.iHash.update !== "function")
      throw new Error("expected Hash instance");
    this.blockLen = this.iHash.blockLen;
    this.outputLen = this.iHash.outputLen;
    const blockLen = this.blockLen;
    const pad = new Uint8Array(blockLen);
    let hashedKey;
    let oHash;
    try {
      if (key.length > blockLen) {
        const keyHash = hash.create();
        try {
          hashedKey = new Uint8Array(_checkOutputLength(keyHash.outputLen));
          keyHash.update(key).digestInto(hashedKey);
        } finally {
          keyHash.destroy();
        }
      }
      pad.set(hashedKey ?? key);
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54;
      this.iHash.update(pad);
      this.oHash = oHash = hash.create();
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54 ^ 92;
      oHash.update(pad);
    } catch (error) {
      this.iHash.destroy();
      oHash?.destroy();
      throw error;
    } finally {
      clean(pad);
      if (hashedKey)
        clean(hashedKey);
    }
  }
  update(buf) {
    aexists(this);
    this.iHash.update(buf);
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const buf = out.subarray(0, this.outputLen);
    this.iHash.digestInto(buf);
    this.oHash.update(buf);
    this.oHash.digestInto(buf);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  _cloneInto(to) {
    const existing = to;
    to ||= Object.create(Object.getPrototypeOf(this), {});
    const { oHash, iHash, finished, destroyed, blockLen, outputLen, canXOF } = this;
    to = to;
    to.finished = finished;
    to.destroyed = destroyed;
    to.blockLen = blockLen;
    to.outputLen = outputLen;
    to.canXOF = canXOF;
    to.oHash = oHash._cloneInto(existing?.oHash);
    to.iHash = iHash._cloneInto(existing?.iHash);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
  destroy() {
    this.destroyed = true;
    this.oHash.destroy();
    this.iHash.destroy();
  }
};
var hmac = /* @__PURE__ */ (() => {
  const hmac_ = ((hash, key, message) => _hashOnce(new _HMAC(hash, key), message));
  hmac_.create = (hash, key) => new _HMAC(hash, key);
  return hmac_;
})();

// node_modules/@noble/hashes/sha2.js
var SHA256_K2 = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Int32Array(64),
  Math.cbrt,
  -366505483
);
var SHA256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
var sha256OneShotBusy = false;
function setBig32(out, pos, word) {
  out[pos] = word >>> 24;
  out[pos + 1] = word >>> 16;
  out[pos + 2] = word >>> 8;
  out[pos + 3] = word;
}
var SHA256_S = /* @__PURE__ */ new Int32Array(8);
function sha256Compress2(S, W) {
  let A = S[0], B = S[1], C = S[2], D2 = S[3], E = S[4], F3 = S[5], G = S[6], H = S[7];
  let T1 = 0, T2 = 0;
  for (let i = 0; i < 64; i += 2) {
    const j = i & 15;
    let w0 = W[j];
    if (i >= 16) {
      const W15 = W[j + 1 & 15], W2 = W[j + 14 & 15];
      w0 = (w0 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j] = w0;
    }
    T1 = ((H + SHA256_K2[i] | 0) + w0 | 0) + (G ^ E & (F3 ^ G)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H = G;
    G = F3;
    F3 = E;
    E = D2 + T1 | 0;
    D2 = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
    const j1 = i + 1 & 15;
    let w1 = W[j1];
    if (i >= 16) {
      const W15 = W[j1 + 1 & 15], W2 = W[j1 + 14 & 15];
      w1 = (w1 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j1 + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j1] = w1;
    }
    T1 = ((H + SHA256_K2[i + 1] | 0) + w1 | 0) + (G ^ E & (F3 ^ G)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H = G;
    G = F3;
    F3 = E;
    E = D2 + T1 | 0;
    D2 = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
  }
  S[0] = A + S[0] | 0;
  S[1] = B + S[1] | 0;
  S[2] = C + S[2] | 0;
  S[3] = D2 + S[3] | 0;
  S[4] = E + S[4] | 0;
  S[5] = F3 + S[5] | 0;
  S[6] = G + S[6] | 0;
  S[7] = H + S[7] | 0;
}
function sha256OneShotCore(input, len, IV, outputLen, W, S) {
  S.set(IV);
  for (let start = 0; ; start += 64) {
    const blockLen = Math.min(64, Math.max(0, len - start));
    let pos = 0;
    for (; pos + 4 <= blockLen; pos += 4) {
      const offset = start + pos;
      W[pos >>> 2] = input[offset] << 24 | input[offset + 1] << 16 | input[offset + 2] << 8 | input[offset + 3];
    }
    for (let i = pos >>> 2; i < 16; i++)
      W[i] = 0;
    let word = 0;
    let shift = 24;
    for (; pos < blockLen; pos++, shift -= 8)
      word |= input[start + pos] << shift;
    if (len >= start && blockLen < 64)
      W[pos >>> 2] = word | 128 << shift;
    const last = len - start < 56;
    if (last)
      W[15] = len * 8;
    sha256Compress2(S, W);
    if (last)
      break;
  }
  const out = new Uint8Array(outputLen);
  for (let pos = 0; pos < outputLen; pos += 4)
    setBig32(out, pos, S[pos >>> 2]);
  return out;
}
function sha256HashOneShot(input, len, IV, outputLen) {
  const shared = !sha256OneShotBusy;
  const W = shared ? SHA256_W : new Int32Array(16);
  const S = shared ? SHA256_S : new Int32Array(8);
  if (shared)
    sha256OneShotBusy = true;
  try {
    return sha256OneShotCore(input, len, IV, outputLen, W, S);
  } finally {
    for (let i = 0; i < 16; i++)
      W[i] = 0;
    for (let i = 0; i < 8; i++)
      S[i] = 0;
    if (shared)
      sha256OneShotBusy = false;
  }
}
function sha256Wrap(stateful, IV) {
  const outputLen = stateful.outputLen;
  return _wrapShortHash(stateful, 119, (input, len) => sha256HashOneShot(input, len, IV, outputLen));
}
var SHA2_32B = class extends HashMD {
  // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
  S;
  constructor(outputLen, IV) {
    super(64, outputLen, 8, false);
    const S = new Int32Array(8);
    S.set(IV);
    this.S = S;
  }
  get() {
    return this.S;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getInt32(offset, false);
    sha256Compress2(this.S, SHA256_W);
  }
  roundClean() {
    for (let i = 0; i < 16; i++)
      SHA256_W[i] = 0;
  }
  destroy() {
    this.destroyed = true;
    this.buffer.fill(0);
    for (let i = 0; i < 8; i++)
      this.S[i] = 0;
  }
};
var _SHA256 = class extends SHA2_32B {
  constructor() {
    super(32, SHA256_IV);
  }
};
var SHA512_K = /* @__PURE__ */ (() => {
  const K = new Uint32Array(160);
  const big = BigInt;
  const _2n = big(2);
  const _3n = big(3);
  const _2_32n = big(2 ** 32);
  for (let p = 2, i = 0; i < 160; p++) {
    let d = 2;
    while (p % d)
      d++;
    if (d < p)
      continue;
    const n = big(p) << big(192);
    let y = big(Math.ceil(Math.cbrt(p) * 2 ** 40)) << big(24);
    let x;
    do {
      x = y;
      y = (_2n * x + n / (x * x)) / _3n;
    } while (y < x);
    K[i++] = Number(x / _2_32n);
    K[i++] = Number(x % _2_32n);
  }
  return K;
})();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(16);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(16);
var SHA512_S = /* @__PURE__ */ new Int32Array(16);
var sha512OneShotBusy = false;
function sha512Compress(S, Wh, Wl) {
  let Ah = S[0] | 0;
  let Al = S[1] | 0;
  let Bh = S[2] | 0;
  let Bl = S[3] | 0;
  let Ch = S[4] | 0;
  let Cl = S[5] | 0;
  let Dh = S[6] | 0;
  let Dl = S[7] | 0;
  let Eh = S[8] | 0;
  let El = S[9] | 0;
  let Fh = S[10] | 0;
  let Fl = S[11] | 0;
  let Gh = S[12] | 0;
  let Gl = S[13] | 0;
  let Hh = S[14] | 0;
  let Hl = S[15] | 0;
  for (let i = 0; i < 80; i++) {
    const j = i & 15;
    if (i >= 16) {
      const xh = Wh[j + 1 & 15];
      const xl = Wl[j + 1 & 15];
      const yh = Wh[j + 14 & 15];
      const yl = Wl[j + 14 & 15];
      const s0h = xh >>> 1 ^ xl << 31 ^ xh >>> 8 ^ xl << 24 ^ xh >>> 7;
      const s0l = xh << 31 ^ xl >>> 1 ^ xh << 24 ^ xl >>> 8 ^ xh << 25 ^ xl >>> 7;
      const s1h = yh >>> 19 ^ yl << 13 ^ yh << 3 ^ yl >>> 29 ^ yh >>> 6;
      const s1l = yh << 13 ^ yl >>> 19 ^ yh >>> 29 ^ yl << 3 ^ yh << 26 ^ yl >>> 6;
      const lo = Wl[j + 9 & 15] + Wl[j] + (s0l >>> 0) + (s1l >>> 0);
      Wh[j] = Wh[j + 9 & 15] + Wh[j] + s0h + s1h + (lo / 2 ** 32 | 0);
      Wl[j] = lo;
    }
    const S1h = Eh >>> 14 ^ El << 18 ^ Eh >>> 18 ^ El << 14 ^ Eh << 23 ^ El >>> 9;
    const S1l = Eh << 18 ^ El >>> 14 ^ Eh << 14 ^ El >>> 18 ^ Eh >>> 9 ^ El << 23;
    const t1l = (Hl >>> 0) + SHA512_K[2 * i + 1] + Wl[j] + ((Gl ^ El & (Fl ^ Gl)) >>> 0) + (S1l >>> 0);
    const T1h = Hh + SHA512_K[2 * i] + Wh[j] + (Gh ^ Eh & (Fh ^ Gh)) + S1h;
    const S0h = Ah >>> 28 ^ Al << 4 ^ Ah << 30 ^ Al >>> 2 ^ Ah << 25 ^ Al >>> 7;
    const S0l = Ah << 4 ^ Al >>> 28 ^ Ah >>> 2 ^ Al << 30 ^ Ah >>> 7 ^ Al << 25;
    const MAJh = Ah & Bh ^ Ch & (Ah ^ Bh);
    const MAJl = Al & Bl ^ Cl & (Al ^ Bl);
    Hh = Gh;
    Hl = Gl;
    Gh = Fh;
    Gl = Fl;
    Fh = Eh;
    Fl = El;
    const el = (Dl >>> 0) + t1l;
    Eh = Dh + T1h + (el / 2 ** 32 | 0) | 0;
    El = el | 0;
    Dh = Ch;
    Dl = Cl;
    Ch = Bh;
    Cl = Bl;
    Bh = Ah;
    Bl = Al;
    const al = t1l + (S0l >>> 0) + (MAJl >>> 0);
    Ah = T1h + S0h + MAJh + (al / 2 ** 32 | 0) | 0;
    Al = al | 0;
  }
  let l = (S[1] >>> 0) + (Al >>> 0);
  S[0] += Ah + (l / 2 ** 32 | 0);
  S[1] = l;
  l = (S[3] >>> 0) + (Bl >>> 0);
  S[2] += Bh + (l / 2 ** 32 | 0);
  S[3] = l;
  l = (S[5] >>> 0) + (Cl >>> 0);
  S[4] += Ch + (l / 2 ** 32 | 0);
  S[5] = l;
  l = (S[7] >>> 0) + (Dl >>> 0);
  S[6] += Dh + (l / 2 ** 32 | 0);
  S[7] = l;
  l = (S[9] >>> 0) + (El >>> 0);
  S[8] += Eh + (l / 2 ** 32 | 0);
  S[9] = l;
  l = (S[11] >>> 0) + (Fl >>> 0);
  S[10] += Fh + (l / 2 ** 32 | 0);
  S[11] = l;
  l = (S[13] >>> 0) + (Gl >>> 0);
  S[12] += Gh + (l / 2 ** 32 | 0);
  S[13] = l;
  l = (S[15] >>> 0) + (Hl >>> 0);
  S[14] += Hh + (l / 2 ** 32 | 0);
  S[15] = l;
}
function sha512PaddedWord(input, len, pos) {
  if (pos + 4 <= len)
    return input[pos] << 24 | input[pos + 1] << 16 | input[pos + 2] << 8 | input[pos + 3];
  let word = 0;
  for (let k = 0; k < 4 && pos + k <= len; k++)
    word |= (pos + k < len ? input[pos + k] : 128) << 24 - 8 * k;
  return word;
}
function sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl) {
  S.set(IV);
  const end = len < 112 ? 128 : 256;
  for (let block = 0; block < end; block += 128) {
    for (let i = 0; i < 16; i++) {
      Wh[i] = sha512PaddedWord(input, len, block + i * 8);
      Wl[i] = sha512PaddedWord(input, len, block + i * 8 + 4);
    }
    if (block + 128 === end)
      Wl[15] = len * 8;
    sha512Compress(S, Wh, Wl);
  }
  const out = new Uint8Array(outputLen);
  for (let pos = 0; pos < outputLen; pos += 4)
    setBig32(out, pos, S[pos >>> 2]);
  return out;
}
function sha512HashOneShot(input, len, IV, outputLen) {
  const shared = !sha512OneShotBusy;
  const S = shared ? SHA512_S : new Int32Array(16);
  const Wh = shared ? SHA512_W_H : new Uint32Array(16);
  const Wl = shared ? SHA512_W_L : new Uint32Array(16);
  if (shared)
    sha512OneShotBusy = true;
  try {
    return sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl);
  } finally {
    clean(S, Wh, Wl);
    if (shared)
      sha512OneShotBusy = false;
  }
}
function sha512Wrap(stateful, IV) {
  const outputLen = stateful.outputLen;
  return _wrapShortHash(stateful, 239, (input, len) => sha512HashOneShot(input, len, IV, outputLen));
}
var SHA2_64B = class extends HashMD {
  // Chaining value as sixteen high/low u32 halves: Ah, Al, Bh, Bl, ..., Hh, Hl. The shared
  // compressor updates it in place, so `process()` copies no state in or out. Int32Array matches
  // the compressor's other callers (one element type at every call site).
  S;
  constructor(outputLen, IV) {
    super(128, outputLen, 16, false);
    this.S = new Int32Array(IV);
  }
  get() {
    return this.S;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 8) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset + 4);
    }
    sha512Compress(this.S, SHA512_W_H, SHA512_W_L);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    this.destroyed = true;
    clean(this.buffer, this.S);
  }
};
var _SHA512 = class extends SHA2_64B {
  constructor() {
    super(64, SHA512_IV);
  }
};
var sha256 = /* @__PURE__ */ sha256Wrap(
  /* @__PURE__ */ _createHasher(() => new _SHA256(), /* @__PURE__ */ oidNist(1)),
  SHA256_IV
);
var sha512 = /* @__PURE__ */ sha512Wrap(
  /* @__PURE__ */ _createHasher(() => new _SHA512(), /* @__PURE__ */ oidNist(3)),
  SHA512_IV
);

// node_modules/@noble/post-quantum/slh-dsa.js
var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
var PARAMS3 = /* @__PURE__ */ (() => Object.freeze({
  "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
  "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
  "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
  "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
  "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
  "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
}))();
var AddressType = /* @__PURE__ */ Object.freeze({
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6
});
var base2b = (outLen, b) => {
  if (b < 1 || b > 25)
    throw new Error(`base2b: expected 1 <= b <= 25, got ${b}`);
  const mask = getMask(b);
  return (bytes, baseB = new Uint32Array(outLen)) => {
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = total << 8 | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = total >>> bits & mask;
    }
    return baseB;
  };
};
var _1n = /* @__PURE__ */ BigInt(1);
var _8n = /* @__PURE__ */ BigInt(8);
var _0xffn = /* @__PURE__ */ BigInt(255);
function getMaskBig(bits) {
  return (_1n << BigInt(bits)) - _1n;
}
function bytesToBigIntBE(bytes, off, len) {
  let n = BigInt(0);
  for (let i = 0; i < len; i++)
    n = n << _8n | BigInt(bytes[off + i]);
  return n;
}
function gen(opts, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N3, W, H, D: D2, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16 && W !== 4 && W !== 8)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = Math.log2(W);
  const WOTS_LEN1 = Math.ceil(8 * N3 / WOTS_LOGW);
  const WOTS_LEN2 = Math.ceil((32 - Math.clz32(WOTS_LEN1 * (W - 1))) / WOTS_LOGW);
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N3;
  const AUTH_BYTES = TREE_HEIGHT * N3;
  const FORS_TREE_BYTES = (A + 1) * N3;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N3 + FORS_BYTES + D2 * HT_LAYER_BYTES;
  const PK_LEN = 2 * N3;
  const SK_LEN = 4 * N3;
  const SEED_LEN = 3 * N3;
  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP = isComp ? 10 : 20;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const setTree = (addr, tree) => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n)
      addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr, index) => writeWordBE(addr, OFFSET_TREE_INDEX, index);
  const setKeypair = (addr, kp) => writeWordBE(addr, OFFSET_KP, kp);
  const copySubtree = (dst, src) => {
    for (let i = 0; i < SUBTREE_LEN; i++)
      dst[i] = src[i];
  };
  const copyKeypairAddr = (dst, src) => {
    copySubtree(dst, src);
    setKeypair(dst, readWordBE(src, OFFSET_KP));
  };
  const messageDigits = base2b(WOTS_LEN1, WOTS_LOGW);
  const chainLengthsInto = (msg, out) => {
    messageDigits(msg, out);
    let csum = 0;
    for (let i = 0; i < WOTS_LEN1; i++)
      csum += W - 1 - out[i];
    for (let i = WOTS_LEN - 1; i >= WOTS_LEN1; i--, csum >>>= WOTS_LOGW)
      out[i] = csum & W - 1;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil(A * K / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
  const hashMessage = (R, pk, msg, context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };
  const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff, prfOut, prfOff) => {
    const maxIdx = (1 << A) - 1;
    const { forsLeafInto, thash2Into } = context;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      forsLeafInto(current, N3, leafAddr, idx === leafIdx ? prfOut : null, prfOff);
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if ((i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N3, N3);
        thash2Into(current, N3, current, treeAddr);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff, skipRoot = false) => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const { wotsChainGen, wotsChainSigOnly, thash2Into } = context;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (isTarget && skipRoot) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainSigOnly(sigWotsOut, sigWotsOff + i * N3, leafAddr, wotsSteps[i]);
        }
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(wotsPk, i * N3, isTarget ? sigWotsOut : null, sigWotsOff + i * N3, leafAddr, isTarget ? wotsSteps[i] : -1);
        }
        copyN(current, N3, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N3);
      }
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          if (!skipRoot)
            copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if (authOut !== null && (i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        if (skipRoot && i >> 1 === l >> 1)
          continue;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N3, N3);
        thash2Into(current, N3, current, treeAddr);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
    const { thash2Into } = context;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N3, leaf, leafOff, N3);
      copyN(buffer, 0, authSrc, authOff, N3);
    } else {
      copyN(buffer, 0, leaf, leafOff, N3);
      copyN(buffer, N3, authSrc, authOff, N3);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N3;
      if ((leafIdx & 1) !== 0) {
        thash2Into(buffer, N3, buffer, addr);
        copyN(buffer, 0, authSrc, aOff, N3);
      } else {
        thash2Into(buffer, 0, buffer, addr);
        copyN(buffer, N3, authSrc, aOff, N3);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    thash2Into(out, outOff, buffer, addr);
  };
  const signCore = (msg, sk, opts2) => {
    opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
    abytesDoc(sk, SK_LEN, "secretKey");
    const skSeed = sk.subarray(0, N3);
    const skPRF = sk.subarray(N3, 2 * N3);
    const pk = sk.subarray(2 * N3, SK_LEN);
    const pkSeed = pk.subarray(0, N3);
    const { extraEntropy } = opts2;
    const ownRand = extraEntropy === void 0;
    const random = extraEntropy === false ? pkSeed : ownRand ? randomBytes2(N3) : abytesDoc(extraEntropy, N3);
    const context = getContext(pkSeed, skSeed);
    const wotsAddr = new Uint8Array(ADDR_BYTES);
    const forsLeaf = new Uint8Array(ADDR_BYTES);
    const forsTreeAddr = new Uint8Array(ADDR_BYTES);
    const forsPkAddr = new Uint8Array(ADDR_BYTES);
    const treeAddr = new Uint8Array(ADDR_BYTES);
    const leafAddr = new Uint8Array(ADDR_BYTES);
    const pkAddr = new Uint8Array(ADDR_BYTES);
    const forsRoots = new Uint8Array(K * N3);
    const forsStack = new Uint8Array(A * N3);
    const htStack = new Uint8Array(AUTH_BYTES);
    const current = new Uint8Array(2 * N3);
    const wotsPk = new Uint8Array(WOTS_BYTES);
    const wotsSteps = new Uint32Array(WOTS_LEN);
    const root = new Uint8Array(N3);
    let indices;
    let R;
    try {
      const SIG = new Uint8Array(SIG_LEN);
      R = context.PRFmsg(skPRF, random, msg);
      SIG.set(R, 0);
      let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
      wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
      setTree(wotsAddr, tree);
      setKeypair(wotsAddr, leafIdx);
      copyKeypairAddr(forsLeaf, wotsAddr);
      copyKeypairAddr(forsTreeAddr, wotsAddr);
      indices = messageToIndices(md);
      let sigOff = N3;
      forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
      for (let i = 0; i < K; i++) {
        const idxOffset = i << A;
        const prfOff = sigOff;
        sigOff += N3;
        forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N3, SIG, prfOff);
        sigOff += A * N3;
      }
      copyKeypairAddr(forsPkAddr, wotsAddr);
      forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
      root.set(context.thashN(K, forsRoots, forsPkAddr));
      treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
      for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
        treeAddr[OFFSET_LAYER] = i;
        setTree(treeAddr, tree);
        copySubtree(wotsAddr, treeAddr);
        setKeypair(wotsAddr, leafIdx);
        chainLengthsInto(root, wotsSteps);
        merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0, i === D2 - 1);
        sigOff += HT_LAYER_BYTES;
        leafIdx = Number(tree & BigInt(LEAF_MASK));
      }
      return SIG;
    } finally {
      context.clean();
      if (ownRand)
        random.fill(0);
      cleanBytes(R, indices, wotsAddr, forsLeaf, forsTreeAddr, forsPkAddr, treeAddr, leafAddr, pkAddr, forsRoots, forsStack, htStack, current, wotsPk, wotsSteps, root);
    }
  };
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N3
    }),
    keygen(seed) {
      const ownSeed = seed === void 0;
      if (!ownSeed)
        abytesDoc(seed, SEED_LEN, "seed");
      const s = ownSeed ? randomBytes2(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N3);
      const secretPRF = s.subarray(N3, 2 * N3);
      const publicSeed = s.subarray(2 * N3, SEED_LEN);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      try {
        topTreeAddr[OFFSET_LAYER] = D2 - 1;
        wotsAddr[OFFSET_LAYER] = D2 - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N3);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N3);
        secretKey.set(publicKey, 2 * N3);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        cleanBytes(topTreeAddr, wotsAddr, leafAddr, pkAddr, wotsPk, stack, current);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      return Uint8Array.from(secretKey.subarray(2 * N3, SK_LEN));
    },
    sign: (msg, sk, opts2 = {}) => signCore(msg, sk, opts2),
    verify: (sig, msg, publicKey, opts2 = {}) => {
      validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const pkSeed = publicKey.subarray(0, N3);
      const pubRoot = publicKey.subarray(N3, PK_LEN);
      const context = getContext(pkSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N3);
      const leafBuf = new Uint8Array(N3);
      const root = new Uint8Array(N3);
      try {
        const random = sig.subarray(0, N3);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const { thash1Into, wotsChainVer } = context;
        let sigOff = N3;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          sigOff += N3;
          computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N3);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          for (let j = 0; j < WOTS_LEN; j++) {
            wotsAddr[OFFSET_CHAIN_ADDR] = j;
            wotsChainVer(wotsPk, j * N3, sig, sigOff + j * N3, wotsAddr, wotsSteps[j]);
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
        }
      });
    }
  });
}
var genShake2 = () => (opts) => (pubSeed, skSeed) => {
  const { N: N3 } = opts;
  const chainEnd = opts.W - 1;
  const nLanes = N3 >>> 3;
  const nWords = N3 >>> 2;
  const inpWord = nWords + 8;
  const h0 = shake256.create({}).update(pubSeed);
  const h0tmp = h0.clone();
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const thashOut = new Uint8Array(N3);
  const prfOut = new Uint8Array(N3);
  const tpl1 = new Int32Array(50);
  initLCState(tpl1);
  xorBytesBI(tpl1, 0, pubSeed, 0, nLanes);
  const pad1Word = inpWord + nWords;
  tpl1[pad1Word] ^= 7;
  tpl1[pad1Word + 1] ^= 3;
  tpl1[33] ^= 2147483648 | 0;
  const tplPrf = tpl1.slice();
  if (skSeed)
    xorBytesBI(tplPrf, inpWord, skSeed, 0, nLanes);
  const tpl2 = new Int32Array(50);
  initLCState(tpl2);
  xorBytesBI(tpl2, 0, pubSeed, 0, nLanes);
  const pad2Word = inpWord + (nWords << 1);
  tpl2[pad2Word] ^= 7;
  tpl2[pad2Word + 1] ^= 3;
  tpl2[33] ^= 2147483648 | 0;
  const chainTpl = new Int32Array(50);
  const run1 = (tpl, addr, inp, inpOff = 0, lanes = nLanes) => {
    s.set(tpl);
    xorBytesBI(s, nWords, addr, 0, 4);
    if (inp)
      xorBytesBI(s, inpWord, inp, inpOff, lanes);
    _keccakP1600BI(s, t);
  };
  const thash = (blocks, input, addr) => {
    const len = blocks * N3;
    if (blocks === 1) {
      run1(tpl1, addr, input, 0, nLanes);
      writeBIState(thashOut, 0, s, nLanes);
      return thashOut;
    }
    if (blocks === 2) {
      run1(tpl2, addr, input, 0, nLanes << 1);
      writeBIState(thashOut, 0, s, nLanes);
      return thashOut;
    }
    h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
    return thashOut;
  };
  const runWotsChainBI = (pkOut, pkOff, sigOut, sigOff, addr, start, end, sigStep, sigIn, sigInOff) => {
    let c0, c1, c2, c3;
    let c4 = 0, c5 = 0, c6 = 0, c7 = 0;
    if (sigIn !== null) {
      if (start >= end) {
        copyN(pkOut, pkOff, sigIn, sigInOff, N3);
        return;
      }
      addr[31] = 0;
      s.fill(0);
      xorBytesBI(s, 0, sigIn, sigInOff, nLanes);
      c0 = s[0];
      c1 = s[1];
      c2 = s[2];
      c3 = s[3];
      if (nLanes >= 3) {
        c4 = s[4];
        c5 = s[5];
      }
      if (nLanes === 4) {
        c6 = s[6];
        c7 = s[7];
      }
    } else {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      run1(tplPrf, addr);
      c0 = s[0];
      c1 = s[1];
      c2 = ~s[2];
      c3 = ~s[3];
      if (nLanes >= 3) {
        c4 = s[4];
        c5 = s[5];
      }
      if (nLanes === 4) {
        c6 = s[6];
        c7 = s[7];
      }
      if (sigStep === 0 && sigOut !== null)
        writeBIState(sigOut, sigOff, s, nLanes);
      addr[19] = AddressType.WOTS;
    }
    if (start < end) {
      chainTpl.set(tpl1);
      xorBytesBI(chainTpl, nWords, addr, 0, 4);
      const kWord = nWords + 6;
      for (let k = start; k < end; k++) {
        s.set(chainTpl);
        s[kWord] ^= (k & 1) << 28 | (k & 4) << 27;
        s[kWord + 1] ^= (k & 2) << 27 | (k & 8) << 26;
        s[inpWord] ^= c0;
        s[inpWord + 1] ^= c1;
        s[inpWord + 2] ^= c2;
        s[inpWord + 3] ^= c3;
        if (nLanes >= 3) {
          s[inpWord + 4] ^= c4;
          s[inpWord + 5] ^= c5;
        }
        if (nLanes === 4) {
          s[inpWord + 6] ^= c6;
          s[inpWord + 7] ^= c7;
        }
        _keccakP1600BI(s, t);
        c0 = s[0];
        c1 = s[1];
        c2 = ~s[2];
        c3 = ~s[3];
        if (nLanes >= 3) {
          c4 = s[4];
          c5 = s[5];
        }
        if (nLanes === 4) {
          c6 = s[6];
          c7 = s[7];
        }
        if (k + 1 === sigStep && sigOut !== null)
          writeBIState(sigOut, sigOff, s, nLanes);
      }
    }
    if (pkOut !== null)
      writeBIState(pkOut, pkOff, s, nLanes);
  };
  return {
    PRFaddr: (addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      run1(tplPrf, addr);
      writeBIState(prfOut, 0, s, nLanes);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      run1(tplPrf, addr);
      writeBIState(out, outOff, s, nLanes);
    },
    PRFmsg: (skPRF, random, msg) => {
      return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N3);
    },
    Hmsg: (R, pk, m, outLen) => {
      return shake256.create({}).update(R.subarray(0, N3)).update(pk).update(m).xof(outLen);
    },
    thash1: thash.bind(null, 1),
    thashN: thash,
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      run1(tpl1, addr, inp, inpOff, nLanes);
      writeBIState(out, outOff, s, nLanes);
    },
    thash2Into: (out, outOff, inp, addr) => {
      run1(tpl2, addr, inp, 0, nLanes << 1);
      writeBIState(out, outOff, s, nLanes);
    },
    forsLeafInto: (out, outOff, addr, prfOutTarget = null, prfOff = 0) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[19] = AddressType.FORSPRF;
      run1(tplPrf, addr);
      const c0 = s[0];
      const c1 = s[1];
      const c2 = ~s[2];
      const c3 = ~s[3];
      const c4 = nLanes >= 3 ? s[4] : 0;
      const c5 = nLanes >= 3 ? s[5] : 0;
      const c6 = nLanes === 4 ? s[6] : 0;
      const c7 = nLanes === 4 ? s[7] : 0;
      if (prfOutTarget !== null)
        writeBIState(prfOutTarget, prfOff, s, nLanes);
      addr[19] = AddressType.FORSTREE;
      s.set(tpl1);
      xorBytesBI(s, nWords, addr, 0, 4);
      s[inpWord] ^= c0;
      s[inpWord + 1] ^= c1;
      s[inpWord + 2] ^= c2;
      s[inpWord + 3] ^= c3;
      if (nLanes >= 3) {
        s[inpWord + 4] ^= c4;
        s[inpWord + 5] ^= c5;
      }
      if (nLanes === 4) {
        s[inpWord + 6] ^= c6;
        s[inpWord + 7] ^= c7;
      }
      _keccakP1600BI(s, t);
      writeBIState(out, outOff, s, nLanes);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => runWotsChainBI(pkOut, pkOff, sigOut, sigOff, addr, 0, chainEnd, sigStep, null, 0),
    wotsChainSigOnly: (sigOut, sigOff, addr, steps) => runWotsChainBI(sigOut, sigOff, null, 0, addr, 0, steps, -1, null, 0),
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => runWotsChainBI(pkOut, pkOff, null, 0, addr, start, chainEnd, -1, sigIn, sigOff),
    clean: () => {
      h0.destroy();
      h0tmp.destroy();
      cleanBytes(s, t, tpl1, tplPrf, tpl2, chainTpl, thashOut, prfOut);
    }
  };
};
var SHAKE_SIMPLE = /* @__PURE__ */ (() => Object.freeze({ isCompressed: false, getContext: genShake2() }))();
var slh_dsa_shake_128f = /* @__PURE__ */ (() => gen(PARAMS3["128f"], SHAKE_SIMPLE))();
var slh_dsa_shake_192f = /* @__PURE__ */ (() => gen(PARAMS3["192f"], SHAKE_SIMPLE))();
var slh_dsa_shake_256f = /* @__PURE__ */ (() => gen(PARAMS3["256f"], SHAKE_SIMPLE))();
var FastSHA256 = class {
  S;
  initS;
  W;
  prfW;
  sk5Lo;
  words;
  bits1;
  hasSk;
  chainEnd;
  constructor(pubSeed, N3, W, skSeed) {
    this.chainEnd = W - 1;
    this.words = N3 >>> 2;
    this.bits1 = (86 + N3) * 8;
    this.initS = sha256Midstate(pubSeed, this.words);
    this.S = new Int32Array(8);
    this.W = new Int32Array(16);
    this.prfW = new Int32Array(16);
    this.sk5Lo = 0;
    this.hasSk = skSeed !== void 0;
    if (skSeed !== void 0) {
      packAdrs22Bytes(this.prfW, null, skSeed, 0, this.words, this.bits1);
      this.sk5Lo = this.prfW[5] & 65535;
    }
  }
  loadInit() {
    copyState8(this.S, this.initS);
    return this.S;
  }
  compressPrf(addr) {
    if (!this.hasSk)
      throw new Error("No sk seed");
    const { prfW } = this;
    prfW[0] = readWordBE(addr, 0);
    prfW[1] = readWordBE(addr, 4);
    prfW[2] = readWordBE(addr, 8);
    prfW[3] = readWordBE(addr, 12);
    prfW[4] = readWordBE(addr, 16);
    prfW[5] = addr[20] << 24 | addr[21] << 16 | this.sk5Lo;
    const S = this.loadInit();
    sha256Compress(S, prfW);
    return S;
  }
  prfInto(out, outOff, addr) {
    writeWordsBE(out, outOff, this.compressPrf(addr), this.words);
  }
  thash1Into(out, outOff, inp, inpOff, addr) {
    packAdrs22Bytes(this.W, addr, inp, inpOff, this.words, this.bits1);
    const S = this.loadInit();
    sha256Compress(S, this.W);
    writeWordsBE(out, outOff, S, this.words);
  }
  // Only used for N = 16, where 22 + 32 = 54 <= 55 fits in 1 SHA-256 block.
  thash2Into16(out, outOff, inp, addr) {
    packAdrs22Bytes(this.W, addr, inp, 0, 8, 944);
    const S = this.loadInit();
    sha256Compress(S, this.W);
    writeWordsBE(out, outOff, S, 4);
  }
  forsLeafInto(out, outOff, addr, prfOut = null, prfOff = 0) {
    addr[9] = AddressType.FORSPRF;
    const S0 = this.compressPrf(addr);
    if (prfOut !== null)
      writeWordsBE(prfOut, prfOff, S0, this.words);
    addr[9] = AddressType.FORSTREE;
    packAdrs22Words(this.W, addr, S0, this.words, this.bits1);
    const S = this.loadInit();
    sha256Compress(S, this.W);
    writeWordsBE(out, outOff, S, this.words);
  }
  runWotsLoop(pkOut, pkOff, sigOut, sigOff, addr, start, end, sigStep, S) {
    const { W, words } = this;
    packAdrs22Words(W, addr, S, words, this.bits1);
    const a5Base = addr[20] << 24;
    if (sigStep === 0 && sigOut !== null)
      writeWordsBE(sigOut, sigOff, S, words);
    for (let k = start; k < end; k++) {
      let prev = a5Base | k << 16;
      for (let i = 0; i < words; i++) {
        const w = S[i];
        W[5 + i] = prev | w >>> 16;
        prev = w << 16;
      }
      W[5 + words] = prev | 32768;
      this.loadInit();
      sha256Compress(S, W);
      if (k + 1 === sigStep && sigOut !== null)
        writeWordsBE(sigOut, sigOff, S, words);
    }
    if (pkOut !== null)
      writeWordsBE(pkOut, pkOff, S, words);
  }
  wotsChainGen(pkOut, pkOff, sigOut, sigOff, addr, sigStep) {
    addr[21] = 0;
    addr[9] = AddressType.WOTSPRF;
    const S = this.compressPrf(addr);
    addr[9] = AddressType.WOTS;
    this.runWotsLoop(pkOut, pkOff, sigOut, sigOff, addr, 0, this.chainEnd, sigStep, S);
  }
  wotsChainSigOnly(sigOut, sigOff, addr, steps) {
    addr[21] = 0;
    addr[9] = AddressType.WOTSPRF;
    const S = this.compressPrf(addr);
    addr[9] = AddressType.WOTS;
    if (steps === 0) {
      writeWordsBE(sigOut, sigOff, S, this.words);
      return;
    }
    this.runWotsLoop(sigOut, sigOff, null, 0, addr, 0, steps, -1, S);
  }
  wotsChainVer(pkOut, pkOff, sigIn, sigOff, addr, start) {
    const { S, words } = this;
    if (start >= this.chainEnd) {
      copyN(pkOut, pkOff, sigIn, sigOff, words << 2);
      return;
    }
    for (let i = 0; i < words; i++)
      S[i] = readWordBE(sigIn, sigOff + (i << 2));
    this.runWotsLoop(pkOut, pkOff, null, 0, addr, start, this.chainEnd, -1, S);
  }
  clean() {
    cleanBytes(this.S, this.initS, this.W, this.prfW);
    this.sk5Lo = 0;
  }
};
var FastSHA512 = class extends _SHA512 {
  initS;
  blk;
  blkView;
  N;
  words;
  len2;
  bits2Hi;
  bits2Lo;
  constructor(pubSeed, N3) {
    super();
    this.N = N3;
    this.words = N3 >>> 2;
    this.len2 = 22 + 2 * N3;
    const bits2 = (128 + this.len2) * 8;
    this.bits2Hi = bits2 >>> 8;
    this.bits2Lo = bits2 & 255;
    this.initS = new Int32Array(16);
    this.blk = new Uint8Array(128);
    this.blkView = new DataView(this.blk.buffer);
    this.blk.set(pubSeed, 0);
    this.process(this.blkView, 0);
    this.initS.set(this.S);
    this.roundClean();
    this.blk.fill(0);
  }
  thash2Into(out, outOff, inp, addr) {
    const { S, initS, blk, blkView, len2, N: N3 } = this;
    for (let i = 0; i < 16; i++)
      S[i] = initS[i];
    for (let i = 0; i < 22; i++)
      blk[i] = addr[i];
    const n2 = N3 << 1;
    for (let i = 0; i < n2; i++)
      blk[22 + i] = inp[i];
    blk[len2] = 128;
    for (let i = len2 + 1; i < 126; i++)
      blk[i] = 0;
    blk[126] = this.bits2Hi;
    blk[127] = this.bits2Lo;
    this.process(blkView, 0);
    writeWordsBE(out, outOff, S, this.words);
  }
  clean() {
    cleanBytes(this.initS, this.blk);
    this.roundClean();
    this.destroy();
  }
};
var genSha = (h1, mkFast512) => (opts) => (pub_seed, sk_seed) => {
  const { N: N3 } = opts;
  const fast256 = new FastSHA256(pub_seed, N3, opts.W, sk_seed);
  const fast512 = mkFast512 ? mkFast512(pub_seed, N3) : null;
  const h1ps = h1.create().update(pub_seed).update(new Uint8Array(h1.blockLen - N3));
  const h1tmp = h1ps.clone();
  const h0out = new Uint8Array(N3);
  const h1out = new Uint8Array(h1.outputLen);
  const prfOut = new Uint8Array(N3);
  const h1outN = h1out.subarray(0, N3);
  const counterB = new Uint8Array(4);
  function mgf1(seed, length, hash) {
    const out = new Uint8Array(Math.ceil(length / hash.outputLen) * hash.outputLen);
    if (length > 2 ** 32)
      throw new Error("mask too long");
    for (let counter = 0, o = out; o.length; counter++) {
      writeWordBE(counterB, 0, counter);
      hash.create().update(seed).update(counterB).digestInto(o);
      o = o.subarray(hash.outputLen);
    }
    cleanBytes(out.subarray(length));
    return out.subarray(0, length);
  }
  return {
    PRFaddr: (addr) => {
      fast256.prfInto(prfOut, 0, addr);
      return prfOut;
    },
    prfInto: fast256.prfInto.bind(fast256),
    PRFmsg: (skPRF, random, msg) => {
      return hmac.create(h1, skPRF).update(random).update(msg).digest().subarray(0, N3);
    },
    Hmsg: (R, pk, m, outLen) => {
      const seed = concatBytes(R.subarray(0, N3), pk.subarray(0, N3), h1.create().update(R.subarray(0, N3)).update(pk).update(m).digest());
      return mgf1(seed, outLen, h1);
    },
    thash1: (input, addr) => {
      fast256.thash1Into(h0out, 0, input, 0, addr);
      return h0out;
    },
    thash1Into: fast256.thash1Into.bind(fast256),
    thash2Into: fast512 === null ? fast256.thash2Into16.bind(fast256) : fast512.thash2Into.bind(fast512),
    forsLeafInto: fast256.forsLeafInto.bind(fast256),
    wotsChainGen: fast256.wotsChainGen.bind(fast256),
    wotsChainSigOnly: fast256.wotsChainSigOnly.bind(fast256),
    wotsChainVer: fast256.wotsChainVer.bind(fast256),
    thashN: (blocks, input, addr) => {
      const len = blocks * N3;
      h1ps._cloneInto(h1tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).digestInto(h1out);
      return h1outN;
    },
    clean: () => {
      fast256.clean();
      if (fast512 !== null)
        fast512.clean();
      h1ps.destroy();
      h1tmp.destroy();
      cleanBytes(h0out, h1out, prfOut);
    }
  };
};
var SHA256_SIMPLE = /* @__PURE__ */ (() => Object.freeze({
  isCompressed: true,
  getContext: genSha(sha256)
}))();
var SHA512_SIMPLE = /* @__PURE__ */ (() => Object.freeze({
  isCompressed: true,
  getContext: genSha(sha512, (pubSeed, N3) => new FastSHA512(pubSeed, N3))
}))();
var slh_dsa_sha2_128f = /* @__PURE__ */ (() => gen(PARAMS3["128f"], SHA256_SIMPLE))();
var slh_dsa_sha2_192f = /* @__PURE__ */ (() => gen(PARAMS3["192f"], SHA512_SIMPLE))();
var slh_dsa_sha2_256f = /* @__PURE__ */ (() => gen(PARAMS3["256f"], SHA512_SIMPLE))();
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
  ml_kem1024,
  ml_kem512,
  ml_kem768,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_256f,
  slh_dsa_shake_128f,
  slh_dsa_shake_192f,
  slh_dsa_shake_256f
});
/*! Bundled license information:

@noble/post-quantum/_hashes.js:
@noble/post-quantum/utils.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/

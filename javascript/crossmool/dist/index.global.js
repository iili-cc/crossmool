"use strict";
var CrossmoolCrypto = (() => {
  var __create = Object.create;
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __getProtoOf = Object.getPrototypeOf;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __require = /* @__PURE__ */ ((x2) => typeof require !== "undefined" ? require : typeof Proxy !== "undefined" ? new Proxy(x2, {
    get: (a, b) => (typeof require !== "undefined" ? require : a)[b]
  }) : x2)(function(x2) {
    if (typeof require !== "undefined") return require.apply(this, arguments);
    throw Error('Dynamic require of "' + x2 + '" is not supported');
  });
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
  var __toESM = (mod2, isNodeMode, target) => (target = mod2 != null ? __create(__getProtoOf(mod2)) : {}, __copyProps(
    // If the importer is in node compatibility mode or this is not an ESM
    // file that has been converted to a CommonJS file using a Babel-
    // compatible transform (i.e. "__esModule" has not been set), then set
    // "default" to the CommonJS "module.exports" for node compatibility.
    isNodeMode || !mod2 || !mod2.__esModule ? __defProp(target, "default", { value: mod2, enumerable: true }) : target,
    mod2
  ));
  var __toCommonJS = (mod2) => __copyProps(__defProp({}, "__esModule", { value: true }), mod2);

  // src/index.ts
  var index_exports = {};
  __export(index_exports, {
    SM2Util: () => SM2Util,
    SM3Util: () => SM3Util,
    SM4Util: () => SM4Util,
    base64ToBytes: () => base64ToBytes,
    bytesToBase64: () => bytesToBase64,
    bytesToHex: () => bytesToHex4,
    bytesToUtf8: () => bytesToUtf82,
    decodeHexOrBase64ToBytes: () => decodeHexOrBase64ToBytes,
    decryptCbc: () => decryptCbc,
    decryptCbcToBytes: () => decryptCbcToBytes,
    decryptEcb: () => decryptEcb,
    decryptEcbToBytes: () => decryptEcbToBytes,
    encryptCbc: () => encryptCbc,
    encryptCbcHex: () => encryptCbcHex,
    encryptEcb: () => encryptEcb,
    encryptEcbHex: () => encryptEcbHex,
    generateCbcIv: () => generateCbcIv,
    hexToBytes: () => hexToBytes3,
    isBase64String: () => isBase64String,
    isHexString: () => isHexString,
    sm2PrivateKeyToRawHex: () => sm2PrivateKeyToRawHex,
    sm2PublicKeyToRawHex: () => sm2PublicKeyToRawHex,
    utf8ToBytes: () => utf8ToBytes3
  });

  // node_modules/@noble/hashes/esm/crypto.js
  var crypto = typeof globalThis === "object" && "crypto" in globalThis ? globalThis.crypto : void 0;

  // node_modules/@noble/hashes/esm/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
  }
  function anumber(n) {
    if (!Number.isSafeInteger(n) || n < 0)
      throw new Error("positive integer expected, got " + n);
  }
  function abytes(b, ...lengths) {
    if (!isBytes(b))
      throw new Error("Uint8Array expected");
    if (lengths.length > 0 && !lengths.includes(b.length))
      throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
  }
  function ahash(h) {
    if (typeof h !== "function" || typeof h.create !== "function")
      throw new Error("Hash should be wrapped by utils.createHasher");
    anumber(h.outputLen);
    anumber(h.blockLen);
  }
  function aexists(instance, checkFinished = true) {
    if (instance.destroyed)
      throw new Error("Hash instance has been destroyed");
    if (checkFinished && instance.finished)
      throw new Error("Hash#digest() has already been called");
  }
  function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  var hasHexBuiltin = /* @__PURE__ */ (() => (
    // @ts-ignore
    typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
  ))();
  var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
  function bytesToHex(bytes) {
    abytes(bytes);
    if (hasHexBuiltin)
      return bytes.toHex();
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
      hex += hexes[bytes[i]];
    }
    return hex;
  }
  var asciis = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
  function asciiToBase16(ch) {
    if (ch >= asciis._0 && ch <= asciis._9)
      return ch - asciis._0;
    if (ch >= asciis.A && ch <= asciis.F)
      return ch - (asciis.A - 10);
    if (ch >= asciis.a && ch <= asciis.f)
      return ch - (asciis.a - 10);
    return;
  }
  function hexToBytes(hex) {
    if (typeof hex !== "string")
      throw new Error("hex string expected, got " + typeof hex);
    if (hasHexBuiltin)
      return Uint8Array.fromHex(hex);
    const hl = hex.length;
    const al = hl / 2;
    if (hl % 2)
      throw new Error("hex string expected, got unpadded hex of length " + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
      const n1 = asciiToBase16(hex.charCodeAt(hi));
      const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
      if (n1 === void 0 || n2 === void 0) {
        const char = hex[hi] + hex[hi + 1];
        throw new Error('hex string expected, got non-hex character "' + char + '" at index ' + hi);
      }
      array[ai] = n1 * 16 + n2;
    }
    return array;
  }
  function utf8ToBytes(str) {
    if (typeof str !== "string")
      throw new Error("string expected");
    return new Uint8Array(new TextEncoder().encode(str));
  }
  function toBytes(data) {
    if (typeof data === "string")
      data = utf8ToBytes(data);
    abytes(data);
    return data;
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
  var Hash = class {
  };
  function randomBytes(bytesLength = 32) {
    if (crypto && typeof crypto.getRandomValues === "function") {
      return crypto.getRandomValues(new Uint8Array(bytesLength));
    }
    if (crypto && typeof crypto.randomBytes === "function") {
      return Uint8Array.from(crypto.randomBytes(bytesLength));
    }
    throw new Error("crypto.getRandomValues must be defined");
  }

  // node_modules/@noble/curves/esm/utils.js
  var _0n = /* @__PURE__ */ BigInt(0);
  var _1n = /* @__PURE__ */ BigInt(1);
  function _abool2(value, title = "") {
    if (typeof value !== "boolean") {
      const prefix = title && `"${title}"`;
      throw new Error(prefix + "expected boolean, got type=" + typeof value);
    }
    return value;
  }
  function _abytes2(value, length, title = "") {
    const bytes = isBytes(value);
    const len = value?.length;
    const needsLen = length !== void 0;
    if (!bytes || needsLen && len !== length) {
      const prefix = title && `"${title}" `;
      const ofLen = needsLen ? ` of length ${length}` : "";
      const got = bytes ? `length=${len}` : `type=${typeof value}`;
      throw new Error(prefix + "expected Uint8Array" + ofLen + ", got " + got);
    }
    return value;
  }
  function numberToHexUnpadded(num) {
    const hex = num.toString(16);
    return hex.length & 1 ? "0" + hex : hex;
  }
  function hexToNumber(hex) {
    if (typeof hex !== "string")
      throw new Error("hex string expected, got " + typeof hex);
    return hex === "" ? _0n : BigInt("0x" + hex);
  }
  function bytesToNumberBE(bytes) {
    return hexToNumber(bytesToHex(bytes));
  }
  function bytesToNumberLE(bytes) {
    abytes(bytes);
    return hexToNumber(bytesToHex(Uint8Array.from(bytes).reverse()));
  }
  function numberToBytesBE(n, len) {
    return hexToBytes(n.toString(16).padStart(len * 2, "0"));
  }
  function numberToBytesLE(n, len) {
    return numberToBytesBE(n, len).reverse();
  }
  function ensureBytes(title, hex, expectedLength) {
    let res;
    if (typeof hex === "string") {
      try {
        res = hexToBytes(hex);
      } catch (e) {
        throw new Error(title + " must be hex string or Uint8Array, cause: " + e);
      }
    } else if (isBytes(hex)) {
      res = Uint8Array.from(hex);
    } else {
      throw new Error(title + " must be hex string or Uint8Array");
    }
    const len = res.length;
    if (typeof expectedLength === "number" && len !== expectedLength)
      throw new Error(title + " of length " + expectedLength + " expected, got " + len);
    return res;
  }
  var isPosBig = (n) => typeof n === "bigint" && _0n <= n;
  function inRange(n, min, max) {
    return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
  }
  function aInRange(title, n, min, max) {
    if (!inRange(n, min, max))
      throw new Error("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
  }
  function bitLen(n) {
    let len;
    for (len = 0; n > _0n; n >>= _1n, len += 1)
      ;
    return len;
  }
  var bitMask = (n) => (_1n << BigInt(n)) - _1n;
  function createHmacDrbg(hashLen, qByteLen, hmacFn) {
    if (typeof hashLen !== "number" || hashLen < 2)
      throw new Error("hashLen must be a number");
    if (typeof qByteLen !== "number" || qByteLen < 2)
      throw new Error("qByteLen must be a number");
    if (typeof hmacFn !== "function")
      throw new Error("hmacFn must be a function");
    const u8n = (len) => new Uint8Array(len);
    const u8of = (byte) => Uint8Array.of(byte);
    let v = u8n(hashLen);
    let k = u8n(hashLen);
    let i = 0;
    const reset = () => {
      v.fill(1);
      k.fill(0);
      i = 0;
    };
    const h = (...b) => hmacFn(k, v, ...b);
    const reseed = (seed = u8n(0)) => {
      k = h(u8of(0), seed);
      v = h();
      if (seed.length === 0)
        return;
      k = h(u8of(1), seed);
      v = h();
    };
    const gen = () => {
      if (i++ >= 1e3)
        throw new Error("drbg: tried 1000 values");
      let len = 0;
      const out = [];
      while (len < qByteLen) {
        v = h();
        const sl = v.slice();
        out.push(sl);
        len += v.length;
      }
      return concatBytes(...out);
    };
    const genUntil = (seed, pred) => {
      reset();
      reseed(seed);
      let res = void 0;
      while (!(res = pred(gen())))
        reseed();
      reset();
      return res;
    };
    return genUntil;
  }
  function _validateObject(object, fields, optFields = {}) {
    if (!object || typeof object !== "object")
      throw new Error("expected valid options object");
    function checkField(fieldName, expectedType, isOpt) {
      const val = object[fieldName];
      if (isOpt && val === void 0)
        return;
      const current = typeof val;
      if (current !== expectedType || val === null)
        throw new Error(`param "${fieldName}" is invalid: expected ${expectedType}, got ${current}`);
    }
    Object.entries(fields).forEach(([k, v]) => checkField(k, v, false));
    Object.entries(optFields).forEach(([k, v]) => checkField(k, v, true));
  }
  function memoized(fn) {
    const map = /* @__PURE__ */ new WeakMap();
    return (arg, ...args) => {
      const val = map.get(arg);
      if (val !== void 0)
        return val;
      const computed = fn(arg, ...args);
      map.set(arg, computed);
      return computed;
    };
  }

  // node_modules/@noble/curves/esm/abstract/utils.js
  var bytesToHex2 = bytesToHex;
  var concatBytes2 = concatBytes;
  var numberToHexUnpadded2 = numberToHexUnpadded;
  var hexToNumber2 = hexToNumber;
  var numberToBytesBE2 = numberToBytesBE;

  // node_modules/@noble/hashes/esm/hmac.js
  var HMAC = class extends Hash {
    constructor(hash, _key) {
      super();
      this.finished = false;
      this.destroyed = false;
      ahash(hash);
      const key = toBytes(_key);
      this.iHash = hash.create();
      if (typeof this.iHash.update !== "function")
        throw new Error("Expected instance of class which extends utils.Hash");
      this.blockLen = this.iHash.blockLen;
      this.outputLen = this.iHash.outputLen;
      const blockLen = this.blockLen;
      const pad = new Uint8Array(blockLen);
      pad.set(key.length > blockLen ? hash.create().update(key).digest() : key);
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54;
      this.iHash.update(pad);
      this.oHash = hash.create();
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54 ^ 92;
      this.oHash.update(pad);
      clean(pad);
    }
    update(buf) {
      aexists(this);
      this.iHash.update(buf);
      return this;
    }
    digestInto(out) {
      aexists(this);
      abytes(out, this.outputLen);
      this.finished = true;
      this.iHash.digestInto(out);
      this.oHash.update(out);
      this.oHash.digestInto(out);
      this.destroy();
    }
    digest() {
      const out = new Uint8Array(this.oHash.outputLen);
      this.digestInto(out);
      return out;
    }
    _cloneInto(to) {
      to || (to = Object.create(Object.getPrototypeOf(this), {}));
      const { oHash, iHash, finished, destroyed, blockLen, outputLen } = this;
      to = to;
      to.finished = finished;
      to.destroyed = destroyed;
      to.blockLen = blockLen;
      to.outputLen = outputLen;
      to.oHash = oHash._cloneInto(to.oHash);
      to.iHash = iHash._cloneInto(to.iHash);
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
  var hmac = (hash, key, message) => new HMAC(hash, key).update(message).digest();
  hmac.create = (hash, key) => new HMAC(hash, key);

  // node_modules/@noble/curves/esm/abstract/modular.js
  var _0n2 = BigInt(0);
  var _1n2 = BigInt(1);
  var _2n = /* @__PURE__ */ BigInt(2);
  var _3n = /* @__PURE__ */ BigInt(3);
  var _4n = /* @__PURE__ */ BigInt(4);
  var _5n = /* @__PURE__ */ BigInt(5);
  var _7n = /* @__PURE__ */ BigInt(7);
  var _8n = /* @__PURE__ */ BigInt(8);
  var _9n = /* @__PURE__ */ BigInt(9);
  var _16n = /* @__PURE__ */ BigInt(16);
  function mod(a, b) {
    const result = a % b;
    return result >= _0n2 ? result : b + result;
  }
  function invert(number, modulo) {
    if (number === _0n2)
      throw new Error("invert: expected non-zero number");
    if (modulo <= _0n2)
      throw new Error("invert: expected positive modulus, got " + modulo);
    let a = mod(number, modulo);
    let b = modulo;
    let x2 = _0n2, y = _1n2, u = _1n2, v = _0n2;
    while (a !== _0n2) {
      const q = b / a;
      const r = b % a;
      const m = x2 - u * q;
      const n = y - v * q;
      b = a, a = r, x2 = u, y = v, u = m, v = n;
    }
    const gcd = b;
    if (gcd !== _1n2)
      throw new Error("invert: does not exist");
    return mod(x2, modulo);
  }
  function assertIsSquare(Fp, root, n) {
    if (!Fp.eql(Fp.sqr(root), n))
      throw new Error("Cannot find square root");
  }
  function sqrt3mod4(Fp, n) {
    const p1div4 = (Fp.ORDER + _1n2) / _4n;
    const root = Fp.pow(n, p1div4);
    assertIsSquare(Fp, root, n);
    return root;
  }
  function sqrt5mod8(Fp, n) {
    const p5div8 = (Fp.ORDER - _5n) / _8n;
    const n2 = Fp.mul(n, _2n);
    const v = Fp.pow(n2, p5div8);
    const nv = Fp.mul(n, v);
    const i = Fp.mul(Fp.mul(nv, _2n), v);
    const root = Fp.mul(nv, Fp.sub(i, Fp.ONE));
    assertIsSquare(Fp, root, n);
    return root;
  }
  function sqrt9mod16(P) {
    const Fp_ = Field(P);
    const tn = tonelliShanks(P);
    const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
    const c2 = tn(Fp_, c1);
    const c3 = tn(Fp_, Fp_.neg(c1));
    const c4 = (P + _7n) / _16n;
    return (Fp, n) => {
      let tv1 = Fp.pow(n, c4);
      let tv2 = Fp.mul(tv1, c1);
      const tv3 = Fp.mul(tv1, c2);
      const tv4 = Fp.mul(tv1, c3);
      const e1 = Fp.eql(Fp.sqr(tv2), n);
      const e2 = Fp.eql(Fp.sqr(tv3), n);
      tv1 = Fp.cmov(tv1, tv2, e1);
      tv2 = Fp.cmov(tv4, tv3, e2);
      const e3 = Fp.eql(Fp.sqr(tv2), n);
      const root = Fp.cmov(tv1, tv2, e3);
      assertIsSquare(Fp, root, n);
      return root;
    };
  }
  function tonelliShanks(P) {
    if (P < _3n)
      throw new Error("sqrt is not defined for small field");
    let Q = P - _1n2;
    let S = 0;
    while (Q % _2n === _0n2) {
      Q /= _2n;
      S++;
    }
    let Z = _2n;
    const _Fp = Field(P);
    while (FpLegendre(_Fp, Z) === 1) {
      if (Z++ > 1e3)
        throw new Error("Cannot find square root: probably non-prime P");
    }
    if (S === 1)
      return sqrt3mod4;
    let cc = _Fp.pow(Z, Q);
    const Q1div2 = (Q + _1n2) / _2n;
    return function tonelliSlow(Fp, n) {
      if (Fp.is0(n))
        return n;
      if (FpLegendre(Fp, n) !== 1)
        throw new Error("Cannot find square root");
      let M = S;
      let c = Fp.mul(Fp.ONE, cc);
      let t = Fp.pow(n, Q);
      let R = Fp.pow(n, Q1div2);
      while (!Fp.eql(t, Fp.ONE)) {
        if (Fp.is0(t))
          return Fp.ZERO;
        let i = 1;
        let t_tmp = Fp.sqr(t);
        while (!Fp.eql(t_tmp, Fp.ONE)) {
          i++;
          t_tmp = Fp.sqr(t_tmp);
          if (i === M)
            throw new Error("Cannot find square root");
        }
        const exponent = _1n2 << BigInt(M - i - 1);
        const b = Fp.pow(c, exponent);
        M = i;
        c = Fp.sqr(b);
        t = Fp.mul(t, c);
        R = Fp.mul(R, b);
      }
      return R;
    };
  }
  function FpSqrt(P) {
    if (P % _4n === _3n)
      return sqrt3mod4;
    if (P % _8n === _5n)
      return sqrt5mod8;
    if (P % _16n === _9n)
      return sqrt9mod16(P);
    return tonelliShanks(P);
  }
  var FIELD_FIELDS = [
    "create",
    "isValid",
    "is0",
    "neg",
    "inv",
    "sqrt",
    "sqr",
    "eql",
    "add",
    "sub",
    "mul",
    "pow",
    "div",
    "addN",
    "subN",
    "mulN",
    "sqrN"
  ];
  function validateField(field2) {
    const initial = {
      ORDER: "bigint",
      MASK: "bigint",
      BYTES: "number",
      BITS: "number"
    };
    const opts = FIELD_FIELDS.reduce((map, val) => {
      map[val] = "function";
      return map;
    }, initial);
    _validateObject(field2, opts);
    return field2;
  }
  function FpPow(Fp, num, power) {
    if (power < _0n2)
      throw new Error("invalid exponent, negatives unsupported");
    if (power === _0n2)
      return Fp.ONE;
    if (power === _1n2)
      return num;
    let p = Fp.ONE;
    let d = num;
    while (power > _0n2) {
      if (power & _1n2)
        p = Fp.mul(p, d);
      d = Fp.sqr(d);
      power >>= _1n2;
    }
    return p;
  }
  function FpInvertBatch(Fp, nums, passZero = false) {
    const inverted = new Array(nums.length).fill(passZero ? Fp.ZERO : void 0);
    const multipliedAcc = nums.reduce((acc, num, i) => {
      if (Fp.is0(num))
        return acc;
      inverted[i] = acc;
      return Fp.mul(acc, num);
    }, Fp.ONE);
    const invertedAcc = Fp.inv(multipliedAcc);
    nums.reduceRight((acc, num, i) => {
      if (Fp.is0(num))
        return acc;
      inverted[i] = Fp.mul(acc, inverted[i]);
      return Fp.mul(acc, num);
    }, invertedAcc);
    return inverted;
  }
  function FpLegendre(Fp, n) {
    const p1mod2 = (Fp.ORDER - _1n2) / _2n;
    const powered = Fp.pow(n, p1mod2);
    const yes = Fp.eql(powered, Fp.ONE);
    const zero = Fp.eql(powered, Fp.ZERO);
    const no = Fp.eql(powered, Fp.neg(Fp.ONE));
    if (!yes && !zero && !no)
      throw new Error("invalid Legendre symbol result");
    return yes ? 1 : zero ? 0 : -1;
  }
  function nLength(n, nBitLength) {
    if (nBitLength !== void 0)
      anumber(nBitLength);
    const _nBitLength = nBitLength !== void 0 ? nBitLength : n.toString(2).length;
    const nByteLength = Math.ceil(_nBitLength / 8);
    return { nBitLength: _nBitLength, nByteLength };
  }
  function Field(ORDER, bitLenOrOpts, isLE2 = false, opts = {}) {
    if (ORDER <= _0n2)
      throw new Error("invalid field: expected ORDER > 0, got " + ORDER);
    let _nbitLength = void 0;
    let _sqrt = void 0;
    let modFromBytes = false;
    let allowedLengths = void 0;
    if (typeof bitLenOrOpts === "object" && bitLenOrOpts != null) {
      if (opts.sqrt || isLE2)
        throw new Error("cannot specify opts in two arguments");
      const _opts = bitLenOrOpts;
      if (_opts.BITS)
        _nbitLength = _opts.BITS;
      if (_opts.sqrt)
        _sqrt = _opts.sqrt;
      if (typeof _opts.isLE === "boolean")
        isLE2 = _opts.isLE;
      if (typeof _opts.modFromBytes === "boolean")
        modFromBytes = _opts.modFromBytes;
      allowedLengths = _opts.allowedLengths;
    } else {
      if (typeof bitLenOrOpts === "number")
        _nbitLength = bitLenOrOpts;
      if (opts.sqrt)
        _sqrt = opts.sqrt;
    }
    const { nBitLength: BITS, nByteLength: BYTES } = nLength(ORDER, _nbitLength);
    if (BYTES > 2048)
      throw new Error("invalid field: expected ORDER of <= 2048 bytes");
    let sqrtP;
    const f = Object.freeze({
      ORDER,
      isLE: isLE2,
      BITS,
      BYTES,
      MASK: bitMask(BITS),
      ZERO: _0n2,
      ONE: _1n2,
      allowedLengths,
      create: (num) => mod(num, ORDER),
      isValid: (num) => {
        if (typeof num !== "bigint")
          throw new Error("invalid field element: expected bigint, got " + typeof num);
        return _0n2 <= num && num < ORDER;
      },
      is0: (num) => num === _0n2,
      // is valid and invertible
      isValidNot0: (num) => !f.is0(num) && f.isValid(num),
      isOdd: (num) => (num & _1n2) === _1n2,
      neg: (num) => mod(-num, ORDER),
      eql: (lhs, rhs) => lhs === rhs,
      sqr: (num) => mod(num * num, ORDER),
      add: (lhs, rhs) => mod(lhs + rhs, ORDER),
      sub: (lhs, rhs) => mod(lhs - rhs, ORDER),
      mul: (lhs, rhs) => mod(lhs * rhs, ORDER),
      pow: (num, power) => FpPow(f, num, power),
      div: (lhs, rhs) => mod(lhs * invert(rhs, ORDER), ORDER),
      // Same as above, but doesn't normalize
      sqrN: (num) => num * num,
      addN: (lhs, rhs) => lhs + rhs,
      subN: (lhs, rhs) => lhs - rhs,
      mulN: (lhs, rhs) => lhs * rhs,
      inv: (num) => invert(num, ORDER),
      sqrt: _sqrt || ((n) => {
        if (!sqrtP)
          sqrtP = FpSqrt(ORDER);
        return sqrtP(f, n);
      }),
      toBytes: (num) => isLE2 ? numberToBytesLE(num, BYTES) : numberToBytesBE(num, BYTES),
      fromBytes: (bytes, skipValidation = true) => {
        if (allowedLengths) {
          if (!allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
            throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
          }
          const padded = new Uint8Array(BYTES);
          padded.set(bytes, isLE2 ? 0 : padded.length - bytes.length);
          bytes = padded;
        }
        if (bytes.length !== BYTES)
          throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
        let scalar = isLE2 ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
        if (modFromBytes)
          scalar = mod(scalar, ORDER);
        if (!skipValidation) {
          if (!f.isValid(scalar))
            throw new Error("invalid field element: outside of range 0..ORDER");
        }
        return scalar;
      },
      // TODO: we don't need it here, move out to separate fn
      invertBatch: (lst) => FpInvertBatch(f, lst),
      // We can't move this out because Fp6, Fp12 implement it
      // and it's unclear what to return in there.
      cmov: (a, b, c) => c ? b : a
    });
    return Object.freeze(f);
  }
  function getFieldBytesLength(fieldOrder) {
    if (typeof fieldOrder !== "bigint")
      throw new Error("field order must be bigint");
    const bitLength = fieldOrder.toString(2).length;
    return Math.ceil(bitLength / 8);
  }
  function getMinHashLength(fieldOrder) {
    const length = getFieldBytesLength(fieldOrder);
    return length + Math.ceil(length / 2);
  }
  function mapHashToField(key, fieldOrder, isLE2 = false) {
    const len = key.length;
    const fieldLen = getFieldBytesLength(fieldOrder);
    const minLen = getMinHashLength(fieldOrder);
    if (len < 16 || len < minLen || len > 1024)
      throw new Error("expected " + minLen + "-1024 bytes of input, got " + len);
    const num = isLE2 ? bytesToNumberLE(key) : bytesToNumberBE(key);
    const reduced = mod(num, fieldOrder - _1n2) + _1n2;
    return isLE2 ? numberToBytesLE(reduced, fieldLen) : numberToBytesBE(reduced, fieldLen);
  }

  // node_modules/@noble/curves/esm/abstract/curve.js
  var _0n3 = BigInt(0);
  var _1n3 = BigInt(1);
  function negateCt(condition, item) {
    const neg = item.negate();
    return condition ? neg : item;
  }
  function normalizeZ(c, points) {
    const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
    return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
  }
  function validateW(W, bits) {
    if (!Number.isSafeInteger(W) || W <= 0 || W > bits)
      throw new Error("invalid window size, expected [1.." + bits + "], got W=" + W);
  }
  function calcWOpts(W, scalarBits) {
    validateW(W, scalarBits);
    const windows = Math.ceil(scalarBits / W) + 1;
    const windowSize = 2 ** (W - 1);
    const maxNumber = 2 ** W;
    const mask = bitMask(W);
    const shiftBy = BigInt(W);
    return { windows, windowSize, mask, maxNumber, shiftBy };
  }
  function calcOffsets(n, window, wOpts) {
    const { windowSize, mask, maxNumber, shiftBy } = wOpts;
    let wbits = Number(n & mask);
    let nextN = n >> shiftBy;
    if (wbits > windowSize) {
      wbits -= maxNumber;
      nextN += _1n3;
    }
    const offsetStart = window * windowSize;
    const offset = offsetStart + Math.abs(wbits) - 1;
    const isZero = wbits === 0;
    const isNeg = wbits < 0;
    const isNegF = window % 2 !== 0;
    const offsetF = offsetStart;
    return { nextN, offset, isZero, isNeg, isNegF, offsetF };
  }
  function validateMSMPoints(points, c) {
    if (!Array.isArray(points))
      throw new Error("array expected");
    points.forEach((p, i) => {
      if (!(p instanceof c))
        throw new Error("invalid point at index " + i);
    });
  }
  function validateMSMScalars(scalars, field2) {
    if (!Array.isArray(scalars))
      throw new Error("array of scalars expected");
    scalars.forEach((s, i) => {
      if (!field2.isValid(s))
        throw new Error("invalid scalar at index " + i);
    });
  }
  var pointPrecomputes = /* @__PURE__ */ new WeakMap();
  var pointWindowSizes = /* @__PURE__ */ new WeakMap();
  function getW(P) {
    return pointWindowSizes.get(P) || 1;
  }
  function assert0(n) {
    if (n !== _0n3)
      throw new Error("invalid wNAF");
  }
  var wNAF = class {
    // Parametrized with a given Point class (not individual point)
    constructor(Point, bits) {
      this.BASE = Point.BASE;
      this.ZERO = Point.ZERO;
      this.Fn = Point.Fn;
      this.bits = bits;
    }
    // non-const time multiplication ladder
    _unsafeLadder(elm, n, p = this.ZERO) {
      let d = elm;
      while (n > _0n3) {
        if (n & _1n3)
          p = p.add(d);
        d = d.double();
        n >>= _1n3;
      }
      return p;
    }
    /**
     * Creates a wNAF precomputation window. Used for caching.
     * Default window size is set by `utils.precompute()` and is equal to 8.
     * Number of precomputed points depends on the curve size:
     * 2^(𝑊−1) * (Math.ceil(𝑛 / 𝑊) + 1), where:
     * - 𝑊 is the window size
     * - 𝑛 is the bitlength of the curve order.
     * For a 256-bit curve and window size 8, the number of precomputed points is 128 * 33 = 4224.
     * @param point Point instance
     * @param W window size
     * @returns precomputed point tables flattened to a single array
     */
    precomputeWindow(point, W) {
      const { windows, windowSize } = calcWOpts(W, this.bits);
      const points = [];
      let p = point;
      let base = p;
      for (let window = 0; window < windows; window++) {
        base = p;
        points.push(base);
        for (let i = 1; i < windowSize; i++) {
          base = base.add(p);
          points.push(base);
        }
        p = base.double();
      }
      return points;
    }
    /**
     * Implements ec multiplication using precomputed tables and w-ary non-adjacent form.
     * More compact implementation:
     * https://github.com/paulmillr/noble-secp256k1/blob/47cb1669b6e506ad66b35fe7d76132ae97465da2/index.ts#L502-L541
     * @returns real and fake (for const-time) points
     */
    wNAF(W, precomputes, n) {
      if (!this.Fn.isValid(n))
        throw new Error("invalid scalar");
      let p = this.ZERO;
      let f = this.BASE;
      const wo = calcWOpts(W, this.bits);
      for (let window = 0; window < wo.windows; window++) {
        const { nextN, offset, isZero, isNeg, isNegF, offsetF } = calcOffsets(n, window, wo);
        n = nextN;
        if (isZero) {
          f = f.add(negateCt(isNegF, precomputes[offsetF]));
        } else {
          p = p.add(negateCt(isNeg, precomputes[offset]));
        }
      }
      assert0(n);
      return { p, f };
    }
    /**
     * Implements ec unsafe (non const-time) multiplication using precomputed tables and w-ary non-adjacent form.
     * @param acc accumulator point to add result of multiplication
     * @returns point
     */
    wNAFUnsafe(W, precomputes, n, acc = this.ZERO) {
      const wo = calcWOpts(W, this.bits);
      for (let window = 0; window < wo.windows; window++) {
        if (n === _0n3)
          break;
        const { nextN, offset, isZero, isNeg } = calcOffsets(n, window, wo);
        n = nextN;
        if (isZero) {
          continue;
        } else {
          const item = precomputes[offset];
          acc = acc.add(isNeg ? item.negate() : item);
        }
      }
      assert0(n);
      return acc;
    }
    getPrecomputes(W, point, transform) {
      let comp = pointPrecomputes.get(point);
      if (!comp) {
        comp = this.precomputeWindow(point, W);
        if (W !== 1) {
          if (typeof transform === "function")
            comp = transform(comp);
          pointPrecomputes.set(point, comp);
        }
      }
      return comp;
    }
    cached(point, scalar, transform) {
      const W = getW(point);
      return this.wNAF(W, this.getPrecomputes(W, point, transform), scalar);
    }
    unsafe(point, scalar, transform, prev) {
      const W = getW(point);
      if (W === 1)
        return this._unsafeLadder(point, scalar, prev);
      return this.wNAFUnsafe(W, this.getPrecomputes(W, point, transform), scalar, prev);
    }
    // We calculate precomputes for elliptic curve point multiplication
    // using windowed method. This specifies window size and
    // stores precomputed values. Usually only base point would be precomputed.
    createCache(P, W) {
      validateW(W, this.bits);
      pointWindowSizes.set(P, W);
      pointPrecomputes.delete(P);
    }
    hasCache(elm) {
      return getW(elm) !== 1;
    }
  };
  function mulEndoUnsafe(Point, point, k1, k2) {
    let acc = point;
    let p1 = Point.ZERO;
    let p2 = Point.ZERO;
    while (k1 > _0n3 || k2 > _0n3) {
      if (k1 & _1n3)
        p1 = p1.add(acc);
      if (k2 & _1n3)
        p2 = p2.add(acc);
      acc = acc.double();
      k1 >>= _1n3;
      k2 >>= _1n3;
    }
    return { p1, p2 };
  }
  function pippenger(c, fieldN, points, scalars) {
    validateMSMPoints(points, c);
    validateMSMScalars(scalars, fieldN);
    const plength = points.length;
    const slength = scalars.length;
    if (plength !== slength)
      throw new Error("arrays of points and scalars must have equal length");
    const zero = c.ZERO;
    const wbits = bitLen(BigInt(plength));
    let windowSize = 1;
    if (wbits > 12)
      windowSize = wbits - 3;
    else if (wbits > 4)
      windowSize = wbits - 2;
    else if (wbits > 0)
      windowSize = 2;
    const MASK = bitMask(windowSize);
    const buckets = new Array(Number(MASK) + 1).fill(zero);
    const lastBits = Math.floor((fieldN.BITS - 1) / windowSize) * windowSize;
    let sum = zero;
    for (let i = lastBits; i >= 0; i -= windowSize) {
      buckets.fill(zero);
      for (let j = 0; j < slength; j++) {
        const scalar = scalars[j];
        const wbits2 = Number(scalar >> BigInt(i) & MASK);
        buckets[wbits2] = buckets[wbits2].add(points[j]);
      }
      let resI = zero;
      for (let j = buckets.length - 1, sumI = zero; j > 0; j--) {
        sumI = sumI.add(buckets[j]);
        resI = resI.add(sumI);
      }
      sum = sum.add(resI);
      if (i !== 0)
        for (let j = 0; j < windowSize; j++)
          sum = sum.double();
    }
    return sum;
  }
  function createField(order, field2, isLE2) {
    if (field2) {
      if (field2.ORDER !== order)
        throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
      validateField(field2);
      return field2;
    } else {
      return Field(order, { isLE: isLE2 });
    }
  }
  function _createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
    if (FpFnLE === void 0)
      FpFnLE = type === "edwards";
    if (!CURVE || typeof CURVE !== "object")
      throw new Error(`expected valid ${type} CURVE object`);
    for (const p of ["p", "n", "h"]) {
      const val = CURVE[p];
      if (!(typeof val === "bigint" && val > _0n3))
        throw new Error(`CURVE.${p} must be positive bigint`);
    }
    const Fp = createField(CURVE.p, curveOpts.Fp, FpFnLE);
    const Fn = createField(CURVE.n, curveOpts.Fn, FpFnLE);
    const _b = type === "weierstrass" ? "b" : "d";
    const params = ["Gx", "Gy", "a", _b];
    for (const p of params) {
      if (!Fp.isValid(CURVE[p]))
        throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
    }
    CURVE = Object.freeze(Object.assign({}, CURVE));
    return { CURVE, Fp, Fn };
  }

  // node_modules/@noble/curves/esm/abstract/weierstrass.js
  var divNearest = (num, den) => (num + (num >= 0 ? den : -den) / _2n2) / den;
  function _splitEndoScalar(k, basis, n) {
    const [[a1, b1], [a2, b2]] = basis;
    const c1 = divNearest(b2 * k, n);
    const c2 = divNearest(-b1 * k, n);
    let k1 = k - c1 * a1 - c2 * a2;
    let k2 = -c1 * b1 - c2 * b2;
    const k1neg = k1 < _0n4;
    const k2neg = k2 < _0n4;
    if (k1neg)
      k1 = -k1;
    if (k2neg)
      k2 = -k2;
    const MAX_NUM = bitMask(Math.ceil(bitLen(n) / 2)) + _1n4;
    if (k1 < _0n4 || k1 >= MAX_NUM || k2 < _0n4 || k2 >= MAX_NUM) {
      throw new Error("splitScalar (endomorphism): failed, k=" + k);
    }
    return { k1neg, k1, k2neg, k2 };
  }
  function validateSigFormat(format) {
    if (!["compact", "recovered", "der"].includes(format))
      throw new Error('Signature format must be "compact", "recovered", or "der"');
    return format;
  }
  function validateSigOpts(opts, def) {
    const optsn = {};
    for (let optName of Object.keys(def)) {
      optsn[optName] = opts[optName] === void 0 ? def[optName] : opts[optName];
    }
    _abool2(optsn.lowS, "lowS");
    _abool2(optsn.prehash, "prehash");
    if (optsn.format !== void 0)
      validateSigFormat(optsn.format);
    return optsn;
  }
  var DERErr = class extends Error {
    constructor(m = "") {
      super(m);
    }
  };
  var DER = {
    // asn.1 DER encoding utils
    Err: DERErr,
    // Basic building block is TLV (Tag-Length-Value)
    _tlv: {
      encode: (tag, data) => {
        const { Err: E } = DER;
        if (tag < 0 || tag > 256)
          throw new E("tlv.encode: wrong tag");
        if (data.length & 1)
          throw new E("tlv.encode: unpadded data");
        const dataLen = data.length / 2;
        const len = numberToHexUnpadded(dataLen);
        if (len.length / 2 & 128)
          throw new E("tlv.encode: long form length too big");
        const lenLen = dataLen > 127 ? numberToHexUnpadded(len.length / 2 | 128) : "";
        const t = numberToHexUnpadded(tag);
        return t + lenLen + len + data;
      },
      // v - value, l - left bytes (unparsed)
      decode(tag, data) {
        const { Err: E } = DER;
        let pos = 0;
        if (tag < 0 || tag > 256)
          throw new E("tlv.encode: wrong tag");
        if (data.length < 2 || data[pos++] !== tag)
          throw new E("tlv.decode: wrong tlv");
        const first = data[pos++];
        const isLong = !!(first & 128);
        let length = 0;
        if (!isLong)
          length = first;
        else {
          const lenLen = first & 127;
          if (!lenLen)
            throw new E("tlv.decode(long): indefinite length not supported");
          if (lenLen > 4)
            throw new E("tlv.decode(long): byte length is too big");
          const lengthBytes = data.subarray(pos, pos + lenLen);
          if (lengthBytes.length !== lenLen)
            throw new E("tlv.decode: length bytes not complete");
          if (lengthBytes[0] === 0)
            throw new E("tlv.decode(long): zero leftmost byte");
          for (const b of lengthBytes)
            length = length << 8 | b;
          pos += lenLen;
          if (length < 128)
            throw new E("tlv.decode(long): not minimal encoding");
        }
        const v = data.subarray(pos, pos + length);
        if (v.length !== length)
          throw new E("tlv.decode: wrong value length");
        return { v, l: data.subarray(pos + length) };
      }
    },
    // https://crypto.stackexchange.com/a/57734 Leftmost bit of first byte is 'negative' flag,
    // since we always use positive integers here. It must always be empty:
    // - add zero byte if exists
    // - if next byte doesn't have a flag, leading zero is not allowed (minimal encoding)
    _int: {
      encode(num) {
        const { Err: E } = DER;
        if (num < _0n4)
          throw new E("integer: negative integers are not allowed");
        let hex = numberToHexUnpadded(num);
        if (Number.parseInt(hex[0], 16) & 8)
          hex = "00" + hex;
        if (hex.length & 1)
          throw new E("unexpected DER parsing assertion: unpadded hex");
        return hex;
      },
      decode(data) {
        const { Err: E } = DER;
        if (data[0] & 128)
          throw new E("invalid signature integer: negative");
        if (data[0] === 0 && !(data[1] & 128))
          throw new E("invalid signature integer: unnecessary leading zero");
        return bytesToNumberBE(data);
      }
    },
    toSig(hex) {
      const { Err: E, _int: int, _tlv: tlv } = DER;
      const data = ensureBytes("signature", hex);
      const { v: seqBytes, l: seqLeftBytes } = tlv.decode(48, data);
      if (seqLeftBytes.length)
        throw new E("invalid signature: left bytes after parsing");
      const { v: rBytes, l: rLeftBytes } = tlv.decode(2, seqBytes);
      const { v: sBytes, l: sLeftBytes } = tlv.decode(2, rLeftBytes);
      if (sLeftBytes.length)
        throw new E("invalid signature: left bytes after parsing");
      return { r: int.decode(rBytes), s: int.decode(sBytes) };
    },
    hexFromSig(sig) {
      const { _tlv: tlv, _int: int } = DER;
      const rs = tlv.encode(2, int.encode(sig.r));
      const ss = tlv.encode(2, int.encode(sig.s));
      const seq = rs + ss;
      return tlv.encode(48, seq);
    }
  };
  var _0n4 = BigInt(0);
  var _1n4 = BigInt(1);
  var _2n2 = BigInt(2);
  var _3n2 = BigInt(3);
  var _4n2 = BigInt(4);
  function _normFnElement(Fn, key) {
    const { BYTES: expected } = Fn;
    let num;
    if (typeof key === "bigint") {
      num = key;
    } else {
      let bytes = ensureBytes("private key", key);
      try {
        num = Fn.fromBytes(bytes);
      } catch (error) {
        throw new Error(`invalid private key: expected ui8a of size ${expected}, got ${typeof key}`);
      }
    }
    if (!Fn.isValidNot0(num))
      throw new Error("invalid private key: out of range [1..N-1]");
    return num;
  }
  function weierstrassN(params, extraOpts = {}) {
    const validated = _createCurveFields("weierstrass", params, extraOpts);
    const { Fp, Fn } = validated;
    let CURVE = validated.CURVE;
    const { h: cofactor, n: CURVE_ORDER } = CURVE;
    _validateObject(extraOpts, {}, {
      allowInfinityPoint: "boolean",
      clearCofactor: "function",
      isTorsionFree: "function",
      fromBytes: "function",
      toBytes: "function",
      endo: "object",
      wrapPrivateKey: "boolean"
    });
    const { endo } = extraOpts;
    if (endo) {
      if (!Fp.is0(CURVE.a) || typeof endo.beta !== "bigint" || !Array.isArray(endo.basises)) {
        throw new Error('invalid endo: expected "beta": bigint and "basises": array');
      }
    }
    const lengths = getWLengths(Fp, Fn);
    function assertCompressionIsSupported() {
      if (!Fp.isOdd)
        throw new Error("compression is not supported: Field does not have .isOdd()");
    }
    function pointToBytes(_c, point, isCompressed) {
      const { x: x2, y } = point.toAffine();
      const bx = Fp.toBytes(x2);
      _abool2(isCompressed, "isCompressed");
      if (isCompressed) {
        assertCompressionIsSupported();
        const hasEvenY = !Fp.isOdd(y);
        return concatBytes(pprefix(hasEvenY), bx);
      } else {
        return concatBytes(Uint8Array.of(4), bx, Fp.toBytes(y));
      }
    }
    function pointFromBytes(bytes) {
      _abytes2(bytes, void 0, "Point");
      const { publicKey: comp, publicKeyUncompressed: uncomp } = lengths;
      const length = bytes.length;
      const head = bytes[0];
      const tail = bytes.subarray(1);
      if (length === comp && (head === 2 || head === 3)) {
        const x2 = Fp.fromBytes(tail);
        if (!Fp.isValid(x2))
          throw new Error("bad point: is not on curve, wrong x");
        const y2 = weierstrassEquation(x2);
        let y;
        try {
          y = Fp.sqrt(y2);
        } catch (sqrtError) {
          const err = sqrtError instanceof Error ? ": " + sqrtError.message : "";
          throw new Error("bad point: is not on curve, sqrt error" + err);
        }
        assertCompressionIsSupported();
        const isYOdd = Fp.isOdd(y);
        const isHeadOdd = (head & 1) === 1;
        if (isHeadOdd !== isYOdd)
          y = Fp.neg(y);
        return { x: x2, y };
      } else if (length === uncomp && head === 4) {
        const L = Fp.BYTES;
        const x2 = Fp.fromBytes(tail.subarray(0, L));
        const y = Fp.fromBytes(tail.subarray(L, L * 2));
        if (!isValidXY(x2, y))
          throw new Error("bad point: is not on curve");
        return { x: x2, y };
      } else {
        throw new Error(`bad point: got length ${length}, expected compressed=${comp} or uncompressed=${uncomp}`);
      }
    }
    const encodePoint = extraOpts.toBytes || pointToBytes;
    const decodePoint = extraOpts.fromBytes || pointFromBytes;
    function weierstrassEquation(x2) {
      const x22 = Fp.sqr(x2);
      const x3 = Fp.mul(x22, x2);
      return Fp.add(Fp.add(x3, Fp.mul(x2, CURVE.a)), CURVE.b);
    }
    function isValidXY(x2, y) {
      const left = Fp.sqr(y);
      const right = weierstrassEquation(x2);
      return Fp.eql(left, right);
    }
    if (!isValidXY(CURVE.Gx, CURVE.Gy))
      throw new Error("bad curve params: generator point");
    const _4a3 = Fp.mul(Fp.pow(CURVE.a, _3n2), _4n2);
    const _27b2 = Fp.mul(Fp.sqr(CURVE.b), BigInt(27));
    if (Fp.is0(Fp.add(_4a3, _27b2)))
      throw new Error("bad curve params: a or b");
    function acoord(title, n, banZero = false) {
      if (!Fp.isValid(n) || banZero && Fp.is0(n))
        throw new Error(`bad point coordinate ${title}`);
      return n;
    }
    function aprjpoint(other) {
      if (!(other instanceof Point))
        throw new Error("ProjectivePoint expected");
    }
    function splitEndoScalarN(k) {
      if (!endo || !endo.basises)
        throw new Error("no endo");
      return _splitEndoScalar(k, endo.basises, Fn.ORDER);
    }
    const toAffineMemo = memoized((p, iz) => {
      const { X, Y, Z } = p;
      if (Fp.eql(Z, Fp.ONE))
        return { x: X, y: Y };
      const is0 = p.is0();
      if (iz == null)
        iz = is0 ? Fp.ONE : Fp.inv(Z);
      const x2 = Fp.mul(X, iz);
      const y = Fp.mul(Y, iz);
      const zz = Fp.mul(Z, iz);
      if (is0)
        return { x: Fp.ZERO, y: Fp.ZERO };
      if (!Fp.eql(zz, Fp.ONE))
        throw new Error("invZ was invalid");
      return { x: x2, y };
    });
    const assertValidMemo = memoized((p) => {
      if (p.is0()) {
        if (extraOpts.allowInfinityPoint && !Fp.is0(p.Y))
          return;
        throw new Error("bad point: ZERO");
      }
      const { x: x2, y } = p.toAffine();
      if (!Fp.isValid(x2) || !Fp.isValid(y))
        throw new Error("bad point: x or y not field elements");
      if (!isValidXY(x2, y))
        throw new Error("bad point: equation left != right");
      if (!p.isTorsionFree())
        throw new Error("bad point: not in prime-order subgroup");
      return true;
    });
    function finishEndo(endoBeta, k1p, k2p, k1neg, k2neg) {
      k2p = new Point(Fp.mul(k2p.X, endoBeta), k2p.Y, k2p.Z);
      k1p = negateCt(k1neg, k1p);
      k2p = negateCt(k2neg, k2p);
      return k1p.add(k2p);
    }
    class Point {
      /** Does NOT validate if the point is valid. Use `.assertValidity()`. */
      constructor(X, Y, Z) {
        this.X = acoord("x", X);
        this.Y = acoord("y", Y, true);
        this.Z = acoord("z", Z);
        Object.freeze(this);
      }
      static CURVE() {
        return CURVE;
      }
      /** Does NOT validate if the point is valid. Use `.assertValidity()`. */
      static fromAffine(p) {
        const { x: x2, y } = p || {};
        if (!p || !Fp.isValid(x2) || !Fp.isValid(y))
          throw new Error("invalid affine point");
        if (p instanceof Point)
          throw new Error("projective point not allowed");
        if (Fp.is0(x2) && Fp.is0(y))
          return Point.ZERO;
        return new Point(x2, y, Fp.ONE);
      }
      static fromBytes(bytes) {
        const P = Point.fromAffine(decodePoint(_abytes2(bytes, void 0, "point")));
        P.assertValidity();
        return P;
      }
      static fromHex(hex) {
        return Point.fromBytes(ensureBytes("pointHex", hex));
      }
      get x() {
        return this.toAffine().x;
      }
      get y() {
        return this.toAffine().y;
      }
      /**
       *
       * @param windowSize
       * @param isLazy true will defer table computation until the first multiplication
       * @returns
       */
      precompute(windowSize = 8, isLazy = true) {
        wnaf.createCache(this, windowSize);
        if (!isLazy)
          this.multiply(_3n2);
        return this;
      }
      // TODO: return `this`
      /** A point on curve is valid if it conforms to equation. */
      assertValidity() {
        assertValidMemo(this);
      }
      hasEvenY() {
        const { y } = this.toAffine();
        if (!Fp.isOdd)
          throw new Error("Field doesn't support isOdd");
        return !Fp.isOdd(y);
      }
      /** Compare one point to another. */
      equals(other) {
        aprjpoint(other);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = other;
        const U1 = Fp.eql(Fp.mul(X1, Z2), Fp.mul(X2, Z1));
        const U2 = Fp.eql(Fp.mul(Y1, Z2), Fp.mul(Y2, Z1));
        return U1 && U2;
      }
      /** Flips point to one corresponding to (x, -y) in Affine coordinates. */
      negate() {
        return new Point(this.X, Fp.neg(this.Y), this.Z);
      }
      // Renes-Costello-Batina exception-free doubling formula.
      // There is 30% faster Jacobian formula, but it is not complete.
      // https://eprint.iacr.org/2015/1060, algorithm 3
      // Cost: 8M + 3S + 3*a + 2*b3 + 15add.
      double() {
        const { a, b } = CURVE;
        const b3 = Fp.mul(b, _3n2);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        let X3 = Fp.ZERO, Y3 = Fp.ZERO, Z3 = Fp.ZERO;
        let t0 = Fp.mul(X1, X1);
        let t1 = Fp.mul(Y1, Y1);
        let t2 = Fp.mul(Z1, Z1);
        let t3 = Fp.mul(X1, Y1);
        t3 = Fp.add(t3, t3);
        Z3 = Fp.mul(X1, Z1);
        Z3 = Fp.add(Z3, Z3);
        X3 = Fp.mul(a, Z3);
        Y3 = Fp.mul(b3, t2);
        Y3 = Fp.add(X3, Y3);
        X3 = Fp.sub(t1, Y3);
        Y3 = Fp.add(t1, Y3);
        Y3 = Fp.mul(X3, Y3);
        X3 = Fp.mul(t3, X3);
        Z3 = Fp.mul(b3, Z3);
        t2 = Fp.mul(a, t2);
        t3 = Fp.sub(t0, t2);
        t3 = Fp.mul(a, t3);
        t3 = Fp.add(t3, Z3);
        Z3 = Fp.add(t0, t0);
        t0 = Fp.add(Z3, t0);
        t0 = Fp.add(t0, t2);
        t0 = Fp.mul(t0, t3);
        Y3 = Fp.add(Y3, t0);
        t2 = Fp.mul(Y1, Z1);
        t2 = Fp.add(t2, t2);
        t0 = Fp.mul(t2, t3);
        X3 = Fp.sub(X3, t0);
        Z3 = Fp.mul(t2, t1);
        Z3 = Fp.add(Z3, Z3);
        Z3 = Fp.add(Z3, Z3);
        return new Point(X3, Y3, Z3);
      }
      // Renes-Costello-Batina exception-free addition formula.
      // There is 30% faster Jacobian formula, but it is not complete.
      // https://eprint.iacr.org/2015/1060, algorithm 1
      // Cost: 12M + 0S + 3*a + 3*b3 + 23add.
      add(other) {
        aprjpoint(other);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = other;
        let X3 = Fp.ZERO, Y3 = Fp.ZERO, Z3 = Fp.ZERO;
        const a = CURVE.a;
        const b3 = Fp.mul(CURVE.b, _3n2);
        let t0 = Fp.mul(X1, X2);
        let t1 = Fp.mul(Y1, Y2);
        let t2 = Fp.mul(Z1, Z2);
        let t3 = Fp.add(X1, Y1);
        let t4 = Fp.add(X2, Y2);
        t3 = Fp.mul(t3, t4);
        t4 = Fp.add(t0, t1);
        t3 = Fp.sub(t3, t4);
        t4 = Fp.add(X1, Z1);
        let t5 = Fp.add(X2, Z2);
        t4 = Fp.mul(t4, t5);
        t5 = Fp.add(t0, t2);
        t4 = Fp.sub(t4, t5);
        t5 = Fp.add(Y1, Z1);
        X3 = Fp.add(Y2, Z2);
        t5 = Fp.mul(t5, X3);
        X3 = Fp.add(t1, t2);
        t5 = Fp.sub(t5, X3);
        Z3 = Fp.mul(a, t4);
        X3 = Fp.mul(b3, t2);
        Z3 = Fp.add(X3, Z3);
        X3 = Fp.sub(t1, Z3);
        Z3 = Fp.add(t1, Z3);
        Y3 = Fp.mul(X3, Z3);
        t1 = Fp.add(t0, t0);
        t1 = Fp.add(t1, t0);
        t2 = Fp.mul(a, t2);
        t4 = Fp.mul(b3, t4);
        t1 = Fp.add(t1, t2);
        t2 = Fp.sub(t0, t2);
        t2 = Fp.mul(a, t2);
        t4 = Fp.add(t4, t2);
        t0 = Fp.mul(t1, t4);
        Y3 = Fp.add(Y3, t0);
        t0 = Fp.mul(t5, t4);
        X3 = Fp.mul(t3, X3);
        X3 = Fp.sub(X3, t0);
        t0 = Fp.mul(t3, t1);
        Z3 = Fp.mul(t5, Z3);
        Z3 = Fp.add(Z3, t0);
        return new Point(X3, Y3, Z3);
      }
      subtract(other) {
        return this.add(other.negate());
      }
      is0() {
        return this.equals(Point.ZERO);
      }
      /**
       * Constant time multiplication.
       * Uses wNAF method. Windowed method may be 10% faster,
       * but takes 2x longer to generate and consumes 2x memory.
       * Uses precomputes when available.
       * Uses endomorphism for Koblitz curves.
       * @param scalar by which the point would be multiplied
       * @returns New point
       */
      multiply(scalar) {
        const { endo: endo2 } = extraOpts;
        if (!Fn.isValidNot0(scalar))
          throw new Error("invalid scalar: out of range");
        let point, fake;
        const mul = (n) => wnaf.cached(this, n, (p) => normalizeZ(Point, p));
        if (endo2) {
          const { k1neg, k1, k2neg, k2 } = splitEndoScalarN(scalar);
          const { p: k1p, f: k1f } = mul(k1);
          const { p: k2p, f: k2f } = mul(k2);
          fake = k1f.add(k2f);
          point = finishEndo(endo2.beta, k1p, k2p, k1neg, k2neg);
        } else {
          const { p, f } = mul(scalar);
          point = p;
          fake = f;
        }
        return normalizeZ(Point, [point, fake])[0];
      }
      /**
       * Non-constant-time multiplication. Uses double-and-add algorithm.
       * It's faster, but should only be used when you don't care about
       * an exposed secret key e.g. sig verification, which works over *public* keys.
       */
      multiplyUnsafe(sc) {
        const { endo: endo2 } = extraOpts;
        const p = this;
        if (!Fn.isValid(sc))
          throw new Error("invalid scalar: out of range");
        if (sc === _0n4 || p.is0())
          return Point.ZERO;
        if (sc === _1n4)
          return p;
        if (wnaf.hasCache(this))
          return this.multiply(sc);
        if (endo2) {
          const { k1neg, k1, k2neg, k2 } = splitEndoScalarN(sc);
          const { p1, p2 } = mulEndoUnsafe(Point, p, k1, k2);
          return finishEndo(endo2.beta, p1, p2, k1neg, k2neg);
        } else {
          return wnaf.unsafe(p, sc);
        }
      }
      multiplyAndAddUnsafe(Q, a, b) {
        const sum = this.multiplyUnsafe(a).add(Q.multiplyUnsafe(b));
        return sum.is0() ? void 0 : sum;
      }
      /**
       * Converts Projective point to affine (x, y) coordinates.
       * @param invertedZ Z^-1 (inverted zero) - optional, precomputation is useful for invertBatch
       */
      toAffine(invertedZ) {
        return toAffineMemo(this, invertedZ);
      }
      /**
       * Checks whether Point is free of torsion elements (is in prime subgroup).
       * Always torsion-free for cofactor=1 curves.
       */
      isTorsionFree() {
        const { isTorsionFree } = extraOpts;
        if (cofactor === _1n4)
          return true;
        if (isTorsionFree)
          return isTorsionFree(Point, this);
        return wnaf.unsafe(this, CURVE_ORDER).is0();
      }
      clearCofactor() {
        const { clearCofactor } = extraOpts;
        if (cofactor === _1n4)
          return this;
        if (clearCofactor)
          return clearCofactor(Point, this);
        return cofactor < Fn.ORDER ? this.multiplyUnsafe(cofactor) : wnaf._unsafeLadder(this, cofactor);
      }
      isSmallOrder() {
        return this.clearCofactor().is0();
      }
      toBytes(isCompressed = true) {
        _abool2(isCompressed, "isCompressed");
        this.assertValidity();
        return encodePoint(Point, this, isCompressed);
      }
      toHex(isCompressed = true) {
        return bytesToHex(this.toBytes(isCompressed));
      }
      toString() {
        return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
      }
      // TODO: remove
      get px() {
        return this.X;
      }
      get py() {
        return this.X;
      }
      get pz() {
        return this.Z;
      }
      toRawBytes(isCompressed = true) {
        return this.toBytes(isCompressed);
      }
      _setWindowSize(windowSize) {
        this.precompute(windowSize);
      }
      static normalizeZ(points) {
        return normalizeZ(Point, points);
      }
      static msm(points, scalars) {
        return pippenger(Point, Fn, points, scalars);
      }
      static fromPrivateKey(privateKey) {
        return Point.BASE.multiply(_normFnElement(Fn, privateKey));
      }
    }
    Point.BASE = new Point(CURVE.Gx, CURVE.Gy, Fp.ONE);
    Point.ZERO = new Point(Fp.ZERO, Fp.ONE, Fp.ZERO);
    Point.Fp = Fp;
    Point.Fn = Fn;
    const bits = Fn.BITS;
    const wnaf = new wNAF(Point, extraOpts.endo ? Math.ceil(bits / 2) : bits);
    Point.BASE.precompute(8);
    return Point;
  }
  function pprefix(hasEvenY) {
    return Uint8Array.of(hasEvenY ? 2 : 3);
  }
  function getWLengths(Fp, Fn) {
    return {
      secretKey: Fn.BYTES,
      publicKey: 1 + Fp.BYTES,
      publicKeyUncompressed: 1 + 2 * Fp.BYTES,
      publicKeyHasPrefix: true,
      signature: 2 * Fn.BYTES
    };
  }
  function ecdh(Point, ecdhOpts = {}) {
    const { Fn } = Point;
    const randomBytes_ = ecdhOpts.randomBytes || randomBytes;
    const lengths = Object.assign(getWLengths(Point.Fp, Fn), { seed: getMinHashLength(Fn.ORDER) });
    function isValidSecretKey(secretKey) {
      try {
        return !!_normFnElement(Fn, secretKey);
      } catch (error) {
        return false;
      }
    }
    function isValidPublicKey(publicKey, isCompressed) {
      const { publicKey: comp, publicKeyUncompressed } = lengths;
      try {
        const l = publicKey.length;
        if (isCompressed === true && l !== comp)
          return false;
        if (isCompressed === false && l !== publicKeyUncompressed)
          return false;
        return !!Point.fromBytes(publicKey);
      } catch (error) {
        return false;
      }
    }
    function randomSecretKey(seed = randomBytes_(lengths.seed)) {
      return mapHashToField(_abytes2(seed, lengths.seed, "seed"), Fn.ORDER);
    }
    function getPublicKey(secretKey, isCompressed = true) {
      return Point.BASE.multiply(_normFnElement(Fn, secretKey)).toBytes(isCompressed);
    }
    function keygen(seed) {
      const secretKey = randomSecretKey(seed);
      return { secretKey, publicKey: getPublicKey(secretKey) };
    }
    function isProbPub(item) {
      if (typeof item === "bigint")
        return false;
      if (item instanceof Point)
        return true;
      const { secretKey, publicKey, publicKeyUncompressed } = lengths;
      if (Fn.allowedLengths || secretKey === publicKey)
        return void 0;
      const l = ensureBytes("key", item).length;
      return l === publicKey || l === publicKeyUncompressed;
    }
    function getSharedSecret2(secretKeyA, publicKeyB, isCompressed = true) {
      if (isProbPub(secretKeyA) === true)
        throw new Error("first arg must be private key");
      if (isProbPub(publicKeyB) === false)
        throw new Error("second arg must be public key");
      const s = _normFnElement(Fn, secretKeyA);
      const b = Point.fromHex(publicKeyB);
      return b.multiply(s).toBytes(isCompressed);
    }
    const utils = {
      isValidSecretKey,
      isValidPublicKey,
      randomSecretKey,
      // TODO: remove
      isValidPrivateKey: isValidSecretKey,
      randomPrivateKey: randomSecretKey,
      normPrivateKeyToScalar: (key) => _normFnElement(Fn, key),
      precompute(windowSize = 8, point = Point.BASE) {
        return point.precompute(windowSize, false);
      }
    };
    return Object.freeze({ getPublicKey, getSharedSecret: getSharedSecret2, keygen, Point, utils, lengths });
  }
  function ecdsa(Point, hash, ecdsaOpts = {}) {
    ahash(hash);
    _validateObject(ecdsaOpts, {}, {
      hmac: "function",
      lowS: "boolean",
      randomBytes: "function",
      bits2int: "function",
      bits2int_modN: "function"
    });
    const randomBytes3 = ecdsaOpts.randomBytes || randomBytes;
    const hmac3 = ecdsaOpts.hmac || ((key, ...msgs) => hmac(hash, key, concatBytes(...msgs)));
    const { Fp, Fn } = Point;
    const { ORDER: CURVE_ORDER, BITS: fnBits } = Fn;
    const { keygen, getPublicKey, getSharedSecret: getSharedSecret2, utils, lengths } = ecdh(Point, ecdsaOpts);
    const defaultSigOpts = {
      prehash: false,
      lowS: typeof ecdsaOpts.lowS === "boolean" ? ecdsaOpts.lowS : false,
      format: void 0,
      //'compact' as ECDSASigFormat,
      extraEntropy: false
    };
    const defaultSigOpts_format = "compact";
    function isBiggerThanHalfOrder(number) {
      const HALF = CURVE_ORDER >> _1n4;
      return number > HALF;
    }
    function validateRS(title, num) {
      if (!Fn.isValidNot0(num))
        throw new Error(`invalid signature ${title}: out of range 1..Point.Fn.ORDER`);
      return num;
    }
    function validateSigLength(bytes, format) {
      validateSigFormat(format);
      const size = lengths.signature;
      const sizer = format === "compact" ? size : format === "recovered" ? size + 1 : void 0;
      return _abytes2(bytes, sizer, `${format} signature`);
    }
    class Signature {
      constructor(r, s, recovery) {
        this.r = validateRS("r", r);
        this.s = validateRS("s", s);
        if (recovery != null)
          this.recovery = recovery;
        Object.freeze(this);
      }
      static fromBytes(bytes, format = defaultSigOpts_format) {
        validateSigLength(bytes, format);
        let recid;
        if (format === "der") {
          const { r: r2, s: s2 } = DER.toSig(_abytes2(bytes));
          return new Signature(r2, s2);
        }
        if (format === "recovered") {
          recid = bytes[0];
          format = "compact";
          bytes = bytes.subarray(1);
        }
        const L = Fn.BYTES;
        const r = bytes.subarray(0, L);
        const s = bytes.subarray(L, L * 2);
        return new Signature(Fn.fromBytes(r), Fn.fromBytes(s), recid);
      }
      static fromHex(hex, format) {
        return this.fromBytes(hexToBytes(hex), format);
      }
      addRecoveryBit(recovery) {
        return new Signature(this.r, this.s, recovery);
      }
      recoverPublicKey(messageHash) {
        const FIELD_ORDER = Fp.ORDER;
        const { r, s, recovery: rec } = this;
        if (rec == null || ![0, 1, 2, 3].includes(rec))
          throw new Error("recovery id invalid");
        const hasCofactor = CURVE_ORDER * _2n2 < FIELD_ORDER;
        if (hasCofactor && rec > 1)
          throw new Error("recovery id is ambiguous for h>1 curve");
        const radj = rec === 2 || rec === 3 ? r + CURVE_ORDER : r;
        if (!Fp.isValid(radj))
          throw new Error("recovery id 2 or 3 invalid");
        const x2 = Fp.toBytes(radj);
        const R = Point.fromBytes(concatBytes(pprefix((rec & 1) === 0), x2));
        const ir = Fn.inv(radj);
        const h = bits2int_modN(ensureBytes("msgHash", messageHash));
        const u1 = Fn.create(-h * ir);
        const u2 = Fn.create(s * ir);
        const Q = Point.BASE.multiplyUnsafe(u1).add(R.multiplyUnsafe(u2));
        if (Q.is0())
          throw new Error("point at infinify");
        Q.assertValidity();
        return Q;
      }
      // Signatures should be low-s, to prevent malleability.
      hasHighS() {
        return isBiggerThanHalfOrder(this.s);
      }
      toBytes(format = defaultSigOpts_format) {
        validateSigFormat(format);
        if (format === "der")
          return hexToBytes(DER.hexFromSig(this));
        const r = Fn.toBytes(this.r);
        const s = Fn.toBytes(this.s);
        if (format === "recovered") {
          if (this.recovery == null)
            throw new Error("recovery bit must be present");
          return concatBytes(Uint8Array.of(this.recovery), r, s);
        }
        return concatBytes(r, s);
      }
      toHex(format) {
        return bytesToHex(this.toBytes(format));
      }
      // TODO: remove
      assertValidity() {
      }
      static fromCompact(hex) {
        return Signature.fromBytes(ensureBytes("sig", hex), "compact");
      }
      static fromDER(hex) {
        return Signature.fromBytes(ensureBytes("sig", hex), "der");
      }
      normalizeS() {
        return this.hasHighS() ? new Signature(this.r, Fn.neg(this.s), this.recovery) : this;
      }
      toDERRawBytes() {
        return this.toBytes("der");
      }
      toDERHex() {
        return bytesToHex(this.toBytes("der"));
      }
      toCompactRawBytes() {
        return this.toBytes("compact");
      }
      toCompactHex() {
        return bytesToHex(this.toBytes("compact"));
      }
    }
    const bits2int = ecdsaOpts.bits2int || function bits2int_def(bytes) {
      if (bytes.length > 8192)
        throw new Error("input is too large");
      const num = bytesToNumberBE(bytes);
      const delta = bytes.length * 8 - fnBits;
      return delta > 0 ? num >> BigInt(delta) : num;
    };
    const bits2int_modN = ecdsaOpts.bits2int_modN || function bits2int_modN_def(bytes) {
      return Fn.create(bits2int(bytes));
    };
    const ORDER_MASK = bitMask(fnBits);
    function int2octets(num) {
      aInRange("num < 2^" + fnBits, num, _0n4, ORDER_MASK);
      return Fn.toBytes(num);
    }
    function validateMsgAndHash(message, prehash) {
      _abytes2(message, void 0, "message");
      return prehash ? _abytes2(hash(message), void 0, "prehashed message") : message;
    }
    function prepSig(message, privateKey, opts) {
      if (["recovered", "canonical"].some((k) => k in opts))
        throw new Error("sign() legacy options not supported");
      const { lowS, prehash, extraEntropy } = validateSigOpts(opts, defaultSigOpts);
      message = validateMsgAndHash(message, prehash);
      const h1int = bits2int_modN(message);
      const d = _normFnElement(Fn, privateKey);
      const seedArgs = [int2octets(d), int2octets(h1int)];
      if (extraEntropy != null && extraEntropy !== false) {
        const e = extraEntropy === true ? randomBytes3(lengths.secretKey) : extraEntropy;
        seedArgs.push(ensureBytes("extraEntropy", e));
      }
      const seed = concatBytes(...seedArgs);
      const m = h1int;
      function k2sig(kBytes) {
        const k = bits2int(kBytes);
        if (!Fn.isValidNot0(k))
          return;
        const ik = Fn.inv(k);
        const q = Point.BASE.multiply(k).toAffine();
        const r = Fn.create(q.x);
        if (r === _0n4)
          return;
        const s = Fn.create(ik * Fn.create(m + r * d));
        if (s === _0n4)
          return;
        let recovery = (q.x === r ? 0 : 2) | Number(q.y & _1n4);
        let normS = s;
        if (lowS && isBiggerThanHalfOrder(s)) {
          normS = Fn.neg(s);
          recovery ^= 1;
        }
        return new Signature(r, normS, recovery);
      }
      return { seed, k2sig };
    }
    function sign(message, secretKey, opts = {}) {
      message = ensureBytes("message", message);
      const { seed, k2sig } = prepSig(message, secretKey, opts);
      const drbg = createHmacDrbg(hash.outputLen, Fn.BYTES, hmac3);
      const sig = drbg(seed, k2sig);
      return sig;
    }
    function tryParsingSig(sg) {
      let sig = void 0;
      const isHex = typeof sg === "string" || isBytes(sg);
      const isObj = !isHex && sg !== null && typeof sg === "object" && typeof sg.r === "bigint" && typeof sg.s === "bigint";
      if (!isHex && !isObj)
        throw new Error("invalid signature, expected Uint8Array, hex string or Signature instance");
      if (isObj) {
        sig = new Signature(sg.r, sg.s);
      } else if (isHex) {
        try {
          sig = Signature.fromBytes(ensureBytes("sig", sg), "der");
        } catch (derError) {
          if (!(derError instanceof DER.Err))
            throw derError;
        }
        if (!sig) {
          try {
            sig = Signature.fromBytes(ensureBytes("sig", sg), "compact");
          } catch (error) {
            return false;
          }
        }
      }
      if (!sig)
        return false;
      return sig;
    }
    function verify(signature, message, publicKey, opts = {}) {
      const { lowS, prehash, format } = validateSigOpts(opts, defaultSigOpts);
      publicKey = ensureBytes("publicKey", publicKey);
      message = validateMsgAndHash(ensureBytes("message", message), prehash);
      if ("strict" in opts)
        throw new Error("options.strict was renamed to lowS");
      const sig = format === void 0 ? tryParsingSig(signature) : Signature.fromBytes(ensureBytes("sig", signature), format);
      if (sig === false)
        return false;
      try {
        const P = Point.fromBytes(publicKey);
        if (lowS && sig.hasHighS())
          return false;
        const { r, s } = sig;
        const h = bits2int_modN(message);
        const is = Fn.inv(s);
        const u1 = Fn.create(h * is);
        const u2 = Fn.create(r * is);
        const R = Point.BASE.multiplyUnsafe(u1).add(P.multiplyUnsafe(u2));
        if (R.is0())
          return false;
        const v = Fn.create(R.x);
        return v === r;
      } catch (e) {
        return false;
      }
    }
    function recoverPublicKey(signature, message, opts = {}) {
      const { prehash } = validateSigOpts(opts, defaultSigOpts);
      message = validateMsgAndHash(message, prehash);
      return Signature.fromBytes(signature, "recovered").recoverPublicKey(message).toBytes();
    }
    return Object.freeze({
      keygen,
      getPublicKey,
      getSharedSecret: getSharedSecret2,
      utils,
      lengths,
      Point,
      sign,
      verify,
      recoverPublicKey,
      Signature,
      hash
    });
  }
  function _weierstrass_legacy_opts_to_new(c) {
    const CURVE = {
      a: c.a,
      b: c.b,
      p: c.Fp.ORDER,
      n: c.n,
      h: c.h,
      Gx: c.Gx,
      Gy: c.Gy
    };
    const Fp = c.Fp;
    let allowedLengths = c.allowedPrivateKeyLengths ? Array.from(new Set(c.allowedPrivateKeyLengths.map((l) => Math.ceil(l / 2)))) : void 0;
    const Fn = Field(CURVE.n, {
      BITS: c.nBitLength,
      allowedLengths,
      modFromBytes: c.wrapPrivateKey
    });
    const curveOpts = {
      Fp,
      Fn,
      allowInfinityPoint: c.allowInfinityPoint,
      endo: c.endo,
      isTorsionFree: c.isTorsionFree,
      clearCofactor: c.clearCofactor,
      fromBytes: c.fromBytes,
      toBytes: c.toBytes
    };
    return { CURVE, curveOpts };
  }
  function _ecdsa_legacy_opts_to_new(c) {
    const { CURVE, curveOpts } = _weierstrass_legacy_opts_to_new(c);
    const ecdsaOpts = {
      hmac: c.hmac,
      randomBytes: c.randomBytes,
      lowS: c.lowS,
      bits2int: c.bits2int,
      bits2int_modN: c.bits2int_modN
    };
    return { CURVE, curveOpts, hash: c.hash, ecdsaOpts };
  }
  function _ecdsa_new_output_to_legacy(c, _ecdsa) {
    const Point = _ecdsa.Point;
    return Object.assign({}, _ecdsa, {
      ProjectivePoint: Point,
      CURVE: Object.assign({}, c, nLength(Point.Fn.ORDER, Point.Fn.BITS))
    });
  }
  function weierstrass(c) {
    const { CURVE, curveOpts, hash, ecdsaOpts } = _ecdsa_legacy_opts_to_new(c);
    const Point = weierstrassN(CURVE, curveOpts);
    const signs = ecdsa(Point, hash, ecdsaOpts);
    return _ecdsa_new_output_to_legacy(c, signs);
  }

  // node_modules/@noble/ciphers/esm/utils.js
  function isBytes2(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
  }
  function abytes2(b, ...lengths) {
    if (!isBytes2(b))
      throw new Error("Uint8Array expected");
    if (lengths.length > 0 && !lengths.includes(b.length))
      throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
  }
  function aexists2(instance, checkFinished = true) {
    if (instance.destroyed)
      throw new Error("Hash instance has been destroyed");
    if (checkFinished && instance.finished)
      throw new Error("Hash#digest() has already been called");
  }
  function aoutput(out, instance) {
    abytes2(out);
    const min = instance.outputLen;
    if (out.length < min) {
      throw new Error("digestInto() expects output buffer of length at least " + min);
    }
  }
  function u32(arr) {
    return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean2(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  var hasHexBuiltin2 = /* @__PURE__ */ (() => (
    // @ts-ignore
    typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
  ))();
  var asciis2 = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
  function asciiToBase162(ch) {
    if (ch >= asciis2._0 && ch <= asciis2._9)
      return ch - asciis2._0;
    if (ch >= asciis2.A && ch <= asciis2.F)
      return ch - (asciis2.A - 10);
    if (ch >= asciis2.a && ch <= asciis2.f)
      return ch - (asciis2.a - 10);
    return;
  }
  function hexToBytes2(hex) {
    if (typeof hex !== "string")
      throw new Error("hex string expected, got " + typeof hex);
    if (hasHexBuiltin2)
      return Uint8Array.fromHex(hex);
    const hl = hex.length;
    const al = hl / 2;
    if (hl % 2)
      throw new Error("hex string expected, got unpadded hex of length " + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
      const n1 = asciiToBase162(hex.charCodeAt(hi));
      const n2 = asciiToBase162(hex.charCodeAt(hi + 1));
      if (n1 === void 0 || n2 === void 0) {
        const char = hex[hi] + hex[hi + 1];
        throw new Error('hex string expected, got non-hex character "' + char + '" at index ' + hi);
      }
      array[ai] = n1 * 16 + n2;
    }
    return array;
  }
  function utf8ToBytes2(str) {
    if (typeof str !== "string")
      throw new Error("string expected");
    return new Uint8Array(new TextEncoder().encode(str));
  }
  function toBytes2(data) {
    if (typeof data === "string")
      data = utf8ToBytes2(data);
    else if (isBytes2(data))
      data = copyBytes2(data);
    else
      throw new Error("Uint8Array expected, got " + typeof data);
    return data;
  }
  function setBigUint64(view, byteOffset, value, isLE2) {
    if (typeof view.setBigUint64 === "function")
      return view.setBigUint64(byteOffset, value, isLE2);
    const _32n = BigInt(32);
    const _u32_max = BigInt(4294967295);
    const wh = Number(value >> _32n & _u32_max);
    const wl = Number(value & _u32_max);
    const h = isLE2 ? 4 : 0;
    const l = isLE2 ? 0 : 4;
    view.setUint32(byteOffset + h, wh, isLE2);
    view.setUint32(byteOffset + l, wl, isLE2);
  }
  function copyBytes2(bytes) {
    return Uint8Array.from(bytes);
  }

  // node_modules/@noble/ciphers/esm/_polyval.js
  var BLOCK_SIZE = 16;
  var ZEROS16 = /* @__PURE__ */ new Uint8Array(16);
  var ZEROS32 = u32(ZEROS16);
  var POLY = 225;
  var mul2 = (s0, s1, s2, s3) => {
    const hiBit = s3 & 1;
    return {
      s3: s2 << 31 | s3 >>> 1,
      s2: s1 << 31 | s2 >>> 1,
      s1: s0 << 31 | s1 >>> 1,
      s0: s0 >>> 1 ^ POLY << 24 & -(hiBit & 1)
      // reduce % poly
    };
  };
  var swapLE = (n) => (n >>> 0 & 255) << 24 | (n >>> 8 & 255) << 16 | (n >>> 16 & 255) << 8 | n >>> 24 & 255 | 0;
  function _toGHASHKey(k) {
    k.reverse();
    const hiBit = k[15] & 1;
    let carry = 0;
    for (let i = 0; i < k.length; i++) {
      const t = k[i];
      k[i] = t >>> 1 | carry;
      carry = (t & 1) << 7;
    }
    k[0] ^= -hiBit & 225;
    return k;
  }
  var estimateWindow = (bytes) => {
    if (bytes > 64 * 1024)
      return 8;
    if (bytes > 1024)
      return 4;
    return 2;
  };
  var GHASH = class {
    // We select bits per window adaptively based on expectedLength
    constructor(key, expectedLength) {
      this.blockLen = BLOCK_SIZE;
      this.outputLen = BLOCK_SIZE;
      this.s0 = 0;
      this.s1 = 0;
      this.s2 = 0;
      this.s3 = 0;
      this.finished = false;
      key = toBytes2(key);
      abytes2(key, 16);
      const kView = createView(key);
      let k0 = kView.getUint32(0, false);
      let k1 = kView.getUint32(4, false);
      let k2 = kView.getUint32(8, false);
      let k3 = kView.getUint32(12, false);
      const doubles = [];
      for (let i = 0; i < 128; i++) {
        doubles.push({ s0: swapLE(k0), s1: swapLE(k1), s2: swapLE(k2), s3: swapLE(k3) });
        ({ s0: k0, s1: k1, s2: k2, s3: k3 } = mul2(k0, k1, k2, k3));
      }
      const W = estimateWindow(expectedLength || 1024);
      if (![1, 2, 4, 8].includes(W))
        throw new Error("ghash: invalid window size, expected 2, 4 or 8");
      this.W = W;
      const bits = 128;
      const windows = bits / W;
      const windowSize = this.windowSize = 2 ** W;
      const items = [];
      for (let w = 0; w < windows; w++) {
        for (let byte = 0; byte < windowSize; byte++) {
          let s0 = 0, s1 = 0, s2 = 0, s3 = 0;
          for (let j = 0; j < W; j++) {
            const bit = byte >>> W - j - 1 & 1;
            if (!bit)
              continue;
            const { s0: d0, s1: d1, s2: d2, s3: d3 } = doubles[W * w + j];
            s0 ^= d0, s1 ^= d1, s2 ^= d2, s3 ^= d3;
          }
          items.push({ s0, s1, s2, s3 });
        }
      }
      this.t = items;
    }
    _updateBlock(s0, s1, s2, s3) {
      s0 ^= this.s0, s1 ^= this.s1, s2 ^= this.s2, s3 ^= this.s3;
      const { W, t, windowSize } = this;
      let o0 = 0, o1 = 0, o2 = 0, o3 = 0;
      const mask = (1 << W) - 1;
      let w = 0;
      for (const num of [s0, s1, s2, s3]) {
        for (let bytePos = 0; bytePos < 4; bytePos++) {
          const byte = num >>> 8 * bytePos & 255;
          for (let bitPos = 8 / W - 1; bitPos >= 0; bitPos--) {
            const bit = byte >>> W * bitPos & mask;
            const { s0: e0, s1: e1, s2: e2, s3: e3 } = t[w * windowSize + bit];
            o0 ^= e0, o1 ^= e1, o2 ^= e2, o3 ^= e3;
            w += 1;
          }
        }
      }
      this.s0 = o0;
      this.s1 = o1;
      this.s2 = o2;
      this.s3 = o3;
    }
    update(data) {
      aexists2(this);
      data = toBytes2(data);
      abytes2(data);
      const b32 = u32(data);
      const blocks = Math.floor(data.length / BLOCK_SIZE);
      const left = data.length % BLOCK_SIZE;
      for (let i = 0; i < blocks; i++) {
        this._updateBlock(b32[i * 4 + 0], b32[i * 4 + 1], b32[i * 4 + 2], b32[i * 4 + 3]);
      }
      if (left) {
        ZEROS16.set(data.subarray(blocks * BLOCK_SIZE));
        this._updateBlock(ZEROS32[0], ZEROS32[1], ZEROS32[2], ZEROS32[3]);
        clean2(ZEROS32);
      }
      return this;
    }
    destroy() {
      const { t } = this;
      for (const elm of t) {
        elm.s0 = 0, elm.s1 = 0, elm.s2 = 0, elm.s3 = 0;
      }
    }
    digestInto(out) {
      aexists2(this);
      aoutput(out, this);
      this.finished = true;
      const { s0, s1, s2, s3 } = this;
      const o32 = u32(out);
      o32[0] = s0;
      o32[1] = s1;
      o32[2] = s2;
      o32[3] = s3;
      return out;
    }
    digest() {
      const res = new Uint8Array(BLOCK_SIZE);
      this.digestInto(res);
      this.destroy();
      return res;
    }
  };
  var Polyval = class extends GHASH {
    constructor(key, expectedLength) {
      key = toBytes2(key);
      abytes2(key);
      const ghKey = _toGHASHKey(copyBytes2(key));
      super(ghKey, expectedLength);
      clean2(ghKey);
    }
    update(data) {
      data = toBytes2(data);
      aexists2(this);
      const b32 = u32(data);
      const left = data.length % BLOCK_SIZE;
      const blocks = Math.floor(data.length / BLOCK_SIZE);
      for (let i = 0; i < blocks; i++) {
        this._updateBlock(swapLE(b32[i * 4 + 3]), swapLE(b32[i * 4 + 2]), swapLE(b32[i * 4 + 1]), swapLE(b32[i * 4 + 0]));
      }
      if (left) {
        ZEROS16.set(data.subarray(blocks * BLOCK_SIZE));
        this._updateBlock(swapLE(ZEROS32[3]), swapLE(ZEROS32[2]), swapLE(ZEROS32[1]), swapLE(ZEROS32[0]));
        clean2(ZEROS32);
      }
      return this;
    }
    digestInto(out) {
      aexists2(this);
      aoutput(out, this);
      this.finished = true;
      const { s0, s1, s2, s3 } = this;
      const o32 = u32(out);
      o32[0] = s0;
      o32[1] = s1;
      o32[2] = s2;
      o32[3] = s3;
      return out.reverse();
    }
  };
  function wrapConstructorWithKey(hashCons) {
    const hashC = (msg, key) => hashCons(key, msg.length).update(toBytes2(msg)).digest();
    const tmp2 = hashCons(new Uint8Array(16), 0);
    hashC.outputLen = tmp2.outputLen;
    hashC.blockLen = tmp2.blockLen;
    hashC.create = (key, expectedLength) => hashCons(key, expectedLength);
    return hashC;
  }
  var ghash = wrapConstructorWithKey((key, expectedLength) => new GHASH(key, expectedLength));
  var polyval = wrapConstructorWithKey((key, expectedLength) => new Polyval(key, expectedLength));

  // node_modules/sm-crypto-v2/dist/index.mjs
  var __defProp2 = Object.defineProperty;
  var __defNormalProp = (obj, key, value) => key in obj ? __defProp2(obj, key, { enumerable: true, configurable: true, writable: true, value }) : obj[key] = value;
  var __export2 = (target, all) => {
    for (var name in all)
      __defProp2(target, name, { get: all[name], enumerable: true });
  };
  var __publicField = (obj, key, value) => {
    __defNormalProp(obj, typeof key !== "symbol" ? key + "" : key, value);
    return value;
  };
  var sm2_exports = {};
  __export2(sm2_exports, {
    EmptyArray: () => EmptyArray,
    arrayToHex: () => arrayToHex,
    arrayToUtf8: () => arrayToUtf8,
    calculateSharedKey: () => calculateSharedKey,
    comparePublicKeyHex: () => comparePublicKeyHex,
    compressPublicKeyHex: () => compressPublicKeyHex,
    doDecrypt: () => doDecrypt,
    doEncrypt: () => doEncrypt,
    doSignature: () => doSignature,
    doVerifySignature: () => doVerifySignature,
    ecdh: () => getSharedSecret,
    generateKeyPairHex: () => generateKeyPairHex,
    getHash: () => getHash,
    getPoint: () => getPoint,
    getPublicKeyFromPrivateKey: () => getPublicKeyFromPrivateKey,
    getZ: () => getZ,
    hexToArray: () => hexToArray,
    initRNGPool: () => initRNGPool,
    leftPad: () => leftPad,
    precomputePublicKey: () => precomputePublicKey,
    utf8ToHex: () => utf8ToHex,
    verifyPublicKey: () => verifyPublicKey
  });
  var ZERO = BigInt(0);
  var ONE = BigInt(1);
  var TWO = BigInt(2);
  var THREE = BigInt(3);
  function bigintToValue(bigint) {
    let h = bigint.toString(16);
    if (h[0] !== "-") {
      if (h.length % 2 === 1)
        h = "0" + h;
      else if (!h.match(/^[0-7]/))
        h = "00" + h;
    } else {
      h = h.substring(1);
      let len = h.length;
      if (len % 2 === 1)
        len += 1;
      else if (!h.match(/^[0-7]/))
        len += 2;
      let maskString = "";
      for (let i = 0; i < len; i++)
        maskString += "f";
      let mask = hexToNumber2(maskString);
      let output = (mask ^ bigint) + ONE;
      h = output.toString(16).replace(/^-/, "");
    }
    return h;
  }
  var ASN1Object = class {
    constructor(tlv = null, t = "00", l = "00", v = "") {
      this.tlv = tlv;
      this.t = t;
      this.l = l;
      this.v = v;
    }
    /**
     * 获取 der 编码比特流16进制串
     */
    getEncodedHex() {
      if (!this.tlv) {
        this.v = this.getValue();
        this.l = this.getLength();
        this.tlv = this.t + this.l + this.v;
      }
      return this.tlv;
    }
    getLength() {
      const n = this.v.length / 2;
      let nHex = n.toString(16);
      if (nHex.length % 2 === 1)
        nHex = "0" + nHex;
      if (n < 128) {
        return nHex;
      } else {
        const head = 128 + nHex.length / 2;
        return head.toString(16) + nHex;
      }
    }
    getValue() {
      return "";
    }
  };
  var DERInteger = class extends ASN1Object {
    constructor(bigint) {
      super();
      this.t = "02";
      if (bigint)
        this.v = bigintToValue(bigint);
    }
    getValue() {
      return this.v;
    }
  };
  var DEROctetString = class extends ASN1Object {
    constructor(s) {
      super();
      this.s = s;
      __publicField(this, "hV", "");
      this.t = "04";
      if (s)
        this.v = s.toLowerCase();
    }
    getValue() {
      return this.v;
    }
  };
  var DERSequence = class extends ASN1Object {
    constructor(asn1Array) {
      super();
      this.asn1Array = asn1Array;
      __publicField(this, "t", "30");
    }
    getValue() {
      this.v = this.asn1Array.map((asn1Object) => asn1Object.getEncodedHex()).join("");
      return this.v;
    }
  };
  function getLenOfL(str, start) {
    if (+str[start + 2] < 8)
      return 1;
    const encoded = str.slice(start + 2, start + 6);
    const headHex = encoded.slice(0, 2);
    const head = parseInt(headHex, 16);
    const nHexLength = 1 + (head - 128);
    return nHexLength;
  }
  function getL(str, start) {
    const len = getLenOfL(str, start);
    const l = str.substring(start + 2, start + 2 + len * 2);
    if (!l)
      return -1;
    const bigint = +l[0] < 8 ? hexToNumber2(l) : hexToNumber2(l.substring(2));
    return +bigint.toString();
  }
  function getStartOfV(str, start) {
    const len = getLenOfL(str, start);
    return start + (len + 1) * 2;
  }
  function encodeDer(r, s) {
    const derR = new DERInteger(r);
    const derS = new DERInteger(s);
    const derSeq = new DERSequence([derR, derS]);
    return derSeq.getEncodedHex();
  }
  function encodeEnc(x2, y, hash, cipher) {
    const derX = new DERInteger(x2);
    const derY = new DERInteger(y);
    const derHash = new DEROctetString(hash);
    const derCipher = new DEROctetString(cipher);
    const derSeq = new DERSequence([derX, derY, derHash, derCipher]);
    return derSeq.getEncodedHex();
  }
  function decodeDer(input) {
    const start = getStartOfV(input, 0);
    const vIndexR = getStartOfV(input, start);
    const lR = getL(input, start);
    const vR = input.substring(vIndexR, vIndexR + lR * 2);
    const nextStart = vIndexR + vR.length;
    const vIndexS = getStartOfV(input, nextStart);
    const lS = getL(input, nextStart);
    const vS = input.substring(vIndexS, vIndexS + lS * 2);
    const r = hexToNumber2(vR);
    const s = hexToNumber2(vS);
    return { r, s };
  }
  function decodeEnc(input) {
    function extractSequence(input2, start2) {
      const vIndex = getStartOfV(input2, start2);
      const length = getL(input2, start2);
      const value = input2.substring(vIndex, vIndex + length * 2);
      const nextStart = vIndex + value.length;
      return { value, nextStart };
    }
    const start = getStartOfV(input, 0);
    const { value: vR, nextStart: startS } = extractSequence(input, start);
    const { value: vS, nextStart: startHash } = extractSequence(input, startS);
    const { value: hash, nextStart: startCipher } = extractSequence(input, startHash);
    const { value: cipher } = extractSequence(input, startCipher);
    const x2 = hexToNumber2(vR);
    const y = hexToNumber2(vS);
    return { x: x2, y, hash, cipher };
  }
  var DEFAULT_PRNG_POOL_SIZE = 16384;
  var prngPool = new Uint8Array(0);
  var _syncCrypto;
  async function initRNGPool() {
    if ("crypto" in globalThis) {
      _syncCrypto = globalThis.crypto;
      return;
    }
    if (prngPool.length > DEFAULT_PRNG_POOL_SIZE / 2)
      return;
    if ("wx" in globalThis && "getRandomValues" in globalThis.wx) {
      prngPool = await new Promise((r) => {
        wx.getRandomValues({
          length: DEFAULT_PRNG_POOL_SIZE,
          success(res) {
            r(new Uint8Array(res.randomValues));
          }
        });
      });
    } else {
      try {
        if (globalThis.crypto) {
          _syncCrypto = globalThis.crypto;
        } else {
          const crypto2 = await import(
            /* webpackIgnore: true */
            "crypto"
          );
          _syncCrypto = crypto2.webcrypto;
        }
        const array = new Uint8Array(DEFAULT_PRNG_POOL_SIZE);
        _syncCrypto.getRandomValues(array);
        prngPool = array;
      } catch (error) {
        throw new Error("no available csprng, abort.");
      }
    }
  }
  initRNGPool();
  function consumePool(length) {
    if (prngPool.length > length) {
      const prng = prngPool.slice(0, length);
      prngPool = prngPool.slice(length);
      initRNGPool();
      return prng;
    } else {
      throw new Error("random number pool is not ready or insufficient, prevent getting too long random values or too often.");
    }
  }
  function randomBytes2(length = 0) {
    const array = new Uint8Array(length);
    if (_syncCrypto) {
      return _syncCrypto.getRandomValues(array);
    } else {
      const result = consumePool(length);
      return result;
    }
  }
  var u8a = (a) => a instanceof Uint8Array;
  var createView2 = (arr) => new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  var isLE = new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68;
  if (!isLE)
    throw new Error("Non little-endian hardware is not supported");
  var hexes2 = Array.from(
    { length: 256 },
    (v, i) => i.toString(16).padStart(2, "0")
  );
  function bytesToHex3(bytes) {
    if (!u8a(bytes))
      throw new Error("Uint8Array expected");
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
      hex += hexes2[bytes[i]];
    }
    return hex;
  }
  var te = typeof TextEncoder != "undefined" && /* @__PURE__ */ new TextEncoder();
  var slc = (v, s, e) => {
    if (s == null || s < 0)
      s = 0;
    if (e == null || e > v.length)
      e = v.length;
    return new Uint8Array(v.subarray(s, e));
  };
  function strToU8(str) {
    if (te)
      return te.encode(str);
    const l = str.length;
    let ar = new Uint8Array(str.length + (str.length >> 1));
    let ai = 0;
    const w = (v) => {
      ar[ai++] = v;
    };
    for (let i = 0; i < l; ++i) {
      if (ai + 5 > ar.length) {
        const n = new Uint8Array(ai + 8 + (l - i << 1));
        n.set(ar);
        ar = n;
      }
      let c = str.charCodeAt(i);
      if (c < 128)
        w(c);
      else if (c < 2048)
        w(192 | c >> 6), w(128 | c & 63);
      else if (c > 55295 && c < 57344)
        c = 65536 + (c & 1023 << 10) | str.charCodeAt(++i) & 1023, w(240 | c >> 18), w(128 | c >> 12 & 63), w(128 | c >> 6 & 63), w(128 | c & 63);
      else
        w(224 | c >> 12), w(128 | c >> 6 & 63), w(128 | c & 63);
    }
    return slc(ar, 0, ai);
  }
  function toBytes3(data) {
    if (typeof data === "string")
      data = strToU8(data);
    if (!u8a(data))
      throw new Error(`expected Uint8Array, got ${typeof data}`);
    return data;
  }
  var Hash3 = class {
    // Safe version that clones internal state
    clone() {
      return this._cloneInto();
    }
  };
  function wrapConstructor(hashCons) {
    const hashC = (msg) => hashCons().update(toBytes3(msg)).digest();
    const tmp2 = hashCons();
    hashC.outputLen = tmp2.outputLen;
    hashC.blockLen = tmp2.blockLen;
    hashC.create = () => hashCons();
    return hashC;
  }
  var BoolA = (A, B, C) => A & B | A & C | B & C;
  var BoolB = (A, B, C) => A ^ B ^ C;
  var BoolC = (A, B, C) => A & B | ~A & C;
  function setBigUint642(view, byteOffset, value, isLE2) {
    if (typeof view.setBigUint64 === "function")
      return view.setBigUint64(byteOffset, value, isLE2);
    const _32n = BigInt(32);
    const _u32_max = BigInt(4294967295);
    const wh = Number(value >> _32n & _u32_max);
    const wl = Number(value & _u32_max);
    const h = isLE2 ? 4 : 0;
    const l = isLE2 ? 0 : 4;
    view.setUint32(byteOffset + h, wh, isLE2);
    view.setUint32(byteOffset + l, wl, isLE2);
  }
  function rotl(x2, n) {
    const s = n & 31;
    return x2 << s | x2 >>> 32 - s;
  }
  function P0(X) {
    return X ^ rotl(X, 9) ^ rotl(X, 17);
  }
  function P1(X) {
    return X ^ rotl(X, 15) ^ rotl(X, 23);
  }
  var SHA2 = class extends Hash3 {
    constructor(blockLen, outputLen, padOffset, isLE2) {
      super();
      this.blockLen = blockLen;
      this.outputLen = outputLen;
      this.padOffset = padOffset;
      this.isLE = isLE2;
      __publicField(this, "buffer");
      __publicField(this, "view");
      __publicField(this, "finished", false);
      __publicField(this, "length", 0);
      __publicField(this, "pos", 0);
      __publicField(this, "destroyed", false);
      this.buffer = new Uint8Array(blockLen);
      this.view = createView2(this.buffer);
    }
    update(data) {
      const { view, buffer, blockLen } = this;
      data = toBytes3(data);
      const len = data.length;
      for (let pos = 0; pos < len; ) {
        const take = Math.min(blockLen - this.pos, len - pos);
        if (take === blockLen) {
          const dataView = createView2(data);
          for (; blockLen <= len - pos; pos += blockLen)
            this.process(dataView, pos);
          continue;
        }
        buffer.set(data.subarray(pos, pos + take), this.pos);
        this.pos += take;
        pos += take;
        if (this.pos === blockLen) {
          this.process(view, 0);
          this.pos = 0;
        }
      }
      this.length += data.length;
      this.roundClean();
      return this;
    }
    digestInto(out) {
      this.finished = true;
      const { buffer, view, blockLen, isLE: isLE2 } = this;
      let { pos } = this;
      buffer[pos++] = 128;
      this.buffer.subarray(pos).fill(0);
      if (this.padOffset > blockLen - pos) {
        this.process(view, 0);
        pos = 0;
      }
      for (let i = pos; i < blockLen; i++)
        buffer[i] = 0;
      setBigUint642(view, blockLen - 8, BigInt(this.length * 8), isLE2);
      this.process(view, 0);
      const oview = createView2(out);
      const len = this.outputLen;
      if (len % 4)
        throw new Error("_sha2: outputLen should be aligned to 32bit");
      const outLen = len / 4;
      const state = this.get();
      if (outLen > state.length)
        throw new Error("_sha2: outputLen bigger than state");
      for (let i = 0; i < outLen; i++)
        oview.setUint32(4 * i, state[i], isLE2);
    }
    digest() {
      const { buffer, outputLen } = this;
      this.digestInto(buffer);
      const res = buffer.slice(0, outputLen);
      this.destroy();
      return res;
    }
    _cloneInto(to) {
      to || (to = new this.constructor());
      to.set(...this.get());
      const { blockLen, buffer, length, finished, destroyed, pos } = this;
      to.length = length;
      to.pos = pos;
      to.finished = finished;
      to.destroyed = destroyed;
      if (length % blockLen)
        to.buffer.set(buffer);
      return to;
    }
  };
  var IV = new Uint32Array([1937774191, 1226093241, 388252375, 3666478592, 2842636476, 372324522, 3817729613, 2969243214]);
  var SM3_W = new Uint32Array(68);
  var SM3_M = new Uint32Array(64);
  var T1 = 2043430169;
  var T2 = 2055708042;
  var SM3 = class extends SHA2 {
    constructor() {
      super(64, 32, 8, false);
      __publicField(this, "A", IV[0] | 0);
      __publicField(this, "B", IV[1] | 0);
      __publicField(this, "C", IV[2] | 0);
      __publicField(this, "D", IV[3] | 0);
      __publicField(this, "E", IV[4] | 0);
      __publicField(this, "F", IV[5] | 0);
      __publicField(this, "G", IV[6] | 0);
      __publicField(this, "H", IV[7] | 0);
    }
    get() {
      const { A, B, C, D, E, F, G, H } = this;
      return [A, B, C, D, E, F, G, H];
    }
    // prettier-ignore
    set(A, B, C, D, E, F, G, H) {
      this.A = A | 0;
      this.B = B | 0;
      this.C = C | 0;
      this.D = D | 0;
      this.E = E | 0;
      this.F = F | 0;
      this.G = G | 0;
      this.H = H | 0;
    }
    process(view, offset) {
      for (let i = 0; i < 16; i++, offset += 4)
        SM3_W[i] = view.getUint32(offset, false);
      for (let i = 16; i < 68; i++) {
        SM3_W[i] = P1(SM3_W[i - 16] ^ SM3_W[i - 9] ^ rotl(SM3_W[i - 3], 15)) ^ rotl(SM3_W[i - 13], 7) ^ SM3_W[i - 6];
      }
      for (let i = 0; i < 64; i++) {
        SM3_M[i] = SM3_W[i] ^ SM3_W[i + 4];
      }
      let { A, B, C, D, E, F, G, H } = this;
      for (let j = 0; j < 64; j++) {
        let small = j >= 0 && j <= 15;
        let T = small ? T1 : T2;
        let SS1 = rotl(rotl(A, 12) + E + rotl(T, j), 7);
        let SS2 = SS1 ^ rotl(A, 12);
        let TT1 = (small ? BoolB(A, B, C) : BoolA(A, B, C)) + D + SS2 + SM3_M[j] | 0;
        let TT2 = (small ? BoolB(E, F, G) : BoolC(E, F, G)) + H + SS1 + SM3_W[j] | 0;
        D = C;
        C = rotl(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = rotl(F, 19);
        F = E;
        E = P0(TT2);
      }
      A = A ^ this.A | 0;
      B = B ^ this.B | 0;
      C = C ^ this.C | 0;
      D = D ^ this.D | 0;
      E = E ^ this.E | 0;
      F = F ^ this.F | 0;
      G = G ^ this.G | 0;
      H = H ^ this.H | 0;
      this.set(A, B, C, D, E, F, G, H);
    }
    roundClean() {
      SM3_W.fill(0);
    }
    destroy() {
      this.set(0, 0, 0, 0, 0, 0, 0, 0);
      this.buffer.fill(0);
    }
  };
  var sm3 = wrapConstructor(() => new SM3());
  var HMAC2 = class extends Hash3 {
    constructor(hash, _key) {
      super();
      __publicField(this, "oHash");
      __publicField(this, "iHash");
      __publicField(this, "blockLen");
      __publicField(this, "outputLen");
      __publicField(this, "finished", false);
      __publicField(this, "destroyed", false);
      const key = toBytes3(_key);
      this.iHash = hash.create();
      if (typeof this.iHash.update !== "function")
        throw new Error("Expected instance of class which extends utils.Hash");
      this.blockLen = this.iHash.blockLen;
      this.outputLen = this.iHash.outputLen;
      const blockLen = this.blockLen;
      const pad = new Uint8Array(blockLen);
      pad.set(key.length > blockLen ? hash.create().update(key).digest() : key);
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54;
      this.iHash.update(pad);
      this.oHash = hash.create();
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54 ^ 92;
      this.oHash.update(pad);
      pad.fill(0);
    }
    update(buf) {
      this.iHash.update(buf);
      return this;
    }
    digestInto(out) {
      this.finished = true;
      this.iHash.digestInto(out);
      this.oHash.update(out);
      this.oHash.digestInto(out);
      this.destroy();
    }
    digest() {
      const out = new Uint8Array(this.oHash.outputLen);
      this.digestInto(out);
      return out;
    }
    _cloneInto(to) {
      to || (to = Object.create(Object.getPrototypeOf(this), {}));
      const { oHash, iHash, finished, destroyed, blockLen, outputLen } = this;
      to = to;
      to.finished = finished;
      to.destroyed = destroyed;
      to.blockLen = blockLen;
      to.outputLen = outputLen;
      to.oHash = oHash._cloneInto(to.oHash);
      to.iHash = iHash._cloneInto(to.iHash);
      return to;
    }
    destroy() {
      this.destroyed = true;
      this.oHash.destroy();
      this.iHash.destroy();
    }
  };
  var hmac2 = (hash, key, message) => new HMAC2(hash, key).update(message).digest();
  hmac2.create = (hash, key) => new HMAC2(hash, key);
  var sm2Fp = Field(BigInt("115792089210356248756420345214020892766250353991924191454421193933289684991999"));
  var sm2Curve = weierstrass({
    // sm2: short weierstrass.
    a: BigInt("115792089210356248756420345214020892766250353991924191454421193933289684991996"),
    b: BigInt("18505919022281880113072981827955639221458448578012075254857346196103069175443"),
    Fp: sm2Fp,
    h: ONE,
    n: BigInt("115792089210356248756420345214020892766061623724957744567843809356293439045923"),
    Gx: BigInt("22963146547237050559479531362550074578802567295341616970375194840604139615431"),
    Gy: BigInt("85132369209828568825618990617112496413088388631904505083283536607588877201568"),
    hash: sm3,
    hmac: (key, ...msgs) => hmac2(sm3, key, concatBytes2(...msgs)),
    randomBytes: randomBytes2
  });
  var field = Field(BigInt(sm2Curve.CURVE.n));
  function generateKeyPairHex(str) {
    const privateKey = str ? numberToBytesBE2(mod(BigInt(str), ONE) + ONE, 32) : sm2Curve.utils.randomPrivateKey();
    const publicKey = sm2Curve.getPublicKey(privateKey, false);
    const privPad = leftPad(bytesToHex2(privateKey), 64);
    const pubPad = leftPad(bytesToHex2(publicKey), 64);
    return { privateKey: privPad, publicKey: pubPad };
  }
  function compressPublicKeyHex(s) {
    if (s.length !== 130)
      throw new Error("Invalid public key to compress");
    const len = (s.length - 2) / 2;
    const xHex = s.substring(2, 2 + len);
    const y = hexToNumber2(s.substring(len + 2, len + len + 2));
    let prefix = "03";
    if (mod(y, TWO) === ZERO)
      prefix = "02";
    return prefix + xHex;
  }
  function utf8ToHex(input) {
    const bytes = strToU8(input);
    return bytesToHex2(bytes);
  }
  function leftPad(input, num) {
    if (input.length >= num)
      return input;
    return new Array(num - input.length + 1).join("0") + input;
  }
  function arrayToHex(arr) {
    return arr.map((item) => {
      const hex = item.toString(16);
      return hex.length === 1 ? "0" + hex : hex;
    }).join("");
  }
  function arrayToUtf8(arr) {
    const str = [];
    for (let i = 0, len = arr.length; i < len; i++) {
      if (arr[i] >= 240 && arr[i] <= 247) {
        str.push(String.fromCodePoint(((arr[i] & 7) << 18) + ((arr[i + 1] & 63) << 12) + ((arr[i + 2] & 63) << 6) + (arr[i + 3] & 63)));
        i += 3;
      } else if (arr[i] >= 224 && arr[i] <= 239) {
        str.push(String.fromCodePoint(((arr[i] & 15) << 12) + ((arr[i + 1] & 63) << 6) + (arr[i + 2] & 63)));
        i += 2;
      } else if (arr[i] >= 192 && arr[i] <= 223) {
        str.push(String.fromCodePoint(((arr[i] & 31) << 6) + (arr[i + 1] & 63)));
        i++;
      } else {
        str.push(String.fromCodePoint(arr[i]));
      }
    }
    return str.join("");
  }
  function hexToArray(hexStr) {
    let hexStrLength = hexStr.length;
    if (hexStrLength % 2 !== 0) {
      hexStr = leftPad(hexStr, hexStrLength + 1);
    }
    hexStrLength = hexStr.length;
    const wordLength = hexStrLength / 2;
    const words = new Uint8Array(wordLength);
    for (let i = 0; i < wordLength; i++) {
      words[i] = parseInt(hexStr.substring(i * 2, i * 2 + 2), 16);
    }
    return words;
  }
  function verifyPublicKey(publicKey) {
    const point = sm2Curve.ProjectivePoint.fromHex(publicKey);
    if (!point)
      return false;
    try {
      point.assertValidity();
      return true;
    } catch (error) {
      return false;
    }
  }
  function comparePublicKeyHex(publicKey1, publicKey2) {
    const point1 = sm2Curve.ProjectivePoint.fromHex(publicKey1);
    if (!point1)
      return false;
    const point2 = sm2Curve.ProjectivePoint.fromHex(publicKey2);
    if (!point2)
      return false;
    return point1.equals(point2);
  }
  function utf8ToArray(str) {
    const arr = [];
    for (let i = 0, len = str.length; i < len; i++) {
      const point = str.codePointAt(i);
      if (point <= 127) {
        arr.push(point);
      } else if (point <= 2047) {
        arr.push(192 | point >>> 6);
        arr.push(128 | point & 63);
      } else if (point <= 55295 || point >= 57344 && point <= 65535) {
        arr.push(224 | point >>> 12);
        arr.push(128 | point >>> 6 & 63);
        arr.push(128 | point & 63);
      } else if (point >= 65536 && point <= 1114111) {
        i++;
        arr.push(240 | point >>> 18 & 28);
        arr.push(128 | point >>> 12 & 63);
        arr.push(128 | point >>> 6 & 63);
        arr.push(128 | point & 63);
      } else {
        arr.push(point);
        throw new Error("input is not supported");
      }
    }
    return new Uint8Array(arr);
  }
  function sm32(input, options) {
    input = typeof input === "string" ? utf8ToArray(input) : input;
    if (options) {
      const mode = options.mode || "hmac";
      if (mode !== "hmac")
        throw new Error("invalid mode");
      let key = options.key;
      if (!key)
        throw new Error("invalid key");
      key = typeof key === "string" ? hexToArray(key) : key;
      return bytesToHex3(hmac2(sm3, key, input));
    }
    return bytesToHex3(sm3(input));
  }
  function kdf(z, keylen, iv) {
    z = typeof z === "string" ? utf8ToArray(z) : z;
    const IV2 = iv == null ? EmptyArray : typeof iv === "string" ? utf8ToArray(iv) : iv;
    let msg = new Uint8Array(keylen);
    let ct = 1;
    let offset = 0;
    let t = EmptyArray;
    const ctShift = new Uint8Array(4);
    const nextT = () => {
      ctShift[0] = ct >> 24 & 255;
      ctShift[1] = ct >> 16 & 255;
      ctShift[2] = ct >> 8 & 255;
      ctShift[3] = ct & 255;
      t = sm3(concatBytes2(z, ctShift, IV2));
      ct++;
      offset = 0;
    };
    nextT();
    for (let i = 0, len = msg.length; i < len; i++) {
      if (offset === t.length)
        nextT();
      msg[i] = t[offset++] & 255;
    }
    return msg;
  }
  var wPow2 = hexToNumber2("80000000000000000000000000000000");
  var wPow2Sub1 = hexToNumber2("7fffffffffffffffffffffffffffffff");
  function calculateSharedKey(keypairA, ephemeralKeypairA, publicKeyB, ephemeralPublicKeyB, sharedKeyLength, isRecipient = false, idA = "1234567812345678", idB = "1234567812345678") {
    const RA = sm2Curve.ProjectivePoint.fromHex(ephemeralKeypairA.publicKey);
    const RB = sm2Curve.ProjectivePoint.fromHex(ephemeralPublicKeyB);
    const PB = sm2Curve.ProjectivePoint.fromHex(publicKeyB);
    let ZA = getZ(keypairA.publicKey, idA);
    let ZB = getZ(publicKeyB, idB);
    if (isRecipient) {
      [ZA, ZB] = [ZB, ZA];
    }
    const rA = hexToNumber2(ephemeralKeypairA.privateKey);
    const dA = hexToNumber2(keypairA.privateKey);
    const x1 = RA.x;
    const x1_ = wPow2 + (x1 & wPow2Sub1);
    const tA = field.add(dA, field.mulN(x1_, rA));
    const x2 = RB.x;
    const x2_ = field.add(wPow2, x2 & wPow2Sub1);
    const U = RB.multiply(x2_).add(PB).multiply(tA);
    const xU = hexToArray(leftPad(numberToHexUnpadded2(U.x), 64));
    const yU = hexToArray(leftPad(numberToHexUnpadded2(U.y), 64));
    const KA = kdf(concatBytes2(xU, yU, ZA, ZB), sharedKeyLength);
    return KA;
  }
  var { getSharedSecret } = sm2Curve;
  function xorCipherStream(x2, y2, msg) {
    const stream = kdf(concatBytes2(x2, y2), msg.length);
    for (let i = 0, len = msg.length; i < len; i++) {
      msg[i] ^= stream[i] & 255;
    }
  }
  var C1C2C3 = 0;
  var EmptyArray = new Uint8Array();
  function doEncrypt(msg, publicKey, cipherMode = 1, options) {
    const msgArr = typeof msg === "string" ? hexToArray(utf8ToHex(msg)) : Uint8Array.from(msg);
    const publicKeyPoint = typeof publicKey === "string" ? sm2Curve.ProjectivePoint.fromHex(publicKey) : publicKey;
    const keypair = generateKeyPairHex();
    const k = hexToNumber2(keypair.privateKey);
    let c1 = keypair.publicKey;
    if (c1.length > 128)
      c1 = c1.substring(c1.length - 128);
    const p = publicKeyPoint.multiply(k);
    const x2 = hexToArray(leftPad(numberToHexUnpadded2(p.x), 64));
    const y2 = hexToArray(leftPad(numberToHexUnpadded2(p.y), 64));
    const c3 = bytesToHex3(sm3(concatBytes2(x2, msgArr, y2)));
    xorCipherStream(x2, y2, msgArr);
    const c2 = bytesToHex3(msgArr);
    if (options?.asn1) {
      const point = sm2Curve.ProjectivePoint.fromHex(keypair.publicKey);
      const encode = cipherMode === C1C2C3 ? encodeEnc(point.x, point.y, c2, c3) : encodeEnc(point.x, point.y, c3, c2);
      return encode;
    }
    return cipherMode === C1C2C3 ? c1 + c2 + c3 : c1 + c3 + c2;
  }
  function doDecrypt(encryptData, privateKey, cipherMode = 1, options) {
    const { output = "string", asn1 = false } = options || {};
    const privateKeyInteger = hexToNumber2(privateKey);
    let c1;
    let c2;
    let c3;
    if (asn1) {
      const { x: x3, y, cipher, hash } = decodeEnc(encryptData);
      c1 = sm2Curve.ProjectivePoint.fromAffine({ x: x3, y });
      c3 = hash;
      c2 = cipher;
      if (cipherMode === C1C2C3) {
        [c2, c3] = [c3, c2];
      }
    } else {
      c1 = sm2Curve.ProjectivePoint.fromHex("04" + encryptData.substring(0, 128));
      c3 = encryptData.substring(128, 128 + 64);
      c2 = encryptData.substring(128 + 64);
      if (cipherMode === C1C2C3) {
        c3 = encryptData.substring(encryptData.length - 64);
        c2 = encryptData.substring(128, encryptData.length - 64);
      }
    }
    const msg = hexToArray(c2);
    const p = c1.multiply(privateKeyInteger);
    const x2 = hexToArray(leftPad(numberToHexUnpadded2(p.x), 64));
    const y2 = hexToArray(leftPad(numberToHexUnpadded2(p.y), 64));
    xorCipherStream(x2, y2, msg);
    const checkC3 = arrayToHex(Array.from(sm3(concatBytes2(x2, msg, y2))));
    if (checkC3 === c3.toLowerCase()) {
      return output === "array" ? msg : arrayToUtf8(msg);
    } else {
      return output === "array" ? [] : "";
    }
  }
  function doSignature(msg, privateKey, options = {}) {
    let {
      pointPool,
      der,
      hash,
      publicKey,
      userId
    } = options;
    let hashHex = typeof msg === "string" ? utf8ToHex(msg) : arrayToHex(Array.from(msg));
    if (hash) {
      publicKey = publicKey || getPublicKeyFromPrivateKey(privateKey);
      hashHex = getHash(hashHex, publicKey, userId);
    }
    const dA = hexToNumber2(privateKey);
    const e = hexToNumber2(hashHex);
    let k = null;
    let r = null;
    let s = null;
    do {
      do {
        let point;
        if (pointPool && pointPool.length) {
          point = pointPool.pop();
        } else {
          point = getPoint();
        }
        k = point.k;
        r = field.add(e, point.x1);
      } while (r === ZERO || r + k === sm2Curve.CURVE.n);
      s = field.mul(field.inv(field.addN(dA, ONE)), field.subN(k, field.mulN(r, dA)));
    } while (s === ZERO);
    if (der)
      return encodeDer(r, s);
    return leftPad(numberToHexUnpadded2(r), 64) + leftPad(numberToHexUnpadded2(s), 64);
  }
  function doVerifySignature(msg, signHex, publicKey, options = {}) {
    let hashHex;
    const {
      hash,
      der,
      userId
    } = options;
    const publicKeyHex = typeof publicKey === "string" ? publicKey : publicKey.toHex(false);
    if (hash) {
      hashHex = getHash(typeof msg === "string" ? utf8ToHex(msg) : msg, publicKeyHex, userId);
    } else {
      hashHex = typeof msg === "string" ? utf8ToHex(msg) : arrayToHex(Array.from(msg));
    }
    let r;
    let s;
    if (der) {
      const decodeDerObj = decodeDer(signHex);
      r = decodeDerObj.r;
      s = decodeDerObj.s;
    } else {
      r = hexToNumber2(signHex.substring(0, 64));
      s = hexToNumber2(signHex.substring(64));
    }
    const PA = typeof publicKey === "string" ? sm2Curve.ProjectivePoint.fromHex(publicKey) : publicKey;
    const e = hexToNumber2(hashHex);
    const t = field.add(r, s);
    if (t === ZERO)
      return false;
    const x1y1 = sm2Curve.ProjectivePoint.BASE.multiply(s).add(PA.multiply(t));
    const R = field.add(e, x1y1.x);
    return r === R;
  }
  function getZ(publicKey, userId = "1234567812345678") {
    userId = utf8ToHex(userId);
    const a = leftPad(numberToHexUnpadded2(sm2Curve.CURVE.a), 64);
    const b = leftPad(numberToHexUnpadded2(sm2Curve.CURVE.b), 64);
    const gx = leftPad(numberToHexUnpadded2(sm2Curve.ProjectivePoint.BASE.x), 64);
    const gy = leftPad(numberToHexUnpadded2(sm2Curve.ProjectivePoint.BASE.y), 64);
    let px;
    let py;
    if (publicKey.length === 128) {
      px = publicKey.substring(0, 64);
      py = publicKey.substring(64, 128);
    } else {
      const point = sm2Curve.ProjectivePoint.fromHex(publicKey);
      px = leftPad(numberToHexUnpadded2(point.x), 64);
      py = leftPad(numberToHexUnpadded2(point.y), 64);
    }
    const data = hexToArray(userId + a + b + gx + gy + px + py);
    const entl = userId.length * 4;
    const z = sm3(concatBytes2(new Uint8Array([entl >> 8 & 255, entl & 255]), data));
    return z;
  }
  function getHash(hashHex, publicKey, userId = "1234567812345678") {
    const z = getZ(publicKey, userId);
    return bytesToHex3(sm3(concatBytes2(z, typeof hashHex === "string" ? hexToArray(hashHex) : hashHex)));
  }
  function precomputePublicKey(publicKey, windowSize) {
    const point = sm2Curve.ProjectivePoint.fromHex(publicKey);
    return sm2Curve.utils.precompute(windowSize, point);
  }
  function getPublicKeyFromPrivateKey(privateKey) {
    const pubKey = sm2Curve.getPublicKey(privateKey, false);
    const pubPad = leftPad(bytesToHex2(pubKey), 64);
    return pubPad;
  }
  function getPoint() {
    const keypair = generateKeyPairHex();
    const PA = sm2Curve.ProjectivePoint.fromHex(keypair.publicKey);
    const k = hexToNumber2(keypair.privateKey);
    return {
      ...keypair,
      k,
      x1: PA.x
    };
  }
  var sm4_exports = {};
  __export2(sm4_exports, {
    decrypt: () => decrypt,
    encrypt: () => encrypt,
    sm4: () => sm4
  });
  var DECRYPT = 0;
  var ROUND = 32;
  var BLOCK = 16;
  var Sbox = Uint8Array.from([
    214,
    144,
    233,
    254,
    204,
    225,
    61,
    183,
    22,
    182,
    20,
    194,
    40,
    251,
    44,
    5,
    43,
    103,
    154,
    118,
    42,
    190,
    4,
    195,
    170,
    68,
    19,
    38,
    73,
    134,
    6,
    153,
    156,
    66,
    80,
    244,
    145,
    239,
    152,
    122,
    51,
    84,
    11,
    67,
    237,
    207,
    172,
    98,
    228,
    179,
    28,
    169,
    201,
    8,
    232,
    149,
    128,
    223,
    148,
    250,
    117,
    143,
    63,
    166,
    71,
    7,
    167,
    252,
    243,
    115,
    23,
    186,
    131,
    89,
    60,
    25,
    230,
    133,
    79,
    168,
    104,
    107,
    129,
    178,
    113,
    100,
    218,
    139,
    248,
    235,
    15,
    75,
    112,
    86,
    157,
    53,
    30,
    36,
    14,
    94,
    99,
    88,
    209,
    162,
    37,
    34,
    124,
    59,
    1,
    33,
    120,
    135,
    212,
    0,
    70,
    87,
    159,
    211,
    39,
    82,
    76,
    54,
    2,
    231,
    160,
    196,
    200,
    158,
    234,
    191,
    138,
    210,
    64,
    199,
    56,
    181,
    163,
    247,
    242,
    206,
    249,
    97,
    21,
    161,
    224,
    174,
    93,
    164,
    155,
    52,
    26,
    85,
    173,
    147,
    50,
    48,
    245,
    140,
    177,
    227,
    29,
    246,
    226,
    46,
    130,
    102,
    202,
    96,
    192,
    41,
    35,
    171,
    13,
    83,
    78,
    111,
    213,
    219,
    55,
    69,
    222,
    253,
    142,
    47,
    3,
    255,
    106,
    114,
    109,
    108,
    91,
    81,
    141,
    27,
    175,
    146,
    187,
    221,
    188,
    127,
    17,
    217,
    92,
    65,
    31,
    16,
    90,
    216,
    10,
    193,
    49,
    136,
    165,
    205,
    123,
    189,
    45,
    116,
    208,
    18,
    184,
    229,
    180,
    176,
    137,
    105,
    151,
    74,
    12,
    150,
    119,
    126,
    101,
    185,
    241,
    9,
    197,
    110,
    198,
    132,
    24,
    240,
    125,
    236,
    58,
    220,
    77,
    32,
    121,
    238,
    95,
    62,
    215,
    203,
    57,
    72
  ]);
  var CK = new Uint32Array([
    462357,
    472066609,
    943670861,
    1415275113,
    1886879365,
    2358483617,
    2830087869,
    3301692121,
    3773296373,
    4228057617,
    404694573,
    876298825,
    1347903077,
    1819507329,
    2291111581,
    2762715833,
    3234320085,
    3705924337,
    4177462797,
    337322537,
    808926789,
    1280531041,
    1752135293,
    2223739545,
    2695343797,
    3166948049,
    3638552301,
    4110090761,
    269950501,
    741554753,
    1213159005,
    1684763257
  ]);
  function byteSub(a) {
    return (Sbox[a >>> 24 & 255] & 255) << 24 | (Sbox[a >>> 16 & 255] & 255) << 16 | (Sbox[a >>> 8 & 255] & 255) << 8 | Sbox[a & 255] & 255;
  }
  var x = new Uint32Array(4);
  var tmp = new Uint32Array(4);
  function sms4Crypt(input, output, roundKey) {
    let x0 = 0, x1 = 0, x2 = 0, x3 = 0, tmp0 = 0, tmp1 = 0, tmp2 = 0, tmp3 = 0;
    tmp0 = input[0] & 255;
    tmp1 = input[1] & 255;
    tmp2 = input[2] & 255;
    tmp3 = input[3] & 255;
    x0 = tmp0 << 24 | tmp1 << 16 | tmp2 << 8 | tmp3;
    tmp0 = input[4] & 255;
    tmp1 = input[5] & 255;
    tmp2 = input[6] & 255;
    tmp3 = input[7] & 255;
    x1 = tmp0 << 24 | tmp1 << 16 | tmp2 << 8 | tmp3;
    tmp0 = input[8] & 255;
    tmp1 = input[9] & 255;
    tmp2 = input[10] & 255;
    tmp3 = input[11] & 255;
    x2 = tmp0 << 24 | tmp1 << 16 | tmp2 << 8 | tmp3;
    tmp0 = input[12] & 255;
    tmp1 = input[13] & 255;
    tmp2 = input[14] & 255;
    tmp3 = input[15] & 255;
    x3 = tmp0 << 24 | tmp1 << 16 | tmp2 << 8 | tmp3;
    for (let r = 0; r < 32; r += 4) {
      tmp0 = x1 ^ x2 ^ x3 ^ roundKey[r];
      tmp0 = byteSub(tmp0);
      x0 ^= tmp0 ^ (tmp0 << 2 | tmp0 >>> 30) ^ (tmp0 << 10 | tmp0 >>> 22) ^ (tmp0 << 18 | tmp0 >>> 14) ^ (tmp0 << 24 | tmp0 >>> 8);
      tmp1 = x2 ^ x3 ^ x0 ^ roundKey[r + 1];
      tmp1 = byteSub(tmp1);
      x1 ^= tmp1 ^ (tmp1 << 2 | tmp1 >>> 30) ^ (tmp1 << 10 | tmp1 >>> 22) ^ (tmp1 << 18 | tmp1 >>> 14) ^ (tmp1 << 24 | tmp1 >>> 8);
      tmp2 = x3 ^ x0 ^ x1 ^ roundKey[r + 2];
      tmp2 = byteSub(tmp2);
      x2 ^= tmp2 ^ (tmp2 << 2 | tmp2 >>> 30) ^ (tmp2 << 10 | tmp2 >>> 22) ^ (tmp2 << 18 | tmp2 >>> 14) ^ (tmp2 << 24 | tmp2 >>> 8);
      tmp3 = x0 ^ x1 ^ x2 ^ roundKey[r + 3];
      tmp3 = byteSub(tmp3);
      x3 ^= tmp3 ^ (tmp3 << 2 | tmp3 >>> 30) ^ (tmp3 << 10 | tmp3 >>> 22) ^ (tmp3 << 18 | tmp3 >>> 14) ^ (tmp3 << 24 | tmp3 >>> 8);
    }
    output[0] = x3 >>> 24 & 255;
    output[1] = x3 >>> 16 & 255;
    output[2] = x3 >>> 8 & 255;
    output[3] = x3 & 255;
    output[4] = x2 >>> 24 & 255;
    output[5] = x2 >>> 16 & 255;
    output[6] = x2 >>> 8 & 255;
    output[7] = x2 & 255;
    output[8] = x1 >>> 24 & 255;
    output[9] = x1 >>> 16 & 255;
    output[10] = x1 >>> 8 & 255;
    output[11] = x1 & 255;
    output[12] = x0 >>> 24 & 255;
    output[13] = x0 >>> 16 & 255;
    output[14] = x0 >>> 8 & 255;
    output[15] = x0 & 255;
  }
  function sms4KeyExt(key, roundKey, cryptFlag) {
    let x0 = 0, x1 = 0, x2 = 0, x3 = 0, mid = 0;
    x0 = (key[0] & 255) << 24 | (key[1] & 255) << 16 | (key[2] & 255) << 8 | key[3] & 255;
    x1 = (key[4] & 255) << 24 | (key[5] & 255) << 16 | (key[6] & 255) << 8 | key[7] & 255;
    x2 = (key[8] & 255) << 24 | (key[9] & 255) << 16 | (key[10] & 255) << 8 | key[11] & 255;
    x3 = (key[12] & 255) << 24 | (key[13] & 255) << 16 | (key[14] & 255) << 8 | key[15] & 255;
    x0 ^= 2746333894;
    x1 ^= 1453994832;
    x2 ^= 1736282519;
    x3 ^= 2993693404;
    for (let r = 0; r < 32; r += 4) {
      mid = x1 ^ x2 ^ x3 ^ CK[r + 0];
      mid = byteSub(mid);
      x0 ^= mid ^ (mid << 13 | mid >>> 19) ^ (mid << 23 | mid >>> 9);
      roundKey[r + 0] = x0;
      mid = x2 ^ x3 ^ x0 ^ CK[r + 1];
      mid = byteSub(mid);
      x1 ^= mid ^ (mid << 13 | mid >>> 19) ^ (mid << 23 | mid >>> 9);
      roundKey[r + 1] = x1;
      mid = x3 ^ x0 ^ x1 ^ CK[r + 2];
      mid = byteSub(mid);
      x2 ^= mid ^ (mid << 13 | mid >>> 19) ^ (mid << 23 | mid >>> 9);
      roundKey[r + 2] = x2;
      mid = x0 ^ x1 ^ x2 ^ CK[r + 3];
      mid = byteSub(mid);
      x3 ^= mid ^ (mid << 13 | mid >>> 19) ^ (mid << 23 | mid >>> 9);
      roundKey[r + 3] = x3;
    }
    if (cryptFlag === DECRYPT) {
      for (let r = 0; r < 16; r++) {
        [roundKey[r], roundKey[31 - r]] = [roundKey[31 - r], roundKey[r]];
      }
    }
  }
  function decodeHex(data, name) {
    try {
      return hexToBytes2(data);
    } catch {
      throw new Error(`${name} is invalid`);
    }
  }
  function incrementCounter(counter) {
    for (let i = counter.length - 1; i >= counter.length - 4; i--) {
      counter[i]++;
      if (counter[i] !== 0)
        break;
    }
  }
  function sm4Gcm(inArray, key, ivArray, aadArray, cryptFlag, tagArray) {
    if (cryptFlag === DECRYPT && (!tagArray || tagArray.length !== 16)) {
      throw new Error("GCM decryption requires a 16-byte authentication tag");
    }
    function deriveKeys() {
      const roundKey2 = new Uint32Array(ROUND);
      sms4KeyExt(key, roundKey2, 1);
      const authKey = new Uint8Array(16).fill(0);
      const h2 = new Uint8Array(16);
      sms4Crypt(authKey, h2, roundKey2);
      let j0;
      if (ivArray.length === 12) {
        j0 = new Uint8Array(16);
        j0.set(ivArray, 0);
        j0[15] = 1;
      } else {
        const g = ghash.create(h2);
        g.update(ivArray);
        const lenIv = new Uint8Array(16);
        const view = createView(lenIv);
        setBigUint64(view, 8, BigInt(ivArray.length * 8), false);
        g.update(lenIv);
        j0 = g.digest();
      }
      const counter2 = new Uint8Array(j0);
      incrementCounter(counter2);
      const tagMask2 = new Uint8Array(16);
      sms4Crypt(j0, tagMask2, roundKey2);
      return { roundKey: roundKey2, h: h2, j0, counter: counter2, tagMask: tagMask2 };
    }
    function computeTag(h2, data) {
      const aadLength = aadArray.length;
      const dataLength = data.length;
      const g = ghash.create(h2);
      if (aadLength > 0) {
        g.update(aadArray);
      }
      g.update(data);
      const lenBlock = new Uint8Array(16);
      const view = createView(lenBlock);
      setBigUint64(view, 0, BigInt(aadLength * 8), false);
      setBigUint64(view, 8, BigInt(dataLength * 8), false);
      g.update(lenBlock);
      return g.digest();
    }
    const { roundKey, h, counter, tagMask } = deriveKeys();
    if (cryptFlag === DECRYPT) {
      const calculatedTag = computeTag(h, inArray);
      for (let i = 0; i < 16; i++) {
        calculatedTag[i] ^= tagMask[i];
      }
      let tagMatch = 0;
      for (let i = 0; i < 16; i++) {
        tagMatch |= calculatedTag[i] ^ tagArray[i];
      }
      if (tagMatch !== 0) {
        throw new Error("authentication tag mismatch");
      }
    }
    const outArray = new Uint8Array(inArray.length);
    let point = 0;
    let restLen = inArray.length;
    while (restLen >= BLOCK) {
      const blockOut = new Uint8Array(BLOCK);
      sms4Crypt(counter, blockOut, roundKey);
      for (let i = 0; i < BLOCK && i < restLen; i++) {
        outArray[point + i] = inArray[point + i] ^ blockOut[i];
      }
      incrementCounter(counter);
      point += BLOCK;
      restLen -= BLOCK;
    }
    if (restLen > 0) {
      const blockOut = new Uint8Array(BLOCK);
      sms4Crypt(counter, blockOut, roundKey);
      for (let i = 0; i < restLen; i++) {
        outArray[point + i] = inArray[point + i] ^ blockOut[i];
      }
    }
    if (cryptFlag !== DECRYPT) {
      const calculatedTag = computeTag(h, outArray);
      for (let i = 0; i < 16; i++) {
        calculatedTag[i] ^= tagMask[i];
      }
      return { output: outArray, tag: calculatedTag };
    }
    return { output: outArray };
  }
  var blockOutput = new Uint8Array(16);
  function sm4(inArray, key, cryptFlag, options = {}) {
    let {
      padding = "pkcs#7",
      mode,
      iv = new Uint8Array(16),
      output,
      associatedData,
      outputTag,
      tag
    } = options;
    if (typeof key === "string")
      key = decodeHex(key, "key");
    if (key.length !== BLOCK)
      throw new Error("key is invalid");
    if (mode === "cbc" || mode === "gcm") {
      if (iv == null)
        throw new Error(`iv is required for ${mode} mode`);
      if (typeof iv === "string")
        iv = decodeHex(iv, "iv");
      if (mode === "cbc" ? iv.length !== BLOCK : iv.length === 0) {
        throw new Error("iv is invalid");
      }
    }
    if (mode === "gcm") {
      const keyArray = Uint8Array.from(key);
      const ivArray = Uint8Array.from(iv);
      const aadArray = associatedData ? typeof associatedData === "string" ? decodeHex(associatedData, "associatedData") : Uint8Array.from(associatedData) : new Uint8Array(0);
      let inputArray;
      if (typeof inArray === "string") {
        if (cryptFlag !== DECRYPT) {
          inputArray = utf8ToArray(inArray);
        } else {
          inputArray = decodeHex(inArray, "ciphertext");
        }
      } else {
        inputArray = Uint8Array.from(inArray);
      }
      const tagArray = tag == null ? void 0 : typeof tag === "string" ? decodeHex(tag, "tag") : Uint8Array.from(tag);
      const result = sm4Gcm(inputArray, keyArray, ivArray, aadArray, cryptFlag, tagArray);
      if (cryptFlag !== DECRYPT) {
        if (output === "array")
          return outputTag ? result : result.output;
        return { output: bytesToHex3(result.output), tag: bytesToHex3(result.tag) };
      }
      return output === "array" ? result.output : arrayToUtf8(result.output);
    }
    if (typeof inArray === "string") {
      if (cryptFlag !== DECRYPT) {
        inArray = utf8ToArray(inArray);
      } else {
        inArray = hexToArray(inArray);
      }
    } else {
      inArray = Uint8Array.from(inArray);
    }
    if ((padding === "pkcs#5" || padding === "pkcs#7") && cryptFlag !== DECRYPT) {
      const paddingCount = BLOCK - inArray.length % BLOCK;
      const newArray = new Uint8Array(inArray.length + paddingCount);
      newArray.set(inArray, 0);
      for (let i = 0; i < paddingCount; i++)
        newArray[inArray.length + i] = paddingCount;
      inArray = newArray;
    }
    const roundKey = new Uint32Array(ROUND);
    sms4KeyExt(key, roundKey, cryptFlag);
    let outArray = new Uint8Array(inArray.length);
    let lastVector = iv;
    let restLen = inArray.length;
    let point = 0;
    while (restLen >= BLOCK) {
      const input = inArray.subarray(point, point + 16);
      if (mode === "cbc") {
        for (let i = 0; i < BLOCK; i++) {
          if (cryptFlag !== DECRYPT) {
            input[i] ^= lastVector[i];
          }
        }
      }
      sms4Crypt(input, blockOutput, roundKey);
      for (let i = 0; i < BLOCK; i++) {
        if (mode === "cbc") {
          if (cryptFlag === DECRYPT) {
            blockOutput[i] ^= lastVector[i];
          }
        }
        outArray[point + i] = blockOutput[i];
      }
      if (mode === "cbc") {
        if (cryptFlag !== DECRYPT) {
          lastVector = blockOutput;
        } else {
          lastVector = input;
        }
      }
      restLen -= BLOCK;
      point += BLOCK;
    }
    if ((padding === "pkcs#5" || padding === "pkcs#7") && cryptFlag === DECRYPT) {
      const len = outArray.length;
      const paddingCount = outArray[len - 1];
      for (let i = 1; i <= paddingCount; i++) {
        if (outArray[len - i] !== paddingCount)
          throw new Error("padding is invalid");
      }
      outArray = outArray.slice(0, len - paddingCount);
    }
    if (output !== "array") {
      if (cryptFlag !== DECRYPT) {
        return bytesToHex3(outArray);
      } else {
        return arrayToUtf8(outArray);
      }
    } else {
      return outArray;
    }
  }
  function encrypt(inArray, key, options = {}) {
    return sm4(inArray, key, 1, options);
  }
  function decrypt(inArray, key, options = {}) {
    return sm4(inArray, key, 0, options);
  }

  // src/utils/encoding.ts
  var HEX_RE = /^[0-9a-fA-F]+$/;
  function isHexString(input) {
    const s = input.trim();
    return s.length > 0 && s.length % 2 === 0 && HEX_RE.test(s);
  }
  function isBase64String(input) {
    const s = input.trim();
    if (s.length === 0 || s.length % 4 !== 0) return false;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return false;
    try {
      base64ToBytes(s);
      return true;
    } catch {
      return false;
    }
  }
  function hexToBytes3(hex) {
    const s = hex.trim();
    if (!isHexString(s)) throw new Error("Invalid hex string");
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  function bytesToHex4(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
    return out;
  }
  function hasBuffer() {
    return typeof globalThis.Buffer !== "undefined";
  }
  function base64ToBytes(base64) {
    const raw = base64.trim();
    if (raw.length === 0) throw new Error("Invalid base64 string: empty input");
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
      throw new Error("Invalid base64 string: illegal character or misplaced padding");
    }
    const body = raw.replace(/=+$/, "");
    if (body.length % 4 === 1) throw new Error("Invalid base64 string: impossible length");
    const s = body + "=".repeat((4 - body.length % 4) % 4);
    if (hasBuffer()) {
      const B = globalThis.Buffer;
      return new Uint8Array(B.from(s, "base64"));
    }
    if (typeof globalThis.atob !== "function") {
      throw new Error("No base64 decoder available (Buffer/atob missing)");
    }
    const bin = globalThis.atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToBase64(bytes) {
    if (hasBuffer()) {
      const B = globalThis.Buffer;
      return B.from(bytes).toString("base64");
    }
    if (typeof globalThis.btoa !== "function") {
      throw new Error("No base64 encoder available (Buffer/btoa missing)");
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return globalThis.btoa(bin);
  }
  function utf8ToBytes3(text) {
    if (typeof globalThis.TextEncoder !== "undefined") return new TextEncoder().encode(text);
    if (hasBuffer()) {
      const B = globalThis.Buffer;
      return new Uint8Array(B.from(text, "utf8"));
    }
    throw new Error("No UTF-8 encoder available");
  }
  function bytesToUtf82(bytes) {
    if (typeof globalThis.TextDecoder !== "undefined") return new TextDecoder().decode(bytes);
    if (hasBuffer()) {
      const B = globalThis.Buffer;
      return B.from(bytes).toString("utf8");
    }
    throw new Error("No UTF-8 decoder available");
  }
  function detectStringEncoding(input) {
    if (isHexString(input)) return "hex";
    if (isBase64String(input)) return "base64";
    return "unknown";
  }
  function decodeHexOrBase64ToBytes(input) {
    const enc = detectStringEncoding(input);
    if (enc === "hex") return hexToBytes3(input);
    if (enc === "base64") return base64ToBytes(input);
    throw new Error("Input must be hex or base64 string");
  }

  // src/utils/der.ts
  var DerReader = class _DerReader {
    constructor(bytes) {
      this.bytes = bytes;
      this.offset = 0;
    }
    eof() {
      return this.offset >= this.bytes.length;
    }
    readByte() {
      if (this.offset >= this.bytes.length) throw new Error("DER: out of range");
      return this.bytes[this.offset++];
    }
    readLength() {
      const first = this.readByte();
      if ((first & 128) === 0) return first;
      const numBytes = first & 127;
      if (numBytes === 0) throw new Error("DER: indefinite length not supported");
      let len = 0;
      for (let i = 0; i < numBytes; i++) len = len << 8 | this.readByte();
      return len;
    }
    readValue(tag) {
      const actual = this.readByte();
      if (actual !== tag) throw new Error(`DER: expected tag 0x${tag.toString(16)}, got 0x${actual.toString(16)}`);
      const len = this.readLength();
      const start = this.offset;
      const end = start + len;
      if (end > this.bytes.length) throw new Error("DER: length out of range");
      this.offset = end;
      return this.bytes.slice(start, end);
    }
    readSequence() {
      const content = this.readValue(48);
      return new _DerReader(content);
    }
    readIntegerBytes() {
      return this.readValue(2);
    }
    readOctetString() {
      return this.readValue(4);
    }
    readBitString() {
      const content = this.readValue(3);
      if (content.length === 0) throw new Error("DER: invalid BIT STRING");
      const unusedBits = content[0];
      return { unusedBits, data: content.slice(1) };
    }
    readOID() {
      const content = this.readValue(6);
      if (content.length === 0) throw new Error("DER: empty OID");
      const first = content[0];
      const parts = [Math.floor(first / 40), first % 40];
      let value = 0;
      for (let i = 1; i < content.length; i++) {
        const b = content[i];
        value = value << 7 | b & 127;
        if ((b & 128) === 0) {
          parts.push(value);
          value = 0;
        }
      }
      return parts.join(".");
    }
    readContextSpecific(tagNumber) {
      const tag = 160 + tagNumber;
      const content = this.readValue(tag);
      return new _DerReader(content);
    }
    peekTag() {
      if (this.offset >= this.bytes.length) throw new Error("DER: out of range");
      return this.bytes[this.offset];
    }
    skipAny() {
      this.readByte();
      const len = this.readLength();
      this.offset += len;
      if (this.offset > this.bytes.length) throw new Error("DER: length out of range");
    }
  };

  // src/utils/sm2KeyFormats.ts
  var OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
  var OID_SM2_CURVE = "1.2.156.10197.1.301";
  var OID_SM2_WITH_SM3 = "1.2.156.10197.1.501";
  function concatArrays(...arrays) {
    const total = arrays.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }
  function encodeLength(len) {
    if (len < 128) return new Uint8Array([len]);
    const parts = [];
    let v = len;
    while (v > 0) {
      parts.unshift(v & 255);
      v >>>= 8;
    }
    return new Uint8Array([128 | parts.length, ...parts]);
  }
  function encodeTaggedValue(tag, content) {
    return concatArrays(new Uint8Array([tag]), encodeLength(content.length), content);
  }
  function encodeInteger(value) {
    let start = 0;
    while (start < value.length && value[start] === 0) start++;
    if (start === value.length) return encodeTaggedValue(2, new Uint8Array([0]));
    const trimmed = value.slice(start);
    if (trimmed[0] >= 128) {
      return encodeTaggedValue(2, concatArrays(new Uint8Array([0]), trimmed));
    }
    return encodeTaggedValue(2, trimmed);
  }
  function encodeOID(oid) {
    const parts = oid.split(".").map(Number);
    const result = [parts[0] * 40 + parts[1]];
    for (let i = 2; i < parts.length; i++) {
      let v = parts[i];
      const stack = [v & 127];
      v >>>= 7;
      while (v > 0) {
        stack.unshift(v & 127 | 128);
        v >>>= 7;
      }
      result.push(...stack);
    }
    return encodeTaggedValue(6, new Uint8Array(result));
  }
  function encodeOctetString(data) {
    return encodeTaggedValue(4, data);
  }
  function encodeBitString(data, unusedBits = 0) {
    return encodeTaggedValue(3, concatArrays(new Uint8Array([unusedBits]), data));
  }
  function encodeSequence(content) {
    return encodeTaggedValue(48, content);
  }
  function encodeContextSpecific(tagNumber, content) {
    return encodeTaggedValue(160 | tagNumber, content);
  }
  function encodePublicKeyToDer(pubHex) {
    const raw = ensureUncompressedPublicKeyHex(pubHex);
    const pubPoint = hexToBytes3(raw);
    const algSeq = encodeSequence(concatArrays(
      encodeOID(OID_EC_PUBLIC_KEY),
      encodeOID(OID_SM2_CURVE)
    ));
    const spki = encodeSequence(concatArrays(
      algSeq,
      encodeBitString(pubPoint, 0)
    ));
    return bytesToHex4(spki);
  }
  function encodePrivateKeyToDer(privHex, pubHex) {
    const d = hexToBytes3(ensureRawPrivateKeyHex(privHex));
    const pubPoint = hexToBytes3(ensureUncompressedPublicKeyHex(pubHex));
    const ecPrivKey = encodeSequence(concatArrays(
      encodeInteger(new Uint8Array([1])),
      // version = 1
      encodeOctetString(d),
      // private key
      encodeContextSpecific(1, encodeBitString(pubPoint, 0))
      // [1] public key
    ));
    const algSeq = encodeSequence(concatArrays(
      encodeOID(OID_EC_PUBLIC_KEY),
      encodeOID(OID_SM2_CURVE)
    ));
    const pki = encodeSequence(concatArrays(
      encodeInteger(new Uint8Array([0])),
      // version
      algSeq,
      encodeOctetString(ecPrivKey)
    ));
    return bytesToHex4(pki);
  }
  function ensureRawPrivateKeyHex(privHex) {
    const s = privHex.trim().toLowerCase();
    if (!isHexString(s)) throw new Error("Private key must be hex");
    if (s.length === 64) return s;
    throw new Error("Unsupported SM2 private key hex length");
  }
  function toBytes4(input) {
    if (typeof input !== "string") return input;
    return decodeHexOrBase64ToBytes(input);
  }
  var RAW_PUBLIC_KEY_BYTES = 64;
  var UNCOMPRESSED_POINT_TAG = 4;
  var UNCOMPRESSED_POINT_BYTES = 65;
  var RAW_PRIVATE_SCALAR_BYTES = 32;
  function isRawPublicKeyBytes(bytes) {
    return bytes.length === RAW_PUBLIC_KEY_BYTES;
  }
  function isUncompressedPointBytes(bytes) {
    return bytes.length === UNCOMPRESSED_POINT_BYTES && bytes[0] === UNCOMPRESSED_POINT_TAG;
  }
  function ensureUncompressedPublicKeyHex(pubHex) {
    const s = pubHex.trim().toLowerCase();
    if (!isHexString(s)) throw new Error("Public key must be hex");
    if (s.length === 128) return `04${s}`;
    if (s.length === 130 && s.startsWith("04")) return s;
    throw new Error("Unsupported SM2 public key hex length");
  }
  function leftPadHexToBytes(hex, lengthBytes) {
    const s = hex.trim().toLowerCase();
    if (!isHexString(s)) throw new Error("Invalid hex");
    const bytes = hexToBytes3(s);
    if (bytes.length > lengthBytes) {
      const isPositivePad = bytes.length === lengthBytes + 1 && bytes[0] === 0;
      if (!isPositivePad) {
        throw new Error(`Integer value is ${bytes.length} bytes, expected at most ${lengthBytes} bytes`);
      }
      return bytes.slice(1);
    }
    if (bytes.length === lengthBytes) return bytes;
    const out = new Uint8Array(lengthBytes);
    out.set(bytes, lengthBytes - bytes.length);
    return out;
  }
  function readSpkiCurveOid(alg) {
    const algOid = alg.readOID();
    if (algOid === OID_SM2_CURVE) return algOid;
    if (algOid !== OID_EC_PUBLIC_KEY) {
      throw new Error(`Unsupported public key algorithm OID: ${algOid}`);
    }
    if (alg.eof()) {
      throw new Error("Missing SM2 curve parameters in public key AlgorithmIdentifier");
    }
    const curveOid = alg.readOID();
    if (curveOid !== OID_SM2_CURVE) {
      throw new Error(`Unsupported EC curve OID: ${curveOid} (expected SM2 ${OID_SM2_CURVE})`);
    }
    return curveOid;
  }
  function readPkcs8CurveOid(alg) {
    const algOid = alg.readOID();
    if (algOid === OID_SM2_WITH_SM3) return;
    if (algOid === OID_SM2_CURVE) return;
    if (algOid !== OID_EC_PUBLIC_KEY) {
      throw new Error(`Unsupported private key algorithm OID: ${algOid}`);
    }
    if (alg.eof()) {
      throw new Error("Missing SM2 curve parameters in private key AlgorithmIdentifier");
    }
    const curveOid = alg.readOID();
    if (curveOid !== OID_SM2_CURVE) {
      throw new Error(`Unsupported EC curve OID: ${curveOid} (expected SM2 ${OID_SM2_CURVE})`);
    }
  }
  function sm2PublicKeyToRawHex(publicKey) {
    const bytes = toBytes4(publicKey);
    if (isRawPublicKeyBytes(bytes) || isUncompressedPointBytes(bytes)) {
      return ensureUncompressedPublicKeyHex(bytesToHex4(bytes));
    }
    const top = new DerReader(bytes);
    const spki = top.readSequence();
    if (!top.eof()) {
      throw new Error("Invalid SM2 public key DER: trailing bytes after SubjectPublicKeyInfo");
    }
    const alg = spki.readSequence();
    readSpkiCurveOid(alg);
    if (!alg.eof()) {
      throw new Error("Invalid SM2 public key DER: trailing bytes in AlgorithmIdentifier");
    }
    const { unusedBits, data } = spki.readBitString();
    if (unusedBits !== 0) throw new Error("Unsupported BIT STRING with unused bits");
    if (!spki.eof()) {
      throw new Error("Invalid SM2 public key DER: trailing bytes after subjectPublicKey");
    }
    const raw = bytesToHex4(data);
    return ensureUncompressedPublicKeyHex(raw);
  }
  var SM2_ORDER_N_HEX = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123";
  var SM2_ORDER_N_MINUS_1_HEX = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122";
  var PRIVATE_SCALAR_RANGE_ERROR = "Invalid SM2 private key: scalar out of range [1, n-2]";
  function assertPrivateScalarInRange(rawHex) {
    const hex = rawHex.toLowerCase();
    if (hex.length !== 64 || !/^[0-9a-f]+$/.test(hex)) {
      throw new Error("SM2 private scalar must be 32 bytes of hex");
    }
    if (hex === "0".repeat(64) || hex >= SM2_ORDER_N_MINUS_1_HEX) {
      throw new Error(PRIVATE_SCALAR_RANGE_ERROR);
    }
    return hex;
  }
  function sm2PrivateKeyToRawHexUnchecked(privateKey) {
    const bytes = toBytes4(privateKey);
    if (typeof privateKey === "string") {
      const hex = privateKey.trim().toLowerCase();
      if (isHexString(hex) && hex.length > 0 && hex.length < 64) {
        return bytesToHex4(leftPadHexToBytes(hex, 32));
      }
    }
    if (bytes.length === RAW_PRIVATE_SCALAR_BYTES) {
      return bytesToHex4(bytes);
    }
    const top = new DerReader(bytes);
    const pki = top.readSequence();
    if (!top.eof()) {
      throw new Error("Invalid SM2 private key DER: trailing bytes after PrivateKeyInfo");
    }
    pki.readIntegerBytes();
    const alg = pki.readSequence();
    readPkcs8CurveOid(alg);
    if (!alg.eof()) {
      throw new Error("Invalid SM2 private key DER: trailing bytes in AlgorithmIdentifier");
    }
    const privateKeyOctets = pki.readOctetString();
    if (!pki.eof()) {
      throw new Error("Invalid SM2 private key DER: trailing bytes after privateKey");
    }
    const ecTop = new DerReader(privateKeyOctets);
    const ec = ecTop.readSequence();
    if (!ecTop.eof()) {
      throw new Error("Invalid SM2 private key DER: trailing bytes after ECPrivateKey");
    }
    ec.readIntegerBytes();
    const dOctets = ec.readOctetString();
    const dHex = bytesToHex4(dOctets);
    return bytesToHex4(leftPadHexToBytes(dHex, 32));
  }
  function sm2PrivateKeyToRawHex(privateKey) {
    return assertPrivateScalarInRange(sm2PrivateKeyToRawHexUnchecked(privateKey));
  }

  // src/SM2Util.ts
  var USER_ID = "1234567812345678";
  var CIPHER_MODE_C1C3C2 = 1;
  var SEC1_UNCOMPRESSED_TAG = "04";
  var C1_COORDINATES_HEX_LEN = 128;
  var C3_HEX_LEN = 64;
  var MIN_CIPHERTEXT_HEX_LEN = C1_COORDINATES_HEX_LEN + C3_HEX_LEN;
  var DECRYPT_FAILED_ERROR = "SM2 decrypt failed: invalid ciphertext or wrong key";
  var DECRYPT_INTEGRITY_ERROR = "C3 integrity check failed";
  var DECRYPT_FORMAT_ERROR = "C1 is not a valid SM2 curve point or the ciphertext is malformed";
  var EMPTY_PLAINTEXT_ERROR = "SM2 plaintext must not be empty";
  function isOnSm2Curve(pointHexWithTag) {
    try {
      return sm2_exports.verifyPublicKey(pointHexWithTag) === true;
    } catch {
      return false;
    }
  }
  function parseCiphertextHex(hex) {
    if (!isHexString(hex)) throw new Error(DECRYPT_FORMAT_ERROR);
    const candidates = [];
    if (hex.startsWith(SEC1_UNCOMPRESSED_TAG)) candidates.push(hex.slice(2));
    candidates.push(hex);
    for (const bare of candidates) {
      if (bare.length < MIN_CIPHERTEXT_HEX_LEN) continue;
      const c1Hex = bare.slice(0, C1_COORDINATES_HEX_LEN);
      if (!isOnSm2Curve(SEC1_UNCOMPRESSED_TAG + c1Hex)) continue;
      return {
        c1Hex,
        c3Hex: bare.slice(C1_COORDINATES_HEX_LEN, MIN_CIPHERTEXT_HEX_LEN),
        c2Hex: bare.slice(MIN_CIPHERTEXT_HEX_LEN)
      };
    }
    throw new Error(DECRYPT_FORMAT_ERROR);
  }
  function ciphertextToStringHex(ciphertext) {
    const enc = detectStringEncoding(ciphertext);
    if (enc === "hex") return ciphertext.trim().toLowerCase();
    if (enc === "base64") return bytesToHex4(decodeHexOrBase64ToBytes(ciphertext));
    throw new Error("Ciphertext must be hex or base64");
  }
  function assertEmptyPlaintextIntegrity(parsed, privHex) {
    if (parsed.c2Hex.length !== 0) throw new Error(DECRYPT_INTEGRITY_ERROR);
    const shared = sm2_exports.ecdh(privHex, SEC1_UNCOMPRESSED_TAG + parsed.c1Hex, false);
    const expectedC3 = sm32(shared.subarray(1));
    if (expectedC3.toLowerCase() !== parsed.c3Hex.toLowerCase()) {
      throw new Error(DECRYPT_INTEGRITY_ERROR);
    }
  }
  function withCause(message, cause) {
    const err = new Error(message);
    err.cause = cause instanceof Error ? cause : new Error(String(cause));
    return err;
  }
  function decryptCipherHexToBytesInternal(cipherHex, privHex) {
    const parsed = parseCiphertextHex(cipherHex);
    let plain;
    try {
      plain = sm2_exports.doDecrypt(
        parsed.c1Hex + parsed.c3Hex + parsed.c2Hex,
        privHex,
        CIPHER_MODE_C1C3C2,
        { output: "array", asn1: false }
      );
    } catch (err) {
      throw withCause(DECRYPT_INTEGRITY_ERROR, err);
    }
    if (plain.length === 0) assertEmptyPlaintextIntegrity(parsed, privHex);
    return plain;
  }
  function decryptionFailure(detail) {
    return withCause(DECRYPT_FAILED_ERROR, detail);
  }
  function decryptCipherHexToBytes(cipherHex, privHex) {
    try {
      return decryptCipherHexToBytesInternal(cipherHex, privHex);
    } catch (err) {
      throw decryptionFailure(err);
    }
  }
  var SM2_ORDER_N = BigInt("0x" + SM2_ORDER_N_HEX);
  function bytesToBigInt(bytes) {
    return bytes.length === 0 ? 0n : BigInt("0x" + bytesToHex4(bytes));
  }
  function readDerSignatureScalars(sigHex) {
    try {
      const top = new DerReader(hexToBytes3(sigHex));
      const seq = top.readSequence();
      if (!top.eof()) return null;
      const r = bytesToBigInt(seq.readIntegerBytes());
      const s = bytesToBigInt(seq.readIntegerBytes());
      if (!seq.eof()) return null;
      return { r, s };
    } catch {
      return null;
    }
  }
  function isSignatureScalarInRange(value) {
    return value >= 1n && value < SM2_ORDER_N;
  }
  function detectCsprng() {
    const g = globalThis;
    if (g.crypto && typeof g.crypto.getRandomValues === "function") return "globalThis.crypto";
    if (g.wx && typeof g.wx.getRandomValues === "function") return "wx.getRandomValues";
    if (typeof g.require === "function") {
      try {
        const nodeCrypto = g.require("node:crypto");
        if (nodeCrypto?.webcrypto && typeof nodeCrypto.webcrypto.getRandomValues === "function") {
          return "node:crypto.webcrypto";
        }
      } catch {
      }
    }
    return null;
  }
  function assertCsprngAvailable() {
    if (detectCsprng() !== null) return;
    throw new Error(
      "SM2 requires a cryptographically secure RNG, but no CSPRNG is available: globalThis.crypto.getRandomValues is missing. Refusing to generate keys or nonces."
    );
  }
  function normalizeSignatureToHex(signature) {
    const enc = detectStringEncoding(signature);
    if (enc === "hex") return signature.trim().toLowerCase();
    if (enc === "base64") return bytesToHex4(decodeHexOrBase64ToBytes(signature));
    throw new Error("Signature must be hex or base64");
  }
  function assertEncryptPlaintextNotEmpty(content) {
    if (content.length === 0) throw new Error(EMPTY_PLAINTEXT_ERROR);
  }
  var SM2Util = class {
    /**
     * Generate SM2 key pair (hex format).
     * @returns KeyPair with publicKey (130 chars: 04+X+Y) and privateKey (64 chars).
     */
    static generateKeyPairHex() {
      assertCsprngAvailable();
      return sm2_exports.generateKeyPairHex();
    }
    /**
     * Generate SM2 key pair (Base64 format).
     * @returns KeyPair with publicKey and privateKey encoded as Base64.
     */
    static generateKeyPairBase64() {
      assertCsprngAvailable();
      const kp = sm2_exports.generateKeyPairHex();
      return {
        publicKey: bytesToBase64(hexToBytes3(kp.publicKey)),
        privateKey: bytesToBase64(hexToBytes3(kp.privateKey))
      };
    }
    /**
     * Generate SM2 key pair as DER-encoded Hex.
     * Public key: Hex of X.509 SubjectPublicKeyInfo DER.
     * Private key: Hex of PKCS#8 PrivateKeyInfo DER.
     */
    static generateKeyPairRaw() {
      assertCsprngAvailable();
      const kp = sm2_exports.generateKeyPairHex();
      return {
        publicKey: encodePublicKeyToDer(kp.publicKey),
        privateKey: encodePrivateKeyToDer(kp.privateKey, kp.publicKey)
      };
    }
    /**
     * Encrypt to raw bytes of the canonical wire format
     * 04 || C1(X||Y) || C3 || C2, i.e. the same bytes as `encryptToHex`.
     */
    static encryptToBytes(publicKey, content) {
      return hexToBytes3(this.encryptToHex(publicKey, content));
    }
    static encryptToHex(publicKey, content) {
      assertEncryptPlaintextNotEmpty(content);
      assertCsprngAvailable();
      const pubHex = sm2PublicKeyToRawHex(publicKey);
      if (!isOnSm2Curve(pubHex)) throw new Error("SM2 \u52A0\u5BC6\u5931\u8D25\uFF1A\u516C\u94A5\u4E0D\u5728 SM2 \u66F2\u7EBF\u4E0A");
      const cipherHex = sm2_exports.doEncrypt(typeof content === "string" ? utf8ToBytes3(content) : content, pubHex, CIPHER_MODE_C1C3C2);
      return SEC1_UNCOMPRESSED_TAG + cipherHex;
    }
    static encryptToBase64(publicKey, content) {
      const hex = this.encryptToHex(publicKey, content);
      return bytesToBase64(hexToBytes3(hex));
    }
    static encrypt(publicKey, content, toBase64 = false) {
      return toBase64 ? this.encryptToBase64(publicKey, content) : this.encryptToHex(publicKey, content);
    }
    static decryptToBytes(privateKey, cipherBytes) {
      const privHex = sm2PrivateKeyToRawHex(privateKey);
      return decryptCipherHexToBytes(bytesToHex4(cipherBytes), privHex);
    }
    static decryptToUtf8(privateKey, cipherHexOrBase64) {
      const privHex = sm2PrivateKeyToRawHex(privateKey);
      return bytesToUtf82(decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex));
    }
    static decryptToBytesFromString(privateKey, cipherHexOrBase64) {
      const privHex = sm2PrivateKeyToRawHex(privateKey);
      return decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex);
    }
    static decrypt(privateKey, cipherHexOrBase64) {
      return this.decryptToUtf8(privateKey, cipherHexOrBase64);
    }
    static signToBytes(privateKey, content) {
      const privHex = sm2PrivateKeyToRawHex(privateKey);
      assertCsprngAvailable();
      const sigHex = sm2_exports.doSignature(content, privHex, { der: true, hash: true, userId: USER_ID });
      return hexToBytes3(sigHex);
    }
    static signToHex(privateKey, content) {
      const privHex = sm2PrivateKeyToRawHex(privateKey);
      assertCsprngAvailable();
      return sm2_exports.doSignature(typeof content === "string" ? utf8ToBytes3(content) : content, privHex, {
        der: true,
        hash: true,
        userId: USER_ID
      });
    }
    static signToBase64(privateKey, content) {
      const sigHex = this.signToHex(privateKey, content);
      return bytesToBase64(hexToBytes3(sigHex));
    }
    static sign(privateKey, content, toBase64 = false) {
      return toBase64 ? this.signToBase64(privateKey, content) : this.signToHex(privateKey, content);
    }
    static verify(publicKey, content, signatureHexOrBase64) {
      const pubHex = sm2PublicKeyToRawHex(publicKey);
      const sigHex = normalizeSignatureToHex(signatureHexOrBase64);
      const scalars = readDerSignatureScalars(sigHex);
      if (scalars && (!isSignatureScalarInRange(scalars.r) || !isSignatureScalarInRange(scalars.s))) {
        return false;
      }
      return sm2_exports.doVerifySignature(typeof content === "string" ? utf8ToBytes3(content) : content, sigHex, pubHex, {
        der: true,
        hash: true,
        userId: USER_ID
      });
    }
    static encryptSign(encPublicKey, signPrivateKey, content, toBase64 = false) {
      assertEncryptPlaintextNotEmpty(content);
      const ciphertext = this.encrypt(encPublicKey, content, toBase64);
      const signature = this.sign(signPrivateKey, ciphertext, toBase64);
      return { ciphertext, signature };
    }
    static encryptSignWithSameFormatKeys(encPublicKey, signPrivateKey, content) {
      const enc = detectStringEncoding(encPublicKey);
      const sigEnc = detectStringEncoding(signPrivateKey);
      if (enc === "hex" && sigEnc === "hex") return this.encryptSign(encPublicKey, signPrivateKey, content, false);
      if (enc === "base64" && sigEnc === "base64") return this.encryptSign(encPublicKey, signPrivateKey, content, true);
      throw new Error("encPublicKey and signPrivateKey must be both hex or both base64");
    }
    static verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature) {
      const ok = this.verify(signPublicKey, ciphertext, signature);
      if (!ok) throw new Error(`SM2 verify failed: ${ciphertext}`);
      return this.decrypt(decPrivateKey, ciphertext);
    }
    static verifyDecryptPair(signPublicKey, decPrivateKey, pair) {
      return this.verifyDecrypt(signPublicKey, decPrivateKey, pair.ciphertext, pair.signature);
    }
    /**
     * Encode DER public key bytes to PEM format.
     * @param pubDerHex hex string of X.509 SubjectPublicKeyInfo DER
     */
    static exportPublicKeyPEM(pubDerHex) {
      const der = hexToBytes3(pubDerHex);
      return derToPEM("PUBLIC KEY", der);
    }
    /**
     * Encode DER private key bytes to PEM format.
     * @param privDerHex hex string of PKCS#8 PrivateKeyInfo DER
     */
    static exportPrivateKeyPEM(privDerHex) {
      const der = hexToBytes3(privDerHex);
      return derToPEM("PRIVATE KEY", der);
    }
    /**
     * Decode a PEM-encoded public key, returning the raw DER as hex.
     */
    static importPublicKeyPEM(pem) {
      const der = pemToDER(pem, "PUBLIC KEY");
      return bytesToHex4(der);
    }
    /**
     * Decode a PEM-encoded private key, returning the raw DER as hex.
     */
    static importPrivateKeyPEM(pem) {
      const der = pemToDER(pem, "PRIVATE KEY");
      return bytesToHex4(der);
    }
  };
  function derToPEM(type, der) {
    const b64 = bytesToBase64(der);
    const lines = [`-----BEGIN ${type}-----`];
    for (let i = 0; i < b64.length; i += 64) {
      lines.push(b64.slice(i, i + 64));
    }
    lines.push(`-----END ${type}-----`);
    return lines.join("\n");
  }
  function pemToDER(pem, type) {
    const begin = `-----BEGIN ${type}-----`;
    const end = `-----END ${type}-----`;
    const start = pem.indexOf(begin);
    const finish = pem.indexOf(end);
    if (start === -1 || finish === -1) {
      throw new Error(`Invalid PEM: missing ${type} boundaries`);
    }
    const b64 = pem.slice(start + begin.length, finish).replace(/\s/g, "");
    return decodeHexOrBase64ToBytes(b64);
  }

  // src/SM3Util.ts
  var HMAC_KEY_MIN_LENGTH = 32;
  var SM3Util = class {
    static digestToBytes(input) {
      const hex = sm32(input);
      return hexToBytes3(hex);
    }
    static digestToHex(input) {
      const bytes = typeof input === "string" ? utf8ToBytes3(input) : input;
      return sm32(bytes);
    }
    static digestToBase64(input) {
      const hex = this.digestToHex(input);
      return bytesToBase64(hexToBytes3(hex));
    }
    static digestFromBase64ToHex(base64) {
      return bytesToHex4(this.digestToBytes(base64ToBytes(base64)));
    }
    static digest(input, toBase64 = false) {
      return toBase64 ? this.digestToBase64(input) : this.digestToHex(input);
    }
    static hmacBytes(key, data) {
      const blockSize = 64;
      let k = key;
      if (k.length > blockSize) {
        k = this.digestToBytes(k);
      }
      if (k.length < blockSize) {
        const padded = new Uint8Array(blockSize);
        padded.set(k);
        k = padded;
      }
      const ipad = new Uint8Array(blockSize);
      const opad = new Uint8Array(blockSize);
      for (let i = 0; i < blockSize; i++) {
        ipad[i] = k[i] ^ 54;
        opad[i] = k[i] ^ 92;
      }
      const innerData = new Uint8Array(blockSize + data.length);
      innerData.set(ipad);
      innerData.set(data, blockSize);
      const innerHash = this.digestToBytes(innerData);
      const outerData = new Uint8Array(blockSize + innerHash.length);
      outerData.set(opad);
      outerData.set(innerHash, blockSize);
      return this.digestToBytes(outerData);
    }
    static hmacToHex(key, data) {
      const keyBytes = typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key;
      const dataBytes = typeof data === "string" ? utf8ToBytes3(data) : data;
      return bytesToHex4(this.hmacBytes(keyBytes, dataBytes));
    }
    static hmacToBase64(key, data) {
      const keyBytes = typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key;
      const dataBytes = typeof data === "string" ? utf8ToBytes3(data) : data;
      return bytesToBase64(this.hmacBytes(keyBytes, dataBytes));
    }
    static hmac(key, data, toBase64 = false) {
      return toBase64 ? this.hmacToBase64(key, data) : this.hmacToHex(key, data);
    }
    static generateHmacKeyBytes(keyLength = HMAC_KEY_MIN_LENGTH) {
      if (keyLength < HMAC_KEY_MIN_LENGTH) {
        throw new Error(`HMAC key length must be at least ${HMAC_KEY_MIN_LENGTH} bytes`);
      }
      const key = new Uint8Array(keyLength);
      if (globalThis.crypto?.getRandomValues) {
        globalThis.crypto.getRandomValues(key);
        return key;
      }
      throw new Error("No secure RNG available: globalThis.crypto.getRandomValues is missing");
    }
    static generateHmacKeyHex(keyLength = HMAC_KEY_MIN_LENGTH) {
      return bytesToHex4(this.generateHmacKeyBytes(keyLength));
    }
    static generateHmacKeyBase64(keyLength = HMAC_KEY_MIN_LENGTH) {
      return bytesToBase64(this.generateHmacKeyBytes(keyLength));
    }
    static generateHmacKeyToStr(keyLength = HMAC_KEY_MIN_LENGTH, toBase64 = false) {
      if (typeof keyLength === "boolean") {
        return this.generateHmacKeyToStr(HMAC_KEY_MIN_LENGTH, keyLength);
      }
      const keyBytes = this.generateHmacKeyBytes(keyLength);
      return toBase64 ? bytesToBase64(keyBytes) : bytesToHex4(keyBytes);
    }
    static hmacVerify(key, data, receivedHmac) {
      const computed = this.hmacBytes(
        typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key,
        typeof data === "string" ? utf8ToBytes3(data) : data
      );
      const enc = detectStringEncoding(receivedHmac);
      let receivedBytes;
      if (enc === "hex") {
        receivedBytes = hexToBytes3(receivedHmac);
      } else if (enc === "base64") {
        receivedBytes = base64ToBytes(receivedHmac);
      } else {
        throw new Error("receivedHmac must be hex or base64 string");
      }
      if (computed.length !== receivedBytes.length) return false;
      let diff = 0;
      for (let i = 0; i < computed.length; i++) diff |= computed[i] ^ receivedBytes[i];
      return diff === 0;
    }
  };

  // src/SM4Util.ts
  var KEY_SIZE_BYTES = 16;
  var GCM_IV_SIZE = 12;
  var GCM_TAG_SIZE = 16;
  var BLOCK_SIZE2 = 16;
  function emptyAad() {
    return new Uint8Array(0);
  }
  function normalizeKeyBytes(key) {
    const keyBytes = typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key;
    if (keyBytes.length !== KEY_SIZE_BYTES) throw new Error("SM4 key must be 16 bytes (128 bits)");
    return keyBytes;
  }
  function normalizeAad(aad) {
    if (aad === void 0 || aad === null) return emptyAad();
    if (!(aad instanceof Uint8Array)) {
      throw new TypeError("GCM AAD must be a Uint8Array");
    }
    return aad;
  }
  function xorBytes(a, b) {
    const len = Math.min(a.length, b.length);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = a[i] ^ b[i];
    return out;
  }
  function inc32(counter) {
    const c = new Uint8Array(counter);
    for (let i = 15; i >= 12; i--) {
      c[i] = c[i] + 1 & 255;
      if (c[i] !== 0) break;
    }
    return c;
  }
  function gf128Mul(x2, y) {
    const R = 0xE1000000000000000000000000000000n;
    const MASK = (1n << 128n) - 1n;
    let z = 0n;
    let v = y;
    for (let i = 0; i < 128; i++) {
      if (x2 & 1n << BigInt(127 - i)) {
        z ^= v;
      }
      if (v & 1n) {
        v = v >> 1n ^ R;
      } else {
        v >>= 1n;
      }
    }
    return z & MASK;
  }
  function bytesToBigint(b) {
    let n = 0n;
    for (let i = 0; i < b.length; i++) n = n << 8n | BigInt(b[i]);
    return n;
  }
  function bigintToBytes(n, len) {
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--) {
      out[i] = Number(n & 0xffn);
      n >>= 8n;
    }
    return out;
  }
  function ghash2(h, aad, ciphertext) {
    const hInt = bytesToBigint(h);
    const aadPadLen = (16 - aad.length % 16) % 16;
    const aadPadded = new Uint8Array(aad.length + aadPadLen);
    aadPadded.set(aad);
    const ctPadLen = (16 - ciphertext.length % 16) % 16;
    const ctPadded = new Uint8Array(ciphertext.length + ctPadLen);
    ctPadded.set(ciphertext);
    const lenBlock = new Uint8Array(16);
    const aadBitLen = BigInt(aad.length * 8);
    const ctBitLen = BigInt(ciphertext.length * 8);
    for (let i = 7; i >= 0; i--) {
      lenBlock[i] = Number(aadBitLen >> BigInt(7 - i) * 8n & 0xffn);
      lenBlock[8 + i] = Number(ctBitLen >> BigInt(7 - i) * 8n & 0xffn);
    }
    let y = 0n;
    for (let i = 0; i < aadPadded.length; i += 16) {
      y ^= bytesToBigint(aadPadded.subarray(i, i + 16));
      y = gf128Mul(y, hInt);
    }
    for (let i = 0; i < ctPadded.length; i += 16) {
      y ^= bytesToBigint(ctPadded.subarray(i, i + 16));
      y = gf128Mul(y, hInt);
    }
    y ^= bytesToBigint(lenBlock);
    y = gf128Mul(y, hInt);
    return bigintToBytes(y, 16);
  }
  function sm4EcbEncryptBlock(key, block) {
    const encrypted = sm4_exports.encrypt(block, key, { mode: "ecb", padding: "none", output: "array" });
    const out = new Uint8Array(BLOCK_SIZE2);
    out.set(encrypted.subarray(0, BLOCK_SIZE2));
    return out;
  }
  function sm4CtrEncrypt(key, counter, plaintext) {
    const result = new Uint8Array(plaintext.length);
    let ctr = counter;
    for (let i = 0; i < plaintext.length; i += BLOCK_SIZE2) {
      const keystream = sm4EcbEncryptBlock(key, ctr);
      const block = plaintext.subarray(i, Math.min(i + BLOCK_SIZE2, plaintext.length));
      for (let j = 0; j < block.length; j++) {
        result[i + j] = block[j] ^ keystream[j];
      }
      ctr = inc32(ctr);
    }
    return result;
  }
  function gcmEncryptCore(plaintext, key, iv, aad) {
    const j0 = new Uint8Array(16);
    j0.set(iv, 0);
    j0[15] = 1;
    const h = sm4EcbEncryptBlock(key, new Uint8Array(16));
    const ciphertext = sm4CtrEncrypt(key, inc32(j0), plaintext);
    const ghashResult = ghash2(h, aad, ciphertext);
    const j0Encrypted = sm4EcbEncryptBlock(key, j0);
    const tag = xorBytes(ghashResult, j0Encrypted);
    const combined = new Uint8Array(iv.length + ciphertext.length + tag.length);
    combined.set(iv, 0);
    combined.set(ciphertext, iv.length);
    combined.set(tag, iv.length + ciphertext.length);
    return { combined, ciphertext, tag };
  }
  function gcmDecryptCore(data, key, aad) {
    if (data.length < GCM_IV_SIZE + GCM_TAG_SIZE) {
      throw new Error("Invalid GCM ciphertext: too short");
    }
    const iv = data.subarray(0, GCM_IV_SIZE);
    const tag = new Uint8Array(GCM_TAG_SIZE);
    tag.set(data.subarray(data.length - GCM_TAG_SIZE));
    const ciphertext = data.subarray(GCM_IV_SIZE, data.length - GCM_TAG_SIZE);
    const j0 = new Uint8Array(16);
    j0.set(iv, 0);
    j0[15] = 1;
    const h = sm4EcbEncryptBlock(key, new Uint8Array(16));
    const ghashResult = ghash2(h, aad, ciphertext);
    const j0Encrypted = sm4EcbEncryptBlock(key, j0);
    const computedTag = xorBytes(ghashResult, j0Encrypted);
    if (!tagEquals(computedTag, tag)) {
      throw new Error("SM4 GCM decryption failed (authentication failed)");
    }
    return sm4CtrEncrypt(key, inc32(j0), ciphertext);
  }
  var SM4Util = class _SM4Util {
    static generateKeyBytes() {
      const key = new Uint8Array(KEY_SIZE_BYTES);
      if (globalThis.crypto?.getRandomValues) {
        globalThis.crypto.getRandomValues(key);
        return key;
      }
      throw new Error("No secure RNG available: globalThis.crypto.getRandomValues is missing");
    }
    static generateKeyHex() {
      return bytesToHex4(this.generateKeyBytes());
    }
    static generateKeyBase64() {
      return bytesToBase64(this.generateKeyBytes());
    }
    static parseHexKey(hexKey) {
      return hexToBytes3(hexKey);
    }
    static generateGcmIV() {
      const iv = new Uint8Array(GCM_IV_SIZE);
      if (globalThis.crypto?.getRandomValues) {
        globalThis.crypto.getRandomValues(iv);
        return iv;
      }
      throw new Error("No secure RNG available");
    }
    /**
     * SM4 GCM encryption.
     *
     * Parameter order is `(key, plaintext, iv?, aad?, toBase64)` per the 1.9.0
     * canonical contract: keys first, then data, then iv, then aad, and the
     * output-encoding switch always last.
     *
     * Returns Hex(IV[12] + ciphertext + Tag[16]) by default, or Base64 if toBase64=true.
     * @param key 16-byte key, or its Hex/Base64 string form
     * @param plaintext plaintext bytes
     * @param iv optional 12-byte IV; omitting it, passing `undefined`, passing
     *           `null` and passing an empty `Uint8Array` are all equivalent and
     *           generate a random 12-byte IV. Any other non-12-byte length still
     *           throws.
     * @param aad optional additional authenticated data, authenticated but not encrypted.
     *            Omitting it, passing `undefined` and passing `null` are all the same
     *            "no AAD" call path: the shared GCM core receives an empty
     *            AAD (`new Uint8Array(0)`), so the output is byte-identical.
     * @param toBase64 return Base64 instead of Hex
     */
    static encryptGcm(key, plaintext, iv, aad, toBase64 = false) {
      const k = normalizeKeyBytes(key);
      const actualIv = iv == null || iv.length === 0 ? _SM4Util.generateGcmIV() : iv;
      if (actualIv.length !== GCM_IV_SIZE) {
        throw new Error(`GCM IV must be ${GCM_IV_SIZE} bytes`);
      }
      const { combined } = gcmEncryptCore(plaintext, k, actualIv, normalizeAad(aad));
      return toBase64 ? bytesToBase64(combined) : bytesToHex4(combined);
    }
    /**
     * SM4 GCM encryption with an explicit IV.
     * Deterministic for a fixed (key, IV, plaintext) triple; useful for
     * cross-language test vectors. Never reuse an IV with the same key.
     *
     * Argument order follows the 1.9.0 canonical contract:
     * `(key, plaintext, iv?, aad?, toBase64)` — aad before the encoding switch.
     *
     * `iv` follows the same rule as {@link encryptGcm}: omitting it, passing
     * `undefined`, passing `null` and passing an empty `Uint8Array` all generate a
     * random 12-byte IV; an IV whose length is not 12 bytes throws.
     * @param iv 12-byte IV, or `null`/`undefined`/empty `Uint8Array` to generate a random one
     */
    static encryptGcmWithIv(key, plaintext, iv, aad, toBase64 = false) {
      return this.encryptGcm(key, plaintext, iv, aad, toBase64);
    }
    /**
     * SM4 GCM encryption, always returns Hex.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmHex(key, plaintext, iv, aad) {
      return this.encryptGcm(key, plaintext, iv, aad, false);
    }
    /**
     * SM4 GCM encryption, always returns Base64.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmBase64(key, plaintext, iv, aad) {
      return this.encryptGcm(key, plaintext, iv, aad, true);
    }
    /**
     * SM4 GCM decryption.
     * Input: Hex or Base64 encoded (IV[12] + ciphertext + Tag[16]), auto-detected.
     * Parameter order is (key, ciphertext) since 1.5.0.
     * @param key 16-byte key, or its Hex/Base64 string form
     * @param ciphertextHexOrBase64 IV||ciphertext||Tag as Hex or Base64
     * @param aad optional additional authenticated data; must match the value used for encryption.
     *            Omitting it / `undefined` / `null` all mean the canonical empty AAD.
     * @returns plaintext bytes
     */
    static decryptGcm(key, ciphertextHexOrBase64, aad) {
      const k = normalizeKeyBytes(key);
      const data = decodeHexOrBase64ToBytes(ciphertextHexOrBase64);
      return gcmDecryptCore(data, k, normalizeAad(aad));
    }
    /**
     * SM4 GCM decryption from Hex input only.
     */
    static decryptGcmFromHex(key, ciphertextHex, aad) {
      const k = normalizeKeyBytes(key);
      const data = hexToBytes3(ciphertextHex);
      return gcmDecryptCore(data, k, normalizeAad(aad));
    }
    /**
     * SM4 GCM decryption from Base64 input only.
     */
    static decryptGcmFromBase64(key, ciphertextBase64, aad) {
      const k = normalizeKeyBytes(key);
      const data = base64ToBytes(ciphertextBase64);
      return gcmDecryptCore(data, k, normalizeAad(aad));
    }
    /**
     * SM4 GCM encrypt a UTF-8 string, returns Hex by default or Base64 if toBase64=true.
     * Canonical order `(key, plainText, iv?, aad?, toBase64)`: the encoding switch is last.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmString(key, plainText, iv, aad, toBase64 = false) {
      return _SM4Util.encryptGcm(key, utf8ToBytes3(plainText), iv, aad, toBase64);
    }
    /**
     * SM4 GCM decrypt to UTF-8 string
     * Input: Hex or Base64 encoded, auto-detected
     */
    static decryptGcmToString(key, ciphertextHexOrBase64, aad) {
      return bytesToUtf82(_SM4Util.decryptGcm(key, ciphertextHexOrBase64, aad));
    }
    static encryptGcmWithAad(key, plaintext, iv, aad) {
      return _SM4Util.encryptGcm(key, plaintext, iv, normalizeAad(aad), false);
    }
    static encryptGcmWithAadHex(key, plaintext, iv, aad) {
      return _SM4Util.encryptGcmWithAad(key, plaintext, iv, aad);
    }
    static encryptGcmWithAadBase64(key, plaintext, iv, aad) {
      return _SM4Util.encryptGcm(key, plaintext, iv, normalizeAad(aad), true);
    }
    static decryptGcmWithAad(key, ciphertextHexOrBase64, aad) {
      return _SM4Util.decryptGcm(key, ciphertextHexOrBase64, normalizeAad(aad));
    }
    static decryptGcmWithAadFromHex(key, ciphertextHex, aad) {
      return _SM4Util.decryptGcmFromHex(key, ciphertextHex, normalizeAad(aad));
    }
    static decryptGcmWithAadFromBase64(key, ciphertextBase64, aad) {
      return _SM4Util.decryptGcmFromBase64(key, ciphertextBase64, normalizeAad(aad));
    }
    static encryptGcmStringWithAad(key, plainText, iv, aad) {
      return _SM4Util.encryptGcm(key, utf8ToBytes3(plainText), iv, normalizeAad(aad), false);
    }
    static encryptGcmStringWithAadBase64(key, plainText, iv, aad) {
      return _SM4Util.encryptGcm(key, utf8ToBytes3(plainText), iv, normalizeAad(aad), true);
    }
    static decryptGcmToStringWithAad(key, ciphertextHexOrBase64, aad) {
      return bytesToUtf82(_SM4Util.decryptGcmWithAad(key, ciphertextHexOrBase64, aad));
    }
    // ---- CBC / ECB 兼容模式（DEPRECATED）----
    // 类上的静态方法与模块级函数是同一套实现的两张脸：老代码习惯
    // SM4Util.xxx(...)，新代码可以直接 import 具名函数。行为完全一致。
    /** 生成 16 字节随机 CBC IV。CBC 已废弃，新项目请用 SM4-GCM。 */
    static generateCbcIv() {
      return generateCbcIv();
    }
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static encryptCbc(key, plain, iv) {
      return encryptCbc(key, plain, iv);
    }
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static encryptCbcHex(key, plain, iv) {
      return encryptCbcHex(key, plain, iv);
    }
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static decryptCbc(key, cipherHex) {
      return decryptCbc(key, cipherHex);
    }
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static decryptCbcToBytes(key, cipherHex) {
      return decryptCbcToBytes(key, cipherHex);
    }
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static encryptEcb(key, plain) {
      return encryptEcb(key, plain);
    }
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static encryptEcbHex(key, plain) {
      return encryptEcbHex(key, plain);
    }
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static decryptEcb(key, cipherHex) {
      return decryptEcb(key, cipherHex);
    }
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static decryptEcbToBytes(key, cipherHex) {
      return decryptEcbToBytes(key, cipherHex);
    }
  };
  function normalizePlainBytes(plain) {
    return typeof plain === "string" ? utf8ToBytes3(plain) : plain;
  }
  function normalizeIvBytes(iv) {
    const ivBytes = typeof iv === "string" ? decodeHexOrBase64ToBytes(iv) : iv;
    if (ivBytes.length !== BLOCK_SIZE2) throw new Error(`SM4 CBC IV must be ${BLOCK_SIZE2} bytes`);
    return ivBytes;
  }
  function pkcs7Pad(data) {
    const pad = BLOCK_SIZE2 - data.length % BLOCK_SIZE2;
    const out = new Uint8Array(data.length + pad);
    out.set(data);
    out.fill(pad, data.length);
    return out;
  }
  function pkcs7Unpad(data) {
    if (data.length === 0 || data.length % BLOCK_SIZE2 !== 0) {
      throw new Error("SM4 PKCS#7 padding is invalid");
    }
    const pad = data[data.length - 1];
    let bad = pad < 1 || pad > BLOCK_SIZE2 ? 1 : 0;
    for (let i = 0; i < BLOCK_SIZE2; i++) {
      const inPad = i < pad ? 1 : 0;
      const actual = data[data.length - 1 - i];
      bad |= inPad & ((actual ^ pad) === 0 ? 0 : 1);
    }
    if (bad !== 0) throw new Error("SM4 PKCS#7 padding is invalid");
    return data.slice(0, data.length - pad);
  }
  function cbcEncryptCore(plain, key, iv) {
    const ciphertext = sm4_exports.encrypt(pkcs7Pad(plain), key, {
      mode: "cbc",
      iv,
      padding: "none",
      output: "array"
    });
    const out = new Uint8Array(iv.length + ciphertext.length);
    out.set(iv, 0);
    out.set(ciphertext, iv.length);
    return out;
  }
  function cbcDecryptCore(data, key) {
    if (data.length < BLOCK_SIZE2 * 2 || (data.length - BLOCK_SIZE2) % BLOCK_SIZE2 !== 0) {
      throw new Error("Invalid SM4 CBC ciphertext: a 16-byte IV must be followed by whole 16-byte blocks");
    }
    const iv = data.slice(0, BLOCK_SIZE2);
    const ciphertext = data.subarray(BLOCK_SIZE2);
    const raw = sm4_exports.decrypt(ciphertext, key, {
      mode: "cbc",
      iv,
      padding: "none",
      output: "array"
    });
    return pkcs7Unpad(new Uint8Array(raw));
  }
  function ecbEncryptCore(plain, key) {
    const ciphertext = sm4_exports.encrypt(pkcs7Pad(plain), key, {
      mode: "ecb",
      padding: "none",
      output: "array"
    });
    return new Uint8Array(ciphertext);
  }
  function ecbDecryptCore(data, key) {
    if (data.length === 0 || data.length % BLOCK_SIZE2 !== 0) {
      throw new Error("Invalid SM4 ECB ciphertext: length must be a non-zero multiple of 16 bytes");
    }
    const raw = sm4_exports.decrypt(data, key, {
      mode: "ecb",
      padding: "none",
      output: "array"
    });
    return pkcs7Unpad(new Uint8Array(raw));
  }
  function generateCbcIv() {
    const iv = new Uint8Array(BLOCK_SIZE2);
    if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(iv);
      return iv;
    }
    throw new Error("No secure RNG available: globalThis.crypto.getRandomValues is missing");
  }
  function encryptCbc(key, plain, iv) {
    const keyBytes = normalizeKeyBytes(key);
    const ivBytes = iv === void 0 ? generateCbcIv() : normalizeIvBytes(iv);
    return bytesToHex4(cbcEncryptCore(normalizePlainBytes(plain), keyBytes, ivBytes));
  }
  function encryptCbcHex(key, plain, iv) {
    return encryptCbc(key, plain, iv);
  }
  function decryptCbc(key, cipherHex) {
    return bytesToUtf82(decryptCbcToBytes(key, cipherHex));
  }
  function decryptCbcToBytes(key, cipherHex) {
    const keyBytes = normalizeKeyBytes(key);
    return cbcDecryptCore(hexToBytes3(cipherHex), keyBytes);
  }
  function encryptEcb(key, plain) {
    return bytesToHex4(ecbEncryptCore(normalizePlainBytes(plain), normalizeKeyBytes(key)));
  }
  function encryptEcbHex(key, plain) {
    return encryptEcb(key, plain);
  }
  function decryptEcb(key, cipherHex) {
    return bytesToUtf82(decryptEcbToBytes(key, cipherHex));
  }
  function decryptEcbToBytes(key, cipherHex) {
    const keyBytes = normalizeKeyBytes(key);
    return ecbDecryptCore(hexToBytes3(cipherHex), keyBytes);
  }
  function tagEquals(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }
  return __toCommonJS(index_exports);
})();
/*! Bundled license information:

@noble/hashes/esm/utils.js:
sm-crypto-v2/dist/index.mjs:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/curves/esm/utils.js:
@noble/curves/esm/abstract/modular.js:
@noble/curves/esm/abstract/curve.js:
@noble/curves/esm/abstract/weierstrass.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/ciphers/esm/utils.js:
  (*! noble-ciphers - MIT License (c) 2023 Paul Miller (paulmillr.com) *)
*/
//# sourceMappingURL=index.global.js.map
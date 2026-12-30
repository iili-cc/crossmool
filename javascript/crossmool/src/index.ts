export { SM2Util, type CiphertextSignaturePair, type KeyPair } from './SM2Util';
export { SM3Util } from './SM3Util';
export {
  SM4Util,
  // SM4-CBC / SM4-ECB：DEPRECATED，仅用于老系统互通，新项目请用 SM4Util 的 GCM API
  generateCbcIv,
  encryptCbc,
  encryptCbcHex,
  decryptCbc,
  decryptCbcToBytes,
  encryptEcb,
  encryptEcbHex,
  decryptEcb,
  decryptEcbToBytes
} from './SM4Util';

export {
  bytesToBase64,
  bytesToHex,
  base64ToBytes,
  hexToBytes,
  isBase64String,
  isHexString,
  utf8ToBytes,
  bytesToUtf8,
  decodeHexOrBase64ToBytes
} from './utils/encoding';

export { sm2PublicKeyToRawHex, sm2PrivateKeyToRawHex } from './utils/sm2KeyFormats';

// 1.10.0 新增：Seal 傻瓜门面（7 个入口 + SealOpts）。纯新增，不改变任何既有语义。
export {
  Seal,
  keygen,
  encrypt,
  decrypt,
  digest,
  hmac,
  sign,
  verify,
  type SealOpts
} from './seal';

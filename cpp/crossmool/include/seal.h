#ifndef CROSSMOOL_SEAL_H
#define CROSSMOOL_SEAL_H

/*
 * crossmool 1.10.0 — Seal 傻瓜门面（C++ 形态）
 *
 * 权威口径：userdoc/1.10.0-seal-facade-contract.md
 *
 * 目标：调用方不需要知道「模式 / 编码 / IV / AAD / 填充」，7 个入口走完
 * 加密、解密、摘要、HMAC、签名、验签。
 *
 * 固定默认行为（8 语言同构）：
 *   - encrypt  = SM4-GCM + 随机 12 字节 IV + 小写 Hex 输出，
 *                线格式 Hex(IV(12) ‖ CT ‖ Tag(16))
 *   - decrypt  自动识别 Hex / Base64 输入，AAD 与加密端一致才解得开
 *   - digest   SM3，64 位小写 Hex
 *   - hmac     HMAC-SM3，key 为 32 位 Hex（与 keygen 输出可直接互喂）
 *   - sign     SM2，DER 编码的小写 Hex（与 1.9.3 signToHex 一致）
 *   - verify   返回 bool：签名无效是 false，只有入参格式非法才抛异常
 *
 * 本门面只做外壳：算法实现全部复用 SM2Util / SM3Util / SM4Util，
 * 不引入任何新的密码学逻辑，也不改变任何既有线格式。
 *
 * 错误语义：
 *   std::invalid_argument —— 入参错误（key/iv/公钥/私钥/签名编码不合规）
 *   std::runtime_error    —— 运算失败（认证失败、明文不是合法 UTF-8 等）
 */

#include "crossmool_config.h"

#include <string>

namespace crossmool {
namespace seal {

/**
 * 生成 SM4 随机密钥。
 * @return 32 位小写 Hex 字符串（16 字节），可直接喂给 encrypt/decrypt/hmac
 */
CROSSMOOL_API std::string keygen();

/**
 * SM4-GCM 加密。
 * @param plain  明文（UTF-8 字节，允许空字符串）
 * @param keyHex 32 位 Hex 密钥（16 字节）
 * @param aad    附加认证数据（UTF-8，只进 Tag 不进密文；空 = 不参与）
 * @param ivHex  24 位 Hex（12 字节）；空 = 库内部随机生成
 * @return 小写 Hex 字符串 Hex(IV(12) ‖ CT ‖ Tag(16))，无分隔、无前缀
 * @throws std::invalid_argument key / iv 编码不符合要求
 * @throws std::runtime_error    加密失败
 */
CROSSMOOL_API std::string encrypt(const std::string& plain,
                                 const std::string& keyHex,
                                 const std::string& aad = "",
                                 const std::string& ivHex = "");

/**
 * SM4-GCM 解密。
 * @param sealed 密文，Hex 或 Base64 均可（自动识别，无需声明）
 * @param keyHex 32 位 Hex 密钥（16 字节）
 * @param aad    加密时使用的同一 AAD（含长度必须完全一致；空 = 无 AAD）
 * @return 明文字符串（UTF-8）
 * @throws std::invalid_argument key / 密文编码不符合要求
 * @throws std::runtime_error    认证失败（AAD 不一致、密文被篡改）或明文不是合法 UTF-8
 */
CROSSMOOL_API std::string decrypt(const std::string& sealed,
                                 const std::string& keyHex,
                                 const std::string& aad = "");

/**
 * SM3 摘要。
 * @param data 任意数据（UTF-8 取字节，允许空字符串）
 * @return 64 位小写 Hex 字符串
 */
CROSSMOOL_API std::string digest(const std::string& data);

/**
 * HMAC-SM3。
 * @param data   任意数据（UTF-8 取字节，允许空字符串）
 * @param keyHex 32 位 Hex 密钥（与 keygen 输出同构）
 * @return 64 位小写 Hex 字符串
 * @throws std::invalid_argument key 不是 32 位 Hex
 */
CROSSMOOL_API std::string hmac(const std::string& data, const std::string& keyHex);

/**
 * SM2 签名。
 * @param data          待签名数据（UTF-8 取字节，允许空字符串）
 * @param privateKeyHex 64 位 Hex 原始私钥
 * @return DER 编码的小写 Hex 签名字符串（长度 140~144）
 * @throws std::invalid_argument 私钥不是 64 位 Hex
 * @throws std::runtime_error    签名运算失败
 */
CROSSMOOL_API std::string sign(const std::string& data, const std::string& privateKeyHex);

/**
 * SM2 验签。
 * @param data         原始数据（UTF-8 取字节）
 * @param signatureHex DER 编码的 Hex 签名
 * @param publicKeyHex 130 位 Hex 公钥（04 ‖ X ‖ Y）
 * @return true = 签名有效；false = 签名无效（不抛异常）
 * @throws std::invalid_argument 公钥 / 签名不是合法 Hex 或长度不符
 */
CROSSMOOL_API bool verify(const std::string& data,
                         const std::string& signatureHex,
                         const std::string& publicKeyHex);

} // namespace seal
} // namespace crossmool

#endif // CROSSMOOL_SEAL_H
#ifndef CROSSMOOL_SEAL_H
#define CROSSMOOL_SEAL_H

#include "crossmool_error.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==================================================================
 * Seal 傻瓜门面（1.10.0）
 * ==================================================================
 *
 * 目标：调用方不需要知道「模式 / 编码 / IV / AAD / 填充」这些词，也能在
 * 5 分钟内写对 7 行代码，并且换一门语言时函数名、参数顺序、默认值、
 * 返回物、错误行为完全一致。
 *
 * 本头文件是 C 语言的落地形态，权威口径见
 * userdoc/1.10.0-seal-facade-contract.md（§2 命名、§3 C 形态、§4 行为、§5 向量）。
 *
 * 三条不变量：
 *   I-1 7 个入口的名字 / 参数顺序 / 默认值在 8 种语言里同构；
 *   I-2 默认行为唯一：SM4-GCM + 随机 12 字节 IV + Hex 输出，
 *       线格式 Hex(IV(12) ‖ CT ‖ Tag(16))；
 *   I-3 给定固定 key/IV/plain/AAD，8 种语言的 encrypt() 输出逐字节相等。
 *
 * 「不出现原则」：下面 7 个函数的名字里不允许出现 gcm / cbc / ecb / hex /
 * base64 / str / bytes / iv / aad。所有这些词只作为行参名或注释出现。
 *
 * 与 1.9.3 的关系：**纯增量**。本文件不删除、不改名、不改语义任何既有公开
 * 入口，全部实现都只是把调用转发给已有的 1.9.3 入口（见 src/seal.c）。
 *
 * C 语言形态约定：
 *   - 字符串进、字符串出；
 *   - 需要出参的入口用 `int` 返回码（0 = CROSSMOOL_SUCCESS）+ 出参指针；
 *   - 只返回一个 char* 的入口（keygen / digest / hmac）用 NULL 表示失败；
 *   - 所有 char* 出参都由库内分配，**必须用 crossmool_free() 释放**，
 *     直接 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 * ================================================================== */

/**
 * 生成一个可直接使用的 SM4 随机密钥（Seal #1 keygen）
 *
 * 等价于 1.9.3 的 crossmool_sm4_generate_key_hex()：16 字节随机密钥，
 * 输出 32 位小写 Hex 字符串，可直接喂给 encrypt / decrypt / hmac。
 *
 * @return 成功返回 32 位小写 Hex 字符串；失败（含内存不足）返回 NULL
 * @note 释放用 crossmool_free()。
 * @note 每次调用都不同（随机源由底层 GmSSL 提供），不要把返回值当常量缓存。
 */
CROSSMOOL_API char *crossmool_seal_keygen(void);

/**
 * 加密（Seal #2 encrypt）
 *
 * 默认行为：SM4-GCM + 随机 12 字节 IV + 小写 Hex 输出，
 * 线格式 `Hex(IV(12) ‖ CT ‖ Tag(16))`。等价于 1.9.3 的
 * crossmool_sm4_encrypt_gcm_hex() 家族。
 *
 * @param plain     明文（UTF-8，以 '\0' 结尾）；**允许空字符串**（B-3），
 *                  空明文的密文仍可正常解回空串
 * @param key_hex   SM4 密钥，必须是 32 位 Hex（16 字节）；空、非 Hex、
 *                  长度不符均返回 CROSSMOOL_ERR_INVALID_PARAM（B-1）
 * @param aad       附加认证数据（UTF-8，以 '\0' 结尾），可为 NULL；
 *                  AAD 只进 Tag、不进密文，解密方必须提供完全相同的 AAD（B-8）
 * @param iv_hex    固定 IV，必须是 24 位 Hex（12 字节）；可为 NULL 或空串，
 *                  表示「由库生成随机 12 字节 IV」（B-2，默认行为）；
 *                  传入长度不是 24 位 Hex → CROSSMOOL_ERR_INVALID_PARAM
 * @param out_cipher 出参，接收小写 Hex 密文（B-10：无分隔、无前缀）；
 *                  失败时被置为 NULL
 * @return 成功返回 CROSSMOOL_SUCCESS；入参错误返回 CROSSMOOL_ERR_INVALID_PARAM；
 *         其它失败返回负数错误码
 * @note 释放用 crossmool_free()。
 * @note 业务代码**不要**传固定 iv_hex；该行参只在需要复现跨语言向量时使用。
 */
CROSSMOOL_API int   crossmool_seal_encrypt(const char *plain, const char *key_hex,
                                           const char *aad, const char *iv_hex,
                                           char **out_cipher);

/**
 * 解密（Seal #3 decrypt）
 *
 * 线格式与 encrypt 对称：`IV(12) ‖ CT ‖ Tag(16)`。输入**自动识别** Hex 与
 * Base64（B-4 之外的硬要求：调用方不需要声明编码）。
 *
 * @param sealed    密文，Hex 或 Base64 皆可（纯 Hex：偶数长度且全 [0-9a-fA-F]
 *                  时按 Hex 解，否则按 Base64 解）
 * @param key_hex   SM4 密钥，必须是 32 位 Hex（16 字节），否则
 *                  CROSSMOOL_ERR_INVALID_PARAM（B-1）
 * @param aad       附加认证数据，可为 NULL；必须与加密时完全一致，
 *                  不一致返回 CROSSMOOL_ERR_ENCRYPT_DECRYPT（B-8），
 *                  绝不会解出乱码
 * @param out_plain 出参，接收以 '\0' 结尾的 UTF-8 明文；失败时被置为 NULL
 * @return 成功返回 CROSSMOOL_SUCCESS；入参错误返回 CROSSMOOL_ERR_INVALID_PARAM；
 *         AAD 不匹配 / Tag 校验失败返回 CROSSMOOL_ERR_ENCRYPT_DECRYPT；
 *         解出的明文不是合法 UTF-8 返回 CROSSMOOL_ERR_FORMAT_CONVERSION（B-9，
 *         不静默替换字符）
 * @note 释放用 crossmool_free()。
 */
CROSSMOOL_API int   crossmool_seal_decrypt(const char *sealed, const char *key_hex,
                                           const char *aad, char **out_plain);

/**
 * SM3 杂凑（Seal #4 digest）
 *
 * `data` 按 UTF-8 取字节（B-4），空字符串合法（空串摘要 = SM3("")）。
 * 等价于 1.9.3 的 crossmool_sm3_digest_to_hex()。
 *
 * @param data 输入字符串（UTF-8，以 '\0' 结尾），可为空串；NULL 视为失败
 * @return 成功返回 64 位小写 Hex 字符串；失败（含内存不足）返回 NULL
 * @note 释放用 crossmool_free()。
 */
CROSSMOOL_API char *crossmool_seal_digest(const char *data);

/**
 * HMAC-SM3（Seal #5 hmac）
 *
 * `data` 按 UTF-8 取字节（B-4），`key_hex` 是 32 位 Hex（16 字节），
 * 与 keygen 的输出可直接互喂（B-5）。等价于 1.9.3 的 crossmool_sm3_hmac_hex()。
 *
 * @param data    输入字符串（UTF-8，以 '\0' 结尾），可为空串
 * @param key_hex HMAC 密钥，必须是 32 位 Hex；非 Hex 或长度≠32 返回 NULL
 * @return 成功返回 64 位小写 Hex 字符串；失败（入参非法 / 内存不足）返回 NULL
 * @note 释放用 crossmool_free()。
 * @note 底层 1.9.2 起的「随机密钥 ≥32 字节」规则只约束
 *       crossmool_sm3_generate_hmac_key()，不影响本入口接受 32 位 Hex 密钥。
 */
CROSSMOOL_API char *crossmool_seal_hmac(const char *data, const char *key_hex);

/**
 * SM2 签名（Seal #6 sign）
 *
 * `data` 按 UTF-8 取字节（B-4），空字符串合法。等价于 1.9.3 的
 * crossmool_sm2_sign_to_hex()：输出 DER 编码的 Hex 字符串（长度 140~144）。
 *
 * @param data             待签名数据（UTF-8，以 '\0' 结尾），可为空串
 * @param private_key_hex  SM2 私钥，接受 64 位 Hex 原始私钥（B-6）
 * @param out_signature_hex 出参，接收 DER 签名的 Hex 字符串；失败时被置为 NULL
 * @return 成功返回 CROSSMOOL_SUCCESS；入参错误返回 CROSSMOOL_ERR_INVALID_PARAM；
 *         私钥非法返回 CROSSMOOL_ERR_KEY_INVALID；其它失败返回负数错误码
 * @note 释放用 crossmool_free()。
 * @note SM2 签名是随机化的（k 每次不同），同一 (data, 私钥) 的两次输出不相等，
 *       验签只看 crossmool_seal_verify()。
 */
CROSSMOOL_API int   crossmool_seal_sign(const char *data, const char *private_key_hex,
                                        char **out_signature_hex);

/**
 * SM2 验签（Seal #7 verify）
 *
 * **语义与 1.9.3 的 crossmool_sm2_verify_ex() 一致，不重蹈 1/0 覆辙**：
 * 返回码只表示「函数是否执行成功」，**签名是否有效只看 *valid**。
 * 正确的判断是 `rc == CROSSMOOL_SUCCESS && *valid == 1`；
 * 只写 `rc == CROSSMOOL_SUCCESS` 会把无效签名当成通过（fail-open）。
 *
 * @param data           原文（UTF-8，以 '\0' 结尾），可为空串
 * @param signature_hex  DER 签名的 Hex 字符串
 * @param public_key_hex 公钥，接受 130 位 Hex（`04‖X‖Y`）（B-6）
 * @param valid          出参：1 = 签名有效，0 = 签名无效（B-7：签名无效是
 *                       `false` 而不是错误）。入参/内部错误时本函数不写它
 * @return 成功返回 CROSSMOOL_SUCCESS（结论见 *valid）；入参非法（非 Hex、
 *         长度不符、密钥非法）返回负数错误码且不写 *valid
 * @note 签名或公钥格式非法属于入参错误（返回负值），签名「格式合法但不匹配」
 *       属于无效（返回 CROSSMOOL_SUCCESS 且 *valid = 0）。
 */
CROSSMOOL_API int   crossmool_seal_verify(const char *data, const char *signature_hex,
                                          const char *public_key_hex, int *valid);

#ifdef __cplusplus
}
#endif

#endif /* CROSSMOOL_SEAL_H */
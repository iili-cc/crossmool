#ifndef SM4UTIL_H
#define SM4UTIL_H

#include "crossmool_config.h"
#include <initializer_list>
#include <string>
#include <vector>

class CROSSMOOL_API SM4Util {
public:
    static std::vector<unsigned char> generateKey();

    static std::string generateKeyAsHex();

    static std::string generateKeyAsBase64();

    static std::vector<unsigned char> parseHexKey(const std::string& hexKey);

    /**
     * SM4 GCM 加密，返回 Hex(IV[12] + 密文 + Tag[16]) 默认，toBase64=true 返回 Base64
     *
     * 实现方向（1.8.0 起统一）：随机 12 字节 IV → encryptGcmWithAad(key, input, iv,
     * 空 AAD, toBase64)。即所有「不传 AAD」入口都是「委托带 AAD 的版本 + 空 AAD」，
     * 真正的 GCM 逻辑只存在于 *WithAad 里。
     *
     * 1.9.2：本函数不接受调用方 IV，IV 恒为随机 12 字节；需要指定 IV 请用
     *        encryptGcmWithIv / encryptGcmWithAad。空 IV → 随机 12 字节；
     *        非 12 字节抛 std::invalid_argument（对接受 IV 的入口一致生效）。
     */
    static std::string encryptGcm(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, bool toBase64 = false);

    /**
     * 已删除（1.9.0）：拦下 encryptGcm(key, input, {}) 这类写法。
     *
     * 原因：第三参的合法形参是 bool toBase64，`{}` 会以标准转换绑定到 bool
     * （等价于 toBase64=false），既没有任何告警，也完全看不出调用方到底想传
     * 什么；`{}` 若被误当作「空数据 / 空 IV」会静默得到另一个结果。
     * 用 std::initializer_list<unsigned char> 接住花括号列表，让这类调用成为
     * 明确的编译错误，而不是靠读头文件猜。
     *
     * 正确写法：想用默认输出（Hex）就直接写 encryptGcm(key, input)；
     *           想要 Base64 就写 encryptGcm(key, input, true)；
     *           要传 AAD 请用 encryptGcmWithAad 的第四参（花括号或容器均可）；
     *           要空明文请写 std::vector<unsigned char>()。
     */
    static std::string encryptGcm(const std::vector<unsigned char>& key,
                                  const std::vector<unsigned char>& input,
                                  std::initializer_list<unsigned char> ambiguousBraces) = delete;

    /**
     * SM4 GCM 加密（使用调用方指定的 12 字节 IV）
     * 输出格式与 encryptGcm 相同：IV[12] + 密文 + Tag[16]
     *
     * 该接口用于跨语言互通测试等需要固定 IV 复现密文的场景；
     * 常规业务请使用 encryptGcm() 由库内部生成随机 IV。
     *
     * 1.8.0 规范参数序：(key, input, iv, toBase64) —— IV 在数据之后。
     *
     * 实现方向（1.8.0 起统一）：等价于 encryptGcmWithAad(key, input, iv, 空 AAD,
     * toBase64)；本函数不再自带 GCM 逻辑。
     *
     * 1.9.2：空 IV（空 vector 或长度 0）→ 库内部随机生成 12 字节 IV；其它非
     *        12 字节长度抛 std::invalid_argument。无论哪种情况，实际使用的 IV
     *        都随密文输出，线格式不变。
     */
    static std::string encryptGcmWithIv(const std::vector<unsigned char>& key,
                                        const std::vector<unsigned char>& input,
                                        const std::vector<unsigned char>& iv,
                                        bool toBase64 = false);

    /**
     * 已删除（1.9.0）：拦下 encryptGcmWithIv(key, input, iv, {}) 这类写法。
     *
     * 原因：第四参的合法形参是 bool toBase64，`{}` 会被静默绑定成
     * toBase64=false（MSVC 无任何告警），调用方却往往以为在传「空 AAD」或
     * 「空数据」，于是拿到看似正常、实际与预期不同的结果。
     * 删除函数把这种歧义调用变成编译错误。
     *
     * 正确写法：不传 AAD 就用 encryptGcmWithIv(key, input, iv) 或
     *           encryptGcmWithIv(key, input, iv, true)；
     *           要传 AAD（含空 AAD 的花括号写法）请用第四参的
     *           encryptGcmWithAad(key, input, iv, {}) 或 (…, std::vector<unsigned char>())。
     */
    static std::string encryptGcmWithIv(const std::vector<unsigned char>& key,
                                        const std::vector<unsigned char>& input,
                                        const std::vector<unsigned char>& iv,
                                        std::initializer_list<unsigned char> ambiguousBraces) = delete;

    /**
     * SM4 GCM 加密（指定 IV + 指定 AAD），输出 Hex(IV[12] ‖ 密文 ‖ Tag[16])，
     * toBase64=true 时输出 Base64。
     *
     * AAD（附加认证数据）参与 Tag 计算但不写入密文：解密方必须提供完全相同的
     * AAD 才能解开；AAD 不一致会直接抛异常，不会解出错误明文。
     * aad 为空时，输出与 encryptGcmWithIv(key, input, iv, toBase64) 逐字节相同，
     * 因此老密文、老调用方不受影响。AAD 属于调用双方约定，不进记录格式。
     *
     * 1.8.0 规范参数序：(key, input, iv, aad, toBase64)。
     *
     * ⚠ 重载解析风险与 1.9.0 的处理（必读）：
     *   本类同时提供 (key, input, iv, aad, toBase64=false) 与本文件下方
     *   (key, input, iv, toBase64=false) 两个重载。第四参若写字面量花括号 `{}`
     *   （如 encryptGcmWithAad(key, input, iv, {})），`{}` 既能构造
     *   std::vector<unsigned char>（空 AAD），又能初始化 bool（toBase64=false）。
     *   1.8.0 实测（MSVC /std:c++17 与 /std:c++20）：不报错，而是**静默选中 bool
     *   重载**（{} → bool 是标准转换，优先级高于构造 vector 的用户自定义转换），
     *   调用方以为在传“空 AAD”，实际写的是 toBase64 实参。
     *
     *   1.9.0 按「花括号落在哪个位置」分两种处理：
     *   (a) 落在 **aad 位置**（第四参）——**转发**。下方
     *       encryptGcmWithAad(key, input, iv, std::initializer_list<unsigned char>)
     *       会优先接住花括号，再构造 std::vector 转发给本重载。于是
     *       `{}` = 空 AAD、`{0x61,0x62}` = 2 字节 AAD，语义正确、零歧义，
     *       且 1.8.0 合法的非空花括号写法继续可用。
     *   (b) 落在 **bool toBase64 位置**（第三/第五参，即 encryptGcm(k,input,{}),
     *       encryptGcmWithIv(k,input,iv,{})、encryptGcmWithAad(k,input,iv,aad,{})）
     *       ——**删除**。那里没有“空 AAD/空数据”的合理语义，静默取 false 只会
     *       让调用方误判输出编码，故直接变成 C2280 编译错误。
     *   → 传 AAD 用第四参（花括号或容器都行）；选编码请显式写 true / false。
     *
     * 1.9.2：空 IV（空 vector 或长度 0）→ 库内部随机生成 12 字节 IV；其它非
     *        12 字节长度抛 std::invalid_argument。随机生成的 IV 与传入 IV 一样
     *        会写进输出前缀，线格式 Hex|Base64(IV(12) ‖ CT ‖ Tag(16)) 不变。
     */
    static std::string encryptGcmWithAad(const std::vector<unsigned char>& key,
                                         const std::vector<unsigned char>& input,
                                         const std::vector<unsigned char>& iv,
                                         const std::vector<unsigned char>& aad,
                                         bool toBase64 = false);

    /**
     * 已删除（1.9.0）：拦下「显式 AAD + 末尾花括号」的写法，
     * 例如 encryptGcmWithAad(key, input, iv, aad, {})。
     *
     * 第五参的合法形参是 bool toBase64，`{}` 会被静默绑定成 false。这里没有
     * 第五个 vector 形参，所以它不像四参版本那样「看起来像空 AAD」，但同样属于
     * 「花括号落到 bool 上、读代码看不出意图」的调用，一并删掉以保持规则一致。
     *
     * 正确写法：encryptGcmWithAad(key, input, iv, aad) 或 (…, aad, true)。
     */
    static std::string encryptGcmWithAad(const std::vector<unsigned char>& key,
                                         const std::vector<unsigned char>& input,
                                         const std::vector<unsigned char>& iv,
                                         const std::vector<unsigned char>& aad,
                                         std::initializer_list<unsigned char> ambiguousBraces) = delete;

    /**
     * SM4 GCM 加密（指定 IV，不传 AAD）——「少传一个 aad 参数」的同名重载。
     *
     * 实现即 encryptGcmWithAad(key, input, iv, std::vector<unsigned char>(), toBase64)：
     * 输出与 encryptGcmWithIv(key, input, iv, toBase64) 逐字节相同。
     *
     * 注意：`{}` 与 `{0x01, 0x02}` 请写在 aad 位置（第四参）。1.9.0 起那里由
     *       std::initializer_list 重载**转发**成 std::vector<unsigned char>：
     *       空花括号 = 空 AAD，非空花括号 = 那串字节 AAD，语义正确且无歧义。
     *       想选输出编码请在 aad 之后显式写 true/false，或直接用本重载。
     *
     * 1.9.2：空 IV（空 vector 或长度 0）→ 库内部随机生成 12 字节 IV；其它非
     *        12 字节长度抛 std::invalid_argument。IV 始终随密文输出。
     */
    static std::string encryptGcmWithAad(const std::vector<unsigned char>& key,
                                         const std::vector<unsigned char>& input,
                                         const std::vector<unsigned char>& iv,
                                         bool toBase64 = false);

    /**
     * 花括号 AAD 转发重载（1.9.0 新增，不是删除函数）。
     *
     * 背景：`{}` 既能构造 std::vector<unsigned char>（空 AAD），又能初始化
     * bool（toBase64=false）。MSVC 实测（/std:c++17 与 /std:c++20）旧版不报错，
     * 而是**静默选中 bool 重载**（{} → bool 是标准转换，优先级高于构造 vector
     * 的用户自定义转换），调用方以为在传「空 AAD」，实际写的是 toBase64 实参。
     *
     * 处理方式：用 std::initializer_list<unsigned char> 接住花括号，{} → bool
     * 的优先级规则保证花括号**优先**落到本重载，然后显式构造容器转发给 vector
     * 版本。于是：
     *   encryptGcmWithAad(key, input, iv, {})            // 空 AAD（正确语义）
     *   encryptGcmWithAad(key, input, iv, {0x61, 0x62})  // 2 字节 AAD
     * 两者都不再静默绑到 bool，也不需要用户改写成 std::vector<unsigned char>()；
     * 非空花括号写法在 1.8.0 就合法，这里保持它继续可用（易用性优先）。
     * 需要 Base64 输出时在 aad 之后显式加 true（本重载的 toBase64 默认 false，
     * 与 vector 版本默认值一致）：
     *   encryptGcmWithAad(key, input, iv, {0x61}, true)
     */
    static std::string encryptGcmWithAad(const std::vector<unsigned char>& key,
                                         const std::vector<unsigned char>& input,
                                         const std::vector<unsigned char>& iv,
                                         std::initializer_list<unsigned char> aad,
                                         bool toBase64 = false) {
        return encryptGcmWithAad(key, input, iv, std::vector<unsigned char>(aad), toBase64);
    }

    /**
     * SM4 GCM 解密（带 AAD），输入自动检测 Hex 或 Base64 格式。
     * @param aad 必须与加密端完全一致（含长度）；传空即“无 AAD”
     * @throws std::runtime_error AAD/Tag 校验失败
     */
    static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key,
                                                        const std::string& ciphertextEncoded,
                                                        const std::vector<unsigned char>& aad);

    /**
     * SM4 GCM 解密（不传 AAD）——同名重载，等价于传空 AAD，
     * 与 decryptGcm(key, ciphertextEncoded) 完全等价。
     * @throws std::runtime_error Tag 校验失败
     */
    static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key,
                                                        const std::string& ciphertextEncoded);

    /**
     * SM4 GCM 加密（字符串输入，UTF-8 编码，带 AAD，随机 IV）
     * @param aad 附加认证数据（UTF-8 字节直传，不做编码转换）
     *
     * 1.9.2：字符串入口不接受 IV，IV 恒为库内部生成的随机 12 字节；接受 IV 的
     *        字节入口规则为「空 IV → 随机 12 字节；非 12 字节抛 std::invalid_argument」。
     *        IV 始终随密文输出，线格式不变。
     */
    static std::string encryptGcmStringWithAad(const std::vector<unsigned char>& key,
                                               const std::string& plainText,
                                               const std::vector<unsigned char>& aad);

    /**
     * SM4 GCM 加密（字符串输入，UTF-8 编码，不传 AAD，随机 IV）——同名重载，
     * 等价于传空 AAD（输出形态与 encryptGcmString(key, plainText) 一致：Hex）。
     */
    static std::string encryptGcmStringWithAad(const std::vector<unsigned char>& key,
                                               const std::string& plainText);

    /**
     * SM4 GCM 解密（返回 UTF-8 字符串，带 AAD）
     */
    static std::string decryptGcmToStringWithAad(const std::vector<unsigned char>& key,
                                                 const std::string& ciphertextEncoded,
                                                 const std::vector<unsigned char>& aad);

    /**
     * SM4 GCM 解密（返回 UTF-8 字符串，不传 AAD）——同名重载，等价于传空 AAD，
     * 与 decryptGcmToString(key, ciphertextEncoded) 完全等价。
     */
    static std::string decryptGcmToStringWithAad(const std::vector<unsigned char>& key,
                                                 const std::string& ciphertextEncoded);

    /**
     * SM4 GCM 解密，输入自动检测 Hex 或 Base64 格式
     *
     * 实现方向（1.8.0 起统一）：等价于 decryptGcmWithAad(key,
     * ciphertextEncoded, 空 AAD)。
     */
    static std::vector<unsigned char> decryptGcm(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded);

    /**
     * SM4 GCM 加密（字符串输入，UTF-8 编码），
     * 返回 Hex(IV[12] ‖ 密文 ‖ Tag[16])——与 encryptGcm() 的默认输出一致，
     * 不是 Base64。需要 Base64 请直接调用 encryptGcm(key, input, true)。
     *
     * 实现方向（1.8.0 起统一）：等价于 encryptGcmStringWithAad(key, plainText,
     * 空 AAD)。
     */
    static std::string encryptGcmString(const std::vector<unsigned char>& key, const std::string& plainText);

    /**
     * SM4 GCM 解密（返回 UTF-8 字符串）。
     * @param ciphertextEncoded 密文，Hex 或 Base64 均可：库会按输入形态自动识别
     *        （参数名不是 ciphertextBase64，也不只接受 Base64）
     *
     * 实现方向（1.8.0 起统一）：等价于 decryptGcmToStringWithAad(key,
     * ciphertextEncoded, 空 AAD)。
     */
    static std::string decryptGcmToString(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded);

    /* ==================================================================
     * SM4-CBC / SM4-ECB（1.6.0，DEPRECATED / 仅兼容）
     *
     * 这两个模式**只为互通既有老系统报文**而存在：它们没有任何完整性保护
     * （无 MAC、无认证标签）。CBC 还额外暴露填充预言（padding oracle）与块
     * 重排攻击面；ECB 更会直接泄漏明文结构（相同明文块 → 相同密文块）。
     * **所有新建项目禁止使用；新项目唯一推荐 SM4-GCM（encryptGcm /
     * decryptGcm）。**
     *
     * 线格式（与 userdoc/sm4-cbc-ecb-spec.md 及另外 7 个语言逐字节一致）：
     *   key     16 字节，字符串形态为 32 个十六进制字符（Hex）
     *   padding PKCS#7，块长 16：明文长度已对齐时也追加整块 0x10*16，
     *           空明文合法，产生恰好一个填充块
     *   CBC     输出 Hex(IV[16] ‖ 密文)，默认随机 IV；解密取前 32 个
     *           hex 字符作为 IV
     *   ECB     输出 Hex(密文)，无 IV，同一 key+明文 → 同一密文
     * 解密必须校验填充（按块全量比较、不提前返回），非法填充一律抛异常，
     * 不返回未去填充的数据；非法长度/非法 IV 同样报错，不做猜测。
     * ================================================================== */

    /**
     * SM4-CBC 加密（随机 IV），返回 Hex(IV[16] ‖ 密文)
     * @deprecated 无完整性保护，仅兼容老系统；新项目必须用 SM4-GCM
     *
     * 1.8.0 规范参数序：(keyHex, plaintext)。
     */
    [[deprecated("SM4-CBC has no integrity protection and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::string encryptCbcHex(const std::string& keyHex, const std::string& plaintext);

    /**
     * SM4-CBC 加密（调用方指定 16 字节 IV），返回 Hex(IV[16] ‖ 密文)
     * @note 固定 IV 只用于跨语言向量复现与互通测试；常规业务应由库生成随机 IV
     *
     * 1.8.0 规范参数序：(keyHex, plaintext, ivHex)。
     */
    [[deprecated("SM4-CBC has no integrity protection and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::string encryptCbcHex(const std::string& keyHex, const std::string& plaintext, const std::string& ivHex);

    /**
     * SM4-CBC 加密（字节输入，调用方指定 16 字节 IV），返回 Hex(IV[16] ‖ 密文)
     *
     * 1.8.0 规范参数序：(keyHex, plaintext, ivHex)。
     */
    [[deprecated("SM4-CBC has no integrity protection and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::string encryptCbcHex(const std::string& keyHex, const std::vector<unsigned char>& plaintext, const std::string& ivHex);

    /**
     * SM4-CBC 解密，输入 Hex(IV[16] ‖ 密文)，按 PKCS#7 去填充后返回 UTF-8 字符串
     *
     * 1.8.0 规范参数序：(keyHex, cipherHex)。
     */
    [[deprecated("SM4-CBC has no integrity protection and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::string decryptCbcHex(const std::string& keyHex, const std::string& cipherHex);

    /**
     * SM4-CBC 解密，输入 Hex(IV[16] ‖ 密文)，按 PKCS#7 去填充后返回原始字节
     *
     * 1.8.0 规范参数序：(keyHex, cipherHex)。
     */
    [[deprecated("SM4-CBC has no integrity protection and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::vector<unsigned char> decryptCbcBytes(const std::string& keyHex, const std::string& cipherHex);

    /**
     * 生成 CBC 专用的 16 字节随机 IV，返回 32 个十六进制字符（CSPRNG）
     *
     * 故意**不**标记 deprecated：生成随机 IV 本身是中性的，且 Go/Rust/JS/Python/C#/C
     * 的同类助手同样不带弃用标记。它与 GCM 的 12 字节 IV 不通用。
     */
    static std::string generateCbcIvHex();

    /**
     * SM4-ECB 加密（字符串输入），返回 Hex(密文)，无 IV
     *
     * 1.8.0 规范参数序：(keyHex, plaintext)。
     */
    [[deprecated("SM4-ECB leaks plaintext structure (identical plaintext blocks produce identical ciphertext blocks) and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::string encryptEcbHex(const std::string& keyHex, const std::string& plaintext);

    /**
     * SM4-ECB 加密（字节输入），返回 Hex(密文)，无 IV
     *
     * 1.8.0 规范参数序：(keyHex, plaintext)。
     */
    [[deprecated("SM4-ECB leaks plaintext structure (identical plaintext blocks produce identical ciphertext blocks) and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::string encryptEcbHex(const std::string& keyHex, const std::vector<unsigned char>& plaintext);

    /**
     * SM4-ECB 解密，输入 Hex(密文)，按 PKCS#7 去填充后返回 UTF-8 字符串
     *
     * 1.8.0 规范参数序：(keyHex, cipherHex)。
     */
    [[deprecated("SM4-ECB leaks plaintext structure (identical plaintext blocks produce identical ciphertext blocks) and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::string decryptEcbHex(const std::string& keyHex, const std::string& cipherHex);

    /**
     * SM4-ECB 解密，输入 Hex(密文)，按 PKCS#7 去填充后返回原始字节
     *
     * 1.8.0 规范参数序：(keyHex, cipherHex)。
     */
    [[deprecated("SM4-ECB leaks plaintext structure (identical plaintext blocks produce identical ciphertext blocks) and is legacy interop only; new projects must use SM4-GCM (encryptGcm/decryptGcm)")]]
    static std::vector<unsigned char> decryptEcbBytes(const std::string& keyHex, const std::string& cipherHex);
};

// 1.5.1: `crossmool::SM4Util` alias; see the note in SM2Util.h.
namespace crossmool {
using ::SM4Util;
}

#endif // SM4UTIL_H

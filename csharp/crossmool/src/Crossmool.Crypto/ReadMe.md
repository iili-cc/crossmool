下游使用方式：
<!-- .csproj 中引用 -->
<PackageReference Include="Crossmool.Crypto" Version="1.5.0" />
或发布到 NuGet.org / 私有 feed 后：
dotnet add package Crossmool.Crypto

## 安全边界（1.5.0）

本节显式声明本库**不能**提供的安全保证，属于使用契约的一部分。库的定位是"算法正确 + 格式互通"，不是"密钥驻留合规"的密码机。

- **托管堆上的密钥无法保证擦除。** 私钥、SM4 密钥、HMAC 密钥都以 `byte[]` 形式存在于 .NET 托管堆中；即使显式清零，GC 也可能在此前完成过一次堆压缩/复制，或在清除后仍有历史副本残留在未回收的代际空间、LOH、`Pinned` 缓冲区、JIT 栈帧以及进程转储/核心转储中。`SecureString`、`ArrayPool` 归还、`CryptographicOperations.ZeroMemory` 只能缩小窗口，**不能证明**密钥已从进程内存中消失。
- **`string` 不可变，明文与密钥可能长期驻留。** 所有接收/返回 `string` 的重载（`encrypt(string, ...)`、`decrypt(...)`、`sign(string, ...)`、`EncryptGcmString`、各 `*ToHex`/`*ToBase64` 等）都会让明文、私钥或导出密钥以不可变字符串形式停留在托管堆上，其生命周期由 GC 决定，调用方**无法主动清零**；字符串还会被 intern 池、调试器快照、序列化缓冲与日志管线二次复制。
- **建议的用法.** 对密钥与敏感明文优先使用 `byte[]` / `Span<byte>` 重载，并在使用后立刻 `CryptographicOperations.ZeroMemory(buffer)` 或 `Array.Clear` 清零；不要把私钥/明文放进 `string`、异常消息、日志或序列化对象；解密结果尽量以 `byte[]` 处理，避免 `decryptToString` 这类入口处理高敏感数据。进程侧仍应依赖操作系统级保护（最小权限、禁用转储、内存加密、硬件密钥库/KMS/HSM）。
- **适用性结论.** 本库**不适用于**要求"密钥最小驻留 / 密钥不可恢复擦除"的强合规场景（例如需要 FIPS 140-3 或国内商用密码检测中关于密钥生命周期的明确条款）。此类场景请把密钥保存在 HSM、TEE、智能卡或操作系统密钥库中，本库只承担报文加解密与签名验签的算法与格式职责。

1.5.0 同时收紧了三条行为契约：

- **空明文一律拒绝**：`encrypt` / `encryptSign` 遇到空明文抛 `ArgumentException("plaintext must not be empty", paramName)`；签名空消息仍然允许（签名不涉及明文封装）。
- **格式判别显式化**：新增 `TextFormat { Auto, Hex, Base64 }`；`verifyDecrypt` / `decrypt` / SM4 `DecryptGcm` 均提供显式格式重载，显式指定时不做启发式，编码不符抛 `FormatException`（或认证失败抛 `SM2AuthenticationException`），不会静默返回错误明文。原有重载保持签名不变、内部走 `Auto`，`Auto` 的判定规则见 `TextFormat` 的 XML 文档。
- **密钥解析异常收窄**：非法公钥/私钥按真实异常类型收窄并抛出带上下文的 `InvalidSM2PublicKeyException` / `InvalidSM2PrivateKeyException`（均继承 `ArgumentException`），不再用宽 `catch (Exception)` 把 `OutOfMemoryException` 等致命异常一并吞掉。
# crossmool

![crossmool](crossmool-logo.png)

#### 介绍
crossmool是一个SM2/SM3/SM4的工具集，命名取自 cross sm tool，即cross [s]m [t]ool，它的作用有2个：
1.方便用户（即应用软件开发人员）直接使用，省去了用户基于基础函数库自己进行封装的时间；
2.支持跨编程语言互通，即用A语言加密的，可以使用B语言进行解密，这在实际生产活动中是一个非常劳累的活动，需要耗费大量精力和时间（因为，各种加密算法有各种模式mode、编码方式encode、默认传参、格式等，只要有一点配置不一致，就无法互通）。
总之就是：拿来主义，用户拿来就傻瓜式使用，不用自己去做各种封装和选择。
The crossmool is the short name of cross-[platform]-sm-tool-[kit]. It wanna provide the common tools for cross-languages-sm-encryption.
The first plan is to support Java, Python, JavaScript, Golang, Rust, C++, C, C#.

####Milestone
20260622 finish the Java, Python, Rust, Golang compile.
20260623 finish the C compile and build.
20260701 finished the build & test for the 8 languages.

#### 安装教程

1.  C & CPP(C++) just support the MSVC right now. (Stay tuned for GCC & Clang.)
2.  CSharp(C#) support the .net8 or upper.
3.  Java supports JDK21.
4.  Golang supports 1.24.0.
5.  Python requires 3.8.0 or upper.
6.  JavaScript requires nodejs-22 or upper.
7.  Rust supports 1.95.0 or upper.

#### 使用说明
> **新手先看 [userdoc/1.10.0-quickstart.md](userdoc/1.10.0-quickstart.md)**：8 种语言只有 7 个入口（keygen/encrypt/decrypt/digest/hmac/sign/verify），加密解密各 1 行，不用选模式、不用管 Hex/Base64、不用管跨语言。

Please read the /userdoc/public_function_split_by_functions.md

非对称算法SM2：
1.统一采用X.509公钥(PublicKey)数据结构，PKCS#8私钥(PrivateKey)数据结构;
2.编码规则（序列化方法）为DER；
3.密文拼接顺序（默认）只支持C1C3C2，具体格式C1(65字节: 04 + X坐标32字节 + Y坐标32字节) + C3(32字节: SM3哈希) + C2(与明文等长)；
4.原文本内容（默认）只支持UTF8；
5.SM2的USER_ID默认值为1234567812345678；
5.输出密文支持HEX和Base64，默认HEX，建议使用HEX，除非【期望获得的密文的长度较短】即网速或存储敏感性程序，如果密文需要在URL后缀中传播建议HEX。

杂凑算法SM3：
HMAC-SM3输出原始32字节

对称算法SM4:
1.工作模式默认且唯一推荐 GCM(Galois/Counter Mode)，新项目只允许用 GCM；
2.GCM-IV为12字节，输出 Hex(IV‖密文‖Tag)；
3.额外提供 SM4-CBC / SM4-ECB 两种**已弃用（⚠️ DEPRECATED）**的兼容模式：它们存在的唯一理由是
  对接十年前把 `SM4/CBC/PKCS5Padding`、`SM4/ECB/PKCS5Padding` 模式固化进报文、且控制权不在你这边的
  老系统。两种模式都没有完整性保护，ECB 还会泄漏明文结构，CBC 存在填充预言风险，**禁止在新项目中使用**。
  线格式固定（8 种语言完全一致）：CBC 输出 `Hex(IV[16]‖密文)`、ECB 输出 `Hex(密文)`，填充固定 PKCS#7，
  **只认 Hex，没有 Base64 开关**（Base64 只在 SM4-GCM 上提供）；跨语言加解密不需要再协商任何编码参数。
  线格式契约、填充规则、8 语言函数名与固定测试向量见 `userdoc/sm4-cbc-ecb-spec.md` 与
  `testcase/sm4-modes/vectors.json`。

#### 参与贡献
just accepts issues & suggestions. (It means does not accept CODE right now, because It will change the LICENSE in the future.)


#### License
LGPL-v3 
（在初期阶段，为了减少碎片化的可能性，这个软件使用了LGPL-v3协议。我们的目标是将来切换为Apache协议）
(To reduce the probability of fragmentation issues, this software will use the LGPL-v3 license in its early stages. And the goal is to switch to the Apache License in the future.)

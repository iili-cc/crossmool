# Crossmool.Crypto NuGet 发布指引（用户执行版）

> 状态：**发布准备 100% 就绪**。`.nupkg` 已生成并通过元数据/内容验证。
> 目标站：NuGet（nuget.org）——C#/.NET 官方包管理网站。
> 日期：2026-10-03。**NuGet 登录用 Microsoft 账号即可，不依赖被封的 GitHub**。

## 已由 AI 完成（无需重复）

| 项 | 状态 |
|---|---|
| license 修复 | ✅ 原 `PackageLicenseExpression=MIT` 是**法律错误**（项目实为 LGPL-3.0）→ 改 `LGPL-3.0-only` |
| 元数据补齐 | ✅ RepositoryUrl（gitee+commit 指纹）、PackageReadMeFile、PackageIcon |
| 打包 | ✅ `csharp/crossmool/src/Crossmool.Crypto/bin/Release/Crossmool.Crypto.1.3.1.nupkg` |
| 包内容验证 | ✅ 7 文件：nuspec（license LGPL-3.0-only / readme / icon / repository）/ ReadMe.md / crossmool-logo.png / lib/net8.0/Crossmool.Crypto.dll；依赖 BouncyCastle.Cryptography 2.6.2 |
| 名称占用 | ✅ NuGet 上 `Crossmool.Crypto` 未被占用（registration API 实查 BlobNotFound） |
| git 提交 | ✅ commit `d7df95e` |

## 您需要执行的步骤（约 5 分钟）

### 1. 注册/登录 nuget.org

- 浏览器打开 https://www.nuget.org → 右上角 **Sign in**
- 选 **Microsoft account**（个人微软账号即可；`iilicc@outlook.com` 直接用；没有就现场注册 outlook 邮箱）
- ⚠️ 也支持 GitHub 登录，但您的 `iili-cc` 被封，**别用它**，避免连带限制
- 首次登录会要求设置 username（建议 `iilic` 或 `crossmool`）

### 2. 生成 API Key

1. 打开 https://www.nuget.org/account/APIKeys （或头像 → API Keys）
2. **Create**：
   - Key Name：`crossmool-push`
   - Expires：默认 90 天 / 1 年均可
   - Scopes：勾 **Push**
   - Glob Pattern：填 `Crossmool.Crypto`（限定此 Key 只能推这个 id，安全）
3. 创建后**立即复制** Key（只显示一次）

### 3. 发布（在您自己的桌面终端）

```bash
cd /g/workspaces/git/corssmool/crossmool/csharp/crossmool/src/Crossmool.Crypto/bin/Release
dotnet nuget push Crossmool.Crypto.1.3.1.nupkg --api-key <粘贴Key> --source https://api.nuget.org/v3/index.json
```

- **预期**：`Your package was pushed.` + 几分钟后索引生效
- 常见报错：
  - `403`：Key 过期或 Glob Pattern 不匹配（Pattern 必须是 `Crossmool.Crypto`）
  - `409 conflict`：版本已存在——**NuGet 版本不可覆盖**，需 bump 1.3.2 重新 pack
  - 命令找不到：确认 .NET SDK 8.0 在 PATH（`dotnet --version`）

### 4. 验证发布

- https://www.nuget.org/packages/Crossmool.Crypto/1.3.1 —— 页面显示 readme 渲染、logo、license LGPL-3.0-only、依赖 BouncyCastle
- 任何 .NET 项目即可使用：
  ```bash
  dotnet add package Crossmool.Crypto
  ```

## 后续发布流程（1.3.2+）

1. 改 csproj `<Version>`（与其他语言版本号同步）
2. `dotnet pack src/Crossmool.Crypto -c Release`
3. 同一条 push 命令（API Key 长期内有效）

## 已知事项

- AI 会话内 `dotnet nuget push`（网络上传）预期会被执行层拦截（与 git push / cargo publish 同源），故发布动作移交终端执行。
- NuGet 页面语言：PackageTags 里的「国密」中文标签 NuGet 原生支持，无编码问题。
- NuGet 注册/登录与 GitHub 解封进度**互不影响**，今天就能发。

# crossmool Rust crate 发布 crates.io 指引（用户执行版）

> 状态：**发布准备 100% 就绪**。cargo test 全绿、cargo package 已生成并通过独立编译验证。
> 日期：2026-10-03。前置注意：crates.io 只支持 GitHub OAuth 登录。

## 已由 AI 完成（无需重复）

| 项 | 状态 |
|---|---|
| Cargo.toml 修复 | ✅ license 改 SPDX 合法值 `LGPL-3.0-only`（原 `LGPLv3` 会被 crates.io 拒收）；删除零使用依赖 `ckb-crypto`；补 keywords/categories/readme/authors |
| 测试 | ✅ `cargo test` 全绿（lib 14 断言 + integration 2 断言，0 failed） |
| 打包 | ✅ `crossmool-1.3.1.crate`（16 文件 / 69.2KiB）已生成于 `rust/crossmool/target/package/`，**Verifying 独立编译通过** |
| 名称占用 | ✅ crates.io 上 `crossmool` 未被占用（API 实查） |
| git 提交 | ✅ 元数据变更已提交主仓（commit `c95c70f`，随其余待办一起推 Gitee） |

## 您需要执行的步骤（约 5 分钟）

### 1. 登录 crates.io

浏览器打开 https://crates.io → 右上角 **Log in with GitHub**。

- 若 `iili-cc` 被封无法 OAuth 登录 → 注册一个新 GitHub 账号再登录（crates.io 不限制账号年龄；新账号在 GitHub 侧别狂调 API，正常网页登录不受影响）。
- 登录成功标志：右上角显示您的头像，进入 https://crates.io/me 。

### 2. 生成 API Token

1. 打开 https://crates.io/settings/tokens
2. 点 **New Token**，名字随意（如 `crossmool-publish`），**Scope 勾选 create-new**（发布新 crate 必需）。
3. 复制生成的 token（只显示一次）。

### 3. 登录 + 发布（在您自己的桌面终端）

```bash
cargo login --registry crates-io <粘贴token>

cd /g/workspaces/git/corssmool/crossmool/rust/crossmool
cargo publish --registry crates-io
```

⚠️ **`--registry crates-io` 不能省**：本机 `~/.cargo/config.toml` 配了清华 tuna 镜像（source replacement），省略时 cargo 会报 `crates-io is replaced with ... tuna` 拒绝发布。

- **预期**：先 Updating index → Packaging → Verifying（独立编译 ~15s）→ Uploading → 输出 crate URL。
- 若报 `already uploaded`：说明 1.3.1 已被发布过（crates.io 版本不可覆盖），需 bump 1.3.2 再发。
- 若报验证码/邮箱验证：按 crates.io 提示完成（新账号可能要求 GitHub 账号已验证邮箱）。

### 4. 验证发布

- https://crates.io/crates/crossmool —— 页面显示 1.3.1、readme 渲染、license LGPL-3.0-only
- https://docs.rs/crossmool/1.3.1 —— docs.rs 自动构建 API 文档（发布后几分钟）
- 任何项目即可使用：
  ```bash
  cargo add crossmool
  ```

## 后续发布流程（1.3.2+）

1. 改 `rust/crossmool/Cargo.toml` 的 `version`（并同步主仓其他语言版本号）
2. 测试 → 提交 → 打 tag → `cargo publish --registry crates-io`

## 已知事项

- 本会话 AI 侧 cargo 联网发布被执行层拦截（SIGTERM，与 git push 同源），故发布动作移交终端执行。
- crates.io **版本不可覆盖、不可删除**：发布前确认版本号无误。
- GitHub 解封进度与 vcpkg 官方收录互不影响，crates.io 用任意可用 GitHub 账号登录即可。

# AimesSoft Multi-App Plugin Mirror

多软件通用的插件商店加速镜像基础设施，包含：

- **`server/` (`aimes-plugin-mirror`)**：纯 Rust 静态 musl 多租户镜像服务端，支持日本上游节点（Git 同步 + Ed25519 签名）与国内下游节点（验签 manifest + 共享 CAS 断点并发同步 + 上游故障兜底直连 Git）。
- **`client/` (`aimes-plugin-mirror-client`)**：零 UI 依赖的公共客户端 Rust crate（纯核心 100% 兼容 `wasm32`，可选 `ureq` 同步 / `reqwest` 异步适配器），提供多节点分级兜底、按应用隔离的粘性健康节点、Ed25519 验签与全文件 SHA-256 完整性校验。
- **`deploy/`**：日本上游（`repos-jp.toml`）、国内下游（`repos-cn.toml`）、systemd 与 Nginx 配置模板。

## 托管应用与路由规划

| App ID | 插件仓库 | 过滤模式 | 日本 HTTPS 入口 | 国内免备案 HTTP 入口 |
| :--- | :--- | :--- | :--- | :--- |
| `misarin2`（`default_app`） | `AimesSoft/misarin2_plugin` | `package_only` | `https://plugins.aimes-soft.com/misarin2/`（兼容 `/`） | `http://43.142.85.190/plugins/misarin2/`（兼容 `/misarin-plugins/`） |
| `erika` | `AimesSoft/erika_plugins` | `full_plugins` | `https://plugins.aimes-soft.com/erika/` | `http://43.142.85.190/plugins/erika/` |
| `enji` | `MCDFsteve/enji-plugins` | `package_only` | `https://plugins.aimes-soft.com/enji/` | `http://43.142.85.190/plugins/enji/` |

### 核心端点

- `GET /v1/apps`：返回所有托管应用的同步状态汇总。
- `POST /v1/webhook/github`：统一 GitHub Webhook（按 `repository.full_name` / URL 自动匹配唤醒对应 app）。
- `GET /{app}/v1/status`：单个应用节点状态。
- `GET /{app}/v1/bootstrap.json`：签名后的索引 + 内联图标 + 全量可分发文件 `files` SHA-256 清单（支持 `ETag` / `If-None-Match` 304）。
- `GET /{app}/v1/manifest.json`：签名后的全量文件清单，供下游节点同步校验。
- `GET /{app}/plugins.json`：签名后的原始 `plugins.json`。
- `GET /{app}/{*path}`：静态资产流式分发（支持 `?rev=` 不可变缓存）。

## 安全模型（免备案明文 HTTP 防篡改）

1. 服务端使用统一 Ed25519 私钥对 `bootstrap.json`、`manifest.json`、`plugins.json` 签名，并双发 `X-Plugin-Signature` 与兼容头 `X-MisaRin-Signature`。
2. `bootstrap.json` 内附所有可分发文件的 `files: { path -> { size, sha256 } }`。
3. 客户端通过内置公钥验签 `bootstrap.json` 后，下载任意包或散装文件（`.msr` / `.epk` / `.enj` / `main.js` / `shaders/*` / `icon.*`）都会强校验对应的 SHA-256，仅在具备可信 SHA-256 时放行明文 HTTP 节点，否则强制只走 HTTPS。

## 新增一个软件

1. 在日本与国内机的 `/etc/aimes-plugin-mirror/repos.toml` 中追加一段 `[[apps]]` 配置并重启 `aimes-plugin-mirror` 服务。
2. 客户端引入 `aimes-plugin-mirror-client`，使用 `AppMirrorSpec::new("your-app", "Owner", "repo", "main")` 即可开箱接入全套加速与验签。

## 构建与部署

```bash
# 运行全部测试
cargo test --workspace
cargo test -p aimes-plugin-mirror-client --features ureq
cargo check -p aimes-plugin-mirror-client --target wasm32-unknown-unknown

# 交叉编译 Linux x86_64 静态 musl 二进制（严禁在国内低内存机上直接编译）
cargo zigbuild --release --target x86_64-unknown-linux-musl -p aimes-plugin-mirror
```

[English](README.md) | 简体中文

# LanDrive 索引器插件仓库（`Exlany/LanDrive-Plugin-Indexers`）

本仓库为 **LanDrive** 提供多站统一搜索与自动追剧订阅索引器插件（遵循 Plugin Manifest v1），按需选用以下两类插件即可：

1. **通用站点规则包 — PT 站点声明式配置包（`org.exlany.pt-sites-pack`）**
   纯规则配置，通过开源 HTTPS 站点定义覆盖 500+ 个全球及中文常规站点，并附带在 LanDrive 客户端中解锁的加密扩展规则包。**不含任何可执行代码**，推荐大多数常规站点用户优先安装。
2. **专用接口适配器 — PT 专用 API 站点适配器**（面向 15 个采用专用接口或特殊页面结构的站点，轻量原生插件、无需安装 Python 等外部运行环境，分为两包按需安装）：
   - **核心包（`org.exlany.pt-api-adapters`，8 个站点）**：
     - M-Team v2：`mteam`
     - TNode：`zhuque`
     - NexusPHP JSON 与定制接口：`hddolby`、`rousipro`、`piggo`、`sunnypt`、`yemapt`、`hxpt`（FluxTorrent）
   - **扩展包（`org.exlany.pt-api-adapters-ext`，7 个站点）**：
     - 专用页面与分组解析：`hdarea`、`colapt`、`haidan`、`hdwing`
     - 会话、API 密钥与定制接口：`torrentleech`、`milkie`、`stageabove`

> [!IMPORTANT]
> **隐私与安全**：本仓库不包含任何个人账号、Cookie、API 密钥、Passkey 或 Token。个人凭据仅保存在你本机的 **LanDrive 加密凭据库**中，仅在查询对应站点时由 LanDrive 客户端按需提供，并仅通过 HTTPS 发送到白名单内的公开站点域名，绝不上传。

## 快速上手

> 私有 PT 站需自备有效账号。本仓库不提供账号或邀请码，仅通过 HTTPS 访问白名单内的公开站点并内置单站限频保护，下载需配合 LanDrive 已连接的下载工具。

1. **添加仓库并安装**：在 LanDrive 的 **插件管理 / 插件源设置** 中添加以下仓库地址，按需安装并启用 **「PT 站点声明式配置包」** 和/或所需的 **「PT 专用 API 站点适配器」** 插件包：
   ```text
   https://github.com/Exlany/LanDrive-Plugin-Indexers
   ```
2. **勾选常用站点**：进入插件设置，只勾选你自己有账号且常用的站点，按需调整单站请求间隔和「优先选择免费种子」。
3. **本机录入凭据**：在 LanDrive 对应站点的加密弹窗中粘贴你的浏览器 `Cookie`、`API 密钥`、`Token` 或 `Passkey`。凭据由 LanDrive 加密保存在本机，并在每次请求结束后从内存清除。

> [!WARNING]
> 提交 Issue 或截图反馈时，切勿粘贴 Cookie、API 密钥、Passkey 或含密钥的私人 RSS 链接。

## 规则来源与每周同步

- **通用站点规则包**：由开源 HTTPS 站点定义与公开单站微调（[`overrides/site-overrides.yml`](overrides/site-overrides.yml)）合并生成，扩展私有规则以加密包形式随插件提供并在 LanDrive 客户端中解锁；所有规则均通过[离线规则审计](docs/developer.md#rule-audit)校验域名与语法安全性。
- **专用接口适配器**：独立打包的原生插件，内置 HTTPS 传输、严格的单站域名白名单与自动限频退避，无需额外安装 Python 或其他运行环境。
- **每周自动同步**：每周一由 [`.github/workflows/weekly-sync.yml`](.github/workflows/weekly-sync.yml) 自动拉取上游公开规则定义并应用 `overrides/site-overrides.yml`（零重复站点 ID），通过安全与红线校验后自动提交更新 PR。
- **无损更新**：在 LanDrive 中点击**检查更新**即可获取最新规则或适配器，不会清除本机已保存的凭据和已勾选的站点偏好。

## 预构建安装包

[发布工作流](.github/workflows/package-native-plugin.yml) 会为两款专用接口适配器自动构建 Linux（x86-64 / ARM64）、macOS（ARM64）与 Windows（x64）预编译插件包。安装包内容与 SHA-256 校验方法请参阅[校验说明](docs/developer.md#native-release)。

## 常见问答

- **两类插件应该如何选用？**
  使用常规站点时，优先安装 **「PT 站点声明式配置包」**（覆盖 500+ 站点、纯规则无可执行代码）。如果你使用上述 15 个专用接口站点，再按对应站点所在分组加装 **「PT 专用 API 站点适配器」** 的**核心包**和/或**扩展包**。
- **为什么勾选太多站反而变慢或搜不到？**
  建议只启用有账号的常用站点。若已配凭据的站点搜不到，请依次排查：Cookie / Token 是否过期、站点是否触发验证或限频（可先用浏览器访问并调大请求间隔）、站点是否更换域名（在 LanDrive 中检查插件更新）。
- **站点失效或更换域名怎么办？**
  欢迎提交 Issue，写明**站点名称**与**新的公开域名**即可（切勿附带任何个人凭据）。

## 权益保护与删除声明

如果您认为本仓库中的任何内容侵犯了您的合法权益，请通过 Issue 或联系维护者告知，我们核实后将第一时间配合删除。

If you believe any content in this repository infringes your rights, please open an issue or contact the maintainers for prompt removal.

---

<details>
<summary>开发者与维护者文档</summary>

仓库结构、原生插件架构与构建方式、加密私有规则包工具链、上游同步、规则转换、静态红线检查与测试命令请参阅 [开发者文档](docs/developer.md)。

</details>

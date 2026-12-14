# Security Policy

## 报告漏洞

请**不要**在公开 Issue 里放真实凭证或可复现的敏感信息。优先使用 GitHub Security Advisories（"Report a vulnerability"），或私下联系维护者。

报告时请包含：

- 影响版本（`package.json` 的 version / commit）
- 运行环境（DSH 版本、profile、Desktop 或 dsh web）
- 复现步骤（用明显的假值，例如 `FAKE-TOKEN-0123456789`）
- 预期与实际结果
- 你判断的严重度

## 支持范围

| 版本 | 支持 |
|---|---|
| 0.1.x | ✅ |

## 安全模型（摘要）

本插件是 **上下文隔离层**，不是对抗恶意同 UID 进程的 containment boundary。完整说明见 [docs/security-model.md](docs/security-model.md)。

- 能防止：凭证值经正常工具路径进入 prompt / 工具结果 / 会话日志 / spill 文件；管理面把 `sealed` 降级为 `controlled`。
- 不能防止：同 UID 读 Host 内存、解密 DPAPI、读/删 vault 文件；`controlled` 值进入子进程后被进程列表/WMI 读到；`plugin_manager`/`cordis_run`/MCP 本地路径等 Host 代码执行或任意文件读取工具；assistant 消息与 tool-call 参数等没有改写缝的通道。

如果你需要「恶意模型也读不到」的边界，请把凭证放到进程外（独立 OS 用户/VM、KMS、出口代理）。

## 2026-10-24 安全审计：已修与残余

一次独立审计（代码通读 + 实机验证）发现了下列问题，**已修的都附了回归测试**。

### 已修

| 问题 | 影响 | 修法 | 回归测试 |
|---|---|---|---|
| **错误结果完全不脱敏** | 任何抛异常的工具把参数原样回灌会话（`read` 一个带 token 的不存在路径即泄露） | 去掉 `!result.isError`，错误路径同样走 redact / scrub | `harness.mjs` 2 条 |
| **`state` 下发 meta 字段值** | 管理 API 把 `account_id` 之类的**值**下发，与「values stay hidden」矛盾 | 与 `vault_list` 同口径：`delete meta`，只给 `fields` | `harness.mjs` 2 条 |
| **管理 API 认证形同虚设** | 从模型 bash 里 `curl` 带 JSON content-type 即可 save/delete | 普通写操作要求 uiToken、认证 Desktop Peer **或**（JSON + 来源头）兼容路径；已有凭证的使用策略只接受前两者 | `admin-auth.mjs` |

### 仍然存在的残余（如实记录）

- **普通写操作的 `x-secret-vault-request` 兜底可被伪造**。本机进程同时带 JSON content-type 与这个头，仍可创建/删除凭证或轮换值；但它不能修改已有凭证的 hosts/auth/methods/commands/使用限制，这些操作必须带页面令牌或由 Desktop IPC 提供认证 Peer。**真正的隔离要靠进程外凭证**（见上）。
- **`sealed` 的 host 白名单不防 DNS rebinding**：只比较主机名，不校验解析后的 IP。若你给凭证配了攻击者可控的域名，白名单可被绕过。
- **分片输出可绕过脱敏**：已知值按完整字符串匹配，把一个 token 从中间换行切开输出就匹配不上（`variantsOf` 只预生成 base64/hex/URI 等常见编码）。
- **非 Windows 下 AES 密钥与密文同目录**：拿到目录即等于明文；`mode: 0o600` 无 `chmod` 兜底，依赖创建时的 `umask`。
- **guard 的路径保护是字面量匹配**：用 base64/变量/glob 拼路径即可绕过（同 UID 本来也不可防，见上）。


## 2026-11-07 新增 IMAP 只读通道（0.5.0）

`vault_imap` 在 Host 进程内建立隐式 TLS 的 IMAP4rev1 会话，用存储的凭证登录，只发送 `LOGIN` / `LIST` / `EXAMINE` / `UID SEARCH` / `UID FETCH` / `LOGOUT`。所有正文用 `BODY.PEEK`，不置 `\Seen`，没有 STORE/EXPUNGE/DELETE 等写路径。`sealed`/`ephemeral` 的值因此仍不需要进入子进程；`ephemeral` 每次使用照旧弹确认。

新增通道的残余风险（如实记录）：

- 与 `vault_http` 相同，host 只做主机名字符串校验，不校验解析后的 IP，不防 DNS rebinding；
- 只支持隐式 TLS；STARTTLS（143）被明确拒绝。`imapAllowPlaintextLoopback` 只用于本机假服务器测试，默认关闭；
- mailbox 名称与 SEARCH 条件只支持 ASCII，非 ASCII 会被拒绝（未实现 UTF-7 / CHARSET 转换）；
- 邮件内容（头部、正文、附件名）仍是不可信数据：插件只负责凭证不泄漏与通道只读，不负责邮件正文里的 prompt injection。

回归测试在 `test/harness.mjs` 的 IMAP 段：本地假服务器覆盖 LOGIN/LIST/SEARCH/FETCH 与字面量解析、只读命令断言、坏密码/超时/超大响应、非 ASCII 拒绝、结果与错误不含哨兵 secret。

## 2026-11-07 通道注册表与通用产物出口（0.6.x）

`vault_http` / `vault_imap` / `vault_gh` 的实现移入 `transports/`，由注册表装配；工具名、schema、返回格式与错误文案保持不变。新增 `vault_save`：transport 产出字节，`artifacts.js` 决定能否落盘。

已实现的硬约束：

- 目录白名单 `artifactAllowDirs` 默认空 = 一律拒绝；请求目录与默认目录都 realpath，必须落在 realpath 后的白名单根内（拒绝 `..`、符号链接/junction 逃逸）；
- 与保险库存储目录、DSH_HOME、本地凭据文件、spill 根目录重叠（相等、包含或被包含）的配置项会被拒绝，不会作为可读目录生效；`state.policy.artifact.rejected` 给出路径和原因；
- 校验后的 artifact 目录**允许** `read`/`glob`/`grep`/`bash` 读取，因为里面是通道产物而不是凭据；guard 仍拒绝 vault/store、凭据文件、spill 目录；
- 目标已存在默认拒绝；只有 `overwrite:true` 才覆盖普通文件；目标是符号链接/目录一律拒绝；
- 同目录临时文件 + 原子 rename，失败删除临时文件；
- `artifactMaxBytes` 默认 8 MiB，`maxBytes` 只能调低；超限报错不截断；
- 默认拒绝可执行/脚本扩展名与已知可执行内容类型，`artifactAllowedExtensions` 是显式 opt-in；
- 返回值只有 `{path, bytes, sha256}`，不含内容；落盘前扫描 UTF-8 文本中的已存凭证明文；审计只记 `{at,itemId,action,sessionId,ok}`，不含路径/数据。

新增残余风险：

- 白名单 realpath 检查与写入之间存在 TOCTOU 窗口；同 UID 进程可在窗口内替换目录或文件。插件保护的是「模型经正常工具路径读回」，不是同 UID 恶意进程；
- 明文扫描只覆盖 UTF-8 可读文本；二进制/编码/加密后的凭证明文不会命中；
- 自动落盘（`artifactAutoSave`，默认关闭）会把完整响应写入 `artifactAutoDir`；开启前应确认该目录的访问控制；
- artifact 目录现在按设计可读：如果用户把包含敏感文件的普通目录配进 `artifactAllowDirs`，guard 会允许读取该目录内的非凭据文件；配置校验只拦截插件已知的敏感根（存储/DSH_HOME/凭据/spill），不判断用户自己的其它敏感文件。产物目录应专用；
- 配置校验使用 realpath 快照；校验后把目录替换成符号链接到敏感位置仍可能造成 TOCTOU（同 UID 威胁模型，见上）；
- transport 的 artifact 取数仍然复用各自协议的安全边界（HTTP host/method、IMAP TLS/只读）；以后新增 FTP/SMTP/数据库 transport 时必须自己声明并校验相应策略，注册表只负责分派，不能代替协议层校验。

0.6.1 变更：artifact 产物目录改为可读（此前 guard 把整个产物目录也当成禁读区，导致落盘后无法解压/入账）。为防止它变成读敏感数据的后门，`artifactAllowDirs` 会与凭证存储目录、DSH_HOME、spill 根目录做双向重叠校验，重叠项被拒绝并记录到 `state.policy.artifact.rejected`；guard 不再对产物目录做额外放行或拦截，仍按原有的 vault/凭据/spill 规则拒绝敏感路径。IMAP 附件名补充 RFC 2047（GB18030/GBK/Big5 等）与 RFC 2231 解码。

0.6.2 变更：云同步目录不再能成为隐式落盘位置。起因是一次未传 `dir` 的 `vault_save` 把 7 个文件写进了用户 OneDrive 里的笔记目录（会同步上云）。现在 `artifacts.js` 识别云同步根——`%OneDrive%` / `%OneDriveConsumer%` / `%OneDriveCommercial%`、用户目录下的 `OneDrive*` / `Dropbox*` / `Google Drive*` / `iCloud*` / `Nutstore*` / `坚果云*`，以及 `artifactSyncDirs` 里补充的目录——并沿用「配置校验而不是读时拒绝」：`artifactAllowDirs` 里落在其中的条目只有被 `artifactAllowedSyncDirs` 覆盖时才生效且仅限显式 `dir`，否则列入 `state.policy.artifact.rejected`（原因注明云同步目录）；`artifactDefaultDir` 指向云同步目录一律拒绝，唯一可用目录是云同步目录时不再自动回退；敏感根的拒绝优先于放行。`vault_transports` 回显生效的默认目录、可写目录与被拒目录。残余：识别不到的同步盘按本地目录处理；已放行目录写入后无法撤回上传。回归测试在 `test/artifact-sync.mjs`。

0.6.3 变更：设置页可以修改认证方式、hosts、methods、commands 和附加字段，修正配置不再要求删除重建或重填 secret。ID 与 `level` 仍不可变，不能通过编辑把 `sealed` / `ephemeral` 降级成 `controlled`。hosts/methods 等使用策略只接受浏览器页面令牌或 Desktop 认证 Peer 的修改，伪造旧来源头不能放宽 sealed 白名单；模型工具没有管理写接口。附加字段采用 patch 语义，未回显的旧值不会因编辑 hosts 而被清空。IMAP 在 hosts 只有通配符、或仅有 `account` / `account_id` 而没有登录名字段时给出具体修复提示。

## 处理原则

- 凭证值不进入错误信息、审计、UI 响应；
- 修复会附回归测试（`node test/harness.mjs`）；
- 会更新 `docs/security-model.md` 的残留风险列表。

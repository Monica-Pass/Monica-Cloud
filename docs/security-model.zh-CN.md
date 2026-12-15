# Monica Cloud · 安全模型与威胁边界

## 数据和信任边界

Monica Cloud 使用 Monica 客户端协议。浏览器/移动端在本地由主密码和每账号 KDF 参数导出 master/wrap key；每个账号的随机 user key 由 wrap key 封装，条目字段由 user key 或条目密钥加密。服务端接收 authHash、封装后的 user key、版本元数据和 AES-GCM 密文，不接收主密码、解封后的 user key 或明文条目。Sends/附件的内容也以密文存储。分享访问 id、token 和条目解密 key 分开；Send key 由客户端放在 URL fragment，不随 HTTP 请求发送。

**零知识不代表零元数据。** 服务端仍看到并存储登录邮箱、账号名、角色、设备名/类型/IP、版本和时间戳、对象数量/大小、分享期限/次数、网络地址、请求路由与状态码；邮箱更改和审计事件包含必要账号元数据。管理员可关闭注册、调整配额、禁用账号并看到管理员诊断，但不能读取保险库明文。依法保留日志或备份时仍要限制访问和期限。

## 密码、会话与密钥

- KDF 参数公开且每账号保存：PBKDF2-HMAC-SHA256（协议版本 1 的默认）或客户端 Argon2id。服务端只存 Argon2id-hashed `authHash`，不会存明文主密码；服务器端的 `argon2` 用于校验已派生的 authHash，不是客户端 KDF。绝不要把 master password 写进浏览器 localStorage、日志或服务端。
- WebUI 会话 token 保存在本地浏览器存储；浏览器恶意扩展、终端被攻陷、注入的同源脚本可在解锁期间窃取会话或明文。HTTPS、严格 CSP、锁屏超时、更新浏览器和保护终端都是必要控制。XSS 在零知识应用中仍然是明文风险。
- access/download token 由 HS256 签名；`JWT_SECRET` 至少 32 bytes，所有 server 副本必须共享。未配置时会在 `DATA_FOLDER/jwt.key` 创建 mode 0600 的随机密钥。轮换会撤销所有既有 token；同一密钥还派生 AES-256-GCM key 封存服务器端保存的 TOTP secret，所以须安全备份并在恢复时一并还原。
- 每个账号的 refresh token 轮换、设备撤销和 `security_stamp` 用于撤销会话；短期 access token 与设备存在性共同验证。账户删除/密码变化/邮箱变化会撤销设备。TOTP 是 RFC 6238、六位、30 秒、±1 时钟步长；禁用必须再次验证主密码和 TOTP。
- 邮箱验证 token 由随机 256-bit 值生成，数据库保存 SHA-256 摘要，24 小时到期；SMTP 配置后新账号可被要求验证。该 token 出现在邮件链接 fragment，只在浏览器内处理。邮箱更改要求当前主密码（有 TOTP 时另需 code），客户端按新邮箱重新导出 key 并重新封装 user key，所有设备退出。

## 传输、存储和 WebUI

- 生产部署必须 HTTPS。服务端使用 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、Referrer-Policy 和 Permissions-Policy；示例 Caddy 添加 HSTS。Web Crypto 只在 localhost/secure origin 可用。
- SQLite 是单机模式。PostgreSQL 适合多实例；所有实例共用数据库并以 advisory lock 串行化关键写事务。附件/Sends 使用本地磁盘或 S3 兼容对象存储，S3 传输使用 TLS（除非显式允许私有网络 HTTP）。服务端通过 multipart 上传和校验声明长度，不解密 blob。
- `/ready` 检查 DB 和 storage，`/metrics` 仅应由可信网络抓取；设置 `METRICS_TOKEN` 或在代理/网格层限制访问。不要把探针端口暴露给公网。
- `IP_HEADER` 默认 `none`，直接使用 socket peer 地址。只有服务端无法绕过可信代理访问，且代理会覆盖客户端头时，才配置 `X-Real-IP`/`X-Forwarded-For`。客户端可伪造未受信任的 header，绕过 IP 限流。
- Caddy/代理、本地文件系统、数据库、S3、SMTP、容器 registry、备份系统与 CI runner 都在威胁面内。对象存储保存密文不等于凭据可以公开；S3 授权仅发所需 bucket/prefix 权限。备份中含邮箱、认证哈希、设备和密文，需要加密与访问控制。

## 速率限制与管理员

登录尝试按客户端 IP 和邮箱摘要计数；注册/公开 Send/验证邮件亦有 IP/账号限制。计数由数据库共享，使副本无法绕过限制。限流不是账号封禁、WAF 或 DDoS 防护；公网仍应部署 edge rate limiting、滥用监控和资源告警。管理接口要求 owner/admin；管理员可创建管理员与更改配额/策略，不能恢复失去的主密码。

运行时设置保存在共享数据库并在副本间轮询刷新。日志只记录路由模板（不记录 query token）、HTTP 方法/状态、耗时、认证后 user UUID 和请求 id；这些仍是敏感运营元数据。严禁把认证 header、请求 body、密码或密文加到日志/指标。

## 已知边界

- 这是自托管服务端与 WebUI；项目不替部署者提供托管控制面、租户计费、SLA、区域灾备、客户支持、注册域名、SMTP relay、托管数据库/对象存储或 24/7 值守。部署者须提供这些服务边界。
- 服务端的多副本安全取决于共享 PostgreSQL、S3、签名密钥和一致代理配置。多个 server 共用 SQLite 文件或本地 blob 目录不是受支持的水平扩展模式。
- 暂无组织/共享保险库、WebAuthn/passkeys 或 MFA 恢复码；丢失已绑定 TOTP 设备需通过管理员/经审计的运维恢复流程。不要把未实现的能力纳入客户承诺。
- 主密码重置不是管理员可代办的恢复。请在用户端记录安全的保险库恢复策略；服务器备份不会解密条目。
- 任何服务器端发布都可向客户端提供恶意 JavaScript；可验证、审查并固定 release digest，限制发布权限，保护 Actions 环境和依赖供应链。

## 报告安全问题

请使用仓库的 GitHub Security Advisories 私密报告漏洞，不要公开贴出可用漏洞、账号邮箱、令牌、密文或生产日志；见仓库根目录 [SECURITY.md](../SECURITY.md)。

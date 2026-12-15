# Monica Cloud · 运维、备份与恢复

## 上线前清单

- 生产域名、HTTPS、反向代理和访问控制已验证；server 和数据库端口不直接暴露到公网。
- 使用 PostgreSQL + S3 才增加 server 副本；所有副本共享数据库、S3 bucket 和 `JWT_SECRET`。
- SMTP 实际收发验证邮件和新设备通知；设置合理的 `SMTP_FROM`。
- 通过 `/ready` 检查数据库和 blob store；Prometheus 抓取 `/metrics` 时设置 `METRICS_TOKEN` 并限制抓取网络。
- 创建第一位 owner，配置恢复联系方式和第二所有者；启用两步验证；测试新的注册、邮箱验证、登录、密码变更及附件恢复流程。
- 配置日志、磁盘/卷容量、数据库连接数、错误率、延迟和 S3 费用告警。access log 包含客户端 IP、方法、路由和认证后的用户 UUID；设置合适的保留期限和访问权限。
- 备份已加密且离线保存；恢复演练成功后才接受正式用户。

## 备份对象

必须共同保护：

1. PostgreSQL 数据库（账号、设备、版本、墓碑、设置和加密附件引用）。
2. S3 中的附件/Send 密文，或本地 `DATA_FOLDER/blobs`。
3. 签名密钥：显式 `JWT_SECRET`；若未设置，则是 `DATA_FOLDER/jwt.key`。密钥丢失会使旧 access/download token 失效；轮换会立即使所有会话失效，且无法打开以旧密钥封存的 TOTP 密钥。
4. SMTP、对象存储和数据库访问凭据（放在密钥管理系统中，不和数据库备份放在同一公开位置）。
5. 部署配置、当前应用镜像 digest、chart 版本和生效的环境变量（值须脱敏）。

附件使用客户端密钥加密，但这不能代替对备份本身的加密、权限隔离和异地保存。恢复旧数据库时必须恢复同一时间点的 blob 快照；不能让后台孤儿清理先删除仍被恢复数据库引用的对象。对象存储启用版本控制/快照，并配置生命周期前先验证留存窗口不会删除仍引用的版本。

## PostgreSQL 备份与恢复（Compose）

生成带时间戳的 custom-format dump，保存在服务器外的加密备份位置；`pg_dump` 会在运行容器中执行：

```sh
cd deploy/compose
umask 077
stamp=$(date -u +%Y%m%dT%H%M%SZ)
docker compose exec -T postgres pg_dump -U monica -d monica --format=custom \
  > "monica-${stamp}.dump"
sha256sum "monica-${stamp}.dump" > "monica-${stamp}.dump.sha256"
```

同时执行 S3 provider 的对象版本/快照备份；保存 `.env` 中的密钥到密钥管理服务。验证 checksum，并定期在隔离环境执行 `pg_restore --list` 与完整恢复演练。

恢复前暂停 server（恢复期间不能写入）：

```sh
docker compose stop server
# 用已验证的 dump 覆盖 monica 数据库；确认目标实例/数据库后再执行。
docker compose exec -T postgres pg_restore -U monica -d monica --clean --if-exists \
  --no-owner --no-privileges < /secure/path/monica.dump
# 恢复严格对应同一备份时间点的 S3 对象和 JWT_SECRET。
docker compose start server
docker compose logs --tail=200 server
curl -fsS https://cloud.example.com/ready
```

如从旧式 server/SQLite 单机部署迁移到 PostgreSQL，当前应用会在空 PostgreSQL 上创建 schema，**不会自动把 SQLite 用户/条目搬过去**。迁移前须停写、备份两端、实现并验证与协议一致的迁移工具；不要直接复制 SQLite 文件或只迁数据库而遗漏 blob、JWT key。

## SQLite 备份与恢复（单副本）

为确保 DB 与 WAL 一致，先停止 server，再复制数据库、`jwt.key` 和整个 blob 目录：

```sh
docker compose stop server
docker run --rm -v monica-data:/source:ro -v "$PWD/backup:/backup" alpine \
  sh -c 'tar -czf /backup/monica-data.tgz -C /source .'
docker compose start server
```

本地恢复时先停止 server，将数据卷内容替换为已验证的备份，然后再启动并检查 `/ready`。不要只恢复 SQLite DB 而漏掉 blob 文件或 `jwt.key`。

## 监控、维护与故障处理

- `GET /alive` 成功但 `/ready` 失败：先检查数据库连接、迁移错误、卷读写权限和 S3 bucket 权限；不要用 liveness probe 重启健康但暂时失联的进程。
- `METRICS_ENABLED=true` 默认开启；抓取含请求总数/延迟、构建信息、uptime 和连接池占用。不含账户级/邮件级高基数字段。未设置 `METRICS_TOKEN` 时只允许可信内网访问该端点。
- 排查日志使用 `X-Request-Id` 和时间范围。日志与指标中不要加入 master password、authHash、access/refresh/download/verification token、条目密文或 S3 凭据。
- 后台维护任务在数据库 lease 下由单副本运行：过期 Sends、事件、tombstone、回收站、过期 rate-limit 和孤儿 blob 清理。S3 授权必须允许列举 prefix，以支持 readiness 和孤儿清理。
- CPU/内存不足：Argon2id 登录会消耗客户端内存，服务器只校验已有服务端 auth hash；为 WebUI/应用提供足够内存，避免反向代理限制合法密文上传。不要提高 body、附件和 rate-limit 上限而不做容量评估。
- 可用 SMTP 不等于邮件送达；监控 SMTP relay、退信和 resend。用户可在验证页请求新邮件；60 秒节流和每 IP/每账号速率限制用于防止滥发。

## 应用与 schema 升级

1. 先取证当前镜像 digest、chart 值、schema 版本、数据库大小和备份结果。
2. 在 staging 使用同一 PostgreSQL 主版本、同样的 S3/SMTP 配置和脱敏数据，升级并执行完整登录/同步/附件/恢复冒烟。
3. 备份生产数据库和对象存储，排空或停止 server 写入窗口（部署策略允许旧新版本短暂并存；升级前检查 schema 兼容性）。
4. 发布固定 digest；观察 `/ready`、错误率、DB 池、邮件和附件读写。失败先保留现场和备份，按已审查的恢复步骤回滚数据/对象，不要期望旧二进制自动撤销 migration。

一旦未知数据写入新版 schema，自动回退并不安全；回滚前需确认迁移兼容性。不要把生产 DB、JWT key、SMTP/S3 secret 或可解密用户数据用于 CI。

# Monica Cloud · 部署

Monica Cloud 是无知识同步服务：服务端保存条目密文，不持有主密码或可解密保险库的密钥。本文给出单机 Compose 和 Kubernetes 部署方法；镜像、WebUI 和 Helm chart 均由 GitHub Actions 构建/发布。

## 选择存储模式

- **SQLite + 本地卷**：一台实例、维护成本最低。数据库、JWT 签名密钥和附件都在同一持久卷；只能运行一个 server 副本。
- **PostgreSQL + 本地卷**：一个应用副本；数据库独立，附件仍不可跨应用副本共享。
- **PostgreSQL + S3 兼容对象存储**：多个应用副本。数据库和对象存储必须由所有副本共享；所有副本必须使用同一 `JWT_SECRET`。AWS IAM/工作负载身份可不配置固定 S3 key。

多副本不能共享本地 blob 文件。若附件或 Send 丢失，数据库仍会返回相应对象，但密文下载会失败。Helm 在多个副本但未配置 S3 时拒绝渲染。

## Docker Compose（PostgreSQL、单应用副本、Caddy 自动 TLS）

要求：Docker Compose v2、一个公开域名，以及域名的 A/AAAA 记录指向服务器。开放 TCP 80/443；不要在公网暴露 PostgreSQL 或 server 端口。

```sh
cd deploy/compose
cp .env.example .env
openssl rand -hex 32  # 为 POSTGRES_PASSWORD 和 JWT_SECRET 分别生成不同的值
# 编辑 .env：DOMAIN、两个随机密钥以及真实的 SMTP 设置
# 如果不配置 SMTP，地址验证/邮件通知会禁用；生产实例应配置 SMTP。
docker compose pull
docker compose up -d
docker compose ps
```

先检查 `docker compose logs -f server` 中的迁移、SMTP 和启动信息，再访问 `https://<DOMAIN>`。第一个注册账户成为 owner。为避免账户枚举，公网实例启用 SMTP 后应保留 `REQUIRE_EMAIL_VERIFICATION=true`；设置正确的 `SMTP_FROM`。

默认附件留在 named volume `monica-data`，因此 Compose **默认只有一个 server 实例**。添加 MinIO、AWS S3、R2 等对象存储之后，向 server 提供 `S3_BUCKET`、`S3_ENDPOINT`（AWS 留空）、`S3_REGION`、`S3_ACCESS_KEY_ID`、`S3_SECRET_ACCESS_KEY`；确认 `/ready` 正常后，再复制 server 服务。生产多副本建议使用托管 PostgreSQL、对象存储 IAM 身份、不可变镜像 tag、邮件 relay 和集中式指标/日志服务。

不要将 `JWT_SECRET`、数据库密码、SMTP 密码或 S3 密钥写入镜像、Git、命令历史或可公开读取的 Compose 文件。Compose 示例通过 `.env` 注入，`.env` 必须限制文件权限并排除在版本控制之外。

## Helm（Kubernetes）

Chart 默认创建一个 PostgreSQL StatefulSet、一个 server 副本和 10 Gi 持久卷。对象存储尚未配置前不要扩容副本。生产集群建议用受支持的 PostgreSQL 托管服务，开启独立备份与监控，并把密钥存进云密钥管理服务。

```sh
helm upgrade --install monica-cloud oci://ghcr.io/monica-pass/charts/monica-cloud \
  --namespace monica --create-namespace \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set ingress.hosts[0].host=cloud.example.com \
  --set ingress.tls[0].secretName=monica-cloud-tls \
  --set ingress.tls[0].hosts[0]=cloud.example.com \
  --set-string env.DOMAIN=https://cloud.example.com \
  --set-string env.SMTP_HOST=smtp.example.com \
  --set-string env.SMTP_FROM='Monica Cloud <no-reply@example.com>' \
  --set-string env.S3_BUCKET=monica-vault \
  --set-string env.S3_REGION=us-east-1 \
  --set-string secrets.S3_ACCESS_KEY_ID="$S3_ACCESS_KEY_ID" \
  --set-string secrets.S3_SECRET_ACCESS_KEY="$S3_SECRET_ACCESS_KEY" \
  --set-string secrets.SMTP_PASSWORD="$SMTP_PASSWORD" \
  --set-string resources.requests.cpu=100m \
  --set-string resources.requests.memory=256Mi \
  --set-string resources.limits.memory=1Gi
```

Use the cluster's TLS automation for the example secret. Do not pass secret values on a shared shell, CI output or recorded terminal; for production prefer an external secret manager. If supplying a managed database, set `database.embedded.enabled=false` and set `secrets.DATABASE_URL`. The chart generates and retains a signing key and an embedded PostgreSQL password in its release Secret; save that Secret securely. A lost signing key invalidates sessions, and restoring a backup without the matching key prevents token validation.

Check readiness after rollout:

```sh
kubectl -n monica rollout status deployment/monica-cloud-monica-cloud
kubectl -n monica get pods,svc,pvc
kubectl -n monica port-forward svc/monica-cloud-monica-cloud 8000:80
curl -fsS http://127.0.0.1:8000/ready
```

The instance must be reachable only through a trusted TLS-terminating proxy. Configure `IP_HEADER` only when that proxy overwrites the header and direct access is blocked. Otherwise clients can forge their address and bypass per-IP limits.

## Reverse proxy and operations endpoints

- `/alive` — process is alive; no database or storage check.
- `/ready` — database query and blob-storage check; load balancers should remove unready instances.
- `/metrics` — Prometheus text format. Restrict network access; set `METRICS_TOKEN` to require a bearer token. Scrape requests are omitted from the access log.
- `X-Request-Id` — echoed when short/printable, generated otherwise. Do not treat it as a trusted identity.

Terminate TLS outside the container. For a deployment behind one proxy set `IP_HEADER=X-Real-IP` only if the proxy overwrites it; restrict the origin firewall/service to the proxy. When another proxy/CDN sits in front, configure its trusted-proxy handling so the application sees the actual client address.

## Image provenance and upgrades

Use a release image tag such as `v0.1.0` or a pinned digest, never `latest` for a pinned production rollout. Tags build OCI images for `linux/amd64` and `linux/arm64`; the release workflow publishes the chart with the matching version. Upgrade one release at a time: migrations are embedded and applied at startup under a PostgreSQL advisory lock. Keep a tested backup before every application/schema upgrade. Do not roll back the server binary after a migration unless the corresponding downgrade has been explicitly reviewed; data migrations are not automatically reversed.

See [运维与备份](operations.zh-CN.md) and [安全模型](security-model.zh-CN.md) before accepting real accounts.

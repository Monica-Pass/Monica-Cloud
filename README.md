# Monica Cloud

Zero-knowledge sync server and web vault for Monica Pass. Clients derive keys locally; the server stores encrypted records and operational metadata. Monica Cloud is self-hosted software, **not a hosted SaaS operator**: the deployer supplies the domain, HTTPS, PostgreSQL, S3, SMTP, backups, monitoring and support boundary.

## Deployment modes

| Mode | Database | Blob storage | Server replicas |
| --- | --- | --- | --- |
| Single host | SQLite or PostgreSQL | Local persistent volume | 1 |
| Horizontal deployment | PostgreSQL | S3-compatible bucket | 2+; all replicas share JWT secret and config |

Do not run multiple replicas against shared SQLite or local blob files. See [deployment](docs/deployment.zh-CN.md), [operations/backup](docs/operations.zh-CN.md) and the [security model](docs/security-model.zh-CN.md).

## Features

- Accounts, first-account owner bootstrap, email verification/notices when SMTP is configured, device sessions, password change and account deletion.
- Client-side PBKDF2-SHA256 and Argon2id key derivation; optional authenticator-app TOTP; encrypted items, folders, attachments and Sends.
- Full/incremental sync, per-account revisions, conflict responses, trash/tombstones, device list, audit events and an administration console.
- Web vault with local unlock, inactivity timeout, encrypted Monica Cloud export/import, Bitwarden JSON/CSV and KeePass CSV import, zh-CN and English.
- SQLite single-instance and PostgreSQL multi-instance server builds; local or S3-compatible blob storage; shared DB rate limits and leased maintenance jobs.
- Readiness/liveness, Prometheus metrics, request ids and structured access logging.

The WebUI does not export attachments or Sends. There is no organization sharing, WebAuthn, MFA recovery-code flow, hosted control plane, billing, managed backup service or SLA. Do not promise these capabilities to customers; see the security model for deployment requirements.

## Production deployment

The production Compose example includes PostgreSQL and Caddy TLS termination:

```sh
cd deploy/compose
cp .env.example .env
# Generate independent secrets; place values in .env, never commit it.
openssl rand -hex 32
docker compose pull
docker compose up -d
```

Set a real domain, `JWT_SECRET`, PostgreSQL password, and SMTP relay settings in `.env`. Without SMTP, email verification and notifications are disabled. The default Compose mode runs one server; configure S3 before adding replicas. Kubernetes users can install the chart from the GitHub Container Registry after a release. Full steps: [deployment guide](docs/deployment.zh-CN.md).

## Build and verification

All release builds and project checks run in GitHub Actions: formatting, Clippy, Rust tests for SQLite and PostgreSQL, router/API integration tests, WebUI typecheck/build, protocol E2E, container smoke tests for both backends, Helm/Compose validation, CodeQL and dependency audits. The tagged release workflow publishes `linux/amd64` and `linux/arm64` images plus the matching Helm chart.

For a deployer, runtime configuration is documented in [`server/.env.example`](server/.env.example). Before accepting accounts, complete the restore drill in [operations](docs/operations.zh-CN.md).

## Security reports and license

Report vulnerabilities privately using GitHub Security Advisories; see [`SECURITY.md`](SECURITY.md). Licensed under AGPL-3.0-only; see [`LICENSE`](LICENSE).

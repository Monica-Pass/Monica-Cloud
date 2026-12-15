# Changelog

Notable changes to Monica Cloud are recorded here. Versions are release tags; unpublished work is not a supported production release.

## v0.1.0

Initial production-candidate release.

- Zero-knowledge protocol v1: accounts, password login, rotating device refresh tokens, encrypted items/folders, incremental sync, optimistic conflicts, encrypted attachments and expiring/password-protected Sends.
- SQLite single-instance and PostgreSQL multi-instance builds; S3-compatible streamed blob storage, shared rate limits, maintenance leases and automatic cleanup.
- Email verification and resend throttling, new-device notices, email change with client-side key re-derivation, TOTP second factor and PBKDF2/Argon2id client KDF parameters.
- Vue WebUI: encrypted export/import (Monica Cloud, Bitwarden JSON/CSV, KeePass CSV), configurable inactivity lock, account security and administration.
- Operational endpoints (`/alive`, `/ready`, `/metrics`), request ids/access log, non-root multi-architecture container, Helm and Compose examples.
- GitHub Actions CI, CodeQL, dependency auditing and image/chart release workflow.

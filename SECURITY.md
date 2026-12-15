# Security Policy

## Supported releases

Security fixes are published for the latest tagged release. Run the latest supported image and update after reviewing the release notes. Development branches and untagged images are not supported production releases.

## Reporting a vulnerability

Please report security issues privately through GitHub's **Report a vulnerability** flow on the Monica Cloud repository (Security → Advisories → New draft security advisory). Do not open a public issue or include a working exploit, live account email, token, production log, or customer data in a public discussion.

Include the affected commit or image digest, deployment mode, impact, and a minimal reproduction. Do not test against a service or account you do not own. We will acknowledge the report, coordinate a fix and disclosure timeline, and credit the reporter if desired.

## Operational safeguards

This project does not operate a hosted service. Deployers are responsible for HTTPS, access controls, secret storage, database/object-store backups, patching, monitoring, incident response, and data-retention obligations. See `docs/security-model.zh-CN.md` and `docs/operations.zh-CN.md`.

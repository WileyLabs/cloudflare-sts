# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-09

### Added
- `POST /oauth/token`: RFC 8693 token exchange (form-encoded `subject_token` → access token), same verification, policy matching, replay protection and audit as `/token`. `scope` is comma-separated (permission names contain spaces); errors follow RFC 6749 §5.2 (`invalid_grant`, `invalid_scope`, `invalid_request`).
- `POST /oauth/revoke`: RFC 7009 revocation by token holder (only `sts/*` tokens are deleted; always `200`).
- `GET /health/live`, `GET /health/ready` and RFC 8414 metadata at `/.well-known/oauth-authorization-server`.
- README note on the parent-token blast radius.
- Example Terraform for the `gcp` issuer under `infra/gcp/issuer-usecase/` (service account, GitHub Actions and optional SPIFFE Workload Identity Federation).
- Example SPIRE configuration for the `spiffe` issuer under `infra/spiffe/issuer-usecase/` (OIDC discovery, `jwt_issuer`, registration entry).

## [0.0.1] - 2026-11-24

### Added
- Initial open-source release of cloudflare-sts (OIDC → short-lived Cloudflare API token broker).
- Cloudflare Worker with `/token` and `/revoke`, D1 audit/replay, rate limits, and dashboard UI.
- GitHub Action that mints a scoped token for a job and revokes it when the job ends.
- Issuers: GitHub Actions OIDC, GCP, SPIFFE, AWS IAM outbound identity federation.
- Policy-as-code under `policy/` with profiles `dns-read`, `worker-deploy-account` (includes Connectivity Directory Admin for Workers VPC bindings), and `worker-deploy-zone`.
- Reference GitHub Actions workflows under `.github/workflows/` for forks (disabled on upstream).

[0.0.1]: https://github.com/WileyLabs/cloudflare-sts/releases/tag/v0.0.1
[0.1.0]: https://github.com/WileyLabs/cloudflare-sts/releases/tag/v0.1.0

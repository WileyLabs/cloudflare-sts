# API

Base: `https://cf-sts.example.com`

## `POST /token`

`Authorization: Bearer <OIDC JWT>`  
Body (optional): `{ "ttl_seconds": 60–86400, "permissions": ["…"] }`  
→ `{ id, token, expires_on, rule }`  

Optional `permissions` **narrows** the matched rule’s grants (subset only). See [grants.md](./grants.md).

JWT is single-use (`jti`, or `sha256(header.payload)` when `jti` is absent).

## `POST /oauth/token` (RFC 8693)

Standards-based alternative to `/token`; same verification, policy matching, replay protection and audit.

`Content-Type: application/x-www-form-urlencoded`

| Field | |
|-------|-|
| `grant_type` | required, `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | required, the OIDC JWT (no `Authorization` header) |
| `subject_token_type` | optional, `urn:ietf:params:oauth:token-type:jwt` or `…:id_token` |
| `requested_token_type` | optional, `urn:ietf:params:oauth:token-type:access_token` |
| `scope` | optional, **comma-separated** permission names, e.g. `DNS Read,DNS Write` (narrows grants, like `permissions`). Deviates from RFC 6749's space delimiter because Cloudflare permission names contain spaces |
| `expires_in` | optional, seconds (like `ttl_seconds`) |

→ `{ access_token, issued_token_type, token_type: "Bearer", expires_in, id, expires_on, rule }`

Errors on `/oauth/*` follow RFC 6749 §5.2: `{ "error": "<oauth code>", "error_description": "<code below>" }` with HTTP 400 — `invalid_request`, `invalid_grant` (bad/replayed JWT, unknown issuer, no matching rule), `invalid_scope` (disallowed or unsupported narrowing), `unsupported_grant_type`. `429` and `5xx` keep their status and code. Body limit is 16 KiB. Not yet supported: `actor_token` / delegation (`act` claim). If Cloudflare Access fronts the Worker, bypass `/oauth/token` like `/token`.

## `POST /oauth/revoke` (RFC 7009)

`Content-Type: application/x-www-form-urlencoded`, body `token=<minted Cloudflare token>` (optional `token_type_hint=access_token`). No JWT needed: holding the token is the proof. `200` with an empty body whether the token was revoked, already gone, invalid, or not minted by this broker (only `sts/*` tokens are ever deleted; the parent is never touched). Exceptions: `400` for a malformed request, `429` when rate-limited, `502 cloudflare_error` when Cloudflare is unreachable (retry). The outcome is in the logs (`oauth_revoke`: `revoked` / `not_minted` / `invalid`). Rate-limited per IP in its own bucket, separate from `/token`. Useful for job post-steps that only hold the token.

## Health and discovery

| | |
|-|-|
| `GET /health/live` | `200` whenever the Worker runs |
| `GET /health/ready` | `200` when `CF_ACCOUNT_ID`, `RATE_LIMIT`, `DB` are bound and the parent secret is readable; else `503 { "error": "unready" }`. Does not call Cloudflare; probes are not logged as denials |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata (issuer, token and revocation endpoints), cacheable 5 min |

Bypass these paths (and `/oauth/*`) in Cloudflare Access if it fronts the Worker.

## `POST /revoke`

Fresh JWT + `{ "token_id": "<id>" }` → `{ revoked: true, id }`  

Ownership: token name embeds `sha(iss:sub)`. Same issuer+subject that minted may revoke. GitHub still accepts legacy names that used `sha(sub)` only.

## Dashboard

`GET /`, `GET /api/mints|stats|policy|denials`  
Optional Access: `ACCESS_TEAM_DOMAIN` + `ACCESS_AUD` (bypass `/token` and `/revoke`).

## Errors

`{ "error": "<code>" }`

| HTTP | codes |
|------|--------|
| 400 | `invalid_json`, `invalid_request`, `invalid_ttl`, `invalid_permissions`, `narrowing_unsupported`, `unsupported_grant_type` |
| 401 | `token_invalid`, `token_replayed`, `unknown_issuer`, `auth_header_missing`, `access_required` |
| 403 | `no_matching_rule`, `forbidden`, `permission_not_allowed` |
| 404 | `not_found`, `token_not_found` |
| 413 / 429 / 502 | body too large / `rate_limited` / `cloudflare_error` |

# Firefly Remote — operator admin routes

These routes let the operator act on abuse reports. They are not part of the MCP tools and are not linked from any page.

Backup bookmarks, confirmed restore, and the dedicated restore-drill account are documented in [BACKUP-RESTORE.md](BACKUP-RESTORE.md).

## Authentication

Send the admin secret in the `X-Admin-Secret` header.

- If the Worker secret `ADMIN_SECRET` is set, it is used.
- Otherwise the existing `ADMIN_PROVISION_SECRET` is used.
- The comparison is constant-time (both values are hashed with SHA-256 and compared byte by byte).
- If no secret is configured, every request is rejected with `401`.

Set a dedicated secret with:

```sh
wrangler secret put ADMIN_SECRET
```

## Routes

All routes are `POST` with a JSON body containing exactly one of:

- `account_id`: the internal account id (for example `acct_…`).
- `email_hash`: the lowercase hex SHA-256 of the account's email address, lowercased. Compute it with `printf '%s' 'user@example.com' | tr 'A-Z' 'a-z' | sha256sum`.

| Route | Effect |
| --- | --- |
| `POST /admin/accounts/suspend` | Marks the account suspended, revokes all its access and refresh tokens, deletes its browser sessions and pending authorization codes. While suspended, login is refused (`403 account_suspended`), existing sessions stop working, and tokens are refused. |
| `POST /admin/accounts/reactivate` | Clears the suspension. Tokens revoked by the suspension stay revoked; the person signs in again and reconnects apps. |
| `POST /admin/accounts/delete` | Deletes the account entirely: its Durable Object (profile, messages, links, daily counters), the links to it in linked accounts, and its coordinator records (account row, tokens, sessions, authorization codes, invites, login challenges, account rate-limit counters). |

### Examples

```sh
BASE=https://remote.firefly-nexus.limeprime.online

curl -s -X POST "$BASE/admin/accounts/suspend" \
  -H "X-Admin-Secret: $ADMIN_SECRET" -H "Content-Type: application/json" \
  -d '{"account_id":"acct_0123456789abcdef01234567"}'

curl -s -X POST "$BASE/admin/accounts/reactivate" \
  -H "X-Admin-Secret: $ADMIN_SECRET" -H "Content-Type: application/json" \
  -d '{"email_hash":"<sha256 hex of the lowercase email>"}'

curl -s -X POST "$BASE/admin/accounts/delete" \
  -H "X-Admin-Secret: $ADMIN_SECRET" -H "Content-Type: application/json" \
  -d '{"account_id":"acct_0123456789abcdef01234567"}'
```

## Responses

- `200`: JSON with `action`, `account_id` and the result. Suspend returns `revoked_tokens`, `deleted_sessions` and `deleted_auth_codes`. Delete returns `deleted_messages`, `deleted_links` and `deleted_coordinator`.
- `400`: neither or both selectors given, or `email_hash` is not 64 hex characters.
- `401`: missing or wrong admin secret.
- `404`: no account matches, or the method is not `POST`.

## Audit log

Each call writes one structured log line:

```json
{"event":"admin_account_action","action":"suspend","account_id":"acct_…","lookup":"account_id","ok":true}
```

Failed calls log the action and the reason (`unauthorized`, `bad_request`, `not_found`). The log never contains the email address, the email hash, the handle, tokens, or message content.

## Notes

- Suspending does not delete data. Use delete when the account must be removed.
- Rate-limit counters keyed by IP are pseudonymous (HMAC-SHA256) and expire within their window, at most 2 hours.

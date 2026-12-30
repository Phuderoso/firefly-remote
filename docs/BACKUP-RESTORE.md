# Backup and restore — Firefly Remote

## What Cloudflare already keeps

Firefly Remote stores data in SQLite-backed Durable Objects (`GlobalCoordinatorDO` and one `AccountDO` per account). For that storage class, Cloudflare keeps point-in-time recovery history for the past 30 days. This is part of SQLite Durable Object storage, including on the Workers Free plan. It is not a separate paid backup product.

Recovery is per object. Restoring one account does not restore another.

Limits:

- History older than 30 days is not available.
- The history lives in the same Cloudflare account. It does not protect against losing that account.
- The local Workers runtime used by `npm test` does not implement point-in-time recovery. A restore of production data cannot be rehearsed locally.

## Operator endpoints

Both endpoints require the header `X-Admin-Secret` with the value of `ADMIN_SECRET` if set, otherwise `ADMIN_PROVISION_SECRET`. They are not deployed until this branch is deployed.

Record the current recovery bookmark of the coordinator and of every account:

```bash
curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/backup-bookmarks \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET"
```

The response contains bookmarks, not message text or tokens. A bookmark is a handle to a point in time.

Restore one object to a bookmark, or to a time in the last 30 days. The body must include `"confirm": "restore"` (or `"confirm": true`). Unknown account IDs are rejected with `404`. Restoring the coordinator rewinds every account record, token, and session in that object, so use it only when that is intended.

```bash
curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/restore \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"target":"coordinator","bookmark":"<bookmark>","confirm":"restore"}'

curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/restore \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"target":"account","account_id":"<account_id>","at":"2026-12-24T00:00:00Z","confirm":"restore"}'
```

The restore is armed with `onNextSessionRestoreBookmark` and applied by restarting that object with `ctx.abort()`. The Worker captures the current bookmark **before** the restore and returns it as `undo_bookmark`, because the abort usually prevents the Durable Object from returning a response. An abort after the restore is scheduled is treated as success. Use `undo_bookmark` to reverse the restore.

## Dedicated restore-drill account

PITR checks must not use reviewer accounts (`reviewer-a`, `reviewer-b`) or the coordinator. Create a separate account `acct_restore_drill` (handle `restore-drill`):

```bash
curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/restore-test-account \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"mint_token":true}'
```

The account is marked `is_test`, is not a reviewer, and does not count toward the active-account cap. Delete it when the drill is finished:

```bash
curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/restore-test-account/delete \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{}'
```

## Restore drill that was run

On 2026-12-24, `python3 scripts/restore-drill.py` created a temporary SQLite database with the coordinator and account tables, inserted sample rows, dumped it, restored the dump into an empty database, and compared every row.

Result: `RESTORE DRILL OK: 4 tables, 6 rows, integrity_check=ok`.

The same test run also called the bookmark endpoint. The local runtime answered that its storage back-end does not implement point-in-time recovery, which is expected locally.

## Production PITR drill (after deploy)

After this branch is deployed, run the dedicated drill. It writes a profile marker on `restore-drill`, records a bookmark, changes the marker, restores that account only, verifies the marker, and deletes the test account. It does not restore the coordinator or any reviewer or user account.

```bash
BASE=https://remote.firefly-nexus.limeprime.online \
ADMIN_SECRET="$ADMIN_SECRET" \
node scripts/restore-pitr-drill.mjs
```

`ADMIN_PROVISION_SECRET` is accepted when `ADMIN_SECRET` is unset. `BASE` is required; the script does not default to production.

## Export

Cloudflare can export one SQLite Durable Object database for inspection. That export does not import a file back into the object. Use point-in-time recovery to restore.

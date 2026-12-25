# Backup and restore — Firefly Remote

## What Cloudflare already keeps

Firefly Remote stores data in SQLite-backed Durable Objects (`GlobalCoordinatorDO` and one `AccountDO` per account). For that storage class, Cloudflare keeps point-in-time recovery history for the past 30 days. This is part of SQLite Durable Object storage, including on the Workers Free plan. It is not a separate paid backup product.

Recovery is per object. Restoring one account does not restore another.

Limits:

- History older than 30 days is not available.
- The history lives in the same Cloudflare account. It does not protect against losing that account.
- The local Workers runtime used by `npm test` does not implement point-in-time recovery. A restore of production data cannot be rehearsed locally.

## Operator endpoints

Both endpoints require the header `X-Admin-Secret` with the value of `ADMIN_PROVISION_SECRET`. They are not deployed until this branch is deployed.

Record the current recovery bookmark of the coordinator and of every account:

```bash
curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/backup-bookmarks \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET"
```

The response contains bookmarks, not message text or tokens. A bookmark is a handle to a point in time.

Restore one object to a bookmark, or to a time in the last 30 days:

```bash
curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/restore \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"target":"coordinator","bookmark":"<bookmark>"}'

curl -sS -X POST https://remote.firefly-nexus.limeprime.online/admin/restore \
  -H "X-Admin-Secret: $ADMIN_PROVISION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"target":"account","account_id":"<account_id>","at":"2026-12-24T00:00:00Z"}'
```

The restore is armed with `onNextSessionRestoreBookmark` and applied by restarting that object. The response includes an undo bookmark, which can be used to reverse the restore.

## Restore drill that was run

On 2026-12-24, `python3 scripts/restore-drill.py` created a temporary SQLite database with the coordinator and account tables, inserted sample rows, dumped it, restored the dump into an empty database, and compared every row.

Result: `RESTORE DRILL OK: 4 tables, 6 rows, integrity_check=ok`.

The same test run also called the bookmark endpoint. The local runtime answered that its storage back-end does not implement point-in-time recovery, which is expected locally. The production restore path still needs one check after this branch is deployed, on a test object, not on a user account.

## Export

Cloudflare can export one SQLite Durable Object database for inspection. That export does not import a file back into the object. Use point-in-time recovery to restore.

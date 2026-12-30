# Changelog

All notable changes to Firefly Remote are recorded here.

## Unreleased

### Fixed

- `/admin/restore` captures the current PITR bookmark before restore, returns that value as `undo_bookmark`, and treats the Durable Object `ctx.abort()` that applies the restore as success.
- `/admin/restore` requires `"confirm": "restore"` or `"confirm": true` and returns `404` for unknown account IDs.
- The uptime monitor stores the last health status in coordinator SQLite and records a new status only after a required alert email is sent, so a failed send is retried.

### Added

- Dedicated restore-drill account `acct_restore_drill` (`restore-drill`), separate from reviewer accounts and the coordinator, with create/delete admin routes and `scripts/restore-pitr-drill.mjs`.
- `send_email` binding `ALERT_MAIL` in `wrangler.toml`. Alert destination is the Worker secret `ALERT_EMAIL_TO`.
- Setup notes for alert email and a free UptimeRobot monitor in `docs/MONITORING.md`.

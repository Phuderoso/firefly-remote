# Releasing Firefly Remote

How a deployment of the Firefly Remote Worker is made and checked.

## Checks before deploy

```bash
npm ci
npm test
python3 scripts/restore-drill.py
```

`npm run typecheck` currently fails on the test files because `cloudflare:test` types are not included in `tsconfig.json`. The test run is the check that must pass.

## Deploy

```bash
npx wrangler deploy
npx wrangler deployments list
curl -sS https://remote.firefly-nexus.limeprime.online/health
curl -sS -o /dev/null -w '%{http_code}\n' https://remote.firefly-nexus.limeprime.online/status
```

Alert email needs the `ALERT_MAIL` binding from `wrangler.toml` and the secret `ALERT_EMAIL_TO`. See [docs/MONITORING.md](docs/MONITORING.md). After deploy, run the dedicated restore drill in [docs/BACKUP-RESTORE.md](docs/BACKUP-RESTORE.md) if you need to confirm production PITR. Do not restore reviewer accounts or the coordinator for that check.

`/health` returns HTTP 200 and `"status": "ok"` when the coordinator storage answers.

## Rollback

A rollback changes Worker code only. It does not change Durable Object data, and it does not undo a Durable Object class migration.

1. List recent deployments and note the version ID of the last good one:

```bash
npx wrangler deployments list
npx wrangler versions list
```

2. Roll back to that version:

```bash
npx wrangler rollback <version-id> --name firefly-remote --message "rollback: <reason>"
```

If no version ID is given, `wrangler rollback` asks which recent version to use. Cloudflare allows rollback to the 100 most recently published versions. A rollback is refused if a Durable Object class lifecycle change happened between the current version and the target version. Bindings and stored data stay as they are, so older code can fail if the data layout changed after it.

The same rollback is available in the Cloudflare dashboard: Workers & Pages, the `firefly-remote` Worker, Deployments, then Rollback on the version to restore.

3. Check the service again:

```bash
curl -sS https://remote.firefly-nexus.limeprime.online/health
```

4. If stored data is wrong, code rollback is not enough. See [docs/BACKUP-RESTORE.md](docs/BACKUP-RESTORE.md).

### GitHub and PyPI

- **GitHub:** revert the bad commit on `main` with `git revert <commit>` so the repository matches the version that is deployed.
- **PyPI:** Firefly Remote is not published to PyPI. If the bad release is `firefly-nexus`, yank that version on the PyPI project page. Yanking stops new unpinned installs from choosing it, but does not delete the files. Publish a fixed version afterwards.

# Firefly Remote — incident response

Short, honest plan for when something goes wrong.

## What counts as an incident
- The service is down or returning errors for more than 15 minutes.
- A security report that is confirmed.
- Any sign that data from one account was visible to another, or that tokens leaked.

## First hour
1. Confirm the problem (logs, health check, the reporter's steps).
2. Contain it: if accounts or tokens may be exposed, revoke all OAuth tokens and sessions, and switch the Worker to read-only or maintenance mode.
3. Write down what happened and when (UTC), in a private incident note.

## Within 72 hours
- Fix and deploy, with a test that would have caught it.
- If personal data was exposed, tell the affected users by the email on their account and explain what happened, what data, and what we did.
- Publish a short public note in the CHANGELOG / release notes once users are safe.

## Contacts
- Security reports: nexus@limeprime.online (see SECURITY.md)
- Maintainer on call: the Firefly Nexus maintainers

## Status
Until there is a status page, outages are announced in the repository's README banner and in the release notes.

## Rollback

Use this when a deployment caused the incident.

1. List deployments and versions:

```bash
npx wrangler deployments list
npx wrangler versions list
```

2. Roll the Worker back to the last good version:

```bash
npx wrangler rollback <version-id> --name firefly-remote --message "incident rollback"
```

A rollback creates a new deployment at 100% of traffic for the selected version. It can target one of the 100 most recently published versions. It does not change Durable Object data. It is refused if a Durable Object class lifecycle change happened between the two versions. The same action is in the Cloudflare dashboard under the Worker's Deployments.

3. Confirm recovery with `GET https://remote.firefly-nexus.limeprime.online/health`.

4. If the data itself is damaged, restore storage as described in [BACKUP-RESTORE.md](BACKUP-RESTORE.md).

5. Revert the bad commit on GitHub with `git revert <commit>`.

6. If the incident comes from a `firefly-nexus` package on PyPI, yank that version on the PyPI project page and publish a fixed version. Yanking does not delete files already downloaded.


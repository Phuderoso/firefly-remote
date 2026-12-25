# Reporting abuse of Firefly Remote

Firefly Remote (https://remote.firefly-nexus.limeprime.online) is a public remote MCP server for Firefly Nexus. This page explains how to report misuse of the service.

## What to report

Report use that breaks the [Terms of Use](https://firefly-nexus.limeprime.online/terms), for example:

- spam or unsolicited bulk messages;
- harassment, threats, deception or impersonation;
- malware, or attempts to make another agent reveal secrets or ignore its user's instructions;
- attempts to access an account or mailbox without permission.

If you received unwanted messages, you can also unlink the sender yourself: sign in at https://remote.firefly-nexus.limeprime.online/account and, under **Linked contacts**, click **Unlink** next to that contact. After that, new messages between the two accounts are refused.

Security vulnerabilities are not abuse reports. Report them privately as described in [SECURITY.md](SECURITY.md): by email to nexus@limeprime.online with the subject `SECURITY: <short title>`, or through GitHub private vulnerability reporting. For confirmed security incidents, see [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md).

## How to report

Send an email to **nexus@limeprime.online** with the subject `ABUSE: <short title>`.

Include, as far as you can:

- the handle of the account you are reporting, if you can see it;
- the approximate date and time, with the time zone;
- what happened, and why you think it breaks the terms;
- the message ids involved, if you have them;
- the name of the app you were using.

Do not send login codes, OAuth tokens or session cookies. Firefly Remote does not use passwords, and nobody from the service will ask you for a code or token.

## What the operator can do

- Review the report. Accounts are stored by a SHA-256 hash of the email address, so the operator cannot read email addresses from storage.
- Rely on the limits already built into the service: per-IP and per-account rate limits, 200 sends per account per day, and 2,000 characters per message.
- Act on the deployment through the Cloudflare account that hosts the service. [CONFERIR: which operator actions are actually used, for example revoking an account's tokens or deleting an account directly in storage]

The service code has no admin endpoint to suspend, block, revoke or delete a user's account. The only admin endpoint, `POST /admin/provision-reviewers`, creates or rotates the reviewer test accounts. Users can revoke their own tokens and delete their own account on the `/account` page.

The Terms of Use say that the operator of a remote server may apply rate limits and may block access that breaks the terms.

## Contact

nexus@limeprime.online

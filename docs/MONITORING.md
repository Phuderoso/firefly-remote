# Monitoring — Firefly Remote

## Inside the Worker

A Cron Trigger runs every 15 minutes (`wrangler.toml`, `[triggers]`). It calls the same storage check as `GET /health`.

When the result changes from ok to degraded, the Worker tries to send an email through the `ALERT_MAIL` binding to `ALERT_EMAIL_TO`. It sends a recovery email when the result returns to ok.

This alert is not active in production today:

- The deployed Worker has no `ALERT_MAIL` binding and no `ALERT_EMAIL_TO` variable.
- The only verified Email Routing destination address is the mailbox that `nexus@limeprime.online` forwards to. `nexus@limeprime.online` itself is not a verified destination address, and a Worker can only send to a verified destination.

Until that binding exists, the cron still writes a structured log line `monitor_check`.

A cron inside the Worker cannot report that the Worker itself is down, because it does not run if the Worker cannot start.

## Outside the Worker

`.github/workflows/uptime.yml` requests `https://remote.firefly-nexus.limeprime.online/health` every 15 minutes. If the response is not HTTP 200, the workflow fails. GitHub notifies the repository owner through its own notification settings. It does not send mail to `nexus@limeprime.online`.

`GET /status` is a public HTML page with the same check, the version, and the time of the check.

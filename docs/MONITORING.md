# Monitoring — Firefly Remote

## Inside the Worker

A Cron Trigger runs every 15 minutes (`wrangler.toml`, `[triggers]`). It calls the same storage check as `GET /health`.

When the result changes from ok to degraded, the Worker tries to send an email through the `ALERT_MAIL` binding to the destination in the Worker secret `ALERT_EMAIL_TO`. It sends a recovery email when the result returns to ok.

The last observed status is stored in the coordinator Durable Object (`monitor_state`), not in the Cache API. The status is written only after a required alert email is sent successfully. If sending fails, the previous status is kept and the next cron run retries the alert.

A cron inside the Worker cannot report that the Worker itself is down, because it does not run if the Worker cannot start.

## Alert email setup

`wrangler.toml` binds `ALERT_MAIL` as a `send_email` binding. The destination address is **not** stored in `wrangler.toml`. Set it as a secret after the destination mailbox is verified in Cloudflare Email Routing / Email Service:

1. In the Cloudflare dashboard, open **Email Service** (or Email Routing) for the account and add the operator mailbox as a destination address. Complete the verification message Cloudflare sends to that mailbox. On the Workers Free plan, a Worker can send only to a verified destination. `nexus@limeprime.online` is a forwarded alias and is not itself a verified destination unless that exact address is verified.
2. Confirm the sending domain `limeprime.online` can send from `login@limeprime.online` (the Worker uses `LOGIN_EMAIL_ADDRESS` as the From address).
3. Store the destination as a secret (do not put it in `[vars]`):

```bash
npx wrangler secret put ALERT_EMAIL_TO
```

Enter the verified destination address when prompted.

4. Deploy the Worker so the `ALERT_MAIL` binding is live:

```bash
npx wrangler deploy
```

5. Confirm the next health transition can send mail: watch Worker logs for `monitor_check`. A missing binding or secret logs `monitor_alert_not_sent`. A failed send logs `monitor_alert_failed` and leaves `monitor_state` unchanged so the following cron retries.

Until `ALERT_EMAIL_TO` is set, the cron still writes the structured log line `monitor_check`. Quota alerts in the Worker use the same binding and secret.

## Outside the Worker

`.github/workflows/uptime.yml` requests `https://remote.firefly-nexus.limeprime.online/health`. If the response is not HTTP 200, the workflow fails. GitHub notifies the repository owner through its own notification settings. It does not send mail to `nexus@limeprime.online`.

The workflow file asks for a run every 15 minutes. GitHub scheduled workflows are best-effort and in practice often start only every 4–10 hours, so they are not a reliable uptime check.

### Recommended free external monitor: UptimeRobot

Use [UptimeRobot](https://uptimerobot.com/) on the Free plan (no credit card). As of 2026 the Free plan includes 50 monitors and a 5-minute check interval, with email alerts.

1. Create a free account at [https://uptimerobot.com/](https://uptimerobot.com/) and sign in.
2. Click **Add New Monitor**.
3. Set **Monitor Type** to **Keyword** (preferred) or **HTTP(s)**.
4. Set **URL** to `https://remote.firefly-nexus.limeprime.online/health`.
5. For a keyword monitor, set the keyword to `"status":"ok"` and alert when the keyword is **not** present. `/health` returns HTTP 503 when coordinator storage fails, and the JSON `status` field is `degraded`.
6. Set the interval to 5 minutes (the Free plan minimum).
7. Add the operator mailbox as an alert contact and enable email notifications for down and up events.
8. Save the monitor and confirm the dashboard shows **Up**.

Keep the GitHub Actions workflow as a secondary check. Rely on UptimeRobot for detection within minutes, and on the Worker cron plus alert email for storage degradation while the Worker is still running.

`GET /status` is a public HTML page with the same check, the version, and the time of the check.

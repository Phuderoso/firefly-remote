// Public health/status pages, security.txt, uptime monitor and operator backup helpers.
// Kept in a separate module so the route additions in index.ts stay small.

import type { Env } from "./types";

// Verbatim copy of .well-known/security.txt (Pip). A test checks the two stay identical.
export const SECURITY_TXT = [
  "Contact: mailto:nexus@limeprime.online",
  "Expires: 2027-12-24T00:00:00.000Z",
  "Preferred-Languages: en, pt",
  "Canonical: https://firefly-nexus.limeprime.online/.well-known/security.txt",
  "Policy: https://github.com/Phuderoso/firefly-nexus-plugin/blob/main/SECURITY.md",
  "",
].join("\n");

export interface HealthReport {
  ok: boolean;
  service: "firefly-remote";
  status: "ok" | "degraded";
  version: string;
  checks: { coordinator_storage: "ok" | "error" };
  checked_at: string;
  mcp_endpoint: string;
  account_portal: string;
}

function coordinatorStub(env: Env): DurableObjectStub {
  return env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
}

function accountStub(env: Env, accountId: string): DurableObjectStub {
  return env.ACCOUNTS.get(env.ACCOUNTS.idFromName("acct:" + accountId));
}

async function rpc<T>(stub: DurableObjectStub, action: string, body: Record<string, unknown> = {}): Promise<T> {
  const resp = await stub.fetch("https://do/rpc/" + action, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await resp.json()) as T;
}

// Reads from the coordinator's SQLite storage, so a storage failure shows up as degraded.
export async function buildHealthReport(env: Env): Promise<HealthReport> {
  const origin = (env.CANONICAL_ORIGIN || "https://remote.firefly-nexus.limeprime.online").replace(/\/+$/, "");
  let storageOk = false;
  try {
    const res = await coordinatorStub(env).fetch("https://do/rpc/getUsage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    if (res.ok) {
      const data = (await res.json()) as Record<string, unknown>;
      storageOk = typeof data.day === "string";
    }
  } catch {
    storageOk = false;
  }
  return {
    ok: storageOk,
    service: "firefly-remote",
    status: storageOk ? "ok" : "degraded",
    version: env.SERVER_VERSION || "0.3.4",
    checks: { coordinator_storage: storageOk ? "ok" : "error" },
    checked_at: new Date().toISOString(),
    mcp_endpoint: origin + "/mcp",
    account_portal: origin + "/account",
  };
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string);
}

export function renderStatusPage(h: HealthReport): string {
  const label = h.ok ? "Operational" : "Degraded";
  const color = h.ok ? "#0b6b2e" : "#9a3412";
  const parts = [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    "<title>Status - Firefly Remote</title>",
    "<style>",
    "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:640px;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fff;line-height:1.5}",
    "h1{font-size:1.6rem}",
    ".status{font-weight:700;color:" + color + "}",
    "table{border-collapse:collapse;width:100%}",
    "th,td{text-align:left;border-bottom:1px solid #767676;padding:.4rem .3rem}",
    "a{color:#0b4f9c}",
    "footer{margin-top:2rem;font-size:.9rem}",
    "</style>",
    "</head>",
    "<body>",
    "<main>",
    "<h1>Firefly Remote status</h1>",
    '<p>Current state: <span class="status">' + label + "</span></p>",
    "<table>",
    "<caption>Latest check</caption>",
    "<tbody>",
    '<tr><th scope="row">Service</th><td>firefly-remote</td></tr>',
    '<tr><th scope="row">Version</th><td>' + escapeHtml(h.version) + "</td></tr>",
    '<tr><th scope="row">Storage check</th><td>' + (h.checks.coordinator_storage === "ok" ? "OK" : "Error") + "</td></tr>",
    '<tr><th scope="row">Checked at (UTC)</th><td>' + escapeHtml(h.checked_at) + "</td></tr>",
    "</tbody>",
    "</table>",
    '<p>Machine-readable check: <a href="/health">/health</a>.</p>',
    "</main>",
    "<footer>",
    '<p>Problems or security reports: <a href="mailto:nexus@limeprime.online">nexus@limeprime.online</a>. <a href="/.well-known/security.txt">security.txt</a>.</p>',
    "</footer>",
    "</body>",
    "</html>",
    "",
  ];
  return parts.join("\n");
}

// ---- Uptime monitor (Cron Trigger) ----

async function sendMonitorMail(env: Env, subject: string, text: string): Promise<boolean> {
  if (!env.ALERT_MAIL || !env.ALERT_EMAIL_TO) {
    console.log(JSON.stringify({ event: "monitor_alert_not_sent", reason: "alert_mail_not_configured", subject }));
    return false;
  }
  try {
    await env.ALERT_MAIL.send({
      from: env.LOGIN_EMAIL_ADDRESS || "login@limeprime.online",
      to: env.ALERT_EMAIL_TO,
      subject,
      text,
    });
    return true;
  } catch (err) {
    console.log(JSON.stringify({ event: "monitor_alert_failed", error: err instanceof Error ? err.message : "unknown" }));
    return false;
  }
}

async function readMonitorState(env: Env): Promise<string> {
  try {
    const stored = await rpc<{ status?: string }>(coordinatorStub(env), "getMonitorState");
    return stored.status === "degraded" ? "degraded" : "ok";
  } catch {
    return "ok";
  }
}

async function writeMonitorState(env: Env, status: string): Promise<void> {
  await rpc(coordinatorStub(env), "setMonitorState", { status });
}

// Runs on the Cron Trigger. Emails on a state change (ok -> degraded, degraded -> ok).
// Last status lives in coordinator SQLite so a Worker restart cannot drop it.
// A transition is recorded only after the alert email is sent, so a failed send is retried.
export async function runMonitor(env: Env): Promise<{ status: string; alerted: boolean }> {
  const report = await buildHealthReport(env);
  const prev = await readMonitorState(env);
  let alerted = false;
  const needsDegradedAlert = report.status === "degraded" && prev !== "degraded";
  const needsRecoveryAlert = report.status === "ok" && prev === "degraded";
  if (needsDegradedAlert) {
    alerted = await sendMonitorMail(
      env,
      "[Firefly Remote] Health check degraded",
      "The Firefly Remote health check failed at " + report.checked_at + ".\nStorage check: " + report.checks.coordinator_storage + ".\nVersion: " + report.version + ".\nSee https://remote.firefly-nexus.limeprime.online/status\n",
    );
    if (!alerted) {
      console.log(JSON.stringify({ event: "monitor_check", status: report.status, previous: prev, alerted: false, retry: true }));
      return { status: report.status, alerted: false };
    }
  } else if (needsRecoveryAlert) {
    alerted = await sendMonitorMail(
      env,
      "[Firefly Remote] Health check recovered",
      "The Firefly Remote health check is OK again at " + report.checked_at + ".\nVersion: " + report.version + ".\n",
    );
    if (!alerted) {
      console.log(JSON.stringify({ event: "monitor_check", status: report.status, previous: prev, alerted: false, retry: true }));
      return { status: report.status, alerted: false };
    }
  }
  try {
    await writeMonitorState(env, report.status);
  } catch (err) {
    console.log(JSON.stringify({ event: "monitor_state_write_failed", error: err instanceof Error ? err.message : "unknown" }));
  }
  console.log(JSON.stringify({ event: "monitor_check", status: report.status, previous: prev, alerted }));
  return { status: report.status, alerted };
}

// ---- Operator backup helpers (admin only, see docs/BACKUP-RESTORE.md) ----

export async function adminAuthorized(request: Request, env: Env): Promise<boolean> {
  const expected = env.ADMIN_SECRET || env.ADMIN_PROVISION_SECRET || "";
  const provided = request.headers.get("X-Admin-Secret") || "";
  if (!expected || !provided) return false;
  const enc = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(expected)),
    crypto.subtle.digest("SHA-256", enc.encode(provided)),
  ]);
  const ua = new Uint8Array(a);
  const ub = new Uint8Array(b);
  let diff = 0;
  for (let i = 0; i < ua.length; i++) diff |= ua[i] ^ ub[i];
  return diff === 0;
}

// Records the current PITR bookmark of the coordinator and of every account object.
// Bookmarks are recovery handles, not data; nothing is copied out of Cloudflare.
export async function recordBookmarks(env: Env): Promise<unknown> {
  const coord = coordinatorStub(env);
  const ids = await rpc<{ account_ids?: string[] }>(coord, "listAccountIds");
  const coordinator = await rpc<Record<string, unknown>>(coord, "pitrCurrentBookmark");
  const accounts: Record<string, unknown> = {};
  for (const id of ids.account_ids ?? []) {
    accounts[id] = await rpc<Record<string, unknown>>(accountStub(env, id), "pitrCurrentBookmark");
  }
  return { recorded_at: new Date().toISOString(), coordinator, accounts };
}

export const RESTORE_CONFIRM = "restore";
export const RESTORE_TEST_ACCOUNT_ID = "acct_restore_drill";
export const RESTORE_TEST_HANDLE = "restore-drill";

async function restoreRpc(
  stub: DurableObjectStub,
  bookmark: string,
): Promise<{ ok?: boolean; undo_bookmark?: string; error?: string; aborted?: boolean; detail?: string }> {
  try {
    const resp = await stub.fetch("https://do/rpc/pitrRestore", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ bookmark }),
    });
    const text = await resp.text();
    if (!text) return { aborted: true };
    try {
      return JSON.parse(text) as { ok?: boolean; undo_bookmark?: string; error?: string; detail?: string };
    } catch {
      // ctx.abort() tears down the Durable Object session; a truncated or empty
      // body after the restore was scheduled is treated as success.
      return { aborted: true };
    }
  } catch {
    return { aborted: true };
  }
}

export async function restoreObject(
  env: Env,
  body: { target?: string; account_id?: string; bookmark?: string; at?: string; confirm?: unknown },
): Promise<{ status: number; body: unknown }> {
  if (body.confirm !== true && body.confirm !== RESTORE_CONFIRM) {
    return {
      status: 400,
      body: { error: "confirmation_required", error_description: 'set confirm to true or "restore"' },
    };
  }

  let stub: DurableObjectStub;
  if (body.target === "coordinator") stub = coordinatorStub(env);
  else if (body.target === "account" && typeof body.account_id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(body.account_id)) {
    const found = await rpc<{ found: boolean; account_id?: string }>(coordinatorStub(env), "adminResolveAccount", {
      account_id: body.account_id,
    });
    if (!found.found || !found.account_id) {
      return { status: 404, body: { error: "account_not_found" } };
    }
    stub = accountStub(env, found.account_id);
  } else {
    return { status: 400, body: { error: "invalid_target" } };
  }

  // Capture the undo bookmark before restore. The Durable Object abort that
  // applies PITR usually drops the restore response, so this is the reliable undo handle.
  const current = await rpc<{ bookmark?: string; error?: string }>(stub, "pitrCurrentBookmark");
  if (!current.bookmark) return { status: 501, body: current };

  let bookmark = typeof body.bookmark === "string" ? body.bookmark : "";
  if (!bookmark && typeof body.at === "string") {
    const t = Date.parse(body.at);
    if (Number.isNaN(t)) return { status: 400, body: { error: "invalid_at" } };
    const r = await rpc<{ bookmark?: string }>(stub, "pitrBookmarkForTime", { time: t });
    if (!r.bookmark) return { status: 501, body: r };
    bookmark = r.bookmark;
  }
  if (!bookmark) return { status: 400, body: { error: "bookmark_or_at_required" } };

  const r = await restoreRpc(stub, bookmark);
  if (r.aborted || r.ok) {
    return {
      status: 200,
      body: {
        ok: true,
        undo_bookmark: r.undo_bookmark || current.bookmark,
        restored_to: bookmark,
        abort_treated_as_success: Boolean(r.aborted),
      },
    };
  }
  return { status: 501, body: r };
}

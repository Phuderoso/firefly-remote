#!/usr/bin/env node
/**
 * Production-capable restore drill for one dedicated Durable Object.
 *
 * Creates `acct_restore_drill` / handle `restore-drill`, which is not a reviewer
 * account and is not the coordinator. Writes a profile marker, records a
 * bookmark, changes the marker, restores that account only, verifies the
 * marker, then deletes the test account.
 *
 * Does not restore the coordinator, reviewer-a, reviewer-b, or any user account.
 *
 * Usage (after this branch is deployed):
 *   BASE=https://remote.firefly-nexus.limeprime.online \
 *   ADMIN_SECRET=... \
 *   node scripts/restore-pitr-drill.mjs
 *
 * ADMIN_PROVISION_SECRET is accepted when ADMIN_SECRET is unset.
 * The local Workers runtime does not implement PITR; this script is for a
 * deployed Worker. It never runs as part of `npm test`.
 */
const base = (process.env.BASE || "").replace(/\/+$/, "");
const adminSecret = process.env.ADMIN_SECRET || process.env.ADMIN_PROVISION_SECRET || "";
const ACCOUNT_ID = "acct_restore_drill";
const HANDLE = "restore-drill";
const BEFORE = "restore-drill-before";
const AFTER = "restore-drill-after";

if (!base) {
  console.error("Set BASE to the Worker origin. This script does not default to production.");
  process.exit(1);
}
if (!adminSecret) {
  console.error("Set ADMIN_SECRET or ADMIN_PROVISION_SECRET.");
  process.exit(1);
}

async function admin(path, body) {
  const resp = await fetch(base + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Admin-Secret": adminSecret,
    },
    body: JSON.stringify(body ?? {}),
  });
  const text = await resp.text();
  let json = {};
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = { raw: text };
  }
  return { status: resp.status, json };
}

async function mcp(token, name, args = {}) {
  const resp = await fetch(base + "/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
  });
  const json = await resp.json();
  const text = json?.result?.content?.[0]?.text;
  let data = json;
  if (typeof text === "string") {
    try {
      data = JSON.parse(text);
    } catch {
      data = { text };
    }
  }
  return { status: resp.status, isError: Boolean(json?.result?.isError), data };
}

async function selfRole(token) {
  const listed = await mcp(token, "list_participants");
  const self = (listed.data?.participants || []).find((p) => p.name === HANDLE);
  return self?.role ?? null;
}

async function cleanup() {
  const del = await admin("/admin/restore-test-account/delete", {});
  if (del.status !== 200) {
    console.error("Cleanup failed:", del.status, del.json);
    return false;
  }
  return true;
}

async function main() {
  let created = false;
  try {
    const createdRes = await admin("/admin/restore-test-account", { mint_token: true });
    if (createdRes.status !== 200 || !createdRes.json.token) {
      throw new Error("create test account failed: " + createdRes.status + " " + JSON.stringify(createdRes.json));
    }
    created = true;
    if (createdRes.json.account_id !== ACCOUNT_ID || createdRes.json.handle !== HANDLE) {
      throw new Error("unexpected test account identity");
    }
    const token = createdRes.json.token;

    const wrote = await mcp(token, "update_profile", { role: BEFORE });
    if (wrote.isError || wrote.data?.role !== BEFORE) {
      throw new Error("failed to write marker: " + JSON.stringify(wrote.data));
    }

    const bookmarks = await admin("/admin/backup-bookmarks", {});
    const accountBookmark = bookmarks.json?.accounts?.[ACCOUNT_ID]?.bookmark;
    if (!accountBookmark) {
      throw new Error(
        "no PITR bookmark for the test account (local runtime does not implement PITR): " +
          JSON.stringify(bookmarks.json?.accounts?.[ACCOUNT_ID] ?? bookmarks.json),
      );
    }

    const changed = await mcp(token, "update_profile", { role: AFTER });
    if (changed.isError || changed.data?.role !== AFTER) {
      throw new Error("failed to change marker: " + JSON.stringify(changed.data));
    }
    if ((await selfRole(token)) !== AFTER) {
      throw new Error("marker did not change before restore");
    }

    const restored = await admin("/admin/restore", {
      target: "account",
      account_id: ACCOUNT_ID,
      bookmark: accountBookmark,
      confirm: "restore",
    });
    if (restored.status !== 200 || !restored.json?.undo_bookmark) {
      throw new Error("restore failed: " + restored.status + " " + JSON.stringify(restored.json));
    }

    // Restore applies on the next Durable Object session.
    await new Promise((r) => setTimeout(r, 500));
    const role = await selfRole(token);
    if (role !== BEFORE) {
      throw new Error("restore verification failed: expected role " + BEFORE + ", got " + role);
    }

    console.log(
      JSON.stringify(
        {
          ok: true,
          account_id: ACCOUNT_ID,
          restored_to: accountBookmark,
          undo_bookmark: restored.json.undo_bookmark,
          verified_role: role,
        },
        null,
        2,
      ),
    );
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    process.exitCode = 1;
  } finally {
    if (created) {
      const cleaned = await cleanup();
      if (!cleaned) process.exitCode = 1;
    }
  }
}

await main();

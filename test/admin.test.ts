import { describe, it, expect } from "vitest";
import { SELF, env } from "cloudflare:test";
import { sha256Base64Url, sha256Hex, randomTokenHex } from "../src/crypto";

const ORIGIN = "https://remote.firefly-nexus.limeprime.online";
const ADMIN = "test-admin-secret-for-unit-tests";

function extractCookie(resp: Response, name: string): string {
  const m = (resp.headers.get("Set-Cookie") || "").match(new RegExp(name + "=([^;]+)"));
  return m ? decodeURIComponent(m[1]) : "";
}

function coord() {
  return env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
}

async function coordRpc<T>(action: string, body: Record<string, unknown> = {}): Promise<T> {
  const r = await coord().fetch("https://do/rpc/" + action, { method: "POST", body: JSON.stringify(body) });
  return (await r.json()) as T;
}

async function startLogin(ip: string) {
  const lp = await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": ip } });
  const lsc = extractCookie(lp, "__Host-ff_login");
  const code = (await lp.text()).match(/firefly-login-([0-9a-f]{64})/)![1];
  return { lsc, code };
}

async function completeLogin(lsc: string, ip: string) {
  return SELF.fetch(ORIGIN + "/login/complete", {
    method: "POST",
    headers: { Accept: "application/json", Cookie: "__Host-ff_login=" + encodeURIComponent(lsc), "CF-Connecting-IP": ip },
  });
}

async function loginSession(email: string, ip: string) {
  const { lsc, code } = await startLogin(ip);
  const v = await coordRpc<{ ok: boolean }>("verifyInboundEmailLogin", { codeHash: await sha256Hex(code), emailHash: await sha256Hex(email.toLowerCase()) });
  expect(v.ok).toBe(true);
  const comp = await completeLogin(lsc, ip);
  return { status: comp.status, sessionCookie: extractCookie(comp, "__Host-ff_session"), body: (await comp.json()) as { handle?: string; error?: string } };
}

async function authorizeApp(sessionCookie: string, ip: string) {
  const reg = await SELF.fetch(ORIGIN + "/register", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify({ client_name: "Admin Test App", redirect_uris: ["https://client.example/cb"] }),
  });
  const { client_id } = (await reg.json()) as { client_id: string };
  const verifier = randomTokenHex(32);
  const q = new URLSearchParams({
    client_id,
    redirect_uri: "https://client.example/cb",
    response_type: "code",
    code_challenge: await sha256Base64Url(verifier),
    code_challenge_method: "S256",
  });
  const g = await SELF.fetch(ORIGIN + "/authorize?" + q, { headers: { Cookie: "__Host-ff_session=" + sessionCookie } });
  const csrf = (await g.text()).match(/name="csrf_token" value="([^"]+)"/)![1];
  const p = await SELF.fetch(ORIGIN + "/authorize", {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: "__Host-ff_session=" + sessionCookie },
    body: new URLSearchParams({ ...Object.fromEntries(q), csrf_token: csrf, decision: "approve" }),
  });
  const code = new URL(p.headers.get("Location")!).searchParams.get("code")!;
  const t = await SELF.fetch(ORIGIN + "/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": ip },
    body: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier, client_id, redirect_uri: "https://client.example/cb" }),
  });
  expect(t.status).toBe(200);
  return ((await t.json()) as { access_token: string; refresh_token: string });
}

async function mcpStatus(token: string, ip: string) {
  const r = await SELF.fetch(ORIGIN + "/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + token, "CF-Connecting-IP": ip },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  });
  return r.status;
}

async function accountStatus(sessionCookie: string) {
  const r = await SELF.fetch(ORIGIN + "/account", { redirect: "manual", headers: { Cookie: "__Host-ff_session=" + sessionCookie } });
  return r.status;
}

async function admin(action: string, body: Record<string, unknown>, secret: string | null = ADMIN) {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (secret !== null) headers["X-Admin-Secret"] = secret;
  return SELF.fetch(ORIGIN + "/admin/accounts/" + action, { method: "POST", headers, body: JSON.stringify(body) });
}

async function accountIdOf(handle: string) {
  const s = await coordRpc<{ accounts: Array<{ account_id: string; handle: string }> }>("debugStorageStats");
  return s.accounts.find((a) => a.handle === handle)!.account_id;
}

describe("Admin abuse handling (/admin/accounts/*)", () => {
  it("rejects missing or wrong admin secret", async () => {
    expect((await admin("suspend", { account_id: "acct_none" }, null)).status).toBe(401);
    expect((await admin("suspend", { account_id: "acct_none" }, "wrong-secret")).status).toBe(401);
    expect((await admin("delete", { account_id: "acct_none" }, ADMIN + "x")).status).toBe(401);
  });

  it("validates the target selector and returns 404 for unknown accounts", async () => {
    expect((await admin("suspend", {})).status).toBe(400);
    expect((await admin("suspend", { account_id: "a", email_hash: "b".repeat(64) })).status).toBe(400);
    expect((await admin("suspend", { email_hash: "not-a-hash" })).status).toBe(400);
    expect((await admin("reactivate", { account_id: "acct_does_not_exist" })).status).toBe(404);
    const g = await SELF.fetch(ORIGIN + "/admin/accounts/suspend", { headers: { "X-Admin-Secret": ADMIN } });
    expect(g.status).toBe(404);
  });

  it("suspends by account_id (tokens revoked, sessions ended, login blocked) and reactivates", async () => {
    const ip = "203.0.113.211";
    const email = "admin-suspend@example.com";
    const l = await loginSession(email, ip);
    expect(l.status).toBe(200);
    const tok = await authorizeApp(l.sessionCookie, ip);
    expect(await mcpStatus(tok.access_token, ip)).toBe(200);
    expect(await accountStatus(l.sessionCookie)).toBe(200);
    const accountId = await accountIdOf(l.body.handle!);

    const s = await admin("suspend", { account_id: accountId });
    expect(s.status).toBe(200);
    const sj = (await s.json()) as { ok: boolean; suspended: boolean; account_id: string };
    expect(sj.suspended).toBe(true);
    expect(sj.account_id).toBe(accountId);

    expect(await mcpStatus(tok.access_token, ip)).toBe(401);
    expect(await accountStatus(l.sessionCookie)).toBe(302);
    const refresh = await SELF.fetch(ORIGIN + "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": ip },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tok.refresh_token }),
    });
    expect(refresh.status).toBe(400);

    // Login blocked while suspended
    const again = await loginSession(email, ip);
    expect(again.status).toBe(403);
    expect(again.body.error).toBe("account_suspended");

    const re = await admin("reactivate", { account_id: accountId });
    expect(re.status).toBe(200);
    expect(((await re.json()) as { suspended: boolean }).suspended).toBe(false);
    // Old tokens stay revoked after reactivation; a fresh login works.
    expect(await mcpStatus(tok.access_token, ip)).toBe(401);
    const fresh = await loginSession(email, ip);
    expect(fresh.status).toBe(200);
    expect(await accountStatus(fresh.sessionCookie)).toBe(200);
    const tok2 = await authorizeApp(fresh.sessionCookie, ip);
    expect(await mcpStatus(tok2.access_token, ip)).toBe(200);
  });

  it("suspends and deletes by email hash", async () => {
    const ip = "203.0.113.212";
    const email = "admin-emailhash@example.com";
    const emailHash = await sha256Hex(email);
    const l = await loginSession(email, ip);
    expect(l.status).toBe(200);
    const tok = await authorizeApp(l.sessionCookie, ip);
    const accountId = await accountIdOf(l.body.handle!);

    const s = await admin("suspend", { email_hash: emailHash });
    expect(s.status).toBe(200);
    expect(((await s.json()) as { account_id: string }).account_id).toBe(accountId);
    expect(await mcpStatus(tok.access_token, ip)).toBe(401);

    const d = await admin("delete", { email_hash: emailHash });
    expect(d.status).toBe(200);
    expect(((await d.json()) as { account_deleted: boolean }).account_deleted).toBe(true);
    const stats = await coordRpc<{ accounts: Array<{ account_id: string }>; rateLimits: Array<{ bucket: string }> }>("debugStorageStats");
    expect(stats.accounts.some((a) => a.account_id === accountId)).toBe(false);
    expect(stats.rateLimits.some((r) => r.bucket.includes(accountId))).toBe(false);
    expect((await admin("delete", { email_hash: emailHash })).status).toBe(404);

    // Same email can register again as a new account after deletion.
    const fresh = await loginSession(email, ip);
    expect(fresh.status).toBe(200);
  });

  it("admin delete removes links on both sides", async () => {
    const ip = "203.0.113.213";
    const a = await loginSession("admin-link-a@example.com", ip);
    const b = await loginSession("admin-link-b@example.com", ip);
    const ta = await authorizeApp(a.sessionCookie, ip);
    const tb = await authorizeApp(b.sessionCookie, ip);
    const call = async (token: string, name: string, args: Record<string, unknown> = {}) =>
      (await SELF.fetch(ORIGIN + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + token, "CF-Connecting-IP": ip },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      })).text();
    const pageA = await (await SELF.fetch(ORIGIN + "/account", { headers: { Cookie: "__Host-ff_session=" + a.sessionCookie } })).text();
    const csrfA = pageA.match(/name="csrf_token" value="([^"]+)"/)![1];
    const inv = await SELF.fetch(ORIGIN + "/account/invites/create", {
      method: "POST",
      headers: { Accept: "application/json", Cookie: "__Host-ff_session=" + a.sessionCookie, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf_token: csrfA }),
    });
    const { invite_code, invite_id } = (await inv.json()) as { invite_code: string; invite_id: string };
    const pageB = await (await SELF.fetch(ORIGIN + "/account", { headers: { Cookie: "__Host-ff_session=" + b.sessionCookie } })).text();
    const csrfB = pageB.match(/name="csrf_token" value="([^"]+)"/)![1];
    const pres = await SELF.fetch(ORIGIN + "/account/invites/present", {
      method: "POST",
      headers: { Accept: "application/json", Cookie: "__Host-ff_session=" + b.sessionCookie, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf_token: csrfB, invite_code }),
    });
    expect(pres.status).toBe(200);
    const conf = await SELF.fetch(ORIGIN + "/account/invites/confirm", {
      method: "POST",
      headers: { Accept: "application/json", Cookie: "__Host-ff_session=" + a.sessionCookie, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf_token: csrfA, invite_id }),
    });
    expect(conf.status).toBe(200);
    expect(await call(tb.access_token, "list_participants")).toContain(a.body.handle!);

    const d = await admin("delete", { account_id: await accountIdOf(a.body.handle!) });
    expect(d.status).toBe(200);
    expect(await mcpStatus(ta.access_token, ip)).toBe(401);
    expect(await call(tb.access_token, "list_participants")).not.toContain(a.body.handle!);
  });
});

import { describe, it, expect } from "vitest";
import { SELF, env, runInDurableObject, runDurableObjectAlarm } from "cloudflare:test";
import { sha256Base64Url, sha256Hex, randomTokenHex, hmacSha256Utf8Hex } from "../src/crypto";

const ORIGIN = "https://remote.firefly-nexus.limeprime.online";
const TEST_IP_KEY = "test-rate-limit-ip-hmac-key-not-a-secret";

function extractCookie(resp: Response, name: string): string {
  const raw = resp.headers.get("Set-Cookie") || "";
  const m = raw.match(new RegExp(name + "=([^;]+)"));
  return m ? decodeURIComponent(m[1]) : "";
}

function coordStub() {
  return env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
}

async function coordRpc<T>(action: string, body: Record<string, unknown> = {}): Promise<T> {
  const r = await coordStub().fetch("https://do/rpc/" + action, { method: "POST", body: JSON.stringify(body) });
  return (await r.json()) as T;
}

interface Stats {
  accounts: Array<{ account_id: string; handle: string; is_reviewer: number }>;
  rateLimits: Array<{ bucket: string; reset_at: number }>;
  counts: { tokens: number; auth_codes: number; login_challenges: number; sessions: number; invites: number };
  alarm: number | null;
}

const stats = () => coordRpc<Stats>("debugStorageStats");

async function sqlExec(query: string, ...binds: unknown[]): Promise<Array<Record<string, unknown>>> {
  return runInDurableObject(coordStub(), (_inst: unknown, state: DurableObjectState) => state.storage.sql.exec(query, ...binds).toArray() as Array<Record<string, unknown>>);
}

async function loginSession(email: string, ip: string): Promise<{ sessionCookie: string; handle: string }> {
  const lp = await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": ip } });
  expect(lp.status).toBe(200);
  const lsc = extractCookie(lp, "__Host-ff_login");
  const code = (await lp.text()).match(/firefly-login-([0-9a-f]{64})/)![1];
  const v = await coordRpc<{ ok: boolean }>("verifyInboundEmailLogin", {
    codeHash: await sha256Hex(code),
    emailHash: await sha256Hex(email.toLowerCase()),
  });
  expect(v.ok).toBe(true);
  const comp = await SELF.fetch(ORIGIN + "/login/complete", {
    method: "POST",
    headers: { Accept: "application/json", Cookie: "__Host-ff_login=" + encodeURIComponent(lsc), "CF-Connecting-IP": ip },
  });
  expect(comp.status).toBe(200);
  return { sessionCookie: extractCookie(comp, "__Host-ff_session"), handle: ((await comp.json()) as { handle: string }).handle };
}

async function registerClient(name: string, ip: string): Promise<string> {
  const reg = await SELF.fetch(ORIGIN + "/register", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify({ client_name: name, redirect_uris: ["https://client.example/cb"] }),
  });
  expect(reg.status).toBe(201);
  return ((await reg.json()) as { client_id: string }).client_id;
}

async function authorizeApp(sessionCookie: string, clientId: string, ip: string): Promise<{ accessToken: string; clientId: string }> {
  const verifier = randomTokenHex(32);
  const challenge = await sha256Base64Url(verifier);
  const q = new URLSearchParams({
    client_id: clientId,
    redirect_uri: "https://client.example/cb",
    response_type: "code",
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "mcp",
  });
  const g = await SELF.fetch(ORIGIN + "/authorize?" + q, { headers: { Cookie: "__Host-ff_session=" + sessionCookie } });
  expect(g.status).toBe(200);
  const csrf = (await g.text()).match(/name="csrf_token" value="([^"]+)"/)![1];
  const p = await SELF.fetch(ORIGIN + "/authorize", {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: "__Host-ff_session=" + sessionCookie },
    body: new URLSearchParams({ ...Object.fromEntries(q), csrf_token: csrf, decision: "approve" }),
  });
  expect(p.status).toBe(302);
  const code = new URL(p.headers.get("Location")!).searchParams.get("code")!;
  const t = await SELF.fetch(ORIGIN + "/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": ip },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      client_id: clientId,
      redirect_uri: "https://client.example/cb",
    }),
  });
  expect(t.status).toBe(200);
  return { accessToken: ((await t.json()) as { access_token: string }).access_token, clientId };
}

async function mcpStatus(token: string, ip: string): Promise<number> {
  const r = await SELF.fetch(ORIGIN + "/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + token, "CF-Connecting-IP": ip },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  });
  return r.status;
}

async function accountPage(sessionCookie: string): Promise<string> {
  const r = await SELF.fetch(ORIGIN + "/account", { headers: { Cookie: "__Host-ff_session=" + sessionCookie } });
  expect(r.status).toBe(200);
  return r.text();
}

function csrfFrom(html: string): string {
  return html.match(/name="csrf_token" value="([^"]+)"/)![1];
}

async function sessionPost(path: string, sessionCookie: string, fields: Record<string, string>): Promise<Response> {
  return SELF.fetch(ORIGIN + path, {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      Cookie: "__Host-ff_session=" + sessionCookie,
    },
    body: new URLSearchParams(fields),
  });
}

describe("Privacy fixes (Lume findings P1-P4)", () => {
  it("P1: stores only HMAC-SHA256 of client IPs in rate_limits, capped to a few hours", async () => {
    const ip = "203.0.113.201";
    await SELF.fetch(ORIGIN + "/register", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
      body: JSON.stringify({ client_name: "P1", redirect_uris: ["https://client.example/cb"] }),
    });
    await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": ip } });
    const s = await stats();
    const buckets = s.rateLimits.map((r) => r.bucket);
    expect(buckets.some((b) => b.includes(ip))).toBe(false);
    const expected = "reg_ip:" + (await hmacSha256Utf8Hex(TEST_IP_KEY, ip));
    expect(buckets).toContain(expected);
    expect(buckets).toContain("login_ip:" + (await hmacSha256Utf8Hex(TEST_IP_KEY, ip)));
    for (const b of buckets.filter((b) => /^(reg_ip|login_ip|tok_ip|mcp_ip|rev_ip):/.test(b))) {
      expect(b.split(":")[1]).toMatch(/^[0-9a-f]{64}$/);
    }
    const now = Date.now();
    for (const r of s.rateLimits) expect(r.reset_at).toBeLessThanOrEqual(now + 2 * 60 * 60 * 1000 + 5000);
  });

  it("P1: purges expired rate-limit rows and legacy plain-text IP rows, opportunistically and by alarm", async () => {
    const now = Date.now();
    await sqlExec(`INSERT OR REPLACE INTO rate_limits (bucket, count, reset_at) VALUES ('mcp_ip:198.51.100.250', 3, ?)`, now - 1000);
    await sqlExec(`INSERT OR REPLACE INTO rate_limits (bucket, count, reset_at) VALUES ('reg_ip:198.51.100.251', 3, ?)`, now + 30000);
    await sqlExec(`INSERT OR REPLACE INTO rate_limits (bucket, count, reset_at) VALUES ('tok_ip:2001:db8::1', 3, ?)`, now + 30000);
    // Opportunistic: any rate-limit write purges.
    await coordRpc("rateLimit", { bucket: "reg_ip:203.0.113.202", limit: 10, windowMs: 60000 });
    let buckets = (await stats()).rateLimits.map((r) => r.bucket);
    expect(buckets).not.toContain("mcp_ip:198.51.100.250");
    expect(buckets).not.toContain("reg_ip:198.51.100.251");
    expect(buckets).not.toContain("tok_ip:2001:db8::1");

    // Alarm: expired row goes away with no request in between.
    await sqlExec(`INSERT OR REPLACE INTO rate_limits (bucket, count, reset_at) VALUES ('login_ip:198.51.100.252', 3, ?)`, now - 1000);
    expect((await stats()).alarm).not.toBeNull();
    expect(await runDurableObjectAlarm(coordStub())).toBe(true);
    buckets = (await stats()).rateLimits.map((r) => r.bucket);
    expect(buckets).not.toContain("login_ip:198.51.100.252");
    expect((await stats()).alarm).not.toBeNull(); // rescheduled
  });

  it("P2: deleting an account also deletes its rate_limits rows", async () => {
    const ip = "203.0.113.203";
    const { sessionCookie, handle } = await loginSession("p2-delete@example.com", ip);
    const clientId = await registerClient("P2 App", ip);
    const { accessToken } = await authorizeApp(sessionCookie, clientId, ip);
    expect(await mcpStatus(accessToken, ip)).toBe(200);
    const acct = (await stats()).accounts.find((a) => a.handle === handle)!;
    expect(acct).toBeDefined();
    const emailHash = await sha256Hex("p2-delete@example.com");
    let buckets = (await stats()).rateLimits.map((r) => r.bucket);
    expect(buckets).toContain("mcp_acct:" + acct.account_id);
    expect(buckets).toContain("tok_acct:" + acct.account_id);
    expect(buckets).toContain("email_acct:" + emailHash);

    const html = await accountPage(sessionCookie);
    const del = await sessionPost("/account/delete", sessionCookie, { csrf_token: csrfFrom(html) });
    expect(del.status).toBe(200);
    const body = (await del.json()) as { account_deleted: boolean; deleted_coordinator: { rate_limits: number } };
    expect(body.account_deleted).toBe(true);
    expect(body.deleted_coordinator.rate_limits).toBeGreaterThanOrEqual(3);

    buckets = (await stats()).rateLimits.map((r) => r.bucket);
    expect(buckets.filter((b) => b.includes(acct.account_id))).toEqual([]);
    expect(buckets).not.toContain("email_acct:" + emailHash);
  });

  it("P3: expired tokens, auth codes, login challenges, sessions and invites are purged by writes and by the alarm", async () => {
    const past = Date.now() - 1000;
    const seed = async (tag: string) => {
      await sqlExec(
        `INSERT OR REPLACE INTO tokens (token_hash, token_type, account_id, client_id, resource, scope, revoked, expires_at, created_at) VALUES (?, 'access', 'acct_x', 'cli_x', 'r', 'mcp', 0, ?, ?)`,
        "exp-tok-" + tag, past, past,
      );
      await sqlExec(
        `INSERT OR REPLACE INTO auth_codes (code_hash, client_id, account_id, redirect_uri, code_challenge, code_challenge_method, resource, scope, used, expires_at) VALUES (?, 'cli_x', 'acct_x', 'https://x', 'c', 'S256', 'r', 'mcp', 0, ?)`,
        "exp-code-" + tag, past,
      );
      await sqlExec(`INSERT OR REPLACE INTO login_challenges (session_id_hash, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?)`, "exp-ls-" + tag, "exp-lc-" + tag, past, past);
      await sqlExec(`INSERT OR REPLACE INTO sessions (session_hash, account_id, csrf_token, expires_at, created_at) VALUES (?, 'acct_x', 'c', ?, ?)`, "exp-sess-" + tag, past, past);
      await sqlExec(`INSERT OR REPLACE INTO invites (invite_hash, from_account_id, from_handle, state, expires_at, created_at) VALUES (?, 'acct_x', 'h', 'created', ?, ?)`, "exp-inv-" + tag, past, past);
    };
    const remaining = async (tag: string) => {
      const q = async (sql: string, v: string) => ((await sqlExec(sql, v))[0] as unknown as { c: number }).c;
      return {
        tokens: await q(`SELECT COUNT(*) AS c FROM tokens WHERE token_hash = ?`, "exp-tok-" + tag),
        codes: await q(`SELECT COUNT(*) AS c FROM auth_codes WHERE code_hash = ?`, "exp-code-" + tag),
        challenges: await q(`SELECT COUNT(*) AS c FROM login_challenges WHERE session_id_hash = ?`, "exp-ls-" + tag),
        sessions: await q(`SELECT COUNT(*) AS c FROM sessions WHERE session_hash = ?`, "exp-sess-" + tag),
        invites: await q(`SELECT COUNT(*) AS c FROM invites WHERE invite_hash = ?`, "exp-inv-" + tag),
      };
    };

    await seed("w");
    expect(await remaining("w")).toEqual({ tokens: 1, codes: 1, challenges: 1, sessions: 1, invites: 1 });
    // Opportunistic purge on a coordinator write (starting a login challenge).
    await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": "203.0.113.204" } });
    expect(await remaining("w")).toEqual({ tokens: 0, codes: 0, challenges: 0, sessions: 0, invites: 0 });

    await seed("a");
    expect(await remaining("a")).toEqual({ tokens: 1, codes: 1, challenges: 1, sessions: 1, invites: 1 });
    expect(await runDurableObjectAlarm(coordStub())).toBe(true);
    expect(await remaining("a")).toEqual({ tokens: 0, codes: 0, challenges: 0, sessions: 0, invites: 0 });
  });

  it("P4: /account lists connected apps and revokes one app at a time; revoke-all still works", async () => {
    const ip = "203.0.113.205";
    const { sessionCookie } = await loginSession("p4-apps@example.com", ip);
    const appA = await authorizeApp(sessionCookie, await registerClient("App Alpha", ip), ip);
    const appB = await authorizeApp(sessionCookie, await registerClient("App Beta", ip), ip);

    const page = await SELF.fetch(ORIGIN + "/account", { headers: { Cookie: "__Host-ff_session=" + sessionCookie } });
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("App Alpha");
    expect(html).toContain("App Beta");
    expect(html).toMatch(/authorized \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/);
    expect(html).toContain('action="/account/revoke-app"');
    expect(html).toContain('value="' + appA.clientId + '"');
    expect(html).toContain("Revoke all OAuth tokens");
    const csrf = csrfFrom(html);

    // CSRF required
    const noCsrf = await sessionPost("/account/revoke-app", sessionCookie, { client_id: appA.clientId });
    expect(noCsrf.status).toBe(403);
    const badCsrf = await sessionPost("/account/revoke-app", sessionCookie, { client_id: appA.clientId, csrf_token: "wrong" });
    expect(badCsrf.status).toBe(403);
    expect(await mcpStatus(appA.accessToken, ip)).toBe(200);

    const rv = await sessionPost("/account/revoke-app", sessionCookie, { client_id: appA.clientId, csrf_token: csrf });
    expect(rv.status).toBe(200);
    expect(await mcpStatus(appA.accessToken, ip)).toBe(401);
    expect(await mcpStatus(appB.accessToken, ip)).toBe(200);

    const html2 = await accountPage(sessionCookie);
    expect(html2).not.toContain("App Alpha");
    expect(html2).toContain("App Beta");

    const all = await sessionPost("/account/revoke-tokens", sessionCookie, { csrf_token: csrf });
    expect(all.status).toBe(200);
    expect(await mcpStatus(appB.accessToken, ip)).toBe(401);
  });

  it("P4: revoking an app never touches another account's tokens for the same client", async () => {
    const ip = "203.0.113.206";
    const shared = await registerClient("Shared App", ip);
    const u1 = await loginSession("p4-u1@example.com", ip);
    const u2 = await loginSession("p4-u2@example.com", ip);
    const t1 = await authorizeApp(u1.sessionCookie, shared, ip);
    const t2 = await authorizeApp(u2.sessionCookie, shared, ip);
    const csrf = csrfFrom(await accountPage(u1.sessionCookie));
    const rv = await sessionPost("/account/revoke-app", u1.sessionCookie, { client_id: shared, csrf_token: csrf });
    expect(rv.status).toBe(200);
    expect(await mcpStatus(t1.accessToken, ip)).toBe(401);
    expect(await mcpStatus(t2.accessToken, ip)).toBe(200);
  });

  it("CSP: /account and login pages send a strict Content-Security-Policy without inline script or style", async () => {
    const lp = await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": "203.0.113.207" } });
    const lcsp = lp.headers.get("Content-Security-Policy") || "";
    expect(lcsp).toContain("default-src 'self'");
    expect(lcsp).toContain("frame-ancestors 'none'");
    expect(lcsp).not.toContain("unsafe-inline");
    const lhtml = await lp.text();
    expect(lhtml).not.toMatch(/<script/i);
    expect(lhtml).not.toMatch(/style=/i);
    expect(lhtml).not.toMatch(/<style/i);

    const { sessionCookie } = await loginSession("csp-user@example.com", "203.0.113.208");
    const ap = await SELF.fetch(ORIGIN + "/account", { headers: { Cookie: "__Host-ff_session=" + sessionCookie } });
    const acsp = ap.headers.get("Content-Security-Policy") || "";
    expect(acsp).toContain("default-src 'self'");
    expect(acsp).toContain("frame-ancestors 'none'");
    expect(acsp).not.toContain("unsafe-inline");
    const ahtml = await ap.text();
    expect(ahtml).not.toMatch(/<script/i);
    expect(ahtml).not.toMatch(/style=/i);
    expect(ahtml).toContain('href="/assets/firefly-remote.css"');

    // Login page shown by /authorize to a signed-out browser
    const cid = await registerClient("CSP", "203.0.113.207");
    const az = await SELF.fetch(
      ORIGIN + "/authorize?" + new URLSearchParams({ client_id: cid, redirect_uri: "https://client.example/cb", response_type: "code", code_challenge: "a".repeat(43), code_challenge_method: "S256" }),
      { headers: { "CF-Connecting-IP": "203.0.113.207" } },
    );
    expect(az.status).toBe(200);
    expect(az.headers.get("Content-Security-Policy") || "").toContain("frame-ancestors 'none'");

    const css = await SELF.fetch(ORIGIN + "/assets/firefly-remote.css");
    expect(css.status).toBe(200);
    expect(css.headers.get("Content-Type")).toContain("text/css");
  });
});

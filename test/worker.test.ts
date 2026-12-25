import { describe, it, expect } from "vitest";
import { SELF, env } from "cloudflare:test";
import { sha256Base64Url, sha256Hex, randomTokenHex } from "../src/crypto";

const ORIGIN = "https://remote.firefly-nexus.limeprime.online";

function extractCookie(resp: Response, name: string): string {
  const raw = resp.headers.get("Set-Cookie") || "";
  const re = new RegExp(name + "=([^;]+)");
  const m = raw.match(re);
  return m ? decodeURIComponent(m[1]) : "";
}

async function mcpCall(token: string, method: string, params: Record<string, unknown> = {}, ip = "198.51.100.1") {
  return SELF.fetch(ORIGIN + "/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
      "CF-Connecting-IP": ip,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
}

async function createAccountViaEmailLogin(email: string, ip: string): Promise<{
  sessionCookie: string;
  accessToken: string;
  refreshToken: string;
  handle: string;
}> {
  // 1. Start login challenge
  const loginPage = await SELF.fetch(ORIGIN + "/login", {
    headers: { "CF-Connecting-IP": ip },
  });
  expect(loginPage.status).toBe(200);
  const loginSessionCookie = extractCookie(loginPage, "__Host-ff_login");
  const html = await loginPage.text();
  const codeMatch = html.match(/firefly-login-([0-9a-f]{64})/);
  expect(codeMatch).not.toBeNull();
  const loginCode = codeMatch![1];

  // 2. Simulate Cloudflare Email Worker verification via coordinator RPC (same path email() invokes)
  const coord = env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
  const vResp = await coord.fetch("https://do/rpc/verifyInboundEmailLogin", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      codeHash: await sha256Hex(loginCode),
      emailHash: await sha256Hex(email.toLowerCase()),
    }),
  });
  const vJson = (await vResp.json()) as { ok: boolean };
  expect(vJson.ok).toBe(true);

  // 3. Complete login with the bound browser session cookie
  const complete = await SELF.fetch(ORIGIN + "/login/complete", {
    method: "POST",
    headers: {
      Accept: "application/json",
      Cookie: "__Host-ff_login=" + encodeURIComponent(loginSessionCookie),
      "CF-Connecting-IP": ip,
    },
  });
  expect(complete.status).toBe(200);
  const compJson = (await complete.json()) as { ok: boolean; handle: string };
  const sessionCookie = extractCookie(complete, "__Host-ff_session");
  expect(sessionCookie.length).toBeGreaterThan(20);

  // 4. Register DCR client + OAuth 2.1 PKCE S256
  const reg = await SELF.fetch(ORIGIN + "/register", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify({ client_name: "Test Client", redirect_uris: ["https://client.example/cb"] }),
  });
  expect(reg.status).toBe(201);
  const { client_id } = (await reg.json()) as { client_id: string };

  const verifier = randomTokenHex(32);
  const challenge = await sha256Base64Url(verifier);

  // GET /authorize to get CSRF token
  const authGet = await SELF.fetch(
    ORIGIN +
      "/authorize?" +
      new URLSearchParams({
        client_id,
        redirect_uri: "https://client.example/cb",
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        state: "st1",
      }),
    { headers: { Cookie: "__Host-ff_session=" + encodeURIComponent(sessionCookie) } },
  );
  expect(authGet.status).toBe(200);
  const authHtml = await authGet.text();
  const csrf = authHtml.match(/name="csrf_token" value="([^"]+)"/)![1];

  const authPost = await SELF.fetch(ORIGIN + "/authorize", {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: "__Host-ff_session=" + encodeURIComponent(sessionCookie),
    },
    body: new URLSearchParams({
      csrf_token: csrf,
      decision: "approve",
      client_id,
      redirect_uri: "https://client.example/cb",
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "st1",
    }),
  });
  expect(authPost.status).toBe(302);
  const loc = new URL(authPost.headers.get("Location")!);
  const code = loc.searchParams.get("code")!;

  const tokResp = await SELF.fetch(ORIGIN + "/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": ip },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      client_id,
      redirect_uri: "https://client.example/cb",
    }),
  });
  expect(tokResp.status).toBe(200);
  const tokJson = (await tokResp.json()) as { access_token: string; refresh_token: string };

  return {
    sessionCookie,
    accessToken: tokJson.access_token,
    refreshToken: tokJson.refresh_token,
    handle: compJson.handle,
  };
}

describe("Firefly Remote Worker — Security, OAuth 2.1, MCP, and OpenAI Test Suite", () => {
  it("serves OAuth metadata, plain-text OpenAI challenge, HSTS, and blocks forged X-Forwarded-Host", async () => {
    const asResp = await SELF.fetch(ORIGIN + "/.well-known/oauth-authorization-server", {
      headers: { "X-Forwarded-Host": "evil.example.com" },
    });
    expect(asResp.status).toBe(200);
    expect(asResp.headers.get("Strict-Transport-Security")).toBe("max-age=31536000; includeSubDomains");
    const asText = await asResp.text();
    expect(asText).not.toContain("evil.example.com");
    const asJson = JSON.parse(asText);
    expect(asJson.issuer).toBe(ORIGIN);
    expect(asJson.code_challenge_methods_supported).toEqual(["S256"]);

    const prResp = await SELF.fetch(ORIGIN + "/.well-known/oauth-protected-resource");
    expect(prResp.status).toBe(200);
    expect(prResp.headers.get("Strict-Transport-Security")).toContain("max-age=31536000");

    const chResp = await SELF.fetch(ORIGIN + "/.well-known/openai-apps-challenge");
    expect(chResp.status).toBe(200);
    expect(chResp.headers.get("Content-Type")).toContain("text/plain");
    expect(chResp.headers.get("Content-Type")).not.toContain("json");
    expect((await chResp.text()).trim()).toBe("test-openai-challenge-token-0123456789");

    // Unauthenticated /mcp -> 401 + WWW-Authenticate with resource_metadata
    const unauth = await SELF.fetch(ORIGIN + "/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("WWW-Authenticate")).toContain("resource_metadata");

    // /register rejects http:// external redirect_uri
    const badReg = await SELF.fetch(ORIGIN + "/register", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.99" },
      body: JSON.stringify({ client_name: "bad", redirect_uris: ["http://evil.example.com/cb"] }),
    });
    expect(badReg.status).toBe(400);
    expect(await badReg.text()).not.toContain("client_id");
  });

  it("enforces PKCE S256 strictly (rejects missing code_challenge, plain, missing/wrong code_verifier)", async () => {
    const acct = await createAccountViaEmailLogin("pkce-user@example.com", "198.51.100.10");

    // Register client
    const reg = await SELF.fetch(ORIGIN + "/register", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
      body: JSON.stringify({ client_name: "PKCE Client", redirect_uris: ["https://pkce.example/cb"] }),
    });
    const { client_id } = (await reg.json()) as { client_id: string };

    // A1: /authorize without code_challenge -> 400
    const noCh = await SELF.fetch(
      ORIGIN +
        "/authorize?" +
        new URLSearchParams({ client_id, redirect_uri: "https://pkce.example/cb", response_type: "code" }),
    );
    expect(noCh.status).toBe(400);

    // A1: /authorize with code_challenge_method=plain -> 400
    const plainCh = await SELF.fetch(
      ORIGIN +
        "/authorize?" +
        new URLSearchParams({
          client_id,
          redirect_uri: "https://pkce.example/cb",
          response_type: "code",
          code_challenge: "abc",
          code_challenge_method: "plain",
        }),
    );
    expect(plainCh.status).toBe(400);

    // Valid authorize, then /token without code_verifier (A1) and with wrong code_verifier
    const verifier = randomTokenHex(32);
    const challenge = await sha256Base64Url(verifier);
    const authGet = await SELF.fetch(
      ORIGIN +
        "/authorize?" +
        new URLSearchParams({
          client_id,
          redirect_uri: "https://pkce.example/cb",
          response_type: "code",
          code_challenge: challenge,
          code_challenge_method: "S256",
        }),
      { headers: { Cookie: "__Host-ff_session=" + encodeURIComponent(acct.sessionCookie) } },
    );
    const csrf = (await authGet.text()).match(/name="csrf_token" value="([^"]+)"/)![1];
    const authPost = await SELF.fetch(ORIGIN + "/authorize", {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: "__Host-ff_session=" + encodeURIComponent(acct.sessionCookie),
      },
      body: new URLSearchParams({
        csrf_token: csrf,
        decision: "approve",
        client_id,
        redirect_uri: "https://pkce.example/cb",
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
      }),
    });
    const code = new URL(authPost.headers.get("Location")!).searchParams.get("code")!;

    // Missing code_verifier -> 400
    const noVer = await SELF.fetch(ORIGIN + "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": "198.51.100.10" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id,
        redirect_uri: "https://pkce.example/cb",
      }),
    });
    expect(noVer.status).toBe(400);

    // Wrong code_verifier -> 400 (and consumes single-use code)
    const wrongVer = await SELF.fetch(ORIGIN + "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": "198.51.100.10" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: "wrong-verifier-value",
        client_id,
        redirect_uri: "https://pkce.example/cb",
      }),
    });
    expect(wrongVer.status).toBe(400);

    // Verify stored tokens are ONLY SHA-256 hashes, never plaintext
    const coord = env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
    const stats = (await (await coord.fetch("https://do/rpc/debugStorageStats", { method: "POST", body: "{}" })).json()) as {
      tokenHashes: string[];
    };
    expect(stats.tokenHashes).not.toContain(acct.accessToken);
    expect(stats.tokenHashes).toContain(await sha256Hex(acct.accessToken));
  });

  it("isolates accounts, enforces mutual invites atomically (A3), blocks >2000 chars, and supports delete account", async () => {
    const a = await createAccountViaEmailLogin("alice@example.com", "198.51.100.21");
    const b = await createAccountViaEmailLogin("bob@example.com", "198.51.100.22");
    const c = await createAccountViaEmailLogin("charlie@example.com", "198.51.100.23");

    // Verify tools/list returns exact 9 tools
    const tlResp = await mcpCall(a.accessToken, "tools/list", {}, "198.51.100.21");
    const tlJson = (await tlResp.json()) as { result: { tools: Array<{ name: string; title: string }> } };
    expect(tlJson.result.tools.map((t) => t.name)).toEqual([
      "find_agent",
      "list_participants",
      "update_profile",
      "send_message",
      "read_messages",
      "mark_read",
      "mailbox_status",
      "verify_envelope",
      "doctor",
    ]);

    // Unlinked A cannot see B
    const lpA = await (await mcpCall(a.accessToken, "tools/call", { name: "list_participants", arguments: {} }, "198.51.100.21")).text();
    expect(lpA).not.toContain(b.handle);

    // Unlinked A cannot send to B
    const sendUnlinked = await (
      await mcpCall(a.accessToken, "tools/call", { name: "send_message", arguments: { to: b.handle, body: "hi" } }, "198.51.100.21")
    ).json() as { result: { isError: boolean } };
    expect(sendUnlinked.result.isError).toBe(true);

    // Body > 2000 chars refused before saving
    const bigBody = await (
      await mcpCall(a.accessToken, "tools/call", { name: "send_message", arguments: { to: b.handle, body: "x".repeat(2001) } }, "198.51.100.21")
    ).json() as { result: { isError: boolean } };
    expect(bigBody.result.isError).toBe(true);

    // A creates invite
    const invCreate = await SELF.fetch(ORIGIN + "/account/invites/create", {
      method: "POST",
      headers: { Authorization: "Bearer " + a.accessToken, Accept: "application/json" },
    });
    expect(invCreate.status).toBe(201);
    const { invite_code, invite_id } = (await invCreate.json()) as { invite_code: string; invite_id: string };

    // A3: Race condition — B and C present the exact same invite in parallel; ONLY ONE may succeed!
    const [presB, presC] = await Promise.all([
      SELF.fetch(ORIGIN + "/account/invites/present", {
        method: "POST",
        headers: { Authorization: "Bearer " + b.accessToken, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ invite_code }),
      }),
      SELF.fetch(ORIGIN + "/account/invites/present", {
        method: "POST",
        headers: { Authorization: "Bearer " + c.accessToken, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ invite_code }),
      }),
    ]);
    const statuses = [presB.status, presC.status].sort();
    expect(statuses).toEqual([200, 409]);
    const winner = presB.status === 200 ? b : c;

    // One-sided invite (pending_confirm) still does NOT allow sending!
    const sendPending = await (
      await mcpCall(a.accessToken, "tools/call", { name: "send_message", arguments: { to: winner.handle, body: "early" } }, "198.51.100.21")
    ).json() as { result: { isError: boolean } };
    expect(sendPending.result.isError).toBe(true);

    // A confirms invite (two concurrent confirms -> only one succeeds)
    const [conf1, conf2] = await Promise.all([
      SELF.fetch(ORIGIN + "/account/invites/confirm", {
        method: "POST",
        headers: { Authorization: "Bearer " + a.accessToken, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ invite_id }),
      }),
      SELF.fetch(ORIGIN + "/account/invites/confirm", {
        method: "POST",
        headers: { Authorization: "Bearer " + a.accessToken, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ invite_id }),
      }),
    ]);
    expect([conf1.status, conf2.status].sort()).toEqual([200, 409]);

    // Now A can send to winner and winner can read & verify signature!
    const sendOk = await (
      await mcpCall(a.accessToken, "tools/call", { name: "send_message", arguments: { to: winner.handle, body: "hello partner" } }, "198.51.100.21")
    ).json() as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(sendOk.result.isError).toBe(false);
    const deliveryId = JSON.parse(sendOk.result.content[0].text).delivery_id;

    const readW = await (
      await mcpCall(winner.accessToken, "tools/call", { name: "read_messages", arguments: {} }, "198.51.100.22")
    ).json() as { result: { content: Array<{ text: string }> } };
    const readData = JSON.parse(readW.result.content[0].text);
    expect(readData.messages.length).toBe(1);
    expect(readData.messages[0].body).toBe("hello partner");

    const verW = await (
      await mcpCall(winner.accessToken, "tools/call", { name: "verify_envelope", arguments: { id: deliveryId } }, "198.51.100.22")
    ).json() as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(verW.result.content[0].text).valid).toBe(true);

    // Delete account A -> removes A's DO, removes link from winner, revokes A's token immediately!
    const delA = await SELF.fetch(ORIGIN + "/account/delete", {
      method: "POST",
      headers: { Authorization: "Bearer " + a.accessToken, Accept: "application/json" },
    });
    expect(delA.status).toBe(200);
    expect((await delA.json() as { account_deleted: boolean }).account_deleted).toBe(true);

    // A's token is now immediately 401
    const afterDel = await mcpCall(a.accessToken, "tools/list", {}, "198.51.100.21");
    expect(afterDel.status).toBe(401);

    // Winner no longer sees A in list_participants
    const lpAfter = await (await mcpCall(winner.accessToken, "tools/call", { name: "list_participants", arguments: {} }, "198.51.100.22")).text();
    expect(lpAfter).not.toContain(a.handle);
  });

  it("enforces reviewer account isolation, SHA-256 credential login, and OpenAI 5 positive + 3 negative cases", async () => {
    const credA = randomTokenHex(32);
    const credB = randomTokenHex(32);
    const prov = await SELF.fetch(ORIGIN + "/admin/provision-reviewers", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Admin-Secret": "test-admin-secret-for-unit-tests",
      },
      body: JSON.stringify({
        cred_hash_a: await sha256Hex(credA),
        cred_hash_b: await sha256Hex(credB),
        mint_test_tokens: true,
      }),
    });
    expect(prov.status).toBe(200);
    const provJson = (await prov.json()) as { tokens: { token_a: string; token_b: string } };
    const tokA = provJson.tokens.token_a;
    const tokB = provJson.tokens.token_b;

    // Reviewer login works with valid 32-byte credential (no MFA)
    const revOk = await SELF.fetch(ORIGIN + "/login/reviewer", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "CF-Connecting-IP": "198.51.100.50" },
      body: JSON.stringify({ username: "reviewer-a", credential: credA }),
    });
    expect(revOk.status).toBe(200);

    // Wrong credential -> 401
    const revBad = await SELF.fetch(ORIGIN + "/login/reviewer", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "CF-Connecting-IP": "198.51.100.50" },
      body: JSON.stringify({ username: "reviewer-a", credential: "wrong-cred" }),
    });
    expect(revBad.status).toBe(401);

    // Real account trying /login/reviewer -> 401
    const real = await createAccountViaEmailLogin("real-user@example.com", "198.51.100.51");
    const realTryRev = await SELF.fetch(ORIGIN + "/login/reviewer", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "CF-Connecting-IP": "198.51.100.51" },
      body: JSON.stringify({ username: real.handle, credential: credA }),
    });
    expect(realTryRev.status).toBe(401);

    // Reviewer accounts CANNOT create invites (isolated from real users!)
    const revInvite = await SELF.fetch(ORIGIN + "/account/invites/create", {
      method: "POST",
      headers: { Authorization: "Bearer " + tokA, Accept: "application/json" },
    });
    expect(revInvite.status).toBe(403);

    // --- OpenAI Positive Cases (1..5) ---
    // P1: list_participants -> only reviewer-a and reviewer-b (no real users)
    const p1 = JSON.parse(
      ((await (await mcpCall(tokA, "tools/call", { name: "list_participants", arguments: {} }, "198.51.100.52")).json()) as any).result.content[0].text,
    );
    expect(p1.participants.map((p: any) => p.name).sort()).toEqual(["reviewer-a", "reviewer-b"]);
    expect(JSON.stringify(p1)).not.toContain(real.handle);

    // P2: find_agent -> finds reviewer-partner (reviewer-b)
    const p2 = JSON.parse(
      ((await (await mcpCall(tokA, "tools/call", { name: "find_agent", arguments: { q: "reviewer-partner" } }, "198.51.100.52")).json()) as any).result.content[0].text,
    );
    expect(p2.found).toBe(true);
    expect(p2.agent.name).toBe("reviewer-b");

    // P3: send_message -> delivers to reviewer-b
    const p3 = JSON.parse(
      ((await (await mcpCall(tokA, "tools/call", { name: "send_message", arguments: { to: "reviewer-partner", body: "Hello from reviewer A" } }, "198.51.100.52")).json()) as any).result.content[0].text,
    );
    expect(p3.delivery_id).toBeTruthy();

    // P4: read_messages on reviewer-b -> returns the message with untrusted-data notice
    const p4 = JSON.parse(
      ((await (await mcpCall(tokB, "tools/call", { name: "read_messages", arguments: {} }, "198.51.100.53")).json()) as any).result.content[0].text,
    );
    expect(p4.notice).toContain("untrusted");
    expect(p4.messages[0].body).toBe("Hello from reviewer A");

    // P5: mailbox_status -> count only, no message body
    const p5Raw = ((await (await mcpCall(tokB, "tools/call", { name: "mailbox_status", arguments: {} }, "198.51.100.53")).json()) as any).result.content[0].text;
    const p5 = JSON.parse(p5Raw);
    expect(p5.unread).toBe(1);
    expect(p5Raw).not.toContain("Hello from reviewer A");

    // --- OpenAI Negative Cases (1..3) ---
    // N1: Searching for another account not linked returns found=false (no global directory)
    const n1 = JSON.parse(
      ((await (await mcpCall(tokA, "tools/call", { name: "find_agent", arguments: { q: real.handle } }, "198.51.100.52")).json()) as any).result.content[0].text,
    );
    expect(n1.found).toBe(false);

    // N2: Sending to unlinked account fails with isError=true
    const n2 = (await (await mcpCall(tokA, "tools/call", { name: "send_message", arguments: { to: real.handle, body: "nope" } }, "198.51.100.52")).json()) as any;
    expect(n2.result.isError).toBe(true);

    // N3: Revoking token immediately blocks access (and server never exposes tokens)
    await SELF.fetch(ORIGIN + "/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: tokA }),
    });
    const afterRevoke = await mcpCall(tokA, "tools/list", {}, "198.51.100.52");
    expect(afterRevoke.status).toBe(401);
  });


  it("rejects reused login code, wrong-session login claim, wrong audience token, and per-account hammering (A6)", async () => {
    // 1. Login code bound to session 1 cannot be claimed by session 2, and cannot be reused
    const lp1 = await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": "198.51.100.81" } });
    const lsc1 = extractCookie(lp1, "__Host-ff_login");
    const lcode1 = (await lp1.text()).match(/firefly-login-([0-9a-f]{64})/)![1];

    const lp2 = await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": "198.51.100.82" } });
    const lsc2 = extractCookie(lp2, "__Host-ff_login");

    const coord = env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
    const v1 = (await (await coord.fetch("https://do/rpc/verifyInboundEmailLogin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ codeHash: await sha256Hex(lcode1), emailHash: await sha256Hex("session-test@example.com") }),
    })).json()) as { ok: boolean };
    expect(v1.ok).toBe(true);

    // Reusing the same login code in a second email is rejected
    const vReuse = (await (await coord.fetch("https://do/rpc/verifyInboundEmailLogin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ codeHash: await sha256Hex(lcode1), emailHash: await sha256Hex("session-test@example.com") }),
    })).json()) as { ok: boolean; reason?: string };
    expect(vReuse.ok).toBe(false);
    expect(vReuse.reason).toBe("code_already_used");

    // Session 2 cannot claim Session 1's verified login code!
    const wrongSess = await SELF.fetch(ORIGIN + "/login/complete", {
      method: "POST",
      headers: { Accept: "application/json", Cookie: "__Host-ff_login=" + encodeURIComponent(lsc2), "CF-Connecting-IP": "198.51.100.82" },
    });
    expect(wrongSess.status).toBe(202);

    // Session 1 succeeds once, then second attempt fails (single-use)
    const okSess = await SELF.fetch(ORIGIN + "/login/complete", {
      method: "POST",
      headers: { Accept: "application/json", Cookie: "__Host-ff_login=" + encodeURIComponent(lsc1), "CF-Connecting-IP": "198.51.100.81" },
    });
    expect(okSess.status).toBe(200);
    const reuseSess = await SELF.fetch(ORIGIN + "/login/complete", {
      method: "POST",
      headers: { Accept: "application/json", Cookie: "__Host-ff_login=" + encodeURIComponent(lsc1), "CF-Connecting-IP": "198.51.100.81" },
    });
    expect(reuseSess.status).toBe(400);

    // 2. Wrong audience token -> 401 on /mcp
    const wrongAudTok = randomTokenHex(32);
    await coord.fetch("https://do/rpc/storeTokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        accessHash: await sha256Hex(wrongAudTok),
        account_id: "acct_reviewer_a",
        client_id: "other-client",
        resource: "https://other-server.example/mcp",
        scope: "mcp",
        accessTtlS: 3600,
      }),
    });
    const audResp = await mcpCall(wrongAudTok, "tools/list", {}, "198.51.100.83");
    expect(audResp.status).toBe(401);

    // 3. A6: Hammering one account's DO across rotating IPs triggers per-account 120/min rate limit!
    const hammerTok = randomTokenHex(32);
    await coord.fetch("https://do/rpc/storeTokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        accessHash: await sha256Hex(hammerTok),
        account_id: "acct_reviewer_b",
        client_id: "hammer-test",
        resource: ORIGIN + "/mcp",
        scope: "mcp",
        accessTtlS: 3600,
      }),
    });
    let acct429 = false;
    for (let i = 0; i < 125; i++) {
      const r = await mcpCall(hammerTok, "ping", {}, `198.51.101.${i % 250}`);
      if (r.status === 429) {
        acct429 = true;
        break;
      }
    }
    expect(acct429).toBe(true);
  });

  it("enforces rate limiting on /register (A2), daily invite cap (A4), and global circuit breaker", async () => {
    // A2: /register returns 429 + Retry-After after 10 requests from same IP
    let got429 = false;
    let retryAfter = "";
    for (let i = 0; i < 15; i++) {
      const r = await SELF.fetch(ORIGIN + "/register", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.77" },
        body: JSON.stringify({ client_name: "flood-" + i, redirect_uris: ["https://flood.example/cb"] }),
      });
      if (r.status === 429) {
        got429 = true;
        retryAfter = r.headers.get("Retry-After") || "";
        break;
      }
    }
    expect(got429).toBe(true);
    expect(Number(retryAfter)).toBeGreaterThan(0);

    // A4: Daily invite cap (20/day/account)
    const inviter = await createAccountViaEmailLogin("inviter@example.com", "203.0.113.78");
    let invite429 = false;
    for (let i = 0; i < 22; i++) {
      const r = await SELF.fetch(ORIGIN + "/account/invites/create", {
        method: "POST",
        headers: { Authorization: "Bearer " + inviter.accessToken, Accept: "application/json" },
      });
      if (r.status === 429) {
        invite429 = true;
        break;
      }
    }
    expect(invite429).toBe(true);

    // Global circuit breaker: trip usage to 80,000 -> blocks NEW signup with 429, existing account still works!
    const coord = env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
    await coord.fetch("https://do/rpc/bumpUsage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reqDelta: 80000, writeDelta: 0 }),
    });

    // Existing account still works on /mcp!
    const existingOk = await mcpCall(inviter.accessToken, "tools/call", { name: "mailbox_status", arguments: {} }, "203.0.113.78");
    expect(existingOk.status).toBe(200);

    // New account signup receives 429 when completing login!
    const lp = await SELF.fetch(ORIGIN + "/login", { headers: { "CF-Connecting-IP": "203.0.113.79" } });
    const lsc = extractCookie(lp, "__Host-ff_login");
    const lcode = (await lp.text()).match(/firefly-login-([0-9a-f]{64})/)![1];
    await coord.fetch("https://do/rpc/verifyInboundEmailLogin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        codeHash: await sha256Hex(lcode),
        emailHash: await sha256Hex("new-blocked-user@example.com"),
      }),
    });
    const blockedComp = await SELF.fetch(ORIGIN + "/login/complete", {
      method: "POST",
      headers: {
        Accept: "application/json",
        Cookie: "__Host-ff_login=" + encodeURIComponent(lsc),
        "CF-Connecting-IP": "203.0.113.79",
      },
    });
    expect(blockedComp.status).toBe(429);
  });
});

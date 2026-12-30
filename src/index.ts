import { GlobalCoordinatorDO } from "./coordinator-do";
import { AccountDO } from "./account-do";
import {
  ACCESS_TOKEN_TTL_S,
  Env,
  PROTOCOL_VERSIONS,
  REFRESH_TOKEN_TTL_S,
} from "./types";
import {
  randomTokenBase64Url,
  randomTokenHex,
  sha256Base64Url,
  sha256Hex,
  timingSafeEqual,
} from "./crypto";
import { verifyInboundLoginEmail } from "./email-auth";
import { MCP_TOOLS, TOOL_ALIASES } from "./mcp-tools";
import { renderAccountPage, renderConsentPage, renderLoginPage, STYLESHEET } from "./account-ui";
import {
  SECURITY_TXT,
  adminAuthorized,
  buildHealthReport,
  recordBookmarks,
  renderStatusPage,
  restoreObject,
  RESTORE_TEST_ACCOUNT_ID,
  RESTORE_TEST_HANDLE,
  runMonitor,
} from "./launch-status";

export { GlobalCoordinatorDO, AccountDO };

function canonicalOrigin(env: Env): string {
  return (env.CANONICAL_ORIGIN || "https://remote.firefly-nexus.limeprime.online").replace(/\/+$/, "");
}

function withSecurityHeaders(resp: Response): Response {
  const headers = new Headers(resp.headers);
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Frame-Options", "DENY");
  if (!headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  });
}

function jsonResp(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({ "Content-Type": "application/json; charset=utf-8", ...(extraHeaders ?? {}) });
  return withSecurityHeaders(new Response(JSON.stringify(data).replace(/"isError":(true|false)/g, '"isError": $1'), { status, headers }));
}

// Pages use an external stylesheet and no scripts, so no 'unsafe-inline' and no nonce is needed.
const PAGE_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

function htmlResp(html: string, status = 200, extraHeaders?: HeadersInit, csp = false): Response {
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "text/html; charset=utf-8");
  if (csp) headers.set("Content-Security-Policy", PAGE_CSP);
  return withSecurityHeaders(new Response(html, { status, headers }));
}

function textResp(text: string, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({ "Content-Type": "text/plain; charset=utf-8", ...(extraHeaders ?? {}) });
  return withSecurityHeaders(new Response(text, { status, headers }));
}

function getClientIp(request: Request): string {
  const raw = request.headers.get("CF-Connecting-IP") || "unknown";
  return ipBucketKey(raw);
}

// IPv6 clients often rotate addresses inside their /64, so IPv6 rate-limit keys use the /64 prefix.
export function ipBucketKey(raw: string): string {
  if (!raw.includes(":")) return raw;
  let head = raw.toLowerCase();
  if (head.includes("::")) {
    const [l, r] = head.split("::");
    const left = l ? l.split(":") : [];
    const right = r ? r.split(":") : [];
    const fill = new Array(Math.max(0, 8 - left.length - right.length)).fill("0");
    head = [...left, ...fill, ...right].join(":");
  }
  const parts = head.split(":").slice(0, 4).map((h) => h.replace(/^0+(?=.)/, ""));
  return parts.join(":") + "::/64";
}

function parseCookies(request: Request): Record<string, string> {
  const out: Record<string, string> = {};
  const raw = request.headers.get("Cookie");
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function buildCookie(name: string, value: string, maxAgeS: number): string {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeS}`;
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

function isAllowedRedirectUri(uri: string): boolean {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.hash) return false;
  if (u.protocol === "https:") {
    return Boolean(u.hostname);
  }
  if (u.protocol === "http:") {
    return u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  }
  return false;
}

function isSafeReturnTo(path: string | null): string {
  if (!path || !path.startsWith("/") || path.startsWith("//")) return "/account";
  return path;
}

async function parseBodyParams(request: Request): Promise<Record<string, string>> {
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    const obj = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === "string") out[k] = v;
    }
    return out;
  }
  const text = await request.text();
  const sp = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [k, v] of sp.entries()) out[k] = v;
  return out;
}

async function maybeSendAlert(
  env: Env,
  ctx: ExecutionContext,
  usage?: { sendCbAlert?: boolean; sendAcctAlert?: boolean; requests?: number; writes?: number; activeAccounts?: number },
): Promise<void> {
  if (!usage || !env.ALERT_MAIL || !env.ALERT_EMAIL_TO) return;
  if (!usage.sendCbAlert && !usage.sendAcctAlert) return;
  const subject = usage.sendCbAlert
    ? "[Firefly Remote] Circuit breaker opened (80% daily quota)"
    : "[Firefly Remote] Active accounts exceeded 80";
  const body = `Alert from Firefly Remote (no message content or PII):\nRequests today: ${usage.requests ?? 0}\nWrites today: ${usage.writes ?? 0}\nActive accounts: ${usage.activeAccounts ?? 0}\n`;
  ctx.waitUntil(
    Promise.resolve()
      .then(() =>
        env.ALERT_MAIL!.send({
          from: env.LOGIN_EMAIL_ADDRESS || "login@limeprime.online",
          to: env.ALERT_EMAIL_TO!,
          subject,
          text: body,
        }),
      )
      .catch(() => {}),
  );
}

interface SessionInfo {
  found: boolean;
  account_id?: string;
  handle?: string;
  is_reviewer?: boolean;
  csrf_token?: string;
}

async function getBrowserSession(request: Request, env: Env): Promise<SessionInfo> {
  const cookies = parseCookies(request);
  const tok = cookies["__Host-ff_session"];
  if (!tok || tok.length > 256) return { found: false };
  const sessionHash = await sha256Hex(tok);
  return rpc<SessionInfo>(coordinatorStub(env), "getSession", { sessionHash });
}

interface TokenAuth {
  valid: boolean;
  account_id?: string;
  handle?: string;
  is_reviewer?: boolean;
  client_id?: string;
  scope?: string;
  reason?: string;
}

async function authenticateBearer(request: Request, env: Env): Promise<TokenAuth> {
  const authHeader = request.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) return { valid: false, reason: "missing_bearer" };
  const token = authHeader.slice(7).trim();
  if (!token || token.length > 256 || /\s/.test(token)) return { valid: false, reason: "malformed_token" };
  const tokenHash = await sha256Hex(token);
  const expectedResource = canonicalOrigin(env) + "/mcp";
  return rpc<TokenAuth>(coordinatorStub(env), "validateAccessToken", { tokenHash, expectedResource });
}

function unauthorizedMcp(env: Env, error = "invalid_token"): Response {
  const origin = canonicalOrigin(env);
  return jsonResp(
    { error },
    401,
    {
      "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
    },
  );
}

async function resolveAccountActor(
  request: Request,
  env: Env,
): Promise<{ ok: true; account_id: string; handle: string; is_reviewer: boolean; via: "bearer" | "session"; csrf_token?: string } | { ok: false }> {
  const authHeader = request.headers.get("Authorization");
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const auth = await authenticateBearer(request, env);
    if (auth.valid && auth.account_id && auth.handle) {
      return {
        ok: true,
        account_id: auth.account_id,
        handle: auth.handle,
        is_reviewer: Boolean(auth.is_reviewer),
        via: "bearer",
      };
    }
    return { ok: false };
  }
  const sess = await getBrowserSession(request, env);
  if (sess.found && sess.account_id && sess.handle) {
    return {
      ok: true,
      account_id: sess.account_id,
      handle: sess.handle,
      is_reviewer: Boolean(sess.is_reviewer),
      via: "session",
      csrf_token: sess.csrf_token,
    };
  }
  return { ok: false };
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const startMs = Date.now();
    const url = new URL(request.url);
    const path = url.pathname;
    const origin = canonicalOrigin(env);
    let logAccountId = "-";
    let resp: Response;

    try {
      // 1. OpenAI domain challenge — plain text ONLY, never JSON
      if (request.method === "GET" && path === "/.well-known/openai-apps-challenge") {
        const challenge = (env.OPENAI_APPS_CHALLENGE || "firefly-remote-openai-challenge-pending").trim();
        resp = textResp(challenge, 200);
        return resp;
      }

      // 2. OAuth 2.1 Authorization Server Metadata (RFC 8414) — issuer ALWAYS from CANONICAL_ORIGIN
      if (request.method === "GET" && path === "/.well-known/oauth-authorization-server") {
        resp = jsonResp({
          issuer: origin,
          authorization_endpoint: origin + "/authorize",
          token_endpoint: origin + "/token",
          registration_endpoint: origin + "/register",
          revocation_endpoint: origin + "/revoke",
          response_types_supported: ["code"],
          grant_types_supported: ["authorization_code", "refresh_token"],
          code_challenge_methods_supported: ["S256"],
          token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
          scopes_supported: ["mcp"],
        });
        return resp;
      }

      // 3. OAuth Protected Resource Metadata (RFC 9728)
      if (
        request.method === "GET" &&
        (path === "/.well-known/oauth-protected-resource" ||
          path === "/.well-known/oauth-protected-resource/mcp")
      ) {
        resp = jsonResp({
          resource: origin + "/mcp",
          authorization_servers: [origin],
          bearer_methods_supported: ["header"],
          scopes_supported: ["mcp"],
        });
        return resp;
      }

      // Stylesheet for the HTML pages (external so the CSP needs no 'unsafe-inline')
      if (request.method === "GET" && path === "/assets/firefly-remote.css") {
        return withSecurityHeaders(
          new Response(STYLESHEET, {
            status: 200,
            headers: {
              "Content-Type": "text/css; charset=utf-8",
              "Cache-Control": "public, max-age=3600",
              "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            },
          }),
        );
      }

      // 4. Landing info (unchanged)
      if (request.method === "GET" && path === "/") {
        resp = jsonResp({
          service: "firefly-remote",
          version: env.SERVER_VERSION || "0.3.4",
          mcp_endpoint: origin + "/mcp",
          account_portal: origin + "/account",
        });
        return resp;
      }

      // 4b. Health check: also reads the coordinator storage, 503 when degraded
      if ((request.method === "GET" || request.method === "HEAD") && path === "/health") {
        const health = await buildHealthReport(env);
        resp = jsonResp(health, health.ok ? 200 : 503);
        return resp;
      }

      // 4c. Public status page
      if (request.method === "GET" && path === "/status") {
        const health = await buildHealthReport(env);
        resp = withSecurityHeaders(
          new Response(renderStatusPage(health), {
            status: health.ok ? 200 : 503,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
            },
          }),
        );
        return resp;
      }

      // 4c2. Favicons: point browsers at the public site's icons.
      if ((request.method === "GET" || request.method === "HEAD") && /^\/(favicon\.ico|favicon\.svg|apple-touch-icon\.png)$/.test(path)) {
        resp = new Response(null, {
          status: 301,
          headers: { Location: "https://firefly-nexus.limeprime.online" + path, "Cache-Control": "public, max-age=86400" },
        });
        return resp;
      }

      // 4d. security.txt (RFC 9116)
      if ((request.method === "GET" || request.method === "HEAD") && path === "/.well-known/security.txt") {
        resp = withSecurityHeaders(
          new Response(SECURITY_TXT, {
            status: 200,
            headers: { "Content-Type": "text/plain; charset=utf-8" },
          }),
        );
        return resp;
      }

      const coord = coordinatorStub(env);
      const ip = getClientIp(request);

      // 5. Dynamic Client Registration (RFC 7591) — 10/min per IP + global client cap
      if (request.method === "POST" && path === "/register") {
        const rl = await rpc<{ allowed: boolean; retryAfter: number; usage?: Record<string, unknown> }>(
          coord,
          "rateLimit",
          { bucket: "reg_ip:" + ip, limit: 10, windowMs: 60_000 },
        );
        await maybeSendAlert(env, ctx, rl.usage as never);
        if (!rl.allowed) {
          resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(rl.retryAfter) });
          return resp;
        }
        const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
        if (!body || !Array.isArray(body.redirect_uris) || body.redirect_uris.length === 0) {
          resp = jsonResp({ error: "invalid_client_metadata", error_description: "redirect_uris required" }, 400);
          return resp;
        }
        const uris: string[] = [];
        for (const u of body.redirect_uris) {
          if (typeof u !== "string" || !isAllowedRedirectUri(u)) {
            resp = jsonResp(
              { error: "invalid_redirect_uri", error_description: "redirect_uris must be https (or localhost loopback)" },
              400,
            );
            return resp;
          }
          uris.push(u);
        }
        const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 120) : "MCP Client";
        const reg = await rpc<{ ok: boolean; status?: number; client_id?: string; error?: string }>(
          coord,
          "registerClient",
          {
            client_name: clientName,
            redirect_uris: uris,
            grant_types: ["authorization_code", "refresh_token"],
            token_endpoint_auth_method:
              body.token_endpoint_auth_method === "client_secret_post" ? "client_secret_post" : "none",
          },
        );
        if (!reg.ok) {
          resp = jsonResp({ error: reg.error ?? "registration_failed" }, reg.status ?? 429, { "Retry-After": "60" });
          return resp;
        }
        resp = jsonResp(
          {
            client_id: reg.client_id,
            client_name: clientName,
            redirect_uris: uris,
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
          },
          201,
        );
        return resp;
      }

      // 6. OAuth Authorization Endpoint (/authorize)
      if (path === "/authorize" && (request.method === "GET" || request.method === "POST")) {
        const params =
          request.method === "GET"
            ? Object.fromEntries(url.searchParams.entries())
            : await parseBodyParams(request);

        const clientId = params.client_id || "";
        const redirectUri = params.redirect_uri || "";
        const responseType = params.response_type || "";
        const codeChallenge = params.code_challenge || "";
        const codeChallengeMethod = params.code_challenge_method || "";
        const state = params.state || "";
        const scope = params.scope || "mcp";
        const resourceParam = params.resource || origin + "/mcp";

        if (responseType !== "code") {
          resp = jsonResp({ error: "unsupported_response_type" }, 400);
          return resp;
        }
        if (!codeChallenge || codeChallengeMethod !== "S256") {
          resp = jsonResp(
            { error: "invalid_request", error_description: "PKCE with code_challenge_method=S256 is required" },
            400,
          );
          return resp;
        }
        if (resourceParam !== origin + "/mcp" && resourceParam !== origin) {
          resp = jsonResp({ error: "invalid_target", error_description: "resource does not match this server" }, 400);
          return resp;
        }

        const clientRes = await rpc<{ found: boolean; client?: { client_name: string; redirect_uris: string[] } }>(
          coord,
          "getClient",
          { client_id: clientId },
        );
        if (!clientRes.found || !clientRes.client || !clientRes.client.redirect_uris.includes(redirectUri)) {
          resp = jsonResp({ error: "invalid_client", error_description: "unknown client_id or redirect_uri" }, 400);
          return resp;
        }

        const sess = await getBrowserSession(request, env);
        if (!sess.found || !sess.account_id || !sess.handle) {
          // Start inbound-email login challenge bound to this browser session cookie
          const rl = await rpc<{ allowed: boolean; retryAfter: number }>(coord, "rateLimit", {
            bucket: "login_ip:" + ip,
            limit: 5,
            windowMs: 60_000,
          });
          if (!rl.allowed) {
            resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(rl.retryAfter) });
            return resp;
          }
          const loginSessionId = randomTokenHex(32);
          const loginCode = randomTokenHex(32);
          await rpc(coord, "startLoginChallenge", {
            sessionIdHash: await sha256Hex(loginSessionId),
            codeHash: await sha256Hex(loginCode),
          });
          const returnTo = "/authorize?" + new URLSearchParams({
            client_id: clientId,
            redirect_uri: redirectUri,
            response_type: "code",
            code_challenge: codeChallenge,
            code_challenge_method: "S256",
            ...(state ? { state } : {}),
            scope,
            resource: origin + "/mcp",
          }).toString();
          const headers = new Headers();
          headers.append("Set-Cookie", buildCookie("__Host-ff_login", loginSessionId, 600));
          resp = htmlResp(
            renderLoginPage({
              loginEmailAddress: env.LOGIN_EMAIL_ADDRESS || "login@limeprime.online",
              loginCode,
              returnTo,
            }),
            200,
            headers,
            true,
          );
          return resp;
        }

        logAccountId = sess.account_id;

        if (request.method === "GET") {
          resp = htmlResp(
            renderConsentPage({
              handle: sess.handle,
              clientName: clientRes.client.client_name,
              scope,
              csrfToken: sess.csrf_token || "",
              oauthParams: {
                client_id: clientId,
                redirect_uri: redirectUri,
                response_type: "code",
                code_challenge: codeChallenge,
                code_challenge_method: "S256",
                state,
                scope,
                resource: origin + "/mcp",
              },
            }),
          );
          return resp;
        }

        // POST /authorize (consent submit)
        if (!params.csrf_token || !sess.csrf_token || !timingSafeEqual(params.csrf_token, sess.csrf_token)) {
          resp = jsonResp({ error: "invalid_csrf" }, 403);
          return resp;
        }
        const redir = new URL(redirectUri);
        if (params.decision === "deny") {
          redir.searchParams.set("error", "access_denied");
          if (state) redir.searchParams.set("state", state);
          resp = withSecurityHeaders(Response.redirect(redir.toString(), 302));
          return resp;
        }

        const rawCode = randomTokenBase64Url(32);
        await rpc(coord, "createAuthCode", {
          codeHash: await sha256Hex(rawCode),
          client_id: clientId,
          account_id: sess.account_id,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: "S256",
          resource: origin + "/mcp",
          scope,
        });
        redir.searchParams.set("code", rawCode);
        if (state) redir.searchParams.set("state", state);
        resp = withSecurityHeaders(Response.redirect(redir.toString(), 302));
        return resp;
      }

      // 7. Standalone Login Page & Handlers (/login, /login/complete, /login/reviewer)
      if (request.method === "GET" && path === "/login") {
        const rl = await rpc<{ allowed: boolean; retryAfter: number }>(coord, "rateLimit", {
          bucket: "login_ip:" + ip,
          limit: 5,
          windowMs: 60_000,
        });
        if (!rl.allowed) {
          resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(rl.retryAfter) });
          return resp;
        }
        const loginSessionId = randomTokenHex(32);
        const loginCode = randomTokenHex(32);
        await rpc(coord, "startLoginChallenge", {
          sessionIdHash: await sha256Hex(loginSessionId),
          codeHash: await sha256Hex(loginCode),
        });
        const headers = new Headers();
        headers.append("Set-Cookie", buildCookie("__Host-ff_login", loginSessionId, 600));
        resp = htmlResp(
          renderLoginPage({
            loginEmailAddress: env.LOGIN_EMAIL_ADDRESS || "login@limeprime.online",
            loginCode,
            returnTo: isSafeReturnTo(url.searchParams.get("return_to")),
          }),
          200,
          headers,
          true,
        );
        return resp;
      }

      if (request.method === "POST" && path === "/login/complete") {
        const cookies = parseCookies(request);
        const loginSessionId = cookies["__Host-ff_login"];
        if (!loginSessionId) {
          resp = jsonResp({ error: "missing_login_session" }, 400);
          return resp;
        }
        const params = await parseBodyParams(request);
        const res = await rpc<{
          ok: boolean;
          status?: number;
          reason?: string;
          sessionToken?: string;
          accountId?: string;
          handle?: string;
          isNew?: boolean;
          usage?: Record<string, unknown>;
        }>(coord, "completeLoginChallenge", {
          sessionIdHash: await sha256Hex(loginSessionId),
        });
        await maybeSendAlert(env, ctx, res.usage as never);
        if (!res.ok || !res.sessionToken || !res.accountId || !res.handle) {
          const status = res.status ?? 400;
          resp = jsonResp({ error: res.reason ?? "login_incomplete" }, status);
          return resp;
        }
        logAccountId = res.accountId;
        if (res.isNew) {
          await rpc(accountStub(env, res.accountId), "initProfile", {
            account_id: res.accountId,
            handle: res.handle,
          });
        }
        const headers = new Headers();
        headers.append("Set-Cookie", buildCookie("__Host-ff_session", res.sessionToken, 86400));
        headers.append("Set-Cookie", buildCookie("__Host-ff_login", "", 0));
        const accept = request.headers.get("Accept") || "";
        if (accept.includes("application/json")) {
          headers.set("Content-Type", "application/json; charset=utf-8");
          resp = withSecurityHeaders(new Response(JSON.stringify({ ok: true, handle: res.handle }), { status: 200, headers }));
          return resp;
        }
        headers.set("Location", isSafeReturnTo(params.return_to || "/account"));
        resp = withSecurityHeaders(new Response(null, { status: 302, headers }));
        return resp;
      }

      if (request.method === "POST" && path === "/login/reviewer") {
        const params = await parseBodyParams(request);
        const username = (params.username || "").trim().toLowerCase();
        const credential = params.credential || "";
        if (!username || !credential) {
          console.log(JSON.stringify({ event: "reviewer_login", handle: username || "-", ok: false, reason: "missing_fields" }));
          resp = jsonResp({ error: "invalid_reviewer_credentials" }, 401);
          return resp;
        }
        const credHash = await sha256Hex(credential);
        const res = await rpc<{
          ok: boolean;
          status?: number;
          retryAfter?: number;
          reason?: string;
          sessionToken?: string;
          accountId?: string;
          handle?: string;
        }>(coord, "reviewerLogin", { handle: username, credHash, ip });

        console.log(JSON.stringify({ event: "reviewer_login", handle: username, ok: res.ok, reason: res.reason ?? "ok" }));

        if (!res.ok || !res.sessionToken || !res.accountId) {
          const extra = res.retryAfter ? { "Retry-After": String(res.retryAfter) } : undefined;
          resp = jsonResp({ error: res.reason ?? "invalid_reviewer_credentials" }, res.status ?? 401, extra);
          return resp;
        }
        logAccountId = res.accountId;
        const headers = new Headers();
        headers.append("Set-Cookie", buildCookie("__Host-ff_session", res.sessionToken, 86400));
        const accept = request.headers.get("Accept") || "";
        if (accept.includes("application/json")) {
          headers.set("Content-Type", "application/json; charset=utf-8");
          resp = withSecurityHeaders(new Response(JSON.stringify({ ok: true, handle: res.handle }), { status: 200, headers }));
          return resp;
        }
        headers.set("Location", isSafeReturnTo(params.return_to || "/account"));
        resp = withSecurityHeaders(new Response(null, { status: 302, headers }));
        return resp;
      }

      // 8. OAuth Token Endpoint (/token) — 20/min IP, 30/min account, PKCE S256 required
      if (request.method === "POST" && path === "/token") {
        const rlIp = await rpc<{ allowed: boolean; retryAfter: number; usage?: Record<string, unknown> }>(
          coord,
          "rateLimit",
          { bucket: "tok_ip:" + ip, limit: 20, windowMs: 60_000 },
        );
        await maybeSendAlert(env, ctx, rlIp.usage as never);
        if (!rlIp.allowed) {
          resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(rlIp.retryAfter) });
          return resp;
        }
        const params = await parseBodyParams(request);
        const grantType = params.grant_type || "";

        if (grantType === "authorization_code") {
          const code = params.code || "";
          const codeVerifier = params.code_verifier || "";
          const clientId = params.client_id || "";
          const redirectUri = params.redirect_uri || "";

          // A1: Reject missing code_verifier (PKCE S256 mandatory)
          if (!code || !codeVerifier || !clientId || !redirectUri) {
            resp = jsonResp(
              { error: "invalid_request", error_description: "code, code_verifier, client_id, and redirect_uri are required" },
              400,
            );
            return resp;
          }

          const consumed = await rpc<{
            ok: boolean;
            code?: {
              client_id: string;
              account_id: string;
              redirect_uri: string;
              code_challenge: string;
              code_challenge_method: string;
              resource: string;
              scope: string;
            };
          }>(coord, "consumeAuthCode", { codeHash: await sha256Hex(code) });

          if (!consumed.ok || !consumed.code) {
            resp = jsonResp({ error: "invalid_grant" }, 400);
            return resp;
          }
          const rec = consumed.code;
          logAccountId = rec.account_id;

          if (rec.client_id !== clientId || rec.redirect_uri !== redirectUri) {
            resp = jsonResp({ error: "invalid_grant" }, 400);
            return resp;
          }
          const computedChallenge = await sha256Base64Url(codeVerifier);
          if (!timingSafeEqual(computedChallenge, rec.code_challenge)) {
            resp = jsonResp({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
            return resp;
          }

          // Per-account token rate limit: 30/min
          const rlAcct = await rpc<{ allowed: boolean; retryAfter: number }>(coord, "rateLimit", {
            bucket: "tok_acct:" + rec.account_id,
            limit: 30,
            windowMs: 60_000,
            reqDelta: 0,
          });
          if (!rlAcct.allowed) {
            resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(rlAcct.retryAfter) });
            return resp;
          }

          const accessToken = randomTokenBase64Url(32);
          const refreshToken = randomTokenBase64Url(32);
          await rpc(coord, "storeTokens", {
            accessHash: await sha256Hex(accessToken),
            refreshHash: await sha256Hex(refreshToken),
            account_id: rec.account_id,
            client_id: rec.client_id,
            resource: rec.resource,
            scope: rec.scope,
            accessTtlS: ACCESS_TOKEN_TTL_S,
            refreshTtlS: REFRESH_TOKEN_TTL_S,
          });

          resp = jsonResp({
            access_token: accessToken,
            token_type: "Bearer",
            expires_in: ACCESS_TOKEN_TTL_S,
            refresh_token: refreshToken,
            scope: rec.scope,
          });
          return resp;
        }

        if (grantType === "refresh_token") {
          const refresh = params.refresh_token || "";
          if (!refresh) {
            resp = jsonResp({ error: "invalid_request" }, 400);
            return resp;
          }
          const consumed = await rpc<{
            ok: boolean;
            token?: { account_id: string; client_id: string; resource: string; scope: string };
          }>(coord, "consumeRefreshToken", { tokenHash: await sha256Hex(refresh) });
          if (!consumed.ok || !consumed.token) {
            resp = jsonResp({ error: "invalid_grant" }, 400);
            return resp;
          }
          const t = consumed.token;
          logAccountId = t.account_id;

          const accessToken = randomTokenBase64Url(32);
          const newRefresh = randomTokenBase64Url(32);
          await rpc(coord, "storeTokens", {
            accessHash: await sha256Hex(accessToken),
            refreshHash: await sha256Hex(newRefresh),
            account_id: t.account_id,
            client_id: t.client_id,
            resource: t.resource,
            scope: t.scope,
            accessTtlS: ACCESS_TOKEN_TTL_S,
            refreshTtlS: REFRESH_TOKEN_TTL_S,
          });
          resp = jsonResp({
            access_token: accessToken,
            token_type: "Bearer",
            expires_in: ACCESS_TOKEN_TTL_S,
            refresh_token: newRefresh,
            scope: t.scope,
          });
          return resp;
        }

        resp = jsonResp({ error: "unsupported_grant_type" }, 400);
        return resp;
      }

      // 9. OAuth Token Revocation (RFC 7009)
      if (request.method === "POST" && path === "/revoke") {
        const params = await parseBodyParams(request);
        const token = params.token || "";
        if (token) {
          await rpc(coord, "revokeToken", { tokenHash: await sha256Hex(token) });
        }
        resp = jsonResp({ ok: true }, 200);
        return resp;
      }

      // 10. MCP Streamable HTTP Endpoint (/mcp)
      if (path === "/mcp") {
        const auth = await authenticateBearer(request, env);
        if (!auth.valid || !auth.account_id || !auth.handle) {
          resp = unauthorizedMcp(env, auth.reason ?? "invalid_token");
          return resp;
        }
        logAccountId = auth.account_id;

        if (request.method !== "POST") {
          resp = jsonResp({ error: "method_not_allowed" }, 405, { Allow: "POST" });
          return resp;
        }

        // A6: Rate limit per IP (60/min) AND per account (120/min) BEFORE hitting AccountDO!
        const rlIp = await rpc<{ allowed: boolean; retryAfter: number; usage?: Record<string, unknown> }>(
          coord,
          "rateLimit",
          { bucket: "mcp_ip:" + ip, limit: 60, windowMs: 60_000 },
        );
        await maybeSendAlert(env, ctx, rlIp.usage as never);
        if (!rlIp.allowed) {
          resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(rlIp.retryAfter) });
          return resp;
        }
        const rlAcct = await rpc<{ allowed: boolean; retryAfter: number }>(coord, "rateLimit", {
          bucket: "mcp_acct:" + auth.account_id,
          limit: 120,
          windowMs: 60_000,
          reqDelta: 0,
        });
        if (!rlAcct.allowed) {
          resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(rlAcct.retryAfter) });
          return resp;
        }

        // Guard raw HTTP body size before parsing (prevent oversized payloads)
        const rawText = await request.text();
        if (rawText.length > 32_768) {
          resp = jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Request body too large" } }, 413);
          return resp;
        }
        let msg: { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };
        try {
          msg = JSON.parse(rawText);
        } catch {
          resp = jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
          return resp;
        }

        const id = msg.id ?? null;
        const method = msg.method || "";

        if (method === "notifications/initialized") {
          resp = withSecurityHeaders(new Response(null, { status: 202 }));
          return resp;
        }
        if (method === "ping") {
          resp = jsonResp({ jsonrpc: "2.0", id, result: {} });
          return resp;
        }
        if (method === "initialize") {
          const reqVer = typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : "";
          const chosen = (PROTOCOL_VERSIONS as readonly string[]).includes(reqVer)
            ? reqVer
            : PROTOCOL_VERSIONS[0];
          resp = jsonResp({
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: chosen,
              capabilities: { tools: {} },
              serverInfo: { name: "firefly-remote", version: env.SERVER_VERSION || "0.3.4" },
            },
          });
          return resp;
        }
        if (method === "tools/list") {
          resp = jsonResp({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
          return resp;
        }
        if (method === "tools/call") {
          const rawTool = typeof msg.params?.name === "string" ? msg.params.name : "";
          const toolName = TOOL_ALIASES[rawTool] ?? rawTool;
          const toolArgs = (msg.params?.arguments as Record<string, unknown>) ?? {};

          // Route STRICTLY to the token's own AccountDO — never a client-supplied account_id!
          const acctRes = await rpc<{ isError?: boolean; data: unknown }>(
            accountStub(env, auth.account_id),
            "toolCall",
            {
              account_id: auth.account_id,
              handle: auth.handle,
              tool: toolName,
              arguments: toolArgs,
            },
          );
          resp = jsonResp({
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(acctRes.data) }],
              isError: Boolean(acctRes.isError),
            },
          });
          return resp;
        }

        resp = jsonResp({
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: "Method not found: " + method },
        });
        return resp;
      }

      // 11. Account Portal (/account) & Account Management Actions (not MCP tools!)
      if (path === "/account" && request.method === "GET") {
        const actor = await resolveAccountActor(request, env);
        if (!actor.ok) {
          resp = withSecurityHeaders(Response.redirect(origin + "/login?return_to=/account", 302));
          return resp;
        }
        logAccountId = actor.account_id;
        const [linksRes, invitesRes, appsRes] = await Promise.all([
          rpc<{ links: Array<{ peer_handle: string; peer_role: string; linked_at: string }> }>(
            accountStub(env, actor.account_id),
            "listLinks",
          ),
          rpc<{ invites: Array<{ invite_id: string; direction: string; from_handle: string; to_handle: string | null; state: string; expires_at: string }> }>(
            coord,
            "listInvites",
            { account_id: actor.account_id },
          ),
          rpc<{ apps: Array<{ client_id: string; client_name: string; authorized_at: number }> }>(
            coord,
            "listConnectedApps",
            { account_id: actor.account_id },
          ),
        ]);
        resp = htmlResp(
          renderAccountPage({
            handle: actor.handle,
            isReviewer: actor.is_reviewer,
            csrfToken: actor.csrf_token || "",
            links: linksRes.links,
            invites: invitesRes.invites,
            apps: appsRes.apps,
            banner: url.searchParams.get("msg") || undefined,
            error: url.searchParams.get("err") || undefined,
          }),
          200,
          undefined,
          true,
        );
        return resp;
      }

      if (path.startsWith("/account/") && request.method === "POST") {
        const actor = await resolveAccountActor(request, env);
        if (!actor.ok) {
          resp = jsonResp({ error: "unauthorized" }, 401);
          return resp;
        }
        logAccountId = actor.account_id;
        const params = await parseBodyParams(request);
        if (actor.via === "session") {
          if (!params.csrf_token || !actor.csrf_token || !timingSafeEqual(params.csrf_token, actor.csrf_token)) {
            resp = jsonResp({ error: "invalid_csrf" }, 403);
            return resp;
          }
        }
        const wantsJson = (request.headers.get("Accept") || "").includes("application/json") || actor.via === "bearer";

        if (path === "/account/invites/create") {
          const res = await rpc<{ ok: boolean; status?: number; invite_code?: string; invite_id?: string; error?: string }>(
            coord,
            "createInvite",
            { account_id: actor.account_id },
          );
          if (!res.ok) {
            resp = wantsJson
              ? jsonResp({ error: res.error }, res.status ?? 400)
              : withSecurityHeaders(Response.redirect(origin + "/account?err=" + encodeURIComponent(res.error ?? "error"), 302));
            return resp;
          }
          resp = wantsJson
            ? jsonResp(res, 201)
            : withSecurityHeaders(
                Response.redirect(
                  origin + "/account?msg=" + encodeURIComponent("Invite code (shown once): " + res.invite_code),
                  302,
                ),
              );
          return resp;
        }

        if (path === "/account/invites/present") {
          const code = (params.invite_code || "").trim();
          if (!code) {
            resp = jsonResp({ error: "invite_code_required" }, 400);
            return resp;
          }
          const res = await rpc<{ ok: boolean; status?: number; state?: string; from_handle?: string; error?: string }>(
            coord,
            "presentInvite",
            { account_id: actor.account_id, inviteHash: await sha256Hex(code) },
          );
          if (!res.ok) {
            resp = wantsJson
              ? jsonResp({ error: res.error }, res.status ?? 400)
              : withSecurityHeaders(Response.redirect(origin + "/account?err=" + encodeURIComponent(res.error ?? "error"), 302));
            return resp;
          }
          resp = wantsJson
            ? jsonResp(res, 200)
            : withSecurityHeaders(
                Response.redirect(
                  origin + "/account?msg=" + encodeURIComponent("Invite presented; waiting for confirmation from " + res.from_handle),
                  302,
                ),
              );
          return resp;
        }

        if (path === "/account/invites/confirm") {
          const inviteId = (params.invite_id || "").trim();
          const inviteCode = (params.invite_code || "").trim();
          const res = await rpc<{
            ok: boolean;
            status?: number;
            error?: string;
            invite?: { from_account_id: string; from_handle: string; to_account_id: string; to_handle: string };
          }>(coord, "confirmInvite", {
            account_id: actor.account_id,
            invite_id: inviteId,
            inviteHash: inviteCode ? await sha256Hex(inviteCode) : undefined,
          });
          if (!res.ok || !res.invite) {
            resp = wantsJson
              ? jsonResp({ error: res.error }, res.status ?? 400)
              : withSecurityHeaders(Response.redirect(origin + "/account?err=" + encodeURIComponent(res.error ?? "error"), 302));
            return resp;
          }
          const inv = res.invite;
          // Create mutual links in BOTH AccountDOs
          await Promise.all([
            rpc(accountStub(env, inv.from_account_id), "addLink", {
              peer_account_id: inv.to_account_id,
              peer_handle: inv.to_handle,
            }),
            rpc(accountStub(env, inv.to_account_id), "addLink", {
              peer_account_id: inv.from_account_id,
              peer_handle: inv.from_handle,
            }),
          ]);
          resp = wantsJson
            ? jsonResp({ ok: true, linked_with: inv.to_handle })
            : withSecurityHeaders(
                Response.redirect(origin + "/account?msg=" + encodeURIComponent("Linked with " + inv.to_handle), 302),
              );
          return resp;
        }

        if (path === "/account/unlink") {
          const peerHandle = (params.peer_handle || "").trim();
          const rm = await rpc<{ ok: boolean; removedPeerId: string | null }>(
            accountStub(env, actor.account_id),
            "removeLink",
            { peer_handle: peerHandle },
          );
          if (rm.removedPeerId) {
            await rpc(accountStub(env, rm.removedPeerId), "removeLink", { peer_account_id: actor.account_id });
          }
          resp = wantsJson
            ? jsonResp({ ok: true, unlinked: peerHandle })
            : withSecurityHeaders(Response.redirect(origin + "/account?msg=" + encodeURIComponent("Unlinked " + peerHandle), 302));
          return resp;
        }

        if (path === "/account/revoke-app") {
          const clientId = (params.client_id || "").trim();
          if (!clientId || clientId.length > 128) {
            resp = jsonResp({ error: "client_id_required" }, 400);
            return resp;
          }
          const rv = await rpc<{ ok: boolean; revoked: number }>(coord, "revokeClientTokens", {
            account_id: actor.account_id,
            client_id: clientId,
          });
          resp = wantsJson
            ? jsonResp({ ok: true, revoked_client_id: clientId, revoked_tokens: rv.revoked })
            : withSecurityHeaders(
                Response.redirect(origin + "/account?msg=" + encodeURIComponent("App access revoked"), 302),
              );
          return resp;
        }

        if (path === "/account/revoke-tokens") {
          await rpc(coord, "revokeAllAccountTokens", { account_id: actor.account_id });
          resp = wantsJson
            ? jsonResp({ ok: true, revoked_all_tokens: true })
            : withSecurityHeaders(Response.redirect(origin + "/account?msg=" + encodeURIComponent("All tokens revoked"), 302));
          return resp;
        }

        if (path === "/account/delete") {
          const acctDel = await rpc<{ ok: boolean; peerIds: string[]; deletedMessages: number; deletedLinks: number }>(
            accountStub(env, actor.account_id),
            "deleteAll",
          );
          // Remove links from all peers' AccountDOs
          await Promise.all(
            (acctDel.peerIds || []).map((pid) =>
              rpc(accountStub(env, pid), "removeLink", { peer_account_id: actor.account_id }),
            ),
          );
          const coordDel = await rpc<{ ok: boolean; counts?: Record<string, number> }>(coord, "deleteAccount", {
            account_id: actor.account_id,
          });
          const summary = {
            ok: true,
            account_deleted: true,
            deleted_messages: acctDel.deletedMessages,
            deleted_links: acctDel.deletedLinks,
            deleted_coordinator: coordDel.counts ?? {},
          };
          const headers = new Headers();
          headers.append("Set-Cookie", buildCookie("__Host-ff_session", "", 0));
          if (wantsJson) {
            headers.set("Content-Type", "application/json; charset=utf-8");
            resp = withSecurityHeaders(new Response(JSON.stringify(summary), { status: 200, headers }));
            return resp;
          }
          resp = htmlResp(
            `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Account deleted</title><link rel="stylesheet" href="/assets/firefly-remote.css" /></head><body><h1>Account deleted</h1><p>Your Durable Object, messages (${acctDel.deletedMessages}), links (${acctDel.deletedLinks}), tokens, and invites have been permanently removed.</p></body></html>`,
            200,
            headers,
            true,
          );
          return resp;
        }
      }

      // Per-IP rate limit for every /admin route, using the existing coordinator counter.
      // The IP is stored only as an HMAC pseudonym (bucket prefix admin_ip:).
      // A request carrying a valid admin secret is never rate limited, so the operator can always act during an attack.
      const adminSecretOk =
        (path === "/admin" || path.startsWith("/admin/")) &&
        ((await adminAuthorized(request, env)) ||
          (!!env.ADMIN_PROVISION_SECRET &&
            (await adminAuthorized(request, { ...env, ADMIN_SECRET: env.ADMIN_PROVISION_SECRET } as Env))));
      if (!adminSecretOk && (path === "/admin" || path.startsWith("/admin/"))) {
        const rlAdmin = await rpc<{ allowed: boolean; retryAfter: number }>(coord, "rateLimit", {
          bucket: "admin_ip:" + ip,
          limit: 30,
          windowMs: 60_000,
        });
        // Global cap across all clients, so rotating source addresses cannot bypass the per-IP limit.
        const rlAdminAll = rlAdmin.allowed
          ? await rpc<{ allowed: boolean; retryAfter: number }>(coord, "rateLimit", {
              bucket: "admin_global",
              limit: 60,
              windowMs: 60_000,
            })
          : rlAdmin;
        if (!rlAdmin.allowed || !rlAdminAll.allowed) {
          const ra = !rlAdmin.allowed ? rlAdmin.retryAfter : rlAdminAll.retryAfter;
          resp = jsonResp({ error: "too_many_requests" }, 429, { "Retry-After": String(ra) });
          return resp;
        }
      }

      // 12. Admin endpoint to provision/rotate the two reviewer test accounts (protected by ADMIN_PROVISION_SECRET)
      if (request.method === "POST" && path === "/admin/provision-reviewers") {
        const expectedSecret = env.ADMIN_PROVISION_SECRET || "";
        const providedSecret = request.headers.get("X-Admin-Secret") || "";
        if (!expectedSecret || !providedSecret) {
          resp = jsonResp({ error: "unauthorized" }, 401);
          return resp;
        }
        const [expHash, provHash] = await Promise.all([sha256Hex(expectedSecret), sha256Hex(providedSecret)]);
        if (!timingSafeEqual(expHash, provHash)) {
          resp = jsonResp({ error: "unauthorized" }, 401);
          return resp;
        }

        const body = (await request.json()) as {
          cred_hash_a: string;
          cred_hash_b: string;
          mint_test_tokens?: boolean;
        };
        if (!body.cred_hash_a || !body.cred_hash_b) {
          resp = jsonResp({ error: "cred_hash_a and cred_hash_b required" }, 400);
          return resp;
        }

        const acctA = "acct_reviewer_a";
        const acctB = "acct_reviewer_b";
        const [emailHashA, emailHashB] = await Promise.all([
          sha256Hex("reviewer-a@example.invalid"),
          sha256Hex("reviewer-b@example.invalid"),
        ]);

        await Promise.all([
          rpc(coord, "provisionReviewer", {
            accountId: acctA,
            handle: "reviewer-a",
            emailHash: emailHashA,
            credHash: body.cred_hash_a,
          }),
          rpc(coord, "provisionReviewer", {
            accountId: acctB,
            handle: "reviewer-b",
            emailHash: emailHashB,
            credHash: body.cred_hash_b,
          }),
        ]);

        // Initialize profiles and mutually link reviewer-a <-> reviewer-b ONLY
        await Promise.all([
          rpc(accountStub(env, acctA), "initProfile", {
            account_id: acctA,
            handle: "reviewer-a",
            aliases: ["reviewer-alpha"],
            role: "Reviewer test account A",
            platform: "firefly-remote",
          }),
          rpc(accountStub(env, acctB), "initProfile", {
            account_id: acctB,
            handle: "reviewer-b",
            aliases: ["reviewer-partner", "reviewer-beta"],
            role: "Reviewer partner test account B",
            platform: "firefly-remote",
          }),
        ]);
        await Promise.all([
          rpc(accountStub(env, acctA), "addLink", {
            peer_account_id: acctB,
            peer_handle: "reviewer-b",
            peer_aliases: ["reviewer-partner", "reviewer-beta"],
            peer_role: "Reviewer partner test account B",
            peer_platform: "firefly-remote",
          }),
          rpc(accountStub(env, acctB), "addLink", {
            peer_account_id: acctA,
            peer_handle: "reviewer-a",
            peer_aliases: ["reviewer-alpha"],
            peer_role: "Reviewer test account A",
            peer_platform: "firefly-remote",
          }),
        ]);

        let tokens: { token_a: string; token_b: string } | undefined;
        if (body.mint_test_tokens) {
          const tokA = randomTokenBase64Url(32);
          const tokB = randomTokenBase64Url(32);
          await Promise.all([
            rpc(coord, "storeTokens", {
              accessHash: await sha256Hex(tokA),
              account_id: acctA,
              client_id: "reviewer-harness",
              resource: origin + "/mcp",
              scope: "mcp",
              accessTtlS: 30 * 24 * 3600,
            }),
            rpc(coord, "storeTokens", {
              accessHash: await sha256Hex(tokB),
              account_id: acctB,
              client_id: "reviewer-harness",
              resource: origin + "/mcp",
              scope: "mcp",
              accessTtlS: 30 * 24 * 3600,
            }),
          ]);
          tokens = { token_a: tokA, token_b: tokB };
        }

        resp = jsonResp({
          ok: true,
          accounts: ["reviewer-a", "reviewer-b"],
          ...(tokens ? { tokens } : {}),
        });
        return resp;
      }

      // 13. Admin abuse handling: suspend / reactivate / delete an account.
      // Protected by ADMIN_SECRET if set, otherwise ADMIN_PROVISION_SECRET. Constant-time comparison.
      if (request.method === "POST" && /^\/admin\/accounts\/(suspend|reactivate|delete)$/.test(path)) {
        const adminAction = path.slice("/admin/accounts/".length) as "suspend" | "reactivate" | "delete";
        const expectedSecret = env.ADMIN_SECRET || env.ADMIN_PROVISION_SECRET || "";
        const providedSecret = request.headers.get("X-Admin-Secret") || "";
        const [expHash, provHash] = await Promise.all([sha256Hex(expectedSecret), sha256Hex(providedSecret)]);
        const secretOk = Boolean(expectedSecret) && Boolean(providedSecret) && timingSafeEqual(expHash, provHash);
        if (!secretOk) {
          console.log(JSON.stringify({ event: "admin_account_action", action: adminAction, ok: false, reason: "unauthorized" }));
          resp = jsonResp({ error: "unauthorized" }, 401);
          return resp;
        }
        const body = (await request.json().catch(() => ({}))) as { account_id?: unknown; email_hash?: unknown };
        const accountId = typeof body.account_id === "string" ? body.account_id.trim() : "";
        const emailHash = typeof body.email_hash === "string" ? body.email_hash.trim().toLowerCase() : "";
        const lookup = accountId ? "account_id" : "email_hash";
        if ((!accountId && !emailHash) || (accountId && emailHash) || accountId.length > 128 || (emailHash && !/^[0-9a-f]{64}$/.test(emailHash))) {
          console.log(JSON.stringify({ event: "admin_account_action", action: adminAction, ok: false, reason: "bad_request" }));
          resp = jsonResp({ error: "invalid_request", error_description: "provide exactly one of account_id or email_hash (SHA-256 hex)" }, 400);
          return resp;
        }
        const found = await rpc<{ found: boolean; account_id?: string; suspended?: boolean }>(coord, "adminResolveAccount", {
          account_id: accountId || undefined,
          email_hash: emailHash || undefined,
        });
        if (!found.found || !found.account_id) {
          console.log(JSON.stringify({ event: "admin_account_action", action: adminAction, lookup, ok: false, reason: "not_found" }));
          resp = jsonResp({ error: "account_not_found" }, 404);
          return resp;
        }
        const target = found.account_id;
        logAccountId = target;
        let result: Record<string, unknown>;
        if (adminAction === "suspend") {
          result = await rpc<Record<string, unknown>>(coord, "adminSuspendAccount", { account_id: target });
        } else if (adminAction === "reactivate") {
          result = await rpc<Record<string, unknown>>(coord, "adminReactivateAccount", { account_id: target });
        } else {
          const acctDel = await rpc<{ ok: boolean; peerIds: string[]; deletedMessages: number; deletedLinks: number }>(
            accountStub(env, target),
            "deleteAll",
          );
          await Promise.all(
            (acctDel.peerIds || []).map((pid) => rpc(accountStub(env, pid), "removeLink", { peer_account_id: target })),
          );
          const coordDel = await rpc<{ ok: boolean; counts?: Record<string, number> }>(coord, "deleteAccount", { account_id: target });
          result = {
            ok: true,
            account_deleted: true,
            deleted_messages: acctDel.deletedMessages,
            deleted_links: acctDel.deletedLinks,
            deleted_coordinator: coordDel.counts ?? {},
          };
        }
        // Audit log: action, opaque account id, lookup kind, outcome. No email, hash, handle, token or body.
        console.log(
          JSON.stringify({ event: "admin_account_action", action: adminAction, account_id: target, lookup, ok: result.ok !== false }),
        );
        resp = jsonResp({ action: adminAction, account_id: target, ...result }, result.ok === false ? 404 : 200);
        return resp;
      }

      // Operator-only backup bookmarks and point-in-time restore (docs/BACKUP-RESTORE.md)
      if (request.method === "POST" && (path === "/admin/backup-bookmarks" || path === "/admin/restore")) {
        if (!(await adminAuthorized(request, env))) {
          resp = jsonResp({ error: "unauthorized" }, 401);
          return resp;
        }
        if (path === "/admin/backup-bookmarks") {
          resp = jsonResp(await recordBookmarks(env));
          return resp;
        }
        const body = (await request.json().catch(() => ({}))) as {
          target?: string;
          account_id?: string;
          bookmark?: string;
          at?: string;
          confirm?: unknown;
        };
        const restored = await restoreObject(env, body);
        console.log(JSON.stringify({ event: "admin_restore", target: body.target ?? null, status: restored.status }));
        resp = jsonResp(restored.body, restored.status);
        return resp;
      }

      // Dedicated restore-drill account: separate from reviewer-a/b and from the coordinator.
      if (request.method === "POST" && (path === "/admin/restore-test-account" || path === "/admin/restore-test-account/delete")) {
        if (!(await adminAuthorized(request, env))) {
          resp = jsonResp({ error: "unauthorized" }, 401);
          return resp;
        }
        if (path === "/admin/restore-test-account") {
          const body = (await request.json().catch(() => ({}))) as { mint_token?: unknown };
          const emailHash = await sha256Hex("restore-drill@example.invalid");
          const provisioned = await rpc<{ ok: boolean; error?: string; accountId?: string; handle?: string }>(
            coord,
            "provisionRestoreTestAccount",
            {
              accountId: RESTORE_TEST_ACCOUNT_ID,
              handle: RESTORE_TEST_HANDLE,
              emailHash,
            },
          );
          if (!provisioned.ok) {
            resp = jsonResp({ error: provisioned.error ?? "provision_failed" }, 409);
            return resp;
          }
          await rpc(accountStub(env, RESTORE_TEST_ACCOUNT_ID), "deleteAll");
          await rpc(accountStub(env, RESTORE_TEST_ACCOUNT_ID), "initProfile", {
            account_id: RESTORE_TEST_ACCOUNT_ID,
            handle: RESTORE_TEST_HANDLE,
            role: "Restore drill account",
            platform: "firefly-remote",
          });
          await rpc(coord, "revokeAllAccountTokens", { account_id: RESTORE_TEST_ACCOUNT_ID });
          let token: string | undefined;
          if (body.mint_token !== false) {
            token = randomTokenBase64Url(32);
            await rpc(coord, "storeTokens", {
              accessHash: await sha256Hex(token),
              account_id: RESTORE_TEST_ACCOUNT_ID,
              client_id: "restore-drill",
              resource: origin + "/mcp",
              scope: "mcp",
              accessTtlS: 3600,
            });
          }
          console.log(JSON.stringify({ event: "admin_restore_test_account", action: "create", account_id: RESTORE_TEST_ACCOUNT_ID, ok: true }));
          resp = jsonResp({
            ok: true,
            account_id: RESTORE_TEST_ACCOUNT_ID,
            handle: RESTORE_TEST_HANDLE,
            is_reviewer: false,
            ...(token ? { token } : {}),
          });
          return resp;
        }

        const acctDel = await rpc<{ ok: boolean; peerIds: string[]; deletedMessages: number; deletedLinks: number }>(
          accountStub(env, RESTORE_TEST_ACCOUNT_ID),
          "deleteAll",
        );
        await Promise.all(
          (acctDel.peerIds || []).map((pid) => rpc(accountStub(env, pid), "removeLink", { peer_account_id: RESTORE_TEST_ACCOUNT_ID })),
        );
        const coordDel = await rpc<{ ok: boolean; counts?: Record<string, number> }>(coord, "deleteAccount", {
          account_id: RESTORE_TEST_ACCOUNT_ID,
        });
        console.log(JSON.stringify({ event: "admin_restore_test_account", action: "delete", account_id: RESTORE_TEST_ACCOUNT_ID, ok: true }));
        resp = jsonResp({
          ok: true,
          account_deleted: true,
          account_id: RESTORE_TEST_ACCOUNT_ID,
          deleted_messages: acctDel.deletedMessages,
          deleted_links: acctDel.deletedLinks,
          deleted_coordinator: coordDel.counts ?? {},
          existed: coordDel.ok !== false,
        });
        return resp;
      }

      resp = jsonResp({ error: "not_found" }, 404);
      return resp;
    } finally {
      // Structured log: route, status, opaque account_id, duration — NEVER body, token, code, or email
      const dur = Date.now() - startMs;
      console.log(JSON.stringify({ route: path, method: request.method, account_id: logAccountId, duration_ms: dur }));
    }
  },

  async scheduled(_controller: ScheduledController, env: Env, _ctx: ExecutionContext): Promise<void> {
    await runMonitor(env);
  },

  async email(message: ForwardableEmailMessage, env: Env, _ctx: ExecutionContext): Promise<void> {
    try {
      // Read up to 64 KB from message.raw to preserve header order and stay well under 10 ms CPU
      const reader = message.raw.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      const MAX_BYTES = 65_536;
      while (total < MAX_BYTES) {
        const { done, value } = await reader.read();
        if (done) break;
        const remaining = MAX_BYTES - total;
        chunks.push(value.byteLength > remaining ? value.subarray(0, remaining) : value);
        total += Math.min(value.byteLength, remaining);
      }
      reader.releaseLock();

      const merged = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        merged.set(c, offset);
        offset += c.byteLength;
      }
      const rawText = new TextDecoder("utf-8").decode(merged);

      const authRes = verifyInboundLoginEmail(rawText);
      if (!authRes.ok) {
        console.log(JSON.stringify({ event: "email_login_rejected", reason: authRes.reason }));
        message.setReject("Login email rejected: " + authRes.reason);
        return;
      }

      const [codeHash, emailHash] = await Promise.all([
        sha256Hex(authRes.loginCode),
        sha256Hex(authRes.fromEmail),
      ]);

      const verifyRes = await rpc<{ ok: boolean; reason?: string }>(
        coordinatorStub(env),
        "verifyInboundEmailLogin",
        { codeHash, emailHash },
      );

      if (!verifyRes.ok) {
        console.log(JSON.stringify({ event: "email_login_rejected", reason: verifyRes.reason ?? "invalid_code" }));
        message.setReject("Login email rejected: " + (verifyRes.reason ?? "invalid_code"));
        return;
      }

      console.log(JSON.stringify({ event: "email_login_verified" }));
    } catch {
      console.log(JSON.stringify({ event: "email_login_rejected", reason: "internal_error" }));
      message.setReject("Login email rejected");
    }
  },
};

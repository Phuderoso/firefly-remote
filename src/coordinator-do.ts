import { DurableObject } from "cloudflare:workers";
import {
  AUTH_CODE_TTL_MS,
  Env,
  INVITE_TTL_MS,
  LOGIN_CODE_TTL_MS,
  MAX_DAILY_INVITES_PER_ACCOUNT,
  MAX_DCR_CLIENTS,
  SESSION_TTL_MS,
} from "./types";
import { hmacSha256Utf8Hex, randomTokenHex, sha256Hex, timingSafeEqual, utcDayString } from "./crypto";

// Rate-limit buckets keyed by client IP. The IP is replaced by HMAC-SHA256(secret, ip)
// before it is written, so the raw IP address is never stored.
const IP_BUCKET_PREFIXES = ["reg_ip:", "login_ip:", "tok_ip:", "mcp_ip:", "rev_ip:", "admin_ip:"];
const IP_PSEUDONYM_RE = /^[0-9a-f]{64}$/;
// Hard cap on any rate-limit window: no counter row can outlive this.
export const RATE_LIMIT_MAX_WINDOW_MS = 2 * 60 * 60 * 1000;
// Periodic purge interval (DO alarm).
export const PURGE_ALARM_INTERVAL_MS = 60 * 60 * 1000;
// Used only if the secret is missing: random per isolate, never persisted, never logged.
let ephemeralIpKey: string | null = null;

export class GlobalCoordinatorDO extends DurableObject<Env> {
  private initialized = false;

  private ensureSchema(): void {
    if (this.initialized) return;
    const sql = this.ctx.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS daily_usage (
        day_utc TEXT PRIMARY KEY,
        requests INTEGER NOT NULL DEFAULT 0,
        writes INTEGER NOT NULL DEFAULT 0,
        alert_cb_sent INTEGER NOT NULL DEFAULT 0,
        alert_acct_sent INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS rate_limits (
        bucket TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        reset_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS accounts (
        account_id TEXT PRIMARY KEY,
        email_hash TEXT UNIQUE NOT NULL,
        handle TEXT UNIQUE NOT NULL,
        is_reviewer INTEGER NOT NULL DEFAULT 0,
        reviewer_cred_hash TEXT,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris TEXT NOT NULL,
        grant_types TEXT NOT NULL,
        token_endpoint_auth_method TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS login_challenges (
        session_id_hash TEXT PRIMARY KEY,
        code_hash TEXT UNIQUE NOT NULL,
        email_hash TEXT,
        verified INTEGER NOT NULL DEFAULT 0,
        used INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        session_hash TEXT PRIMARY KEY,
        account_id TEXT NOT NULL,
        csrf_token TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS auth_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS tokens (
        token_hash TEXT PRIMARY KEY,
        token_type TEXT NOT NULL,
        account_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS invites (
        invite_hash TEXT PRIMARY KEY,
        from_account_id TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        to_account_id TEXT,
        to_handle TEXT,
        state TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS daily_invites (
        account_id TEXT NOT NULL,
        day_utc TEXT NOT NULL,
        count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (account_id, day_utc)
      );
    `);
    // Migration: suspension flag for abuse handling (idempotent).
    const cols = sql.exec<{ name: string }>(`PRAGMA table_info(accounts)`).toArray().map((c) => c.name);
    if (!cols.includes("suspended")) {
      sql.exec(`ALTER TABLE accounts ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0`);
    }
    if (!cols.includes("suspended_at")) {
      sql.exec(`ALTER TABLE accounts ADD COLUMN suspended_at INTEGER`);
    }
    if (!cols.includes("is_test")) {
      sql.exec(`ALTER TABLE accounts ADD COLUMN is_test INTEGER NOT NULL DEFAULT 0`);
    }
    sql.exec(`
      CREATE TABLE IF NOT EXISTS monitor_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        status TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
    `);
    this.initialized = true;
  }

  private isSuspended(accountId: string): boolean {
    const rows = this.ctx.storage.sql
      .exec<{ suspended: number }>(`SELECT suspended FROM accounts WHERE account_id = ?`, accountId)
      .toArray();
    return rows.length > 0 && rows[0].suspended === 1;
  }

  private getCbThreshold(): number {
    const n = Number(this.env.CIRCUIT_BREAKER_THRESHOLD ?? 80000);
    return Number.isFinite(n) && n > 0 ? n : 80000;
  }

  private getMaxAccounts(): number {
    const n = Number(this.env.MAX_ACTIVE_ACCOUNTS ?? 100);
    return Number.isFinite(n) && n > 0 ? n : 100;
  }

  private bumpUsage(reqDelta: number, writeDelta: number): {
    circuitOpen: boolean;
    sendCbAlert: boolean;
    sendAcctAlert: boolean;
    requests: number;
    writes: number;
    activeAccounts: number;
  } {
    const sql = this.ctx.storage.sql;
    const day = utcDayString();
    sql.exec(
      `INSERT INTO daily_usage (day_utc, requests, writes) VALUES (?, ?, ?)
       ON CONFLICT(day_utc) DO UPDATE SET requests = requests + excluded.requests, writes = writes + excluded.writes`,
      day,
      reqDelta,
      writeDelta,
    );
    const usage = sql
      .exec<{ requests: number; writes: number; alert_cb_sent: number; alert_acct_sent: number }>(
        `SELECT requests, writes, alert_cb_sent, alert_acct_sent FROM daily_usage WHERE day_utc = ?`,
        day,
      )
      .one();
    const acctCount = sql
      .exec<{ c: number }>(`SELECT COUNT(*) AS c FROM accounts WHERE is_reviewer = 0 AND is_test = 0`)
      .one().c;

    const threshold = this.getCbThreshold();
    const circuitOpen = usage.requests >= threshold || usage.writes >= threshold;
    let sendCbAlert = false;
    let sendAcctAlert = false;

    if (circuitOpen && usage.alert_cb_sent === 0) {
      sql.exec(`UPDATE daily_usage SET alert_cb_sent = 1 WHERE day_utc = ?`, day);
      sendCbAlert = true;
    }
    if (acctCount > 80 && usage.alert_acct_sent === 0) {
      sql.exec(`UPDATE daily_usage SET alert_acct_sent = 1 WHERE day_utc = ?`, day);
      sendAcctAlert = true;
    }

    return {
      circuitOpen,
      sendCbAlert,
      sendAcctAlert,
      requests: usage.requests,
      writes: usage.writes,
      activeAccounts: acctCount,
    };
  }

  private ipKey(): string {
    const k = this.env.RATE_LIMIT_IP_HMAC_KEY;
    if (k && k.length >= 16) return k;
    if (!ephemeralIpKey) ephemeralIpKey = randomTokenHex(32);
    return ephemeralIpKey;
  }

  /** Replace the IP part of an IP-keyed bucket with its HMAC-SHA256 pseudonym. */
  private async pseudonymizeBucket(bucket: string): Promise<string> {
    for (const p of IP_BUCKET_PREFIXES) {
      if (bucket.startsWith(p)) {
        const rest = bucket.slice(p.length);
        if (IP_PSEUDONYM_RE.test(rest)) return bucket;
        return p + (await hmacSha256Utf8Hex(this.ipKey(), rest));
      }
    }
    return bucket;
  }

  /**
   * Delete expired rows: rate-limit counters past reset_at (and any legacy row that
   * still holds a plain-text IP), tokens, authorization codes, login challenges,
   * sessions and invites past expires_at.
   */
  private purgeExpired(): Record<string, number> {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const out: Record<string, number> = {};
    out.rate_limits = sql.exec(`DELETE FROM rate_limits WHERE reset_at <= ?`, now).rowsWritten;
    // Legacy rows written before IP pseudonymization: drop any IP bucket not keyed by a 64-hex HMAC.
    let legacy = 0;
    for (const p of IP_BUCKET_PREFIXES) {
      const rows = sql
        .exec<{ bucket: string }>(`SELECT bucket FROM rate_limits WHERE substr(bucket, 1, ?) = ?`, p.length, p)
        .toArray();
      for (const r of rows) {
        if (!IP_PSEUDONYM_RE.test(r.bucket.slice(p.length))) {
          legacy += sql.exec(`DELETE FROM rate_limits WHERE bucket = ?`, r.bucket).rowsWritten;
        }
      }
    }
    out.rate_limits_legacy_ip = legacy;
    // Safety net: nothing in rate_limits may live longer than the max window.
    out.rate_limits_over_cap = sql.exec(
      `DELETE FROM rate_limits WHERE reset_at > ?`,
      now + RATE_LIMIT_MAX_WINDOW_MS,
    ).rowsWritten;
    out.tokens = sql.exec(`DELETE FROM tokens WHERE expires_at <= ?`, now).rowsWritten;
    out.auth_codes = sql.exec(`DELETE FROM auth_codes WHERE expires_at <= ?`, now).rowsWritten;
    out.login_challenges = sql.exec(`DELETE FROM login_challenges WHERE expires_at <= ?`, now).rowsWritten;
    out.sessions = sql.exec(`DELETE FROM sessions WHERE expires_at <= ?`, now).rowsWritten;
    out.invites = sql.exec(`DELETE FROM invites WHERE expires_at <= ?`, now).rowsWritten;
    out.oauth_clients_unused = sql.exec(
      `DELETE FROM oauth_clients WHERE last_used_at IS NULL AND created_at < ?`,
      now - 24 * 60 * 60 * 1000,
    ).rowsWritten;
    return out;
  }

  private async ensurePurgeAlarm(): Promise<void> {
    try {
      const current = await this.ctx.storage.getAlarm();
      if (current === null) {
        await this.ctx.storage.setAlarm(Date.now() + PURGE_ALARM_INTERVAL_MS);
      }
    } catch {
      // Alarm scheduling failure must not break requests; opportunistic purge still runs.
    }
  }

  async alarm(): Promise<void> {
    this.ensureSchema();
    this.purgeExpired();
    await this.ctx.storage.setAlarm(Date.now() + PURGE_ALARM_INTERVAL_MS);
  }

  private async checkRateLimit(bucket: string, limit: number, windowMs: number): Promise<{
    allowed: boolean;
    retryAfter: number;
    remaining: number;
  }> {
    bucket = await this.pseudonymizeBucket(bucket);
    windowMs = Math.min(windowMs, RATE_LIMIT_MAX_WINDOW_MS);
    this.purgeExpired();
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const rows = sql
      .exec<{ count: number; reset_at: number }>(
        `SELECT count, reset_at FROM rate_limits WHERE bucket = ?`,
        bucket,
      )
      .toArray();

    if (rows.length === 0 || rows[0].reset_at <= now) {
      const resetAt = now + windowMs;
      sql.exec(
        `INSERT INTO rate_limits (bucket, count, reset_at) VALUES (?, 1, ?)
         ON CONFLICT(bucket) DO UPDATE SET count = 1, reset_at = excluded.reset_at`,
        bucket,
        resetAt,
      );
      return { allowed: true, retryAfter: 0, remaining: Math.max(0, limit - 1) };
    }

    const row = rows[0];
    if (row.count >= limit) {
      const retryAfter = Math.max(1, Math.ceil((row.reset_at - now) / 1000));
      return { allowed: false, retryAfter, remaining: 0 };
    }

    const nextCount = row.count + 1;
    sql.exec(`UPDATE rate_limits SET count = ? WHERE bucket = ?`, nextCount, bucket);
    return { allowed: true, retryAfter: 0, remaining: Math.max(0, limit - nextCount) };
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    await this.ensurePurgeAlarm();
    const url = new URL(request.url);
    const action = url.pathname.replace(/^\/rpc\//, "");
    const body = request.method === "POST" ? ((await request.json()) as Record<string, unknown>) : {};

    try {
      const result = await this.handleAction(action, body);
      return Response.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "internal_error";
      return Response.json({ error: msg }, { status: 500 });
    }
  }

  private async handleAction(action: string, b: Record<string, unknown>): Promise<unknown> {
    const sql = this.ctx.storage.sql;
    const now = Date.now();

    // Opportunistic purge of expired rows on coordinator writes.
    if (
      action === "startLoginChallenge" ||
      action === "completeLoginChallenge" ||
      action === "reviewerLogin" ||
      action === "createAuthCode" ||
      action === "storeTokens" ||
      action === "createInvite" ||
      action === "registerClient"
    ) {
      this.purgeExpired();
    }

    switch (action) {
      case "rateLimit": {
        const bucket = String(b.bucket);
        const limit = Number(b.limit);
        const windowMs = Number(b.windowMs);
        const rl = await this.checkRateLimit(bucket, limit, windowMs);
        const usage = this.bumpUsage(Number(b.reqDelta ?? 1), 1);
        return { ...rl, usage };
      }

      case "bumpUsage": {
        return this.bumpUsage(Number(b.reqDelta ?? 1), Number(b.writeDelta ?? 0));
      }

      case "getUsage": {
        const day = utcDayString();
        const rows = sql
          .exec<{ requests: number; writes: number }>(
            `SELECT requests, writes FROM daily_usage WHERE day_utc = ?`,
            day,
          )
          .toArray();
        const acctCount = sql
          .exec<{ c: number }>(`SELECT COUNT(*) AS c FROM accounts WHERE is_reviewer = 0 AND is_test = 0`)
          .one().c;
        const requests = rows[0]?.requests ?? 0;
        const writes = rows[0]?.writes ?? 0;
        const threshold = this.getCbThreshold();
        return {
          day,
          requests,
          writes,
          activeAccounts: acctCount,
          maxAccounts: this.getMaxAccounts(),
          circuitOpen: requests >= threshold || writes >= threshold,
        };
      }

      case "registerClient": {
        // Prune unused DCR clients older than 24h to defend against DCR floods (A2)
        sql.exec(
          `DELETE FROM oauth_clients WHERE last_used_at IS NULL AND created_at < ?`,
          now - 24 * 60 * 60 * 1000,
        );
        const count = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM oauth_clients`).one().c;
        const maxClients = Number(b.maxClients ?? MAX_DCR_CLIENTS);
        if (count >= maxClients) {
          return { ok: false, status: 429, error: "client_registration_limit_reached" };
        }
        const clientId = "ff_cli_" + randomTokenHex(16);
        sql.exec(
          `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, token_endpoint_auth_method, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
          clientId,
          String(b.client_name ?? "MCP Client"),
          JSON.stringify(b.redirect_uris),
          JSON.stringify(b.grant_types ?? ["authorization_code", "refresh_token"]),
          String(b.token_endpoint_auth_method ?? "none"),
          now,
        );
        this.bumpUsage(0, 1);
        return { ok: true, client_id: clientId };
      }

      case "getClient": {
        const rows = sql
          .exec<{
            client_id: string;
            client_name: string;
            redirect_uris: string;
            grant_types: string;
            token_endpoint_auth_method: string;
          }>(`SELECT * FROM oauth_clients WHERE client_id = ?`, String(b.client_id))
          .toArray();
        if (rows.length === 0) return { found: false };
        return {
          found: true,
          client: {
            ...rows[0],
            redirect_uris: JSON.parse(rows[0].redirect_uris),
            grant_types: JSON.parse(rows[0].grant_types),
          },
        };
      }

      case "startLoginChallenge": {
        const sessionIdHash = String(b.sessionIdHash);
        const codeHash = String(b.codeHash);
        const expiresAt = now + LOGIN_CODE_TTL_MS;
        sql.exec(
          `INSERT INTO login_challenges (session_id_hash, code_hash, email_hash, verified, used, expires_at, created_at)
           VALUES (?, ?, NULL, 0, 0, ?, ?)
           ON CONFLICT(session_id_hash) DO UPDATE SET code_hash = excluded.code_hash, email_hash = NULL, verified = 0, used = 0, expires_at = excluded.expires_at, created_at = excluded.created_at`,
          sessionIdHash,
          codeHash,
          expiresAt,
          now,
        );
        this.bumpUsage(0, 1);
        return { ok: true, expiresAt };
      }

      case "verifyInboundEmailLogin": {
        const codeHash = String(b.codeHash);
        const emailHash = String(b.emailHash);
        // Rate limit per email hash: 5 per hour
        const rl = await this.checkRateLimit("email_acct:" + emailHash, 5, 60 * 60 * 1000);
        if (!rl.allowed) {
          return { ok: false, reason: "email_rate_limited", retryAfter: rl.retryAfter };
        }
        const rows = sql
          .exec<{ session_id_hash: string; verified: number; used: number; expires_at: number }>(
            `SELECT session_id_hash, verified, used, expires_at FROM login_challenges WHERE code_hash = ?`,
            codeHash,
          )
          .toArray();
        if (rows.length === 0) return { ok: false, reason: "code_not_found" };
        const ch = rows[0];
        if (ch.used !== 0 || ch.verified !== 0) return { ok: false, reason: "code_already_used" };
        if (ch.expires_at <= now) return { ok: false, reason: "code_expired" };

        const cur = sql.exec(
          `UPDATE login_challenges SET verified = 1, email_hash = ? WHERE code_hash = ? AND verified = 0 AND used = 0 AND expires_at > ?`,
          emailHash,
          codeHash,
          now,
        );
        if (cur.rowsWritten !== 1) return { ok: false, reason: "code_race_lost" };
        this.bumpUsage(0, 1);
        return { ok: true };
      }

      case "completeLoginChallenge": {
        const sessionIdHash = String(b.sessionIdHash);
        const rows = sql
          .exec<{ code_hash: string; email_hash: string | null; verified: number; used: number; expires_at: number }>(
            `SELECT code_hash, email_hash, verified, used, expires_at FROM login_challenges WHERE session_id_hash = ?`,
            sessionIdHash,
          )
          .toArray();
        if (rows.length === 0) return { ok: false, status: 400, reason: "no_challenge_for_session" };
        const ch = rows[0];
        if (ch.used !== 0) return { ok: false, status: 400, reason: "code_already_used" };
        if (ch.expires_at <= now) return { ok: false, status: 400, reason: "code_expired" };
        if (ch.verified !== 1 || !ch.email_hash) {
          return { ok: false, status: 202, reason: "waiting_for_email" };
        }

        // Check if account already exists for email_hash
        const existing = sql
          .exec<{ account_id: string; handle: string; is_reviewer: number; suspended: number }>(
            `SELECT account_id, handle, is_reviewer, suspended FROM accounts WHERE email_hash = ?`,
            ch.email_hash,
          )
          .toArray();
        if (existing.length > 0 && existing[0].suspended === 1) {
          return { ok: false, status: 403, reason: "account_suspended" };
        }

        let accountId: string;
        let handle: string;
        let isNew = false;

        if (existing.length > 0) {
          accountId = existing[0].account_id;
          handle = existing[0].handle;
        } else {
          // New account registration: enforce circuit breaker and 100-account cap!
          const usage = this.bumpUsage(0, 0);
          if (usage.circuitOpen) {
            return { ok: false, status: 429, reason: "circuit_breaker_open", usage };
          }
          if (usage.activeAccounts >= this.getMaxAccounts()) {
            return { ok: false, status: 429, reason: "account_limit_reached", usage };
          }
          accountId = "acct_" + randomTokenHex(12);
          handle = "user-" + accountId.slice(5, 13);
          sql.exec(
            `INSERT INTO accounts (account_id, email_hash, handle, is_reviewer, created_at)
             VALUES (?, ?, ?, 0, ?)`,
            accountId,
            ch.email_hash,
            handle,
            now,
          );
          isNew = true;
        }

        // Mark challenge used (single-use!)
        const usedCur = sql.exec(
          `UPDATE login_challenges SET used = 1 WHERE session_id_hash = ? AND used = 0`,
          sessionIdHash,
        );
        if (usedCur.rowsWritten !== 1) {
          return { ok: false, status: 400, reason: "code_already_used" };
        }

        const sessionToken = randomTokenHex(32);
        const sessionHash = await sha256Hex(sessionToken);
        const csrfToken = randomTokenHex(16);
        sql.exec(
          `INSERT INTO sessions (session_hash, account_id, csrf_token, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?)`,
          sessionHash,
          accountId,
          csrfToken,
          now + SESSION_TTL_MS,
          now,
        );
        const usage = this.bumpUsage(0, 2);
        return { ok: true, sessionToken, csrfToken, accountId, handle, isNew, usage };
      }

      case "reviewerLogin": {
        const handle = String(b.handle ?? "").trim().toLowerCase();
        const credHash = String(b.credHash ?? "");
        const ip = String(b.ip ?? "unknown");

        const rlIp = await this.checkRateLimit("rev_ip:" + ip, 5, 60 * 1000);
        if (!rlIp.allowed) return { ok: false, status: 429, retryAfter: rlIp.retryAfter, reason: "rate_limited" };
        const rlUser = await this.checkRateLimit("rev_u:" + handle, 10, 60 * 60 * 1000);
        if (!rlUser.allowed) return { ok: false, status: 429, retryAfter: rlUser.retryAfter, reason: "rate_limited" };

        const rows = sql
          .exec<{ account_id: string; handle: string; is_reviewer: number; reviewer_cred_hash: string | null }>(
            `SELECT account_id, handle, is_reviewer, reviewer_cred_hash FROM accounts WHERE LOWER(handle) = ?`,
            handle,
          )
          .toArray();

        if (rows.length === 0 || rows[0].is_reviewer !== 1 || !rows[0].reviewer_cred_hash) {
          return { ok: false, status: 401, reason: "invalid_reviewer_credentials" };
        }
        if (!timingSafeEqual(credHash, rows[0].reviewer_cred_hash)) {
          return { ok: false, status: 401, reason: "invalid_reviewer_credentials" };
        }
        if (this.isSuspended(rows[0].account_id)) {
          return { ok: false, status: 403, reason: "account_suspended" };
        }

        const sessionToken = randomTokenHex(32);
        const sessionHash = await sha256Hex(sessionToken);
        const csrfToken = randomTokenHex(16);
        sql.exec(
          `INSERT INTO sessions (session_hash, account_id, csrf_token, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?)`,
          sessionHash,
          rows[0].account_id,
          csrfToken,
          now + SESSION_TTL_MS,
          now,
        );
        this.bumpUsage(0, 1);
        return { ok: true, sessionToken, csrfToken, accountId: rows[0].account_id, handle: rows[0].handle };
      }

      case "provisionReviewer": {
        const accountId = String(b.accountId);
        const handle = String(b.handle);
        const emailHash = String(b.emailHash);
        const credHash = String(b.credHash);
        sql.exec(
          `INSERT INTO accounts (account_id, email_hash, handle, is_reviewer, reviewer_cred_hash, created_at)
           VALUES (?, ?, ?, 1, ?, ?)
           ON CONFLICT(account_id) DO UPDATE SET handle = excluded.handle, reviewer_cred_hash = excluded.reviewer_cred_hash, is_reviewer = 1`,
          accountId,
          emailHash,
          handle,
          credHash,
          now,
        );
        this.bumpUsage(0, 1);
        return { ok: true, accountId, handle };
      }

      case "getSession": {
        const sessionHash = String(b.sessionHash);
        const rows = sql
          .exec<{ account_id: string; csrf_token: string; expires_at: number }>(
            `SELECT account_id, csrf_token, expires_at FROM sessions WHERE session_hash = ?`,
            sessionHash,
          )
          .toArray();
        if (rows.length === 0 || rows[0].expires_at <= now) return { found: false };
        const acct = sql
          .exec<{ account_id: string; handle: string; is_reviewer: number; suspended: number }>(
            `SELECT account_id, handle, is_reviewer, suspended FROM accounts WHERE account_id = ?`,
            rows[0].account_id,
          )
          .toArray();
        if (acct.length === 0 || acct[0].suspended === 1) return { found: false };
        return {
          found: true,
          account_id: acct[0].account_id,
          handle: acct[0].handle,
          is_reviewer: acct[0].is_reviewer === 1,
          csrf_token: rows[0].csrf_token,
        };
      }

      case "createAuthCode": {
        const codeHash = String(b.codeHash);
        sql.exec(
          `INSERT INTO auth_codes (code_hash, client_id, account_id, redirect_uri, code_challenge, code_challenge_method, resource, scope, used, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
          codeHash,
          String(b.client_id),
          String(b.account_id),
          String(b.redirect_uri),
          String(b.code_challenge),
          String(b.code_challenge_method),
          String(b.resource),
          String(b.scope ?? "mcp"),
          now + AUTH_CODE_TTL_MS,
        );
        sql.exec(`UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ?`, now, String(b.client_id));
        this.bumpUsage(0, 2);
        return { ok: true };
      }

      case "consumeAuthCode": {
        const codeHash = String(b.codeHash);
        const rows = sql
          .exec<{
            client_id: string;
            account_id: string;
            redirect_uri: string;
            code_challenge: string;
            code_challenge_method: string;
            resource: string;
            scope: string;
            used: number;
            expires_at: number;
          }>(`SELECT * FROM auth_codes WHERE code_hash = ?`, codeHash)
          .toArray();
        if (rows.length === 0) return { ok: false, error: "invalid_grant" };
        const row = rows[0];
        if (row.used !== 0 || row.expires_at <= now) return { ok: false, error: "invalid_grant" };

        // Atomic single-use consumption
        const cur = sql.exec(
          `UPDATE auth_codes SET used = 1 WHERE code_hash = ? AND used = 0 AND expires_at > ?`,
          codeHash,
          now,
        );
        if (cur.rowsWritten !== 1) return { ok: false, error: "invalid_grant" };
        this.bumpUsage(0, 1);
        return { ok: true, code: row };
      }

      case "storeTokens": {
        const accessHash = String(b.accessHash);
        const refreshHash = b.refreshHash ? String(b.refreshHash) : null;
        const accountId = String(b.account_id);
        const clientId = String(b.client_id);
        const resource = String(b.resource);
        const scope = String(b.scope ?? "mcp");
        const accessExp = now + Number(b.accessTtlS ?? 3600) * 1000;
        const refreshExp = now + Number(b.refreshTtlS ?? 30 * 24 * 3600) * 1000;

        sql.exec(
          `INSERT INTO tokens (token_hash, token_type, account_id, client_id, resource, scope, revoked, expires_at, created_at)
           VALUES (?, 'access', ?, ?, ?, ?, 0, ?, ?)`,
          accessHash,
          accountId,
          clientId,
          resource,
          scope,
          accessExp,
          now,
        );
        if (refreshHash) {
          sql.exec(
            `INSERT INTO tokens (token_hash, token_type, account_id, client_id, resource, scope, revoked, expires_at, created_at)
             VALUES (?, 'refresh', ?, ?, ?, ?, 0, ?, ?)`,
            refreshHash,
            accountId,
            clientId,
            resource,
            scope,
            refreshExp,
            now,
          );
        }
        this.bumpUsage(0, refreshHash ? 2 : 1);
        return { ok: true };
      }

      case "validateAccessToken": {
        const tokenHash = String(b.tokenHash);
        const expectedResource = String(b.expectedResource);
        const rows = sql
          .exec<{
            account_id: string;
            client_id: string;
            resource: string;
            scope: string;
            revoked: number;
            expires_at: number;
            token_type: string;
          }>(`SELECT * FROM tokens WHERE token_hash = ?`, tokenHash)
          .toArray();
        if (rows.length === 0) return { valid: false, reason: "not_found" };
        const t = rows[0];
        if (t.token_type !== "access" || t.revoked !== 0 || t.expires_at <= now) {
          return { valid: false, reason: "revoked_or_expired" };
        }
        if (t.resource !== expectedResource) {
          return { valid: false, reason: "wrong_audience" };
        }
        const acct = sql
          .exec<{ account_id: string; handle: string; is_reviewer: number }>(
            `SELECT account_id, handle, is_reviewer FROM accounts WHERE account_id = ?`,
            t.account_id,
          )
          .toArray();
        if (acct.length === 0) return { valid: false, reason: "account_deleted" };
        if (this.isSuspended(t.account_id)) return { valid: false, reason: "account_suspended" };
        return {
          valid: true,
          account_id: acct[0].account_id,
          handle: acct[0].handle,
          is_reviewer: acct[0].is_reviewer === 1,
          client_id: t.client_id,
          scope: t.scope,
        };
      }

      case "consumeRefreshToken": {
        const tokenHash = String(b.tokenHash);
        const rows = sql
          .exec<{
            account_id: string;
            client_id: string;
            resource: string;
            scope: string;
            revoked: number;
            expires_at: number;
            token_type: string;
          }>(`SELECT * FROM tokens WHERE token_hash = ?`, tokenHash)
          .toArray();
        if (rows.length === 0) return { ok: false };
        const t = rows[0];
        if (t.token_type !== "refresh" || t.revoked !== 0 || t.expires_at <= now) return { ok: false };
        if (this.isSuspended(t.account_id)) return { ok: false };
        const cur = sql.exec(
          `UPDATE tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0`,
          tokenHash,
        );
        if (cur.rowsWritten !== 1) return { ok: false };
        this.bumpUsage(0, 1);
        return { ok: true, token: t };
      }

      case "revokeToken": {
        const tokenHash = String(b.tokenHash);
        sql.exec(`UPDATE tokens SET revoked = 1 WHERE token_hash = ?`, tokenHash);
        this.bumpUsage(0, 1);
        return { ok: true };
      }

      case "listConnectedApps": {
        const accountId = String(b.account_id);
        const rows = sql
          .exec<{ client_id: string; client_name: string | null; authorized_at: number; active_tokens: number }>(
            `SELECT t.client_id AS client_id, c.client_name AS client_name,
                    MIN(t.created_at) AS authorized_at, COUNT(*) AS active_tokens
             FROM tokens t LEFT JOIN oauth_clients c ON c.client_id = t.client_id
             WHERE t.account_id = ? AND t.revoked = 0 AND t.expires_at > ?
             GROUP BY t.client_id
             ORDER BY authorized_at ASC`,
            accountId,
            now,
          )
          .toArray();
        return {
          apps: rows.map((r) => ({
            client_id: r.client_id,
            client_name: r.client_name ?? "Unknown app",
            authorized_at: r.authorized_at,
            active_tokens: r.active_tokens,
          })),
        };
      }

      case "revokeClientTokens": {
        const accountId = String(b.account_id);
        const clientId = String(b.client_id ?? "");
        if (!clientId) return { ok: false, revoked: 0 };
        const n = sql.exec(
          `UPDATE tokens SET revoked = 1 WHERE account_id = ? AND client_id = ? AND revoked = 0`,
          accountId,
          clientId,
        ).rowsWritten;
        // Pending authorization codes for this app are dropped too.
        sql.exec(`DELETE FROM auth_codes WHERE account_id = ? AND client_id = ?`, accountId, clientId);
        this.bumpUsage(0, 1);
        return { ok: true, revoked: n };
      }

      case "revokeAllAccountTokens": {
        const accountId = String(b.account_id);
        sql.exec(`UPDATE tokens SET revoked = 1 WHERE account_id = ?`, accountId);
        this.bumpUsage(0, 1);
        return { ok: true };
      }

      case "createInvite": {
        const accountId = String(b.account_id);
        const acct = sql
          .exec<{ handle: string; is_reviewer: number }>(
            `SELECT handle, is_reviewer FROM accounts WHERE account_id = ?`,
            accountId,
          )
          .toArray();
        if (acct.length === 0) return { ok: false, status: 404, error: "account_not_found" };
        if (acct[0].is_reviewer === 1) {
          return { ok: false, status: 403, error: "reviewer_account_cannot_invite" };
        }

        const day = utcDayString();
        const usedRows = sql
          .exec<{ count: number }>(
            `SELECT count FROM daily_invites WHERE account_id = ? AND day_utc = ?`,
            accountId,
            day,
          )
          .toArray();
        const used = usedRows[0]?.count ?? 0;
        const maxDaily = Number(b.maxDailyInvites ?? MAX_DAILY_INVITES_PER_ACCOUNT);
        if (used >= maxDaily) {
          return { ok: false, status: 429, error: "daily_invite_limit_reached" };
        }

        const code = randomTokenHex(32);
        const inviteHash = await sha256Hex(code);
        sql.exec(
          `INSERT INTO invites (invite_hash, from_account_id, from_handle, to_account_id, to_handle, state, expires_at, created_at)
           VALUES (?, ?, ?, NULL, NULL, 'created', ?, ?)`,
          inviteHash,
          accountId,
          acct[0].handle,
          now + INVITE_TTL_MS,
          now,
        );
        sql.exec(
          `INSERT INTO daily_invites (account_id, day_utc, count) VALUES (?, ?, 1)
           ON CONFLICT(account_id, day_utc) DO UPDATE SET count = count + 1`,
          accountId,
          day,
        );
        this.bumpUsage(0, 2);
        return { ok: true, invite_code: code, invite_id: inviteHash.slice(0, 16), expires_at: now + INVITE_TTL_MS };
      }

      case "presentInvite": {
        const accountId = String(b.account_id);
        const inviteHash = String(b.inviteHash);
        const acct = sql
          .exec<{ handle: string; is_reviewer: number }>(
            `SELECT handle, is_reviewer FROM accounts WHERE account_id = ?`,
            accountId,
          )
          .toArray();
        if (acct.length === 0) return { ok: false, status: 404, error: "account_not_found" };
        if (acct[0].is_reviewer === 1) {
          return { ok: false, status: 403, error: "reviewer_account_cannot_accept_invite" };
        }

        // Atomic single-winner transition: created -> pending_confirm (A3!)
        const cur = sql.exec(
          `UPDATE invites
           SET to_account_id = ?, to_handle = ?, state = 'pending_confirm'
           WHERE invite_hash = ? AND state = 'created' AND expires_at > ? AND from_account_id != ?`,
          accountId,
          acct[0].handle,
          inviteHash,
          now,
          accountId,
        );
        if (cur.rowsWritten !== 1) {
          return { ok: false, status: 409, error: "invite_invalid_expired_or_already_claimed" };
        }
        this.bumpUsage(0, 1);
        const inv = sql
          .exec<{ from_handle: string; state: string }>(
            `SELECT from_handle, state FROM invites WHERE invite_hash = ?`,
            inviteHash,
          )
          .one();
        return { ok: true, state: inv.state, from_handle: inv.from_handle };
      }

      case "confirmInvite": {
        const accountId = String(b.account_id);
        const inviteIdPrefix = String(b.invite_id ?? "");
        const inviteHashExact = b.inviteHash ? String(b.inviteHash) : null;

        let targetHash = inviteHashExact;
        if (!targetHash && inviteIdPrefix.length >= 8) {
          const found = sql
            .exec<{ invite_hash: string }>(
              `SELECT invite_hash FROM invites WHERE from_account_id = ? AND invite_hash LIKE ?`,
              accountId,
              inviteIdPrefix + "%",
            )
            .toArray();
          if (found.length === 1) targetHash = found[0].invite_hash;
        }
        if (!targetHash) return { ok: false, status: 404, error: "invite_not_found" };

        // Atomic single-winner transition: pending_confirm -> accepted (A3!)
        const cur = sql.exec(
          `UPDATE invites
           SET state = 'accepted'
           WHERE invite_hash = ? AND from_account_id = ? AND state = 'pending_confirm' AND expires_at > ?`,
          targetHash,
          accountId,
          now,
        );
        if (cur.rowsWritten !== 1) {
          return { ok: false, status: 409, error: "invite_not_pending_or_already_confirmed" };
        }
        this.bumpUsage(0, 1);
        const inv = sql
          .exec<{ from_account_id: string; from_handle: string; to_account_id: string; to_handle: string }>(
            `SELECT from_account_id, from_handle, to_account_id, to_handle FROM invites WHERE invite_hash = ?`,
            targetHash,
          )
          .one();
        return { ok: true, invite: inv };
      }

      case "listInvites": {
        const accountId = String(b.account_id);
        const rows = sql
          .exec<{
            invite_hash: string;
            from_account_id: string;
            from_handle: string;
            to_handle: string | null;
            state: string;
            expires_at: number;
          }>(
            `SELECT invite_hash, from_account_id, from_handle, to_handle, state, expires_at
             FROM invites
             WHERE (from_account_id = ? OR to_account_id = ?) AND state IN ('created', 'pending_confirm') AND expires_at > ?
             ORDER BY created_at DESC LIMIT 50`,
            accountId,
            accountId,
            now,
          )
          .toArray();
        return {
          invites: rows.map((r) => ({
            invite_id: r.invite_hash.slice(0, 16),
            direction: r.from_account_id === accountId ? "outgoing" : "incoming",
            from_handle: r.from_handle,
            to_handle: r.to_handle,
            state: r.state,
            expires_at: new Date(r.expires_at).toISOString(),
          })),
        };
      }

      case "adminResolveAccount": {
        const accountId = b.account_id ? String(b.account_id) : null;
        const emailHash = b.email_hash ? String(b.email_hash) : null;
        const rows = accountId
          ? sql
              .exec<{ account_id: string; suspended: number }>(
                `SELECT account_id, suspended FROM accounts WHERE account_id = ?`,
                accountId,
              )
              .toArray()
          : sql
              .exec<{ account_id: string; suspended: number }>(
                `SELECT account_id, suspended FROM accounts WHERE email_hash = ?`,
                emailHash,
              )
              .toArray();
        if (rows.length === 0) return { found: false };
        return { found: true, account_id: rows[0].account_id, suspended: rows[0].suspended === 1 };
      }

      case "adminSuspendAccount": {
        const accountId = String(b.account_id);
        const exists = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM accounts WHERE account_id = ?`, accountId).one().c;
        if (exists === 0) return { ok: false, found: false };
        sql.exec(`UPDATE accounts SET suspended = 1, suspended_at = ? WHERE account_id = ?`, now, accountId);
        const tokens = sql.exec(`UPDATE tokens SET revoked = 1 WHERE account_id = ? AND revoked = 0`, accountId).rowsWritten;
        const sessions = sql.exec(`DELETE FROM sessions WHERE account_id = ?`, accountId).rowsWritten;
        const codes = sql.exec(`DELETE FROM auth_codes WHERE account_id = ?`, accountId).rowsWritten;
        this.bumpUsage(0, 3);
        return { ok: true, found: true, suspended: true, revoked_tokens: tokens, deleted_sessions: sessions, deleted_auth_codes: codes };
      }

      case "adminReactivateAccount": {
        const accountId = String(b.account_id);
        const cur = sql.exec(`UPDATE accounts SET suspended = 0, suspended_at = NULL WHERE account_id = ?`, accountId);
        if (cur.rowsWritten === 0) return { ok: false, found: false };
        this.bumpUsage(0, 1);
        return { ok: true, found: true, suspended: false };
      }

      case "deleteAccount": {
        const accountId = String(b.account_id);
        const acct = sql
          .exec<{ email_hash: string; handle: string }>(
            `SELECT email_hash, handle FROM accounts WHERE account_id = ?`,
            accountId,
          )
          .toArray();
        if (acct.length === 0) return { ok: false, deleted: false };
        const emailHash = acct[0].email_hash;
        const handle = acct[0].handle;

        const tokensDel = sql.exec(`DELETE FROM tokens WHERE account_id = ?`, accountId).rowsWritten;
        const sessionsDel = sql.exec(`DELETE FROM sessions WHERE account_id = ?`, accountId).rowsWritten;
        const codesDel = sql.exec(`DELETE FROM auth_codes WHERE account_id = ?`, accountId).rowsWritten;
        const invitesDel = sql.exec(
          `DELETE FROM invites WHERE from_account_id = ? OR to_account_id = ?`,
          accountId,
          accountId,
        ).rowsWritten;
        sql.exec(`DELETE FROM daily_invites WHERE account_id = ?`, accountId);
        sql.exec(`DELETE FROM login_challenges WHERE email_hash = ?`, emailHash);
        // Rate-limit counters tied to this account: per-account buckets end in ":" + account_id
        // (mcp_acct:, tok_acct:), the per-email login counter uses the email hash, and the
        // reviewer counter uses the handle. IP counters are pseudonymous and expire on their own.
        let rlDel = 0;
        const rlRows = sql.exec<{ bucket: string }>(`SELECT bucket FROM rate_limits`).toArray();
        for (const r of rlRows) {
          const bk = r.bucket;
          if (
            bk.endsWith(":" + accountId) ||
            bk === "email_acct:" + emailHash ||
            bk === "rev_u:" + handle.toLowerCase()
          ) {
            rlDel += sql.exec(`DELETE FROM rate_limits WHERE bucket = ?`, bk).rowsWritten;
          }
        }
        sql.exec(`DELETE FROM accounts WHERE account_id = ?`, accountId);
        this.bumpUsage(0, 6);
        return {
          ok: true,
          deleted: true,
          counts: {
            tokens: tokensDel,
            sessions: sessionsDel,
            auth_codes: codesDel,
            invites: invitesDel,
            rate_limits: rlDel,
          },
        };
      }

      // Test-only / inspection helper: verify no plaintext tokens exist in storage
      case "debugStorageStats": {
        const tokens = sql.exec<{ token_hash: string }>(`SELECT token_hash FROM tokens`).toArray();
        const accounts = sql.exec<{ account_id: string; handle: string; is_reviewer: number; is_test: number }>(
          `SELECT account_id, handle, is_reviewer, is_test FROM accounts`,
        ).toArray();
        const clients = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM oauth_clients`).one().c;
        const rateLimits = sql
          .exec<{ bucket: string; reset_at: number }>(`SELECT bucket, reset_at FROM rate_limits`)
          .toArray();
        const count = (t: string) => sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM ${t}`).one().c;
        return {
          tokenHashes: tokens.map((t) => t.token_hash),
          accounts,
          clientCount: clients,
          rateLimits,
          counts: {
            tokens: count("tokens"),
            auth_codes: count("auth_codes"),
            login_challenges: count("login_challenges"),
            sessions: count("sessions"),
            invites: count("invites"),
          },
          alarm: await this.ctx.storage.getAlarm(),
        };
      }

      case "listAccountIds": {
        const ids = sql
          .exec<{ account_id: string }>("SELECT account_id FROM accounts")
          .toArray()
          .map((row) => row.account_id);
        return { account_ids: ids };
      }

      case "getMonitorState": {
        const rows = sql
          .exec<{ status: string }>(`SELECT status FROM monitor_state WHERE id = 1`)
          .toArray();
        return { status: rows[0]?.status ?? "ok" };
      }

      case "setMonitorState": {
        const status = String(b.status ?? "");
        if (status !== "ok" && status !== "degraded") {
          return { ok: false, error: "invalid_status" };
        }
        sql.exec(
          `INSERT INTO monitor_state (id, status, updated_at) VALUES (1, ?, ?)
           ON CONFLICT(id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at`,
          status,
          now,
        );
        return { ok: true, status };
      }

      case "provisionRestoreTestAccount": {
        const accountId = String(b.accountId);
        const handle = String(b.handle);
        const emailHash = String(b.emailHash);
        if (accountId !== "acct_restore_drill" || handle !== "restore-drill") {
          return { ok: false, error: "invalid_restore_test_account" };
        }
        const conflict = sql
          .exec<{ account_id: string }>(
            `SELECT account_id FROM accounts WHERE (handle = ? OR email_hash = ?) AND account_id != ?`,
            handle,
            emailHash,
            accountId,
          )
          .toArray();
        if (conflict.length > 0) {
          return { ok: false, error: "restore_test_account_conflict" };
        }
        sql.exec(
          `INSERT INTO accounts (account_id, email_hash, handle, is_reviewer, is_test, created_at)
           VALUES (?, ?, ?, 0, 1, ?)
           ON CONFLICT(account_id) DO UPDATE SET
             handle = excluded.handle,
             email_hash = excluded.email_hash,
             is_reviewer = 0,
             is_test = 1,
             reviewer_cred_hash = NULL`,
          accountId,
          emailHash,
          handle,
          now,
        );
        this.bumpUsage(0, 1);
        return { ok: true, accountId, handle };
      }


      case "pitrCurrentBookmark": {
        try {
          return { bookmark: await this.ctx.storage.getCurrentBookmark() };
        } catch (err) {
          return { error: "pitr_unavailable", detail: err instanceof Error ? err.message : "unknown" };
        }
      }

      case "pitrBookmarkForTime": {
        try {
          return { bookmark: await this.ctx.storage.getBookmarkForTime(Number(b.time)) };
        } catch (err) {
          return { error: "pitr_unavailable", detail: err instanceof Error ? err.message : "unknown" };
        }
      }

      case "pitrRestore": {
        try {
          // Capture "now" before scheduling the restore. ctx.abort() restarts the
          // object so the restore applies, and that abort usually prevents this
          // handler from returning. The Worker treats the abort as success and
          // uses the bookmark captured before this call as the undo handle.
          const undo = await this.ctx.storage.getCurrentBookmark();
          await this.ctx.storage.onNextSessionRestoreBookmark(String(b.bookmark ?? ""));
          this.ctx.abort("pitr restore");
          return { ok: true, undo_bookmark: undo };
        } catch (err) {
          return { ok: false, error: "pitr_unavailable", detail: err instanceof Error ? err.message : "unknown" };
        }
      }

      default:
        throw new Error("unknown_coordinator_action:" + action);
    }
  }
}

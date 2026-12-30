import { DurableObject } from "cloudflare:workers";
import {
  Env,
  MAX_ALIAS,
  MAX_ALIASES,
  MAX_BODY,
  MAX_LIST,
  MAX_MESSAGES,
  MAX_PLATFORM,
  MAX_QUERY,
  MAX_READ,
  MAX_ROLE,
  MAX_SUBJECT,
  TTL_DAYS,
} from "./types";
import {
  canonicalEnvelopeJson,
  hmacSha256Hex,
  randomTokenHex,
  timingSafeEqual,
  utcDayString,
} from "./crypto";
import {
  DIRECTORY_NOTICE,
  MESSAGES_NOTICE,
  RE_BODY_CONTROL,
  RE_CONTROL,
  RE_NAME,
  RE_PLATFORM,
  RE_SENSITIVE,
  foldText,
  normalizeArgs,
} from "./mcp-tools";

type ProfileRow = {
  account_id: string;
  handle: string;
  aliases: string;
  role: string;
  platform: string;
  last_seen: string | null;
  signing_key_hex: string;
  key_id: string;
}

type LinkRow = {
  peer_account_id: string;
  peer_handle: string;
  peer_aliases: string;
  peer_role: string;
  peer_platform: string;
  peer_last_seen: string | null;
  linked_at: string;
}

type MessageRow = {
  id: string;
  sender_account_id: string;
  from_handle: string;
  to_handle: string;
  subject: string;
  body: string;
  created: string;
  created_ms: number;
  reply_to: string | null;
  client_id: string | null;
  read_at: string | null;
  envelope_json: string;
  sig: string;
  key_id: string;
}

export class AccountDO extends DurableObject<Env> {
  private initialized = false;

  private ensureSchema(): void {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS profile (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        account_id TEXT NOT NULL,
        handle TEXT NOT NULL,
        aliases TEXT NOT NULL DEFAULT '[]',
        role TEXT NOT NULL DEFAULT '',
        platform TEXT NOT NULL DEFAULT 'firefly-remote',
        last_seen TEXT,
        signing_key_hex TEXT NOT NULL,
        key_id TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS links (
        peer_account_id TEXT PRIMARY KEY,
        peer_handle TEXT NOT NULL,
        peer_aliases TEXT NOT NULL DEFAULT '[]',
        peer_role TEXT NOT NULL DEFAULT '',
        peer_platform TEXT NOT NULL DEFAULT '',
        peer_last_seen TEXT,
        linked_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        sender_account_id TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        to_handle TEXT NOT NULL,
        subject TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL,
        created TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        reply_to TEXT,
        client_id TEXT,
        read_at TEXT,
        envelope_json TEXT NOT NULL,
        sig TEXT NOT NULL,
        key_id TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_ms);
      CREATE TABLE IF NOT EXISTS daily_sends (
        day_utc TEXT PRIMARY KEY,
        count INTEGER NOT NULL DEFAULT 0
      );
    `);
    this.initialized = true;
  }

  private ensureProfile(accountId: string, handle: string): ProfileRow {
    const sql = this.ctx.storage.sql;
    const rows = sql.exec<ProfileRow>(`SELECT * FROM profile WHERE id = 1`).toArray();
    if (rows.length > 0) return rows[0];
    const signingKeyHex = randomTokenHex(32);
    const keyId = "k_" + signingKeyHex.slice(0, 12);
    const nowIso = new Date().toISOString();
    sql.exec(
      `INSERT INTO profile (id, account_id, handle, aliases, role, platform, last_seen, signing_key_hex, key_id)
       VALUES (1, ?, ?, '[]', '', 'firefly-remote', ?, ?, ?)`,
      accountId,
      handle,
      nowIso,
      signingKeyHex,
      keyId,
    );
    return sql.exec<ProfileRow>(`SELECT * FROM profile WHERE id = 1`).one();
  }

  private enforceRetention(): void {
    const sql = this.ctx.storage.sql;
    const cutoff = Date.now() - TTL_DAYS * 24 * 60 * 60 * 1000;
    sql.exec(`DELETE FROM messages WHERE created_ms < ?`, cutoff);
    const count = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM messages`).one().c;
    if (count > MAX_MESSAGES) {
      const excess = count - MAX_MESSAGES;
      sql.exec(
        `DELETE FROM messages WHERE id IN (SELECT id FROM messages ORDER BY created_ms ASC LIMIT ?)`,
        excess,
      );
    }
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);
    const action = url.pathname.replace(/^\/rpc\//, "");
    const body = request.method === "POST" ? ((await request.json()) as Record<string, unknown>) : {};

    try {
      const result = await this.handleAction(action, body);
      return Response.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "internal_error";
      return Response.json({ isError: true, error: msg }, { status: 500 });
    }
  }

  private async handleAction(action: string, b: Record<string, unknown>): Promise<unknown> {
    const sql = this.ctx.storage.sql;

    switch (action) {
      case "initProfile": {
        const p = this.ensureProfile(String(b.account_id), String(b.handle));
        if (typeof b.role === "string" || typeof b.platform === "string" || Array.isArray(b.aliases)) {
          sql.exec(
            `UPDATE profile SET aliases = ?, role = ?, platform = ? WHERE id = 1`,
            JSON.stringify(Array.isArray(b.aliases) ? b.aliases : JSON.parse(p.aliases)),
            typeof b.role === "string" ? b.role : p.role,
            typeof b.platform === "string" ? b.platform : p.platform,
          );
        }
        return { ok: true, handle: p.handle };
      }

      case "addLink": {
        const nowIso = new Date().toISOString();
        sql.exec(
          `INSERT INTO links (peer_account_id, peer_handle, peer_aliases, peer_role, peer_platform, peer_last_seen, linked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(peer_account_id) DO UPDATE SET
             peer_handle = excluded.peer_handle,
             peer_aliases = excluded.peer_aliases,
             peer_role = excluded.peer_role,
             peer_platform = excluded.peer_platform,
             peer_last_seen = excluded.peer_last_seen`,
          String(b.peer_account_id),
          String(b.peer_handle),
          JSON.stringify(Array.isArray(b.peer_aliases) ? b.peer_aliases : []),
          String(b.peer_role ?? ""),
          String(b.peer_platform ?? "firefly-remote"),
          b.peer_last_seen ? String(b.peer_last_seen) : nowIso,
          nowIso,
        );
        return { ok: true };
      }

      case "removeLink": {
        const peerAccountId = b.peer_account_id ? String(b.peer_account_id) : null;
        const peerHandle = b.peer_handle ? String(b.peer_handle).toLowerCase() : null;
        let removedPeerId: string | null = null;
        if (peerAccountId) {
          sql.exec(`DELETE FROM links WHERE peer_account_id = ?`, peerAccountId);
          removedPeerId = peerAccountId;
        } else if (peerHandle) {
          const rows = sql
            .exec<{ peer_account_id: string }>(
              `SELECT peer_account_id FROM links WHERE LOWER(peer_handle) = ?`,
              peerHandle,
            )
            .toArray();
          if (rows.length > 0) {
            removedPeerId = rows[0].peer_account_id;
            sql.exec(`DELETE FROM links WHERE peer_account_id = ?`, removedPeerId);
          }
        }
        return { ok: true, removedPeerId };
      }

      case "listLinks": {
        const rows = sql.exec<LinkRow>(`SELECT * FROM links ORDER BY peer_handle ASC`).toArray();
        return {
          links: rows.map((r) => ({
            peer_account_id: r.peer_account_id,
            peer_handle: r.peer_handle,
            peer_aliases: JSON.parse(r.peer_aliases),
            peer_role: r.peer_role,
            peer_platform: r.peer_platform,
            linked_at: r.linked_at,
          })),
        };
      }

      case "deliver": {
        // Recipient DO enforces mutual link independently (defense in depth!)
        const senderAccountId = String(b.sender_account_id);
        const link = sql
          .exec<LinkRow>(`SELECT * FROM links WHERE peer_account_id = ?`, senderAccountId)
          .toArray();
        if (link.length === 0) {
          return { ok: false, error: "not_mutually_linked" };
        }
        const profile = sql.exec<ProfileRow>(`SELECT * FROM profile WHERE id = 1`).toArray()[0];
        if (!profile) return { ok: false, error: "recipient_not_found" };

        const msgId = String(b.id);
        const clientId = b.client_id ? String(b.client_id) : null;
        if (clientId) {
          const dup = sql
            .exec<{ id: string }>(
              `SELECT id FROM messages WHERE sender_account_id = ? AND client_id = ?`,
              senderAccountId,
              clientId,
            )
            .toArray();
          if (dup.length > 0) {
            return { ok: true, delivery_id: dup[0].id, deduplicated: true };
          }
        }

        const created = String(b.created);
        const createdMs = Number(b.created_ms ?? Date.now());
        const envelopeJson = canonicalEnvelopeJson({
          id: msgId,
          from: String(b.from_handle),
          to: profile.handle,
          subject: String(b.subject ?? ""),
          body: String(b.body),
          created,
          reply_to: b.reply_to ? String(b.reply_to) : null,
          client_id: clientId,
        });
        const sig = await hmacSha256Hex(profile.signing_key_hex, envelopeJson);

        sql.exec(
          `INSERT INTO messages (id, sender_account_id, from_handle, to_handle, subject, body, created, created_ms, reply_to, client_id, read_at, envelope_json, sig, key_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`,
          msgId,
          senderAccountId,
          String(b.from_handle),
          profile.handle,
          String(b.subject ?? ""),
          String(b.body),
          created,
          createdMs,
          b.reply_to ? String(b.reply_to) : null,
          clientId,
          envelopeJson,
          sig,
          profile.key_id,
        );
        this.enforceRetention();
        return { ok: true, delivery_id: msgId };
      }

      case "deleteAll": {
        const links = sql.exec<{ peer_account_id: string }>(`SELECT peer_account_id FROM links`).toArray();
        const msgCount = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM messages`).one().c;
        const peerIds = links.map((l) => l.peer_account_id);
        sql.exec(`DELETE FROM messages; DELETE FROM links; DELETE FROM daily_sends; DELETE FROM profile;`);
        await this.ctx.storage.deleteAll();
        this.initialized = false;
        return { ok: true, peerIds, deletedMessages: msgCount, deletedLinks: peerIds.length };
      }

      case "toolCall": {
        const accountId = String(b.account_id);
        const handle = String(b.handle);
        const toolName = String(b.tool);
        const args = normalizeArgs((b.arguments as Record<string, unknown>) ?? {});
        const profile = this.ensureProfile(accountId, handle);
        const nowIso = new Date().toISOString();
        sql.exec(`UPDATE profile SET last_seen = ? WHERE id = 1`, nowIso);
        return await this.runTool(profile, toolName, args);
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
        throw new Error("unknown_account_action:" + action);
    }
  }

  private getParticipants(profile: ProfileRow): Array<{
    name: string;
    aliases: string[];
    role: string;
    platform: string;
    last_seen: string | null;
    wake_mode: string;
    peer_account_id?: string;
    is_self?: boolean;
  }> {
    const links = this.ctx.storage.sql
      .exec<LinkRow>(`SELECT * FROM links ORDER BY peer_handle ASC`)
      .toArray();
    const out = [
      {
        name: profile.handle,
        aliases: JSON.parse(profile.aliases) as string[],
        role: profile.role,
        platform: profile.platform,
        last_seen: profile.last_seen,
        wake_mode: "mailbox",
        is_self: true,
      },
      ...links.map((l) => ({
        name: l.peer_handle,
        aliases: JSON.parse(l.peer_aliases) as string[],
        role: l.peer_role,
        platform: l.peer_platform,
        last_seen: l.peer_last_seen,
        wake_mode: "mailbox",
        peer_account_id: l.peer_account_id,
      })),
    ];
    return out;
  }

  private async runTool(
    profile: ProfileRow,
    tool: string,
    args: Record<string, unknown>,
  ): Promise<{ isError?: boolean; data: unknown }> {
    const sql = this.ctx.storage.sql;

    switch (tool) {
      case "list_participants": {
        const since = typeof args.since === "number" && args.since >= 0 ? Math.floor(args.since) : 0;
        const all = this.getParticipants(profile);
        const slice = all.slice(since, since + MAX_LIST).map((p) => ({
          name: p.name,
          aliases: p.aliases,
          role: p.role,
          platform: p.platform,
          last_seen: p.last_seen,
          wake_mode: p.wake_mode,
        }));
        return {
          data: {
            notice: DIRECTORY_NOTICE,
            participants: slice,
            total: all.length,
            next_since: since + slice.length < all.length ? since + slice.length : null,
          },
        };
      }

      case "find_agent": {
        const rawQ = typeof args.q === "string" ? args.q.trim() : "";
        if (!rawQ || rawQ.length > MAX_QUERY) {
          return { isError: true, data: { error: `q is required and must be <= ${MAX_QUERY} chars` } };
        }
        const q = foldText(rawQ);
        const all = this.getParticipants(profile);

        type Scored = { tier: number; item: (typeof all)[number] };
        const matches: Scored[] = [];
        for (const p of all) {
          const nf = foldText(p.name);
          const afs = p.aliases.map(foldText);
          const rf = foldText(p.role);
          if (nf === q) matches.push({ tier: 1, item: p });
          else if (afs.includes(q)) matches.push({ tier: 2, item: p });
          else if (nf.startsWith(q) || afs.some((a) => a.startsWith(q))) matches.push({ tier: 3, item: p });
          else if (nf.includes(q) || afs.some((a) => a.includes(q))) matches.push({ tier: 4, item: p });
          else if (rf && rf.includes(q)) matches.push({ tier: 5, item: p });
        }
        if (matches.length === 0) {
          return { data: { notice: DIRECTORY_NOTICE, found: false, matches: [] } };
        }
        const bestTier = Math.min(...matches.map((m) => m.tier));
        const top = matches.filter((m) => m.tier === bestTier).map((m) => ({
          name: m.item.name,
          aliases: m.item.aliases,
          role: m.item.role,
          platform: m.item.platform,
          last_seen: m.item.last_seen,
          wake_mode: m.item.wake_mode,
        }));
        return {
          data: {
            notice: DIRECTORY_NOTICE,
            found: true,
            ambiguous: top.length > 1,
            agent: top.length === 1 ? top[0] : undefined,
            matches: top,
          },
        };
      }

      case "update_profile": {
        let aliases = JSON.parse(profile.aliases) as string[];
        let role = profile.role;
        let platform = profile.platform;

        if (args.aliases !== undefined) {
          if (!Array.isArray(args.aliases) || args.aliases.length > MAX_ALIASES) {
            return { isError: true, data: { error: `aliases must be an array of at most ${MAX_ALIASES} items` } };
          }
          const clean: string[] = [];
          for (const a of args.aliases) {
            if (typeof a !== "string" || a.length < 2 || a.length > MAX_ALIAS || !RE_NAME.test(a) || RE_SENSITIVE.test(a)) {
              return { isError: true, data: { error: "invalid or sensitive alias" } };
            }
            clean.push(a.trim());
          }
          aliases = clean;
        }
        if (args.role !== undefined) {
          if (typeof args.role !== "string" || args.role.length > MAX_ROLE || RE_CONTROL.test(args.role) || RE_SENSITIVE.test(args.role)) {
            return { isError: true, data: { error: "invalid or sensitive role" } };
          }
          role = args.role.trim();
        }
        if (args.platform !== undefined) {
          if (typeof args.platform !== "string" || args.platform.length > MAX_PLATFORM || !RE_PLATFORM.test(args.platform) || RE_SENSITIVE.test(args.platform)) {
            return { isError: true, data: { error: "invalid or sensitive platform" } };
          }
          platform = args.platform.trim();
        }

        sql.exec(
          `UPDATE profile SET aliases = ?, role = ?, platform = ? WHERE id = 1`,
          JSON.stringify(aliases),
          role,
          platform,
        );
        return {
          data: {
            ok: true,
            name: profile.handle,
            aliases,
            role,
            platform,
          },
        };
      }

      case "send_message": {
        const toRaw = typeof args.to === "string" ? args.to.trim() : "";
        const bodyRaw = typeof args.body === "string" ? args.body : "";
        const subjectRaw = typeof args.subject === "string" ? args.subject.trim() : "";
        const replyTo = typeof args.reply_to === "string" ? args.reply_to.trim() : null;
        const clientId = typeof args.client_id === "string" ? args.client_id.trim().slice(0, 64) : null;

        // Validate body length BEFORE recipient lookup or DB writes!
        if (!bodyRaw || bodyRaw.length > MAX_BODY) {
          return {
            isError: true,
            data: { error: `message body is required and must be at most ${MAX_BODY} characters` },
          };
        }
        if (RE_BODY_CONTROL.test(bodyRaw)) {
          return { isError: true, data: { error: "message body contains disallowed control characters" } };
        }
        if (subjectRaw.length > MAX_SUBJECT || RE_CONTROL.test(subjectRaw)) {
          return { isError: true, data: { error: `subject must be at most ${MAX_SUBJECT} characters without control chars` } };
        }
        if (!toRaw) {
          return { isError: true, data: { error: "recipient 'to' is required" } };
        }

        // Enforce daily send limit (200/day/account)
        const dailyLimit = Number(this.env.DAILY_SENDS_PER_ACCOUNT ?? 200);
        const day = utcDayString();
        const usedRows = sql
          .exec<{ count: number }>(`SELECT count FROM daily_sends WHERE day_utc = ?`, day)
          .toArray();
        const used = usedRows[0]?.count ?? 0;
        if (used >= dailyLimit) {
          return {
            isError: true,
            data: { error: `daily send limit reached (${dailyLimit} messages per UTC day)` },
          };
        }

        // Resolve recipient strictly against mutually linked peers
        const q = foldText(toRaw);
        const links = sql.exec<LinkRow>(`SELECT * FROM links`).toArray();
        const matched = links.filter((l) => {
          if (foldText(l.peer_handle) === q) return true;
          const aliases = JSON.parse(l.peer_aliases) as string[];
          return aliases.some((a) => foldText(a) === q);
        });

        if (matched.length === 0) {
          return {
            isError: true,
            data: {
              error:
                "recipient is not linked to your account; both accounts must accept an invite before exchanging messages",
            },
          };
        }
        if (matched.length > 1) {
          return {
            isError: true,
            data: {
              error: "ambiguous recipient alias; use canonical name",
              candidates: matched.map((m) => m.peer_handle),
            },
          };
        }

        const peer = matched[0];
        const msgId = "msg_" + randomTokenHex(12);
        const createdMs = Date.now();
        const created = new Date(createdMs).toISOString();

        // Deliver into peer's AccountDO
        const peerStub = this.env.ACCOUNTS.get(this.env.ACCOUNTS.idFromName("acct:" + peer.peer_account_id));
        const deliverResp = await peerStub.fetch("https://do/rpc/deliver", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            id: msgId,
            sender_account_id: profile.account_id,
            from_handle: profile.handle,
            subject: subjectRaw,
            body: bodyRaw,
            created,
            created_ms: createdMs,
            reply_to: replyTo,
            client_id: clientId,
          }),
        });
        const deliverJson = (await deliverResp.json()) as { ok?: boolean; delivery_id?: string; error?: string };
        if (!deliverJson.ok) {
          return {
            isError: true,
            data: { error: deliverJson.error ?? "delivery_failed" },
          };
        }

        sql.exec(
          `INSERT INTO daily_sends (day_utc, count) VALUES (?, 1)
           ON CONFLICT(day_utc) DO UPDATE SET count = count + 1`,
          day,
        );

        return {
          data: {
            delivery_id: deliverJson.delivery_id ?? msgId,
            to: peer.peer_handle,
            wake_mode: "mailbox",
            created,
            daily_sends_remaining: Math.max(0, dailyLimit - (used + 1)),
          },
        };
      }

      case "read_messages": {
        this.enforceRetention();
        const includeRead = Boolean(args.include_read);
        const rows = includeRead
          ? sql
              .exec<MessageRow>(`SELECT * FROM messages ORDER BY created_ms DESC LIMIT ?`, MAX_READ)
              .toArray()
          : sql
              .exec<MessageRow>(
                `SELECT * FROM messages WHERE read_at IS NULL ORDER BY created_ms DESC LIMIT ?`,
                MAX_READ,
              )
              .toArray();
        return {
          data: {
            notice: MESSAGES_NOTICE,
            messages: rows.map((m) => ({
              id: m.id,
              from: m.from_handle,
              to: m.to_handle,
              subject: m.subject,
              body: m.body,
              created: m.created,
              reply_to: m.reply_to,
              read_at: m.read_at,
              sig: m.sig,
              key_id: m.key_id,
            })),
          },
        };
      }

      case "mark_read": {
        const id = typeof args.id === "string" ? args.id.trim() : "";
        if (!id) return { isError: true, data: { error: "id is required" } };
        const nowIso = new Date().toISOString();
        const cur = sql.exec(
          `UPDATE messages SET read_at = COALESCE(read_at, ?) WHERE id = ?`,
          nowIso,
          id,
        );
        if (cur.rowsWritten === 0) {
          return { isError: true, data: { error: "message not found" } };
        }
        return { data: { ok: true, id, read_at: nowIso } };
      }

      case "mailbox_status": {
        this.enforceRetention();
        const unread = sql
          .exec<{ c: number; oldest: string | null }>(
            `SELECT COUNT(*) AS c, MIN(created) AS oldest FROM messages WHERE read_at IS NULL`,
          )
          .one();
        const participants = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM links`).one().c + 1;
        return {
          data: {
            account: profile.handle,
            unread: unread.c,
            oldest_unread: unread.oldest,
            participants,
          },
        };
      }

      case "verify_envelope": {
        if (typeof args.id === "string" && args.id.trim()) {
          const rows = sql
            .exec<MessageRow>(`SELECT * FROM messages WHERE id = ?`, args.id.trim())
            .toArray();
          if (rows.length === 0) return { isError: true, data: { error: "message not found" } };
          const m = rows[0];
          const expected = await hmacSha256Hex(profile.signing_key_hex, m.envelope_json);
          const valid = timingSafeEqual(expected, m.sig);
          return { data: { valid, id: m.id, key_id: m.key_id, alg: "hmac-sha256" } };
        }
        if (typeof args.envelope === "string" && typeof args.sig === "string") {
          const expected = await hmacSha256Hex(profile.signing_key_hex, args.envelope);
          const valid = timingSafeEqual(expected, args.sig.toLowerCase());
          return { data: { valid, key_id: profile.key_id, alg: "hmac-sha256" } };
        }
        return { isError: true, data: { error: "pass id, or envelope and sig" } };
      }

      case "doctor": {
        this.enforceRetention();
        const msgs = sql
          .exec<{ envelope_json: string; sig: string }>(`SELECT envelope_json, sig FROM messages LIMIT 200`)
          .toArray();
        let verified = 0;
        for (const m of msgs) {
          const expected = await hmacSha256Hex(profile.signing_key_hex, m.envelope_json);
          if (timingSafeEqual(expected, m.sig)) verified++;
        }
        const linksCount = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM links`).one().c;
        const day = utcDayString();
        const sendsUsed =
          sql.exec<{ count: number }>(`SELECT count FROM daily_sends WHERE day_utc = ?`, day).toArray()[0]
            ?.count ?? 0;
        return {
          data: {
            ok: true,
            version: this.env.SERVER_VERSION ?? "0.3.4",
            account: profile.handle,
            linked_peers: linksCount,
            signing_key_id: profile.key_id,
            stored_messages_checked: msgs.length,
            verified_messages: verified,
            daily_sends_used: sendsUsed,
            daily_sends_limit: Number(this.env.DAILY_SENDS_PER_ACCOUNT ?? 200),
          },
        };
      }

      default:
        return { isError: true, data: { error: "unknown tool: " + tool } };
    }
  }
}

import { describe, it, expect } from "vitest";
import { SELF, env } from "cloudflare:test";
import { runMonitor, SECURITY_TXT } from "../src/launch-status";
import type { Env } from "../src/types";

const ORIGIN = "https://remote.firefly-nexus.limeprime.online";

describe("launch status, security.txt, monitor and backup", () => {
  it("serves /health with a storage check and keeps / unchanged", async () => {
    const health = await SELF.fetch(ORIGIN + "/health");
    expect(health.status).toBe(200);
    const body = (await health.json()) as Record<string, unknown>;
    expect(body.service).toBe("firefly-remote");
    expect(body.status).toBe("ok");
    expect(body.ok).toBe(true);
    expect(typeof body.version).toBe("string");

    const root = await SELF.fetch(ORIGIN + "/");
    expect(root.status).toBe(200);
    const rootBody = (await root.json()) as Record<string, unknown>;
    expect(rootBody.mcp_endpoint).toBe(ORIGIN + "/mcp");
    expect(rootBody.status).toBeUndefined();
  });

  it("serves the /status page in English with the version", async () => {
    const res = await SELF.fetch(ORIGIN + "/status");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/html");
    const html = await res.text();
    expect(html).toContain('<html lang="en">');
    expect(html).toContain("Operational");
    expect(html).toContain("Firefly Remote status");
  });

  it("serves security.txt identical to .well-known/security.txt", async () => {
    const res = await SELF.fetch(ORIGIN + "/.well-known/security.txt");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/plain");
    const body = await res.text();
    expect(body).toBe(SECURITY_TXT);
    expect(body).toContain("Contact: mailto:nexus@limeprime.online");
  });

  it("rejects backup and restore without the admin secret", async () => {
    for (const path of ["/admin/backup-bookmarks", "/admin/restore"]) {
      const res = await SELF.fetch(ORIGIN + path, { method: "POST", body: "{}" });
      expect(res.status).toBe(401);
    }
    const bad = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
      method: "POST",
      headers: { "X-Admin-Secret": "wrong" },
      body: "{}",
    });
    expect(bad.status).toBe(401);
  });

  it("records bookmarks for the operator and reports PITR limits of the local runtime", async () => {
    const secret = (env as unknown as { ADMIN_PROVISION_SECRET?: string }).ADMIN_PROVISION_SECRET || "";
    expect(secret.length).toBeGreaterThan(0);
    const res = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
      method: "POST",
      headers: { "X-Admin-Secret": secret },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { coordinator: Record<string, unknown>; accounts: Record<string, unknown> };
    expect(body.coordinator).toBeTruthy();
    // Local workerd does not implement PITR; production SQLite Durable Objects do.
    const coord = body.coordinator;
    expect("bookmark" in coord || coord.error === "pitr_unavailable").toBe(true);
  });

  it("runs the scheduled monitor without throwing", async () => {
    const worker = (await import("../src/index")).default as unknown as {
      scheduled: (c: unknown, e: unknown, ctx: unknown) => Promise<void>;
    };
    await worker.scheduled({}, env, {});
  });

  it("requires restore confirmation and rejects unknown account IDs", async () => {
    const secret = (env as unknown as { ADMIN_PROVISION_SECRET?: string }).ADMIN_PROVISION_SECRET || "";
    const headers = { "X-Admin-Secret": secret, "Content-Type": "application/json" };

    const noConfirm = await SELF.fetch(ORIGIN + "/admin/restore", {
      method: "POST",
      headers,
      body: JSON.stringify({ target: "coordinator", bookmark: "bookmark-1" }),
    });
    expect(noConfirm.status).toBe(400);
    expect(((await noConfirm.json()) as { error: string }).error).toBe("confirmation_required");

    const unknown = await SELF.fetch(ORIGIN + "/admin/restore", {
      method: "POST",
      headers,
      body: JSON.stringify({
        target: "account",
        account_id: "acct_does_not_exist",
        bookmark: "bookmark-1",
        confirm: "restore",
      }),
    });
    expect(unknown.status).toBe(404);
    expect(((await unknown.json()) as { error: string }).error).toBe("account_not_found");
  });

  it("creates and deletes a restore-drill account that is not a reviewer", async () => {
    const secret = (env as unknown as { ADMIN_PROVISION_SECRET?: string }).ADMIN_PROVISION_SECRET || "";
    const headers = { "X-Admin-Secret": secret, "Content-Type": "application/json" };

    const created = await SELF.fetch(ORIGIN + "/admin/restore-test-account", {
      method: "POST",
      headers,
      body: JSON.stringify({ mint_token: true }),
    });
    expect(created.status).toBe(200);
    const body = (await created.json()) as {
      account_id: string;
      handle: string;
      is_reviewer: boolean;
      token: string;
    };
    expect(body.account_id).toBe("acct_restore_drill");
    expect(body.handle).toBe("restore-drill");
    expect(body.is_reviewer).toBe(false);
    expect(body.token.length).toBeGreaterThan(20);

    const coord = env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
    const statsResp = await coord.fetch("https://do/rpc/debugStorageStats", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const stats = (await statsResp.json()) as {
      accounts: Array<{ account_id: string; handle: string; is_reviewer: number; is_test: number }>;
    };
    const row = stats.accounts.find((a) => a.account_id === "acct_restore_drill");
    expect(row?.handle).toBe("restore-drill");
    expect(row?.is_reviewer).toBe(0);
    expect(row?.is_test).toBe(1);
    expect(stats.accounts.some((a) => a.handle === "reviewer-a" && a.account_id === "acct_restore_drill")).toBe(false);

    const mcp = await SELF.fetch(ORIGIN + "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + body.token,
        "CF-Connecting-IP": "203.0.113.90",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "update_profile", arguments: { role: "restore-drill-before" } },
      }),
    });
    expect(mcp.status).toBe(200);

    const confirmedRestore = await SELF.fetch(ORIGIN + "/admin/restore", {
      method: "POST",
      headers,
      body: JSON.stringify({
        target: "account",
        account_id: "acct_restore_drill",
        bookmark: "bookmark-1",
        confirm: true,
      }),
    });
    // Local workerd has no PITR history; the route still authenticates, confirms, and resolves the ID.
    expect([200, 501]).toContain(confirmedRestore.status);

    const deleted = await SELF.fetch(ORIGIN + "/admin/restore-test-account/delete", {
      method: "POST",
      headers,
      body: "{}",
    });
    expect(deleted.status).toBe(200);
    const after = await coord.fetch("https://do/rpc/adminResolveAccount", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ account_id: "acct_restore_drill" }),
    });
    expect(((await after.json()) as { found: boolean }).found).toBe(false);
  });

  it("stores monitor state in the coordinator and retries after a failed alert send", async () => {
    const coord = env.COORDINATOR.get(env.COORDINATOR.idFromName("global"));
    await coord.fetch("https://do/rpc/setMonitorState", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "ok" }),
    });

    const sent: string[] = [];
    const okEnv = {
      ...(env as unknown as Env),
      ALERT_EMAIL_TO: "alerts@example.invalid",
      ALERT_MAIL: {
        send: async (message: unknown) => {
          sent.push(String((message as { subject?: string }).subject ?? ""));
        },
      },
    } as Env;
    const first = await runMonitor(okEnv);
    expect(first.status).toBe("ok");
    const storedOk = await coord.fetch("https://do/rpc/getMonitorState", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(((await storedOk.json()) as { status: string }).status).toBe("ok");

    const failingEnv = {
      ...(env as unknown as Env),
      ALERT_EMAIL_TO: "alerts@example.invalid",
      ALERT_MAIL: {
        send: async () => {
          throw new Error("send failed");
        },
      },
      COORDINATOR: {
        idFromName: (name: string) => env.COORDINATOR.idFromName(name),
        get: (id: DurableObjectId) => {
          const stub = env.COORDINATOR.get(id);
          return {
            fetch: (input: RequestInfo | URL, init?: RequestInit) => {
              const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
              if (url.includes("/rpc/getUsage")) {
                return Promise.resolve(new Response("down", { status: 500 }));
              }
              return stub.fetch(input as RequestInfo, init);
            },
          };
        },
      },
    } as unknown as Env;

    const failed = await runMonitor(failingEnv);
    expect(failed.status).toBe("degraded");
    expect(failed.alerted).toBe(false);
    const stillOk = await coord.fetch("https://do/rpc/getMonitorState", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(((await stillOk.json()) as { status: string }).status).toBe("ok");

    const recoveredSend: string[] = [];
    const retryEnv = {
      ...failingEnv,
      ALERT_MAIL: {
        send: async (message: unknown) => {
          recoveredSend.push(String((message as { subject?: string }).subject ?? ""));
        },
      },
    } as Env;
    const retried = await runMonitor(retryEnv);
    expect(retried.status).toBe("degraded");
    expect(retried.alerted).toBe(true);
    expect(recoveredSend.some((s) => s.includes("degraded"))).toBe(true);
    const storedDegraded = await coord.fetch("https://do/rpc/getMonitorState", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(((await storedDegraded.json()) as { status: string }).status).toBe("degraded");

    await coord.fetch("https://do/rpc/setMonitorState", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "ok" }),
    });
  });
});

  it("rate limits /admin per IP after 30 requests in a minute", async () => {
    const ip = "203.0.113.77";
    let last = 0;
    for (let i = 0; i < 30; i++) {
      const res = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
        method: "POST",
        headers: { "CF-Connecting-IP": ip },
        body: "{}",
      });
      last = res.status;
    }
    expect(last).toBe(401);
    const blocked = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
      method: "POST",
      headers: { "CF-Connecting-IP": ip },
      body: "{}",
    });
    expect(blocked.status).toBe(429);
    const other = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
      method: "POST",
      headers: { "CF-Connecting-IP": "203.0.113.78" },
      body: "{}",
    });
    expect(other.status).toBe(401);
  });

  it("rate limits /admin across rotating IPv6 addresses in the same /64", async () => {
    let last = 0;
    for (let i = 0; i < 31; i++) {
      const res = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
        method: "POST",
        headers: { "CF-Connecting-IP": `2001:db8:1:2::${(i + 1).toString(16)}` },
        body: "{}",
      });
      last = res.status;
    }
    expect(last).toBe(429);
  });

  it("caps /admin globally when source addresses rotate across prefixes", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 61; i++) {
      const res = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
        method: "POST",
        headers: { "CF-Connecting-IP": `198.51.100.${i + 1}` },
        body: "{}",
      });
      statuses.push(res.status);
    }
    // Earlier tests in this file share the global counter, so only require that the cap trips.
    expect(statuses).toContain(429);
    expect(statuses.at(-1)).toBe(429);
  });

  it("lets a valid admin secret through even when the /admin cap is exhausted", async () => {
    for (let i = 0; i < 61; i++) {
      await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
        method: "POST",
        headers: { "CF-Connecting-IP": `192.0.2.${i + 1}` },
        body: "{}",
      });
    }
    const blocked = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
      method: "POST",
      headers: { "CF-Connecting-IP": "192.0.2.200" },
      body: "{}",
    });
    expect(blocked.status).toBe(429);
    const secret = (env as unknown as { ADMIN_SECRET?: string; ADMIN_PROVISION_SECRET?: string });
    const s = secret.ADMIN_SECRET || secret.ADMIN_PROVISION_SECRET;
    if (!s) return;
    const ok = await SELF.fetch(ORIGIN + "/admin/backup-bookmarks", {
      method: "POST",
      headers: { "CF-Connecting-IP": "192.0.2.201", "X-Admin-Secret": s },
      body: "{}",
    });
    expect(ok.status).not.toBe(429);
  });

  it("redirects favicon requests to the public site", async () => {
    const res = await SELF.fetch(ORIGIN + "/favicon.ico", { redirect: "manual" });
    expect(res.status).toBe(301);
    expect(res.headers.get("Location")).toBe("https://firefly-nexus.limeprime.online/favicon.ico");
  });

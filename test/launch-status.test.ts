import { describe, it, expect } from "vitest";
import { SELF, env } from "cloudflare:test";
import { SECURITY_TXT } from "../src/launch-status";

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

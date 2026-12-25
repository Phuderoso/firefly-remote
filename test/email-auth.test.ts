import { describe, it, expect } from "vitest";
import { verifyInboundLoginEmail } from "../src/email-auth";

const VALID_CODE = "a".repeat(64);

describe("Inbound email authentication (Cloudflare Email Workers strict DMARC/SPF/DKIM rules)", () => {
  it("accepts valid mx.cloudflare.net Authentication-Results with aligned dmarc header.from", () => {
    const raw = [
      "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
      "From: Alice <alice@example.com>",
      "To: login@limeprime.online",
      "Subject: Firefly login",
      "",
      `firefly-login-${VALID_CODE}`,
    ].join("\r\n");

    const res = verifyInboundLoginEmail(raw);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.fromEmail).toBe("alice@example.com");
      expect(res.fromDomain).toBe("example.com");
      expect(res.dmarcHeaderFrom).toBe("example.com");
      expect(res.loginCode).toBe(VALID_CODE);
    }
  });

  it("rejects forged From without SPF/DKIM/DMARC", () => {
    const raw = [
      "From: victim@victim.example",
      "To: login@limeprime.online",
      "Subject: login",
      "",
      `firefly-login-${VALID_CODE}`,
    ].join("\r\n");

    const res = verifyInboundLoginEmail(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toBe("missing_authentication_results");
  });

  it("rejects attacker domain with valid DMARC when header.from differs from From domain", () => {
    const raw = [
      "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass header.from=attacker.example",
      "From: victim@victim.example",
      "To: login@limeprime.online",
      "Subject: login",
      "",
      `firefly-login-${VALID_CODE}`,
    ].join("\r\n");

    const res = verifyInboundLoginEmail(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toBe("dmarc_domain_mismatch");
  });

  it("rejects duplicate Authentication-Results where first header fails and second is forged", () => {
    const raw = [
      "Authentication-Results: mx.cloudflare.net; spf=fail; dkim=none; dmarc=fail header.from=victim.example",
      "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass header.from=victim.example",
      "From: victim@victim.example",
      "To: login@limeprime.online",
      "",
      `firefly-login-${VALID_CODE}`,
    ].join("\r\n");

    const res = verifyInboundLoginEmail(raw);
    expect(res.ok).toBe(false);
  });

  it("rejects first Authentication-Results from non-Cloudflare authserv-id", () => {
    const raw = [
      "Authentication-Results: evil.attacker.net; spf=pass; dkim=pass; dmarc=pass header.from=victim.example",
      "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass header.from=victim.example",
      "From: victim@victim.example",
      "",
      `firefly-login-${VALID_CODE}`,
    ].join("\r\n");

    const res = verifyInboundLoginEmail(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toBe("untrusted_authserv_id");
  });

  it("rejects email with multiple From headers (A5)", () => {
    const raw = [
      "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass header.from=attacker.example",
      "From: attacker@attacker.example",
      "From: victim@victim.example",
      "",
      `firefly-login-${VALID_CODE}`,
    ].join("\r\n");

    const res = verifyInboundLoginEmail(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toBe("multiple_from_headers");
  });

  it("rejects dmarc=pass without header.from domain", () => {
    const raw = [
      "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass",
      "From: alice@example.com",
      "",
      `firefly-login-${VALID_CODE}`,
    ].join("\r\n");

    const res = verifyInboundLoginEmail(raw);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toBe("dmarc_header_from_missing");
  });
});

export interface ParsedEmailAuth {
  ok: true;
  fromEmail: string;
  fromDomain: string;
  dmarcHeaderFrom: string;
  loginCode: string;
}

export interface RejectedEmailAuth {
  ok: false;
  reason: string;
}

export type EmailAuthResult = ParsedEmailAuth | RejectedEmailAuth;

interface RawHeader {
  name: string;
  value: string;
}

/**
 * Parse RFC 5322 headers from raw message text preserving exact order and unfolding continuation lines.
 */
export function parseRawHeaders(rawText: string): { headers: RawHeader[]; body: string } {
  const crlfIdx = rawText.indexOf("\r\n\r\n");
  const lfIdx = rawText.indexOf("\n\n");
  let splitIdx = -1;
  let sepLen = 0;
  if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx < lfIdx)) {
    splitIdx = crlfIdx;
    sepLen = 4;
  } else if (lfIdx !== -1) {
    splitIdx = lfIdx;
    sepLen = 2;
  }
  const headerBlock = splitIdx === -1 ? rawText : rawText.slice(0, splitIdx);
  const body = splitIdx === -1 ? "" : rawText.slice(splitIdx + sepLen);

  const lines = headerBlock.split(/\r?\n/);
  const headers: RawHeader[] = [];
  for (const line of lines) {
    if (!line) continue;
    if (/^[ \t]/.test(line)) {
      if (headers.length > 0) {
        headers[headers.length - 1].value += " " + line.trim();
      }
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    headers.push({ name, value });
  }
  return { headers, body };
}

function stripComments(s: string): string {
  // Remove simple RFC 5322 parenthesized comments like (mx.cloudflare.net)
  let out = "";
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "(") {
      depth++;
    } else if (ch === ")" && depth > 0) {
      depth--;
    } else if (depth === 0) {
      out += ch;
    }
  }
  return out;
}

function extractEmailAddress(fromValue: string): string | null {
  const cleaned = stripComments(fromValue).trim();
  // Reject multiple addresses in a single From header (comma outside quotes)
  let inQuotes = false;
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned[i] === '"') inQuotes = !inQuotes;
    if (!inQuotes && cleaned[i] === ",") return null;
  }
  const angleMatch = cleaned.match(/<([^<>\s@]+@[^<>\s@]+)>/);
  const addr = angleMatch ? angleMatch[1] : cleaned;
  if (!/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(addr)) {
    return null;
  }
  return addr.toLowerCase();
}

/**
 * Strictly verify an inbound email per Cloudflare Email Workers DMARC/SPF/DKIM security rules:
 * 1. Exactly ONE From header (reject 0 or >=2 From headers).
 * 2. Read ONLY the FIRST Authentication-Results header from message.raw (never Headers.get()).
 * 3. First Authentication-Results authserv-id MUST be exactly "mx.cloudflare.net".
 * 4. Must contain spf=pass, dkim=pass, and dmarc=pass.
 * 5. dmarc=pass MUST carry header.from=<domain> matching the From header's domain.
 * 6. Extract 32-byte hex login code (64 hex chars, optionally prefixed with firefly-login-).
 */
export function verifyInboundLoginEmail(rawText: string): EmailAuthResult {
  const { headers, body } = parseRawHeaders(rawText);

  // Rule 1: Exactly one From header
  const fromHeaders = headers.filter((h) => h.name === "from");
  if (fromHeaders.length === 0) {
    return { ok: false, reason: "missing_from_header" };
  }
  if (fromHeaders.length > 1) {
    return { ok: false, reason: "multiple_from_headers" };
  }

  const fromEmail = extractEmailAddress(fromHeaders[0].value);
  if (!fromEmail) {
    return { ok: false, reason: "invalid_from_address" };
  }
  const fromDomain = fromEmail.split("@")[1]?.toLowerCase();
  if (!fromDomain) {
    return { ok: false, reason: "invalid_from_domain" };
  }

  // Rule 2: First Authentication-Results header ONLY
  const firstAuthRes = headers.find((h) => h.name === "authentication-results");
  if (!firstAuthRes) {
    return { ok: false, reason: "missing_authentication_results" };
  }

  const stripped = stripComments(firstAuthRes.value).trim();
  const parts = stripped.split(";").map((p) => p.trim()).filter(Boolean);
  if (parts.length < 2) {
    return { ok: false, reason: "malformed_authentication_results" };
  }

  // Rule 3: authserv-id must be mx.cloudflare.net
  const authservId = parts[0].split(/\s+/)[0]?.toLowerCase();
  if (authservId !== "mx.cloudflare.net") {
    return { ok: false, reason: "untrusted_authserv_id" };
  }

  // Rule 4 & 5: spf=pass, dkim=pass, dmarc=pass with aligned header.from
  let spfPass = false;
  let dkimPass = false;
  let dmarcPass = false;
  let dmarcHeaderFrom: string | null = null;

  for (let i = 1; i < parts.length; i++) {
    const clause = parts[i];
    if (/^spf\s*=\s*pass(?:\s|$)/i.test(clause)) {
      spfPass = true;
    } else if (/^spf\s*=/i.test(clause)) {
      return { ok: false, reason: "spf_not_pass" };
    }

    if (/^dkim\s*=\s*pass(?:\s|$)/i.test(clause)) {
      dkimPass = true;
    }

    if (/^dmarc\s*=\s*pass(?:\s|$)/i.test(clause)) {
      dmarcPass = true;
      const hf = clause.match(/(?:^|\s)header\.from\s*=\s*([A-Za-z0-9.-]+)/i);
      if (hf) {
        dmarcHeaderFrom = hf[1].toLowerCase().replace(/\.$/, "");
      }
    } else if (/^dmarc\s*=/i.test(clause)) {
      return { ok: false, reason: "dmarc_not_pass" };
    }
  }

  if (!spfPass) return { ok: false, reason: "spf_missing_or_failed" };
  if (!dkimPass) return { ok: false, reason: "dkim_missing_or_failed" };
  if (!dmarcPass) return { ok: false, reason: "dmarc_missing_or_failed" };
  if (!dmarcHeaderFrom) return { ok: false, reason: "dmarc_header_from_missing" };
  if (dmarcHeaderFrom !== fromDomain) {
    return { ok: false, reason: "dmarc_domain_mismatch" };
  }

  // Rule 6: Extract 32-byte (64-hex) login code from Subject or Body
  const subjectHeader = headers.find((h) => h.name === "subject")?.value ?? "";
  const searchSpace = subjectHeader + "\n" + body.slice(0, 8192);
  const prefixed = searchSpace.match(/firefly-login-([0-9a-fA-F]{64})\b/);
  const plainHex = prefixed ?? searchSpace.match(/\b([0-9a-fA-F]{64})\b/);
  if (!plainHex) {
    return { ok: false, reason: "missing_login_code" };
  }

  return {
    ok: true,
    fromEmail,
    fromDomain,
    dmarcHeaderFrom,
    loginCode: plainHex[1].toLowerCase(),
  };
}

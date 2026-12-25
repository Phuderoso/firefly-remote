#!/usr/bin/env node
/**
 * Rotate the two Firefly Remote reviewer test account credentials (reviewer-a and reviewer-b).
 *
 * Generates fresh 32-byte random hex credentials, computes SHA-256 hashes locally,
 * and updates the deployed Worker via POST /admin/provision-reviewers.
 *
 * Usage:
 *   BASE=https://remote.firefly-nexus.limeprime.online \
 *   ADMIN_PROVISION_SECRET=... \
 *   node scripts/rotate-reviewer-credentials.mjs [--mint-tokens]
 *
 * Secrets are printed to stdout once so you can store them in your secret manager/vault
 * (FIREFLY_REMOTE_REVIEWER_A_PASSWORD, FIREFLY_REMOTE_REVIEWER_B_PASSWORD).
 * Nothing is written to disk.
 */
import crypto from "node:crypto";

const base = (process.env.BASE || "https://remote.firefly-nexus.limeprime.online").replace(/\/+$/, "");
const adminSecret = process.env.ADMIN_PROVISION_SECRET;
if (!adminSecret) {
  console.error("Set ADMIN_PROVISION_SECRET in the environment.");
  process.exit(1);
}

const mintTokens = process.argv.includes("--mint-tokens");
const credA = crypto.randomBytes(32).toString("hex");
const credB = crypto.randomBytes(32).toString("hex");
const hashA = crypto.createHash("sha256").update(credA).digest("hex");
const hashB = crypto.createHash("sha256").update(credB).digest("hex");

const resp = await fetch(base + "/admin/provision-reviewers", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-Admin-Secret": adminSecret,
  },
  body: JSON.stringify({
    cred_hash_a: hashA,
    cred_hash_b: hashB,
    mint_test_tokens: mintTokens,
  }),
});

const data = await resp.json();
if (!resp.ok) {
  console.error("Rotation failed:", resp.status, data);
  process.exit(1);
}

console.log(JSON.stringify({
  ok: true,
  accounts: data.accounts,
  reviewer_a_credential: credA,
  reviewer_b_credential: credB,
  ...(data.tokens ? { test_tokens: data.tokens } : {}),
}, null, 2));

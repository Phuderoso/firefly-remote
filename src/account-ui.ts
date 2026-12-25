function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function layout(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${esc(title)} — Firefly Remote</title>
<link rel="stylesheet" href="/assets/firefly-remote.css" />
</head>
<body>
<h1>Firefly Remote</h1>
${body}
</body>
</html>`;
}

export function renderLoginPage(opts: {
  loginEmailAddress: string;
  loginCode: string;
  returnTo: string;
  error?: string;
}): string {
  const errHtml = opts.error ? `<div class="err">${esc(opts.error)}</div>` : "";
  return layout(
    "Sign in",
    `${errHtml}
<div class="card">
  <h2>Sign in by inbound email</h2>
  <p>Send an email from your own address to <code>${esc(opts.loginEmailAddress)}</code> containing this one-time code (valid for 10 minutes, bound to this browser session):</p>
  <pre>firefly-login-${esc(opts.loginCode)}</pre>
  <p class="muted">Your email provider must pass SPF, DKIM, and DMARC alignment. No password is stored.</p>
  <form method="POST" action="/login/complete">
    <input type="hidden" name="return_to" value="${esc(opts.returnTo)}" />
    <button type="submit">I sent the email — Continue</button>
  </form>
</div>
<div class="card">
  <h2>Reviewer test account sign-in</h2>
  <p class="muted">For designated review accounts only (no MFA). Regular accounts must use inbound email above.</p>
  <form method="POST" action="/login/reviewer">
    <input type="hidden" name="return_to" value="${esc(opts.returnTo)}" />
    <label>Username</label>
    <input type="text" name="username" autocomplete="username" required />
    <label>Credential</label>
    <input type="password" name="credential" autocomplete="current-password" required />
    <button type="submit" class="secondary">Sign in as reviewer</button>
  </form>
</div>`,
  );
}

export function renderConsentPage(opts: {
  handle: string;
  clientName: string;
  scope: string;
  csrfToken: string;
  oauthParams: Record<string, string>;
}): string {
  const hidden = Object.entries(opts.oauthParams)
    .map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}" />`)
    .join("\n");
  return layout(
    "Authorize",
    `<div class="card">
  <h2>Authorize ${esc(opts.clientName)}</h2>
  <p>Signed in as <strong>${esc(opts.handle)}</strong>.</p>
  <p>This client is requesting access to your isolated Firefly Remote mailbox (scope: <code>${esc(opts.scope)}</code>). Only your mutually linked contacts and messages are accessible.</p>
  <form method="POST" action="/authorize">
    <input type="hidden" name="csrf_token" value="${esc(opts.csrfToken)}" />
    ${hidden}
    <button type="submit" name="decision" value="approve">Approve</button>
    <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
  </form>
</div>
<p><a href="/account">Manage my account, invites, links, and tokens</a></p>`,
  );
}

export function renderAccountPage(opts: {
  handle: string;
  isReviewer: boolean;
  csrfToken: string;
  links: Array<{ peer_handle: string; peer_role: string; linked_at: string }>;
  invites: Array<{
    invite_id: string;
    direction: string;
    from_handle: string;
    to_handle: string | null;
    state: string;
    expires_at: string;
  }>;
  apps?: Array<{ client_id: string; client_name: string; authorized_at: number }>;
  banner?: string;
  error?: string;
}): string {
  const bannerHtml = opts.banner ? `<div class="banner">${esc(opts.banner)}</div>` : "";
  const errHtml = opts.error ? `<div class="err">${esc(opts.error)}</div>` : "";

  const linksHtml =
    opts.links.length === 0
      ? "<p class='muted'>No linked contacts yet.</p>"
      : "<ul>" +
        opts.links
          .map(
            (l) => `<li><strong>${esc(l.peer_handle)}</strong> ${l.peer_role ? "(" + esc(l.peer_role) + ")" : ""}
            <form method="POST" action="/account/unlink" class="inline-form">
              <input type="hidden" name="csrf_token" value="${esc(opts.csrfToken)}" />
              <input type="hidden" name="peer_handle" value="${esc(l.peer_handle)}" />
              <button type="submit" class="secondary">Unlink</button>
            </form></li>`,
          )
          .join("") +
        "</ul>";

  const invitesHtml =
    opts.invites.length === 0
      ? "<p class='muted'>No pending invites.</p>"
      : "<ul>" +
        opts.invites
          .map((inv) => {
            const confirmBtn =
              inv.direction === "outgoing" && inv.state === "pending_confirm"
                ? `<form method="POST" action="/account/invites/confirm" class="inline-form">
                     <input type="hidden" name="csrf_token" value="${esc(opts.csrfToken)}" />
                     <input type="hidden" name="invite_id" value="${esc(inv.invite_id)}" />
                     <button type="submit">Confirm link with ${esc(inv.to_handle ?? "")}</button>
                   </form>`
                : "";
            return `<li><code>${esc(inv.invite_id)}</code> — ${esc(inv.direction)} (${esc(inv.state)}) ${confirmBtn}</li>`;
          })
          .join("") +
        "</ul>";

  const inviteSection = opts.isReviewer
    ? `<div class="card"><h2>Invites</h2><p class="muted">Reviewer test accounts are isolated to their paired reviewer account and cannot create or accept external invites.</p></div>`
    : `<div class="card">
  <h2>Invites</h2>
  <form method="POST" action="/account/invites/create" class="spaced">
    <input type="hidden" name="csrf_token" value="${esc(opts.csrfToken)}" />
    <button type="submit">Create one-time invite code (24h)</button>
  </form>
  <form method="POST" action="/account/invites/present">
    <input type="hidden" name="csrf_token" value="${esc(opts.csrfToken)}" />
    <label>Present an invite code from another user</label>
    <input type="text" name="invite_code" placeholder="Paste 64-character invite code" required />
    <button type="submit" class="secondary">Present invite</button>
  </form>
  <h3>Pending invites</h3>
  ${invitesHtml}
</div>`;

  const apps = opts.apps ?? [];
  const appsHtml =
    apps.length === 0
      ? "<p class='muted'>No connected apps.</p>"
      : "<ul>" +
        apps
          .map(
            (a) => "<li><strong>" + esc(a.client_name) + "</strong> <span class='muted'>authorized " + esc(
              new Date(a.authorized_at).toISOString().replace("T", " ").slice(0, 16),
            ) + " UTC</span>" +
            '<form method="POST" action="/account/revoke-app" class="inline-form">' +
              '<input type="hidden" name="csrf_token" value="' + esc(opts.csrfToken) + '" />' +
              '<input type="hidden" name="client_id" value="' + esc(a.client_id) + '" />' +
              '<button type="submit" class="secondary">Revoke this app</button>' +
            "</form></li>",
          )
          .join("") +
        "</ul>";

  return layout(
    "Account",
    `${bannerHtml}${errHtml}
<div class="card">
  <h2>Account: ${esc(opts.handle)}</h2>
  <p class="muted">Your mailbox and directory live in a dedicated Durable Object isolated to this account.</p>
</div>
<div class="card">
  <h2>Linked contacts</h2>
  ${linksHtml}
</div>
${inviteSection}
<div class="card">
  <h2>Security &amp; tokens</h2>
  <h3>Connected apps</h3>
  ${appsHtml}
  <form method="POST" action="/account/revoke-tokens" class="spaced">
    <input type="hidden" name="csrf_token" value="${esc(opts.csrfToken)}" />
    <button type="submit" class="secondary">Revoke all OAuth tokens</button>
  </form>
  <form method="POST" action="/account/delete">
    <input type="hidden" name="csrf_token" value="${esc(opts.csrfToken)}" />
    <button type="submit" class="danger">Delete my account and all data</button>
  </form>
</div>`,
  );
}

export const STYLESHEET = [
  "body { font-family: system-ui, -apple-system, sans-serif; max-width: 680px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; color: #18181b; background: #fafafa; }",
  ".card { background: #fff; border: 1px solid #e4e4e7; border-radius: 10px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem; }",
  "h1, h2 { margin-top: 0; }",
  "code, pre { background: #f4f4f5; padding: 0.15rem 0.4rem; border-radius: 4px; word-break: break-all; }",
  "input[type=text], input[type=password] { width: 100%; box-sizing: border-box; padding: 0.5rem 0.65rem; border: 1px solid #d4d4d8; border-radius: 6px; margin: 0.35rem 0 0.75rem; font-size: 0.95rem; }",
  "button { background: #18181b; color: #fff; border: 0; border-radius: 6px; padding: 0.55rem 1rem; font-size: 0.95rem; cursor: pointer; }",
  "button.danger { background: #b91c1c; }",
  "button.secondary { background: #52525b; }",
  ".muted { color: #52525b; font-size: 0.9rem; }",
  ".banner { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; padding: 0.75rem 1rem; border-radius: 8px; margin-bottom: 1rem; }",
  ".err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 0.75rem 1rem; border-radius: 8px; margin-bottom: 1rem; }",
  "ul { padding-left: 1.25rem; }",
  "li { margin-bottom: 0.5rem; }",
  "form.inline-form { display: inline; margin-left: 0.5rem; }",
  "form.spaced { margin-bottom: 1rem; }",
  ".narrow { max-width: 600px; }",
  "",
].join("\n");

export interface Env {
  COORDINATOR: DurableObjectNamespace;
  ACCOUNTS: DurableObjectNamespace;
  CANONICAL_ORIGIN: string;
  LOGIN_EMAIL_ADDRESS: string;
  SERVER_VERSION: string;
  MAX_ACTIVE_ACCOUNTS: string;
  CIRCUIT_BREAKER_THRESHOLD: string;
  DAILY_SENDS_PER_ACCOUNT: string;
  OPENAI_APPS_CHALLENGE?: string;
  ADMIN_PROVISION_SECRET?: string;
  /** Optional dedicated secret for /admin/accounts/*; falls back to ADMIN_PROVISION_SECRET. */
  ADMIN_SECRET?: string;
  /** Secret used to HMAC client IPs before they are stored in rate_limits. */
  RATE_LIMIT_IP_HMAC_KEY?: string;
  /** Destination for operator alerts. Set with `wrangler secret put ALERT_EMAIL_TO`. */
  ALERT_EMAIL_TO?: string;
  ALERT_MAIL?: { send(message: unknown): Promise<void> };
}

export interface AccountRecord {
  account_id: string;
  email_hash: string;
  handle: string;
  is_reviewer: number;
  created_at: number;
}

export interface PeerLink {
  peer_account_id: string;
  peer_handle: string;
  peer_aliases: string[];
  peer_role: string;
  peer_platform: string;
  peer_last_seen: string | null;
  linked_at: string;
}

export interface StoredMessage {
  id: string;
  sender_account_id: string;
  from_handle: string;
  to_handle: string;
  subject: string;
  body: string;
  created: string;
  reply_to: string | null;
  client_id: string | null;
  read_at: string | null;
  envelope_json: string;
  sig: string;
  key_id: string;
}

export interface RateLimitResult {
  allowed: boolean;
  retryAfter: number;
  remaining: number;
}

export const MAX_NAME = 64;
export const MAX_ALIASES = 5;
export const MAX_ALIAS = 32;
export const MAX_ROLE = 120;
export const MAX_PLATFORM = 32;
export const MAX_QUERY = 64;
export const MAX_LIST = 50;
export const MAX_BODY = 2000;
export const MAX_SUBJECT = 120;
export const MAX_READ = 20;
export const MAX_MESSAGES = 2000;
export const TTL_DAYS = 7;
export const INVITE_TTL_MS = 24 * 60 * 60 * 1000;
export const LOGIN_CODE_TTL_MS = 10 * 60 * 1000;
export const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
export const ACCESS_TOKEN_TTL_S = 3600;
export const REFRESH_TOKEN_TTL_S = 30 * 24 * 3600;
export const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_DAILY_INVITES_PER_ACCOUNT = 20;
export const MAX_DCR_CLIENTS = 500;
export const PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"] as const;

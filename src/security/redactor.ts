// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

const REDACTED = '[REDACTED]';

const SENSITIVE_KEYS = new Set<string>([
  'secret',
  'token',
  'access_token',
  'refresh_token',
  'password',
  'authorization',
  'webhook_secret',
  'pat',
  'oat',
  'jwt',
  'private_key',
  'passphrase',
  'api_key',
  'apikey',
  'x-api-key',
  'cookie',
  'set-cookie',
  'client_secret',
  'signing_secret',
  'plan_signing_secret',
  'npm_token',
  'mcp_http_token',
  'mcp_github_token',
]);

const DOCKER_PAT_RE = /dckr_pat_[A-Za-z0-9_-]+/g;
const DOCKER_OAT_RE = /dckr_oat_[A-Za-z0-9_-]+/g;
const BEARER_RE = /\bBearer\s+[^\s"']+/gi;
const BASIC_RE = /\bBasic\s+[a-z0-9+/=]+/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_-])/g;
const URL_USERINFO_RE = /(https?:\/\/)([^/\s@]+)@/gi;
const URL_QUERY_SECRET_RE =
  /([?&](?:token|secret|access_token|refresh_token|password|key|api_key|webhook_secret|auth)=)([^&#\s]+)/gi;

export function redactString(input: string): string {
  return input
    .replace(DOCKER_PAT_RE, REDACTED)
    .replace(DOCKER_OAT_RE, REDACTED)
    .replace(BEARER_RE, `Bearer ${REDACTED}`)
    .replace(BASIC_RE, `Basic ${REDACTED}`)
    .replace(JWT_RE, REDACTED)
    .replace(URL_USERINFO_RE, `$1${REDACTED}@`)
    .replace(URL_QUERY_SECRET_RE, `$1${REDACTED}`);
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function redactArray(items: readonly unknown[], seen: Set<object>): unknown[] {
  if (seen.has(items)) {
    throw new TypeError('Circular reference cannot be redacted safely.');
  }
  seen.add(items);
  try {
    return items.map((item) => redactInternal(item, seen));
  } finally {
    seen.delete(items);
  }
}

function redactObject(obj: Record<string, unknown>, seen: Set<object>): Record<string, unknown> {
  if (seen.has(obj)) {
    throw new TypeError('Circular reference cannot be redacted safely.');
  }
  seen.add(obj);
  try {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(obj)) {
      out[key] = SENSITIVE_KEYS.has(key.toLowerCase()) ? REDACTED : redactInternal(val, seen);
    }
    return out;
  } finally {
    seen.delete(obj);
  }
}

const PASSTHROUGH_TYPES = new Set(['boolean', 'number', 'undefined']);

function redactPrimitive(value: unknown): unknown {
  if (value === null || PASSTHROUGH_TYPES.has(typeof value)) return value;
  if (typeof value === 'string') return redactString(value);
  throw new TypeError(`Non-JSON value type "${typeof value}" rejected by fail-closed redactor.`);
}

function redactInternal(value: unknown, seen: Set<object>): unknown {
  if (typeof value !== 'object' || value === null) {
    return redactPrimitive(value);
  }
  if (Array.isArray(value)) {
    return redactArray(value, seen);
  }
  if (!isPlainObject(value)) {
    throw new TypeError('Non-plain object rejected by fail-closed redactor.');
  }
  return redactObject(value, seen);
}

export function redactValue<T>(value: T): T {
  return redactInternal(value, new Set<object>()) as T;
}

export function redactErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactString(raw);
}

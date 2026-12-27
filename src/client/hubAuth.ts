// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AccountConfig } from '../config/inventory.js';
import { DockerHubError } from '../security/errors.js';
import { redactString } from '../security/redactor.js';
import {
  safeFetch,
  type DnsResolver,
  type FetchFn,
  type SafeFetchResult,
} from '../security/ssrfGuard.js';
import { definedFields } from '../utils/compact.js';
import { HUB_API_BASE_URL, HubEndpoints } from './endpoints.js';

const PROACTIVE_REFRESH_LEAD_MS = 60_000;
const FALLBACK_TTL_MS = 300_000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface CachedToken {
  readonly jwt: string;
  readonly expiresAtMs: number;
  readonly tokenUuid?: string;
}

export interface HubAuthDeps {
  readonly baseUrl?: string;
  readonly allowLocalOrigin?: string;
  readonly offline?: boolean;
  readonly timeoutMs?: number;
  readonly dnsResolver?: DnsResolver;
  readonly fetchFn?: FetchFn;
  readonly nowMs?: () => number;
}

interface DecodedJwtMeta {
  readonly expiresAtMs?: number;
  readonly tokenUuid?: string;
}

function extractOptionalUuid(payload: Record<string, unknown>): string | undefined {
  for (const key of ['token_uuid', 'jti']) {
    const val = payload[key];
    if (typeof val === 'string' && UUID_RE.test(val)) return val;
  }
  return undefined;
}

function parseJwtSegmentMeta(segment: string): DecodedJwtMeta {
  try {
    const json = Buffer.from(segment, 'base64url').toString('utf8');
    const payload = JSON.parse(json) as Record<string, unknown>;
    const exp = payload['exp'];
    const expiresAtMs = typeof exp === 'number' && Number.isFinite(exp) ? exp * 1000 : undefined;
    return definedFields({ expiresAtMs, tokenUuid: extractOptionalUuid(payload) });
  } catch {
    return {};
  }
}

function decodeJwtMeta(
  jwt: string,
  fallbackNowMs: number
): {
  readonly expiresAtMs: number;
  readonly tokenUuid?: string;
} {
  const parts = jwt.split('.');
  const parsed = parts.length === 3 && parts[1] ? parseJwtSegmentMeta(parts[1]) : {};
  return {
    expiresAtMs: parsed.expiresAtMs ?? fallbackNowMs + FALLBACK_TTL_MS,
    ...definedFields({ tokenUuid: parsed.tokenUuid }),
  };
}

function assertAuthStatusOk(res: SafeFetchResult): void {
  if (res.status === 401 || res.status === 403) {
    throw new DockerHubError('Docker Hub authentication failed for /v2/auth/token.', {
      code: 'AUTH_FAILED',
      exitCode: 4,
      httpStatus: res.status,
      hint: 'Verify DOCKERHUB_USERNAME and PAT/OAT secret in environment.',
    });
  }
  if (res.status < 200 || res.status >= 300) {
    throw new DockerHubError(`Docker Hub auth endpoint returned HTTP ${String(res.status)}.`, {
      code: 'AUTH_FAILED',
      exitCode: 4,
      httpStatus: res.status,
      retryable: res.status >= 500,
    });
  }
}

function parseAuthJson(bodyText: string): {
  readonly access_token?: unknown;
  readonly token?: unknown;
} {
  try {
    return JSON.parse(bodyText) as { readonly access_token?: unknown; readonly token?: unknown };
  } catch {
    throw new DockerHubError(
      `Malformed JSON from /v2/auth/token: ${redactString(bodyText.slice(0, 120))}`,
      { code: 'AUTH_FAILED', exitCode: 4 }
    );
  }
}

function extractJwtField(bodyText: string): string {
  const parsed = parseAuthJson(bodyText);
  if (typeof parsed.access_token === 'string') return parsed.access_token;
  if (typeof parsed.token === 'string') return parsed.token;
  return '';
}

function parseTokenResponse(res: SafeFetchResult): string {
  assertAuthStatusOk(res);
  const jwt = extractJwtField(res.bodyText);
  if (!jwt) {
    throw new DockerHubError('Docker Hub /v2/auth/token response omitted access_token.', {
      code: 'AUTH_FAILED',
      exitCode: 4,
    });
  }
  return jwt;
}

export class HubAuthManager {
  private readonly account: AccountConfig;
  private readonly deps: HubAuthDeps;
  private readonly nowMs: () => number;
  private cached?: CachedToken;
  private inflight?: Promise<string>;

  constructor(account: AccountConfig, deps: HubAuthDeps = {}) {
    this.account = account;
    this.deps = deps;
    this.nowMs = deps.nowMs ?? Date.now;
  }

  isAuthenticated(): boolean {
    return (
      this.account.accountType !== 'anonymous' &&
      Boolean(this.account.username) &&
      Boolean(this.account.token)
    );
  }

  getActiveTokenUuid(): string | undefined {
    return this.account.tokenUuid ?? this.cached?.tokenUuid;
  }

  invalidate(): void {
    delete this.cached;
  }

  async getBearerToken(): Promise<string | undefined> {
    if (!this.isAuthenticated()) return undefined;
    if (this.cached && this.nowMs() + PROACTIVE_REFRESH_LEAD_MS < this.cached.expiresAtMs) {
      return this.cached.jwt;
    }
    if (!this.inflight) {
      this.inflight = this.fetchNewToken().finally(() => {
        delete this.inflight;
      });
    }
    return this.inflight;
  }

  private async fetchNewToken(): Promise<string> {
    const url = `${this.deps.baseUrl ?? HUB_API_BASE_URL}${HubEndpoints.authToken()}`;
    const res = await safeFetch(
      url,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ identifier: this.account.username, secret: this.account.token }),
      },
      {
        purpose: 'hub',
        ...definedFields({
          offline: this.deps.offline,
          timeoutMs: this.deps.timeoutMs,
          allowLocalOrigin: this.deps.allowLocalOrigin,
          dnsResolver: this.deps.dnsResolver,
          fetchFn: this.deps.fetchFn,
        }),
      }
    );
    const jwt = parseTokenResponse(res);
    const meta = decodeJwtMeta(jwt, this.nowMs());
    this.cached = {
      jwt,
      expiresAtMs: meta.expiresAtMs,
      ...definedFields({ tokenUuid: meta.tokenUuid }),
    };
    return jwt;
  }
}

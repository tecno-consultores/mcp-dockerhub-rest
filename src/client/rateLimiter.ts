// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { definedFields } from '../utils/compact.js';

export interface RateLimitBucket {
  readonly limit?: number;
  readonly remaining?: number;
  readonly windowSeconds?: number;
  readonly resetAt?: string;
  readonly updatedAt: string;
}

export interface AccountRateLimitSnapshot {
  readonly hub?: RateLimitBucket;
  readonly oci?: RateLimitBucket;
}

const MAX_BACKOFF_MS = 10_000;
const BASE_BACKOFF_MS = 500;

function parsePositiveInt(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const firstPart = (raw.split(';')[0] ?? '').trim();
  if (!/^\d+$/.test(firstPart)) return undefined;
  return Number.parseInt(firstPart, 10);
}

function parseWindowSeconds(raw: string | null): number | undefined {
  const match = raw ? /;w=(\d+)/.exec(raw) : null;
  return match?.[1] ? Number.parseInt(match[1], 10) : undefined;
}

function parseResetIso(raw: string | null): string | undefined {
  const num = parsePositiveInt(raw);
  return num === undefined ? undefined : new Date(num * 1000).toISOString();
}

function clampDelayMs(ms: number): number {
  return Math.min(Math.max(ms, 0), MAX_BACKOFF_MS);
}

function parseDateRetryMs(trimmed: string, nowMs: number): number {
  const dateMs = Date.parse(trimmed);
  return Number.isNaN(dateMs) ? BASE_BACKOFF_MS : clampDelayMs(dateMs - nowMs);
}

export function parseRetryAfterMs(headerValue: string | null, nowMs = Date.now()): number {
  const trimmed = (headerValue ?? '').trim();
  if (!trimmed) return BASE_BACKOFF_MS;
  if (/^\d+$/.test(trimmed)) return clampDelayMs(Number.parseInt(trimmed, 10) * 1000);
  return parseDateRetryMs(trimmed, nowMs);
}

export function computeRetryDelayMs(
  attempt: number,
  retryAfterHeader: string | null,
  nowMs = Date.now()
): number {
  if (retryAfterHeader) return parseRetryAfterMs(retryAfterHeader, nowMs);
  return Math.min(BASE_BACKOFF_MS * 2 ** attempt, MAX_BACKOFF_MS);
}

export class RateLimitTracker {
  private hub?: RateLimitBucket;
  private oci?: RateLimitBucket;
  private readonly nowMs: () => number;

  constructor(nowMs: () => number = Date.now) {
    this.nowMs = nowMs;
  }

  recordHubHeaders(headers: Headers): void {
    const fields = definedFields({
      limit: parsePositiveInt(headers.get('x-ratelimit-limit')),
      remaining: parsePositiveInt(headers.get('x-ratelimit-remaining')),
      resetAt: parseResetIso(headers.get('x-ratelimit-reset')),
    });
    if (Object.keys(fields).length === 0) return;
    this.hub = { ...fields, updatedAt: new Date(this.nowMs()).toISOString() };
  }

  recordOciHeaders(headers: Headers): void {
    const rawLimit = headers.get('ratelimit-limit');
    const rawRemaining = headers.get('ratelimit-remaining');
    const fields = definedFields({
      limit: parsePositiveInt(rawLimit),
      remaining: parsePositiveInt(rawRemaining),
      windowSeconds: parseWindowSeconds(rawLimit) ?? parseWindowSeconds(rawRemaining),
    });
    if (Object.keys(fields).length === 0) return;
    this.oci = { ...fields, updatedAt: new Date(this.nowMs()).toISOString() };
  }

  getSnapshot(): AccountRateLimitSnapshot {
    return definedFields({ hub: this.hub, oci: this.oci });
  }
}

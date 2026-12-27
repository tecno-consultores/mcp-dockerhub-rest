// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type * as http from 'node:http';
import { matchesCidr } from '../security/ipRange.js';

export const MAX_HTTP_BODY_BYTES = 256 * 1024;
const MAX_BUCKETS = 2048;

export const OWASP_OSHP_HEADERS: Readonly<Record<string, string>> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

export function applySecurityHeaders(res: http.ServerResponse): void {
  for (const [name, value] of Object.entries(OWASP_OSHP_HEADERS)) {
    res.setHeader(name, value);
  }
}

export function normalizeHostHeader(hostHeader?: string): string {
  const raw = (hostHeader ?? '').trim().toLowerCase();
  if (!raw) return '';
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    return end > 0 ? raw.slice(1, end) : raw;
  }
  return raw.split(':')[0]!;
}

export function isHostAllowed(
  hostHeader: string | undefined,
  allowedHosts: readonly string[]
): boolean {
  const normalized = normalizeHostHeader(hostHeader);
  if (!normalized) return false;
  return allowedHosts.some((entry) => entry.trim().toLowerCase() === normalized);
}

export function isClientIpAllowed(
  remoteAddress: string | undefined,
  allowedCidrs: readonly string[]
): boolean {
  if (!remoteAddress) return false;
  return allowedCidrs.some((cidr) => matchesCidr(remoteAddress, cidr));
}

export function isJsonContentType(contentType?: string): boolean {
  const mime = (contentType ?? '').split(';')[0]!.trim().toLowerCase();
  return mime === 'application/json';
}

export interface SlidingWindowOptions {
  readonly readLimitPerMin?: number;
  readonly mutateLimitPerMin?: number;
  readonly windowMs?: number;
  readonly nowMs?: () => number;
}

interface ResolvedLimiterCfg {
  readonly readLimit: number;
  readonly mutateLimit: number;
  readonly windowMs: number;
  readonly nowMs: () => number;
}

function resolveLimiterCfg(options: SlidingWindowOptions): ResolvedLimiterCfg {
  return {
    readLimit: options.readLimitPerMin ?? 120,
    mutateLimit: options.mutateLimitPerMin ?? 30,
    windowMs: options.windowMs ?? 60_000,
    nowMs: options.nowMs ?? Date.now,
  };
}

export class DualRateLimiter {
  private readonly cfg: ResolvedLimiterCfg;
  private readonly buckets = new Map<string, number[]>();

  constructor(options: SlidingWindowOptions = {}) {
    this.cfg = resolveLimiterCfg(options);
  }

  allow(
    key: string,
    mutating: boolean
  ): { readonly allowed: boolean; readonly retryAfterSec: number } {
    const now = this.cfg.nowMs();
    if (this.buckets.size >= MAX_BUCKETS) this.evictStaleBuckets(now);
    const bucketKey = `${mutating ? 'w' : 'r'}:${key}`;
    const limit = mutating ? this.cfg.mutateLimit : this.cfg.readLimit;
    return this.consumeBucket(bucketKey, limit, now);
  }

  private consumeBucket(
    bucketKey: string,
    limit: number,
    now: number
  ): { readonly allowed: boolean; readonly retryAfterSec: number } {
    const recent = (this.buckets.get(bucketKey) ?? []).filter((ts) => now - ts < this.cfg.windowMs);
    if (recent.length >= limit) {
      const retryAfterSec = Math.max(1, Math.ceil((recent[0]! + this.cfg.windowMs - now) / 1000));
      this.buckets.set(bucketKey, recent);
      return { allowed: false, retryAfterSec };
    }
    recent.push(now);
    this.buckets.set(bucketKey, recent);
    return { allowed: true, retryAfterSec: 0 };
  }

  private evictStaleBuckets(now: number): void {
    for (const [k, list] of this.buckets.entries()) {
      const active = list.filter((ts) => now - ts < this.cfg.windowMs);
      if (active.length === 0) this.buckets.delete(k);
      else this.buckets.set(k, active);
    }
  }
}

export type BodyReadResult =
  | { readonly ok: true; readonly body: unknown }
  | { readonly ok: false; readonly status: 400 | 413; readonly message: string };

function parseJsonBuffers(chunks: readonly Buffer[]): BodyReadResult {
  try {
    return { ok: true, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown };
  } catch {
    return { ok: false, status: 400, message: 'Malformed JSON request body.' };
  }
}

export async function readLimitedJsonBody(
  req: http.IncomingMessage,
  maxBytes = MAX_HTTP_BODY_BYTES
): Promise<BodyReadResult> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    total += buf.byteLength;
    if (total > maxBytes) {
      return { ok: false, status: 413, message: `Request body exceeds ${String(maxBytes)} bytes.` };
    }
    chunks.push(buf);
  }
  return parseJsonBuffers(chunks);
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type * as http from 'node:http';
import * as net from 'node:net';

export const MAX_HTTP_BODY_BYTES = 256 * 1024;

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

function normalizeRemoteIp(ip: string): string {
  const cleaned = ip.trim().toLowerCase();
  return cleaned.startsWith('::ffff:') ? cleaned.slice(7) : cleaned;
}

function ipv4ToU32(ip: string): number | undefined {
  if (net.isIP(ip) !== 4) return undefined;
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

function computeIpv4Mask(prefixLen: number): number | undefined {
  if (Number.isNaN(prefixLen) || prefixLen < 0 || prefixLen > 32) return undefined;
  return prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
}

function matchesIpv4Cidr(ip: string, network: string, prefixLen: number): boolean {
  const mask = computeIpv4Mask(prefixLen);
  const ipNum = ipv4ToU32(ip);
  const netNum = ipv4ToU32(network);
  if (mask === undefined || ipNum === undefined || netNum === undefined) return false;
  return (ipNum & mask) === (netNum & mask);
}

function matchesSingleCidr(remoteIp: string, cidr: string): boolean {
  const [rawNet = '', rawPrefix] = cidr.trim().toLowerCase().split('/');
  const normalizedIp = normalizeRemoteIp(remoteIp);
  if (net.isIP(normalizedIp) === 4 && net.isIP(rawNet) === 4) {
    const prefix = rawPrefix === undefined ? 32 : Number.parseInt(rawPrefix, 10);
    return matchesIpv4Cidr(normalizedIp, rawNet, prefix);
  }
  return normalizedIp === rawNet;
}

export function isClientIpAllowed(
  remoteAddress: string | undefined,
  allowedCidrs: readonly string[]
): boolean {
  if (!remoteAddress) return false;
  return allowedCidrs.some((cidr) => matchesSingleCidr(remoteAddress, cidr));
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
    const bucketKey = `${mutating ? 'w' : 'r'}:${key}`;
    const limit = mutating ? this.cfg.mutateLimit : this.cfg.readLimit;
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

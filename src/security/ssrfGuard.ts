// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as dns from 'node:dns/promises';
import * as net from 'node:net';
import { DockerHubError, securityError } from './errors.js';

export type OutboundPurpose = 'hub' | 'oci' | 'oci-blob' | 'docs' | 'npm-update' | 'webhook';

export interface DnsRecord {
  readonly address: string;
}

export type DnsResolver = (hostname: string) => Promise<readonly DnsRecord[]>;
export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export interface SsrfGuardOptions {
  readonly purpose: OutboundPurpose;
  readonly offline?: boolean;
  readonly timeoutMs?: number;
  readonly maxBodyBytes?: number;
  readonly maxRedirects?: number;
  readonly allowLocalOrigin?: string;
  readonly dnsResolver?: DnsResolver;
  readonly fetchFn?: FetchFn;
}

export interface SafeFetchResult {
  readonly status: number;
  readonly headers: Headers;
  readonly bodyText: string;
  readonly url: string;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const DOCS_MAX_BODY_BYTES = 1024 * 1024;

const ALLOWLIST_EXACT: Readonly<Record<OutboundPurpose, readonly string[]>> = {
  hub: ['hub.docker.com'],
  oci: ['auth.docker.io', 'registry-1.docker.io'],
  'oci-blob': ['registry-1.docker.io', 'production.cloudflare.docker.com'],
  docs: ['docs.docker.com'],
  'npm-update': ['registry.npmjs.org'],
  webhook: [],
};

const BLOB_CDN_SUFFIXES = ['.cloudflare.docker.com', '.r2.cloudflarestorage.com'];
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

// Numeric IPv4 private/reserved CIDR ranges [startU32, endU32]
const PRIVATE_IPV4_RANGES: readonly (readonly [number, number])[] = [
  [0x00000000, 0x00ffffff], // 0.0.0.0/8
  [0x0a000000, 0x0affffff], // 10.0.0.0/8
  [0x64400000, 0x647fffff], // 100.64.0.0/10
  [0x7f000000, 0x7fffffff], // 127.0.0.0/8
  [0xa9fe0000, 0xa9feffff], // 169.254.0.0/16
  [0xac100000, 0xac1fffff], // 172.16.0.0/12
  [0xc0000000, 0xc00000ff], // 192.0.0.0/24
  [0xc0a80000, 0xc0a8ffff], // 192.168.0.0/16
  [0xc6120000, 0xc613ffff], // 198.18.0.0/15
  [0xe0000000, 0xffffffff], // 224.0.0.0/4 + reserved
];

function parseIpv4ToU32(ip: string): number | undefined {
  if (net.isIP(ip) !== 4) return undefined;
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

export function isPrivateIpv4(ip: string): boolean {
  const num = parseIpv4ToU32(ip);
  if (num === undefined) return true;
  return PRIVATE_IPV4_RANGES.some(([lo, hi]) => num >= lo && num <= hi);
}

function extractMappedIpv4(lower: string): string | undefined {
  if (!lower.startsWith('::ffff:')) return undefined;
  const tail = lower.slice(7);
  return net.isIP(tail) === 4 ? tail : undefined;
}

function isPrivateIpv6Prefix(lower: string): boolean {
  const first = lower.split(':')[0] ?? '';
  return /^(?:fc|fd|ff|fe[89ab])/.test(first);
}

export function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === '::' || lower === '::1') return true;
  const mapped = extractMappedIpv4(lower);
  if (mapped !== undefined) return isPrivateIpv4(mapped);
  return isPrivateIpv6Prefix(lower);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const kind = net.isIP(ip);
  if (kind === 4) return isPrivateIpv4(ip);
  if (kind === 6) return isPrivateIpv6(ip);
  return true;
}

function isAllowedWebhookHost(lower: string): boolean {
  return lower.length > 0 && lower !== 'localhost' && !lower.endsWith('.localhost');
}

function hostMatchesPurpose(host: string, purpose: OutboundPurpose): boolean {
  const lower = host.toLowerCase();
  if (purpose === 'webhook') return isAllowedWebhookHost(lower);
  if (ALLOWLIST_EXACT[purpose].includes(lower)) return true;
  return purpose === 'oci-blob' && BLOB_CDN_SUFFIXES.some((s) => lower.endsWith(s));
}

function parseOutboundUrl(rawUrl: string): URL {
  try {
    return new URL(rawUrl);
  } catch {
    throw securityError('SSRF_BLOCKED', 'Malformed outbound URL rejected.');
  }
}

function isHttps443(parsed: URL): boolean {
  return parsed.protocol === 'https:' && (parsed.port === '' || parsed.port === '443');
}

export function assertAllowedOutboundUrl(
  rawUrl: string,
  purpose: OutboundPurpose,
  allowLocalOrigin?: string
): URL {
  const parsed = parseOutboundUrl(rawUrl);
  if (allowLocalOrigin && parsed.origin === allowLocalOrigin) return parsed;
  if (!isHttps443(parsed)) {
    throw securityError('SSRF_BLOCKED', 'Only HTTPS :443 outbound requests are permitted.');
  }
  if (!hostMatchesPurpose(parsed.hostname, purpose)) {
    throw securityError(
      'SSRF_BLOCKED',
      `Host "${parsed.hostname}" is not allowlisted for "${purpose}".`
    );
  }
  return parsed;
}

const defaultDnsResolver: DnsResolver = async (hostname) => {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((item) => ({ address: item.address }));
};

function assertPublicIpLiteral(cleaned: string): void {
  if (isPrivateOrReservedIp(cleaned)) {
    throw securityError('SSRF_BLOCKED', `Private/reserved IP target "${cleaned}" blocked.`);
  }
}

export async function assertPublicHostname(
  hostname: string,
  resolver: DnsResolver = defaultDnsResolver
): Promise<void> {
  const cleaned = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(cleaned) !== 0) {
    assertPublicIpLiteral(cleaned);
    return;
  }
  const records = await resolver(cleaned);
  if (records.length === 0 || records.some((rec) => isPrivateOrReservedIp(rec.address))) {
    throw securityError(
      'SSRF_BLOCKED',
      `DNS resolution for "${cleaned}" yielded private, reserved, or empty addresses.`
    );
  }
}

async function readBoundedBody(response: Response, maxBytes: number): Promise<string> {
  const lenHeader = response.headers.get('content-length');
  if (lenHeader && Number.parseInt(lenHeader, 10) > maxBytes) {
    throw securityError('SSRF_BLOCKED', `Response Content-Length exceeds ${String(maxBytes)} B.`);
  }
  const buf = new Uint8Array(await response.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw securityError('SSRF_BLOCKED', `Response body exceeds ${String(maxBytes)} bytes.`);
  }
  return new TextDecoder('utf-8').decode(buf);
}

function resolveMaxBytes(guard: SsrfGuardOptions): number {
  if (guard.maxBodyBytes !== undefined) return guard.maxBodyBytes;
  return guard.purpose === 'docs' ? DOCS_MAX_BODY_BYTES : DEFAULT_MAX_BODY_BYTES;
}

function resolveRedirectPurpose(purpose: OutboundPurpose): OutboundPurpose {
  return purpose === 'oci' ? 'oci-blob' : purpose;
}

async function performSingleFetch(
  targetUrl: string,
  init: RequestInit,
  guard: SsrfGuardOptions
): Promise<Response> {
  const timeoutMs = Math.min(guard.timeoutMs ?? DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const fetchFn = guard.fetchFn ?? fetch;
  try {
    return await fetchFn(targetUrl, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new DockerHubError(`Upstream network failure: ${msg}`, {
      code: 'NETWORK_ERROR',
      exitCode: 4,
      retryable: true,
    });
  }
}

async function validateTarget(
  rawUrl: string,
  purpose: OutboundPurpose,
  guard: SsrfGuardOptions
): Promise<URL> {
  const parsed = assertAllowedOutboundUrl(rawUrl, purpose, guard.allowLocalOrigin);
  if (!guard.allowLocalOrigin || parsed.origin !== guard.allowLocalOrigin) {
    await assertPublicHostname(parsed.hostname, guard.dnsResolver);
  }
  return parsed;
}

function assertNotOffline(guard: SsrfGuardOptions): void {
  if (!guard.offline) return;
  throw new DockerHubError('Outbound network calls are blocked in DOCKERHUB_OFFLINE mode.', {
    code: 'OFFLINE_MODE_ACTIVE',
    exitCode: 4,
    retryable: false,
  });
}

function resolveNextRedirect(response: Response, parsed: URL, remainingHops: number): string {
  const loc = response.headers.get('location');
  if (!loc || remainingHops <= 0) {
    throw securityError('SSRF_BLOCKED', 'Redirect limit exceeded or missing Location header.');
  }
  return new URL(loc, parsed).toString();
}

export async function safeFetch(
  rawUrl: string,
  init: RequestInit,
  guard: SsrfGuardOptions
): Promise<SafeFetchResult> {
  assertNotOffline(guard);
  const maxRedirects = guard.maxRedirects ?? 2;
  let currentUrl = rawUrl;
  let purpose = guard.purpose;
  for (let hop = 0; ; hop += 1) {
    const parsed = await validateTarget(currentUrl, purpose, guard);
    const response = await performSingleFetch(parsed.toString(), init, guard);
    if (!REDIRECT_STATUSES.has(response.status)) {
      const bodyText = await readBoundedBody(response, resolveMaxBytes(guard));
      return { status: response.status, headers: response.headers, bodyText, url: parsed.href };
    }
    currentUrl = resolveNextRedirect(response, parsed, maxRedirects - hop);
    purpose = resolveRedirectPurpose(purpose);
  }
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as dns from 'node:dns/promises';
import type { LookupAddress, LookupOptions } from 'node:dns';
import * as net from 'node:net';
import {
  Agent,
  fetch as undiciFetch,
  type RequestInit as UndiciRequestInit,
  type Response as UndiciResponse,
} from 'undici';
import { DockerHubError, securityError } from './errors.js';
import { isPrivateOrReservedIp } from './ipRange.js';

export { isPrivateIpv4, isPrivateIpv6, isPrivateOrReservedIp } from './ipRange.js';

export type OutboundPurpose = 'hub' | 'oci' | 'oci-blob' | 'npm-update' | 'webhook';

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
  readonly extraAllowedHosts?: readonly string[];
  readonly dnsResolver?: DnsResolver;
  readonly fetchFn?: FetchFn;
}

export interface SafeFetchResult {
  readonly status: number;
  readonly headers: Headers;
  readonly bodyText: string;
  readonly url: string;
}

type FetchLikeResponse = Response | UndiciResponse;

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;

const ALLOWLIST_EXACT: Readonly<Record<OutboundPurpose, readonly string[]>> = {
  hub: ['hub.docker.com'],
  oci: ['auth.docker.io', 'registry-1.docker.io'],
  'oci-blob': [
    'registry-1.docker.io',
    'production.cloudflare.docker.com',
    'production.cloudfront.docker.com',
  ],
  'npm-update': ['registry.npmjs.org'],
  webhook: [],
};

const BLOB_CDN_SUFFIXES = [
  '.cloudflare.docker.com',
  '.cloudfront.docker.com',
  '.r2.cloudflarestorage.com',
];
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function isAllowedWebhookHost(lower: string): boolean {
  return lower.length > 0 && lower !== 'localhost' && !lower.endsWith('.localhost');
}

function isExtraOciHost(
  lower: string,
  purpose: OutboundPurpose,
  extraAllowedHosts?: readonly string[]
): boolean {
  if ((purpose !== 'oci' && purpose !== 'oci-blob') || !extraAllowedHosts) return false;
  return extraAllowedHosts.some((allowed) => allowed.toLowerCase() === lower);
}

function hostMatchesPurpose(
  host: string,
  purpose: OutboundPurpose,
  extraAllowedHosts?: readonly string[]
): boolean {
  const lower = host.toLowerCase();
  if (purpose === 'webhook') return isAllowedWebhookHost(lower);
  if (ALLOWLIST_EXACT[purpose].includes(lower)) return true;
  if (isExtraOciHost(lower, purpose, extraAllowedHosts)) return true;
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

function isAllowedLocalOrigin(origin: string, allowLocalOrigin?: string): boolean {
  if (!allowLocalOrigin) return false;
  return allowLocalOrigin.split(',').some((allowed) => allowed.trim() === origin);
}

export function assertAllowedOutboundUrl(
  rawUrl: string,
  purpose: OutboundPurpose,
  allowLocalOrigin?: string,
  extraAllowedHosts?: readonly string[]
): URL {
  const parsed = parseOutboundUrl(rawUrl);
  if (isAllowedLocalOrigin(parsed.origin, allowLocalOrigin)) return parsed;
  if (!isHttps443(parsed)) {
    throw securityError('SSRF_BLOCKED', 'Only HTTPS :443 outbound requests are permitted.');
  }
  if (!hostMatchesPurpose(parsed.hostname, purpose, extraAllowedHosts)) {
    throw securityError(
      'SSRF_BLOCKED',
      `Host "${parsed.hostname}" is not allowlisted for "${purpose}".`
    );
  }
  return parsed;
}

export const defaultDnsResolver: DnsResolver = async (hostname) => {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((item) => ({ address: item.address }));
};

function assertPublicIpLiteral(cleaned: string): void {
  if (isPrivateOrReservedIp(cleaned)) {
    throw securityError('SSRF_BLOCKED', `Private/reserved IP target "${cleaned}" blocked.`);
  }
}

function toLookupAddress(address: string): LookupAddress {
  return { address, family: net.isIP(address) === 6 ? 6 : 4 };
}

function assertResolvedPublicRecords(cleaned: string, records: readonly DnsRecord[]): void {
  if (records.length === 0 || records.some((rec) => isPrivateOrReservedIp(rec.address))) {
    throw securityError(
      'SSRF_BLOCKED',
      `DNS resolution for "${cleaned}" yielded private, reserved, or empty addresses.`
    );
  }
}

export async function resolvePublicAddresses(
  hostname: string,
  resolver: DnsResolver = defaultDnsResolver
): Promise<readonly LookupAddress[]> {
  const cleaned = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(cleaned) !== 0) {
    assertPublicIpLiteral(cleaned);
    return [toLookupAddress(cleaned)];
  }
  const records = await resolver(cleaned);
  assertResolvedPublicRecords(cleaned, records);
  return records.map((rec) => toLookupAddress(rec.address));
}

export async function assertPublicHostname(
  hostname: string,
  resolver: DnsResolver = defaultDnsResolver
): Promise<void> {
  await resolvePublicAddresses(hostname, resolver);
}

type NodeLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | LookupAddress[],
  family?: number
) => void;

function dispatchLookupResult(
  addresses: readonly LookupAddress[],
  options: LookupOptions,
  cb: NodeLookupCallback
): void {
  if (options.all) {
    cb(null, [...addresses]);
    return;
  }
  const first = addresses[0]!;
  cb(null, first.address, first.family);
}

export function createSsrfSafeLookup(resolver: DnsResolver = defaultDnsResolver) {
  return (hostname: string, options: LookupOptions, cb: NodeLookupCallback) => {
    void resolvePublicAddresses(hostname, resolver)
      .then((addrs) => dispatchLookupResult(addrs, options, cb))
      .catch((err: unknown) => {
        cb(err as NodeJS.ErrnoException, '', 4);
      });
  };
}

export function createSsrfSafeAgent(resolver: DnsResolver = defaultDnsResolver): Agent {
  return new Agent({
    connect: {
      lookup: createSsrfSafeLookup(resolver),
    },
  });
}

let cachedDefaultAgent: Agent | undefined;

function getDefaultSafeAgent(): Agent {
  if (!cachedDefaultAgent || cachedDefaultAgent.closed) {
    cachedDefaultAgent = createSsrfSafeAgent(defaultDnsResolver);
  }
  return cachedDefaultAgent;
}

async function readStreamBounded(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number
): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const step = await reader.read();
      if (step.done) break;
      total += step.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw securityError('SSRF_BLOCKED', `Response body exceeds ${String(maxBytes)} bytes.`);
      }
      chunks.push(step.value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function cancelBodySafely(response: FetchLikeResponse): Promise<void> {
  const body = response.body as { cancel?: () => Promise<unknown> } | null | undefined;
  if (body && typeof body.cancel === 'function') {
    await body.cancel().catch(() => undefined);
  }
}

async function readBoundedBody(response: FetchLikeResponse, maxBytes: number): Promise<string> {
  const lenHeader = response.headers.get('content-length');
  if (lenHeader && Number.parseInt(lenHeader, 10) > maxBytes) {
    await cancelBodySafely(response);
    throw securityError('SSRF_BLOCKED', `Response Content-Length exceeds ${String(maxBytes)} B.`);
  }
  if (!response.body) return '';
  return readStreamBounded(response.body as ReadableStream<Uint8Array>, maxBytes);
}

function resolveMaxBytes(guard: SsrfGuardOptions): number {
  return guard.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
}

function resolveRedirectPurpose(purpose: OutboundPurpose): OutboundPurpose {
  return purpose === 'oci' ? 'oci-blob' : purpose;
}

function sanitizeRedirectInit(init: RequestInit, prevOrigin: string, nextUrl: URL): RequestInit {
  if (prevOrigin === nextUrl.origin) return init;
  const headers = new Headers(init.headers);
  headers.delete('authorization');
  headers.delete('cookie');
  return { ...init, headers };
}

function mapNetworkError(err: unknown): DockerHubError {
  if (err instanceof DockerHubError) return err;
  const cause = err instanceof Error ? err.cause : undefined;
  if (cause instanceof DockerHubError) return cause;
  const msg = err instanceof Error ? err.message : String(err);
  return new DockerHubError(`Upstream network failure: ${msg}`, {
    code: 'NETWORK_ERROR',
    exitCode: 4,
    retryable: true,
  });
}

function buildUndiciHeaders(headers?: RequestInit['headers']): Record<string, string> {
  const out: Record<string, string> = {};
  new Headers(headers).forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

interface HopExecutionResult {
  readonly redirected: boolean;
  readonly nextUrl?: URL;
  readonly result?: SafeFetchResult;
}

async function consumeOrRedirectHop(
  response: FetchLikeResponse,
  parsed: URL,
  guard: SsrfGuardOptions,
  remainingHops: number
): Promise<HopExecutionResult> {
  if (REDIRECT_STATUSES.has(response.status)) {
    await cancelBodySafely(response);
    const nextUrl = resolveNextRedirect(response, parsed, remainingHops);
    return { redirected: true, nextUrl };
  }
  const bodyText = await readBoundedBody(response, resolveMaxBytes(guard));
  return {
    redirected: false,
    result: {
      status: response.status,
      headers: toStandardHeaders(response.headers),
      bodyText,
      url: parsed.href,
    },
  };
}

function buildRequestSignal(init: RequestInit, timeoutMs: number): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  return init.signal ? AbortSignal.any([init.signal, timeoutSignal]) : timeoutSignal;
}

function buildPinnedReqInit(init: RequestInit, timeoutMs: number, agent: Agent): UndiciRequestInit {
  return {
    method: init.method ?? 'GET',
    headers: buildUndiciHeaders(init.headers),
    redirect: 'manual',
    signal: buildRequestSignal(init, timeoutMs),
    dispatcher: agent,
    ...(typeof init.body === 'string' ? { body: init.body } : {}),
  };
}

async function executePinnedHop(
  parsed: URL,
  init: RequestInit,
  guard: SsrfGuardOptions,
  remainingHops: number
): Promise<HopExecutionResult> {
  const timeoutMs = Math.min(guard.timeoutMs ?? DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const agent = guard.dnsResolver ? createSsrfSafeAgent(guard.dnsResolver) : getDefaultSafeAgent();
  try {
    const response = await undiciFetch(
      parsed.toString(),
      buildPinnedReqInit(init, timeoutMs, agent)
    );
    return await consumeOrRedirectHop(response, parsed, guard, remainingHops);
  } catch (err) {
    throw mapNetworkError(err);
  } finally {
    if (guard.dnsResolver) await agent.close();
  }
}

async function executeDirectHop(
  parsed: URL,
  init: RequestInit,
  guard: SsrfGuardOptions,
  remainingHops: number
): Promise<HopExecutionResult> {
  const timeoutMs = Math.min(guard.timeoutMs ?? DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS);
  try {
    const fn = guard.fetchFn ?? fetch;
    const response = await fn(parsed.toString(), {
      ...init,
      redirect: 'manual',
      signal: buildRequestSignal(init, timeoutMs),
    });
    return await consumeOrRedirectHop(response, parsed, guard, remainingHops);
  } catch (err) {
    throw mapNetworkError(err);
  }
}

function shouldUseDirectFetch(parsed: URL, guard: SsrfGuardOptions): boolean {
  return Boolean(guard.fetchFn) || isAllowedLocalOrigin(parsed.origin, guard.allowLocalOrigin);
}

async function executeSingleHop(
  parsed: URL,
  init: RequestInit,
  guard: SsrfGuardOptions,
  remainingHops: number
): Promise<HopExecutionResult> {
  return shouldUseDirectFetch(parsed, guard)
    ? executeDirectHop(parsed, init, guard, remainingHops)
    : executePinnedHop(parsed, init, guard, remainingHops);
}

async function validateTarget(
  rawUrl: string,
  purpose: OutboundPurpose,
  guard: SsrfGuardOptions
): Promise<URL> {
  const parsed = assertAllowedOutboundUrl(
    rawUrl,
    purpose,
    guard.allowLocalOrigin,
    guard.extraAllowedHosts
  );
  if (!isAllowedLocalOrigin(parsed.origin, guard.allowLocalOrigin)) {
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

function resolveNextRedirect(response: FetchLikeResponse, parsed: URL, remainingHops: number): URL {
  const loc = response.headers.get('location');
  if (!loc || remainingHops <= 0) {
    throw securityError('SSRF_BLOCKED', 'Redirect limit exceeded or missing Location header.');
  }
  return new URL(loc, parsed);
}

function toStandardHeaders(raw: FetchLikeResponse['headers']): Headers {
  const headers = new Headers();
  raw.forEach((value, key) => {
    headers.append(key, value);
  });
  return headers;
}

export async function safeFetch(
  rawUrl: string,
  init: RequestInit,
  guard: SsrfGuardOptions
): Promise<SafeFetchResult> {
  assertNotOffline(guard);
  const maxRedirects = guard.maxRedirects ?? 2;
  let currentUrl = rawUrl;
  let currentInit = init;
  let purpose = guard.purpose;
  for (let hop = 0; ; hop += 1) {
    const parsed = await validateTarget(currentUrl, purpose, guard);
    const step = await executeSingleHop(parsed, currentInit, guard, maxRedirects - hop);
    if (!step.redirected && step.result) return step.result;
    const nextParsed = step.nextUrl!;
    currentInit = sanitizeRedirectInit(currentInit, parsed.origin, nextParsed);
    currentUrl = nextParsed.toString();
    purpose = resolveRedirectPurpose(purpose);
  }
}

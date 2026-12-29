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
  type SsrfGuardOptions,
} from '../security/ssrfGuard.js';
import { definedFields } from '../utils/compact.js';
import { CircuitBreaker } from './circuitBreaker.js';
import { OCI_AUTH_BASE_URL, OCI_REGISTRY_BASE_URL, OciEndpoints } from './endpoints.js';
import type { SleepFn } from './hubClient.js';
import { computeRetryDelayMs, RateLimitTracker } from './rateLimiter.js';

const CONFIG_BLOB_MAX_BYTES = 256 * 1024;
const TOKEN_REFRESH_LEAD_MS = 30_000;
const DEFAULT_TOKEN_TTL_S = 300;
const MAX_OCI_RATE_RETRIES = 2;

export const OCI_ACCEPT_HEADER = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

export interface OciPlatformEntry {
  readonly os: string;
  readonly architecture: string;
  readonly variant?: string;
  readonly digest: string;
  readonly sizeBytes: number;
  readonly mediaType: string;
}

export interface OciConfigSummary {
  readonly architecture?: string;
  readonly os?: string;
  readonly created?: string;
  readonly labels: Readonly<Record<string, string>>;
  readonly entrypoint?: readonly string[];
  readonly cmd?: readonly string[];
  readonly envKeys: readonly string[];
}

export interface OciAttestationEntry {
  readonly digest: string;
  readonly mediaType: string;
  readonly artifactType?: string;
  readonly source: 'index-attestation' | 'referrers';
}

export interface OciManifestInspection {
  readonly repository: string;
  readonly reference: string;
  readonly digest: string;
  readonly mediaType: string;
  readonly isMultiArch: boolean;
  readonly totalSizeBytes: number;
  readonly platforms: readonly OciPlatformEntry[];
  readonly config?: OciConfigSummary;
  readonly attestations: readonly OciAttestationEntry[];
}

export interface OciHeadResult {
  readonly exists: boolean;
  readonly digest?: string;
  readonly mediaType?: string;
  readonly status: number;
}

export interface OciClientDeps {
  readonly authBaseUrl?: string;
  readonly registryBaseUrl?: string;
  readonly allowLocalOrigin?: string;
  readonly offline?: boolean;
  readonly timeoutMs?: number;
  readonly dnsResolver?: DnsResolver;
  readonly fetchFn?: FetchFn;
  readonly sleepFn?: SleepFn;
  readonly nowMs?: () => number;
  readonly rateLimiter?: RateLimitTracker;
  readonly circuitBreaker?: CircuitBreaker;
}

export interface InspectManifestOptions {
  readonly includeConfig?: boolean;
  readonly includeReferrers?: boolean;
}

interface CachedOciToken {
  readonly token: string;
  readonly expiresAtMs: number;
}

interface RawManifestDescriptor {
  readonly mediaType?: string;
  readonly digest?: string;
  readonly size?: number;
  readonly artifactType?: string;
  readonly annotations?: Record<string, string>;
  readonly platform?: {
    readonly os?: string;
    readonly architecture?: string;
    readonly variant?: string;
  };
}

interface RawManifestBody {
  readonly mediaType?: string;
  readonly manifests?: readonly RawManifestDescriptor[];
  readonly config?: { readonly digest?: string; readonly size?: number };
  readonly layers?: readonly { readonly size?: number }[];
}

interface RawConfigBlob {
  readonly architecture?: string;
  readonly os?: string;
  readonly created?: string;
  readonly config?: {
    readonly Labels?: Record<string, string>;
    readonly Entrypoint?: readonly string[];
    readonly Cmd?: readonly string[];
    readonly Env?: readonly string[];
  };
}

const defaultSleep: SleepFn = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function parseOciJson<T>(bodyText: string, label: string): T {
  try {
    return JSON.parse(bodyText) as T;
  } catch {
    throw new DockerHubError(
      `Malformed OCI JSON (${label}): ${redactString(bodyText.slice(0, 120))}`,
      { code: 'API_ERROR', exitCode: 1 }
    );
  }
}

function isAttestationDescriptor(desc: RawManifestDescriptor): boolean {
  const refType = desc.annotations?.['vnd.docker.reference.type'];
  return refType === 'attestation-manifest' || desc.platform?.os === 'unknown';
}

function toPlatformFields(platform: RawManifestDescriptor['platform']) {
  const p = platform ?? {};
  return {
    os: p.os ?? 'unknown',
    architecture: p.architecture ?? 'unknown',
    ...definedFields({ variant: p.variant }),
  };
}

interface RawManifestWithDigest extends RawManifestDescriptor {
  readonly digest: string;
}

function hasDigest(desc: RawManifestDescriptor): desc is RawManifestWithDigest {
  return Boolean(desc.digest);
}

function toPlatformEntry(desc: RawManifestWithDigest): OciPlatformEntry {
  return {
    ...toPlatformFields(desc.platform),
    digest: desc.digest,
    sizeBytes: desc.size ?? 0,
    mediaType: desc.mediaType ?? 'application/octet-stream',
  };
}

function extractPlatforms(descriptors: readonly RawManifestDescriptor[]): OciPlatformEntry[] {
  return descriptors
    .filter(
      (desc): desc is RawManifestWithDigest => !isAttestationDescriptor(desc) && hasDigest(desc)
    )
    .map((desc) => toPlatformEntry(desc));
}

function toAttestationEntry(
  desc: RawManifestWithDigest,
  source: 'index-attestation' | 'referrers'
): OciAttestationEntry {
  return {
    digest: desc.digest,
    mediaType: desc.mediaType ?? 'application/vnd.in-toto+json',
    source,
    ...definedFields({
      artifactType: desc.artifactType ?? desc.annotations?.['vnd.docker.reference.type'],
    }),
  };
}

function extractIndexAttestations(
  descriptors: readonly RawManifestDescriptor[]
): OciAttestationEntry[] {
  return descriptors
    .filter(
      (desc): desc is RawManifestWithDigest => isAttestationDescriptor(desc) && hasDigest(desc)
    )
    .map((desc) => toAttestationEntry(desc, 'index-attestation'));
}

function redactLabels(rawLabels: Readonly<Record<string, string>>): Record<string, string> {
  const labels: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawLabels)) {
    labels[k] = redactString(v);
  }
  return labels;
}

function extractEnvKeys(envList?: readonly string[]): string[] {
  return (envList ?? []).map((entry) => entry.split('=')[0]!).filter(Boolean);
}

function summarizeConfigBlob(raw: RawConfigBlob): OciConfigSummary {
  const cfg = raw.config ?? {};
  return {
    labels: redactLabels(cfg.Labels ?? {}),
    envKeys: extractEnvKeys(cfg.Env),
    ...definedFields({
      architecture: raw.architecture,
      os: raw.os,
      created: raw.created,
      entrypoint: cfg.Entrypoint,
      cmd: cfg.Cmd,
    }),
  };
}

function sumManifestBytes(body: RawManifestBody): number {
  if (body.manifests) {
    return body.manifests.reduce((acc, item) => acc + (item.size ?? 0), 0);
  }
  const layerSum = (body.layers ?? []).reduce((acc, item) => acc + (item.size ?? 0), 0);
  return layerSum + (body.config?.size ?? 0);
}

function extractOciTokenField(bodyText: string): {
  readonly token: string;
  readonly ttlSec: number;
} {
  const parsed = parseOciJson<{
    readonly token?: unknown;
    readonly access_token?: unknown;
    readonly expires_in?: unknown;
  }>(bodyText, 'auth-token');
  let token = '';
  if (typeof parsed.token === 'string') token = parsed.token;
  else if (typeof parsed.access_token === 'string') token = parsed.access_token;
  const ttlSec = typeof parsed.expires_in === 'number' ? parsed.expires_in : DEFAULT_TOKEN_TTL_S;
  return { token, ttlSec };
}

function parseOciTokenResponse(res: SafeFetchResult, nowMs: number): CachedOciToken {
  if (res.status < 200 || res.status >= 300) {
    throw new DockerHubError(`OCI token auth failed with HTTP ${String(res.status)}.`, {
      code: 'AUTH_FAILED',
      exitCode: 4,
      httpStatus: res.status,
      retryable: res.status >= 500,
    });
  }
  const { token, ttlSec } = extractOciTokenField(res.bodyText);
  if (!token) {
    throw new DockerHubError('OCI token endpoint omitted token field.', {
      code: 'AUTH_FAILED',
      exitCode: 4,
    });
  }
  return { token, expiresAtMs: nowMs + ttlSec * 1000 };
}

function buildBasicHeader(account: AccountConfig): Record<string, string> {
  if (account.accountType === 'anonymous' || !account.username || !account.token) {
    return {};
  }
  const encoded = Buffer.from(`${account.username}:${account.token}`).toString('base64');
  return { authorization: `Basic ${encoded}` };
}

function resolveDigest(headers: Headers, ref: string): string {
  const fromHeader = headers.get('docker-content-digest');
  if (fromHeader) return fromHeader;
  return ref.startsWith('sha256:') ? ref : '';
}

function resolveMediaType(body: RawManifestBody, headers: Headers): string {
  return body.mediaType ?? headers.get('content-type') ?? 'application/octet-stream';
}

function selectPreferredPlatform(
  platforms: readonly OciPlatformEntry[]
): OciPlatformEntry | undefined {
  return platforms.find((p) => p.os === 'linux' && p.architecture === 'amd64') ?? platforms[0];
}

function resolveOciRuntime(deps: OciClientDeps) {
  const nowMs = deps.nowMs ?? Date.now;
  return {
    nowMs,
    sleepFn: deps.sleepFn ?? defaultSleep,
    rateLimiter: deps.rateLimiter ?? new RateLimitTracker(nowMs),
    circuitBreaker: deps.circuitBreaker ?? new CircuitBreaker({ nowMs }),
  };
}

function buildRegistryHttpError(status: number, refLabel: string): DockerHubError {
  if (status === 401 || status === 403) {
    return new DockerHubError(`OCI Registry auth rejected (${String(status)}) for ${refLabel}.`, {
      code: 'AUTH_FAILED',
      exitCode: 4,
      httpStatus: status,
    });
  }
  if (status === 429) {
    return new DockerHubError(`OCI Registry pull rate limit exceeded for ${refLabel}.`, {
      code: 'RATE_LIMITED',
      exitCode: 4,
      httpStatus: 429,
      retryable: true,
    });
  }
  return new DockerHubError(`OCI Registry returned HTTP ${String(status)} for ${refLabel}.`, {
    code: 'API_ERROR',
    exitCode: 1,
    httpStatus: status,
    retryable: status >= 500,
  });
}

interface OciRequestSpec {
  readonly ns: string;
  readonly repo: string;
  readonly url: string;
  readonly method: string;
  readonly accept?: string;
  readonly purpose?: 'oci' | 'oci-blob';
  readonly maxBodyBytes?: number;
}

function shouldTripOciBreaker(err: unknown): boolean {
  if (!(err instanceof DockerHubError)) return false;
  return err.code === 'NETWORK_ERROR' || (err.code === 'AUTH_FAILED' && err.retryable);
}

export class OciClient {
  readonly rateLimiter: RateLimitTracker;
  readonly circuitBreaker: CircuitBreaker;
  private readonly account: AccountConfig;
  private readonly deps: OciClientDeps;
  private readonly sleepFn: SleepFn;
  private readonly nowMs: () => number;
  private readonly tokenCache = new Map<string, CachedOciToken>();
  private readonly inflightTokens = new Map<string, Promise<string>>();

  constructor(account: AccountConfig, deps: OciClientDeps = {}) {
    const rt = resolveOciRuntime(deps);
    this.account = account;
    this.deps = deps;
    this.nowMs = rt.nowMs;
    this.sleepFn = rt.sleepFn;
    this.rateLimiter = rt.rateLimiter;
    this.circuitBreaker = rt.circuitBreaker;
  }

  async headManifest(ns: string, repo: string, ref: string): Promise<OciHeadResult> {
    const url = OciEndpoints.manifestUrl(ns, repo, ref, this.registryBase());
    const res = await this.ociRequestWithResilience({ ns, repo, url, method: 'HEAD' });
    if (res.status === 404) return { exists: false, status: 404 };
    this.assertRegistryOk(res, `${ns}/${repo}:${ref}`);
    return {
      exists: true,
      status: res.status,
      ...definedFields({
        digest: res.headers.get('docker-content-digest') ?? undefined,
        mediaType: res.headers.get('content-type') ?? undefined,
      }),
    };
  }

  async inspectManifest(
    ns: string,
    repo: string,
    ref: string,
    options: InspectManifestOptions = {}
  ): Promise<OciManifestInspection> {
    const url = OciEndpoints.manifestUrl(ns, repo, ref, this.registryBase());
    const res = await this.ociRequestWithResilience({ ns, repo, url, method: 'GET' });
    this.assertRegistryOk(res, `${ns}/${repo}:${ref}`);
    return this.buildInspection({ ns, repo, ref, res, options });
  }

  async getScopedToken(ns: string, repo: string): Promise<string> {
    const key = this.tokenCacheKey(ns, repo);
    const cached = this.tokenCache.get(key);
    if (cached && this.nowMs() + TOKEN_REFRESH_LEAD_MS < cached.expiresAtMs) {
      return cached.token;
    }
    const existing = this.inflightTokens.get(key);
    if (existing) return existing;
    const promise = this.fetchScopedToken(ns, repo, key).finally(() => {
      this.inflightTokens.delete(key);
    });
    this.inflightTokens.set(key, promise);
    return promise;
  }

  private tokenCacheKey(ns: string, repo: string): string {
    return `${this.account.id}|${ns}/${repo}|pull`;
  }

  private registryBase(): string {
    return this.deps.registryBaseUrl ?? OCI_REGISTRY_BASE_URL;
  }

  private async buildInspection(input: {
    readonly ns: string;
    readonly repo: string;
    readonly ref: string;
    readonly res: SafeFetchResult;
    readonly options: InspectManifestOptions;
  }): Promise<OciManifestInspection> {
    const body = parseOciJson<RawManifestBody>(input.res.bodyText, 'manifest');
    const digest = resolveDigest(input.res.headers, input.ref);
    const descriptors = body.manifests ?? [];
    const platforms = extractPlatforms(descriptors);
    const configDigest = await this.resolveConfigDigest(input, body, platforms);
    const config = await this.maybeFetchConfig(input, configDigest);
    const referrers = await this.maybeFetchReferrers(input, digest);
    return {
      repository: `${input.ns}/${input.repo}`,
      reference: input.ref,
      digest,
      mediaType: resolveMediaType(body, input.res.headers),
      isMultiArch: Array.isArray(body.manifests),
      totalSizeBytes: sumManifestBytes(body),
      platforms,
      attestations: [...extractIndexAttestations(descriptors), ...referrers],
      ...definedFields({ config }),
    };
  }

  private async resolveConfigDigest(
    input: { readonly ns: string; readonly repo: string; readonly options: InspectManifestOptions },
    body: RawManifestBody,
    platforms: readonly OciPlatformEntry[]
  ): Promise<string | undefined> {
    if (input.options.includeConfig === false) return undefined;
    if (body.config?.digest) return body.config.digest;
    const preferred = selectPreferredPlatform(platforms);
    if (!preferred) return undefined;
    return this.fetchChildConfigDigest(input.ns, input.repo, preferred.digest);
  }

  private async fetchChildConfigDigest(
    ns: string,
    repo: string,
    childDigest: string
  ): Promise<string | undefined> {
    try {
      const url = OciEndpoints.manifestUrl(ns, repo, childDigest, this.registryBase());
      const res = await this.ociRequestWithResilience({ ns, repo, url, method: 'GET' });
      if (res.status < 200 || res.status >= 300) return undefined;
      const childBody = parseOciJson<RawManifestBody>(res.bodyText, 'child-manifest');
      return childBody.config?.digest;
    } catch {
      return undefined;
    }
  }

  private async fetchConfigBlobSummary(
    ns: string,
    repo: string,
    configDigest: string
  ): Promise<OciConfigSummary | undefined> {
    const url = OciEndpoints.blobUrl(ns, repo, configDigest, this.registryBase());
    const res = await this.ociRequestWithResilience({
      ns,
      repo,
      url,
      method: 'GET',
      accept: 'application/json',
      purpose: 'oci-blob',
      maxBodyBytes: CONFIG_BLOB_MAX_BYTES,
    });
    if (res.status < 200 || res.status >= 300) return undefined;
    return summarizeConfigBlob(parseOciJson<RawConfigBlob>(res.bodyText, 'config-blob'));
  }

  private async maybeFetchConfig(
    input: { readonly ns: string; readonly repo: string; readonly options: InspectManifestOptions },
    configDigest?: string
  ): Promise<OciConfigSummary | undefined> {
    if (input.options.includeConfig === false || !configDigest) return undefined;
    try {
      return await this.fetchConfigBlobSummary(input.ns, input.repo, configDigest);
    } catch {
      return undefined;
    }
  }

  private parseReferrerList(bodyText: string): OciAttestationEntry[] {
    const parsed = parseOciJson<{ readonly manifests?: readonly RawManifestDescriptor[] }>(
      bodyText,
      'referrers'
    );
    return (parsed.manifests ?? [])
      .filter(hasDigest)
      .map((desc) => toAttestationEntry(desc, 'referrers'));
  }

  private async maybeFetchReferrers(
    input: { readonly ns: string; readonly repo: string; readonly options: InspectManifestOptions },
    digest: string
  ): Promise<OciAttestationEntry[]> {
    if (input.options.includeReferrers === false || !digest.startsWith('sha256:')) return [];
    const url = OciEndpoints.referrersUrl(input.ns, input.repo, digest, this.registryBase());
    const res = await this.ociRequestWithResilience({
      ns: input.ns,
      repo: input.repo,
      url,
      method: 'GET',
    });
    return res.status >= 200 && res.status < 300 ? this.parseReferrerList(res.bodyText) : [];
  }

  private async fetchScopedToken(ns: string, repo: string, cacheKey: string): Promise<string> {
    const url = OciEndpoints.tokenUrl(ns, repo, this.deps.authBaseUrl ?? OCI_AUTH_BASE_URL);
    const res = await safeFetch(
      url,
      { method: 'GET', headers: { accept: 'application/json', ...buildBasicHeader(this.account) } },
      this.buildGuard('oci')
    );
    const entry = parseOciTokenResponse(res, this.nowMs());
    this.tokenCache.set(cacheKey, entry);
    return entry.token;
  }

  private async ociFetchOnce(spec: OciRequestSpec): Promise<SafeFetchResult> {
    const token = await this.getScopedToken(spec.ns, spec.repo);
    const guard: SsrfGuardOptions = {
      ...this.buildGuard(spec.purpose ?? 'oci'),
      ...definedFields({ maxBodyBytes: spec.maxBodyBytes }),
    };
    const res = await safeFetch(
      spec.url,
      {
        method: spec.method,
        headers: {
          authorization: `Bearer ${token}`,
          accept: spec.accept ?? OCI_ACCEPT_HEADER,
        },
      },
      guard
    );
    this.rateLimiter.recordOciHeaders(res.headers);
    return res;
  }

  private async ociFetchWithAuthRetry(spec: OciRequestSpec): Promise<SafeFetchResult> {
    const first = await this.ociFetchOnce(spec);
    if (first.status !== 401) return first;
    this.tokenCache.delete(this.tokenCacheKey(spec.ns, spec.repo));
    return this.ociFetchOnce(spec);
  }

  private async ociFetchWithRateLimitRetry(spec: OciRequestSpec): Promise<SafeFetchResult> {
    let res = await this.ociFetchWithAuthRetry(spec);
    for (let attempt = 0; attempt < MAX_OCI_RATE_RETRIES && res.status === 429; attempt += 1) {
      const delayMs = computeRetryDelayMs(attempt, res.headers.get('retry-after'), this.nowMs());
      await this.sleepFn(delayMs);
      res = await this.ociFetchWithAuthRetry(spec);
    }
    return res;
  }

  private recordOciStatusOutcome(status: number): void {
    if (status >= 500) this.circuitBreaker.recordFailure();
    else this.circuitBreaker.recordSuccess();
  }

  private async ociRequestWithResilience(spec: OciRequestSpec): Promise<SafeFetchResult> {
    this.circuitBreaker.beforeRequest(this.account.id);
    try {
      const res = await this.ociFetchWithRateLimitRetry(spec);
      this.recordOciStatusOutcome(res.status);
      return res;
    } catch (err) {
      if (shouldTripOciBreaker(err)) {
        this.circuitBreaker.recordFailure();
      }
      throw err;
    }
  }

  private assertRegistryOk(res: SafeFetchResult, refLabel: string): void {
    if (res.status >= 200 && res.status < 300) return;
    throw buildRegistryHttpError(res.status, refLabel);
  }

  private buildGuard(purpose: 'oci' | 'oci-blob'): SsrfGuardOptions {
    return {
      purpose,
      ...definedFields({
        offline: this.deps.offline,
        timeoutMs: this.deps.timeoutMs,
        allowLocalOrigin: this.deps.allowLocalOrigin,
        dnsResolver: this.deps.dnsResolver,
        fetchFn: this.deps.fetchFn,
      }),
    };
  }
}

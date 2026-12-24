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
import { OCI_AUTH_BASE_URL, OCI_REGISTRY_BASE_URL, OciEndpoints } from './endpoints.js';
import { RateLimitTracker } from './rateLimiter.js';

const CONFIG_BLOB_MAX_BYTES = 256 * 1024;
const TOKEN_REFRESH_LEAD_MS = 30_000;
const DEFAULT_TOKEN_TTL_S = 300;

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
  readonly nowMs?: () => number;
  readonly rateLimiter?: RateLimitTracker;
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
  const parsed = JSON.parse(bodyText) as {
    readonly token?: unknown;
    readonly access_token?: unknown;
    readonly expires_in?: unknown;
  };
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

export class OciClient {
  readonly rateLimiter: RateLimitTracker;
  private readonly account: AccountConfig;
  private readonly deps: OciClientDeps;
  private readonly nowMs: () => number;
  private readonly tokenCache = new Map<string, CachedOciToken>();
  private readonly inflightTokens = new Map<string, Promise<string>>();

  constructor(account: AccountConfig, deps: OciClientDeps = {}) {
    this.account = account;
    this.deps = deps;
    this.nowMs = deps.nowMs ?? Date.now;
    this.rateLimiter = deps.rateLimiter ?? new RateLimitTracker(this.nowMs);
  }

  async headManifest(ns: string, repo: string, ref: string): Promise<OciHeadResult> {
    const token = await this.getScopedToken(ns, repo);
    const url = OciEndpoints.manifestUrl(ns, repo, ref, this.registryBase());
    const res = await this.ociFetch(url, 'HEAD', token, 'oci');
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
    const token = await this.getScopedToken(ns, repo);
    const url = OciEndpoints.manifestUrl(ns, repo, ref, this.registryBase());
    const res = await this.ociFetch(url, 'GET', token, 'oci');
    this.assertRegistryOk(res, `${ns}/${repo}:${ref}`);
    return this.buildInspection({ ns, repo, ref, token, res, options });
  }

  async getScopedToken(ns: string, repo: string): Promise<string> {
    const key = `${this.account.id}|${ns}/${repo}|pull`;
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

  private registryBase(): string {
    return this.deps.registryBaseUrl ?? OCI_REGISTRY_BASE_URL;
  }

  private async buildInspection(input: {
    readonly ns: string;
    readonly repo: string;
    readonly ref: string;
    readonly token: string;
    readonly res: SafeFetchResult;
    readonly options: InspectManifestOptions;
  }): Promise<OciManifestInspection> {
    const body = JSON.parse(input.res.bodyText) as RawManifestBody;
    const digest = resolveDigest(input.res.headers, input.ref);
    const descriptors = body.manifests ?? [];
    const config = await this.maybeFetchConfig(input, body.config?.digest);
    const referrers = await this.maybeFetchReferrers(input, digest);
    return {
      repository: `${input.ns}/${input.repo}`,
      reference: input.ref,
      digest,
      mediaType: resolveMediaType(body, input.res.headers),
      isMultiArch: Array.isArray(body.manifests),
      totalSizeBytes: sumManifestBytes(body),
      platforms: extractPlatforms(descriptors),
      attestations: [...extractIndexAttestations(descriptors), ...referrers],
      ...definedFields({ config }),
    };
  }

  private async maybeFetchConfig(
    input: {
      readonly ns: string;
      readonly repo: string;
      readonly token: string;
      readonly options: InspectManifestOptions;
    },
    configDigest?: string
  ): Promise<OciConfigSummary | undefined> {
    if (input.options.includeConfig === false || !configDigest) return undefined;
    const url = OciEndpoints.blobUrl(input.ns, input.repo, configDigest, this.registryBase());
    const res = await safeFetch(
      url,
      {
        method: 'GET',
        headers: { authorization: `Bearer ${input.token}`, accept: 'application/json' },
      },
      { ...this.buildGuard('oci-blob'), maxBodyBytes: CONFIG_BLOB_MAX_BYTES }
    );
    if (res.status < 200 || res.status >= 300) return undefined;
    return summarizeConfigBlob(JSON.parse(res.bodyText) as RawConfigBlob);
  }

  private parseReferrerList(bodyText: string): OciAttestationEntry[] {
    const parsed = JSON.parse(bodyText) as {
      readonly manifests?: readonly RawManifestDescriptor[];
    };
    return (parsed.manifests ?? [])
      .filter(hasDigest)
      .map((desc) => toAttestationEntry(desc, 'referrers'));
  }

  private async maybeFetchReferrers(
    input: {
      readonly ns: string;
      readonly repo: string;
      readonly token: string;
      readonly options: InspectManifestOptions;
    },
    digest: string
  ): Promise<OciAttestationEntry[]> {
    if (input.options.includeReferrers === false || !digest.startsWith('sha256:')) return [];
    const url = OciEndpoints.referrersUrl(input.ns, input.repo, digest, this.registryBase());
    const res = await this.ociFetch(url, 'GET', input.token, 'oci');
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

  private async ociFetch(
    url: string,
    method: string,
    token: string,
    purpose: 'oci' | 'oci-blob'
  ): Promise<SafeFetchResult> {
    const res = await safeFetch(
      url,
      { method, headers: { authorization: `Bearer ${token}`, accept: OCI_ACCEPT_HEADER } },
      this.buildGuard(purpose)
    );
    this.rateLimiter.recordOciHeaders(res.headers);
    return res;
  }

  private assertRegistryOk(res: SafeFetchResult, refLabel: string): void {
    if (res.status >= 200 && res.status < 300) return;
    if (res.status === 429) {
      throw new DockerHubError(`OCI Registry pull rate limit exceeded for ${refLabel}.`, {
        code: 'RATE_LIMITED',
        exitCode: 4,
        httpStatus: 429,
        retryable: true,
      });
    }
    throw new DockerHubError(`OCI Registry returned HTTP ${String(res.status)} for ${refLabel}.`, {
      code: 'API_ERROR',
      exitCode: 1,
      httpStatus: res.status,
    });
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

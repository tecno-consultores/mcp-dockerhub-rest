// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AccountConfig } from '../config/inventory.js';
import { DockerHubError, validationError } from '../security/errors.js';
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
import { assertNotRetiredEndpoint, HUB_API_BASE_URL } from './endpoints.js';
import { HubAuthManager } from './hubAuth.js';
import { computeRetryDelayMs, RateLimitTracker } from './rateLimiter.js';

const MAX_RATE_LIMIT_RETRIES = 2;
const DEFAULT_PAGE_LIMIT = 50;
const MAX_PAGE_LIMIT = 500;
const MAX_PAGE_SIZE = 100;

export type SleepFn = (ms: number) => Promise<void>;
export type QueryParamValue = string | number | boolean | undefined;
export type QueryParams = Record<string, QueryParamValue>;

export interface HubClientDeps {
  readonly baseUrl?: string;
  readonly allowLocalOrigin?: string;
  readonly offline?: boolean;
  readonly timeoutMs?: number;
  readonly dnsResolver?: DnsResolver;
  readonly fetchFn?: FetchFn;
  readonly sleepFn?: SleepFn;
  readonly nowMs?: () => number;
  readonly circuitBreaker?: CircuitBreaker;
  readonly rateLimiter?: RateLimitTracker;
}

export interface HubRequestOptions {
  readonly query?: QueryParams;
  readonly body?: unknown;
  readonly headers?: Record<string, string>;
  readonly authRequired?: boolean;
}

export interface PaginateOptions {
  readonly limit?: number;
  readonly pageSize?: number;
  readonly query?: QueryParams;
  readonly authRequired?: boolean;
}

export interface PaginatedResult<T> {
  readonly items: readonly T[];
  readonly totalCount: number;
  readonly truncated: boolean;
  readonly nextPage?: number;
}

interface HubPagePayload<T> {
  readonly count?: number;
  readonly next?: string | null;
  readonly results?: readonly T[];
  readonly logs?: readonly T[];
}

const defaultSleep: SleepFn = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function buildUrlWithQuery(baseUrl: string, endpointPath: string, query?: QueryParams): string {
  const url = new URL(`${baseUrl}${endpointPath}`);
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined) url.searchParams.set(k, String(v));
  }
  return url.toString();
}

function isPlanRestricted(status: number, endpointPath: string, account: AccountConfig): boolean {
  if (status === 402) return true;
  const orgPath = endpointPath.startsWith('/v2/orgs/') || endpointPath.startsWith('/v2/auditlogs/');
  return status === 403 && orgPath && account.accountType === 'personal';
}

function mapAuthOrPlanError(
  res: SafeFetchResult,
  endpointPath: string,
  account: AccountConfig
): DockerHubError | undefined {
  const safeBody = redactString(res.bodyText.slice(0, 240));
  if (res.status === 401) {
    return new DockerHubError(`Docker Hub rejected credentials (401): ${safeBody}`, {
      code: 'AUTH_FAILED',
      exitCode: 4,
      httpStatus: 401,
    });
  }
  if (isPlanRestricted(res.status, endpointPath, account)) {
    return new DockerHubError(
      `Endpoint "${endpointPath}" requires a Docker Team/Business organization plan.`,
      { code: 'PLAN_FEATURE_UNAVAILABLE', exitCode: 4, httpStatus: res.status }
    );
  }
  if (res.status === 403) {
    return new DockerHubError(`Insufficient PAT/OAT scope for "${endpointPath}": ${safeBody}`, {
      code: 'INSUFFICIENT_SCOPE',
      exitCode: 4,
      httpStatus: 403,
    });
  }
  return undefined;
}

function mapHttpError(
  res: SafeFetchResult,
  endpointPath: string,
  account: AccountConfig
): DockerHubError {
  const authErr = mapAuthOrPlanError(res, endpointPath, account);
  if (authErr) return authErr;
  const safeBody = redactString(res.bodyText.slice(0, 240));
  if (res.status === 429) {
    return new DockerHubError(`Docker Hub rate limit exceeded (429): ${safeBody}`, {
      code: 'RATE_LIMITED',
      exitCode: 4,
      httpStatus: 429,
      retryable: true,
    });
  }
  return new DockerHubError(`Docker Hub API HTTP ${String(res.status)}: ${safeBody}`, {
    code: 'API_ERROR',
    exitCode: 1,
    httpStatus: res.status,
    retryable: res.status >= 500,
  });
}

function parseJsonBody<T>(res: SafeFetchResult): T {
  if (res.status === 204 || res.bodyText.trim() === '') return undefined as T;
  try {
    return JSON.parse(res.bodyText) as T;
  } catch {
    throw new DockerHubError(
      `Docker Hub returned non-JSON response body: ${redactString(res.bodyText.slice(0, 120))}`,
      { code: 'API_ERROR', exitCode: 1, httpStatus: res.status }
    );
  }
}

function resolveLimit(rawLimit: number | undefined): number {
  const limit = rawLimit ?? DEFAULT_PAGE_LIMIT;
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_PAGE_LIMIT) {
    throw validationError(
      `Pagination limit must be an integer between 1 and ${String(MAX_PAGE_LIMIT)}.`
    );
  }
  return limit;
}

function resolvePageSize(limit: number, rawPageSize?: number): number {
  return Math.min(rawPageSize ?? Math.min(limit, MAX_PAGE_SIZE), MAX_PAGE_SIZE);
}

function buildPaginatedResult<T>(
  items: readonly T[],
  totalCount: number,
  hasMore: boolean,
  page: number
): PaginatedResult<T> {
  const truncated = hasMore || items.length < totalCount;
  return {
    items,
    totalCount,
    truncated,
    ...(truncated && hasMore ? { nextPage: page + 1 } : {}),
  };
}

function initCircuitAndLimiter(deps: HubClientDeps, nowMs: () => number) {
  return {
    circuitBreaker: deps.circuitBreaker ?? new CircuitBreaker({ nowMs }),
    rateLimiter: deps.rateLimiter ?? new RateLimitTracker(nowMs),
  };
}

function isCircuitTrippingError(err: unknown): boolean {
  if (!(err instanceof DockerHubError)) return false;
  return err.code === 'NETWORK_ERROR' || (err.httpStatus !== undefined && err.httpStatus >= 500);
}

export class HubClient {
  readonly account: AccountConfig;
  readonly circuitBreaker: CircuitBreaker;
  readonly rateLimiter: RateLimitTracker;
  private readonly auth: HubAuthManager;
  private readonly deps: HubClientDeps;
  private readonly sleepFn: SleepFn;
  private readonly nowMs: () => number;

  constructor(account: AccountConfig, deps: HubClientDeps = {}) {
    this.account = account;
    this.deps = deps;
    this.nowMs = deps.nowMs ?? Date.now;
    this.sleepFn = deps.sleepFn ?? defaultSleep;
    const resilient = initCircuitAndLimiter(deps, this.nowMs);
    this.circuitBreaker = resilient.circuitBreaker;
    this.rateLimiter = resilient.rateLimiter;
    this.auth = new HubAuthManager(account, deps);
  }

  getActiveTokenUuid(): string | undefined {
    return this.auth.getActiveTokenUuid();
  }

  async get<T>(endpointPath: string, options: HubRequestOptions = {}): Promise<T> {
    return this.request<T>('GET', endpointPath, options);
  }

  async head(endpointPath: string, options: HubRequestOptions = {}): Promise<SafeFetchResult> {
    return this.requestRaw('HEAD', endpointPath, options);
  }

  async post<T>(endpointPath: string, body: unknown, options: HubRequestOptions = {}): Promise<T> {
    return this.request<T>('POST', endpointPath, { ...options, body });
  }

  async patch<T>(endpointPath: string, body: unknown, options: HubRequestOptions = {}): Promise<T> {
    return this.request<T>('PATCH', endpointPath, { ...options, body });
  }

  async delete(endpointPath: string, options: HubRequestOptions = {}): Promise<SafeFetchResult> {
    return this.requestRaw('DELETE', endpointPath, options);
  }

  async request<T>(
    method: string,
    endpointPath: string,
    options: HubRequestOptions = {}
  ): Promise<T> {
    const res = await this.requestRaw(method, endpointPath, options);
    return parseJsonBody<T>(res);
  }

  async requestRaw(
    method: string,
    endpointPath: string,
    options: HubRequestOptions = {}
  ): Promise<SafeFetchResult> {
    assertNotRetiredEndpoint(endpointPath);
    this.circuitBreaker.beforeRequest(this.account.id);
    const res = await this.executeWithRetries(method, endpointPath, options);
    if (res.status >= 500) {
      this.circuitBreaker.recordFailure();
      throw mapHttpError(res, endpointPath, this.account);
    }
    this.circuitBreaker.recordSuccess();
    if (res.status >= 400) {
      throw mapHttpError(res, endpointPath, this.account);
    }
    return res;
  }

  async paginate<T>(
    endpointPath: string,
    options: PaginateOptions = {}
  ): Promise<PaginatedResult<T>> {
    const limit = resolveLimit(options.limit);
    const pageSize = resolvePageSize(limit, options.pageSize);
    const state = { items: [] as T[], totalCount: 0, page: 0, hasMore: false };
    while (state.items.length < limit) {
      state.page += 1;
      const payload = await this.fetchPage<T>(endpointPath, state.page, pageSize, options);
      if (!this.consumePage(state, payload, limit)) break;
    }
    return buildPaginatedResult(state.items, state.totalCount, state.hasMore, state.page);
  }

  private consumePage<T>(
    state: { items: T[]; totalCount: number; page: number; hasMore: boolean },
    payload: HubPagePayload<T>,
    limit: number
  ): boolean {
    const rows = payload.results ?? payload.logs ?? [];
    state.totalCount = payload.count ?? state.items.length + rows.length;
    state.items.push(...rows.slice(0, limit - state.items.length));
    state.hasMore = Boolean(payload.next) && rows.length > 0;
    return state.hasMore;
  }

  private async fetchPage<T>(
    endpointPath: string,
    page: number,
    pageSize: number,
    options: PaginateOptions
  ): Promise<HubPagePayload<T>> {
    return this.get<HubPagePayload<T>>(endpointPath, {
      query: { ...options.query, page, page_size: pageSize },
      ...definedFields({ authRequired: options.authRequired }),
    });
  }

  private async dispatchWithAuthRetry(
    method: string,
    endpointPath: string,
    options: HubRequestOptions
  ): Promise<SafeFetchResult> {
    const first = await this.dispatchOnce(method, endpointPath, options);
    if (first.status !== 401 || !this.auth.isAuthenticated()) {
      return first;
    }
    this.auth.invalidate();
    return this.dispatchOnce(method, endpointPath, options);
  }

  private async executeWithRetries(
    method: string,
    endpointPath: string,
    options: HubRequestOptions
  ): Promise<SafeFetchResult> {
    let res = await this.dispatchWithAuthRetry(method, endpointPath, options);
    for (let attempt = 0; attempt < MAX_RATE_LIMIT_RETRIES && res.status === 429; attempt += 1) {
      const delayMs = computeRetryDelayMs(attempt, res.headers.get('retry-after'), this.nowMs());
      await this.sleepFn(delayMs);
      res = await this.dispatchWithAuthRetry(method, endpointPath, options);
    }
    return res;
  }

  private async dispatchOnce(
    method: string,
    endpointPath: string,
    options: HubRequestOptions
  ): Promise<SafeFetchResult> {
    try {
      const headers = await this.buildHeaders(options);
      const url = buildUrlWithQuery(
        this.deps.baseUrl ?? HUB_API_BASE_URL,
        endpointPath,
        options.query
      );
      const init: RequestInit = {
        method,
        headers,
        ...definedFields({
          body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        }),
      };
      const res = await safeFetch(url, init, this.buildGuardOptions());
      this.rateLimiter.recordHubHeaders(res.headers);
      return res;
    } catch (err) {
      if (isCircuitTrippingError(err)) this.circuitBreaker.recordFailure();
      throw err;
    }
  }

  private async buildHeaders(options: HubRequestOptions): Promise<Record<string, string>> {
    const headers: Record<string, string> = { accept: 'application/json', ...options.headers };
    if (options.body !== undefined) headers['content-type'] = 'application/json';
    const token = await this.auth.getBearerToken();
    if (token) {
      headers['authorization'] = `Bearer ${token}`;
      return headers;
    }
    if (options.authRequired) {
      throw new DockerHubError('Authenticated Docker Hub account required for this operation.', {
        code: 'AUTH_FAILED',
        exitCode: 4,
      });
    }
    return headers;
  }

  private buildGuardOptions(): SsrfGuardOptions {
    return {
      purpose: 'hub',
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

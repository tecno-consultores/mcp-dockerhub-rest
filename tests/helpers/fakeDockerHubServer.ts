// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface FakeRepo {
  namespace: string;
  name: string;
  description: string;
  full_description: string;
  is_private: boolean;
  star_count: number;
  pull_count: number;
  last_updated: string;
  immutable_tags_settings: {
    enabled: boolean;
    rules: string[];
  };
}

export interface FakeTagImage {
  architecture: string;
  os: string;
  variant?: string;
  digest: string;
  size: number;
  status: string;
}

export interface FakeTag {
  name: string;
  digest: string;
  full_size: number;
  last_updated: string;
  tag_last_pulled: string | null;
  tag_status: string;
  images: FakeTagImage[];
}

export interface FakeWebhook {
  slug: string;
  name: string;
  webhooks: Array<{ name: string; hook_url: string }>;
  history: Array<{ id: number; status: string; created_at: string; http_status: number }>;
}

export interface FakeToken {
  uuid: string;
  client_id: string;
  creator_ip: string;
  token_label: string;
  scopes: string[];
  is_active: boolean;
  created_at: string;
  last_used: string | null;
  expires_at?: string | null;
}

export interface FakeOrgGroup {
  id: number;
  name: string;
  description: string;
  members: string[];
}

export interface FakeOrgMember {
  username: string;
  full_name: string;
  role: string;
  email?: string;
}

export interface FakeAuditEvent {
  id: string;
  action: string;
  actor: string;
  timestamp: string;
  name: string;
}

export interface FakeManifestRecord {
  digest: string;
  mediaType: string;
  body: Record<string, unknown>;
  configDigest?: string;
  configBody?: Record<string, unknown>;
  referrers?: Array<Record<string, unknown>>;
}

export interface FakeServerStats {
  authTokenCalls: number;
  ociTokenCalls: number;
  retiredEndpointHits: number;
  deletedTags: string[];
  deletedRepos: string[];
  requests: Array<{ method: string; url: string }>;
}

function asStr(val: unknown, fallback = ''): string {
  return typeof val === 'string' ? val : fallback;
}

function makeFakeJwt(expUnixSec: number, sub = 'fake-user', jti?: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({ sub, exp: expUnixSec, ...(jti ? { jti } : {}) })
  ).toString('base64url');
  return `${header}.${payload}.fakeSigSegment0123456789`;
}

export class FakeDockerHubServer {
  private server?: http.Server;
  private baseUrlValue = '';

  readonly repos = new Map<string, FakeRepo>();
  readonly tags = new Map<string, FakeTag[]>();
  readonly webhooks = new Map<string, FakeWebhook[]>();
  readonly accessTokens: FakeToken[] = [];
  readonly orgTokens = new Map<string, FakeToken[]>();
  readonly orgGroups = new Map<string, FakeOrgGroup[]>();
  readonly orgMembers = new Map<string, FakeOrgMember[]>();
  readonly repoGroupPerms = new Map<string, Array<{ group_id: number; permission: string }>>();
  readonly auditLogs = new Map<string, FakeAuditEvent[]>();
  readonly manifests = new Map<string, FakeManifestRecord>();

  jwtTtlSeconds = 3600;
  jwtTokenUuid?: string;
  ociTokenTtlSeconds = 300;
  inject401Count = 0;
  inject429Count = 0;
  inject429RetryAfter = '0';
  inject503Count = 0;
  forceAuthStatus = 200;
  forceOciAuthStatus = 200;
  forceOciManifestStatus = 200;
  enableReferrers = true;
  requireAuth = false;
  omitFullDescInList = false;
  blobRedirectBaseUrl?: string;
  responseDelayMs = 0;
  personalAccounts = new Set<string>(['personaluser']);
  failDeleteTags = new Set<string>();
  validSecret = 'fake_pat_valid_0001';

  readonly stats: FakeServerStats = {
    authTokenCalls: 0,
    ociTokenCalls: 0,
    retiredEndpointHits: 0,
    deletedTags: [],
    deletedRepos: [],
    requests: [],
  };

  constructor() {
    this.seedDefaults();
  }

  get baseUrl(): string {
    return this.baseUrlValue;
  }

  seedDefaults(): void {
    const slug = 'acme/webapp';
    const dLatest = `sha256:${'a'.repeat(64)}`;
    const dPrev = `sha256:${'b'.repeat(64)}`;
    const dDev = `sha256:${'c'.repeat(64)}`;
    const dConfig = `sha256:${'d'.repeat(64)}`;
    const dAmd64 = `sha256:${'1'.repeat(64)}`;
    const dArm64 = `sha256:${'2'.repeat(64)}`;
    const dAttest = `sha256:${'3'.repeat(64)}`;

    this.repos.set(slug, {
      namespace: 'acme',
      name: 'webapp',
      description: 'Acme production web application',
      full_description: '# Acme Webapp\nHardened container image.',
      is_private: true,
      star_count: 12,
      pull_count: 4500,
      last_updated: '2026-12-20T12:00:00Z',
      immutable_tags_settings: { enabled: true, rules: ['^v?\\d+\\.\\d+\\.\\d+$'] },
    });

    this.tags.set(slug, [
      {
        name: 'latest',
        digest: dLatest,
        full_size: 120_000_000,
        last_updated: '2026-12-22T12:00:00Z',
        tag_last_pulled: '2026-12-23T10:00:00Z',
        tag_status: 'active',
        images: [
          {
            architecture: 'amd64',
            os: 'linux',
            digest: dAmd64,
            size: 60_000_000,
            status: 'active',
          },
          {
            architecture: 'arm64',
            os: 'linux',
            digest: dArm64,
            size: 60_000_000,
            status: 'active',
          },
        ],
      },
      {
        name: '1.2.0',
        digest: dLatest,
        full_size: 120_000_000,
        last_updated: '2026-12-22T12:00:00Z',
        tag_last_pulled: '2026-12-23T09:00:00Z',
        tag_status: 'active',
        images: [
          {
            architecture: 'amd64',
            os: 'linux',
            digest: dAmd64,
            size: 60_000_000,
            status: 'active',
          },
          {
            architecture: 'arm64',
            os: 'linux',
            digest: dArm64,
            size: 60_000_000,
            status: 'active',
          },
        ],
      },
      {
        name: '1.1.0',
        digest: dPrev,
        full_size: 118_000_000,
        last_updated: '2026-11-10T12:00:00Z',
        tag_last_pulled: '2026-12-01T08:00:00Z',
        tag_status: 'active',
        images: [
          {
            architecture: 'amd64',
            os: 'linux',
            digest: dPrev,
            size: 118_000_000,
            status: 'active',
          },
        ],
      },
      {
        name: 'dev-2026-06-01',
        digest: dDev,
        full_size: 115_000_000,
        last_updated: '2026-06-01T12:00:00Z',
        tag_last_pulled: '2026-06-05T08:00:00Z',
        tag_status: 'active',
        images: [
          { architecture: 'amd64', os: 'linux', digest: dDev, size: 115_000_000, status: 'active' },
        ],
      },
    ]);

    const multiArchManifest: FakeManifestRecord = {
      digest: dLatest,
      mediaType: 'application/vnd.oci.image.index.v1+json',
      body: {
        schemaVersion: 2,
        mediaType: 'application/vnd.oci.image.index.v1+json',
        manifests: [
          {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            digest: dAmd64,
            size: 1500,
            platform: { os: 'linux', architecture: 'amd64' },
          },
          {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            digest: dArm64,
            size: 1520,
            platform: { os: 'linux', architecture: 'arm64', variant: 'v8' },
          },
          {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            digest: dAttest,
            size: 512,
            platform: { os: 'unknown', architecture: 'unknown' },
            annotations: { 'vnd.docker.reference.type': 'attestation-manifest' },
          },
        ],
      },
      referrers: [
        {
          mediaType: 'application/vnd.oci.image.manifest.v1+json',
          digest: `sha256:${'e'.repeat(64)}`,
          artifactType: 'application/vnd.cyclonedx+json',
        },
      ],
    };

    const singleManifest: FakeManifestRecord = {
      digest: dPrev,
      mediaType: 'application/vnd.oci.image.manifest.v1+json',
      body: {
        schemaVersion: 2,
        mediaType: 'application/vnd.oci.image.manifest.v1+json',
        config: { digest: dConfig, size: 1200 },
        layers: [{ size: 50_000_000 }, { size: 68_000_000 }],
      },
      configDigest: dConfig,
      configBody: {
        architecture: 'amd64',
        os: 'linux',
        created: '2026-11-10T11:55:00Z',
        config: {
          Labels: {
            'org.opencontainers.image.source': 'https://github.com/acme/webapp',
            'org.opencontainers.image.revision': 'abc1234',
            'org.opencontainers.image.version': '1.1.0',
          },
          Entrypoint: ['/usr/bin/node'],
          Cmd: ['dist/server.js'],
          Env: ['NODE_ENV=production', 'SECRET_KEY=dummy-must-not-leak'],
        },
      },
      referrers: [],
    };

    this.manifests.set(`${slug}:latest`, multiArchManifest);
    this.manifests.set(`${slug}:1.2.0`, multiArchManifest);
    this.manifests.set(`${slug}@${dLatest}`, multiArchManifest);
    this.manifests.set(`${slug}@${dAmd64}`, { ...singleManifest, digest: dAmd64 });
    this.manifests.set(`${slug}:1.1.0`, singleManifest);
    this.manifests.set(`${slug}@${dPrev}`, singleManifest);
    this.manifests.set(`${slug}:dev-2026-06-01`, {
      ...singleManifest,
      digest: dDev,
      referrers: [],
    });
    this.manifests.set(`${slug}@${dDev}`, {
      ...singleManifest,
      digest: dDev,
      referrers: [],
    });

    this.webhooks.set(slug, [
      {
        slug: 'ci-notify',
        name: 'CI Notify',
        webhooks: [{ name: 'ci-notify', hook_url: 'https://hooks.example.org/dockerhub' }],
        history: [
          { id: 1, status: 'success', created_at: '2026-12-22T12:01:00Z', http_status: 200 },
        ],
      },
    ]);

    this.accessTokens.push(
      {
        uuid: '11111111-1111-4111-8111-111111111111',
        client_id: 'HUB',
        creator_ip: '203.0.113.10',
        token_label: 'active-session-pat',
        scopes: ['repo:read', 'repo:write'],
        is_active: true,
        created_at: '2026-10-01T00:00:00Z',
        last_used: '2026-12-24T00:00:00Z',
        expires_at: '2027-06-01T00:00:00Z',
      },
      {
        uuid: '22222222-2222-4222-8222-222222222222',
        client_id: 'HUB',
        creator_ip: '203.0.113.11',
        token_label: 'stale-admin-pat',
        scopes: ['repo:admin', 'repo:delete'],
        is_active: true,
        created_at: '2025-01-01T00:00:00Z',
        last_used: '2026-01-01T00:00:00Z',
        expires_at: null,
      }
    );

    this.orgGroups.set('acme', [
      { id: 10, name: 'sre', description: 'SRE team', members: ['alice', 'bob'] },
    ]);
    this.orgMembers.set('acme', [
      { username: 'alice', full_name: 'Alice Admin', role: 'Owner' },
      { username: 'bob', full_name: 'Bob SRE', role: 'Member' },
    ]);
    this.auditLogs.set('acme', [
      {
        id: 'evt-1',
        action: 'repo.tag.pushed',
        actor: 'alice',
        timestamp: '2026-12-22T12:00:00Z',
        name: 'acme/webapp:1.2.0',
      },
    ]);
  }

  async start(): Promise<string> {
    this.server = http.createServer((req, res) => {
      void this.handleRequest(req, res).catch(() => {
        if (!res.destroyed) res.destroy();
      });
    });
    await new Promise<void>((resolve) => {
      this.server?.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = this.server.address() as AddressInfo;
    this.baseUrlValue = `http://127.0.0.1:${String(addr.port)}`;
    return this.baseUrlValue;
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolve) => {
      this.server?.close(() => resolve());
    });
    delete this.server;
  }

  private async readBody(req: http.IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  private sendJson(
    res: http.ServerResponse,
    status: number,
    payload: unknown,
    extraHeaders: Record<string, string> = {}
  ): void {
    const body = payload === undefined ? '' : JSON.stringify(payload);
    res.writeHead(status, {
      'content-type': 'application/json',
      'x-ratelimit-limit': '180',
      'x-ratelimit-remaining': '175',
      'x-ratelimit-reset': String(Math.floor(Date.now() / 1000) + 300),
      ...extraHeaders,
    });
    res.end(body);
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '/';
    const parsedUrl = new URL(rawUrl, this.baseUrlValue);
    const pathname = parsedUrl.pathname;
    this.stats.requests.push({ method, url: rawUrl });

    if (this.responseDelayMs > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, this.responseDelayMs));
      if (req.destroyed || res.destroyed) return;
    }

    if (
      pathname.includes('/delete-images') ||
      pathname.includes('/images-summary') ||
      /\/v2\/namespaces\/[^/]+\/repositories\/[^/]+\/images(?:\/|$)/.test(pathname)
    ) {
      this.stats.retiredEndpointHits += 1;
      this.sendJson(res, 404, { detail: 'Retired endpoint' });
      return;
    }

    if (pathname === '/v2/auth/token' && method === 'POST') {
      await this.handleHubAuth(req, res);
      return;
    }
    if (pathname === '/token' && method === 'GET') {
      this.handleOciAuth(res);
      return;
    }
    if (this.isOciRoute(pathname)) {
      this.handleOciRoute(method, pathname, res);
      return;
    }

    if (this.requireAuth && pathname !== '/v2/search/repositories/') {
      const authHeader = req.headers.authorization ?? '';
      if (!authHeader.startsWith('Bearer ') || authHeader.slice(7).trim().length === 0) {
        this.sendJson(res, 401, { detail: 'Authentication credentials were not provided.' });
        return;
      }
    }

    if (this.injectFaults(res)) return;

    const rawBody = method === 'POST' || method === 'PATCH' ? await this.readBody(req) : '';
    const jsonBody = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};

    if (this.handleSearchAndTokens(method, pathname, parsedUrl, jsonBody, res)) return;
    if (this.handleOrgsAndAudit(method, pathname, jsonBody, res)) return;
    if (this.handleReposAndTags(method, pathname, parsedUrl, jsonBody, res)) return;
    if (this.handleWebhooks(method, pathname, jsonBody, res)) return;

    this.sendJson(res, 404, { detail: `Unhandled path: ${method} ${pathname}` });
  }

  private injectFaults(res: http.ServerResponse): boolean {
    if (this.inject401Count > 0) {
      this.inject401Count -= 1;
      this.sendJson(res, 401, { detail: 'JWT expired' });
      return true;
    }
    if (this.inject429Count > 0) {
      this.inject429Count -= 1;
      this.sendJson(
        res,
        429,
        { detail: 'Too many requests' },
        { 'retry-after': this.inject429RetryAfter }
      );
      return true;
    }
    if (this.inject503Count > 0) {
      this.inject503Count -= 1;
      this.sendJson(res, 503, { detail: 'Service unavailable' });
      return true;
    }
    return false;
  }

  private async handleHubAuth(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    this.stats.authTokenCalls += 1;
    const raw = await this.readBody(req);
    const body = raw ? (JSON.parse(raw) as { identifier?: string; secret?: string }) : {};
    if (this.forceAuthStatus !== 200 || body.secret === 'bad-secret') {
      this.sendJson(res, this.forceAuthStatus === 200 ? 401 : this.forceAuthStatus, {
        detail: 'Invalid credentials',
      });
      return;
    }
    const exp = Math.floor(Date.now() / 1000) + this.jwtTtlSeconds;
    this.sendJson(res, 200, {
      access_token: makeFakeJwt(exp, body.identifier ?? 'acme', this.jwtTokenUuid),
    });
  }

  private handleOciAuth(res: http.ServerResponse): void {
    this.stats.ociTokenCalls += 1;
    if (this.forceOciAuthStatus !== 200) {
      this.sendJson(res, this.forceOciAuthStatus, { errors: [{ code: 'UNAUTHORIZED' }] });
      return;
    }
    this.sendJson(res, 200, {
      token: 'fake-oci-bearer-token',
      expires_in: this.ociTokenTtlSeconds,
    });
  }

  private isOciRoute(pathname: string): boolean {
    return /^\/v2\/[^/]+\/[^/]+\/(manifests|blobs|referrers)\//.test(pathname);
  }

  private handleOciRoute(method: string, pathname: string, res: http.ServerResponse): void {
    const ociHeaders = {
      'ratelimit-limit': '200;w=21600',
      'ratelimit-remaining': '195;w=21600',
    };
    const manifestMatch = /^\/v2\/([^/]+)\/([^/]+)\/manifests\/(.+)$/.exec(pathname);
    if (manifestMatch) {
      if (this.forceOciManifestStatus !== 200) {
        this.sendJson(
          res,
          this.forceOciManifestStatus,
          { errors: [{ code: 'TOOMANYREQUESTS' }] },
          ociHeaders
        );
        return;
      }
      const [, ns = '', repo = '', rawRef = ''] = manifestMatch;
      const ref = decodeURIComponent(rawRef);
      const key = ref.startsWith('sha256:') ? `${ns}/${repo}@${ref}` : `${ns}/${repo}:${ref}`;
      const record = this.manifests.get(key);
      if (!record) {
        this.sendJson(res, 404, { errors: [{ code: 'MANIFEST_UNKNOWN' }] }, ociHeaders);
        return;
      }
      res.writeHead(200, {
        'content-type': record.mediaType,
        'docker-content-digest': record.digest,
        ...ociHeaders,
      });
      res.end(method === 'HEAD' ? '' : JSON.stringify(record.body));
      return;
    }

    const blobMatch = /^\/v2\/([^/]+)\/([^/]+)\/blobs\/(.+)$/.exec(pathname);
    if (blobMatch) {
      const digest = decodeURIComponent(blobMatch[3] ?? '');
      if (this.blobRedirectBaseUrl) {
        res.writeHead(307, {
          location: `${this.blobRedirectBaseUrl}/cdn-blobs/${encodeURIComponent(digest)}`,
          ...ociHeaders,
        });
        res.end();
        return;
      }
      const rec = [...this.manifests.values()].find((m) => m.configDigest === digest);
      if (!rec?.configBody) {
        this.sendJson(res, 404, { errors: [{ code: 'BLOB_UNKNOWN' }] }, ociHeaders);
        return;
      }
      this.sendJson(res, 200, rec.configBody, ociHeaders);
      return;
    }

    const refMatch = /^\/v2\/([^/]+)\/([^/]+)\/referrers\/(.+)$/.exec(pathname);
    if (refMatch) {
      if (!this.enableReferrers) {
        this.sendJson(res, 404, { errors: [{ code: 'UNSUPPORTED' }] }, ociHeaders);
        return;
      }
      const [, ns = '', repo = '', rawDigest = ''] = refMatch;
      const digest = decodeURIComponent(rawDigest);
      const rec = this.manifests.get(`${ns}/${repo}@${digest}`);
      this.sendJson(
        res,
        200,
        {
          schemaVersion: 2,
          mediaType: 'application/vnd.oci.image.index.v1+json',
          manifests: rec?.referrers ?? [],
        },
        ociHeaders
      );
    }
  }

  private paginateList<T>(items: readonly T[], parsedUrl: URL): Record<string, unknown> {
    const page = Number.parseInt(parsedUrl.searchParams.get('page') ?? '1', 10);
    const pageSize = Number.parseInt(parsedUrl.searchParams.get('page_size') ?? '25', 10);
    const start = (page - 1) * pageSize;
    const slice = items.slice(start, start + pageSize);
    const next =
      start + pageSize < items.length
        ? `${this.baseUrlValue}${parsedUrl.pathname}?page=${String(page + 1)}`
        : null;
    return { count: items.length, next, previous: null, results: slice };
  }

  private handleSearchAndTokens(
    method: string,
    pathname: string,
    parsedUrl: URL,
    body: Record<string, unknown>,
    res: http.ServerResponse
  ): boolean {
    if (pathname === '/v2/search/repositories/' && method === 'GET') {
      const query = (parsedUrl.searchParams.get('query') ?? '').toLowerCase();
      const matches = [...this.repos.values()]
        .filter(
          (r) => !query || r.name.includes(query) || r.description.toLowerCase().includes(query)
        )
        .map((r) => ({
          repo_name: `${r.namespace}/${r.name}`,
          short_description: r.description,
          star_count: r.star_count,
          pull_count: r.pull_count,
          is_official: false,
          is_automated: false,
        }));
      this.sendJson(res, 200, this.paginateList(matches, parsedUrl));
      return true;
    }

    if (pathname === '/v2/access-tokens' && method === 'GET') {
      this.sendJson(res, 200, this.paginateList(this.accessTokens, parsedUrl));
      return true;
    }
    if (pathname === '/v2/access-tokens' && method === 'POST') {
      const created: FakeToken = {
        uuid: '33333333-3333-4333-8333-333333333333',
        client_id: 'HUB',
        creator_ip: '203.0.113.20',
        token_label: asStr(body['token_label'], 'new-token'),
        scopes: Array.isArray(body['scopes']) ? (body['scopes'] as string[]) : ['repo:read'],
        is_active: true,
        created_at: new Date().toISOString(),
        last_used: null,
        expires_at: typeof body['expires_at'] === 'string' ? body['expires_at'] : null,
      };
      this.accessTokens.push(created);
      this.sendJson(res, 201, {
        ...created,
        token: 'dckr_' + 'pat_' + 'fake_created_token_123456',
      });
      return true;
    }
    const tokenMatch = /^\/v2\/access-tokens\/([^/]+)$/.exec(pathname);
    if (tokenMatch && method === 'DELETE') {
      const uuid = tokenMatch[1] ?? '';
      const idx = this.accessTokens.findIndex((t) => t.uuid === uuid);
      if (idx >= 0) this.accessTokens.splice(idx, 1);
      this.sendJson(res, 204, undefined);
      return true;
    }
    return false;
  }

  private handleOrgsAndAudit(
    method: string,
    pathname: string,
    body: Record<string, unknown>,
    res: http.ServerResponse
  ): boolean {
    const orgGroupsMatch = /^\/v2\/orgs\/([^/]+)\/groups$/.exec(pathname);
    if (orgGroupsMatch && method === 'GET') {
      const org = orgGroupsMatch[1] ?? '';
      if (this.personalAccounts.has(org)) {
        this.sendJson(res, 403, { detail: 'Organization plan required' });
        return true;
      }
      this.sendJson(res, 200, { results: this.orgGroups.get(org) ?? [] });
      return true;
    }

    const orgMembersMatch = /^\/v2\/orgs\/([^/]+)\/members$/.exec(pathname);
    if (orgMembersMatch && method === 'GET') {
      const org = orgMembersMatch[1] ?? '';
      if (this.personalAccounts.has(org)) {
        this.sendJson(res, 403, { detail: 'Organization plan required' });
        return true;
      }
      this.sendJson(res, 200, { results: this.orgMembers.get(org) ?? [] });
      return true;
    }

    const orgTokensMatch = /^\/v2\/orgs\/([^/]+)\/access-tokens$/.exec(pathname);
    if (orgTokensMatch) {
      const org = orgTokensMatch[1] ?? '';
      if (this.personalAccounts.has(org)) {
        this.sendJson(res, 403, { detail: 'Organization plan required' });
        return true;
      }
      if (method === 'GET') {
        this.sendJson(res, 200, { results: this.orgTokens.get(org) ?? [] });
        return true;
      }
      if (method === 'POST') {
        const created: FakeToken = {
          uuid: '44444444-4444-4444-8444-444444444444',
          client_id: 'ORG',
          creator_ip: '93.184.216.34',
          token_label: asStr(body['label'] ?? body['token_label'], 'new-oat'),
          scopes: Array.isArray(body['scopes']) ? (body['scopes'] as string[]) : ['repo:read'],
          is_active: true,
          created_at: new Date().toISOString(),
          last_used: null,
          expires_at: typeof body['expires_at'] === 'string' ? body['expires_at'] : null,
        };
        const list = this.orgTokens.get(org) ?? [];
        this.orgTokens.set(org, [...list, created]);
        this.sendJson(res, 201, {
          ...created,
          token: 'dckr_' + 'oat_' + 'fake_created_oat_123456',
        });
        return true;
      }
    }

    const orgTokenByIdMatch = /^\/v2\/orgs\/([^/]+)\/access-tokens\/([^/]+)$/.exec(pathname);
    if (orgTokenByIdMatch && method === 'DELETE') {
      const org = orgTokenByIdMatch[1] ?? '';
      const uuid = orgTokenByIdMatch[2] ?? '';
      const list = this.orgTokens.get(org) ?? [];
      this.orgTokens.set(
        org,
        list.filter((t) => t.uuid !== uuid)
      );
      this.sendJson(res, 204, undefined);
      return true;
    }

    const auditMatch = /^\/v2\/auditlogs\/([^/]+)$/.exec(pathname);
    if (auditMatch && method === 'GET') {
      const account = auditMatch[1] ?? '';
      if (this.personalAccounts.has(account)) {
        this.sendJson(res, 403, { detail: 'Audit logs require Team/Business plan' });
        return true;
      }
      this.sendJson(res, 200, { logs: this.auditLogs.get(account) ?? [] });
      return true;
    }

    const repoGroupsMatch =
      /^\/v2\/repositories\/([^/]+)\/([^/]+)\/groups\/(\d+)$/.exec(pathname) ??
      /^\/v2\/repositories\/([^/]+)\/([^/]+)\/groups$/.exec(pathname);
    if (repoGroupsMatch) {
      const slug = `${repoGroupsMatch[1] ?? ''}/${repoGroupsMatch[2] ?? ''}`;
      const list = this.repoGroupPerms.get(slug) ?? [];
      if (method === 'POST' || method === 'PATCH') {
        const groupId = Number(repoGroupsMatch[3] ?? body['group_id'] ?? 10);
        const permission = asStr(body['permission'], 'read');
        const next = [
          ...list.filter((g) => g.group_id !== groupId),
          { group_id: groupId, permission },
        ];
        this.repoGroupPerms.set(slug, next);
        this.sendJson(res, 200, { group_id: groupId, permission });
        return true;
      }
      if (method === 'DELETE') {
        const groupId = Number(repoGroupsMatch[3] ?? 0);
        this.repoGroupPerms.set(
          slug,
          list.filter((g) => g.group_id !== groupId)
        );
        this.sendJson(res, 204, undefined);
        return true;
      }
    }
    return false;
  }

  private handleReposAndTags(
    method: string,
    pathname: string,
    parsedUrl: URL,
    body: Record<string, unknown>,
    res: http.ServerResponse
  ): boolean {
    const listReposMatch = /^\/v2\/namespaces\/([^/]+)\/repositories$/.exec(pathname);
    if (listReposMatch) {
      const ns = listReposMatch[1] ?? '';
      if (method === 'GET') {
        const list = [...this.repos.values()]
          .filter((r) => r.namespace === ns)
          .map((r) => {
            if (!this.omitFullDescInList) return r;
            return {
              namespace: r.namespace,
              name: r.name,
              description: r.description,
              is_private: r.is_private,
              star_count: r.star_count,
              pull_count: r.pull_count,
              last_updated: r.last_updated,
            };
          });
        this.sendJson(res, 200, this.paginateList(list, parsedUrl));
        return true;
      }
      if (method === 'POST') {
        const name = asStr(body['name']);
        const created: FakeRepo = {
          namespace: ns,
          name,
          description: asStr(body['description']),
          full_description: asStr(body['full_description']),
          is_private: body['is_private'] !== false,
          star_count: 0,
          pull_count: 0,
          last_updated: new Date().toISOString(),
          immutable_tags_settings: { enabled: false, rules: [] },
        };
        this.repos.set(`${ns}/${name}`, created);
        this.tags.set(`${ns}/${name}`, []);
        this.sendJson(res, 201, created);
        return true;
      }
    }

    const repoMatch = /^\/v2\/namespaces\/([^/]+)\/repositories\/([^/]+)$/.exec(pathname);
    if (repoMatch) {
      const slug = `${repoMatch[1] ?? ''}/${repoMatch[2] ?? ''}`;
      const existing = this.repos.get(slug);
      if (!existing) {
        this.sendJson(res, 404, { detail: 'Repository not found' });
        return true;
      }
      if (method === 'GET') {
        this.sendJson(res, 200, existing);
        return true;
      }
      if (method === 'PATCH') {
        if (typeof body['description'] === 'string') existing.description = body['description'];
        if (typeof body['full_description'] === 'string')
          existing.full_description = body['full_description'];
        if (typeof body['is_private'] === 'boolean') existing.is_private = body['is_private'];
        this.sendJson(res, 200, existing);
        return true;
      }
      if (method === 'DELETE') {
        this.repos.delete(slug);
        this.tags.delete(slug);
        this.stats.deletedRepos.push(slug);
        this.sendJson(res, 204, undefined);
        return true;
      }
    }

    const privacyMatch = /^\/v2\/namespaces\/([^/]+)\/repositories\/([^/]+)\/privacy$/.exec(
      pathname
    );
    if (privacyMatch && method === 'POST') {
      const slug = `${privacyMatch[1] ?? ''}/${privacyMatch[2] ?? ''}`;
      const existing = this.repos.get(slug);
      if (!existing) {
        this.sendJson(res, 404, { detail: 'Repository not found' });
        return true;
      }
      existing.is_private = body['is_private'] === true;
      this.sendJson(res, 200, existing);
      return true;
    }

    const immMatch =
      /^\/v2\/namespaces\/([^/]+)\/repositories\/([^/]+)\/immutabletags(\/verify)?$/.exec(pathname);
    if (immMatch) {
      const slug = `${immMatch[1] ?? ''}/${immMatch[2] ?? ''}`;
      const existing = this.repos.get(slug);
      if (!existing) {
        this.sendJson(res, 404, { detail: 'Repository not found' });
        return true;
      }
      if (immMatch[3] === '/verify' && method === 'POST') {
        const rules = Array.isArray(body['rules'])
          ? (body['rules'] as string[])
          : existing.immutable_tags_settings.rules;
        const matched = (this.tags.get(slug) ?? [])
          // eslint-disable-next-line security/detect-non-literal-regexp -- test fixture matching user-provided rule
          .filter((t) => rules.some((r) => new RegExp(r).test(t.name)))
          .map((t) => t.name);
        this.sendJson(res, 200, { matched_tags: matched, rules });
        return true;
      }
      if (method === 'PATCH') {
        existing.immutable_tags_settings = {
          enabled: body['enabled'] === true,
          rules: Array.isArray(body['rules']) ? (body['rules'] as string[]) : [],
        };
        this.sendJson(res, 200, existing.immutable_tags_settings);
        return true;
      }
    }

    const tagsListMatch = /^\/v2\/namespaces\/([^/]+)\/repositories\/([^/]+)\/tags$/.exec(pathname);
    if (tagsListMatch && (method === 'GET' || method === 'HEAD')) {
      const slug = `${tagsListMatch[1] ?? ''}/${tagsListMatch[2] ?? ''}`;
      const list = this.tags.get(slug) ?? [];
      this.sendJson(res, 200, method === 'HEAD' ? undefined : this.paginateList(list, parsedUrl));
      return true;
    }

    const tagMatch = /^\/v2\/namespaces\/([^/]+)\/repositories\/([^/]+)\/tags\/([^/]+)$/.exec(
      pathname
    );
    if (tagMatch) {
      const slug = `${tagMatch[1] ?? ''}/${tagMatch[2] ?? ''}`;
      const tagName = decodeURIComponent(tagMatch[3] ?? '');
      const list = this.tags.get(slug) ?? [];
      const found = list.find((t) => t.name === tagName);
      if (!found) {
        this.sendJson(res, 404, { detail: 'Tag not found' });
        return true;
      }
      if (method === 'GET' || method === 'HEAD') {
        this.sendJson(res, 200, method === 'HEAD' ? undefined : found);
        return true;
      }
      if (method === 'DELETE') {
        if (this.failDeleteTags.has(`${slug}:${tagName}`)) {
          this.sendJson(res, 403, { detail: 'Tag deletion rejected by policy' });
          return true;
        }
        this.tags.set(
          slug,
          list.filter((t) => t.name !== tagName)
        );
        this.stats.deletedTags.push(`${slug}:${tagName}`);
        this.sendJson(res, 204, undefined);
        return true;
      }
    }
    return false;
  }

  private handleWebhooks(
    method: string,
    pathname: string,
    body: Record<string, unknown>,
    res: http.ServerResponse
  ): boolean {
    const listMatch = /^\/v2\/repositories\/([^/]+)\/([^/]+)\/webhooks$/.exec(pathname);
    if (listMatch) {
      const slug = `${listMatch[1] ?? ''}/${listMatch[2] ?? ''}`;
      const list = this.webhooks.get(slug) ?? [];
      if (method === 'GET') {
        this.sendJson(res, 200, { results: list });
        return true;
      }
      if (method === 'POST') {
        const name = asStr(body['name'], 'hook');
        const hookSlug = name.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
        const created: FakeWebhook = {
          slug: hookSlug,
          name,
          webhooks: Array.isArray(body['webhooks'])
            ? (body['webhooks'] as Array<{ name: string; hook_url: string }>)
            : [{ name, hook_url: asStr(body['hook_url']) }],
          history: [],
        };
        this.webhooks.set(slug, [...list, created]);
        this.sendJson(res, 201, created);
        return true;
      }
    }

    const histMatch = /^\/v2\/repositories\/([^/]+)\/([^/]+)\/webhooks\/([^/]+)\/history$/.exec(
      pathname
    );
    if (histMatch && method === 'GET') {
      const slug = `${histMatch[1] ?? ''}/${histMatch[2] ?? ''}`;
      const hookSlug = histMatch[3] ?? '';
      const found = (this.webhooks.get(slug) ?? []).find((w) => w.slug === hookSlug);
      this.sendJson(res, 200, { results: found?.history ?? [] });
      return true;
    }

    const delMatch = /^\/v2\/repositories\/([^/]+)\/([^/]+)\/webhooks\/([^/]+)$/.exec(pathname);
    if (delMatch && method === 'DELETE') {
      const slug = `${delMatch[1] ?? ''}/${delMatch[2] ?? ''}`;
      const hookSlug = delMatch[3] ?? '';
      const list = this.webhooks.get(slug) ?? [];
      this.webhooks.set(
        slug,
        list.filter((w) => w.slug !== hookSlug)
      );
      this.sendJson(res, 204, undefined);
      return true;
    }
    return false;
  }
}

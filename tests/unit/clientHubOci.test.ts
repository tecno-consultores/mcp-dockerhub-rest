// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
// eslint-disable-next-line sonarjs/deprecation -- testing SemVer-compat deprecated synchronous wrapper
import { runCli } from '../../src/cli.js';
import { CircuitBreaker } from '../../src/client/circuitBreaker.js';
import {
  assertNotRetiredEndpoint,
  HubEndpoints,
  OciEndpoints,
} from '../../src/client/endpoints.js';
import { HubAuthManager } from '../../src/client/hubAuth.js';
import { HubClient } from '../../src/client/hubClient.js';
import { OciClient } from '../../src/client/ociClient.js';
import {
  computeRetryDelayMs,
  parseRetryAfterMs,
  RateLimitTracker,
} from '../../src/client/rateLimiter.js';
import type { AccountConfig } from '../../src/config/inventory.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Wave 1 Hub/OCI Dual Client, Resilience, Retired Block & CLI Guard (REQ-007..REQ-011, REQ-022)', () => {
  const fakeServer = new FakeDockerHubServer();
  let baseUrl = '';

  const authedAccount: AccountConfig = {
    id: 'acme',
    username: 'acme',
    token: 'fake_pat_valid_0001',
    tokenEnvName: 'DOCKERHUB_TOKEN',
    accountType: 'organization',
    defaultNamespace: 'acme',
    allowWrites: true,
    protectedRepos: [],
  };

  const personalAccount: AccountConfig = {
    id: 'personal',
    username: 'personaluser',
    token: 'fake_pat_valid_0001',
    tokenEnvName: 'DOCKERHUB_TOKEN',
    accountType: 'personal',
    defaultNamespace: 'personaluser',
    allowWrites: false,
    protectedRepos: [],
  };

  const anonAccount: AccountConfig = {
    id: 'anon',
    accountType: 'anonymous',
    allowWrites: false,
    protectedRepos: [],
  };

  beforeAll(async () => {
    baseUrl = await fakeServer.start();
  });

  afterAll(async () => {
    await fakeServer.stop();
  });

  beforeEach(() => {
    fakeServer.inject401Count = 0;
    fakeServer.inject429Count = 0;
    fakeServer.inject503Count = 0;
    fakeServer.forceAuthStatus = 200;
    fakeServer.forceOciAuthStatus = 200;
    fakeServer.forceOciManifestStatus = 200;
    fakeServer.enableReferrers = true;
    fakeServer.jwtTtlSeconds = 3600;
    fakeServer.stats.authTokenCalls = 0;
    fakeServer.stats.ociTokenCalls = 0;
    fakeServer.stats.retiredEndpointHits = 0;
  });

  it('REQ-009 blocks retired Dec-2023 Image Management endpoints locally with zero network egress', async () => {
    const retiredPaths = [
      '/v2/namespaces/acme/delete-images',
      '/v2/namespaces/acme/repositories/webapp/images',
      '/v2/namespaces/acme/repositories/webapp/images-summary',
      '/v2/namespaces/acme/repositories/webapp/images/sha256:abc/tags',
    ];
    for (const p of retiredPaths) {
      expect(() => assertNotRetiredEndpoint(p)).toThrowError(/RETIRED|permanently blocked/);
    }
    const client = new HubClient(authedAccount, { baseUrl, allowLocalOrigin: baseUrl });
    await expect(
      client.get('/v2/namespaces/acme/repositories/webapp/images')
    ).rejects.toMatchObject({
      code: 'RETIRED_ENDPOINT_FORBIDDEN',
      exitCode: 6,
    });
    expect(fakeServer.stats.retiredEndpointHits).toBe(0);

    // Endpoint builders produce canonical paths
    expect(HubEndpoints.searchPublic()).toBe('/v2/search/repositories/');
    expect(HubEndpoints.listRepos('acme')).toBe('/v2/namespaces/acme/repositories');
    expect(HubEndpoints.repo('acme', 'webapp')).toBe('/v2/namespaces/acme/repositories/webapp');
    expect(HubEndpoints.repoPrivacy('acme', 'webapp')).toContain('/privacy');
    expect(HubEndpoints.tag('acme', 'webapp', '1.2.0')).toContain('/tags/1.2.0');
    expect(HubEndpoints.immutableTags('acme', 'webapp')).toContain('/immutabletags');
    expect(HubEndpoints.verifyImmutableTags('acme', 'webapp')).toContain('/immutabletags/verify');
    expect(HubEndpoints.webhooks('acme', 'webapp')).toContain('/webhooks');
    expect(HubEndpoints.webhook('acme', 'webapp', 'ci')).toContain('/webhooks/ci');
    expect(HubEndpoints.webhookHistory('acme', 'webapp', 'ci')).toContain('/history');
    expect(HubEndpoints.accessTokens()).toBe('/v2/access-tokens');
    expect(HubEndpoints.accessToken('11111111-1111-4111-8111-111111111111')).toContain(
      '11111111-1111-4111-8111-111111111111'
    );
    expect(HubEndpoints.orgAccessTokens('acme')).toContain('/orgs/acme/access-tokens');
    expect(HubEndpoints.orgAccessToken('acme', '11111111-1111-4111-8111-111111111111')).toContain(
      '/orgs/acme/access-tokens/'
    );
    expect(HubEndpoints.orgGroups('acme')).toBe('/v2/orgs/acme/groups');
    expect(HubEndpoints.orgMembers('acme')).toBe('/v2/orgs/acme/members');
    expect(HubEndpoints.repoGroups('acme', 'webapp')).toContain('/groups');
    expect(HubEndpoints.repoGroup('acme', 'webapp', 10)).toContain('/groups/10');
    expect(HubEndpoints.auditLogs('acme')).toBe('/v2/auditlogs/acme');
    expect(OciEndpoints.tokenUrl('acme', 'webapp')).toContain('auth.docker.io');
  });

  it('REQ-007 performs single-flight /v2/auth/token, proactive refresh, and 1x 401 retry', async () => {
    let now = Date.now();
    const auth = new HubAuthManager(authedAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      nowMs: () => now,
    });
    // 5 concurrent callers share 1 POST /v2/auth/token
    const tokens = await Promise.all([
      auth.getBearerToken(),
      auth.getBearerToken(),
      auth.getBearerToken(),
      auth.getBearerToken(),
      auth.getBearerToken(),
    ]);
    expect(new Set(tokens).size).toBe(1);
    expect(fakeServer.stats.authTokenCalls).toBe(1);

    // Proactive refresh when within 60s of expiry
    now += 3550 * 1000;
    await auth.getBearerToken();
    expect(fakeServer.stats.authTokenCalls).toBe(2);

    // Anonymous returns undefined
    const anonAuth = new HubAuthManager(anonAccount, { baseUrl, allowLocalOrigin: baseUrl });
    expect(await anonAuth.getBearerToken()).toBeUndefined();

    // Auth failure paths
    fakeServer.forceAuthStatus = 401;
    auth.invalidate();
    await expect(auth.getBearerToken()).rejects.toMatchObject({ code: 'AUTH_FAILED', exitCode: 4 });
    fakeServer.forceAuthStatus = 500;
    await expect(auth.getBearerToken()).rejects.toMatchObject({
      code: 'AUTH_FAILED',
      retryable: true,
    });
    fakeServer.forceAuthStatus = 200;

    // Alternate { token } payload, malformed JWT fallback, and missing token error
    const altAuth = new HubAuthManager(authedAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () =>
        new Response(JSON.stringify({ token: 'opaque.!!!.sig' }), { status: 200 }),
    });
    expect(await altAuth.getBearerToken()).toBe('opaque.!!!.sig');
    const shortAuth = new HubAuthManager(authedAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () => new Response(JSON.stringify({ token: 'not-a-jwt' }), { status: 200 }),
    });
    expect(await shortAuth.getBearerToken()).toBe('not-a-jwt');
    const emptyAuth = new HubAuthManager(authedAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () => new Response(JSON.stringify({}), { status: 200 }),
    });
    await expect(emptyAuth.getBearerToken()).rejects.toMatchObject({ code: 'AUTH_FAILED' });

    // HubClient retries once on 401 and succeeds
    const client = new HubClient(authedAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      sleepFn: async () => undefined,
    });
    fakeServer.inject401Count = 1;
    const repo = await client.get<{ name: string }>(HubEndpoints.repo('acme', 'webapp'));
    expect(repo.name).toBe('webapp');

    // Second consecutive 401 fails with AUTH_FAILED
    fakeServer.inject401Count = 2;
    await expect(client.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
      code: 'AUTH_FAILED',
      httpStatus: 401,
    });
  });

  it('REQ-008 tracks rate limits, backs off on 429, trips circuit breaker on >=3 failures, and maps PLAN_FEATURE_UNAVAILABLE', async () => {
    // RateLimitTracker & Retry-After parsing
    let now = 1_700_000_000_000;
    expect(parseRetryAfterMs(null, now)).toBe(500);
    expect(parseRetryAfterMs('3', now)).toBe(3000);
    expect(parseRetryAfterMs('99', now)).toBe(10_000);
    expect(parseRetryAfterMs(new Date(now + 2000).toUTCString(), now)).toBeLessThanOrEqual(2000);
    expect(parseRetryAfterMs('garbage', now)).toBe(500);
    expect(computeRetryDelayMs(0, null, now)).toBe(500);
    expect(computeRetryDelayMs(2, null, now)).toBe(2000);
    expect(computeRetryDelayMs(1, '1', now)).toBe(1000);

    const tracker = new RateLimitTracker(() => now);
    tracker.recordHubHeaders(new Headers());
    expect(tracker.getSnapshot()).toEqual({});
    tracker.recordHubHeaders(new Headers({ 'x-ratelimit-limit': 'not-a-number' }));
    tracker.recordHubHeaders(
      new Headers({
        'x-ratelimit-limit': '180',
        'x-ratelimit-remaining': '150',
        'x-ratelimit-reset': '1700000300',
      })
    );
    tracker.recordOciHeaders(new Headers());
    tracker.recordOciHeaders(
      new Headers({ 'ratelimit-limit': '200;w=21600', 'ratelimit-remaining': '199;w=21600' })
    );
    expect(tracker.getSnapshot().hub?.remaining).toBe(150);
    expect(tracker.getSnapshot().oci?.windowSeconds).toBe(21600);

    // CircuitBreaker default constructor + state transitions CLOSED -> OPEN -> HALF_OPEN -> CLOSED
    const defaultCb = new CircuitBreaker();
    expect(defaultCb.getSnapshot().state).toBe('CLOSED');
    const cb = new CircuitBreaker({ failureThreshold: 3, cooldownMs: 5000, nowMs: () => now });
    cb.recordFailure();
    cb.recordFailure();
    expect(cb.getSnapshot().state).toBe('CLOSED');
    cb.recordFailure();
    expect(cb.getSnapshot().state).toBe('OPEN');
    expect(() => cb.beforeRequest('acme')).toThrowError(/Circuit breaker OPEN/);
    now += 5000;
    cb.beforeRequest('acme');
    expect(cb.getSnapshot().state).toBe('HALF_OPEN');
    cb.recordFailure();
    expect(cb.getSnapshot().state).toBe('OPEN');
    now += 5000;
    cb.beforeRequest('acme');
    cb.recordSuccess();
    expect(cb.getSnapshot().state).toBe('CLOSED');

    // HubClient 429 retry recovers after 2 retries, fails on 3rd
    const sleeps: number[] = [];
    const client = new HubClient(authedAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      sleepFn: async (ms) => {
        sleeps.push(ms);
      },
    });
    fakeServer.inject429Count = 2;
    const ok = await client.get<{ name: string }>(HubEndpoints.repo('acme', 'webapp'));
    expect(ok.name).toBe('webapp');
    expect(sleeps).toHaveLength(2);
    expect(client.rateLimiter.getSnapshot().hub?.limit).toBe(180);

    fakeServer.inject429Count = 3;
    await expect(client.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
      code: 'RATE_LIMITED',
      httpStatus: 429,
    });

    // 3x 503 trips circuit breaker
    fakeServer.inject503Count = 3;
    await expect(client.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
      httpStatus: 503,
    });
    await expect(client.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
      httpStatus: 503,
    });
    await expect(client.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
      httpStatus: 503,
    });
    expect(client.circuitBreaker.getSnapshot().state).toBe('OPEN');
    await expect(client.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
      code: 'CIRCUIT_OPEN',
    });

    // Personal account hitting audit logs gets PLAN_FEATURE_UNAVAILABLE
    const personalClient = new HubClient(personalAccount, { baseUrl, allowLocalOrigin: baseUrl });
    await expect(personalClient.get(HubEndpoints.auditLogs('personaluser'))).rejects.toMatchObject({
      code: 'PLAN_FEATURE_UNAVAILABLE',
      exitCode: 4,
    });

    // Anonymous account calling authRequired endpoint fails with AUTH_FAILED
    const anonClient = new HubClient(anonAccount, { baseUrl, allowLocalOrigin: baseUrl });
    await expect(
      anonClient.get(HubEndpoints.accessTokens(), { authRequired: true })
    ).rejects.toMatchObject({ code: 'AUTH_FAILED' });

    // 403 insufficient scope on non-personal path + POST + transport failure + empty page payload
    fakeServer.failDeleteTags.add('acme/webapp:1.1.0');
    const freshClient = new HubClient(authedAccount, { baseUrl, allowLocalOrigin: baseUrl });
    await expect(
      freshClient.delete(HubEndpoints.tag('acme', 'webapp', '1.1.0'))
    ).rejects.toMatchObject({
      code: 'INSUFFICIENT_SCOPE',
      httpStatus: 403,
    });
    fakeServer.failDeleteTags.clear();
    const createdRepo = await freshClient.post<{ name: string }>(HubEndpoints.listRepos('acme'), {
      name: 'temp-repo',
    });
    expect(createdRepo.name).toBe('temp-repo');
    await freshClient.delete(HubEndpoints.repo('acme', 'temp-repo'));

    // Default sleep exercised with fast Retry-After=0
    fakeServer.inject429Count = 1;
    fakeServer.inject429RetryAfter = '0';
    const defaultSleepClient = new HubClient(authedAccount, { baseUrl, allowLocalOrigin: baseUrl });
    expect(
      (await defaultSleepClient.get<{ name: string }>(HubEndpoints.repo('acme', 'webapp'))).name
    ).toBe('webapp');

    const netFailClient = new HubClient(anonAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    await expect(netFailClient.get(HubEndpoints.searchPublic())).rejects.toMatchObject({
      code: 'NETWORK_ERROR',
    });
    expect(netFailClient.circuitBreaker.getSnapshot().consecutiveFailures).toBe(1);

    const emptyPageClient = new HubClient(anonAccount, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () => new Response(JSON.stringify({}), { status: 200 }),
    });
    const emptyPage = await emptyPageClient.paginate(HubEndpoints.searchPublic());
    expect(emptyPage.items).toEqual([]);
    expect(emptyPage.truncated).toBe(false);
  });

  it('REQ-010 supports bounded pagination across multiple pages with truncation metadata', async () => {
    const client = new HubClient(authedAccount, { baseUrl, allowLocalOrigin: baseUrl });
    const full = await client.paginate<{ name: string }>(HubEndpoints.listTags('acme', 'webapp'), {
      limit: 10,
      pageSize: 2,
    });
    expect(full.items).toHaveLength(4);
    expect(full.truncated).toBe(false);

    const capped = await client.paginate<{ name: string }>(
      HubEndpoints.listTags('acme', 'webapp'),
      {
        limit: 2,
        pageSize: 1,
      }
    );
    expect(capped.items).toHaveLength(2);
    expect(capped.totalCount).toBe(4);
    expect(capped.truncated).toBe(true);
    expect(capped.nextPage).toBe(3);

    await expect(
      client.paginate(HubEndpoints.listTags('acme', 'webapp'), { limit: 501 })
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });

    // HEAD/POST/PATCH helpers exercised
    const headRes = await client.head(HubEndpoints.listTags('acme', 'webapp'));
    expect(headRes.status).toBe(200);
    const updated = await client.patch<{ description: string }>(
      HubEndpoints.repo('acme', 'webapp'),
      {
        description: 'Updated description',
      }
    );
    expect(updated.description).toBe('Updated description');
  });

  it('REQ-011 inspects multi-arch OCI index, single manifest config/labels, referrers, and pull rate-limit telemetry', async () => {
    const oci = new OciClient(authedAccount, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      sleepFn: async () => undefined,
    });

    // Concurrent token requests coalesce single-flight
    const [t1, t2] = await Promise.all([
      oci.getScopedToken('acme', 'webapp'),
      oci.getScopedToken('acme', 'webapp'),
    ]);
    expect(t1).toBe(t2);
    expect(fakeServer.stats.ociTokenCalls).toBe(1);

    // Multi-arch OCI Index with BuildKit attestation + Referrers
    const multi = await oci.inspectManifest('acme', 'webapp', '1.2.0');
    expect(multi.isMultiArch).toBe(true);
    expect(multi.platforms).toHaveLength(2);
    expect(multi.platforms[1]?.variant).toBe('v8');
    expect(multi.attestations).toHaveLength(2);
    expect(oci.rateLimiter.getSnapshot().oci?.remaining).toBe(195);

    // Single manifest with config blob (labels + env keys only, no secret value!)
    const single = await oci.inspectManifest('acme', 'webapp', '1.1.0');
    expect(single.isMultiArch).toBe(false);
    expect(single.config?.labels['org.opencontainers.image.version']).toBe('1.1.0');
    expect(single.config?.envKeys).toEqual(['NODE_ENV', 'SECRET_KEY']);
    expect(JSON.stringify(single)).not.toContain('dummy-must-not-leak');

    // HEAD existing and missing manifest
    const headOk = await oci.headManifest('acme', 'webapp', '1.2.0');
    expect(headOk.exists).toBe(true);
    expect(headOk.digest).toMatch(/^sha256:/);
    const headMissing = await oci.headManifest('acme', 'webapp', 'nonexistent');
    expect(headMissing.exists).toBe(false);

    // Fail-soft referrers when registry returns 404
    fakeServer.enableReferrers = false;
    const noRef = await oci.inspectManifest('acme', 'webapp', '1.2.0', { includeConfig: false });
    expect(noRef.attestations).toHaveLength(1); // index attestation still detected

    // Rate limited 429 & auth errors
    fakeServer.forceOciManifestStatus = 429;
    await expect(oci.headManifest('acme', 'webapp', '1.2.0')).rejects.toMatchObject({
      code: 'RATE_LIMITED',
      httpStatus: 429,
    });
    fakeServer.forceOciManifestStatus = 500;
    await expect(oci.inspectManifest('acme', 'webapp', '1.2.0')).rejects.toMatchObject({
      code: 'API_ERROR',
    });

    const anonOci = new OciClient(anonAccount, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
    });
    fakeServer.forceOciAuthStatus = 401;
    await expect(anonOci.getScopedToken('acme', 'webapp')).rejects.toMatchObject({
      code: 'AUTH_FAILED',
    });

    // Edge cases: access_token field, missing token, sparse manifest/config/referrers, includeReferrers:false
    const defaultOci = new OciClient(anonAccount);
    expect(defaultOci.rateLimiter.getSnapshot()).toEqual({});

    const customOci = new OciClient(anonAccount, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async (input) => {
        if (input.includes('/token')) {
          return new Response(JSON.stringify({ access_token: 'fake-alt-oci' }), { status: 200 });
        }
        if (input.includes('/blobs/')) {
          return new Response('', { status: 404 });
        }
        if (input.includes('/referrers/')) {
          return new Response(JSON.stringify({}), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            manifests: [
              { digest: `sha256:${'9'.repeat(64)}` },
              {
                digest: `sha256:${'8'.repeat(64)}`,
                platform: { os: 'unknown' },
              },
            ],
            config: { digest: `sha256:${'7'.repeat(64)}` },
            layers: [{}],
          }),
          { status: 200 }
        );
      },
    });
    const sparse = await customOci.inspectManifest('acme', 'webapp', `sha256:${'a'.repeat(64)}`);
    expect(sparse.platforms[0]?.os).toBe('unknown');
    expect(sparse.attestations[0]?.mediaType).toContain('in-toto');
    expect(sparse.config).toBeUndefined();
    const sparseNoRef = await customOci.inspectManifest('acme', 'webapp', 'latest', {
      includeReferrers: false,
    });
    expect(sparseNoRef.digest).toBe('');

    const missingTokOci = new OciClient(anonAccount, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () => new Response(JSON.stringify({}), { status: 200 }),
    });
    await expect(missingTokOci.getScopedToken('acme', 'webapp')).rejects.toMatchObject({
      code: 'AUTH_FAILED',
    });

    // Empty config blob + missing HEAD headers + offline default URLs
    const bareOci = new OciClient(anonAccount, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async (input) => {
        if (input.includes('/token')) {
          return new Response(JSON.stringify({ token: 'fake-bare-oci', expires_in: 600 }), {
            status: 200,
          });
        }
        if (input.includes('/blobs/')) {
          return new Response(JSON.stringify({}), { status: 200 });
        }
        return new Response(JSON.stringify({ config: { digest: `sha256:${'f'.repeat(64)}` } }), {
          status: 200,
        });
      },
    });
    const bareHead = await bareOci.headManifest('acme', 'webapp', 'latest');
    expect(bareHead.exists).toBe(true);
    expect(bareHead.digest).toBeUndefined();
    const bareInspect = await bareOci.inspectManifest('acme', 'webapp', 'latest', {
      includeReferrers: false,
    });
    expect(bareInspect.config?.envKeys).toEqual([]);
    expect(bareInspect.totalSizeBytes).toBe(0);

    const offlineOci = new OciClient(anonAccount, { offline: true });
    await expect(offlineOci.headManifest('acme', 'webapp', 'latest')).rejects.toMatchObject({
      code: 'OFFLINE_MODE_ACTIVE',
    });
  });

  it('REQ-022 protects interactive TTY from hanging (QA-CLI-TTY-01) and rejects cleartext secret flags with exit code 6', () => {
    const capture = (args: string[], isTTY: boolean) => {
      let stdout = '';
      let stderr = '';
      // eslint-disable-next-line sonarjs/deprecation -- testing SemVer-compat deprecated wrapper
      const code = runCli(args, {
        stdout: (t) => {
          stdout += t;
        },
        stderr: (t) => {
          stderr += t;
        },
        isTTY,
      });
      return { code, stdout, stderr };
    };

    expect(capture(['--version'], false).code).toBe(0);
    expect(capture(['--help'], false).stdout).toContain('mcp-dockerhub-rest');
    expect(capture([], true).code).toBe(0); // QA-CLI-TTY-01 anti-hang
    expect(capture([], false).code).toBe(0);
    expect(capture(['unknown-subcmd'], false).code).toBe(2);

    for (const flag of ['--token', '--pat=x', '--oat', '--password=secret', '--secret']) {
      const res = capture(['doctor', flag], false);
      expect(res.code).toBe(6);
      expect(res.stderr).toContain('forbidden');
    }

    // Unexpected non-DockerHubError mapped to exit code 1
    let errText = '';
    // eslint-disable-next-line sonarjs/deprecation -- testing SemVer-compat deprecated wrapper
    const errCode = runCli(['--version'], {
      stdout: () => {
        throw new Error('broken stdout');
      },
      stderr: (t) => {
        errText += t;
      },
      isTTY: false,
    });
    expect(errCode).toBe(1);
    expect(errText).toContain('broken stdout');
  });
});

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCliAsync } from '../../src/cli.js';
import {
  checkNpmLatestVersion,
  runDoctorCommand,
  runUpgradeCommand,
} from '../../src/cli/doctor.js';
import { HubEndpoints } from '../../src/client/endpoints.js';
import { HubAuthManager } from '../../src/client/hubAuth.js';
import { HubClient } from '../../src/client/hubClient.js';
import { OciClient } from '../../src/client/ociClient.js';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { DualRateLimiter } from '../../src/http/middleware.js';
import { HardenedStreamableHttpServer } from '../../src/http/streamableServer.js';
import { buildSuccessToolResult } from '../../src/mcp/outputEnvelope.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { matchesCidr, parseIpv6ToBigInt } from '../../src/security/ipRange.js';
import { resolveConfinedPath } from '../../src/security/pathConfinement.js';
import { SafePlanJournal } from '../../src/security/safePlanJournal.js';
import { createSsrfSafeLookup, safeFetch } from '../../src/security/ssrfGuard.js';
import { searchPublicRepositories } from '../../src/services/accountService.js';
import { diffNamespaceState } from '../../src/services/complianceService.js';
import { auditSecurityPosture } from '../../src/services/postureService.js';
import { getRepository } from '../../src/services/repoService.js';
import { planDeleteTag } from '../../src/services/tagService.js';
import { listWebhooks } from '../../src/services/webhookService.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Wave C Real-Behavior Edge Coverage & Resilience Contracts (perFile >= 95%)', () => {
  const fake = new FakeDockerHubServer();
  let baseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    baseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-edges-'));
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('covers malformed JSON handling across HubAuth, HubClient, OciClient, CLI plan files, and snapshot baselines', async () => {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_PROFILE: 'full',
      DOCKERHUB_ALLOW_WRITES: 'true',
    });
    const acct = runtime.accounts.get('default')!;

    // HubAuth JWT with jti claim populates getActiveTokenUuid()
    fake.jwtTokenUuid = '11111111-1111-4111-8111-111111111111';
    try {
      const uuidHub = new HubClient(acct, { baseUrl, allowLocalOrigin: baseUrl });
      await uuidHub.get(HubEndpoints.repo('acme', 'webapp'));
      expect(uuidHub.getActiveTokenUuid()).toBe('11111111-1111-4111-8111-111111111111');
    } finally {
      delete fake.jwtTokenUuid;
    }

    // HubAuth malformed JSON
    const badAuth = new HubAuthManager(acct, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () => new Response('<html>502 Bad Gateway</html>', { status: 200 }),
    });
    await expect(badAuth.getBearerToken()).rejects.toMatchObject({ code: 'AUTH_FAILED' });

    // HubClient non-JSON 200 body
    const badHub = new HubClient(acct, {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async (url) =>
        url.includes('/v2/auth/token')
          ? new Response(JSON.stringify({ access_token: 'a.b.c' }), { status: 200 })
          : new Response('<html>unexpected</html>', { status: 200 }),
    });
    await expect(badHub.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
      code: 'API_ERROR',
    });

    // OciClient child manifest 404/network failure + network failure incrementing circuit breaker
    const failingChildOci = new OciClient(acct, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async (url) => {
        if (url.includes('/token')) {
          return new Response(JSON.stringify({ token: 'oci-tok', expires_in: 300 }), {
            status: 200,
          });
        }
        if (url.includes('sha256%3A') || url.includes('sha256:')) {
          throw new Error('ECONNRESET child manifest');
        }
        return new Response(
          JSON.stringify({
            mediaType: 'application/vnd.oci.image.index.v1+json',
            manifests: [
              {
                digest: `sha256:${'1'.repeat(64)}`,
                platform: { os: 'linux', architecture: 'amd64' },
              },
            ],
          }),
          { status: 200 }
        );
      },
    });
    const resChildFail = await failingChildOci.inspectManifest('acme', 'webapp', 'latest', {
      includeReferrers: false,
    });
    expect(resChildFail.config).toBeUndefined();
    expect(failingChildOci.circuitBreaker.getSnapshot().consecutiveFailures).toBe(1);

    // OciClient malformed manifest JSON
    const badJsonOci = new OciClient(acct, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async (url) =>
        url.includes('/token')
          ? new Response(JSON.stringify({ token: 'oci-tok', expires_in: 300 }), { status: 200 })
          : new Response('{broken-json', { status: 200 }),
    });
    await expect(
      badJsonOci.inspectManifest('acme', 'webapp', 'latest', { includeReferrers: false })
    ).rejects.toMatchObject({ code: 'API_ERROR' });

    // CLI plan execute with invalid JSON file -> exit 2
    const badPlanPath = path.join(tmpDir, 'broken-plan.json');
    writeAtomicFile0600(badPlanPath, '{not-json');
    let errText = '';
    const exitCode = await runCliAsync(
      ['plan', 'execute', badPlanPath],
      { stdout: () => undefined, stderr: (t) => (errText += t), isTTY: false },
      {
        env: { DOCKERHUB_USERNAME: 'acme', DOCKERHUB_TOKEN: 'fake_pat_valid_0001' },
        hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      }
    );
    expect(exitCode).toBe(2);
    expect(errText).toContain('valid JSON');

    // Snapshot baseline malformed JSON / non-object / invalid schema
    const ctx = createServiceContext({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    const invalidJsonSnap = path.join(tmpDir, 'snap-bad.json');
    writeAtomicFile0600(invalidJsonSnap, '{bad');
    await expect(
      diffNamespaceState(ctx, { namespace: 'acme', baselineFile: invalidJsonSnap })
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });

    const arraySnap = path.join(tmpDir, 'snap-arr.json');
    writeAtomicFile0600(arraySnap, '[]');
    await expect(
      diffNamespaceState(ctx, { namespace: 'acme', baselineFile: arraySnap })
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });

    const missingFieldsSnap = path.join(tmpDir, 'snap-missing.json');
    writeAtomicFile0600(missingFieldsSnap, JSON.stringify({ schema_version: 2 }));
    await expect(
      diffNamespaceState(ctx, { namespace: 'acme', baselineFile: missingFieldsSnap })
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
  });

  it('covers doctor live OCI failure, upgrade --sync-skill, DualRateLimiter eviction, and HTTP 500 error guard', async () => {
    // doctor --live when Hub is up but OCI probe throws -> oci_reachable: false
    const docRes = await runDoctorCommand(
      { live: true, offline: false },
      { DOCKERHUB_USERNAME: 'acme', DOCKERHUB_TOKEN: 'fake_pat_valid_0001' },
      {
        hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
        ociDeps: {
          authBaseUrl: baseUrl,
          registryBaseUrl: baseUrl,
          allowLocalOrigin: baseUrl,
          fetchFn: async () => {
            throw new Error('oci unreachable');
          },
        },
        dnsResolver: async () => [{ address: '93.184.216.34' }],
        fetchFn: async () => new Response(JSON.stringify({ version: '1.0.0' }), { status: 200 }),
      }
    );
    expect(docRes.live_hub?.hub_reachable).toBe(true);
    expect(docRes.live_hub?.oci_reachable).toBe(false);

    // checkNpmLatestVersion malformed non-JSON registry body falls back to current version
    const badRegRes = await checkNpmLatestVersion({
      dnsResolver: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => new Response('<html>not json</html>', { status: 200 }),
    });
    expect(badRegRes.checked).toBe(true);
    expect(badRegRes.update_available).toBe(false);

    // upgrade --sync-skill --dry-run
    const upgRes = await runUpgradeCommand(
      { dryRun: true, cacheOnly: true, syncSkill: true, target: 'antigravity' },
      {},
      { npxCacheDir: path.join(tmpDir, 'nonexistent-npx') }
    );
    expect(upgRes.skill_sync?.dry_run).toBe(true);

    // DualRateLimiter stale bucket eviction across >= MAX_BUCKETS (2048) keys
    let now = 1_700_000_000_000;
    const limiter = new DualRateLimiter({
      readLimitPerMin: 5,
      windowMs: 1000,
      nowMs: () => now,
    });
    for (let i = 0; i < 2048; i += 1) {
      expect(limiter.allow(`client-${String(i)}`, false).allowed).toBe(true);
    }
    now += 500;
    expect(limiter.allow('still-active', false).allowed).toBe(true);
    now += 600; // client-0..2047 are now stale (>1000ms), still-active is still fresh (600ms)
    expect(limiter.allow('trigger-evict', false).allowed).toBe(true);
    expect(limiter.allow('still-active', false).allowed).toBe(true);

    // HardenedStreamableHttpServer: read-rate-limit 429, hub_diff_namespace_state RO vs save_snapshot_path, and handleRequestSafe 500
    const noDataDirSrv = new HardenedStreamableHttpServer({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      }),
      host: '127.0.0.1',
      port: 0,
      readLimitPerMin: 2,
      auth: { staticToken: 'edge-nodata-http-token-0123456789abcdef' },
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
    });
    const noDataStarted = await noDataDirSrv.start();
    try {
      const hdrs = {
        authorization: 'Bearer edge-nodata-http-token-0123456789abcdef',
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      };
      // Non-tools/call JSON-RPC method (tools/list) + hub_diff_namespace_state with save_snapshot_path over HTTP without DOCKERHUB_DATA_DIR
      const listRes = await fetch(`${noDataStarted.url}/mcp`, {
        method: 'POST',
        headers: hdrs,
        body: JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'tools/list', params: {} }),
      });
      expect(listRes.status).toBe(200);
      const saveSnapNoDir = await fetch(`${noDataStarted.url}/mcp`, {
        method: 'POST',
        headers: hdrs,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: {
            name: 'hub_diff_namespace_state',
            arguments: { namespace: 'acme', save_snapshot_path: 'blocked.json' },
          },
        }),
      });
      expect(saveSnapNoDir.status).toBe(200);
      const saveSnapJson = (await saveSnapNoDir.json()) as {
        result?: { structuredContent?: { ok: boolean; error?: { code: string } } };
      };
      expect(saveSnapJson.result?.structuredContent?.ok).toBe(false);
      expect(saveSnapJson.result?.structuredContent?.error?.code).toBe('GUARDRAIL_BLOCKED');

      // Read-only diff without save_snapshot_path succeeds; 2nd call hits read limit; 3rd call returns 429
      const diffRo = await fetch(`${noDataStarted.url}/mcp`, {
        method: 'POST',
        headers: hdrs,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'hub_diff_namespace_state', arguments: { namespace: 'acme' } },
        }),
      });
      expect(diffRo.status).toBe(200);
      const diff429 = await fetch(`${noDataStarted.url}/mcp`, {
        method: 'POST',
        headers: hdrs,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'hub_whoami', arguments: {} },
        }),
      });
      expect(diff429.status).toBe(429);
    } finally {
      await noDataStarted.close();
    }

    // HardenedStreamableHttpServer handleRequestSafe catches unexpected internal error -> 500
    // Using a directory path as auditLogFile causes auditLogger.record() to throw on disk write
    const badAuditDir = path.join(tmpDir, 'audit-is-a-dir');
    fs.mkdirSync(badAuditDir, { mode: 0o700 });
    const tok = 'edge-http-500-token-0123456789abcdef0123';
    const srv = new HardenedStreamableHttpServer({
      runtime: loadRuntimeConfig({
        DOCKERHUB_OFFLINE: 'true',
        DOCKERHUB_AUDIT_LOG_FILE: badAuditDir,
      }),
      host: '127.0.0.1',
      port: 0,
      auth: { staticToken: tok },
    });
    const started = await srv.start();
    try {
      // Unauthenticated request triggers authenticateRequest -> auditLogger.record throws -> caught -> 500!
      const res500 = await fetch(`${started.url}/healthz`);
      expect(res500.status).toBe(500);
      expect(await res500.json()).toEqual({ error: 'Internal server error' });
    } finally {
      await started.close();
    }
  });

  it('covers ipRange, pathConfinement, SafePlanJournal, outputEnvelope tiny cap, and ssrfGuard default agent & empty body', async () => {
    // Full 8-group IPv6 without ::, invalid IPv6, CIDR cross-family & bad prefix
    expect(parseIpv6ToBigInt('2606:2800:0220:0001:0248:1893:25c8:1946')).toBeTypeOf('bigint');
    expect(parseIpv6ToBigInt('not-ipv6')).toBeUndefined();
    expect(matchesCidr('10.0.0.1', '10.0.0.0/notanumber')).toBe(false);
    expect(matchesCidr('2606:2800::1', '10.0.0.0/8')).toBe(false);
    expect(matchesCidr('10.0.0.1', 'fc00::/7')).toBe(false);
    expect(matchesCidr('2606:2800::1', 'fc00::/abc')).toBe(false);

    // pathConfinement empty path, missing read dataDir, and auto-creating write dataDir
    expect(() => resolveConfinedPath('   ', { write: false })).toThrowError(/non-empty/);
    expect(() =>
      resolveConfinedPath('a.json', { dataDir: path.join(tmpDir, 'missing-dir'), write: false })
    ).toThrowError(/does not exist/);
    const autoCreated = path.join(tmpDir, 'auto-created-data');
    expect(resolveConfinedPath('out.sarif', { dataDir: autoCreated, write: true })).toBe(
      path.join(autoCreated, 'out.sarif')
    );
    expect(fs.existsSync(autoCreated)).toBe(true);

    // SafePlanJournal null consumed on disk + in-memory expiry pruning
    let jNow = 1_700_000_000_000;
    const jPath = path.join(tmpDir, 'null-consumed-journal.json');
    writeAtomicFile0600(jPath, JSON.stringify({ version: 1, consumed: null }));
    const journal = new SafePlanJournal(jPath, () => jNow);
    expect(journal.isConsumed('plan_x')).toBe(false);
    journal.markConsumed('plan_short', jNow + 100);
    expect(journal.isConsumed('plan_short')).toBe(true);
    jNow += 500;
    expect(journal.isConsumed('plan_short')).toBe(false);

    // outputEnvelope tiny maxBytes (len=0 + surrogate pair boundary + drop rate_limit)
    const tiny = buildSuccessToolResult({
      account: 'default',
      data: { emoji: '🔥'.repeat(200) },
      rateLimit: { hub: { remaining: 100, limit: 180, reset: 999999 } },
      durationMs: 5,
      maxBytes: 180,
    });
    expect(tiny.structuredContent.meta.truncated).toBe(true);
    expect(tiny.structuredContent.rate_limit).toBeUndefined();

    // ssrfGuard: same-origin redirect preserves Authorization, missing Location blocked, non-Error throw mapped, 204 null body & default pinned agent
    const pubDns = async () => [{ address: '93.184.216.34' }];
    let sameHop = 0;
    let sameAuth: string | null = null;
    const sameOriginRes = await safeFetch(
      'https://hub.docker.com/v2/a',
      { method: 'GET', headers: { authorization: 'Bearer keep-same-origin' } },
      {
        purpose: 'hub',
        dnsResolver: pubDns,
        fetchFn: async (_u, init) => {
          sameHop += 1;
          if (sameHop === 1) {
            return new Response(null, {
              status: 302,
              headers: { location: 'https://hub.docker.com/v2/b' },
            });
          }
          sameAuth = new Headers(init?.headers).get('authorization');
          return new Response('ok', { status: 200 });
        },
      }
    );
    expect(sameOriginRes.status).toBe(200);
    expect(sameAuth).toBe('Bearer keep-same-origin');

    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          dnsResolver: pubDns,
          fetchFn: async () => new Response(null, { status: 302 }),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          dnsResolver: pubDns,
          fetchFn: () => {
            // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- verify non-Error transport throw mapping
            return Promise.reject('raw-string-transport-err');
          },
        }
      )
    ).rejects.toMatchObject({ code: 'NETWORK_ERROR' });

    const res204 = await safeFetch(
      'https://hub.docker.com/v2/',
      { method: 'DELETE' },
      {
        purpose: 'hub',
        dnsResolver: pubDns,
        fetchFn: async () => new Response(null, { status: 204 }),
      }
    );
    expect(res204.bodyText).toBe('');

    // Exercise default pinned agent & custom lookup with pre-aborted signal (0 live network egress!)
    await expect(
      safeFetch(
        'https://93.184.216.34/webhook-test',
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: '{}',
          signal: AbortSignal.abort(new Error('local-deterministic-abort')),
        },
        { purpose: 'webhook', timeoutMs: 250 }
      )
    ).rejects.toMatchObject({ code: 'NETWORK_ERROR' });

    const safeLookup = createSsrfSafeLookup(async () => [{ address: '93.184.216.34' }]);
    const singleRes = await new Promise<{ address: string; family?: number }>((resolve, reject) => {
      safeLookup('hub.docker.com', { all: false }, (err, address, family) => {
        if (err) reject(err);
        else {
          resolve({
            address: typeof address === 'string' ? address : '',
            ...(family !== undefined ? { family } : {}),
          });
        }
      });
    });
    expect(singleRes).toEqual({ address: '93.184.216.34', family: 4 });
    const allRes = await new Promise<unknown>((resolve, reject) => {
      safeLookup('hub.docker.com', { all: true }, (err, addresses) => {
        if (err) reject(err);
        else resolve(addresses);
      });
    });
    expect(allRes).toEqual([{ address: '93.184.216.34', family: 4 }]);

    // snapshotHelper over HTTP with DOCKERHUB_DATA_DIR + tag without digest + removed repo drift
    const httpDataDir = path.join(tmpDir, 'snap-http-data');
    fs.mkdirSync(httpDataDir, { mode: 0o700 });
    const httpSnapCtx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
        DOCKERHUB_DATA_DIR: httpDataDir,
      }),
      isHttpTransport: true,
      principalHasMutate: true,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    fake.repos.set('acme/temp-removed', {
      namespace: 'acme',
      name: 'temp-removed',
      description: 'tmp',
      full_description: 'tmp',
      is_private: true,
      star_count: 0,
      pull_count: 0,
      last_updated: '2026-12-20T00:00:00Z',
      immutable_tags_settings: { enabled: false, rules: [] },
    });
    fake.tags.set('acme/temp-removed', [
      {
        name: 'nodigest-tag',
        digest: undefined as any,
        full_size: 100,
        last_updated: '2026-12-20T00:00:00Z',
        tag_last_pulled: null,
        tag_status: 'active',
        images: [],
      },
    ]);
    await diffNamespaceState(httpSnapCtx, {
      namespace: 'acme',
      saveSnapshotPath: 'http-base.json',
    });
    fake.repos.delete('acme/temp-removed');
    fake.tags.delete('acme/temp-removed');
    const removedDiff = await diffNamespaceState(httpSnapCtx, {
      namespace: 'acme',
      baselineFile: 'http-base.json',
    });
    expect(removedDiff.drift.removed).toEqual(['acme/temp-removed']);
  });

  it('covers accountService, repoService public sanitization, postureRules null/inactive branches, tagService truncation, and webhookService defaults', async () => {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_PROFILE: 'full',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_PROTECTED_REPOS: 'acme/webapp',
    });
    const ctx = createServiceContext({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });

    // accountService search query validation + undefined short_description
    await expect(searchPublicRepositories(ctx, { query: '   ' })).rejects.toMatchObject({
      code: 'VALIDATION_ERROR',
    });
    const sparseSearchCtx = createServiceContext({
      runtime,
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        fetchFn: async (url) =>
          url.includes('/v2/auth/token')
            ? new Response(JSON.stringify({ access_token: 'a.b.c' }), { status: 200 })
            : new Response(JSON.stringify({ results: [{ repo_name: 'acme/plain\u202E' }] }), {
                status: 200,
              }),
      },
    });
    const searchRes = await searchPublicRepositories(sparseSearchCtx, { query: 'plain' });
    expect(searchRes.items[0]?.repo_name).toBe('acme/plain');
    expect(searchRes.items[0]?.short_description).toBeUndefined();

    // repoService public repo sanitization (defined & undefined descriptions)
    fake.repos.set('acme/pub-dirty', {
      namespace: 'acme',
      name: 'pub-dirty',
      description: 'Safe\u202EDesc',
      full_description: '# Readme\u202EBody',
      is_private: false,
      star_count: 1,
      pull_count: 2,
      last_updated: '2026-12-20T00:00:00Z',
      immutable_tags_settings: { enabled: false, rules: [] },
    });
    const dirtyPub = await getRepository(ctx, 'acme', 'pub-dirty');
    expect(dirtyPub.description).toBe('SafeDesc');
    expect(dirtyPub.full_description).toBe('# ReadmeBody');

    fake.repos.set('acme/pub-sparse', {
      namespace: 'acme',
      name: 'pub-sparse',
      description: undefined as any,
      full_description: undefined as any,
      is_private: false,
      star_count: 0,
      pull_count: 0,
      last_updated: '2026-12-20T00:00:00Z',
      immutable_tags_settings: { enabled: false, rules: [] },
    });
    const sparsePub = await getRepository(ctx, 'acme', 'pub-sparse');
    expect(sparsePub.description).toBeUndefined();

    // postureRules undefined description/full_description, undefined tag full_size, inactive token, protected repo PASS
    fake.tags.set('acme/pub-sparse', [
      {
        name: 'v1.0.0',
        digest: `sha256:${'a'.repeat(64)}`,
        full_size: undefined as any,
        last_updated: '2026-12-20T00:00:00Z',
        tag_last_pulled: '2026-12-22T00:00:00Z',
        tag_status: 'active',
        images: [],
      },
    ]);
    const origTokens = [...fake.accessTokens];
    fake.accessTokens.push({
      uuid: '55555555-5555-4555-8555-555555555555',
      client_id: 'HUB',
      creator_ip: '93.184.216.34',
      token_label: 'disabled-pat',
      scopes: ['repo:read'],
      is_active: false,
      created_at: '2025-01-01T00:00:00Z',
      last_used: null,
      expires_at: '2027-01-01T00:00:00Z',
    });
    const sparseAudit = await auditSecurityPosture(ctx, {
      namespace: 'acme',
      repository: 'pub-sparse',
    });
    const ruleMap = new Map(sparseAudit.findings.map((f) => [f.ruleId, f.status]));
    expect(ruleMap.get('HUB-SEC-013')).toBe('WARN');
    expect(ruleMap.get('HUB-SEC-014')).toBe('PASS');
    expect(ruleMap.get('HUB-SEC-015')).toBe('PASS');

    fake.accessTokens.splice(0, fake.accessTokens.length, ...origTokens);
    fake.repos.delete('acme/pub-dirty');
    fake.repos.delete('acme/pub-sparse');
    fake.tags.delete('acme/pub-sparse');

    // webhookService default options (3 args) + string accountId (4th arg string)
    expect((await listWebhooks(ctx, 'acme', 'webapp')).items).toHaveLength(1);
    expect((await listWebhooks(ctx, 'acme', 'webapp', 'default')).items).toHaveLength(1);

    // tagService planDeleteTag truncated warning when tags listing indicates >500 items
    const truncCtx = createServiceContext({
      runtime,
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        fetchFn: async (url) => {
          if (url.includes('/v2/auth/token')) {
            return new Response(JSON.stringify({ access_token: 'a.b.c' }), { status: 200 });
          }
          if (url.includes('/tags/dev-trunc')) {
            return new Response(
              JSON.stringify({
                name: 'dev-trunc',
                digest: `sha256:${'9'.repeat(64)}`,
                full_size: 10,
              }),
              { status: 200 }
            );
          }
          if (url.includes('/tags')) {
            return new Response(
              JSON.stringify({
                count: 600,
                next: null,
                results: [{ name: 'dev-trunc', digest: `sha256:${'9'.repeat(64)}`, full_size: 10 }],
              }),
              { status: 200 }
            );
          }
          return new Response(
            JSON.stringify({
              namespace: 'acme',
              name: 'trunc-repo',
              is_private: true,
              immutable_tags_settings: { enabled: false, rules: [] },
            }),
            { status: 200 }
          );
        },
      },
    });
    const truncPlan = await planDeleteTag(truncCtx, {
      namespace: 'acme',
      repository: 'trunc-repo',
      tag: 'dev-trunc',
    });
    expect(truncPlan.warnings.some((w) => w.includes('exceeded 500'))).toBe(true);

    // doctor.ts: 2-segment semver comparison + default npxCacheDir resolution (dry-run only)
    const shortVer = await checkNpmLatestVersion({
      offline: false,
      dnsResolver: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => new Response(JSON.stringify({ version: '1.1' }), { status: 200 }),
    });
    expect(shortVer.checked).toBe(true);
    expect(shortVer.update_available).toBe(false);
    const defaultDirUpgrade = await runUpgradeCommand({ dryRun: true, cacheOnly: true }, {});
    expect(defaultDirUpgrade.dry_run).toBe(true);
    expect(defaultDirUpgrade.npx_cache_dir).toContain(path.join('.npm', '_npx'));
  });
});

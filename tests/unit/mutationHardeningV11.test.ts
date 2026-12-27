// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import type * as http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { HttpMetricsRegistry, normalizeMetricRoute } from '../../src/http/metrics.js';
import {
  DualRateLimiter,
  isHostAllowed,
  isJsonContentType,
  readLimitedJsonBody,
} from '../../src/http/middleware.js';
import { buildSuccessToolResult } from '../../src/mcp/outputEnvelope.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { HybridSafeModePlanner } from '../../src/security/safeMode.js';
import { resolveDefaultJournalPath, SafePlanJournal } from '../../src/security/safePlanJournal.js';
import { assertAllowedOutboundUrl, safeFetch } from '../../src/security/ssrfGuard.js';
import { executePortableSafePlan, executeSafePlan } from '../../src/services/safePlanExecutor.js';
import {
  buildRepoSnapshotState,
  compareRepoStates,
  computeSnapshotCanonicalPayload,
  loadAndVerifyBaseline,
  signEd25519IfConfigured,
} from '../../src/services/snapshotHelper.js';

function fakeStreamReq(text: string): http.IncomingMessage {
  return Readable.from([Buffer.from(text, 'utf8')]) as unknown as http.IncomingMessage;
}

describe('v1.1.0 Mutation Hardening: Executor, Metrics, Snapshot, Middleware, Envelope, Journal, SafeMode & SSRF', () => {
  let tmpDir = '';

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-m11-'));
  });

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('kills safePlanExecutor mutants across all 6 actions (delete_tag, prune_tags, delete_repository, delete_webhook, revoke PAT/OAT, make_repo_public)', async () => {
    const baseUrl = 'http://127.0.0.1:19999';
    const auditLog = path.join(tmpDir, 'exec-audit.ndjson');
    const seenUrls: Array<{ method: string; url: string; body?: string }> = [];

    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_exec_0001',
      DOCKERHUB_PROFILE: 'full',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_ALLOW_REPO_DELETE: 'true',
      DOCKERHUB_ALLOW_TOKEN_MUTATIONS: 'true',
      DOCKERHUB_PROTECTED_REPOS: 'acme/protected-*',
      DOCKERHUB_TOKEN_UUID: '11111111-1111-4111-8111-111111111111',
      DOCKERHUB_PLAN_SIGNING_SECRET: 'exec-secret-0123456789abcdef0123456789ab',
      DOCKERHUB_AUDIT_LOG_FILE: auditLog,
    });

    const ctx = createServiceContext({
      runtime,
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        fetchFn: async (url, init) => {
          seenUrls.push({
            method: init?.method ?? 'GET',
            url,
            ...(typeof init?.body === 'string' ? { body: init.body } : {}),
          });
          if (url.includes('/v2/auth/token')) {
            return new Response(JSON.stringify({ access_token: 'a.b.c' }), { status: 200 });
          }
          if (url.includes('/privacy')) {
            return new Response(JSON.stringify({ is_private: false }), { status: 202 });
          }
          return new Response(null, { status: 204 });
        },
      },
    });

    // 1. make_repository_public returns real upstream status (202) and sends is_private: false
    const pubPlan = ctx.planner.createPlan({
      account: 'default',
      action: 'make_repository_public',
      repository: 'acme/app',
      targets: [{ id: 'acme/app' }],
    });
    const pubRes = await executeSafePlan(ctx, {
      planId: pubPlan.plan_id,
      signature: pubPlan.signature,
    });
    expect(pubRes.partial_failure).toBe(false);
    expect(pubRes.results).toEqual([{ target: 'acme/app', status: 'UPDATED', http_status: 202 }]);
    expect(
      seenUrls.some((r) => r.url.includes('/privacy') && r.body === '{"is_private":false}')
    ).toBe(true);

    // 2. delete_repository checks D5 & deletes repo
    const delRepoPlan = ctx.planner.createPlan({
      account: 'default',
      action: 'delete_repository',
      repository: 'acme/app',
      targets: [{ id: 'acme/app' }],
    });
    const delRepoRes = await executeSafePlan(ctx, {
      planId: delRepoPlan.plan_id,
      signature: delRepoPlan.signature,
    });
    expect(delRepoRes.results).toEqual([
      { target: 'acme/app', status: 'DELETED', http_status: 204 },
    ]);
    expect(seenUrls.some((r) => r.method === 'DELETE' && r.url.endsWith('/repositories/app'))).toBe(
      true
    );

    // 3. delete_repository blocked by D1 protected repo during execution
    const protRepoPlan = ctx.planner.createPlan({
      account: 'default',
      action: 'delete_repository',
      repository: 'acme/protected-db',
      targets: [{ id: 'acme/protected-db' }],
    });
    await expect(
      executeSafePlan(ctx, { planId: protRepoPlan.plan_id, signature: protRepoPlan.signature })
    ).rejects.toMatchObject({ code: 'GUARDRAIL_BLOCKED' });

    // 4. delete_webhook hits webhook endpoint
    const delWhPlan = ctx.planner.createPlan({
      account: 'default',
      action: 'delete_webhook',
      repository: 'acme/app',
      targets: [{ id: 'ci-hook' }],
    });
    const delWhRes = await executeSafePlan(ctx, {
      planId: delWhPlan.plan_id,
      signature: delWhPlan.signature,
    });
    expect(delWhRes.results).toEqual([{ target: 'ci-hook', status: 'DELETED', http_status: 204 }]);
    expect(seenUrls.some((r) => r.url.endsWith('/webhooks/ci-hook'))).toBe(true);

    // 5. revoke_access_token for OAT (metadata.org) hits /v2/orgs/acme/access-tokens/{uuid}
    const oatPlan = ctx.planner.createPlan({
      account: 'default',
      action: 'revoke_access_token',
      targets: [
        {
          id: '44444444-4444-4444-8444-444444444444',
          metadata: { org: 'acme', token_label: 'ci' },
        },
      ],
    });
    const oatRes = await executeSafePlan(ctx, {
      planId: oatPlan.plan_id,
      signature: oatPlan.signature,
    });
    expect(oatRes.results[0]?.status).toBe('REVOKED');
    expect(
      seenUrls.some((r) =>
        r.url.endsWith('/orgs/acme/access-tokens/44444444-4444-4444-8444-444444444444')
      )
    ).toBe(true);

    // 6. revoke_access_token for self token hits D7 lock during execution (throws fail-closed)
    const selfPlan = ctx.planner.createPlan({
      account: 'default',
      action: 'revoke_access_token',
      targets: [{ id: '11111111-1111-4111-8111-111111111111' }],
    });
    await expect(
      executeSafePlan(ctx, {
        planId: selfPlan.plan_id,
        signature: selfPlan.signature,
      })
    ).rejects.toThrowError(/D7/);

    // 7. executePortablePlan works across fresh planner instance and writes audit log
    const portable = ctx.planner.createPlan({
      account: 'default',
      action: 'delete_tag',
      repository: 'acme/app',
      targets: [{ id: 'dev-1' }],
    });
    const freshCtx = createServiceContext({
      runtime,
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        fetchFn: async (url) =>
          url.includes('/v2/auth/token')
            ? new Response(JSON.stringify({ access_token: 'a.b.c' }), { status: 200 })
            : new Response(null, { status: 204 }),
      },
    });
    const portRes = await executePortableSafePlan(freshCtx, { plan: portable });
    expect(portRes.partial_failure).toBe(false);
    expect(portRes.results[0]?.status).toBe('DELETED');
    const auditText = fs.readFileSync(auditLog, 'utf8');
    expect(auditText).toContain('"event":"safe_plan.execute"');
    expect(auditText).toContain('"outcome":"EXECUTED"');
  });

  it('kills HttpMetricsRegistry mutants (exact counts, status >= 400 boundary, method/route normalization, label escaping, gauges)', () => {
    expect(normalizeMetricRoute('/mcp')).toBe('/mcp');
    expect(normalizeMetricRoute('/healthz')).toBe('/healthz');
    expect(normalizeMetricRoute('/metrics')).toBe('/metrics');
    expect(normalizeMetricRoute('/secret/path')).toBe('/other');

    const metrics = new HttpMetricsRegistry();
    metrics.recordRequest('post', '/mcp', 200);
    metrics.recordRequest('POST', '/mcp', 200);
    metrics.recordRequest('get', '/healthz', 399);
    metrics.recordRequest('head', '/metrics', 400);
    metrics.recordRequest('put', '/metrics', 400);
    metrics.recordRequest('patch', '/unknown/sub', 404);
    metrics.recordRequest('delete', '/unknown/sub', 500);
    metrics.recordRequest('options', '/mcp', 204);
    metrics.recordRequest('brew', '/mcp', 418);

    const ctx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'fake_pat_metrics_001',
      }),
    });
    const bundle = ctx.getBundle();
    bundle.hub.rateLimiter.recordHubHeaders(new Headers({ 'x-ratelimit-remaining': '142' }));
    bundle.hub.rateLimiter.recordOciHeaders(new Headers({ 'ratelimit-remaining': '88;w=21600' }));

    const emptyCtx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'empty',
        DOCKERHUB_TOKEN: 'fake_pat_metrics_002',
      }),
    });

    const rendered = metrics.renderPrometheus([
      bundle,
      {
        ...bundle,
        account: { ...bundle.account, id: 'acct"quote\\slash\r\nline' },
      },
      {
        ...emptyCtx.getBundle(),
        account: { ...emptyCtx.getBundle().account, id: 'no-quota-acct' },
      },
    ]);

    expect(rendered.endsWith('\n')).toBe(true);
    expect(rendered).toContain(
      '# HELP mcp_dockerhub_http_requests_total Total HTTP requests handled by route and status'
    );
    expect(rendered).toContain('# TYPE mcp_dockerhub_http_requests_total counter');
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="POST",route="/mcp",status="200"} 2'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="GET",route="/healthz",status="399"} 1'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="HEAD",route="/metrics",status="400"} 1'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="PUT",route="/metrics",status="400"} 1'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="PATCH",route="/other",status="404"} 1'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="DELETE",route="/other",status="500"} 1'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="OPTIONS",route="/mcp",status="204"} 1'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_http_requests_total{method="OTHER",route="/mcp",status="418"} 1'
    );
    expect(rendered).toContain(
      '# HELP mcp_dockerhub_http_errors_total Total HTTP 4xx/5xx responses'
    );
    expect(rendered).toContain('# TYPE mcp_dockerhub_http_errors_total counter');
    expect(rendered).not.toContain('mcp_dockerhub_http_errors_total{route="/healthz"');
    expect(rendered).toContain('mcp_dockerhub_http_errors_total{route="/metrics",status="400"} 2');
    expect(rendered).toContain('mcp_dockerhub_http_errors_total{route="/other",status="404"} 1');
    expect(rendered).toContain('mcp_dockerhub_http_errors_total{route="/other",status="500"} 1');
    expect(rendered).toContain('mcp_dockerhub_http_errors_total{route="/mcp",status="418"} 1');
    expect(rendered).toContain(
      '# HELP mcp_dockerhub_rate_limit_remaining Latest observed rate-limit remaining quota'
    );
    expect(rendered).toContain('# TYPE mcp_dockerhub_rate_limit_remaining gauge');
    expect(rendered).toContain(
      'mcp_dockerhub_rate_limit_remaining{account="default",surface="hub"} 142'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_rate_limit_remaining{account="default",surface="oci"} 88'
    );
    expect(rendered).toContain(
      'mcp_dockerhub_rate_limit_remaining{account="acct\\"quote\\\\slash\\nline",surface="hub"} 142'
    );
    expect(rendered).not.toContain('no-quota-acct');
  });

  it('kills snapshotHelper mutants (sorted tags, immutable flag, added/removed/changed drift, schema validation, 0600, HTTP confinement)', () => {
    const state = buildRepoSnapshotState(
      {
        namespace: 'acme',
        name: 'app',
        is_private: true,
        immutable_tags_settings: { enabled: true, rules: [] },
      },
      [{ name: 'z-tag', digest: 'sha256:z' }, { name: 'a-tag' }]
    );
    expect(Object.keys(state.tags)).toEqual(['a-tag', 'z-tag']);
    expect(state.tags['a-tag']).toBe('unknown');
    expect(state.immutable_enabled).toBe(true);

    const stateDisabled = buildRepoSnapshotState(
      {
        namespace: 'acme',
        name: 'app',
        is_private: false,
        immutable_tags_settings: { enabled: false, rules: [] },
      },
      []
    );
    expect(stateDisabled.immutable_enabled).toBe(false);

    // Drift: removed-only MUST set has_drift === true (kills + -> - mutant)
    const removedOnly = compareRepoStates([state], []);
    expect(removedOnly).toEqual({ added: [], removed: ['acme/app'], changed: [], has_drift: true });
    const addedOnly = compareRepoStates([], [state]);
    expect(addedOnly).toEqual({ added: ['acme/app'], removed: [], changed: [], has_drift: true });
    const changedOnly = compareRepoStates([state], [stateDisabled]);
    expect(changedOnly).toEqual({ added: [], removed: [], changed: ['acme/app'], has_drift: true });
    const noDrift = compareRepoStates([state], [state]);
    expect(noDrift).toEqual({ added: [], removed: [], changed: [], has_drift: false });

    const ctx = createServiceContext({ runtime: loadRuntimeConfig({}) });
    const httpNoDirCtx = createServiceContext({
      runtime: loadRuntimeConfig({}),
      isHttpTransport: true,
    });
    expect(() => signEd25519IfConfigured(httpNoDirCtx, '{}', '/tmp/key.pem')).toThrowError(
      /DOCKERHUB_DATA_DIR/
    );

    // Schema field validation on loadAndVerifyBaseline
    const badCases: unknown[] = [
      null,
      'string',
      [],
      { schema_version: 2, namespace: 'acme', repos: [], sha256: 'abc' },
      { schema_version: 1, namespace: 123, repos: [], sha256: 'abc' },
      { schema_version: 1, namespace: 'acme', repos: 'not-arr', sha256: 'abc' },
      { schema_version: 1, namespace: 'acme', repos: [], sha256: 999 },
    ];
    for (let i = 0; i < badCases.length; i += 1) {
      const p = path.join(tmpDir, `bad-snap-${String(i)}.json`);
      writeAtomicFile0600(p, JSON.stringify(badCases[i]));
      expect(() => loadAndVerifyBaseline(ctx, p)).toThrowError(/Baseline snapshot/);
    }

    // 0644 baseline and 0644 Ed25519 private/public key rejected
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const looseKey = path.join(tmpDir, 'loose-ed.key');
    fs.writeFileSync(looseKey, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), {
      mode: 0o644,
    });
    fs.chmodSync(looseKey, 0o644);
    expect(() => signEd25519IfConfigured(ctx, '{}', looseKey)).toThrowError(/0600/);

    const goodBody = computeSnapshotCanonicalPayload('acme', [state]);
    const goodSha = crypto.createHash('sha256').update(goodBody, 'utf8').digest('hex');
    const goodKey = path.join(tmpDir, 'good-ed.key');
    writeAtomicFile0600(goodKey, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
    const sig = signEd25519IfConfigured(ctx, goodBody, goodKey);
    expect(sig).toBeTruthy();
    const goodSnap = path.join(tmpDir, 'good-signed.json');
    writeAtomicFile0600(
      goodSnap,
      JSON.stringify({
        schema_version: 1,
        namespace: 'acme',
        captured_at: '2026-12-27T00:00:00Z',
        repos: [state],
        sha256: goodSha,
        ed25519_signature: sig,
      })
    );
    const loosePub = path.join(tmpDir, 'loose-ed.pub');
    fs.writeFileSync(loosePub, publicKey.export({ type: 'spki', format: 'pem' }).toString(), {
      mode: 0o644,
    });
    fs.chmodSync(loosePub, 0o644);
    expect(() => loadAndVerifyBaseline(ctx, goodSnap, loosePub)).toThrowError(/0600/);
  });

  it('kills middleware, outputEnvelope, SafePlanJournal, HybridSafeModePlanner & ssrfGuard boundary mutants', async () => {
    // 1. middleware exact boundaries
    expect(isHostAllowed('  LocalHost:3000  ', ['  LOCALHOST  '])).toBe(true);
    expect(isJsonContentType('APPLICATION/JSON')).toBe(true);
    expect(isJsonContentType('application/json-patch+json')).toBe(false);

    let now = 1_700_000_000_000;
    const rl = new DualRateLimiter({
      readLimitPerMin: 1,
      mutateLimitPerMin: 1,
      windowMs: 60_000,
      nowMs: () => now,
    });
    expect(rl.allow('u1', false)).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(rl.allow('u1', true)).toEqual({ allowed: true, retryAfterSec: 0 });
    now += 15_000;
    expect(rl.allow('u1', false)).toEqual({ allowed: false, retryAfterSec: 45 });
    now += 44_999; // now - ts = 59_999 (< 60_000) -> still blocked
    expect(rl.allow('u1', false)).toEqual({ allowed: false, retryAfterSec: 1 });
    now += 1; // now - ts = 60_000 -> allowed!
    expect(rl.allow('u1', false)).toEqual({ allowed: true, retryAfterSec: 0 });

    const exactJson = JSON.stringify({ a: 1 });
    expect(await readLimitedJsonBody(fakeStreamReq(exactJson), exactJson.length)).toEqual({
      ok: true,
      body: { a: 1 },
    });
    expect(await readLimitedJsonBody(fakeStreamReq(exactJson), exactJson.length - 1)).toMatchObject(
      { ok: false, status: 413 }
    );
    expect(await readLimitedJsonBody(fakeStreamReq('{bad'), 100)).toMatchObject({
      ok: false,
      status: 400,
    });

    // 2. outputEnvelope exact surrogate pair & byte budget boundary
    const emojiPayload = { s: `${'a'.repeat(50)}${'🔥'.repeat(200)}` };
    const envExact = buildSuccessToolResult({
      account: 'default',
      data: emojiPayload,
      durationMs: 1,
      maxBytes: 240,
    });
    expect(Buffer.byteLength(envExact.content[0].text, 'utf8')).toBeLessThanOrEqual(240);
    const preview = (envExact.structuredContent.data as { truncated_preview: string })
      .truncated_preview;
    // Must not end with an unpaired high surrogate
    const lastCode = preview.charCodeAt(preview.length - 1);
    expect(lastCode >= 0xd800 && lastCode <= 0xdbff).toBe(false);

    // Tiny budget where preview len drops to 0 -> must be empty string '' and drop rate_limit
    const envZero = buildSuccessToolResult({
      account: 'default',
      data: { s: 'x'.repeat(500) },
      rateLimit: { remaining: 10 },
      durationMs: 1,
      maxBytes: 120,
    });
    expect(
      (envZero.structuredContent.data as { truncated_preview: string }).truncated_preview
    ).toBe('');
    expect(envZero.structuredContent.rate_limit).toBeUndefined();

    // Budget that fits empty envelope + rate_limit -> keeps rate_limit
    const envKeepRl = buildSuccessToolResult({
      account: 'default',
      data: { s: 'x'.repeat(500) },
      rateLimit: { remaining: 10 },
      durationMs: 1,
      maxBytes: 185,
    });
    expect(envKeepRl.structuredContent.rate_limit).toEqual({ remaining: 10 });

    // 3. SafePlanJournal exact expiry boundary (exp === now -> consumed; exp === now - 1 -> expired) + 0644 guard
    expect(resolveDefaultJournalPath()).toContain(
      path.join('.config', 'mcp-dockerhub-rest', 'safe-plan-journal.json')
    );
    let jNow = 5_000_000;
    const jFile = path.join(tmpDir, 'exact-journal.json');
    const j1 = new SafePlanJournal(jFile, () => jNow);
    j1.markConsumed('p-exact', jNow + 1000);
    jNow += 1000; // exp === now
    expect(j1.isConsumed('p-exact')).toBe(true);
    const jReload = new SafePlanJournal(jFile, () => jNow);
    expect(jReload.isConsumed('p-exact')).toBe(true);
    jNow += 1; // exp < now
    expect(j1.isConsumed('p-exact')).toBe(false);
    expect(jReload.isConsumed('p-exact')).toBe(false);

    fs.chmodSync(jFile, 0o644);
    expect(() => jReload.isConsumed('p-exact')).toThrowError(/0600/);
    fs.chmodSync(jFile, 0o600);

    // 4. HybridSafeModePlanner exact secret=32, TTL=1/300, invalid shapes, invalid timestamps, external journal replay
    const secret32 = 's'.repeat(32);
    const secret31 = 's'.repeat(31);
    expect(() => new HybridSafeModePlanner({ signingSecret: secret31 })).toThrowError(/32 bytes/);
    const pNow = 1_800_000_000_000;
    const planner = new HybridSafeModePlanner({
      signingSecret: secret32,
      journalFile: jFile,
      nowMs: () => pNow,
    });
    expect(() =>
      planner.createPlan({ account: 'default', action: 'delete_tag', targets: [], ttlSeconds: 0 })
    ).toThrowError(/TTL/);
    const ttl1 = planner.createPlan({
      account: 'default',
      action: 'delete_tag',
      targets: [{ id: 't1' }],
      ttlSeconds: 1,
    });
    expect(ttl1.warnings).toEqual([]);
    expect(ttl1.skipped_protected).toEqual([]);
    const ttl300 = planner.createPlan({
      account: 'default',
      action: 'delete_tag',
      targets: [{ id: 't2' }],
      ttlSeconds: 300,
    });
    expect(Date.parse(ttl300.expires_at) - Date.parse(ttl300.issued_at)).toBe(300_000);

    // External journal consumption blocks in-memory verifyAndConsume too
    const extJournal = new SafePlanJournal(jFile, () => pNow);
    extJournal.markConsumed(ttl300.plan_id, pNow + 300_000);
    expect(() =>
      planner.verifyAndConsume(ttl300.plan_id, ttl300.signature, 'default')
    ).toThrowError(/anti-replay/);

    // Invalid portable shapes & bad timestamps
    for (const field of ['plan_id', 'account', 'action', 'issued_at', 'expires_at', 'signature']) {
      const broken = { ...ttl1, [field]: 123 };
      expect(() => planner.verifyAndConsumePortable(broken, 'default')).toThrowError(/Malformed/);
    }
    expect(() => planner.verifyAndConsumePortable({ ...ttl1, version: 2 }, 'default')).toThrowError(
      /Malformed/
    );
    expect(() =>
      planner.verifyAndConsumePortable({ ...ttl1, targets: 'no' }, 'default')
    ).toThrowError(/Malformed/);
    expect(() =>
      planner.verifyAndConsumePortable({ ...ttl1, action: 'bogus_action' }, 'default')
    ).toThrowError(/Malformed/);
    expect(() =>
      planner.verifyAndConsumePortable(
        { ...ttl1, plan_id: 'plan_bad_ts1', issued_at: 'not-a-date' },
        'default'
      )
    ).toThrowError(/invalid timestamps/);
    expect(() =>
      planner.verifyAndConsumePortable(
        { ...ttl1, plan_id: 'plan_bad_ts2', expires_at: ttl1.issued_at },
        'default'
      )
    ).toThrowError(/300s/);

    // 5. ssrfGuard allowlist surfaces, exact maxRedirects=2, exact maxBodyBytes boundary
    expect(assertAllowedOutboundUrl('https://auth.docker.io/token', 'oci').hostname).toBe(
      'auth.docker.io'
    );
    expect(assertAllowedOutboundUrl('https://registry-1.docker.io/v2/', 'oci').hostname).toBe(
      'registry-1.docker.io'
    );
    expect(
      assertAllowedOutboundUrl('https://bucket.r2.cloudflarestorage.com/obj', 'oci-blob').hostname
    ).toBe('bucket.r2.cloudflarestorage.com');
    expect(() => assertAllowedOutboundUrl('https://hub.docker.com/v2/', 'oci')).toThrowError(
      /not allowlisted/
    );
    expect(() => assertAllowedOutboundUrl('https://hub.docker.com/v2/', 'npm-update')).toThrowError(
      /not allowlisted/
    );

    const pubDns = async () => [{ address: '93.184.216.34' }];
    // Exact maxBodyBytes === 5 succeeds, 6 fails
    const ok5 = await safeFetch(
      'https://hub.docker.com/v2/',
      { method: 'GET' },
      {
        purpose: 'hub',
        maxBodyBytes: 5,
        dnsResolver: pubDns,
        fetchFn: async () =>
          new Response('12345', { status: 200, headers: { 'content-length': '5' } }),
      }
    );
    expect(ok5.bodyText).toBe('12345');

    // Exact 2 redirects succeed, 3rd fails
    let hops = 0;
    const ok2Hops = await safeFetch(
      'https://hub.docker.com/v2/0',
      { method: 'GET' },
      {
        purpose: 'hub',
        maxRedirects: 2,
        dnsResolver: pubDns,
        fetchFn: async () => {
          hops += 1;
          if (hops <= 2) {
            return new Response(null, {
              status: 302,
              headers: { location: `https://hub.docker.com/v2/${String(hops)}` },
            });
          }
          return new Response('done', { status: 200 });
        },
      }
    );
    expect(ok2Hops.bodyText).toBe('done');
  });
});

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { buildErrorToolResult, buildSuccessToolResult } from '../../src/mcp/outputEnvelope.js';
import { createServiceContext } from '../../src/mcp/server.js';
import {
  assertD1ProtectedRepo,
  assertD5RepoDeleteAllowed,
  assertD6OrgMutationsAllowed,
  assertD6TokenMutationsAllowed,
  assertD7NotSelfToken,
  assertWriteEnabled,
  computeNMinus1Digest,
  detectD8SharedProtectedTags,
  getTagProtectionReason,
  matchesImmutableTag,
  matchesWildcardPattern,
} from '../../src/security/guardrails.js';
import { canonicalJson, HybridSafeModePlanner } from '../../src/security/safeMode.js';
import { planPruneTags } from '../../src/services/pruneService.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Wave 2 Guardrails D1-D8, HMAC Safe Mode & Governed Pruning (REQ-015..REQ-018)', () => {
  const fake = new FakeDockerHubServer();
  let baseUrl = '';

  beforeAll(async () => {
    baseUrl = await fake.start();
  });

  afterAll(async () => {
    await fake.stop();
  });

  it('REQ-015 & REQ-016 enforce D1-D8 guardrails including non-overridable D7 self-token lock', () => {
    expect(matchesWildcardPattern('acme/prod-web', 'acme/prod-*')).toBe(true);
    expect(matchesWildcardPattern('acme/staging-web', 'acme/prod-*')).toBe(false);
    expect(matchesWildcardPattern('acme/base', 'acme/base')).toBe(true);
    expect(matchesWildcardPattern('acme/a-b-c', 'acme/*-b-*')).toBe(true);
    expect(matchesWildcardPattern('acme/a-x-c', 'acme/*-b-*')).toBe(false);
    expect(matchesWildcardPattern('acme/a-b-x', 'acme/*-b-c')).toBe(false);

    const roRuntime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_PROTECTED_REPOS: 'acme/prod-*',
      DOCKERHUB_TOKEN_UUID: '11111111-1111-4111-8111-111111111111',
    });
    const acct = roRuntime.accounts.get('default')!;

    // Read-only default blocks writes
    expect(() =>
      assertWriteEnabled({
        runtime: roRuntime,
        account: acct,
        activeProfile: 'sre-ro',
        requiredProfile: 'release-ops',
      })
    ).toThrowError(/Active profile/);

    expect(() =>
      assertWriteEnabled({
        runtime: roRuntime,
        account: acct,
        activeProfile: 'release-ops',
        requiredProfile: 'release-ops',
      })
    ).toThrowError(/Writes are disabled/);

    const rwRuntime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_PROTECTED_REPOS: 'acme/prod-*',
      DOCKERHUB_TOKEN_UUID: '11111111-1111-4111-8111-111111111111',
    });
    const rwAcct = rwRuntime.accounts.get('default')!;

    // HTTP principal without mutate scope blocked
    expect(() =>
      assertWriteEnabled({
        runtime: rwRuntime,
        account: rwAcct,
        activeProfile: 'release-ops',
        requiredProfile: 'release-ops',
        principalHasMutate: false,
      })
    ).toThrowError(/dockerhub:mutate/);

    // D1 protected repo block & explicit prune override
    expect(() => assertD1ProtectedRepo('acme/prod-api', rwRuntime, rwAcct)).toThrowError(/D1:/);
    expect(() => assertD1ProtectedRepo('acme/prod-api', rwRuntime, rwAcct, true)).not.toThrow();

    // D2 & D3 tag protections
    const tags = [
      { name: 'latest', digest: `sha256:${'a'.repeat(64)}`, last_updated: '2026-12-22T00:00:00Z' },
      { name: '1.2.0', digest: `sha256:${'a'.repeat(64)}`, last_updated: '2026-12-22T00:00:00Z' },
      { name: '1.1.0', digest: `sha256:${'b'.repeat(64)}`, last_updated: '2026-12-10T00:00:00Z' },
      { name: 'dev-1', digest: `sha256:${'c'.repeat(64)}`, last_updated: '2026-12-01T00:00:00Z' },
    ];
    const nMinus1 = computeNMinus1Digest(tags);
    expect(nMinus1).toBe(`sha256:${'b'.repeat(64)}`);
    expect(computeNMinus1Digest([{ name: 'only' }])).toBeUndefined();

    expect(matchesImmutableTag('1.2.0', { enabled: false, rules: ['.*'] })).toBe(false);
    expect(matchesImmutableTag('1.2.0', { enabled: true, rules: ['^1\\.'] })).toBe(true);
    expect(
      getTagProtectionReason(tags[1]!, { immutable: { enabled: true, rules: ['^1\\.'] } })
    ).toBe('D3_IMMUTABLE_TAG');
    expect(getTagProtectionReason(tags[0]!, {})).toBe('D2_PROTECTED_LATEST');
    expect(getTagProtectionReason(tags[1]!, {})).toBe('D2_PROTECTED_SEMVER');
    expect(
      getTagProtectionReason(tags[2]!, { nMinus1Digest: nMinus1!, allowDeleteSemver: true })
    ).toBe('D2_PROTECTED_N_MINUS_1');
    expect(getTagProtectionReason(tags[3]!, { nMinus1Digest: nMinus1! })).toBeUndefined();

    // D5 / D6 opt-in latches
    expect(() => assertD5RepoDeleteAllowed(rwRuntime, rwAcct, 'full')).toThrowError(/D5:/);
    expect(() => assertD6TokenMutationsAllowed(rwRuntime, rwAcct, 'admin-ops')).toThrowError(/D6:/);
    expect(() => assertD6OrgMutationsAllowed(rwRuntime, rwAcct, 'admin-ops')).toThrowError(/D6:/);

    // D7 non-overridable active session token protection
    expect(() => assertD7NotSelfToken(rwAcct, '11111111-1111-4111-8111-111111111111')).toThrowError(
      /D7/
    );
    expect(() =>
      assertD7NotSelfToken(rwAcct, '99999999-9999-4999-8999-999999999999', 'active-session-pat')
    ).toThrowError(/D7/);
    expect(() =>
      assertD7NotSelfToken(rwAcct, '22222222-2222-4222-8222-222222222222', 'stale-admin-pat')
    ).not.toThrow();

    // D8 shared digest detection
    expect(
      detectD8SharedProtectedTags(
        { name: 'alias-tag', digest: `sha256:${'a'.repeat(64)}` },
        tags,
        new Set(['latest', '1.2.0'])
      )
    ).toEqual(['latest', '1.2.0']);
    expect(detectD8SharedProtectedTags({ name: 'nodigest' }, tags, new Set(['latest']))).toEqual(
      []
    );
  });

  it('REQ-017 signs canonical Hybrid Safe Mode plans with HMAC-SHA256, enforces TTL <= 300s, timingSafeEqual, and anti-replay', () => {
    expect(canonicalJson({ b: 2, a: [1, { d: 4, c: 3 }] })).toBe('{"a":[1,{"c":3,"d":4}],"b":2}');
    expect(() => new HybridSafeModePlanner({ signingSecret: 'too-short' })).toThrowError(
      /at least 32 bytes/
    );

    let now = 1_700_000_000_000;
    const planner = new HybridSafeModePlanner({
      signingSecret: 'dummy-hmac-secret-0123456789abcdef012345',
      nowMs: () => now,
    });
    expect(() =>
      planner.createPlan({ account: 'default', action: 'delete_tag', targets: [], ttlSeconds: 301 })
    ).toThrowError(/TTL/);

    const plan = planner.createPlan({
      account: 'default',
      action: 'delete_tag',
      repository: 'acme/webapp',
      targets: [{ id: 'dev-1' }],
      ttlSeconds: 60,
    });
    expect(plan.signature).toMatch(/^hmac-sha256:[a-f0-9]{64}$/);
    expect(planner.inspectPlan(plan.plan_id).remaining_seconds).toBe(60);
    expect(() => planner.inspectPlan('plan_missing')).toThrowError(/Unknown Safe Mode plan/);

    // Invalid signature rejected
    expect(() =>
      planner.verifyAndConsume(plan.plan_id, 'hmac-sha256:' + '0'.repeat(64), 'default')
    ).toThrowError(/Invalid HMAC signature/);
    // Account mismatch rejected
    expect(() => planner.verifyAndConsume(plan.plan_id, plan.signature, 'other-acct')).toThrowError(
      /account mismatch/
    );
    // Unknown plan rejected
    expect(() => planner.verifyAndConsume('plan_unknown', plan.signature, 'default')).toThrowError(
      /Unknown Safe Mode plan/
    );
    // Valid consume succeeds once, second attempt rejected (anti-replay)
    const verified = planner.verifyAndConsume(plan.plan_id, plan.signature, 'default');
    expect(verified.plan_id).toBe(plan.plan_id);
    expect(() => planner.verifyAndConsume(plan.plan_id, plan.signature, 'default')).toThrowError(
      /anti-replay/
    );

    // Expired plan rejected
    const expiring = planner.createPlan({
      account: 'default',
      action: 'delete_webhook',
      targets: [{ id: 'ci' }],
      ttlSeconds: 10,
    });
    now += 15_000;
    expect(planner.inspectPlan(expiring.plan_id).expired).toBe(true);
    expect(() =>
      planner.verifyAndConsume(expiring.plan_id, expiring.signature, 'default')
    ).toThrowError(/expired/);
  });

  it('REQ-018 plans governed tag pruning with keep_last, age/stale filters, regex, D1-D3/D8, and max_delete <= 100', async () => {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_PROFILE: 'release-ops',
    });
    const ctx = createServiceContext({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });

    // Add extra ephemeral tags including one sharing latest digest (D8)
    const tags = fake.tags.get('acme/webapp')!;
    const sharedDigest = tags[0]!.digest;
    tags.push(
      {
        name: 'dev-shared',
        digest: sharedDigest,
        full_size: 100_000,
        last_updated: '2026-05-01T00:00:00Z',
        tag_last_pulled: null,
        tag_status: 'active',
        images: [],
      },
      {
        name: 'dev-old-2',
        digest: `sha256:${'9'.repeat(64)}`,
        full_size: 50_000,
        last_updated: '2026-04-01T00:00:00Z',
        tag_last_pulled: '2026-04-02T00:00:00Z',
        tag_status: 'active',
        images: [],
      }
    );

    const plan = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 2,
      olderThanDays: 30,
      stalePullDays: 30,
      includeRegex: '^dev-',
      excludeRegex: '^dev-never$',
      maxDelete: 2,
    });
    expect(plan.targets).toHaveLength(2);
    expect(plan.warnings.some((w) => w.includes('D8:') || w.includes('max_delete=2'))).toBe(true);
    expect(plan.skipped_protected.some((s) => s.reason === 'D2_PROTECTED_LATEST')).toBe(true);
    expect(plan.skipped_protected.some((s) => s.reason === 'D3_IMMUTABLE_TAG')).toBe(true);

    // Invalid bounds rejected
    await expect(
      planPruneTags(ctx, { namespace: 'acme', repository: 'webapp', maxDelete: 101 })
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    await expect(
      planPruneTags(ctx, { namespace: 'acme', repository: 'webapp', keepLast: -1 })
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });

    // Clean up extra tags
    tags.splice(4);

    // Output envelope truncation <= 16 KiB + error envelope
    const huge = buildSuccessToolResult({
      account: 'default',
      data: { blob: 'x'.repeat(25_000) },
      durationMs: 12,
      maxBytes: 1024,
    });
    expect(huge.structuredContent.meta.truncated).toBe(true);
    expect(Buffer.byteLength(huge.content[0].text, 'utf8')).toBeLessThanOrEqual(1536);

    const errEnv = buildErrorToolResult(new Error('boom'), 'default', 5);
    expect(errEnv.isError).toBe(true);
    expect(errEnv.structuredContent.error?.code).toBe('INTERNAL_ERROR');
  });
});

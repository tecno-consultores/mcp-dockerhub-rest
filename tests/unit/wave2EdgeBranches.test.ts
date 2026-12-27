// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { buildSuccessToolResult } from '../../src/mcp/outputEnvelope.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { diffNamespaceState } from '../../src/services/complianceService.js';
import { getImmutableTags } from '../../src/services/immutableService.js';
import { auditSecurityPosture } from '../../src/services/postureService.js';
import { planPruneTags } from '../../src/services/pruneService.js';
import {
  createRepository,
  listRepositories,
  planDeleteRepository,
  setRepositoryPrivacy,
} from '../../src/services/repoService.js';
import { executeSafePlan } from '../../src/services/safePlanExecutor.js';
import { compareTags, listTags, planDeleteTag } from '../../src/services/tagService.js';
import {
  listAuditLogs,
  listOrgGroups,
  listOrgMembers,
  manageRepoGroupAccess,
  planRevokeAccessToken,
} from '../../src/services/tokenOrgService.js';
import { getWebhookHistory, listWebhooks } from '../../src/services/webhookService.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Wave 2 Service Edge Branches & Partial-Data Safety (REQ-012..REQ-020)', () => {
  const fake = new FakeDockerHubServer();
  let baseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    baseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-w2-'));
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function makeFullCtx(envExtra: Record<string, string> = {}) {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'full',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_ALLOW_REPO_DELETE: 'true',
      DOCKERHUB_ALLOW_TOKEN_MUTATIONS: 'true',
      DOCKERHUB_ALLOW_ORG_MUTATIONS: 'true',
      ...envExtra,
    });
    return createServiceContext({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });
  }

  it('REQ-012 & REQ-013 exercise repo/tag/immutable/prune edge branches', async () => {
    const ctx = makeFullCtx();

    // outputEnvelope with undefined data
    expect(
      buildSuccessToolResult({ account: 'default', data: undefined, durationMs: 0 })
        .structuredContent.data
    ).toBeNull();

    // Repo with missing immutable_tags_settings & confirmSlug mismatch
    fake.repos.set('acme/sparse-repo', {
      namespace: 'acme',
      name: 'sparse-repo',
      description: '',
      full_description: '',
      is_private: true,
      star_count: undefined as any,
      pull_count: undefined as any,
      last_updated: '2026-12-01T00:00:00Z',
      immutable_tags_settings: undefined as any,
    });
    fake.tags.set('acme/sparse-repo', [
      {
        name: 'only-tag',
        digest: undefined as any,
        full_size: undefined as any,
        last_updated: '2026-12-23T23:00:00Z',
        tag_last_pulled: '2026-12-23T23:30:00Z',
        tag_status: 'active',
        images: undefined as any,
      },
    ]);

    expect((await getImmutableTags(ctx, 'acme', 'sparse-repo')).enabled).toBe(false);
    expect((await listRepositories(ctx, 'acme')).items.some((r) => r.name === 'sparse-repo')).toBe(
      true
    );
    expect((await listTags(ctx, 'acme', 'sparse-repo')).items[0]?.size_mb).toBe(0);
    // Test pull_count undefined in setRepositoryPrivacy & planDeleteRepository
    const sparsePubPlan = await setRepositoryPrivacy(ctx, {
      namespace: 'acme',
      repository: 'sparse-repo',
      isPrivate: false,
    });
    expect(sparsePubPlan.mode).toBe('SAFE_PLAN_REQUIRED');
    const sparseDelPlan = await planDeleteRepository(ctx, {
      namespace: 'acme',
      repository: 'sparse-repo',
      confirmSlug: 'acme/sparse-repo',
    });
    expect(sparseDelPlan.targets[0]?.metadata?.['pull_count']).toBe(0);
    const sparseTagDelPlan = await planDeleteTag(ctx, {
      namespace: 'acme',
      repository: 'sparse-repo',
      tag: 'only-tag',
    });
    expect(sparseTagDelPlan.estimated_reclaim_bytes).toBe(0);
    await expect(
      planDeleteRepository(ctx, {
        namespace: 'acme',
        repository: 'sparse-repo',
        confirmSlug: 'wrong/slug',
      })
    ).rejects.toThrowError(/confirmSlug/);

    // createRepository explicit isPrivate=false
    const pubCreated = await createRepository(ctx, {
      namespace: 'acme',
      name: 'explicit-pub',
      isPrivate: false,
    });
    expect(pubCreated.is_private).toBe(false);
    fake.repos.delete('acme/explicit-pub');
    fake.tags.delete('acme/explicit-pub');

    // planDeleteTag on deletable unique tag + deletable D8 shared-digest tag + execute delete_tag
    const tags = fake.tags.get('acme/webapp')!;
    tags.push(
      {
        name: 'del-unique',
        digest: `sha256:${'4'.repeat(64)}`,
        full_size: 2048,
        last_updated: '2026-01-01T00:00:00Z',
        tag_last_pulled: '2026-01-01T00:00:00Z',
        tag_status: 'active',
        images: [],
      },
      {
        name: 'del-shared-latest',
        digest: tags[0]!.digest,
        full_size: 4096,
        last_updated: '2026-12-23T00:00:00Z',
        tag_last_pulled: '2026-12-23T12:00:00Z',
        tag_status: 'active',
        images: [],
      }
    );

    const uniquePlan = await planDeleteTag(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      tag: 'del-unique',
    });
    expect(uniquePlan.targets).toHaveLength(1);
    expect(uniquePlan.estimated_reclaim_bytes).toBe(2048);

    const sharedPlan = await planDeleteTag(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      tag: 'del-shared-latest',
    });
    expect(sharedPlan.warnings[0]).toContain('SHARED_DIGEST_WITH_PROTECTED_TAG');
    expect(sharedPlan.estimated_reclaim_bytes).toBe(0);

    const execUnique = await executeSafePlan(ctx, {
      planId: uniquePlan.plan_id,
      signature: uniquePlan.signature,
    });
    expect(execUnique.results[0]?.status).toBe('DELETED');

    // Prune filters: keepLast POLICY_KEEP_LAST, olderThanDays false, stalePullDays false, excludeRegex, includeRegex, undefined full_size
    const pruneFresh = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'sparse-repo',
      keepLast: 0,
      olderThanDays: 30,
    });
    expect(pruneFresh.targets).toHaveLength(0);
    const pruneSparseInclude = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'sparse-repo',
      keepLast: 0,
      olderThanDays: 0,
    });
    expect(pruneSparseInclude.estimated_reclaim_bytes).toBe(0);

    const pruneFiltered = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 3,
      olderThanDays: 30,
      stalePullDays: 30,
      includeRegex: '^(?:del-|dev-)',
      excludeRegex: '^dev-2026',
      protectLatest: false,
      protectSemver: false,
      protectNMinus1: false,
    });
    expect(pruneFiltered.skipped_protected.some((s) => s.reason === 'POLICY_KEEP_LAST')).toBe(true);

    // compareTags same digest
    const sameCmp = await compareTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      baseRef: 'latest',
      targetRef: '1.2.0',
    });
    expect(sameCmp.same_digest).toBe(true);

    // Clean up temp tag and repo
    const idx = tags.findIndex((t) => t.name === 'del-shared-latest');
    if (idx >= 0) tags.splice(idx, 1);
    fake.repos.delete('acme/sparse-repo');
    fake.tags.delete('acme/sparse-repo');
  });

  it('REQ-014, REQ-017 & REQ-020 exercise token/webhook/org empty responses, account mismatch, and posture PASS branches', async () => {
    const ctx = makeFullCtx();

    // Token not in list -> fallback label + default permission in manageRepoGroupAccess
    const unknownRevoke = await planRevokeAccessToken(ctx, {
      tokenUuid: '44444444-4444-4444-8444-444444444444',
    });
    expect(unknownRevoke.targets[0]?.metadata?.['token_label']).toBe('unknown');

    const grantDefaultPerm = await manageRepoGroupAccess(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      groupId: 12,
      action: 'grant',
    });
    expect((grantDefaultPerm as Record<string, unknown>)['permission']).toBe('read');

    // Safe plan account mismatch on executeSafePlan + non-DockerHubError inside executor
    const otherPlan = ctx.planner.createPlan({
      account: 'other-account',
      action: 'delete_webhook',
      repository: 'acme/webapp',
      targets: [{ id: 'x' }],
    });
    await expect(
      executeSafePlan(ctx, { planId: otherPlan.plan_id, signature: otherPlan.signature })
    ).rejects.toMatchObject({ code: 'SAFE_PLAN_INVALID' });

    const brokenPlan = ctx.planner.createPlan({
      account: 'default',
      action: 'delete_tag',
      targets: [{ id: 'bad' }],
    });
    const brokenExec = await executeSafePlan(ctx, {
      planId: brokenPlan.plan_id,
      signature: brokenPlan.signature,
    });
    expect(brokenExec.partial_failure).toBe(true);
    expect(brokenExec.results[0]?.status).toBe('FAILED');

    // Revoke plan without token_label metadata + generic non-DockerHubError catch
    const noLabelRevoke = ctx.planner.createPlan({
      account: 'default',
      action: 'revoke_access_token',
      targets: [{ id: '99999999-9999-4999-8999-999999999999' }],
    });
    const noLabelRes = await executeSafePlan(ctx, {
      planId: noLabelRevoke.plan_id,
      signature: noLabelRevoke.signature,
    });
    expect(noLabelRes.results[0]?.status).toBe('REVOKED');

    const throwingCtx = createServiceContext({
      runtime: ctx.runtime,
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        fetchFn: async () => {
          throw new Error('non-hub-boom');
        },
      },
    });
    const errPlan = throwingCtx.planner.createPlan({
      account: 'default',
      action: 'delete_webhook',
      repository: 'acme/webapp',
      targets: [{ id: 'x' }],
    });
    const errExec = await executeSafePlan(throwingCtx, {
      planId: errPlan.plan_id,
      signature: errPlan.signature,
    });
    expect(errExec.partial_failure).toBe(true);
    expect(errExec.results[0]?.error).toContain('non-hub-boom');

    // Posture PASS branches: HUB-SEC-009 PASS (labels on 1.1.0), HUB-SEC-011/012 PASS (clean tokens), HUB-SEC-016 PASS (driftDetected=false), and OCI error fail-soft
    const origTokens = [...fake.accessTokens];
    fake.accessTokens.splice(1); // keep only active-session-pat which has expiry, no admin/delete, recent usage
    fake.repos.set('acme/labeled-app', {
      namespace: 'acme',
      name: 'labeled-app',
      description: 'Clean documented app',
      full_description: '# Clean Readme',
      is_private: true,
      star_count: 5,
      pull_count: 100,
      last_updated: '2026-12-23T00:00:00Z',
      immutable_tags_settings: { enabled: true, rules: ['^1\\.'] },
    });
    fake.tags.set('acme/labeled-app', [
      {
        name: '1.1.0',
        digest: `sha256:${'b'.repeat(64)}`,
        full_size: 1000,
        last_updated: '2026-12-23T00:00:00Z',
        tag_last_pulled: '2026-12-23T00:00:00Z',
        tag_status: 'active',
        images: [],
      },
      {
        name: '1.0.0',
        digest: `sha256:${'a'.repeat(64)}`,
        full_size: 1000,
        last_updated: '2026-12-20T00:00:00Z',
        tag_last_pulled: '2026-12-22T00:00:00Z',
        tag_status: 'active',
        images: [],
      },
    ]);
    fake.manifests.set('acme/labeled-app:1.1.0', fake.manifests.get('acme/webapp:1.1.0')!);

    const baselineSnap = path.join(tmpDir, 'clean-baseline.json');
    await diffNamespaceState(ctx, { namespace: 'acme', saveSnapshotPath: baselineSnap });

    const cleanAudit = await auditSecurityPosture(ctx, {
      namespace: 'acme',
      repository: 'labeled-app',
      baselineFile: baselineSnap,
    });
    const cleanByRule = new Map(cleanAudit.findings.map((f) => [f.ruleId, f.status]));
    expect(cleanByRule.get('HUB-SEC-009')).toBe('PASS');
    expect(cleanByRule.get('HUB-SEC-011')).toBe('PASS');
    expect(cleanByRule.get('HUB-SEC-012')).toBe('PASS');
    expect(cleanByRule.get('HUB-SEC-016')).toBe('PASS');

    // Trigger OCI error in safeFetchOciLatest
    fake.forceOciManifestStatus = 500;
    const ociErrAudit = await auditSecurityPosture(ctx, {
      namespace: 'acme',
      repository: 'labeled-app',
    });
    expect(ociErrAudit.findings.find((f) => f.ruleId === 'HUB-SEC-008')?.status).toBe('SKIPPED');
    fake.forceOciManifestStatus = 200;

    // Empty JSON responses on org/webhook/audit list endpoints
    const emptyResCtx = createServiceContext({
      runtime: loadRuntimeConfig({ DOCKERHUB_USERNAME: 'acme', DOCKERHUB_TOKEN: 'fake_pat_01' }),
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        fetchFn: async (url) => {
          if (url.includes('/v2/auth/token')) {
            return new Response(JSON.stringify({ token: 'fake.jwt.tok' }), { status: 200 });
          }
          if (url.includes('/webhooks') && !url.includes('/history')) {
            return new Response(JSON.stringify({ results: [{ slug: 'bare', name: 'bare' }] }), {
              status: 200,
            });
          }
          return new Response(JSON.stringify({}), { status: 200 });
        },
      },
    });
    expect((await listOrgGroups(emptyResCtx, 'acme')).items).toEqual([]);
    expect((await listOrgMembers(emptyResCtx, 'acme')).items).toEqual([]);
    expect((await listAuditLogs(emptyResCtx, 'acme')).items).toEqual([]);
    expect((await listWebhooks(emptyResCtx, 'acme', 'webapp')).items[0]?.webhooks).toEqual([]);
    expect(
      (
        await getWebhookHistory(emptyResCtx, {
          namespace: 'acme',
          repository: 'webapp',
          slug: 'bare',
        })
      ).items
    ).toEqual([]);

    // Also cover empty webhooks results
    const emptyWhCtx = createServiceContext({
      runtime: loadRuntimeConfig({ DOCKERHUB_USERNAME: 'acme', DOCKERHUB_TOKEN: 'fake_pat_01' }),
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        fetchFn: async (url) =>
          url.includes('/v2/auth/token')
            ? new Response(JSON.stringify({ token: 'fake.jwt.tok' }), { status: 200 })
            : new Response(JSON.stringify({}), { status: 200 }),
      },
    });
    expect((await listWebhooks(emptyWhCtx, 'acme', 'webapp')).items).toEqual([]);

    // Restore original tokens & remove temp repo
    fake.accessTokens.splice(0, fake.accessTokens.length, ...origTokens);
    fake.repos.delete('acme/labeled-app');
    fake.tags.delete('acme/labeled-app');
  });
});

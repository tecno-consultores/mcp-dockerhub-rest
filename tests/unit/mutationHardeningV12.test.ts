// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it, vi } from 'vitest';
import type { HubClient } from '../../src/client/hubClient.js';
import type { OciClient } from '../../src/client/ociClient.js';
import { loadRuntimeConfig, type AccountConfig } from '../../src/config/inventory.js';
import { buildErrorToolResult, buildSuccessToolResult } from '../../src/mcp/outputEnvelope.js';
import { AuditLogger } from '../../src/security/auditLog.js';
import { DockerHubError } from '../../src/security/errors.js';
import { HybridSafeModePlanner } from '../../src/security/safeMode.js';
import {
  evaluateAccountRules,
  evaluateRepoFindings,
  type RepoEvidence,
} from '../../src/services/postureRules.js';
import { executePortableSafePlan, executeSafePlan } from '../../src/services/safePlanExecutor.js';
import type {
  HubAccessTokenRecord,
  HubRepoRecord,
  HubTagRecord,
  ServiceContext,
} from '../../src/services/types.js';
import {
  createWebhook,
  getWebhookHistory,
  listWebhooks,
  planDeleteWebhook,
} from '../../src/services/webhookService.js';

const DAY_MS = 86_400_000;
const NOW_MS = Date.parse('2026-06-01T00:00:00Z');
const D1_DIGEST = `sha256:${'a'.repeat(64)}`;
const D2_DIGEST = `sha256:${'b'.repeat(64)}`;
const GIB = 1024 * 1024 * 1024;

function makeBaseRepo(
  overrides: Partial<HubRepoRecord> = {},
  omit: readonly ('description' | 'full_description' | 'immutable_tags_settings')[] = []
): HubRepoRecord {
  const base: Record<string, unknown> = {
    namespace: 'acme',
    name: 'webapp',
    is_private: true,
    description: 'Short description',
    full_description: 'Full README documentation.',
    immutable_tags_settings: { enabled: true, rules: ['^v.*$'] },
    ...overrides,
  };
  for (const key of omit) delete base[key];
  return base as unknown as HubRepoRecord;
}

function makeStubContext(
  options: {
    readonly env?: Record<string, string | undefined>;
    readonly hub?: Partial<HubClient>;
    readonly activeProfile?: ServiceContext['activeProfile'];
    readonly principalHasMutate?: boolean;
    readonly auditRecord?: ReturnType<typeof vi.fn>;
    readonly extraAccount?: AccountConfig;
  } = {}
): {
  readonly ctx: ServiceContext;
  readonly auditRecord: ReturnType<typeof vi.fn>;
  readonly planner: HybridSafeModePlanner;
} {
  const runtime = loadRuntimeConfig({
    DOCKERHUB_USERNAME: 'acme',
    DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_MUT_V12',
    DOCKERHUB_PROFILE: options.activeProfile ?? 'full',
    DOCKERHUB_ALLOW_WRITES: 'true',
    DOCKERHUB_ALLOW_REPO_DELETE: 'true',
    DOCKERHUB_ALLOW_TOKEN_MUTATIONS: 'true',
    DOCKERHUB_PLAN_SIGNING_SECRET: 'FAKE_TEST_ONLY_MUT_SIGNING_SECRET_32BYTES',
    ...options.env,
  });
  const baseAccount = runtime.accounts.get(runtime.defaultAccountId)!;
  const auditLogger = new AuditLogger();
  const auditRecord = options.auditRecord ?? vi.fn();
  auditLogger.record = auditRecord;
  const planner = new HybridSafeModePlanner({
    signingSecret: 'FAKE_TEST_ONLY_MUT_SIGNING_SECRET_32BYTES',
    nowMs: () => NOW_MS,
  });
  const hubStub = {
    getActiveTokenUuid: () => undefined,
    paginate: vi.fn(),
    post: vi.fn(),
    delete: vi.fn(),
    requestRaw: vi.fn(),
    ...options.hub,
  } as unknown as HubClient;
  const ociStub = {} as unknown as OciClient;
  const baseBundle = { account: baseAccount, hub: hubStub, oci: ociStub };
  const ctx: ServiceContext = {
    runtime,
    activeProfile: options.activeProfile ?? runtime.profile,
    planner,
    auditLogger,
    nowMs: () => NOW_MS,
    ...(options.principalHasMutate !== undefined
      ? { principalHasMutate: options.principalHasMutate }
      : {}),
    dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
    listBundles: () => [
      baseBundle,
      ...(options.extraAccount
        ? [{ account: options.extraAccount, hub: hubStub, oci: ociStub }]
        : []),
    ],
    getBundle: (accountId?: string) => {
      if (options.extraAccount && accountId === options.extraAccount.id) {
        return { account: options.extraAccount, hub: hubStub, oci: ociStub };
      }
      return baseBundle;
    },
  };
  return { ctx, auditRecord, planner };
}

describe('v1.2 Mutation Hardening — postureRules.ts (HUB-SEC-001..016)', () => {
  it('verifies exact ruleId, severity, status, target, and message across all repo rules & boundaries', () => {
    const emptyEv: RepoEvidence = {
      repo: makeBaseRepo(
        {
          description: '   ',
          full_description: '   ',
        },
        ['immutable_tags_settings']
      ),
      tags: [],
    };
    const emptyMap = new Map(evaluateRepoFindings(emptyEv, NOW_MS).map((f) => [f.ruleId, f]));
    expect(emptyMap.get('HUB-SEC-001')).toEqual({
      ruleId: 'HUB-SEC-001',
      severity: 'HIGH',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'No tags present to evaluate.',
    });
    expect(emptyMap.get('HUB-SEC-002')).toEqual({
      ruleId: 'HUB-SEC-002',
      severity: 'HIGH',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'Immutable tags metadata unavailable.',
    });
    expect(emptyMap.get('HUB-SEC-003')).toEqual({
      ruleId: 'HUB-SEC-003',
      severity: 'HIGH',
      status: 'PASS',
      target: 'dockerhub://acme/webapp',
      message: 'Repository is private.',
    });
    expect(emptyMap.get('HUB-SEC-004')).toEqual({
      ruleId: 'HUB-SEC-004',
      severity: 'HIGH',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'No tags present for N-1 digest check.',
    });
    expect(emptyMap.get('HUB-SEC-005')).toEqual({
      ruleId: 'HUB-SEC-005',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'No tags present to evaluate staleness.',
    });
    expect(emptyMap.get('HUB-SEC-006')).toEqual({
      ruleId: 'HUB-SEC-006',
      severity: 'MEDIUM',
      status: 'PASS',
      target: 'dockerhub://acme/webapp',
      message: 'Ephemeral tag count within threshold (0).',
    });
    expect(emptyMap.get('HUB-SEC-007')).toEqual({
      ruleId: 'HUB-SEC-007',
      severity: 'HIGH',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'Webhook inventory not accessible.',
    });
    expect(emptyMap.get('HUB-SEC-008')).toEqual({
      ruleId: 'HUB-SEC-008',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'No OCI manifest inspected.',
    });
    expect(emptyMap.get('HUB-SEC-009')).toEqual({
      ruleId: 'HUB-SEC-009',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'OCI image config unavailable for label inspection.',
    });
    expect(emptyMap.get('HUB-SEC-010')).toEqual({
      ruleId: 'HUB-SEC-010',
      severity: 'LOW',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'No OCI manifest inspected for attestations.',
    });
    expect(emptyMap.get('HUB-SEC-013')).toEqual({
      ruleId: 'HUB-SEC-013',
      severity: 'MEDIUM',
      status: 'WARN',
      target: 'dockerhub://acme/webapp',
      message: 'Repository missing description or full README.',
    });
    expect(emptyMap.get('HUB-SEC-014')).toEqual({
      ruleId: 'HUB-SEC-014',
      severity: 'LOW',
      status: 'SKIPPED',
      target: 'dockerhub://acme/webapp',
      message: 'No tags present for image size check.',
    });

    // Public clean repo + exact boundaries (90d pulled, 30d unpulled, 25 ephemeral, 1024 MiB, clean webhooks, full OCI)
    const boundaryTags: HubTagRecord[] = [
      {
        name: 'v1.2.0',
        digest: D1_DIGEST,
        full_size: GIB,
        last_updated: new Date(NOW_MS - DAY_MS).toISOString(),
        tag_last_pulled: new Date(NOW_MS - 90 * DAY_MS).toISOString(),
      },
      {
        name: '1.1.0',
        digest: D2_DIGEST,
        full_size: 1024,
        last_updated: new Date(NOW_MS - 30 * DAY_MS).toISOString(),
      },
      ...Array.from({ length: 25 }, (_, i) => ({
        name: `dev-${String(i)}`,
        digest: D1_DIGEST,
        full_size: 512,
        last_updated: new Date(NOW_MS - 2 * DAY_MS).toISOString(),
      })),
    ];
    const cleanPublicEv: RepoEvidence = {
      repo: makeBaseRepo({ is_private: false, name: 'docs-site' }),
      tags: boundaryTags,
      webhooks: [
        { slug: 'no-nested', name: 'empty' },
        {
          slug: 'ok',
          name: 'ok',
          webhooks: [{ name: 'p', hook_url: 'https://hooks.example.com/notify' }],
        },
      ],
      latestOci: {
        repository: 'acme/docs-site',
        reference: 'v1.2.0',
        digest: D1_DIGEST,
        mediaType: 'application/vnd.oci.image.index.v1+json',
        isMultiArch: true,
        totalSizeBytes: 200,
        platforms: [
          {
            os: 'linux',
            architecture: 'amd64',
            digest: D1_DIGEST,
            sizeBytes: 100,
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
          },
          {
            os: 'linux',
            architecture: 'arm64',
            digest: D2_DIGEST,
            sizeBytes: 100,
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
          },
        ],
        config: {
          labels: {
            'org.opencontainers.image.source': 'https://github.com/acme/docs',
            'org.opencontainers.image.revision': 'abcdef',
            'org.opencontainers.image.version': '1.2.0',
          },
          envKeys: [],
        },
        attestations: [
          {
            digest: D2_DIGEST,
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            source: 'referrers',
          },
        ],
      },
    };
    const passMap = new Map(evaluateRepoFindings(cleanPublicEv, NOW_MS).map((f) => [f.ruleId, f]));
    expect(passMap.get('HUB-SEC-001')).toMatchObject({
      status: 'PASS',
      severity: 'HIGH',
      message: 'Versioned tags present alongside latest.',
    });
    expect(passMap.get('HUB-SEC-002')).toMatchObject({
      status: 'PASS',
      severity: 'HIGH',
      message: 'Immutable tags policy is enabled.',
    });
    expect(passMap.get('HUB-SEC-003')).toMatchObject({
      status: 'PASS',
      severity: 'HIGH',
      message: 'Public repository has README and non-sensitive name.',
    });
    expect(passMap.get('HUB-SEC-004')?.status).toBe('PASS');
    expect(passMap.get('HUB-SEC-004')?.message).toContain(`(${D2_DIGEST.slice(0, 19)}...)`);
    expect(passMap.get('HUB-SEC-005')).toMatchObject({
      status: 'PASS',
      severity: 'MEDIUM',
      message: 'No stale tags detected.',
    });
    expect(passMap.get('HUB-SEC-006')).toMatchObject({
      status: 'PASS',
      severity: 'MEDIUM',
      message: 'Ephemeral tag count within threshold (25).',
    });
    expect(passMap.get('HUB-SEC-007')).toMatchObject({
      status: 'PASS',
      severity: 'HIGH',
      message: 'All configured webhooks use clean HTTPS URLs.',
    });
    expect(passMap.get('HUB-SEC-008')).toMatchObject({
      status: 'PASS',
      severity: 'MEDIUM',
      message: 'Multi-arch linux/amd64 + linux/arm64 manifest present.',
    });
    expect(passMap.get('HUB-SEC-009')).toMatchObject({
      status: 'PASS',
      severity: 'MEDIUM',
      message: 'Standard OCI image provenance labels present.',
    });
    expect(passMap.get('HUB-SEC-010')).toMatchObject({
      status: 'PASS',
      severity: 'LOW',
      message: '1 OCI attestation/referrer(s) found.',
    });
    expect(passMap.get('HUB-SEC-013')).toMatchObject({
      status: 'PASS',
      severity: 'MEDIUM',
      message: 'Repository short description and README present.',
    });
    expect(passMap.get('HUB-SEC-014')).toMatchObject({
      status: 'PASS',
      severity: 'LOW',
      message: 'All tag sizes are <= 1024 MiB.',
    });

    // Failing / warning boundaries (>90d, >30d unpulled, 26 ephemeral, >1024 MiB, bad webhooks, missing OCI labels/arch/attestations)
    const failTags: HubTagRecord[] = [
      {
        name: 'latest',
        digest: D1_DIGEST,
        full_size: GIB + 1,
        tag_last_pulled: new Date(NOW_MS - 90 * DAY_MS - 1).toISOString(),
      },
      {
        name: 'pr-unpulled',
        digest: D1_DIGEST,
        full_size: 100,
        last_updated: new Date(NOW_MS - 30 * DAY_MS - 1).toISOString(),
      },
      {
        name: 'bad-date',
        digest: D1_DIGEST,
        last_updated: 'not-a-date',
      },
      ...Array.from({ length: 25 }, (_, i) => ({
        name: `feature-${String(i)}`,
        digest: D1_DIGEST,
        last_updated: new Date(NOW_MS - DAY_MS).toISOString(),
      })),
    ];
    const failEv: RepoEvidence = {
      repo: makeBaseRepo({
        is_private: false,
        name: 'prod-core',
        description: 'Has desc',
        full_description: '   ',
        immutable_tags_settings: { enabled: false, rules: [] },
      }),
      tags: failTags,
      webhooks: [
        {
          slug: 'bad',
          name: 'bad',
          webhooks: [
            { name: 'h1', hook_url: 'http://hooks.example.com/a' },
            { name: 'h2', hook_url: 'https://user:pass@hooks.example.com/b' },
            { name: 'h3', hook_url: 'https://hooks.example.com/c?api_key=123' },
          ],
        },
      ],
      latestOci: {
        repository: 'acme/prod-core',
        reference: 'latest',
        digest: D1_DIGEST,
        mediaType: 'application/vnd.oci.image.manifest.v1+json',
        isMultiArch: false,
        totalSizeBytes: 100,
        platforms: [
          {
            os: 'linux',
            architecture: 'amd64',
            digest: D1_DIGEST,
            sizeBytes: 100,
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
          },
        ],
        config: {
          labels: { 'org.opencontainers.image.source': 'https://example.com' },
          envKeys: [],
        },
        attestations: [],
      },
    };
    const failMap = new Map(evaluateRepoFindings(failEv, NOW_MS).map((f) => [f.ruleId, f]));
    expect(failMap.get('HUB-SEC-001')).toMatchObject({
      status: 'FAIL',
      severity: 'HIGH',
      message: 'Repository relies on mutable tags without versioned releases.',
    });
    expect(failMap.get('HUB-SEC-002')).toMatchObject({
      status: 'FAIL',
      severity: 'HIGH',
      message: 'Immutable tags policy is disabled.',
    });
    expect(failMap.get('HUB-SEC-003')).toMatchObject({
      status: 'FAIL',
      severity: 'HIGH',
      message: 'Public repository matches sensitive pattern or lacks README.',
    });
    expect(failMap.get('HUB-SEC-004')).toMatchObject({
      status: 'FAIL',
      severity: 'HIGH',
      message: 'Missing distinct N-1 rollback digest (OPS-BACKUP-BEFORE-MUTATE-01).',
    });
    expect(failMap.get('HUB-SEC-005')).toMatchObject({
      status: 'WARN',
      severity: 'MEDIUM',
      message: '2 stale/unpulled tags detected.',
    });
    expect(failMap.get('HUB-SEC-006')).toMatchObject({
      status: 'WARN',
      severity: 'MEDIUM',
      message: '26 unpruned ephemeral tags (>25).',
    });
    expect(failMap.get('HUB-SEC-007')).toMatchObject({
      status: 'FAIL',
      severity: 'HIGH',
      message: '3 insecure webhook URL(s) detected.',
    });
    expect(failMap.get('HUB-SEC-008')).toMatchObject({
      status: 'WARN',
      severity: 'MEDIUM',
      message: 'Manifest lacks multi-arch linux/amd64 + linux/arm64 coverage.',
    });
    expect(failMap.get('HUB-SEC-009')).toMatchObject({
      status: 'WARN',
      severity: 'MEDIUM',
      message:
        'Missing OCI labels: org.opencontainers.image.revision, org.opencontainers.image.version.',
    });
    expect(failMap.get('HUB-SEC-010')).toMatchObject({
      status: 'WARN',
      severity: 'LOW',
      message: 'No OCI attestations or SBOM referrers detected.',
    });
    expect(failMap.get('HUB-SEC-013')).toMatchObject({
      status: 'WARN',
      severity: 'MEDIUM',
      message: 'Repository missing description or full README.',
    });
    expect(failMap.get('HUB-SEC-014')).toMatchObject({
      status: 'WARN',
      severity: 'LOW',
      message: 'One or more tags exceed 1024 MiB compressed threshold.',
    });

    // Public repo with non-sensitive name but missing README still fails HUB-SEC-003,
    // and public repo with sensitive name + valid README still fails HUB-SEC-003
    const pubNoReadme = new Map(
      evaluateRepoFindings(
        {
          repo: makeBaseRepo(
            {
              is_private: false,
              name: 'hello',
            },
            ['description', 'full_description']
          ),
          tags: [],
        },
        NOW_MS
      ).map((f) => [f.ruleId, f])
    );
    expect(pubNoReadme.get('HUB-SEC-003')?.status).toBe('FAIL');
    expect(pubNoReadme.get('HUB-SEC-013')?.status).toBe('WARN');

    const pubSensitive = new Map(
      evaluateRepoFindings(
        { repo: makeBaseRepo({ is_private: false, name: 'internal-api' }), tags: [] },
        NOW_MS
      ).map((f) => [f.ruleId, f])
    );
    expect(pubSensitive.get('HUB-SEC-003')?.status).toBe('FAIL');
  });

  it('verifies account rules HUB-SEC-011, 012, 015, 016 across SKIPPED, PASS, WARN, FAIL & boundaries', () => {
    const { ctx } = makeStubContext({
      env: { DOCKERHUB_ALLOW_WRITES: 'true', DOCKERHUB_PROTECTED_REPOS: '' },
    });
    const acct = ctx.runtime.accounts.get(ctx.runtime.defaultAccountId)!;

    // Undefined tokens & driftDetected, writes enabled without protectedRepos
    const baseRes = new Map(
      evaluateAccountRules({ ctx, account: acct, target: 'dockerhub://acme' }).map((f) => [
        f.ruleId,
        f,
      ])
    );
    expect(baseRes.get('HUB-SEC-011')).toEqual({
      ruleId: 'HUB-SEC-011',
      severity: 'HIGH',
      status: 'SKIPPED',
      target: 'dockerhub://acme',
      message: 'Access tokens not accessible for posture check.',
    });
    expect(baseRes.get('HUB-SEC-012')).toEqual({
      ruleId: 'HUB-SEC-012',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target: 'dockerhub://acme',
      message: 'Access tokens not accessible for inactivity check.',
    });
    expect(baseRes.get('HUB-SEC-015')).toEqual({
      ruleId: 'HUB-SEC-015',
      severity: 'HIGH',
      status: 'FAIL',
      target: 'dockerhub://acme',
      message: 'Writes enabled without DOCKERHUB_PROTECTED_REPOS configured for audited account.',
    });
    expect(baseRes.get('HUB-SEC-016')).toEqual({
      ruleId: 'HUB-SEC-016',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target: 'dockerhub://acme',
      message: 'No verified drift baseline provided.',
    });

    // Inactive old admin token ignored + active scoped token at exact 90d boundary + protected repo + no drift
    const safeTokens: HubAccessTokenRecord[] = [
      {
        uuid: 't-inactive',
        token_label: 'old-disabled',
        scopes: ['repo:admin'],
        is_active: false,
        last_used: new Date(NOW_MS - 200 * DAY_MS).toISOString(),
      },
      {
        uuid: 't-boundary',
        token_label: 'recent-ro',
        scopes: ['repo:read'],
        is_active: true,
        expires_at: new Date(NOW_MS + 30 * DAY_MS).toISOString(),
        last_used: new Date(NOW_MS - 90 * DAY_MS).toISOString(),
      },
      {
        uuid: 't-nodate',
        token_label: 'no-date-ro',
        scopes: ['repo:read'],
        is_active: true,
        expires_at: new Date(NOW_MS + 30 * DAY_MS).toISOString(),
      },
    ];
    const protectedAcct: AccountConfig = { ...acct, protectedRepos: ['acme/*'] };
    const passRes = new Map(
      evaluateAccountRules({
        ctx,
        account: protectedAcct,
        target: 'dockerhub://acme',
        tokens: safeTokens,
        driftDetected: false,
      }).map((f) => [f.ruleId, f])
    );
    expect(passRes.get('HUB-SEC-011')).toMatchObject({
      status: 'PASS',
      severity: 'HIGH',
      message: 'All active tokens have expiry and scoped permissions.',
    });
    expect(passRes.get('HUB-SEC-012')).toMatchObject({
      status: 'PASS',
      severity: 'MEDIUM',
      message: 'No stale access tokens >90 days detected.',
    });
    expect(passRes.get('HUB-SEC-015')).toMatchObject({
      status: 'PASS',
      severity: 'HIGH',
      message: 'Protected repository configuration is safe for current write mode.',
    });
    expect(passRes.get('HUB-SEC-016')).toMatchObject({
      status: 'PASS',
      severity: 'MEDIUM',
      message: 'Namespace matches verified canonical baseline snapshot.',
    });

    // Active token with delete scope + never-used created_at > 90d + driftDetected=true
    const riskyTokens: HubAccessTokenRecord[] = [
      {
        uuid: 't-del',
        token_label: 'del-tok',
        scopes: ['repo:delete'],
        is_active: true,
        expires_at: new Date(NOW_MS + 10 * DAY_MS).toISOString(),
        last_used: null,
        created_at: new Date(NOW_MS - 90 * DAY_MS - 1).toISOString(),
      },
    ];
    const roAcct: AccountConfig = { ...acct, allowWrites: false };
    const failRes = new Map(
      evaluateAccountRules({
        ctx,
        account: roAcct,
        target: 'dockerhub://acme',
        tokens: riskyTokens,
        driftDetected: true,
      }).map((f) => [f.ruleId, f])
    );
    expect(failRes.get('HUB-SEC-011')).toMatchObject({
      status: 'FAIL',
      severity: 'HIGH',
      message: 'Active token lacks expiry or has overly broad admin/delete scopes.',
    });
    expect(failRes.get('HUB-SEC-012')).toMatchObject({
      status: 'WARN',
      severity: 'MEDIUM',
      message: 'Inactive PAT/OAT unused for >90 days detected.',
    });
    expect(failRes.get('HUB-SEC-015')?.status).toBe('PASS');
    expect(failRes.get('HUB-SEC-016')).toMatchObject({
      status: 'FAIL',
      severity: 'MEDIUM',
      message: 'Namespace drift detected against verified baseline.',
    });
  });
});

describe('v1.2 Mutation Hardening — webhookService.ts', () => {
  it('covers listWebhooks option forms, getWebhookHistory, createWebhook trimming/audit/offline, and planDeleteWebhook', async () => {
    const paginate = vi.fn().mockResolvedValue({
      items: [
        {
          slug: 'ci-hook',
          name: 'CI Hook',
          webhooks: [
            { name: 'primary', hook_url: 'https://hooks.example.com/a?token=dckr_pat_SECRET999' },
          ],
        },
      ],
      totalCount: 2,
      truncated: true,
      nextPage: 'https://hub.docker.com/next',
    });
    const post = vi.fn().mockResolvedValue({
      slug: 'deploy-hook',
      name: 'Deploy Hook',
      webhooks: [{ name: 'Deploy Hook', hook_url: 'https://hooks.example.com/ok' }],
    });
    const extraAccount: AccountConfig = {
      id: 'acct-b',
      username: 'orgb',
      token: 'dckr_pat_FAKE_TEST_ONLY_B',
      accountType: 'organization',
      allowWrites: true,
      protectedRepos: [],
    };
    const { ctx, auditRecord } = makeStubContext({
      hub: { paginate, post },
      extraAccount,
      principalHasMutate: true,
    });

    // 1. listWebhooks default options, string account, object account+limit, object account-only
    const r1 = await listWebhooks(ctx, 'acme', 'app');
    expect(paginate).toHaveBeenLastCalledWith('/v2/repositories/acme/app/webhooks', {
      limit: 50,
      authRequired: true,
    });
    expect(r1.repository).toBe('acme/app');
    expect(r1.next_page).toBe('https://hub.docker.com/next');
    expect(r1.items[0]?.webhooks[0]?.name).toBe('primary');
    expect(r1.items[0]?.webhooks[0]?.hook_url).not.toContain('dckr_pat_SECRET999');

    await listWebhooks(ctx, 'acme', 'app', 'acct-b');
    expect(paginate).toHaveBeenLastCalledWith('/v2/repositories/acme/app/webhooks', {
      limit: 50,
      authRequired: true,
    });

    await listWebhooks(ctx, 'acme', 'app', { account: 'acct-b', limit: 12 });
    expect(paginate).toHaveBeenLastCalledWith('/v2/repositories/acme/app/webhooks', {
      limit: 12,
      authRequired: true,
    });

    await listWebhooks(ctx, 'acme', 'app', { account: 'acct-b' });
    expect(paginate).toHaveBeenLastCalledWith('/v2/repositories/acme/app/webhooks', {
      limit: 50,
      authRequired: true,
    });

    // 2. getWebhookHistory default & custom limit
    const h1 = await getWebhookHistory(ctx, {
      namespace: 'acme',
      repository: 'app',
      slug: 'ci-hook',
    });
    expect(paginate).toHaveBeenLastCalledWith(
      '/v2/repositories/acme/app/webhooks/ci-hook/history',
      {
        limit: 50,
        authRequired: true,
      }
    );
    expect(h1.repository).toBe('acme/app');
    expect(h1.next_page).toBe('https://hub.docker.com/next');

    await getWebhookHistory(ctx, {
      namespace: 'acme',
      repository: 'app',
      slug: 'ci-hook',
      limit: 7,
    });
    expect(paginate).toHaveBeenLastCalledWith(
      '/v2/repositories/acme/app/webhooks/ci-hook/history',
      {
        limit: 7,
        authRequired: true,
      }
    );

    // 3. createWebhook happy path: trimmed name, authRequired: true, exact audit record
    const created = await createWebhook(ctx, {
      namespace: 'acme',
      repository: 'app',
      name: '  Deploy Hook  ',
      hookUrl: 'https://hooks.example.com/ok',
    });
    expect(post).toHaveBeenCalledWith(
      '/v2/repositories/acme/app/webhooks',
      {
        name: 'Deploy Hook',
        webhooks: [{ name: 'Deploy Hook', hook_url: 'https://hooks.example.com/ok' }],
      },
      { authRequired: true }
    );
    expect(created.slug).toBe('deploy-hook');
    expect(auditRecord).toHaveBeenCalledWith({
      event: 'webhook.create',
      account: 'default',
      action: 'create_webhook',
      outcome: 'EXECUTED',
      details: { repository: 'acme/app', slug: 'deploy-hook', name: 'Deploy Hook' },
    });

    // 4. createWebhook principalHasMutate=false blocked + offline error details
    const { ctx: noMutCtx } = makeStubContext({ principalHasMutate: false });
    await expect(
      createWebhook(noMutCtx, {
        namespace: 'acme',
        repository: 'app',
        name: 'h',
        hookUrl: 'https://hooks.example.com/ok',
      })
    ).rejects.toMatchObject({ code: 'GUARDRAIL_BLOCKED' });

    const { ctx: offCtx } = makeStubContext({ env: { DOCKERHUB_OFFLINE: 'true' } });
    await expect(
      createWebhook(offCtx, {
        namespace: 'acme',
        repository: 'app',
        name: 'h',
        hookUrl: 'https://hooks.example.com/ok',
      })
    ).rejects.toMatchObject({
      code: 'OFFLINE_MODE_ACTIVE',
      exitCode: 4,
      retryable: false,
      message: 'Outbound network calls are blocked in DOCKERHUB_OFFLINE mode.',
    });

    // 5. planDeleteWebhook exact targets & warnings
    const delPlan = planDeleteWebhook(ctx, {
      namespace: 'acme',
      repository: 'app',
      slug: 'ci-hook',
    });
    expect(delPlan.targets).toEqual([{ id: 'ci-hook' }]);
    expect(delPlan.warnings).toEqual(['Deletes webhook "ci-hook" on "acme/app".']);
  });
});

describe('v1.2 Mutation Hardening — outputEnvelope.ts', () => {
  it('enforces exact UTF-8 byte ceiling, ellipsis thresholds, hint/account budgets, and surrogate safety', () => {
    // Success exact boundary
    const baseSuccess = buildSuccessToolResult({
      account: 'acme',
      data: { k: 'v' },
      durationMs: -5,
    });
    const exactSuccessBytes = Buffer.byteLength(baseSuccess.content[0].text, 'utf8');
    expect(baseSuccess.structuredContent.meta.duration_ms).toBe(0);
    expect(baseSuccess.structuredContent.meta.truncated).toBe(false);

    const exactFitSuccess = buildSuccessToolResult({
      account: 'acme',
      data: { k: 'v' },
      durationMs: 0,
      maxBytes: exactSuccessBytes,
    });
    expect(exactFitSuccess.structuredContent.meta.truncated).toBe(false);

    const underFitSuccess = buildSuccessToolResult({
      account: 'acme',
      data: { k: 'v'.repeat(160) },
      durationMs: 1,
      maxBytes: 180,
    });
    expect(underFitSuccess.structuredContent.meta.truncated).toBe(true);
    expect(Buffer.byteLength(underFitSuccess.content[0].text, 'utf8')).toBeLessThanOrEqual(180);

    const errFail = buildSuccessToolResult({
      account: 'acme',
      data: undefined,
      durationMs: 1,
      ok: false,
    });
    expect(errFail.isError).toBe(true);
    expect(errFail.structuredContent.data).toBeNull();

    // Error exact boundary vs capped error with hint, message, and >64-char account
    const dhErr = new DockerHubError('M'.repeat(400), {
      code: 'VALIDATION_ERROR',
      exitCode: 2,
      hint: 'H'.repeat(300),
      retryable: true,
    });
    const fullErrRes = buildErrorToolResult(dhErr, 'A'.repeat(100), 10);
    const exactErrBytes = Buffer.byteLength(fullErrRes.content[0].text, 'utf8');
    expect(fullErrRes.structuredContent.meta.truncated).toBe(false);

    const exactFitErr = buildErrorToolResult(dhErr, 'A'.repeat(100), 10, exactErrBytes);
    expect(exactFitErr.structuredContent.meta.truncated).toBe(false);

    // Budget where hintBudget > 3 and acctBudget caps at 64
    const mediumCap = buildErrorToolResult(dhErr, 'A'.repeat(100), 10, 480);
    expect(mediumCap.structuredContent.meta.truncated).toBe(true);
    expect(Buffer.byteLength(mediumCap.content[0].text, 'utf8')).toBeLessThanOrEqual(480);
    expect(mediumCap.structuredContent.account.length).toBe(64);
    expect(mediumCap.structuredContent.account.endsWith('...')).toBe(true);
    expect(mediumCap.structuredContent.error?.message.endsWith('...')).toBe(true);
    expect(mediumCap.structuredContent.error?.hint?.endsWith('...')).toBe(true);
    expect(mediumCap.structuredContent.error?.message.length).toBeGreaterThan(20);
    expect(mediumCap.structuredContent.error?.hint?.length).toBeGreaterThan(10);

    // Tight cap where hintBudget is 1..3 (no ellipsis on hint, hint still kept) and where hintBudget === 0 (hint omitted)
    const emptyErrEnvelope = JSON.stringify({
      ok: false,
      account: '',
      error: { code: 'VALIDATION_ERROR', message: '', retryable: true },
      meta: { duration_ms: 10, truncated: true },
    });
    const emptyErrBytes = Buffer.byteLength(emptyErrEnvelope, 'utf8');

    // Allow room for 2 chars only (budgetChars = 2 -> hintBudget = 0 -> hint omitted, msgBudget = 2 -> no '...')
    const tinyNoHint = buildErrorToolResult(dhErr, 'A'.repeat(50), 10, emptyErrBytes + 2);
    expect(tinyNoHint.structuredContent.meta.truncated).toBe(true);
    expect(Buffer.byteLength(tinyNoHint.content[0].text, 'utf8')).toBeLessThanOrEqual(
      emptyErrBytes + 2
    );
    expect(tinyNoHint.structuredContent.error?.hint).toBeUndefined();
    expect(tinyNoHint.structuredContent.error?.message).toBe('MM');

    // Allow room for hintBudget = 2 (<= 3, no '...' on hint!) and msgBudget = 6 ('MMM...')
    const smallHintBytes = emptyErrBytes + 20;
    const smallHint = buildErrorToolResult(dhErr, 'A'.repeat(50), 10, smallHintBytes);
    expect(Buffer.byteLength(smallHint.content[0].text, 'utf8')).toBeLessThanOrEqual(
      smallHintBytes
    );
    expect(smallHint.structuredContent.error?.hint).toBe('HH');
    expect(smallHint.structuredContent.error?.message.endsWith('...')).toBe(true);

    // Allow room for hintBudget = 4 (> 3, 'H...' with ellipsis)
    const hintEllipsisBytes = emptyErrBytes + 28;
    const hintEllipsis = buildErrorToolResult(dhErr, 'A'.repeat(50), 10, hintEllipsisBytes);
    expect(Buffer.byteLength(hintEllipsis.content[0].text, 'utf8')).toBeLessThanOrEqual(
      hintEllipsisBytes
    );
    expect(hintEllipsis.structuredContent.error?.hint?.endsWith('...')).toBe(true);

    // Surrogate-pair safety on error truncation
    const emojiErr = new DockerHubError('😀'.repeat(120), {
      code: 'VALIDATION_ERROR',
      exitCode: 2,
      hint: '🚀'.repeat(80),
    });
    const cappedEmoji = buildErrorToolResult(emojiErr, 'acme', 1, 220);
    expect(Buffer.byteLength(cappedEmoji.content[0].text, 'utf8')).toBeLessThanOrEqual(220);
    const emojiMsg = cappedEmoji.structuredContent.error?.message ?? '';
    const emojiHint = cappedEmoji.structuredContent.error?.hint ?? '';
    expect(Buffer.from(emojiMsg, 'utf8').toString('utf8')).toBe(emojiMsg);
    expect(Buffer.from(emojiHint, 'utf8').toString('utf8')).toBe(emojiHint);
  });
});

describe('v1.2 Mutation Hardening — safePlanExecutor.ts', () => {
  it('enforces cross-account rejection, authRequired on all 5 actions, org vs personal token revoke, D1/D7, and audit outcome', async () => {
    const delFn = vi.fn().mockResolvedValue({ status: 204 });
    const reqRawFn = vi.fn().mockResolvedValue({ status: 200 });
    const extraAccount: AccountConfig = {
      id: 'other-acct',
      username: 'other',
      token: 'dckr_pat_FAKE_TEST_ONLY_OTHER',
      accountType: 'personal',
      allowWrites: true,
      protectedRepos: [],
    };
    const selfUuid = '11111111-1111-4111-8111-111111111111';
    const orgTokUuid = '22222222-2222-4222-8222-222222222222';
    const persTokUuid = '33333333-3333-4333-8333-333333333333';
    const { ctx, auditRecord, planner } = makeStubContext({
      hub: { delete: delFn, requestRaw: reqRawFn, getActiveTokenUuid: () => selfUuid },
      extraAccount,
      principalHasMutate: true,
    });

    // 1. Cross-account executeSafePlan rejection with exact message
    const foreignPlan = planner.createPlan({
      account: 'other-acct',
      action: 'delete_tag',
      repository: 'acme/app',
      targets: [{ id: 'old' }],
    });
    await expect(
      executeSafePlan(ctx, { planId: foreignPlan.plan_id, signature: foreignPlan.signature })
    ).rejects.toThrow(`Plan "${foreignPlan.plan_id}" belongs to a different account.`);

    // 2. delete_tag + delete_webhook + delete_repository + make_repository_public all pass authRequired: true
    const tagPlan = planner.createPlan({
      account: 'default',
      action: 'delete_tag',
      repository: 'acme/app',
      targets: [{ id: 'v0.1' }],
    });
    const tagRes = await executeSafePlan(ctx, {
      planId: tagPlan.plan_id,
      signature: tagPlan.signature,
    });
    expect(delFn).toHaveBeenLastCalledWith('/v2/namespaces/acme/repositories/app/tags/v0.1', {
      authRequired: true,
    });
    expect(tagRes.results[0]).toEqual({ target: 'v0.1', status: 'DELETED', http_status: 204 });
    expect(auditRecord).toHaveBeenLastCalledWith({
      event: 'safe_plan.execute',
      account: 'default',
      action: 'delete_tag',
      outcome: 'EXECUTED',
      details: { plan_id: tagPlan.plan_id, total: 1, partial_failure: false },
    });

    const whPlan = planner.createPlan({
      account: 'default',
      action: 'delete_webhook',
      repository: 'acme/app',
      targets: [{ id: 'ci-hook' }],
    });
    await executeSafePlan(ctx, { planId: whPlan.plan_id, signature: whPlan.signature });
    expect(delFn).toHaveBeenLastCalledWith('/v2/repositories/acme/app/webhooks/ci-hook', {
      authRequired: true,
    });

    const repoPlan = planner.createPlan({
      account: 'default',
      action: 'delete_repository',
      repository: 'acme/app',
      targets: [{ id: 'acme/app' }],
    });
    await executeSafePlan(ctx, { planId: repoPlan.plan_id, signature: repoPlan.signature });
    expect(delFn).toHaveBeenLastCalledWith('/v2/namespaces/acme/repositories/app', {
      authRequired: true,
    });

    const pubPlan = planner.createPlan({
      account: 'default',
      action: 'make_repository_public',
      repository: 'acme/app',
      targets: [{ id: 'acme/app' }],
    });
    await executeSafePlan(ctx, { planId: pubPlan.plan_id, signature: pubPlan.signature });
    expect(reqRawFn).toHaveBeenLastCalledWith(
      'POST',
      '/v2/namespaces/acme/repositories/app/privacy',
      { body: { is_private: false }, authRequired: true }
    );

    // 3. revoke_access_token: org vs empty-org (personal) & D7 activeTokenUuid block
    const orgTokPlan = planner.createPlan({
      account: 'default',
      action: 'revoke_access_token',
      targets: [
        { id: orgTokUuid, metadata: { org: 'acme' } },
        { id: persTokUuid, metadata: { org: '' } },
      ],
    });
    const tokExec = await executeSafePlan(ctx, {
      planId: orgTokPlan.plan_id,
      signature: orgTokPlan.signature,
    });
    expect(tokExec.partial_failure).toBe(false);
    expect(delFn).toHaveBeenCalledWith(`/v2/orgs/acme/access-tokens/${orgTokUuid}`, {
      authRequired: true,
    });
    expect(delFn).toHaveBeenLastCalledWith(`/v2/access-tokens/${persTokUuid}`, {
      authRequired: true,
    });

    const selfTokPlan = planner.createPlan({
      account: 'default',
      action: 'revoke_access_token',
      targets: [{ id: selfUuid }],
    });
    await expect(
      executeSafePlan(ctx, { planId: selfTokPlan.plan_id, signature: selfTokPlan.signature })
    ).rejects.toMatchObject({ code: 'GUARDRAIL_BLOCKED' });

    // 4. D1 check on plan.repository during delete_repository (even if target.id differs) + principalHasMutate=false
    const { ctx: protCtx, planner: protPlanner } = makeStubContext({
      env: { DOCKERHUB_PROTECTED_REPOS: 'acme/protected' },
      hub: { delete: delFn },
      principalHasMutate: true,
    });
    const protRepoPlan = protPlanner.createPlan({
      account: 'default',
      action: 'delete_repository',
      repository: 'acme/protected',
      targets: [{ id: 'acme/other' }],
    });
    await expect(executePortableSafePlan(protCtx, { plan: protRepoPlan })).rejects.toMatchObject({
      code: 'GUARDRAIL_BLOCKED',
    });

    const { ctx: noMutCtx, planner: noMutPlanner } = makeStubContext({ principalHasMutate: false });
    const noMutPlan = noMutPlanner.createPlan({
      account: 'default',
      action: 'delete_tag',
      repository: 'acme/app',
      targets: [{ id: 'old' }],
    });
    await expect(executePortableSafePlan(noMutCtx, { plan: noMutPlan })).rejects.toMatchObject({
      code: 'GUARDRAIL_BLOCKED',
    });

    // 5. Partial failure: http_status preserved + audit outcome PARTIAL + missing plan.repository fails validation
    const failDel = vi
      .fn()
      .mockRejectedValueOnce(
        new DockerHubError('Not found', { code: 'API_ERROR', exitCode: 4, httpStatus: 404 })
      );
    const {
      ctx: failCtx,
      auditRecord: failAudit,
      planner: failPlanner,
    } = makeStubContext({
      hub: { delete: failDel },
    });
    const missingRepoPlan = failPlanner.createPlan({
      account: 'default',
      action: 'delete_tag',
      targets: [{ id: 't1' }],
    });
    const missingRepoRes = await executePortableSafePlan(failCtx, { plan: missingRepoPlan });
    expect(missingRepoRes.partial_failure).toBe(true);
    expect(missingRepoRes.results[0]?.status).toBe('FAILED');

    const failPlan = failPlanner.createPlan({
      account: 'default',
      action: 'delete_tag',
      repository: 'acme/app',
      targets: [{ id: 'gone' }],
    });
    const failRes = await executePortableSafePlan(failCtx, { plan: failPlan });
    expect(failRes.partial_failure).toBe(true);
    expect(failRes.results[0]).toMatchObject({
      target: 'gone',
      status: 'FAILED',
      http_status: 404,
    });
    expect(failAudit).toHaveBeenLastCalledWith({
      event: 'safe_plan.execute',
      account: 'default',
      action: 'delete_tag',
      outcome: 'PARTIAL',
      details: { plan_id: failPlan.plan_id, total: 1, partial_failure: true },
    });
  });
});

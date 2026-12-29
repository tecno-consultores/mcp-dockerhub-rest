// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import type { HubClient } from '../client/hubClient.js';
import type { OciManifestInspection } from '../client/ociClient.js';
import { isProtectedRepo } from '../security/guardrails.js';
import { validateDigest, validateNamespace, validateRepository } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import { evaluateAccountRules, evaluateRepoFindings, type RepoEvidence } from './postureRules.js';
import {
  buildRepoSnapshotState,
  compareRepoStates,
  loadAndVerifyBaseline,
  type RepoSnapshotState,
} from './snapshotHelper.js';
import { normalizeTokenRecord, type RawHubTokenRecord } from './tokenOrgService.js';
import type {
  HubAccessTokenRecord,
  HubRepoRecord,
  HubTagRecord,
  HubWebhookRecord,
  PostureFinding,
  ServiceContext,
} from './types.js';

export interface AuditPostureInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository?: string;
  readonly baselineFile?: string;
  readonly ed25519PublicKeyFile?: string;
}

export interface VerifyOps11xDigestInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly targetDigest: string;
  readonly rollbackDigest?: string;
  readonly requiredPlatforms?: readonly string[];
}

async function safeFetchWebhooks(
  ctx: ServiceContext,
  repo: HubRepoRecord,
  accountId?: string
): Promise<readonly HubWebhookRecord[] | undefined> {
  try {
    const { hub } = ctx.getBundle(accountId);
    const page = await hub.paginate<HubWebhookRecord>(
      HubEndpoints.webhooks(repo.namespace, repo.name),
      { limit: 100, authRequired: true }
    );
    return page.items;
  } catch {
    return undefined;
  }
}

async function safeFetchOciLatest(
  ctx: ServiceContext,
  repo: HubRepoRecord,
  tags: readonly HubTagRecord[],
  accountId?: string
): Promise<OciManifestInspection | undefined> {
  const ref = tags[0]?.name;
  if (!ref) return undefined;
  try {
    const { oci } = ctx.getBundle(accountId);
    return await oci.inspectManifest(repo.namespace, repo.name, ref);
  } catch {
    return undefined;
  }
}

async function tryFetchNormalizedTokens(
  hub: HubClient,
  endpoint: string
): Promise<readonly HubAccessTokenRecord[] | undefined> {
  try {
    const page = await hub.paginate<RawHubTokenRecord>(endpoint, {
      limit: 100,
      authRequired: true,
    });
    return page.items.map(normalizeTokenRecord);
  } catch {
    return undefined;
  }
}

function mergeTokenLists(
  first?: readonly HubAccessTokenRecord[],
  second?: readonly HubAccessTokenRecord[]
): readonly HubAccessTokenRecord[] | undefined {
  if (!first) return second;
  if (!second) return first;
  return [...first, ...second];
}

async function safeFetchTokens(
  ctx: ServiceContext,
  ns: string,
  accountId?: string
): Promise<readonly HubAccessTokenRecord[] | undefined> {
  const { hub, account } = ctx.getBundle(accountId);
  const patTokens = await tryFetchNormalizedTokens(hub, HubEndpoints.accessTokens());
  if (account.accountType !== 'organization') return patTokens;
  const orgTokens = await tryFetchNormalizedTokens(hub, HubEndpoints.orgAccessTokens(ns));
  return mergeTokenLists(patTokens, orgTokens);
}

export const SNAPSHOT_REPO_LIMIT = 100;
export const SNAPSHOT_TAG_LIMIT = 100;

export async function hydrateRepoDetails(
  ctx: ServiceContext,
  repo: HubRepoRecord,
  accountId?: string
): Promise<HubRepoRecord> {
  if (repo.full_description !== undefined && repo.immutable_tags_settings !== undefined) {
    return repo;
  }
  try {
    const { hub } = ctx.getBundle(accountId);
    return await hub.get<HubRepoRecord>(HubEndpoints.repo(repo.namespace, repo.name));
  } catch {
    return repo;
  }
}

async function gatherRepoEvidence(
  ctx: ServiceContext,
  repo: HubRepoRecord,
  accountId?: string
): Promise<RepoEvidence> {
  const hydrated = await hydrateRepoDetails(ctx, repo, accountId);
  const { hub } = ctx.getBundle(accountId);
  const tags = (
    await hub.paginate<HubTagRecord>(HubEndpoints.listTags(hydrated.namespace, hydrated.name), {
      limit: SNAPSHOT_TAG_LIMIT,
    })
  ).items;
  const webhooks = await safeFetchWebhooks(ctx, hydrated, accountId);
  const latestOci = await safeFetchOciLatest(ctx, hydrated, tags, accountId);
  return { repo: hydrated, tags, ...definedFields({ webhooks, latestOci }) };
}

function summarizeCounts(findings: readonly PostureFinding[]) {
  return {
    total: findings.length,
    pass: findings.filter((f) => f.status === 'PASS').length,
    fail: findings.filter((f) => f.status === 'FAIL').length,
    warn: findings.filter((f) => f.status === 'WARN').length,
    skipped: findings.filter((f) => f.status === 'SKIPPED').length,
  };
}

function scopeBaselineRepos(
  baselineRepos: readonly RepoSnapshotState[],
  input: AuditPostureInput
): readonly RepoSnapshotState[] {
  if (!input.repository) return baselineRepos;
  const targetSlug = `${validateNamespace(input.namespace)}/${validateRepository(input.repository)}`;
  return baselineRepos.filter((r) => r.slug === targetSlug);
}

function evaluateBaselineDrift(
  ctx: ServiceContext,
  input: AuditPostureInput,
  repoStates: readonly RepoSnapshotState[]
): boolean | undefined {
  if (!input.baselineFile) return undefined;
  const baseline = loadAndVerifyBaseline(ctx, input.baselineFile, input.ed25519PublicKeyFile);
  return compareRepoStates(scopeBaselineRepos(baseline.repos, input), repoStates).has_drift;
}

async function loadTargetRepos(ctx: ServiceContext, input: AuditPostureInput, ns: string) {
  const { hub } = ctx.getBundle(input.account);
  if (input.repository) {
    const single = await hub.get<HubRepoRecord>(
      HubEndpoints.repo(ns, validateRepository(input.repository))
    );
    return { repos: [single], truncated: false };
  }
  const page = await hub.paginate<HubRepoRecord>(HubEndpoints.listRepos(ns), {
    limit: SNAPSHOT_REPO_LIMIT,
  });
  return { repos: page.items, truncated: page.truncated };
}

export async function auditSecurityPosture(ctx: ServiceContext, input: AuditPostureInput) {
  const ns = validateNamespace(input.namespace);
  const { account } = ctx.getBundle(input.account);
  const { repos, truncated } = await loadTargetRepos(ctx, input, ns);

  const findings: PostureFinding[] = [];
  const repoStates: RepoSnapshotState[] = [];
  for (const repo of repos) {
    const evidence = await gatherRepoEvidence(ctx, repo, input.account);
    findings.push(...evaluateRepoFindings(evidence, ctx.nowMs()));
    repoStates.push(buildRepoSnapshotState(evidence.repo, evidence.tags));
  }
  const tokens = await safeFetchTokens(ctx, ns, input.account);
  const driftDetected = evaluateBaselineDrift(ctx, input, repoStates);
  findings.push(
    ...evaluateAccountRules({
      ctx,
      account,
      target: `dockerhub://${ns}`,
      ...definedFields({ tokens, driftDetected }),
    })
  );
  return {
    namespace: ns,
    account: account.id,
    truncated,
    protected_repo_configured: repos.some((r) =>
      isProtectedRepo(`${r.namespace}/${r.name}`, ctx.runtime, account)
    ),
    summary: summarizeCounts(findings),
    findings,
  };
}

function addSingleArchPlatform(available: Set<string>, inspection: OciManifestInspection): void {
  if (!inspection.isMultiArch && inspection.config?.os && inspection.config.architecture) {
    available.add(`${inspection.config.os}/${inspection.config.architecture}`);
  }
}

function collectAvailablePlatforms(inspection: OciManifestInspection): Set<string> {
  const available = new Set<string>();
  for (const p of inspection.platforms) {
    available.add(`${p.os}/${p.architecture}`);
    if (p.variant) available.add(`${p.os}/${p.architecture}/${p.variant}`);
  }
  addSingleArchPlatform(available, inspection);
  return available;
}

function resolveMissingPlatforms(
  inspection: OciManifestInspection,
  required: readonly string[]
): readonly string[] {
  const available = collectAvailablePlatforms(inspection);
  return required.filter((plat) => !available.has(plat));
}

function parseDateMs(iso?: string): number {
  if (!iso) return Number.NEGATIVE_INFINITY;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? Number.NEGATIVE_INFINITY : ms;
}

interface ValidatedDigestTarget {
  readonly ns: string;
  readonly repo: string;
  readonly digest: string;
}

async function resolveRollbackDigest(
  ctx: ServiceContext,
  input: VerifyOps11xDigestInput,
  target: ValidatedDigestTarget
): Promise<string | undefined> {
  if (input.rollbackDigest) return validateDigest(input.rollbackDigest);
  const { hub } = ctx.getBundle(input.account);
  const tags = (
    await hub.paginate<HubTagRecord>(HubEndpoints.listTags(target.ns, target.repo), { limit: 100 })
  ).items;
  const sorted = [...tags].sort(
    (a, b) => parseDateMs(b.last_updated) - parseDateMs(a.last_updated)
  );
  return sorted.find((t) => Boolean(t.digest) && t.digest !== target.digest)?.digest;
}

async function checkRollbackAvailable(
  ctx: ServiceContext,
  input: VerifyOps11xDigestInput,
  target: ValidatedDigestTarget
): Promise<{ readonly rollbackReady: boolean; readonly rollbackDigest?: string }> {
  const rollbackDigest = await resolveRollbackDigest(ctx, input, target);
  if (!rollbackDigest || rollbackDigest === target.digest) {
    return { rollbackReady: false, ...definedFields({ rollbackDigest }) };
  }
  const { oci } = ctx.getBundle(input.account);
  const head = await oci.headManifest(target.ns, target.repo, rollbackDigest);
  return { rollbackReady: head.exists, rollbackDigest };
}

async function checkRequiredPlatforms(
  ctx: ServiceContext,
  input: VerifyOps11xDigestInput,
  target: ValidatedDigestTarget
): Promise<readonly string[]> {
  const required = input.requiredPlatforms ?? [];
  if (required.length === 0) return [];
  const { oci } = ctx.getBundle(input.account);
  const inspection = await oci.inspectManifest(target.ns, target.repo, target.digest, {
    includeReferrers: false,
  });
  return resolveMissingPlatforms(inspection, required);
}

export async function verifyOps11xDigest(ctx: ServiceContext, input: VerifyOps11xDigestInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const targetDigest = validateDigest(input.targetDigest);
  const target: ValidatedDigestTarget = { ns, repo, digest: targetDigest };
  const { oci } = ctx.getBundle(input.account);

  const head = await oci.headManifest(ns, repo, targetDigest);
  if (!head.exists) {
    return {
      repository: `${ns}/${repo}`,
      target_digest: targetDigest,
      target_exists: false,
      missing_platforms: input.requiredPlatforms ?? [],
      rollback_ready: false,
      gate_passed: false,
      reason: 'OPS-IMG-SYNTHETIC-DIGEST: target digest does not exist in OCI registry.',
    };
  }
  const missingPlatforms = await checkRequiredPlatforms(ctx, input, target);
  const rollback = await checkRollbackAvailable(ctx, input, target);
  return {
    repository: `${ns}/${repo}`,
    target_digest: targetDigest,
    target_exists: true,
    missing_platforms: missingPlatforms,
    rollback_ready: rollback.rollbackReady,
    gate_passed: missingPlatforms.length === 0 && rollback.rollbackReady,
    ...definedFields({ rollback_digest: rollback.rollbackDigest }),
  };
}

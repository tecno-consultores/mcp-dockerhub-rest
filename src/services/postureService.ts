// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import type { OciManifestInspection } from '../client/ociClient.js';
import { computeNMinus1Digest, isProtectedRepo } from '../security/guardrails.js';
import { validateDigest, validateNamespace, validateRepository } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type {
  HubAccessTokenRecord,
  HubRepoRecord,
  HubTagRecord,
  HubWebhookRecord,
  PostureFinding,
  ServiceContext,
} from './types.js';

const DAY_MS = 86_400_000;
const STALE_PULL_DAYS = 90;
const NEVER_PULLED_AGE_DAYS = 30;
const EPHEMERAL_TAG_RE = /^(?:dev|pr|tmp|feature)-/i;
const SENSITIVE_REPO_RE = /(?:internal|private|secret|prod|admin|ops)/i;
const LARGE_IMAGE_BYTES = 1024 * 1024 * 1024;
const SEMVER_OR_VERSION_RE = /^v?\d+\.\d+/;

export interface AuditPostureInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository?: string;
  readonly driftDetected?: boolean;
}

export interface VerifyOps11xDigestInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly targetDigest: string;
  readonly rollbackDigest?: string;
  readonly requiredPlatforms?: readonly string[];
}

interface RepoEvidence {
  readonly repo: HubRepoRecord;
  readonly tags: readonly HubTagRecord[];
  readonly webhooks?: readonly HubWebhookRecord[];
  readonly latestOci?: OciManifestInspection;
}

function evalSec001LatestOnly(ev: RepoEvidence, target: string): PostureFinding {
  if (ev.tags.length === 0) {
    return {
      ruleId: 'HUB-SEC-001',
      severity: 'HIGH',
      status: 'SKIPPED',
      target,
      message: 'No tags present to evaluate.',
    };
  }
  const hasVersioned = ev.tags.some((t) => SEMVER_OR_VERSION_RE.test(t.name));
  return hasVersioned
    ? {
        ruleId: 'HUB-SEC-001',
        severity: 'HIGH',
        status: 'PASS',
        target,
        message: 'Versioned tags present alongside latest.',
      }
    : {
        ruleId: 'HUB-SEC-001',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: 'Repository relies on mutable tags without versioned releases.',
      };
}

function evalSec002Immutable(ev: RepoEvidence, target: string): PostureFinding {
  const settings = ev.repo.immutable_tags_settings;
  if (!settings) {
    return {
      ruleId: 'HUB-SEC-002',
      severity: 'HIGH',
      status: 'SKIPPED',
      target,
      message: 'Immutable tags metadata unavailable.',
    };
  }
  return settings.enabled
    ? {
        ruleId: 'HUB-SEC-002',
        severity: 'HIGH',
        status: 'PASS',
        target,
        message: 'Immutable tags policy is enabled.',
      }
    : {
        ruleId: 'HUB-SEC-002',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: 'Immutable tags policy is disabled.',
      };
}

function evalSec003PublicExposure(ev: RepoEvidence, target: string): PostureFinding {
  if (ev.repo.is_private) {
    return {
      ruleId: 'HUB-SEC-003',
      severity: 'HIGH',
      status: 'PASS',
      target,
      message: 'Repository is private.',
    };
  }
  const risky = SENSITIVE_REPO_RE.test(ev.repo.name) || !(ev.repo.full_description ?? '').trim();
  return risky
    ? {
        ruleId: 'HUB-SEC-003',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: 'Public repository matches sensitive pattern or lacks README.',
      }
    : {
        ruleId: 'HUB-SEC-003',
        severity: 'HIGH',
        status: 'PASS',
        target,
        message: 'Public repository has README and non-sensitive name.',
      };
}

function evalSec004Rollback(ev: RepoEvidence, target: string): PostureFinding {
  if (ev.tags.length === 0) {
    return {
      ruleId: 'HUB-SEC-004',
      severity: 'HIGH',
      status: 'SKIPPED',
      target,
      message: 'No tags present for N-1 digest check.',
    };
  }
  const nMinus1 = computeNMinus1Digest(ev.tags);
  return nMinus1
    ? {
        ruleId: 'HUB-SEC-004',
        severity: 'HIGH',
        status: 'PASS',
        target,
        message: `Distinct N-1 rollback digest retained (${nMinus1.slice(0, 19)}...).`,
      }
    : {
        ruleId: 'HUB-SEC-004',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: 'Missing distinct N-1 rollback digest (OPS-BACKUP-BEFORE-MUTATE-01).',
      };
}

function isTagStale(tag: HubTagRecord, nowMs: number): boolean {
  if (tag.tag_last_pulled) {
    const pulled = Date.parse(tag.tag_last_pulled);
    return !Number.isNaN(pulled) && nowMs - pulled > STALE_PULL_DAYS * DAY_MS;
  }
  const updated = Date.parse(tag.last_updated ?? '');
  return !Number.isNaN(updated) && nowMs - updated > NEVER_PULLED_AGE_DAYS * DAY_MS;
}

function evalSec005StaleTags(ev: RepoEvidence, target: string, nowMs: number): PostureFinding {
  if (ev.tags.length === 0) {
    return {
      ruleId: 'HUB-SEC-005',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target,
      message: 'No tags present to evaluate staleness.',
    };
  }
  const stale = ev.tags.filter((t) => isTagStale(t, nowMs));
  return stale.length > 0
    ? {
        ruleId: 'HUB-SEC-005',
        severity: 'MEDIUM',
        status: 'WARN',
        target,
        message: `${String(stale.length)} stale/unpulled tags detected.`,
      }
    : {
        ruleId: 'HUB-SEC-005',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: 'No stale tags detected.',
      };
}

function evalSec006Ephemeral(ev: RepoEvidence, target: string): PostureFinding {
  const count = ev.tags.filter((t) => EPHEMERAL_TAG_RE.test(t.name)).length;
  return count > 25
    ? {
        ruleId: 'HUB-SEC-006',
        severity: 'MEDIUM',
        status: 'WARN',
        target,
        message: `${String(count)} unpruned ephemeral tags (>25).`,
      }
    : {
        ruleId: 'HUB-SEC-006',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: `Ephemeral tag count within threshold (${String(count)}).`,
      };
}

function hasUnsafeWebhookUrl(hookUrl: string): boolean {
  const lower = hookUrl.toLowerCase();
  return !lower.startsWith('https://') || /[?&](?:token|secret|key|password)=/i.test(lower);
}

function evalSec007Webhooks(ev: RepoEvidence, target: string): PostureFinding {
  if (!ev.webhooks) {
    return {
      ruleId: 'HUB-SEC-007',
      severity: 'HIGH',
      status: 'SKIPPED',
      target,
      message: 'Webhook inventory not accessible.',
    };
  }
  const urls = ev.webhooks.flatMap((w) => (w.webhooks ?? []).map((item) => item.hook_url));
  const unsafe = urls.filter(hasUnsafeWebhookUrl);
  return unsafe.length > 0
    ? {
        ruleId: 'HUB-SEC-007',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: `${String(unsafe.length)} insecure webhook URL(s) detected.`,
      }
    : {
        ruleId: 'HUB-SEC-007',
        severity: 'HIGH',
        status: 'PASS',
        target,
        message: 'All configured webhooks use clean HTTPS URLs.',
      };
}

function evalSec008MultiArch(ev: RepoEvidence, target: string): PostureFinding {
  if (!ev.latestOci) {
    return {
      ruleId: 'HUB-SEC-008',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target,
      message: 'No OCI manifest inspected.',
    };
  }
  const arches = new Set(ev.latestOci.platforms.map((p) => `${p.os}/${p.architecture}`));
  return arches.has('linux/amd64') && arches.has('linux/arm64')
    ? {
        ruleId: 'HUB-SEC-008',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: 'Multi-arch linux/amd64 + linux/arm64 manifest present.',
      }
    : {
        ruleId: 'HUB-SEC-008',
        severity: 'MEDIUM',
        status: 'WARN',
        target,
        message: 'Manifest lacks multi-arch linux/amd64 + linux/arm64 coverage.',
      };
}

function evalSec009OciLabels(ev: RepoEvidence, target: string): PostureFinding {
  if (!ev.latestOci?.config) {
    return {
      ruleId: 'HUB-SEC-009',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target,
      message: 'OCI image config unavailable for label inspection.',
    };
  }
  const labels = ev.latestOci.config.labels;
  const required = [
    'org.opencontainers.image.source',
    'org.opencontainers.image.revision',
    'org.opencontainers.image.version',
  ];
  const missing = required.filter((k) => !labels[k]);
  return missing.length === 0
    ? {
        ruleId: 'HUB-SEC-009',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: 'Standard OCI image provenance labels present.',
      }
    : {
        ruleId: 'HUB-SEC-009',
        severity: 'MEDIUM',
        status: 'WARN',
        target,
        message: `Missing OCI labels: ${missing.join(', ')}.`,
      };
}

function evalSec010Attestations(ev: RepoEvidence, target: string): PostureFinding {
  if (!ev.latestOci) {
    return {
      ruleId: 'HUB-SEC-010',
      severity: 'LOW',
      status: 'SKIPPED',
      target,
      message: 'No OCI manifest inspected for attestations.',
    };
  }
  return ev.latestOci.attestations.length > 0
    ? {
        ruleId: 'HUB-SEC-010',
        severity: 'LOW',
        status: 'PASS',
        target,
        message: `${String(ev.latestOci.attestations.length)} OCI attestation/referrer(s) found.`,
      }
    : {
        ruleId: 'HUB-SEC-010',
        severity: 'LOW',
        status: 'WARN',
        target,
        message: 'No OCI attestations or SBOM referrers detected.',
      };
}

function evalSec013Docs(ev: RepoEvidence, target: string): PostureFinding {
  const hasDocs =
    Boolean((ev.repo.description ?? '').trim()) && Boolean((ev.repo.full_description ?? '').trim());
  return hasDocs
    ? {
        ruleId: 'HUB-SEC-013',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: 'Repository short description and README present.',
      }
    : {
        ruleId: 'HUB-SEC-013',
        severity: 'MEDIUM',
        status: 'WARN',
        target,
        message: 'Repository missing description or full README.',
      };
}

function evalSec014ImageSize(ev: RepoEvidence, target: string): PostureFinding {
  if (ev.tags.length === 0) {
    return {
      ruleId: 'HUB-SEC-014',
      severity: 'LOW',
      status: 'SKIPPED',
      target,
      message: 'No tags present for image size check.',
    };
  }
  const oversized = ev.tags.some((t) => (t.full_size ?? 0) > LARGE_IMAGE_BYTES);
  return oversized
    ? {
        ruleId: 'HUB-SEC-014',
        severity: 'LOW',
        status: 'WARN',
        target,
        message: 'One or more tags exceed 1024 MiB compressed threshold.',
      }
    : {
        ruleId: 'HUB-SEC-014',
        severity: 'LOW',
        status: 'PASS',
        target,
        message: 'All tag sizes are <= 1024 MiB.',
      };
}

function isTokenOverprivileged(token: HubAccessTokenRecord): boolean {
  const highScope = token.scopes.some((s) => /admin|delete/i.test(s));
  return token.is_active && (!token.expires_at || highScope);
}

function isTokenInactive(token: HubAccessTokenRecord, nowMs: number): boolean {
  if (!token.is_active || !token.last_used) return false;
  const used = Date.parse(token.last_used);
  return !Number.isNaN(used) && nowMs - used > STALE_PULL_DAYS * DAY_MS;
}

function evalSec011Tokens(
  target: string,
  tokens?: readonly HubAccessTokenRecord[]
): PostureFinding {
  if (!tokens) {
    return {
      ruleId: 'HUB-SEC-011',
      severity: 'HIGH',
      status: 'SKIPPED',
      target,
      message: 'Access tokens not accessible for posture check.',
    };
  }
  return tokens.some(isTokenOverprivileged)
    ? {
        ruleId: 'HUB-SEC-011',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: 'Active token lacks expiry or has overly broad admin/delete scopes.',
      }
    : {
        ruleId: 'HUB-SEC-011',
        severity: 'HIGH',
        status: 'PASS',
        target,
        message: 'All active tokens have expiry and scoped permissions.',
      };
}

function evalSec012InactiveTokens(
  target: string,
  nowMs: number,
  tokens?: readonly HubAccessTokenRecord[]
): PostureFinding {
  if (!tokens) {
    return {
      ruleId: 'HUB-SEC-012',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target,
      message: 'Access tokens not accessible for inactivity check.',
    };
  }
  return tokens.some((t) => isTokenInactive(t, nowMs))
    ? {
        ruleId: 'HUB-SEC-012',
        severity: 'MEDIUM',
        status: 'WARN',
        target,
        message: 'Inactive PAT/OAT unused for >90 days detected.',
      }
    : {
        ruleId: 'HUB-SEC-012',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: 'No stale access tokens >90 days detected.',
      };
}

function evalSec015ProtectedConfig(ctx: ServiceContext, target: string): PostureFinding {
  const hasProtected =
    ctx.runtime.protectedRepos.length > 0 ||
    ctx.listBundles().some((b) => b.account.protectedRepos.length > 0);
  return ctx.runtime.allowWrites && !hasProtected
    ? {
        ruleId: 'HUB-SEC-015',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: 'Writes enabled without DOCKERHUB_PROTECTED_REPOS configured.',
      }
    : {
        ruleId: 'HUB-SEC-015',
        severity: 'HIGH',
        status: 'PASS',
        target,
        message: 'Protected repository configuration is safe for current write mode.',
      };
}

function evalSec016Drift(target: string, driftDetected?: boolean): PostureFinding {
  if (driftDetected === undefined) {
    return {
      ruleId: 'HUB-SEC-016',
      severity: 'MEDIUM',
      status: 'SKIPPED',
      target,
      message: 'No drift baseline provided.',
    };
  }
  return driftDetected
    ? {
        ruleId: 'HUB-SEC-016',
        severity: 'MEDIUM',
        status: 'FAIL',
        target,
        message: 'Namespace drift detected against signed baseline.',
      }
    : {
        ruleId: 'HUB-SEC-016',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: 'Namespace matches canonical baseline snapshot.',
      };
}

function evalAccountRules(
  ctx: ServiceContext,
  target: string,
  tokens: readonly HubAccessTokenRecord[] | undefined,
  driftDetected: boolean | undefined
): PostureFinding[] {
  return [
    evalSec011Tokens(target, tokens),
    evalSec012InactiveTokens(target, ctx.nowMs(), tokens),
    evalSec015ProtectedConfig(ctx, target),
    evalSec016Drift(target, driftDetected),
  ];
}

function evaluateRepoFindings(ev: RepoEvidence, nowMs: number): PostureFinding[] {
  const target = `dockerhub://${ev.repo.namespace}/${ev.repo.name}`;
  return [
    evalSec001LatestOnly(ev, target),
    evalSec002Immutable(ev, target),
    evalSec003PublicExposure(ev, target),
    evalSec004Rollback(ev, target),
    evalSec005StaleTags(ev, target, nowMs),
    evalSec006Ephemeral(ev, target),
    evalSec007Webhooks(ev, target),
    evalSec008MultiArch(ev, target),
    evalSec009OciLabels(ev, target),
    evalSec010Attestations(ev, target),
    evalSec013Docs(ev, target),
    evalSec014ImageSize(ev, target),
  ];
}

async function safeFetchWebhooks(
  ctx: ServiceContext,
  repo: HubRepoRecord,
  accountId?: string
): Promise<readonly HubWebhookRecord[] | undefined> {
  try {
    const { hub } = ctx.getBundle(accountId);
    const res = await hub.get<{ readonly results?: readonly HubWebhookRecord[] }>(
      HubEndpoints.webhooks(repo.namespace, repo.name),
      { authRequired: true }
    );
    return res.results ?? [];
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

async function safeFetchTokens(
  ctx: ServiceContext,
  accountId?: string
): Promise<readonly HubAccessTokenRecord[] | undefined> {
  try {
    const { hub } = ctx.getBundle(accountId);
    const page = await hub.paginate<HubAccessTokenRecord>(HubEndpoints.accessTokens(), {
      limit: 100,
      authRequired: true,
    });
    return page.items;
  } catch {
    return undefined;
  }
}

async function gatherRepoEvidence(
  ctx: ServiceContext,
  repo: HubRepoRecord,
  accountId?: string
): Promise<RepoEvidence> {
  const { hub } = ctx.getBundle(accountId);
  const tags = (
    await hub.paginate<HubTagRecord>(HubEndpoints.listTags(repo.namespace, repo.name), {
      limit: 100,
    })
  ).items;
  const webhooks = await safeFetchWebhooks(ctx, repo, accountId);
  const latestOci = await safeFetchOciLatest(ctx, repo, tags, accountId);
  return { repo, tags, ...definedFields({ webhooks, latestOci }) };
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

export async function auditSecurityPosture(ctx: ServiceContext, input: AuditPostureInput) {
  const ns = validateNamespace(input.namespace);
  const { hub, account } = ctx.getBundle(input.account);
  const repos = input.repository
    ? [await hub.get<HubRepoRecord>(HubEndpoints.repo(ns, validateRepository(input.repository)))]
    : (await hub.paginate<HubRepoRecord>(HubEndpoints.listRepos(ns), { limit: 20 })).items;

  const findings: PostureFinding[] = [];
  for (const repo of repos) {
    const evidence = await gatherRepoEvidence(ctx, repo, input.account);
    findings.push(...evaluateRepoFindings(evidence, ctx.nowMs()));
  }
  const tokens = await safeFetchTokens(ctx, input.account);
  findings.push(...evalAccountRules(ctx, `dockerhub://${ns}`, tokens, input.driftDetected));
  return {
    namespace: ns,
    account: account.id,
    protected_repo_configured: repos.some((r) =>
      isProtectedRepo(`${r.namespace}/${r.name}`, ctx.runtime, account)
    ),
    summary: summarizeCounts(findings),
    findings,
  };
}

function resolveMissingPlatforms(
  inspection: OciManifestInspection,
  required: readonly string[]
): readonly string[] {
  const available = new Set(inspection.platforms.map((p) => `${p.os}/${p.architecture}`));
  if (!inspection.isMultiArch && inspection.config?.os && inspection.config.architecture) {
    available.add(`${inspection.config.os}/${inspection.config.architecture}`);
  }
  return required.filter((plat) => !available.has(plat));
}

async function resolveRollbackDigest(
  ctx: ServiceContext,
  input: VerifyOps11xDigestInput,
  ns: string,
  repo: string
): Promise<string | undefined> {
  if (input.rollbackDigest) return validateDigest(input.rollbackDigest);
  const { hub } = ctx.getBundle(input.account);
  const tags = (await hub.paginate<HubTagRecord>(HubEndpoints.listTags(ns, repo), { limit: 100 }))
    .items;
  return tags.find((t) => Boolean(t.digest) && t.digest !== input.targetDigest)?.digest;
}

async function checkRollbackAvailable(
  ctx: ServiceContext,
  input: VerifyOps11xDigestInput,
  ns: string,
  repo: string
): Promise<{ readonly rollbackReady: boolean; readonly rollbackDigest?: string }> {
  const rollbackDigest = await resolveRollbackDigest(ctx, input, ns, repo);
  if (!rollbackDigest || rollbackDigest === input.targetDigest) {
    return { rollbackReady: false, ...definedFields({ rollbackDigest }) };
  }
  const { oci } = ctx.getBundle(input.account);
  const head = await oci.headManifest(ns, repo, rollbackDigest);
  return { rollbackReady: head.exists, rollbackDigest };
}

export async function verifyOps11xDigest(ctx: ServiceContext, input: VerifyOps11xDigestInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const targetDigest = validateDigest(input.targetDigest);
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
  const inspection = await oci.inspectManifest(ns, repo, targetDigest, { includeReferrers: false });
  const missingPlatforms = resolveMissingPlatforms(inspection, input.requiredPlatforms ?? []);
  const rollback = await checkRollbackAvailable(ctx, input, ns, repo);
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

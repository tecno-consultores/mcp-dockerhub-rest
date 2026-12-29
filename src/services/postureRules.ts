// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { OciManifestInspection } from '../client/ociClient.js';
import type { AccountConfig } from '../config/inventory.js';
import { computeNMinus1Digest } from '../security/guardrails.js';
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

export interface RepoEvidence {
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

const UNSAFE_WEBHOOK_QUERY_RE =
  /[?&](?:token|secret|key|password|access_token|refresh_token|api_key|webhook_secret|auth)=/i;
const WEBHOOK_USERINFO_RE = /^https:\/\/[^/\s@]+@/i;

function hasUnsafeWebhookUrl(hookUrl: string): boolean {
  const trimmed = hookUrl.trim();
  return (
    !/^https:\/\//i.test(trimmed) ||
    WEBHOOK_USERINFO_RE.test(trimmed) ||
    UNSAFE_WEBHOOK_QUERY_RE.test(trimmed)
  );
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

function parseTokenTimestampMs(iso?: string | null): number {
  if (!iso) return Number.NaN;
  return Date.parse(iso);
}

function isTokenInactive(token: HubAccessTokenRecord, nowMs: number): boolean {
  if (!token.is_active) return false;
  const refMs = parseTokenTimestampMs(token.last_used ?? token.created_at);
  return !Number.isNaN(refMs) && nowMs - refMs > STALE_PULL_DAYS * DAY_MS;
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

function evalSec015ProtectedConfig(
  ctx: ServiceContext,
  account: AccountConfig,
  target: string
): PostureFinding {
  const writesEnabledForAccount = ctx.runtime.allowWrites && account.allowWrites;
  const hasProtected = ctx.runtime.protectedRepos.length > 0 || account.protectedRepos.length > 0;
  return writesEnabledForAccount && !hasProtected
    ? {
        ruleId: 'HUB-SEC-015',
        severity: 'HIGH',
        status: 'FAIL',
        target,
        message: 'Writes enabled without DOCKERHUB_PROTECTED_REPOS configured for audited account.',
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
      message: 'No verified drift baseline provided.',
    };
  }
  return driftDetected
    ? {
        ruleId: 'HUB-SEC-016',
        severity: 'MEDIUM',
        status: 'FAIL',
        target,
        message: 'Namespace drift detected against verified baseline.',
      }
    : {
        ruleId: 'HUB-SEC-016',
        severity: 'MEDIUM',
        status: 'PASS',
        target,
        message: 'Namespace matches verified canonical baseline snapshot.',
      };
}

export function evaluateAccountRules(input: {
  readonly ctx: ServiceContext;
  readonly account: AccountConfig;
  readonly target: string;
  readonly tokens?: readonly HubAccessTokenRecord[];
  readonly driftDetected?: boolean;
}): PostureFinding[] {
  return [
    evalSec011Tokens(input.target, input.tokens),
    evalSec012InactiveTokens(input.target, input.ctx.nowMs(), input.tokens),
    evalSec015ProtectedConfig(input.ctx, input.account, input.target),
    evalSec016Drift(input.target, input.driftDetected),
  ];
}

export function evaluateRepoFindings(ev: RepoEvidence, nowMs: number): PostureFinding[] {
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

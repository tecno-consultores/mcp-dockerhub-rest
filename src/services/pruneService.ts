// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import { validationError } from '../security/errors.js';
import {
  assertD1ProtectedRepo,
  computeNMinus1Digest,
  detectD8SharedProtectedTags,
  getTagProtectionReason,
} from '../security/guardrails.js';
import type { SafePlanTarget, SignedSafePlan, SkippedProtectedItem } from '../security/safeMode.js';
import {
  validateNamespace,
  validateRepository,
  validateSafeRegex,
} from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { HubRepoRecord, HubTagRecord, ServiceContext } from './types.js';

const DEFAULT_KEEP_LAST = 2;
const DEFAULT_MAX_DELETE = 50;
const HARD_MAX_DELETE = 100;
const DAY_MS = 86_400_000;

export interface PruneTagsPlanInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly keepLast?: number;
  readonly olderThanDays?: number;
  readonly stalePullDays?: number;
  readonly includeRegex?: string;
  readonly excludeRegex?: string;
  readonly protectLatest?: boolean;
  readonly protectSemver?: boolean;
  readonly protectNMinus1?: boolean;
  readonly allowProtectedRepoPrune?: boolean;
  readonly maxDelete?: number;
}

interface CompiledPrunePolicy {
  readonly keepLast: number;
  readonly maxDelete: number;
  readonly olderThanDays?: number;
  readonly stalePullDays?: number;
  readonly includeRe?: RegExp;
  readonly excludeRe?: RegExp;
  readonly allowDeleteLatest: boolean;
  readonly allowDeleteSemver: boolean;
  readonly allowDeleteNMinus1: boolean;
}

interface EvaluationContext {
  readonly policy: CompiledPrunePolicy;
  readonly allTags: readonly HubTagRecord[];
  readonly nMinus1Digest?: string;
  readonly immutable?: HubRepoRecord['immutable_tags_settings'];
  readonly nowMs: number;
}

interface EvaluationAccumulator {
  readonly targets: SafePlanTarget[];
  readonly skipped: SkippedProtectedItem[];
  readonly warnings: string[];
  readonly protectedNames: Set<string>;
  reclaimBytes: number;
}

function validateKeepLast(keepLast: number): void {
  if (!Number.isInteger(keepLast) || keepLast < 0) {
    throw validationError('keep_last must be a non-negative integer.');
  }
}

function validateMaxDelete(maxDelete: number): void {
  if (!Number.isInteger(maxDelete) || maxDelete < 1 || maxDelete > HARD_MAX_DELETE) {
    throw validationError(`max_delete must be between 1 and ${String(HARD_MAX_DELETE)}.`);
  }
}

function compilePrunePolicy(input: PruneTagsPlanInput): CompiledPrunePolicy {
  const keepLast = input.keepLast ?? DEFAULT_KEEP_LAST;
  const maxDelete = input.maxDelete ?? DEFAULT_MAX_DELETE;
  validateKeepLast(keepLast);
  validateMaxDelete(maxDelete);
  return {
    keepLast,
    maxDelete,
    allowDeleteLatest: input.protectLatest === false,
    allowDeleteSemver: input.protectSemver === false,
    allowDeleteNMinus1: input.protectNMinus1 === false,
    ...definedFields({
      olderThanDays: input.olderThanDays,
      stalePullDays: input.stalePullDays,
      includeRe: input.includeRegex ? validateSafeRegex(input.includeRegex) : undefined,
      excludeRe: input.excludeRegex ? validateSafeRegex(input.excludeRegex) : undefined,
    }),
  };
}

function isOlderThan(isoDate: string | null | undefined, days: number, nowMs: number): boolean {
  if (!isoDate) return true;
  const parsed = Date.parse(isoDate);
  return !Number.isNaN(parsed) && nowMs - parsed >= days * DAY_MS;
}

function matchesRegexFilters(name: string, policy: CompiledPrunePolicy): boolean {
  if (policy.includeRe && !policy.includeRe.test(name)) return false;
  return !policy.excludeRe || !policy.excludeRe.test(name);
}

function matchesAgeFilters(tag: HubTagRecord, policy: CompiledPrunePolicy, nowMs: number): boolean {
  if (
    policy.olderThanDays !== undefined &&
    !isOlderThan(tag.last_updated, policy.olderThanDays, nowMs)
  ) {
    return false;
  }
  return (
    policy.stalePullDays === undefined ||
    isOlderThan(tag.tag_last_pulled, policy.stalePullDays, nowMs)
  );
}

function classifyTagExclusion(
  tag: HubTagRecord,
  index: number,
  evalCtx: EvaluationContext
): string | undefined {
  const guardReason = getTagProtectionReason(
    tag,
    definedFields({
      nMinus1Digest: evalCtx.nMinus1Digest,
      immutable: evalCtx.immutable,
      allowDeleteLatest: evalCtx.policy.allowDeleteLatest,
      allowDeleteSemver: evalCtx.policy.allowDeleteSemver,
      allowDeleteNMinus1: evalCtx.policy.allowDeleteNMinus1,
    })
  );
  if (guardReason) return guardReason;
  return index < evalCtx.policy.keepLast ? 'POLICY_KEEP_LAST' : undefined;
}

function appendPruneTarget(
  tag: HubTagRecord,
  evalCtx: EvaluationContext,
  acc: EvaluationAccumulator
): void {
  const shared = detectD8SharedProtectedTags(tag, evalCtx.allTags, acc.protectedNames);
  if (shared.length > 0) {
    acc.warnings.push(
      `D8: Tag "${tag.name}" shares digest with protected tags (${shared.join(', ')}).`
    );
  }
  acc.targets.push({
    id: tag.name,
    ...definedFields({ digest: tag.digest, size_bytes: tag.full_size }),
  });
  acc.reclaimBytes += shared.length > 0 ? 0 : (tag.full_size ?? 0);
}

function evaluateOneTag(
  tag: HubTagRecord,
  index: number,
  evalCtx: EvaluationContext,
  acc: EvaluationAccumulator
): boolean {
  const reason = classifyTagExclusion(tag, index, evalCtx);
  if (reason) {
    acc.skipped.push({ target: tag.name, reason });
    acc.protectedNames.add(tag.name);
    return true;
  }
  const eligible =
    matchesRegexFilters(tag.name, evalCtx.policy) &&
    matchesAgeFilters(tag, evalCtx.policy, evalCtx.nowMs);
  if (!eligible) return true;
  if (acc.targets.length >= evalCtx.policy.maxDelete) {
    acc.warnings.push(`Prune batch capped at max_delete=${String(evalCtx.policy.maxDelete)}.`);
    return false;
  }
  appendPruneTarget(tag, evalCtx, acc);
  return true;
}

function evaluatePruneCandidates(evalCtx: EvaluationContext): EvaluationAccumulator {
  const sorted = [...evalCtx.allTags].sort((a, b) =>
    (b.last_updated ?? '').localeCompare(a.last_updated ?? '')
  );
  const acc: EvaluationAccumulator = {
    targets: [],
    skipped: [],
    warnings: [],
    protectedNames: new Set<string>(),
    reclaimBytes: 0,
  };
  for (let i = 0; i < sorted.length; i += 1) {
    if (!evaluateOneTag(sorted[i]!, i, evalCtx, acc)) break;
  }
  return acc;
}

export async function planPruneTags(
  ctx: ServiceContext,
  input: PruneTagsPlanInput
): Promise<SignedSafePlan> {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const slug = `${ns}/${repo}`;
  const policy = compilePrunePolicy(input);
  const { account, hub } = ctx.getBundle(input.account);
  assertD1ProtectedRepo(slug, ctx.runtime, account, input.allowProtectedRepoPrune);
  const repoMeta = await hub.get<HubRepoRecord>(HubEndpoints.repo(ns, repo));
  const tagsPage = await hub.paginate<HubTagRecord>(HubEndpoints.listTags(ns, repo), {
    limit: 500,
  });
  const evalResult = evaluatePruneCandidates({
    policy,
    allTags: tagsPage.items,
    nowMs: ctx.nowMs(),
    ...definedFields({
      nMinus1Digest: computeNMinus1Digest(tagsPage.items),
      immutable: repoMeta.immutable_tags_settings,
    }),
  });
  return ctx.planner.createPlan({
    account: account.id,
    action: 'prune_tags',
    repository: slug,
    targets: evalResult.targets,
    skipped_protected: evalResult.skipped,
    warnings: evalResult.warnings,
    estimated_reclaim_bytes: evalResult.reclaimBytes,
  });
}

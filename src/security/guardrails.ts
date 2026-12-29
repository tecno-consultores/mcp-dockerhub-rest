// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AccountConfig, RuntimeConfig } from '../config/inventory.js';
import { profileAllows, type ToolsetProfile } from '../config/profiles.js';
import { compareCodeUnits, definedFields } from '../utils/compact.js';
import { securityError } from './errors.js';
import { validateSafeRegex } from './validators.js';

const SEMVER_TAG_RE = /^v?\d+\.\d+\.\d+$/;

export interface WriteGateContext {
  readonly runtime: RuntimeConfig;
  readonly account: AccountConfig;
  readonly activeProfile: ToolsetProfile;
  readonly requiredProfile: ToolsetProfile;
  readonly principalHasMutate?: boolean;
}

export interface TagSummaryLike {
  readonly name: string;
  readonly digest?: string;
  readonly last_updated?: string;
}

export interface ImmutableSettingsLike {
  readonly enabled: boolean;
  readonly rules: readonly string[];
}

export interface TagProtectionOptions {
  readonly nMinus1Digest?: string;
  readonly allowDeleteLatest?: boolean;
  readonly allowDeleteSemver?: boolean;
  readonly allowDeleteNMinus1?: boolean;
  readonly immutable?: ImmutableSettingsLike;
}

export interface SelfTokenCheckContext {
  readonly activeTokenUuid?: string;
  readonly isCurrentSession?: boolean;
}

function matchesWildcardParts(target: string, parts: readonly string[]): boolean {
  let cursor = 0;
  for (const part of parts) {
    const found = target.indexOf(part, cursor);
    if (found < 0) return false;
    cursor = found + part.length;
  }
  return true;
}

export function matchesWildcardPattern(slug: string, pattern: string): boolean {
  const parts = pattern.trim().toLowerCase().split('*');
  const target = slug.trim().toLowerCase();
  if (parts.length === 1) return target === parts[0];
  if (!target.startsWith(parts[0]!) || !target.endsWith(parts[parts.length - 1]!)) {
    return false;
  }
  return matchesWildcardParts(target, parts);
}

export function isProtectedRepo(
  slug: string,
  runtime: RuntimeConfig,
  account: AccountConfig
): boolean {
  const patterns = [...runtime.protectedRepos, ...account.protectedRepos];
  return patterns.some((pattern) => matchesWildcardPattern(slug, pattern));
}

export function assertWriteEnabled(ctx: WriteGateContext): void {
  if (!profileAllows(ctx.activeProfile, ctx.requiredProfile)) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      `Active profile "${ctx.activeProfile}" cannot run "${ctx.requiredProfile}" mutations.`
    );
  }
  if (!ctx.runtime.allowWrites || !ctx.account.allowWrites) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      `Writes are disabled (DOCKERHUB_ALLOW_WRITES=${String(ctx.runtime.allowWrites)}, account.allowWrites=${String(ctx.account.allowWrites)}).`
    );
  }
  if (ctx.principalHasMutate === false) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      'HTTP principal lacks required dockerhub:mutate RBAC scope.'
    );
  }
}

export function assertD1ProtectedRepo(
  slug: string,
  runtime: RuntimeConfig,
  account: AccountConfig,
  allowProtectedRepoPrune = false
): void {
  if (!isProtectedRepo(slug, runtime, account) || allowProtectedRepoPrune) return;
  throw securityError(
    'GUARDRAIL_BLOCKED',
    `D1: Repository "${slug}" is protected by DOCKERHUB_PROTECTED_REPOS.`
  );
}

function parseTimestampMs(iso?: string): number {
  if (!iso) return Number.NEGATIVE_INFINITY;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? Number.NEGATIVE_INFINITY : ms;
}

function compareTagsNewestFirst(a: TagSummaryLike, b: TagSummaryLike): number {
  const aMs = parseTimestampMs(a.last_updated);
  const bMs = parseTimestampMs(b.last_updated);
  if (aMs !== bMs) return bMs > aMs ? 1 : -1;
  return compareCodeUnits(a.name, b.name);
}

function collectDistinctDigests(tags: readonly TagSummaryLike[]): string[] {
  const sorted = [...tags].sort(compareTagsNewestFirst);
  return [...new Set(sorted.map((t) => t.digest).filter((d): d is string => Boolean(d)))];
}

export function computeNMinus1Digest(tags: readonly TagSummaryLike[]): string | undefined {
  const releaseTags = tags.filter((t) => t.name === 'latest' || SEMVER_TAG_RE.test(t.name));
  const releaseDigests = collectDistinctDigests(releaseTags);
  if (releaseDigests.length >= 2) return releaseDigests[1];
  return collectDistinctDigests(tags)[1];
}

export function matchesImmutableTag(tagName: string, immutable?: ImmutableSettingsLike): boolean {
  if (!immutable || !immutable.enabled) return false;
  return immutable.rules.some((rule) => validateSafeRegex(rule).test(tagName));
}

function getD2NameReason(name: string, options: TagProtectionOptions): string | undefined {
  if (name === 'latest' && !options.allowDeleteLatest) return 'D2_PROTECTED_LATEST';
  if (SEMVER_TAG_RE.test(name) && !options.allowDeleteSemver) return 'D2_PROTECTED_SEMVER';
  return undefined;
}

function isProtectedNMinus1(tag: TagSummaryLike, options: TagProtectionOptions): boolean {
  return (
    Boolean(options.nMinus1Digest) &&
    tag.digest === options.nMinus1Digest &&
    !options.allowDeleteNMinus1
  );
}

export function getTagProtectionReason(
  tag: TagSummaryLike,
  options: TagProtectionOptions
): string | undefined {
  if (matchesImmutableTag(tag.name, options.immutable)) return 'D3_IMMUTABLE_TAG';
  const nameReason = getD2NameReason(tag.name, options);
  if (nameReason) return nameReason;
  return isProtectedNMinus1(tag, options) ? 'D2_PROTECTED_N_MINUS_1' : undefined;
}

export function assertD5RepoDeleteAllowed(
  runtime: RuntimeConfig,
  account: AccountConfig,
  activeProfile: ToolsetProfile,
  principalHasMutate?: boolean
): void {
  assertWriteEnabled({
    runtime,
    account,
    activeProfile,
    requiredProfile: 'full',
    ...definedFields({ principalHasMutate }),
  });
  if (!runtime.allowRepoDelete) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      'D5: Repository deletion requires DOCKERHUB_ALLOW_REPO_DELETE=true.'
    );
  }
}

export function assertD6TokenMutationsAllowed(
  runtime: RuntimeConfig,
  account: AccountConfig,
  activeProfile: ToolsetProfile,
  principalHasMutate?: boolean
): void {
  assertWriteEnabled({
    runtime,
    account,
    activeProfile,
    requiredProfile: 'admin-ops',
    ...definedFields({ principalHasMutate }),
  });
  if (!runtime.allowTokenMutations) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      'D6: Token mutations require DOCKERHUB_ALLOW_TOKEN_MUTATIONS=true.'
    );
  }
}

export function assertD6OrgMutationsAllowed(
  runtime: RuntimeConfig,
  account: AccountConfig,
  activeProfile: ToolsetProfile,
  principalHasMutate?: boolean
): void {
  assertWriteEnabled({
    runtime,
    account,
    activeProfile,
    requiredProfile: 'admin-ops',
    ...definedFields({ principalHasMutate }),
  });
  if (!runtime.allowOrgMutations) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      'D6: Organization/group mutations require DOCKERHUB_ALLOW_ORG_MUTATIONS=true.'
    );
  }
}

function matchesTokenUuid(expected: string | undefined, targetUuid: string): boolean {
  return Boolean(expected) && expected!.toLowerCase() === targetUuid.toLowerCase();
}

export function assertD7NotSelfToken(
  account: AccountConfig,
  targetUuid: string,
  checkCtx: SelfTokenCheckContext = {}
): void {
  const isSameAccountUuid = matchesTokenUuid(account.tokenUuid, targetUuid);
  const isSameActiveUuid = matchesTokenUuid(checkCtx.activeTokenUuid, targetUuid);
  if (isSameAccountUuid || isSameActiveUuid || checkCtx.isCurrentSession === true) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      'D7 (non-overridable): Cannot revoke or delete the active session PAT/OAT.'
    );
  }
}

export function detectD8SharedProtectedTags(
  candidate: TagSummaryLike,
  allTags: readonly TagSummaryLike[],
  protectedTagNames: ReadonlySet<string>
): readonly string[] {
  if (!candidate.digest) return [];
  return allTags
    .filter(
      (other) =>
        other.name !== candidate.name &&
        other.digest === candidate.digest &&
        protectedTagNames.has(other.name)
    )
    .map((other) => other.name);
}

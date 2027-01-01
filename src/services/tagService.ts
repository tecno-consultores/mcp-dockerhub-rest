// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import type { OciManifestInspection } from '../client/ociClient.js';
import { securityError } from '../security/errors.js';
import {
  assertD1ProtectedRepo,
  computeNMinus1Digest,
  detectD8SharedProtectedTags,
  getTagProtectionReason,
} from '../security/guardrails.js';
import type { SignedSafePlan } from '../security/safeMode.js';
import {
  validateNamespace,
  validateReference,
  validateRepository,
  validateTag,
} from '../security/validators.js';
import { compareCodeUnits, definedFields } from '../utils/compact.js';
import type { HubRepoRecord, HubTagRecord, ServiceContext } from './types.js';

export interface DeleteTagPlanInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly tag: string;
  readonly allowDeleteLatest?: boolean;
  readonly allowDeleteSemver?: boolean;
  readonly allowDeleteNMinus1?: boolean;
  readonly allowProtectedRepoPrune?: boolean;
}

function summarizeTag(tag: HubTagRecord) {
  const arches = (tag.images ?? []).map((img) => `${img.os}/${img.architecture}`);
  const sizeMb = Math.round(((tag.full_size ?? 0) / (1024 * 1024)) * 10) / 10;
  return {
    name: tag.name,
    size_mb: sizeMb,
    architectures: arches,
    ...definedFields({
      digest: tag.digest,
      last_updated: tag.last_updated,
      last_pulled: tag.tag_last_pulled ?? undefined,
    }),
  };
}

export async function listTags(
  ctx: ServiceContext,
  namespace: string,
  repository: string,
  options: { readonly account?: string; readonly limit?: number } = {}
) {
  const ns = validateNamespace(namespace);
  const repo = validateRepository(repository);
  const { hub } = ctx.getBundle(options.account);
  const page = await hub.paginate<HubTagRecord>(HubEndpoints.listTags(ns, repo), {
    limit: options.limit ?? 50,
  });
  return {
    repository: `${ns}/${repo}`,
    items: page.items.map(summarizeTag),
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

export async function getTag(
  ctx: ServiceContext,
  input: {
    readonly namespace: string;
    readonly repository: string;
    readonly tag: string;
    readonly account?: string;
  }
) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const validTag = validateTag(input.tag);
  const { hub } = ctx.getBundle(input.account);
  return hub.get<HubTagRecord>(HubEndpoints.tag(ns, repo, validTag));
}

export async function inspectOciManifest(
  ctx: ServiceContext,
  input: {
    readonly account?: string;
    readonly namespace: string;
    readonly repository: string;
    readonly reference: string;
    readonly includeConfig?: boolean;
    readonly includeReferrers?: boolean;
    readonly registry?: string;
  }
): Promise<OciManifestInspection> {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const ref = validateReference(input.reference);
  const { oci } = ctx.getBundle(input.account);
  return oci.inspectManifest(
    ns,
    repo,
    ref,
    definedFields({
      includeConfig: input.includeConfig,
      includeReferrers: input.includeReferrers,
      registry: input.registry,
    })
  );
}

function platformKeys(inspection: OciManifestInspection): string[] {
  return inspection.platforms
    .map((p) =>
      p.variant ? `${p.os}/${p.architecture}/${p.variant}` : `${p.os}/${p.architecture}`
    )
    .sort(compareCodeUnits);
}

export async function compareTags(
  ctx: ServiceContext,
  input: {
    readonly account?: string;
    readonly namespace: string;
    readonly repository: string;
    readonly baseRef: string;
    readonly targetRef: string;
    readonly registry?: string;
  }
) {
  const base = await inspectOciManifest(ctx, {
    namespace: input.namespace,
    repository: input.repository,
    reference: input.baseRef,
    ...definedFields({ account: input.account, registry: input.registry }),
  });
  const target = await inspectOciManifest(ctx, {
    namespace: input.namespace,
    repository: input.repository,
    reference: input.targetRef,
    ...definedFields({ account: input.account, registry: input.registry }),
  });
  const basePlatforms = platformKeys(base);
  const targetPlatforms = platformKeys(target);
  return {
    ...definedFields({ registry: base.registry }),
    repository: base.repository,
    same_digest: base.digest !== '' && base.digest === target.digest,
    base: {
      ref: base.reference,
      digest: base.digest,
      size_bytes: base.totalSizeBytes,
      platforms: basePlatforms,
    },
    target: {
      ref: target.reference,
      digest: target.digest,
      size_bytes: target.totalSizeBytes,
      platforms: targetPlatforms,
    },
    size_delta_bytes: target.totalSizeBytes - base.totalSizeBytes,
    added_platforms: targetPlatforms.filter((p) => !basePlatforms.includes(p)),
    removed_platforms: basePlatforms.filter((p) => !targetPlatforms.includes(p)),
  };
}

function collectProtectedTagNames(
  allTags: readonly HubTagRecord[],
  nMinus1Digest: string | undefined,
  immutable: HubRepoRecord['immutable_tags_settings']
): Set<string> {
  const set = new Set<string>();
  for (const t of allTags) {
    const reason = getTagProtectionReason(t, definedFields({ nMinus1Digest, immutable }));
    if (reason) set.add(t.name);
  }
  return set;
}

function buildDeleteWarnings(shared: readonly string[], truncated: boolean): string[] {
  const warnings: string[] = [];
  if (shared.length > 0) {
    warnings.push(`D8: SHARED_DIGEST_WITH_PROTECTED_TAG (${shared.join(', ')})`);
  }
  if (truncated) {
    warnings.push('Tag listing exceeded 500 items; verify sibling tags beyond page limit.');
  }
  return warnings;
}

export async function planDeleteTag(
  ctx: ServiceContext,
  input: DeleteTagPlanInput
): Promise<SignedSafePlan> {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const tagName = validateTag(input.tag);
  const slug = `${ns}/${repo}`;
  const { account, hub } = ctx.getBundle(input.account);
  assertD1ProtectedRepo(slug, ctx.runtime, account, input.allowProtectedRepoPrune);
  const repoMeta = await hub.get<HubRepoRecord>(HubEndpoints.repo(ns, repo));
  const tagsPage = await hub.paginate<HubTagRecord>(HubEndpoints.listTags(ns, repo), {
    limit: 500,
  });
  const target = await hub.get<HubTagRecord>(HubEndpoints.tag(ns, repo, tagName));
  const nMinus1Digest = computeNMinus1Digest(tagsPage.items);
  const reason = getTagProtectionReason(
    target,
    definedFields({
      nMinus1Digest,
      immutable: repoMeta.immutable_tags_settings,
      allowDeleteLatest: input.allowDeleteLatest,
      allowDeleteSemver: input.allowDeleteSemver,
      allowDeleteNMinus1: input.allowDeleteNMinus1,
    })
  );
  if (reason) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      `Tag "${tagName}" on "${slug}" is protected by guardrail ${reason}.`
    );
  }
  const protectedSet = collectProtectedTagNames(
    tagsPage.items,
    nMinus1Digest,
    repoMeta.immutable_tags_settings
  );
  const shared = detectD8SharedProtectedTags(target, tagsPage.items, protectedSet);
  return ctx.planner.createPlan({
    account: account.id,
    action: 'delete_tag',
    repository: slug,
    targets: [
      { id: tagName, ...definedFields({ digest: target.digest, size_bytes: target.full_size }) },
    ],
    warnings: buildDeleteWarnings(shared, tagsPage.truncated),
    estimated_reclaim_bytes: shared.length > 0 ? 0 : (target.full_size ?? 0),
  });
}

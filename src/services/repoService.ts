// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import { validationError } from '../security/errors.js';
import {
  assertD1ProtectedRepo,
  assertD5RepoDeleteAllowed,
  assertWriteEnabled,
} from '../security/guardrails.js';
import type { SignedSafePlan } from '../security/safeMode.js';
import {
  sanitizePromptText,
  validateNamespace,
  validateRepository,
} from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { HubRepoRecord, ServiceContext } from './types.js';

export interface CreateRepoInput {
  readonly account?: string;
  readonly namespace: string;
  readonly name: string;
  readonly description?: string;
  readonly fullDescription?: string;
  readonly isPrivate?: boolean;
}

export interface UpdateRepoInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly description?: string;
  readonly fullDescription?: string;
}

export interface SetPrivacyInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly isPrivate: boolean;
}

export interface DeleteRepoPlanInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly confirmSlug: string;
}

function summarizeRepo(repo: HubRepoRecord) {
  return {
    slug: `${repo.namespace}/${repo.name}`,
    namespace: repo.namespace,
    name: repo.name,
    is_private: repo.is_private,
    star_count: repo.star_count ?? 0,
    pull_count: repo.pull_count ?? 0,
    ...definedFields({
      description:
        repo.description !== undefined ? sanitizePromptText(repo.description, 256) : undefined,
      last_updated: repo.last_updated,
      immutable_tags_enabled: repo.immutable_tags_settings?.enabled,
    }),
  };
}

function sanitizePublicRepo(repo: HubRepoRecord): HubRepoRecord {
  if (repo.is_private) return repo;
  return {
    ...repo,
    ...definedFields({
      description:
        repo.description !== undefined ? sanitizePromptText(repo.description, 512) : undefined,
      full_description:
        repo.full_description !== undefined
          ? sanitizePromptText(repo.full_description, 25_000)
          : undefined,
    }),
  };
}

export async function listRepositories(
  ctx: ServiceContext,
  namespace: string,
  accountId?: string,
  limit = 50
) {
  const ns = validateNamespace(namespace);
  const { hub } = ctx.getBundle(accountId);
  const page = await hub.paginate<HubRepoRecord>(HubEndpoints.listRepos(ns), { limit });
  return {
    namespace: ns,
    items: page.items.map(summarizeRepo),
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

export async function getRepository(
  ctx: ServiceContext,
  namespace: string,
  repository: string,
  accountId?: string
) {
  const ns = validateNamespace(namespace);
  const repo = validateRepository(repository);
  const { hub } = ctx.getBundle(accountId);
  const record = await hub.get<HubRepoRecord>(HubEndpoints.repo(ns, repo));
  return sanitizePublicRepo(record);
}

export async function createRepository(ctx: ServiceContext, input: CreateRepoInput) {
  const ns = validateNamespace(input.namespace);
  const name = validateRepository(input.name);
  const { account, hub } = ctx.getBundle(input.account);
  assertWriteEnabled({
    runtime: ctx.runtime,
    account,
    activeProfile: ctx.activeProfile,
    requiredProfile: 'release-ops',
    ...definedFields({ principalHasMutate: ctx.principalHasMutate }),
  });
  const payload = {
    name,
    is_private: input.isPrivate ?? true,
    ...definedFields({
      description: input.description,
      full_description: input.fullDescription,
    }),
  };
  const created = await hub.post<HubRepoRecord>(HubEndpoints.listRepos(ns), payload, {
    authRequired: true,
  });
  ctx.auditLogger.record({
    event: 'repo.create',
    account: account.id,
    action: 'create_repository',
    outcome: 'EXECUTED',
    details: { repository: `${ns}/${name}`, is_private: created.is_private },
  });
  return created;
}

export async function updateRepository(ctx: ServiceContext, input: UpdateRepoInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const { account, hub } = ctx.getBundle(input.account);
  assertWriteEnabled({
    runtime: ctx.runtime,
    account,
    activeProfile: ctx.activeProfile,
    requiredProfile: 'release-ops',
    ...definedFields({ principalHasMutate: ctx.principalHasMutate }),
  });
  const body = definedFields({
    description: input.description,
    full_description: input.fullDescription,
  });
  const updated = await hub.patch<HubRepoRecord>(HubEndpoints.repo(ns, repo), body, {
    authRequired: true,
  });
  ctx.auditLogger.record({
    event: 'repo.update',
    account: account.id,
    action: 'update_repository',
    outcome: 'EXECUTED',
    details: { repository: `${ns}/${repo}`, updated_fields: Object.keys(body) },
  });
  return updated;
}

export async function setRepositoryPrivacy(
  ctx: ServiceContext,
  input: SetPrivacyInput
): Promise<
  | { readonly mode: 'APPLIED'; readonly repository: HubRepoRecord }
  | { readonly mode: 'SAFE_PLAN_REQUIRED'; readonly plan: SignedSafePlan }
> {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const { account, hub } = ctx.getBundle(input.account);
  assertWriteEnabled({
    runtime: ctx.runtime,
    account,
    activeProfile: ctx.activeProfile,
    requiredProfile: 'admin-ops',
    ...definedFields({ principalHasMutate: ctx.principalHasMutate }),
  });
  if (input.isPrivate) {
    const updated = await hub.post<HubRepoRecord>(
      HubEndpoints.repoPrivacy(ns, repo),
      { is_private: true },
      { authRequired: true }
    );
    ctx.auditLogger.record({
      event: 'repo.privacy',
      account: account.id,
      action: 'set_repository_privacy',
      outcome: 'EXECUTED',
      details: { repository: `${ns}/${repo}`, is_private: true },
    });
    return { mode: 'APPLIED', repository: updated };
  }
  const current = await hub.get<HubRepoRecord>(HubEndpoints.repo(ns, repo));
  const plan = ctx.planner.createPlan({
    account: account.id,
    action: 'make_repository_public',
    repository: `${ns}/${repo}`,
    targets: [{ id: `${ns}/${repo}`, metadata: { pull_count: current.pull_count ?? 0 } }],
    warnings: [
      `D4: Exposing "${ns}/${repo}" from private to public makes all tags world-readable.`,
    ],
  });
  return { mode: 'SAFE_PLAN_REQUIRED', plan };
}

export async function planDeleteRepository(
  ctx: ServiceContext,
  input: DeleteRepoPlanInput
): Promise<SignedSafePlan> {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const slug = `${ns}/${repo}`;
  const { account, hub } = ctx.getBundle(input.account);
  assertD5RepoDeleteAllowed(ctx.runtime, account, ctx.activeProfile, ctx.principalHasMutate);
  assertD1ProtectedRepo(slug, ctx.runtime, account, false);
  if (input.confirmSlug.trim() !== slug) {
    throw validationError(`confirmSlug must exactly match "${slug}".`);
  }
  const existing = await hub.get<HubRepoRecord>(HubEndpoints.repo(ns, repo));
  return ctx.planner.createPlan({
    account: account.id,
    action: 'delete_repository',
    repository: slug,
    targets: [{ id: slug, metadata: { pull_count: existing.pull_count ?? 0 } }],
    warnings: [`D5: Permanently deletes repository "${slug}" and all its tags.`],
  });
}

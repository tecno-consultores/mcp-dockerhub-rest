// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import { validationError } from '../security/errors.js';
import { sanitizePromptText } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { ServiceContext } from './types.js';

export interface SearchPublicInput {
  readonly account?: string;
  readonly query: string;
  readonly limit?: number;
  readonly isOfficial?: boolean;
  readonly isAutomated?: boolean;
}

interface RawSearchResult {
  readonly repo_name: string;
  readonly short_description?: string;
  readonly star_count?: number;
  readonly pull_count?: number;
  readonly is_official?: boolean;
  readonly is_automated?: boolean;
}

function sanitizeSearchItem(item: RawSearchResult): RawSearchResult {
  return {
    ...item,
    repo_name: sanitizePromptText(item.repo_name, 256),
    ...definedFields({
      short_description:
        item.short_description !== undefined
          ? sanitizePromptText(item.short_description, 512)
          : undefined,
    }),
  };
}

export function getWhoami(ctx: ServiceContext, accountId?: string) {
  const { account, hub } = ctx.getBundle(accountId);
  return {
    account_id: account.id,
    account_type: account.accountType,
    authenticated: account.accountType !== 'anonymous' && Boolean(account.token),
    allow_writes: ctx.runtime.allowWrites && account.allowWrites,
    profile: ctx.activeProfile,
    circuit_breaker: hub.circuitBreaker.getSnapshot(),
    ...definedFields({
      username: account.username,
      default_namespace: account.defaultNamespace,
    }),
  };
}

export function listConfiguredAccounts(ctx: ServiceContext) {
  return ctx.listBundles().map(({ account, hub }) => ({
    id: account.id,
    account_type: account.accountType,
    is_default: account.id === ctx.runtime.defaultAccountId,
    authenticated: account.accountType !== 'anonymous' && Boolean(account.token),
    allow_writes: ctx.runtime.allowWrites && account.allowWrites,
    protected_repos_count: account.protectedRepos.length,
    circuit_state: hub.circuitBreaker.getSnapshot().state,
    ...definedFields({
      username: account.username,
      default_namespace: account.defaultNamespace,
      token_env: account.tokenEnvName,
    }),
  }));
}

export async function searchPublicRepositories(ctx: ServiceContext, input: SearchPublicInput) {
  const query = input.query.trim();
  if (!query || query.length > 200) {
    throw validationError('Search query must be between 1 and 200 characters.');
  }
  const { hub } = ctx.getBundle(input.account);
  const page = await hub.paginate<RawSearchResult>(HubEndpoints.searchPublic(), {
    limit: input.limit ?? 25,
    query: {
      query,
      ...definedFields({
        is_official: input.isOfficial,
        is_automated: input.isAutomated,
      }),
    },
  });
  return {
    items: page.items.map(sanitizeSearchItem),
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

export function getRateLimitsSnapshot(ctx: ServiceContext, accountId?: string) {
  const { account, hub, oci } = ctx.getBundle(accountId);
  return {
    account: account.id,
    hub: hub.rateLimiter.getSnapshot().hub ?? null,
    oci: oci.rateLimiter.getSnapshot().oci ?? null,
    circuit_breaker: hub.circuitBreaker.getSnapshot(),
  };
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import { assertWriteEnabled } from '../security/guardrails.js';
import {
  validateNamespace,
  validateRepository,
  validateSafeRegex,
} from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { HubRepoRecord, ServiceContext } from './types.js';

export interface ImmutableTagsInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly rules: readonly string[];
}

export interface UpdateImmutableTagsInput extends ImmutableTagsInput {
  readonly enabled: boolean;
}

function validateRules(rules: readonly string[]): readonly string[] {
  return rules.map((rule) => {
    validateSafeRegex(rule);
    return rule;
  });
}

export async function getImmutableTags(
  ctx: ServiceContext,
  namespace: string,
  repository: string,
  accountId?: string
) {
  const ns = validateNamespace(namespace);
  const repo = validateRepository(repository);
  const { hub } = ctx.getBundle(accountId);
  const meta = await hub.get<HubRepoRecord>(HubEndpoints.repo(ns, repo));
  const settings = meta.immutable_tags_settings ?? { enabled: false, rules: [] };
  return { repository: `${ns}/${repo}`, enabled: settings.enabled, rules: settings.rules };
}

export async function verifyImmutableTags(ctx: ServiceContext, input: ImmutableTagsInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const safeRules = validateRules(input.rules);
  const { hub } = ctx.getBundle(input.account);
  return hub.post<{ readonly matched_tags: readonly string[]; readonly rules: readonly string[] }>(
    HubEndpoints.verifyImmutableTags(ns, repo),
    { rules: safeRules },
    { authRequired: true }
  );
}

export async function updateImmutableTags(ctx: ServiceContext, input: UpdateImmutableTagsInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const safeRules = validateRules(input.rules);
  const { account, hub } = ctx.getBundle(input.account);
  assertWriteEnabled({
    runtime: ctx.runtime,
    account,
    activeProfile: ctx.activeProfile,
    requiredProfile: 'release-ops',
    ...definedFields({ principalHasMutate: ctx.principalHasMutate }),
  });
  const updated = await hub.patch<{ readonly enabled: boolean; readonly rules: readonly string[] }>(
    HubEndpoints.immutableTags(ns, repo),
    { enabled: input.enabled, rules: safeRules },
    { authRequired: true }
  );
  ctx.auditLogger.record({
    event: 'immutable_tags.update',
    account: account.id,
    action: 'update_immutable_tags',
    outcome: 'EXECUTED',
    details: {
      repository: `${ns}/${repo}`,
      enabled: updated.enabled,
      rules_count: updated.rules.length,
    },
  });
  return { repository: `${ns}/${repo}`, ...updated };
}

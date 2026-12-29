// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import { DockerHubError } from '../security/errors.js';
import { assertWriteEnabled } from '../security/guardrails.js';
import { redactString } from '../security/redactor.js';
import type { SignedSafePlan } from '../security/safeMode.js';
import { assertAllowedOutboundUrl, assertPublicHostname } from '../security/ssrfGuard.js';
import {
  validateNamespace,
  validateRepository,
  validateWebhookSlug,
  validateWebhookUrl,
} from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { HubWebhookRecord, ServiceContext } from './types.js';

export interface CreateWebhookInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly name: string;
  readonly hookUrl: string;
}

export interface DeleteWebhookPlanInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly slug: string;
}

function sanitizeWebhook(item: HubWebhookRecord) {
  return {
    slug: item.slug,
    name: item.name,
    webhooks: (item.webhooks ?? []).map((w) => ({
      name: w.name,
      hook_url: redactString(w.hook_url),
    })),
  };
}

function resolveWebhookListOpts(
  options?: string | { readonly account?: string; readonly limit?: number }
): { readonly account?: string; readonly limit: number } {
  if (!options) return { limit: 50 };
  if (typeof options === 'string') return { account: options, limit: 50 };
  return { ...definedFields({ account: options.account }), limit: options.limit ?? 50 };
}

export async function listWebhooks(
  ctx: ServiceContext,
  namespace: string,
  repository: string,
  options?: string | { readonly account?: string; readonly limit?: number }
) {
  const ns = validateNamespace(namespace);
  const repo = validateRepository(repository);
  const { account, limit } = resolveWebhookListOpts(options);
  const { hub } = ctx.getBundle(account);
  const page = await hub.paginate<HubWebhookRecord>(HubEndpoints.webhooks(ns, repo), {
    limit,
    authRequired: true,
  });
  return {
    repository: `${ns}/${repo}`,
    items: page.items.map(sanitizeWebhook),
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

export async function getWebhookHistory(
  ctx: ServiceContext,
  input: {
    readonly account?: string;
    readonly namespace: string;
    readonly repository: string;
    readonly slug: string;
    readonly limit?: number;
  }
) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const slug = validateWebhookSlug(input.slug);
  const { hub } = ctx.getBundle(input.account);
  const page = await hub.paginate<Record<string, unknown>>(
    HubEndpoints.webhookHistory(ns, repo, slug),
    { limit: input.limit ?? 50, authRequired: true }
  );
  return {
    repository: `${ns}/${repo}`,
    slug,
    items: page.items,
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

export async function createWebhook(ctx: ServiceContext, input: CreateWebhookInput) {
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
  const parsedUrl = validateWebhookUrl(input.hookUrl);
  assertAllowedOutboundUrl(parsedUrl.toString(), 'webhook');
  if (ctx.runtime.offline) {
    throw new DockerHubError('Outbound network calls are blocked in DOCKERHUB_OFFLINE mode.', {
      code: 'OFFLINE_MODE_ACTIVE',
      exitCode: 4,
      retryable: false,
    });
  }
  await assertPublicHostname(parsedUrl.hostname, ctx.dnsResolver);
  const created = await hub.post<HubWebhookRecord>(
    HubEndpoints.webhooks(ns, repo),
    {
      name: input.name.trim(),
      webhooks: [{ name: input.name.trim(), hook_url: parsedUrl.toString() }],
    },
    { authRequired: true }
  );
  const safe = sanitizeWebhook(created);
  ctx.auditLogger.record({
    event: 'webhook.create',
    account: account.id,
    action: 'create_webhook',
    outcome: 'EXECUTED',
    details: { repository: `${ns}/${repo}`, slug: safe.slug, name: safe.name },
  });
  return safe;
}

export function planDeleteWebhook(
  ctx: ServiceContext,
  input: DeleteWebhookPlanInput
): SignedSafePlan {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const slug = validateWebhookSlug(input.slug);
  const { account } = ctx.getBundle(input.account);
  return ctx.planner.createPlan({
    account: account.id,
    action: 'delete_webhook',
    repository: `${ns}/${repo}`,
    targets: [{ id: slug }],
    warnings: [`Deletes webhook "${slug}" on "${ns}/${repo}".`],
  });
}

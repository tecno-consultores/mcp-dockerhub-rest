// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import { assertWriteEnabled } from '../security/guardrails.js';
import { redactString } from '../security/redactor.js';
import type { SignedSafePlan } from '../security/safeMode.js';
import { assertAllowedOutboundUrl, assertPublicHostname } from '../security/ssrfGuard.js';
import {
  validateNamespace,
  validateRepository,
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

export async function listWebhooks(
  ctx: ServiceContext,
  namespace: string,
  repository: string,
  accountId?: string
) {
  const ns = validateNamespace(namespace);
  const repo = validateRepository(repository);
  const { hub } = ctx.getBundle(accountId);
  const res = await hub.get<{ readonly results?: readonly HubWebhookRecord[] }>(
    HubEndpoints.webhooks(ns, repo),
    { authRequired: true }
  );
  return { repository: `${ns}/${repo}`, items: (res.results ?? []).map(sanitizeWebhook) };
}

export async function getWebhookHistory(
  ctx: ServiceContext,
  input: {
    readonly account?: string;
    readonly namespace: string;
    readonly repository: string;
    readonly slug: string;
  }
) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const { hub } = ctx.getBundle(input.account);
  const res = await hub.get<{ readonly results?: readonly Record<string, unknown>[] }>(
    HubEndpoints.webhookHistory(ns, repo, input.slug.trim()),
    { authRequired: true }
  );
  return { repository: `${ns}/${repo}`, slug: input.slug.trim(), items: res.results ?? [] };
}

export async function createWebhook(ctx: ServiceContext, input: CreateWebhookInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const parsedUrl = validateWebhookUrl(input.hookUrl);
  assertAllowedOutboundUrl(parsedUrl.toString(), 'webhook');
  await assertPublicHostname(parsedUrl.hostname, ctx.dnsResolver);
  const { account, hub } = ctx.getBundle(input.account);
  assertWriteEnabled({
    runtime: ctx.runtime,
    account,
    activeProfile: ctx.activeProfile,
    requiredProfile: 'release-ops',
    ...definedFields({ principalHasMutate: ctx.principalHasMutate }),
  });
  const created = await hub.post<HubWebhookRecord>(
    HubEndpoints.webhooks(ns, repo),
    {
      name: input.name.trim(),
      webhooks: [{ name: input.name.trim(), hook_url: parsedUrl.toString() }],
    },
    { authRequired: true }
  );
  return sanitizeWebhook(created);
}

export function planDeleteWebhook(
  ctx: ServiceContext,
  input: DeleteWebhookPlanInput
): SignedSafePlan {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const slug = input.slug.trim();
  const { account } = ctx.getBundle(input.account);
  return ctx.planner.createPlan({
    account: account.id,
    action: 'delete_webhook',
    repository: `${ns}/${repo}`,
    targets: [{ id: slug }],
    warnings: [`Deletes webhook "${slug}" on "${ns}/${repo}".`],
  });
}

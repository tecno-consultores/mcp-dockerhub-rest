// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import {
  assertD6OrgMutationsAllowed,
  assertD6TokenMutationsAllowed,
  assertD7NotSelfToken,
} from '../security/guardrails.js';
import type { SignedSafePlan } from '../security/safeMode.js';
import { validateNamespace, validateRepository, validateUuid } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { HubAccessTokenRecord, ServiceContext } from './types.js';

export interface CreateTokenInput {
  readonly account?: string;
  readonly tokenLabel: string;
  readonly scopes: readonly string[];
  readonly expiresAt?: string;
}

export interface RevokeTokenPlanInput {
  readonly account?: string;
  readonly tokenUuid: string;
  readonly tokenLabel?: string;
}

export interface ManageRepoGroupInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly groupId: number;
  readonly permission?: 'read' | 'write' | 'admin';
  readonly action: 'grant' | 'update' | 'remove';
}

function projectSafeToken(item: HubAccessTokenRecord) {
  return {
    uuid: item.uuid,
    token_label: item.token_label,
    scopes: item.scopes,
    is_active: item.is_active,
    ...definedFields({
      created_at: item.created_at,
      last_used: item.last_used ?? undefined,
      expires_at: item.expires_at ?? undefined,
    }),
  };
}

export async function listAccessTokens(ctx: ServiceContext, accountId?: string, limit = 50) {
  const { hub } = ctx.getBundle(accountId);
  const page = await hub.paginate<HubAccessTokenRecord>(HubEndpoints.accessTokens(), {
    limit,
    authRequired: true,
  });
  return {
    items: page.items.map(projectSafeToken),
    total_count: page.totalCount,
    truncated: page.truncated,
  };
}

export async function createAccessToken(ctx: ServiceContext, input: CreateTokenInput) {
  const { account, hub } = ctx.getBundle(input.account);
  assertD6TokenMutationsAllowed(ctx.runtime, account, ctx.activeProfile);
  const created = await hub.post<HubAccessTokenRecord>(
    HubEndpoints.accessTokens(),
    {
      token_label: input.tokenLabel.trim(),
      scopes: input.scopes,
      ...definedFields({ expires_at: input.expiresAt }),
    },
    { authRequired: true }
  );
  ctx.auditLogger.record({
    event: 'token.create',
    account: account.id,
    action: 'create_access_token',
    outcome: 'EXECUTED',
    details: { uuid: created.uuid, token_label: created.token_label },
  });
  return projectSafeToken(created);
}

function resolveTokenLabel(matched?: HubAccessTokenRecord, inputLabel?: string): string {
  return matched?.token_label ?? inputLabel ?? 'unknown';
}

export async function planRevokeAccessToken(
  ctx: ServiceContext,
  input: RevokeTokenPlanInput
): Promise<SignedSafePlan> {
  const uuid = validateUuid(input.tokenUuid);
  const { account, hub } = ctx.getBundle(input.account);
  assertD6TokenMutationsAllowed(ctx.runtime, account, ctx.activeProfile);
  const existing = await hub.paginate<HubAccessTokenRecord>(HubEndpoints.accessTokens(), {
    limit: 200,
  });
  const matched = existing.items.find((t) => t.uuid.toLowerCase() === uuid.toLowerCase());
  const label = resolveTokenLabel(matched, input.tokenLabel);
  assertD7NotSelfToken(account, uuid, label);
  return ctx.planner.createPlan({
    account: account.id,
    action: 'revoke_access_token',
    targets: [{ id: uuid, metadata: { token_label: label } }],
    warnings: [`Revoking token "${uuid}" permanently invalidates its credentials.`],
  });
}

export async function listOrgGroups(ctx: ServiceContext, org: string, accountId?: string) {
  const validOrg = validateNamespace(org);
  const { hub } = ctx.getBundle(accountId);
  const res = await hub.get<{ readonly results?: readonly Record<string, unknown>[] }>(
    HubEndpoints.orgGroups(validOrg),
    { authRequired: true }
  );
  return { org: validOrg, items: res.results ?? [] };
}

export async function listOrgMembers(ctx: ServiceContext, org: string, accountId?: string) {
  const validOrg = validateNamespace(org);
  const { hub } = ctx.getBundle(accountId);
  const res = await hub.get<{ readonly results?: readonly Record<string, unknown>[] }>(
    HubEndpoints.orgMembers(validOrg),
    { authRequired: true }
  );
  return { org: validOrg, items: res.results ?? [] };
}

export async function manageRepoGroupAccess(ctx: ServiceContext, input: ManageRepoGroupInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const { account, hub } = ctx.getBundle(input.account);
  assertD6OrgMutationsAllowed(ctx.runtime, account, ctx.activeProfile);
  if (input.action === 'remove') {
    await hub.delete(HubEndpoints.repoGroup(ns, repo, input.groupId), { authRequired: true });
    return { repository: `${ns}/${repo}`, group_id: input.groupId, removed: true };
  }
  const permission = input.permission ?? 'read';
  const res =
    input.action === 'grant'
      ? await hub.post<Record<string, unknown>>(
          HubEndpoints.repoGroups(ns, repo),
          { group_id: input.groupId, permission },
          { authRequired: true }
        )
      : await hub.patch<Record<string, unknown>>(
          HubEndpoints.repoGroup(ns, repo, input.groupId),
          { permission },
          { authRequired: true }
        );
  return { repository: `${ns}/${repo}`, ...res };
}

export async function listAuditLogs(ctx: ServiceContext, accountName: string, accountId?: string) {
  const validAccount = validateNamespace(accountName);
  const { hub } = ctx.getBundle(accountId);
  const res = await hub.get<{ readonly logs?: readonly Record<string, unknown>[] }>(
    HubEndpoints.auditLogs(validAccount),
    { authRequired: true }
  );
  return { account: validAccount, items: res.logs ?? [] };
}

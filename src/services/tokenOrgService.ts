// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import { validationError } from '../security/errors.js';
import {
  assertD6OrgMutationsAllowed,
  assertD6TokenMutationsAllowed,
  assertD7NotSelfToken,
} from '../security/guardrails.js';
import type { SignedSafePlan } from '../security/safeMode.js';
import {
  validateGroupId,
  validateNamespace,
  validateRepository,
  validateUuid,
} from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { HubAccessTokenRecord, ServiceContext } from './types.js';

export interface CreateTokenInput {
  readonly account?: string;
  readonly org?: string;
  readonly tokenLabel: string;
  readonly scopes: readonly string[];
  readonly expiresAt?: string;
}

export interface RevokeTokenPlanInput {
  readonly account?: string;
  readonly org?: string;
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

interface RawOatResource {
  readonly scopes?: readonly string[];
}

export interface RawHubTokenRecord {
  readonly uuid?: string;
  readonly id?: string;
  readonly token_label?: string;
  readonly label?: string;
  readonly scopes?: readonly string[];
  readonly resources?: readonly RawOatResource[];
  readonly is_active?: boolean;
  readonly is_current_session?: boolean;
  readonly created_at?: string;
  readonly last_used?: string | null;
  readonly last_used_at?: string | null;
  readonly expires_at?: string | null;
}

function extractOatScopes(resources?: readonly RawOatResource[]): string[] {
  if (!resources) return [];
  return [...new Set(resources.flatMap((entry) => entry.scopes ?? []))];
}

function resolveOptionalTokenMeta(raw: RawHubTokenRecord) {
  return definedFields({
    is_current_session: raw.is_current_session,
    created_at: raw.created_at,
    last_used: raw.last_used ?? raw.last_used_at,
    expires_at: raw.expires_at,
  });
}

function resolveTokenIdentity(raw: RawHubTokenRecord): {
  readonly uuid: string;
  readonly token_label: string;
} {
  return {
    uuid: raw.uuid ?? raw.id ?? '',
    token_label: raw.token_label ?? raw.label ?? 'unknown',
  };
}

export function normalizeTokenRecord(raw: RawHubTokenRecord): HubAccessTokenRecord {
  const identity = resolveTokenIdentity(raw);
  const scopes = raw.scopes ?? extractOatScopes(raw.resources);
  return {
    ...identity,
    scopes,
    is_active: raw.is_active ?? true,
    ...resolveOptionalTokenMeta(raw),
  };
}

function projectSafeToken(raw: RawHubTokenRecord) {
  const item = normalizeTokenRecord(raw);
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

function resolveTokensEndpoint(org?: string): string {
  return org ? HubEndpoints.orgAccessTokens(org) : HubEndpoints.accessTokens();
}

export async function listAccessTokens(
  ctx: ServiceContext,
  accountId?: string,
  limit = 50,
  org?: string
) {
  const { hub } = ctx.getBundle(accountId);
  const page = await hub.paginate<RawHubTokenRecord>(resolveTokensEndpoint(org), {
    limit,
    authRequired: true,
  });
  return {
    items: page.items.map(projectSafeToken),
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ org: org ? validateNamespace(org) : undefined, next_page: page.nextPage }),
  };
}

export async function createAccessToken(ctx: ServiceContext, input: CreateTokenInput) {
  const { account, hub } = ctx.getBundle(input.account);
  assertD6TokenMutationsAllowed(ctx.runtime, account, ctx.activeProfile, ctx.principalHasMutate);
  const rawCreated = await hub.post<RawHubTokenRecord>(
    resolveTokensEndpoint(input.org),
    {
      token_label: input.tokenLabel.trim(),
      scopes: input.scopes,
      ...definedFields({ expires_at: input.expiresAt }),
    },
    { authRequired: true }
  );
  const created = normalizeTokenRecord(rawCreated);
  ctx.auditLogger.record({
    event: 'token.create',
    account: account.id,
    action: 'create_access_token',
    outcome: 'EXECUTED',
    details: {
      uuid: created.uuid,
      token_label: created.token_label,
      ...definedFields({ org: input.org ? validateNamespace(input.org) : undefined }),
    },
  });
  return projectSafeToken(created);
}

function resolveTokenLabel(matched?: HubAccessTokenRecord, inputLabel?: string): string {
  return matched?.token_label ?? inputLabel ?? 'unknown';
}

function buildRevokeWarnings(uuid: string, hasKnownUuid: boolean): string[] {
  const warnings = [`Revoking token "${uuid}" permanently invalidates its credentials.`];
  if (!hasKnownUuid) {
    warnings.push(
      'D7 advisory: DOCKERHUB_TOKEN_UUID is not set; verify this UUID is not your active session token.'
    );
  }
  return warnings;
}

export async function planRevokeAccessToken(
  ctx: ServiceContext,
  input: RevokeTokenPlanInput
): Promise<SignedSafePlan> {
  const uuid = validateUuid(input.tokenUuid);
  const validOrg = input.org ? validateNamespace(input.org) : undefined;
  const { account, hub } = ctx.getBundle(input.account);
  assertD6TokenMutationsAllowed(ctx.runtime, account, ctx.activeProfile, ctx.principalHasMutate);
  const existing = await hub.paginate<RawHubTokenRecord>(resolveTokensEndpoint(validOrg), {
    limit: 200,
    authRequired: true,
  });
  const normalized = existing.items.map(normalizeTokenRecord);
  const matched = normalized.find((t) => t.uuid.toLowerCase() === uuid.toLowerCase());
  const activeTokenUuid = hub.getActiveTokenUuid();
  assertD7NotSelfToken(account, uuid, {
    ...definedFields({
      activeTokenUuid,
      isCurrentSession: matched?.is_current_session,
    }),
  });
  const label = resolveTokenLabel(matched, input.tokenLabel);
  const metadata: Record<string, string | number | boolean> = {
    token_label: label,
    ...definedFields({ org: validOrg }),
  };
  return ctx.planner.createPlan({
    account: account.id,
    action: 'revoke_access_token',
    targets: [{ id: uuid, metadata }],
    warnings: buildRevokeWarnings(uuid, Boolean(account.tokenUuid ?? activeTokenUuid)),
  });
}

export async function listOrgGroups(
  ctx: ServiceContext,
  org: string,
  accountId?: string,
  limit = 50
) {
  const validOrg = validateNamespace(org);
  const { hub } = ctx.getBundle(accountId);
  const page = await hub.paginate<Record<string, unknown>>(HubEndpoints.orgGroups(validOrg), {
    limit,
    authRequired: true,
  });
  return {
    org: validOrg,
    items: page.items,
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

export async function listOrgMembers(
  ctx: ServiceContext,
  org: string,
  accountId?: string,
  limit = 50
) {
  const validOrg = validateNamespace(org);
  const { hub } = ctx.getBundle(accountId);
  const page = await hub.paginate<Record<string, unknown>>(HubEndpoints.orgMembers(validOrg), {
    limit,
    authRequired: true,
  });
  return {
    org: validOrg,
    items: page.items,
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

function resolveGroupPermission(input: ManageRepoGroupInput): 'read' | 'write' | 'admin' {
  if (input.action === 'update' && !input.permission) {
    throw validationError('manage_repo_group_access with action="update" requires permission.');
  }
  return input.permission ?? 'read';
}

export async function manageRepoGroupAccess(ctx: ServiceContext, input: ManageRepoGroupInput) {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const groupId = validateGroupId(input.groupId);
  const { account, hub } = ctx.getBundle(input.account);
  assertD6OrgMutationsAllowed(ctx.runtime, account, ctx.activeProfile, ctx.principalHasMutate);
  if (input.action === 'remove') {
    await hub.delete(HubEndpoints.repoGroup(ns, repo, groupId), { authRequired: true });
    ctx.auditLogger.record({
      event: 'org.repo_group',
      account: account.id,
      action: 'manage_repo_group_access',
      outcome: 'EXECUTED',
      details: { repository: `${ns}/${repo}`, group_id: groupId, mode: 'remove' },
    });
    return { repository: `${ns}/${repo}`, group_id: groupId, removed: true };
  }
  const permission = resolveGroupPermission(input);
  const res =
    input.action === 'grant'
      ? await hub.post<Record<string, unknown>>(
          HubEndpoints.repoGroups(ns, repo),
          { group_id: groupId, permission },
          { authRequired: true }
        )
      : await hub.patch<Record<string, unknown>>(
          HubEndpoints.repoGroup(ns, repo, groupId),
          { permission },
          { authRequired: true }
        );
  ctx.auditLogger.record({
    event: 'org.repo_group',
    account: account.id,
    action: 'manage_repo_group_access',
    outcome: 'EXECUTED',
    details: { repository: `${ns}/${repo}`, group_id: groupId, mode: input.action, permission },
  });
  return { repository: `${ns}/${repo}`, ...res };
}

export async function listAuditLogs(
  ctx: ServiceContext,
  accountName: string,
  accountId?: string,
  limit = 50
) {
  const validAccount = validateNamespace(accountName);
  const { hub } = ctx.getBundle(accountId);
  const page = await hub.paginate<Record<string, unknown>>(HubEndpoints.auditLogs(validAccount), {
    limit,
    authRequired: true,
  });
  return {
    account: validAccount,
    items: page.items,
    total_count: page.totalCount,
    truncated: page.truncated,
    ...definedFields({ next_page: page.nextPage }),
  };
}

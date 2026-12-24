// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { HubEndpoints } from '../client/endpoints.js';
import type { AccountConfig } from '../config/inventory.js';
import type { ToolsetProfile } from '../config/profiles.js';
import { DockerHubError, securityError } from '../security/errors.js';
import {
  assertD5RepoDeleteAllowed,
  assertD6TokenMutationsAllowed,
  assertD7NotSelfToken,
  assertWriteEnabled,
} from '../security/guardrails.js';
import { redactErrorMessage } from '../security/redactor.js';
import type { SafePlanAction, SafePlanTarget, SignedSafePlan } from '../security/safeMode.js';
import { validateRepoSlug } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import type { ServiceContext } from './types.js';

export interface ExecuteSafePlanInput {
  readonly account?: string;
  readonly planId: string;
  readonly signature: string;
}

export interface TargetExecutionResult {
  readonly target: string;
  readonly status: 'DELETED' | 'UPDATED' | 'REVOKED' | 'FAILED';
  readonly http_status?: number;
  readonly error?: string;
}

export interface ExecuteSafePlanOutput {
  readonly plan_id: string;
  readonly action: SafePlanAction;
  readonly partial_failure: boolean;
  readonly results: readonly TargetExecutionResult[];
}

const ACTION_PROFILE_MAP: Readonly<Record<SafePlanAction, ToolsetProfile>> = {
  delete_tag: 'release-ops',
  prune_tags: 'release-ops',
  delete_webhook: 'release-ops',
  make_repository_public: 'admin-ops',
  revoke_access_token: 'admin-ops',
  delete_repository: 'full',
};

function enforceTokenPlanGuard(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  account: AccountConfig
): void {
  assertD6TokenMutationsAllowed(ctx.runtime, account, ctx.activeProfile);
  for (const t of plan.targets) {
    const raw = t.metadata?.['token_label'];
    assertD7NotSelfToken(account, t.id, typeof raw === 'string' ? raw : undefined);
  }
}

function enforceActionGuardrails(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  accountId: string
): void {
  const { account } = ctx.getBundle(accountId);
  assertWriteEnabled({
    runtime: ctx.runtime,
    account,
    activeProfile: ctx.activeProfile,
    requiredProfile: ACTION_PROFILE_MAP[plan.action],
    ...definedFields({ principalHasMutate: ctx.principalHasMutate }),
  });
  if (plan.action === 'delete_repository') {
    assertD5RepoDeleteAllowed(ctx.runtime, account, ctx.activeProfile);
  }
  if (plan.action === 'revoke_access_token') {
    enforceTokenPlanGuard(ctx, plan, account);
  }
}

type TargetExecutor = (
  ctx: ServiceContext,
  plan: SignedSafePlan,
  target: SafePlanTarget
) => Promise<TargetExecutionResult>;

function requirePlanSlug(plan: SignedSafePlan) {
  return validateRepoSlug(plan.repository ?? '');
}

async function execDeleteTag(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  target: SafePlanTarget
): Promise<TargetExecutionResult> {
  const { hub } = ctx.getBundle(plan.account);
  const { namespace, repository } = requirePlanSlug(plan);
  const res = await hub.delete(HubEndpoints.tag(namespace, repository, target.id), {
    authRequired: true,
  });
  return { target: target.id, status: 'DELETED', http_status: res.status };
}

async function execDeleteWebhook(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  target: SafePlanTarget
): Promise<TargetExecutionResult> {
  const { hub } = ctx.getBundle(plan.account);
  const { namespace, repository } = requirePlanSlug(plan);
  const res = await hub.delete(HubEndpoints.webhook(namespace, repository, target.id), {
    authRequired: true,
  });
  return { target: target.id, status: 'DELETED', http_status: res.status };
}

async function execDeleteRepo(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  target: SafePlanTarget
): Promise<TargetExecutionResult> {
  const { hub } = ctx.getBundle(plan.account);
  const { namespace, repository } = validateRepoSlug(target.id);
  const res = await hub.delete(HubEndpoints.repo(namespace, repository), { authRequired: true });
  return { target: target.id, status: 'DELETED', http_status: res.status };
}

async function execMakePublic(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  target: SafePlanTarget
): Promise<TargetExecutionResult> {
  const { hub } = ctx.getBundle(plan.account);
  const { namespace, repository } = validateRepoSlug(target.id);
  await hub.post(
    HubEndpoints.repoPrivacy(namespace, repository),
    { is_private: false },
    { authRequired: true }
  );
  return { target: target.id, status: 'UPDATED', http_status: 200 };
}

async function execRevokeToken(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  target: SafePlanTarget
): Promise<TargetExecutionResult> {
  const { hub } = ctx.getBundle(plan.account);
  const res = await hub.delete(HubEndpoints.accessToken(target.id), { authRequired: true });
  return { target: target.id, status: 'REVOKED', http_status: res.status };
}

const TARGET_EXECUTORS: Readonly<Record<SafePlanAction, TargetExecutor>> = {
  delete_tag: execDeleteTag,
  prune_tags: execDeleteTag,
  delete_webhook: execDeleteWebhook,
  delete_repository: execDeleteRepo,
  make_repository_public: execMakePublic,
  revoke_access_token: execRevokeToken,
};

async function executeTargetSafe(
  ctx: ServiceContext,
  plan: SignedSafePlan,
  target: SafePlanTarget
): Promise<TargetExecutionResult> {
  try {
    return await TARGET_EXECUTORS[plan.action](ctx, plan, target);
  } catch (err) {
    const status = err instanceof DockerHubError ? err.httpStatus : undefined;
    return {
      target: target.id,
      status: 'FAILED',
      error: redactErrorMessage(err),
      ...definedFields({ http_status: status }),
    };
  }
}

export async function executeSafePlan(
  ctx: ServiceContext,
  input: ExecuteSafePlanInput
): Promise<ExecuteSafePlanOutput> {
  const { account } = ctx.getBundle(input.account);
  const inspection = ctx.planner.inspectPlan(input.planId);
  if (inspection.plan.account !== account.id) {
    throw securityError(
      'SAFE_PLAN_INVALID',
      `Plan "${input.planId}" belongs to a different account.`
    );
  }
  enforceActionGuardrails(ctx, inspection.plan, account.id);
  const verified = ctx.planner.verifyAndConsume(input.planId, input.signature, account.id);
  const results: TargetExecutionResult[] = [];
  for (const target of verified.targets) {
    results.push(await executeTargetSafe(ctx, verified, target));
  }
  const partialFailure = results.some((r) => r.status === 'FAILED');
  ctx.auditLogger.record({
    event: 'safe_plan.execute',
    account: account.id,
    action: verified.action,
    outcome: partialFailure ? 'PARTIAL' : 'EXECUTED',
    details: { plan_id: verified.plan_id, total: results.length, partial_failure: partialFailure },
  });
  return {
    plan_id: verified.plan_id,
    action: verified.action,
    partial_failure: partialFailure,
    results,
  };
}

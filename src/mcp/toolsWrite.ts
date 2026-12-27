// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { updateImmutableTags } from '../services/immutableService.js';
import { planPruneTags } from '../services/pruneService.js';
import {
  createRepository,
  planDeleteRepository,
  setRepositoryPrivacy,
  updateRepository,
} from '../services/repoService.js';
import { executeSafePlan } from '../services/safePlanExecutor.js';
import { planDeleteTag } from '../services/tagService.js';
import {
  createAccessToken,
  manageRepoGroupAccess,
  planRevokeAccessToken,
} from '../services/tokenOrgService.js';
import { createWebhook, planDeleteWebhook } from '../services/webhookService.js';
import { definedFields } from '../utils/compact.js';
import type { ToolAnnotations, ToolDefinition } from './toolsRead.js';

const PLAN_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

const WRITE_NON_DESTR: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: true,
};

const WRITE_IDEMP: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

const DESTR_EXEC: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: true,
};

const OPT_ACCOUNT = z.string().min(1).max(64).optional();

function buildRepoWriteTools(): ToolDefinition[] {
  return [
    {
      name: 'hub_create_repository',
      title: 'Create Docker Hub Repository',
      description:
        'Create a Docker Hub repository (private by default unless is_private=false is explicitly passed).',
      minProfile: 'release-ops',
      annotations: WRITE_NON_DESTR,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        name: z.string().min(1).max(255),
        description: z.string().max(100).optional(),
        full_description: z.string().max(25_000).optional(),
        is_private: z.boolean().optional(),
      },
      handler: (args, ctx) =>
        createRepository(ctx, {
          namespace: args['namespace'] as string,
          name: args['name'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            description: args['description'] as string | undefined,
            fullDescription: args['full_description'] as string | undefined,
            isPrivate: args['is_private'] as boolean | undefined,
          }),
        }),
    },
    {
      name: 'hub_update_repository',
      title: 'Update Repository Description / README',
      description:
        'Update short description or full_description (README) of a Docker Hub repository.',
      minProfile: 'release-ops',
      annotations: WRITE_IDEMP,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        description: z.string().max(100).optional(),
        full_description: z.string().max(25_000).optional(),
      },
      handler: (args, ctx) =>
        updateRepository(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            description: args['description'] as string | undefined,
            fullDescription: args['full_description'] as string | undefined,
          }),
        }),
    },
    {
      name: 'hub_set_repository_privacy',
      title: 'Set Repository Privacy (D4 Safe Mode)',
      description:
        'Set repository visibility; exposing private->public returns an HMAC-SHA256 Safe Mode plan (D4).',
      minProfile: 'admin-ops',
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        is_private: z.boolean(),
      },
      handler: (args, ctx) =>
        setRepositoryPrivacy(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          isPrivate: args['is_private'] as boolean,
          ...definedFields({ account: args['account'] as string | undefined }),
        }),
    },
    {
      name: 'hub_delete_repository_plan',
      title: 'Plan Repository Deletion (D5 Safe Mode)',
      description:
        'Generate HMAC-signed Safe Mode plan to delete a repository (requires full profile + DOCKERHUB_ALLOW_REPO_DELETE=true).',
      minProfile: 'full',
      annotations: PLAN_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        confirm_slug: z.string().min(3).max(512),
      },
      handler: (args, ctx) =>
        planDeleteRepository(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          confirmSlug: args['confirm_slug'] as string,
          ...definedFields({ account: args['account'] as string | undefined }),
        }),
    },
  ];
}

function buildTagAndSafeModeTools(): ToolDefinition[] {
  return [
    {
      name: 'hub_delete_tag_plan',
      title: 'Plan Single Tag Deletion (D1-D3, D8)',
      description:
        'Evaluate guardrails D1-D3 & D8 and generate an HMAC-signed Safe Mode plan to delete one tag.',
      minProfile: 'release-ops',
      annotations: PLAN_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        tag: z.string().min(1).max(128),
        allow_delete_latest: z.boolean().optional(),
        allow_delete_semver: z.boolean().optional(),
        allow_delete_n_minus_1: z.boolean().optional(),
        allow_protected_repo_prune: z.boolean().optional(),
      },
      handler: (args, ctx) =>
        planDeleteTag(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          tag: args['tag'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            allowDeleteLatest: args['allow_delete_latest'] as boolean | undefined,
            allowDeleteSemver: args['allow_delete_semver'] as boolean | undefined,
            allowDeleteNMinus1: args['allow_delete_n_minus_1'] as boolean | undefined,
            allowProtectedRepoPrune: args['allow_protected_repo_prune'] as boolean | undefined,
          }),
        }),
    },
    {
      name: 'hub_prune_tags_plan',
      title: 'Plan Policy-Driven Tag Pruning (max_delete <= 100)',
      description:
        'Evaluate keep_last, age, regex, and D1-D3/D8 protections to produce an HMAC-signed pruning plan.',
      minProfile: 'release-ops',
      annotations: PLAN_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        keep_last: z.number().int().min(0).optional(),
        older_than_days: z.number().min(0).optional(),
        stale_pull_days: z.number().min(0).optional(),
        include_regex: z.string().min(1).max(256).optional(),
        exclude_regex: z.string().min(1).max(256).optional(),
        protect_latest: z.boolean().optional(),
        protect_semver: z.boolean().optional(),
        protect_n_minus_1: z.boolean().optional(),
        allow_protected_repo_prune: z.boolean().optional(),
        max_delete: z.number().int().min(1).max(100).optional(),
      },
      handler: (args, ctx) =>
        planPruneTags(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            keepLast: args['keep_last'] as number | undefined,
            olderThanDays: args['older_than_days'] as number | undefined,
            stalePullDays: args['stale_pull_days'] as number | undefined,
            includeRegex: args['include_regex'] as string | undefined,
            excludeRegex: args['exclude_regex'] as string | undefined,
            protectLatest: args['protect_latest'] as boolean | undefined,
            protectSemver: args['protect_semver'] as boolean | undefined,
            protectNMinus1: args['protect_n_minus_1'] as boolean | undefined,
            allowProtectedRepoPrune: args['allow_protected_repo_prune'] as boolean | undefined,
            maxDelete: args['max_delete'] as number | undefined,
          }),
        }),
    },
    {
      name: 'hub_inspect_safe_plan',
      title: 'Inspect Signed Safe Mode Plan',
      description: 'Inspect an HMAC-signed Safe Mode plan, remaining TTL, and consumption status.',
      minProfile: 'release-ops',
      annotations: PLAN_ANNOTATIONS,
      inputSchema: { plan_id: z.string().min(5).max(128) },
      handler: async (args, ctx) =>
        Promise.resolve(ctx.planner.inspectPlan(args['plan_id'] as string)),
    },
    {
      name: 'hub_execute_safe_plan',
      title: 'Execute Signed Safe Mode Plan',
      description:
        'Verify HMAC-SHA256 signature, TTL, anti-replay, and guardrails before executing a Safe Mode plan.',
      minProfile: 'release-ops',
      annotations: DESTR_EXEC,
      inputSchema: {
        account: OPT_ACCOUNT,
        plan_id: z.string().min(5).max(128),
        signature: z.string().min(16).max(256),
      },
      handler: (args, ctx) =>
        executeSafePlan(ctx, {
          planId: args['plan_id'] as string,
          signature: args['signature'] as string,
          ...definedFields({ account: args['account'] as string | undefined }),
        }),
    },
    {
      name: 'hub_update_immutable_tags',
      title: 'Update Immutable Tags Policy',
      description:
        'Enable/disable immutable tags and update ReDoS-validated regex rules on a repository.',
      minProfile: 'release-ops',
      annotations: WRITE_IDEMP,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        enabled: z.boolean(),
        rules: z.array(z.string().min(1).max(256)),
      },
      handler: (args, ctx) =>
        updateImmutableTags(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          enabled: args['enabled'] as boolean,
          rules: args['rules'] as string[],
          ...definedFields({ account: args['account'] as string | undefined }),
        }),
    },
  ];
}

function buildWebhookTokenOrgWriteTools(): ToolDefinition[] {
  return [
    {
      name: 'hub_create_webhook',
      title: 'Create Repository Webhook (HTTPS + Anti-SSRF)',
      description: 'Create an HTTPS webhook validated against private/loopback SSRF targets.',
      minProfile: 'release-ops',
      annotations: WRITE_NON_DESTR,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        name: z.string().min(1).max(128),
        hook_url: z.string().min(10).max(2048),
      },
      handler: (args, ctx) =>
        createWebhook(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          name: args['name'] as string,
          hookUrl: args['hook_url'] as string,
          ...definedFields({ account: args['account'] as string | undefined }),
        }),
    },
    {
      name: 'hub_delete_webhook_plan',
      title: 'Plan Webhook Deletion',
      description: 'Generate an HMAC-signed Safe Mode plan to delete a repository webhook.',
      minProfile: 'release-ops',
      annotations: PLAN_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        slug: z.string().min(1).max(128),
      },
      handler: async (args, ctx) =>
        Promise.resolve(
          planDeleteWebhook(ctx, {
            namespace: args['namespace'] as string,
            repository: args['repository'] as string,
            slug: args['slug'] as string,
            ...definedFields({ account: args['account'] as string | undefined }),
          })
        ),
    },
    {
      name: 'hub_create_access_token',
      title: 'Create Access Token (D6)',
      description:
        'Create a Docker Hub PAT or OAT (when org is specified; requires admin-ops + DOCKERHUB_ALLOW_TOKEN_MUTATIONS=true).',
      minProfile: 'admin-ops',
      annotations: WRITE_NON_DESTR,
      inputSchema: {
        account: OPT_ACCOUNT,
        org: z.string().min(2).max(255).optional(),
        token_label: z.string().min(1).max(128),
        scopes: z.array(z.string().min(1).max(64)).min(1),
        expires_at: z.string().optional(),
      },
      handler: (args, ctx) =>
        createAccessToken(ctx, {
          tokenLabel: args['token_label'] as string,
          scopes: args['scopes'] as string[],
          ...definedFields({
            account: args['account'] as string | undefined,
            org: args['org'] as string | undefined,
            expiresAt: args['expires_at'] as string | undefined,
          }),
        }),
    },
    {
      name: 'hub_revoke_access_token_plan',
      title: 'Plan Access Token Revocation (D6, D7)',
      description:
        'Generate HMAC-signed Safe Mode plan to revoke a PAT or OAT (D7 hard-blocks revoking the active session token).',
      minProfile: 'admin-ops',
      annotations: PLAN_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        org: z.string().min(2).max(255).optional(),
        token_uuid: z.string().min(36).max(36),
        token_label: z.string().optional(),
      },
      handler: (args, ctx) =>
        planRevokeAccessToken(ctx, {
          tokenUuid: args['token_uuid'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            org: args['org'] as string | undefined,
            tokenLabel: args['token_label'] as string | undefined,
          }),
        }),
    },
    {
      name: 'hub_manage_repo_group_access',
      title: 'Manage Repository Group Permissions (D6)',
      description:
        'Grant, update, or remove organization group permissions on a repository (requires DOCKERHUB_ALLOW_ORG_MUTATIONS=true).',
      minProfile: 'admin-ops',
      annotations: WRITE_IDEMP,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        group_id: z.number().int().positive(),
        action: z.enum(['grant', 'update', 'remove']),
        permission: z.enum(['read', 'write', 'admin']).optional(),
      },
      handler: (args, ctx) =>
        manageRepoGroupAccess(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          groupId: args['group_id'] as number,
          action: args['action'] as 'grant' | 'update' | 'remove',
          ...definedFields({
            account: args['account'] as string | undefined,
            permission: args['permission'] as 'read' | 'write' | 'admin' | undefined,
          }),
        }),
    },
  ];
}

export function buildAllWriteTools(): ToolDefinition[] {
  return [
    ...buildRepoWriteTools(),
    ...buildTagAndSafeModeTools(),
    ...buildWebhookTokenOrgWriteTools(),
  ];
}

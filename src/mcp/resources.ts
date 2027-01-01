// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { createRequire } from 'node:module';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { redactValue } from '../security/redactor.js';
import { getRateLimitsSnapshot, listConfiguredAccounts } from '../services/accountService.js';
import type { ServiceContext } from '../services/types.js';

const requireCatalog = createRequire(import.meta.url);
const ENDPOINTS_CATALOG = requireCatalog('../../schemas/dockerhub-endpoints-v2.json') as Record<
  string,
  unknown
>;

export const RESOURCE_URIS = [
  'dockerhub://accounts',
  'dockerhub://guardrails',
  'dockerhub://endpoints-catalog',
  'dockerhub://rate-limits',
] as const;

function makeJsonResource(uri: string, payload: unknown) {
  return {
    contents: [
      {
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(redactValue(payload), null, 2),
      },
    ],
  };
}

function buildGuardrailsState(ctx: ServiceContext) {
  return {
    profile: ctx.activeProfile,
    allow_writes: ctx.runtime.allowWrites,
    allow_repo_delete: ctx.runtime.allowRepoDelete,
    allow_token_mutations: ctx.runtime.allowTokenMutations,
    allow_org_mutations: ctx.runtime.allowOrgMutations,
    offline: ctx.runtime.offline,
    data_dir_configured: Boolean(ctx.runtime.dataDir),
    protected_repos: ctx.runtime.protectedRepos,
    oci_extra_registries: ctx.runtime.ociExtraRegistries,
    guardrails: {
      D1: 'Protected repositories wildcard allowlist',
      D2: 'latest, SemVer, and N-1 rollback digest retention',
      D3: 'Immutable tags pre-check (non-overridable)',
      D4: 'Safe Mode required for private -> public visibility change',
      D5: 'Opt-in DOCKERHUB_ALLOW_REPO_DELETE + full profile for repo deletion',
      D6: 'Opt-in latches for PAT/OAT and org/group mutations',
      D7: 'Non-overridable active session token self-revocation block',
      D8: 'Shared digest warning with protected sibling tags',
    },
  };
}

export function registerDockerHubResources(
  server: McpServer,
  ctx: ServiceContext
): readonly string[] {
  server.registerResource(
    'accounts',
    'dockerhub://accounts',
    {
      description: 'Redacted Docker Hub account inventory and circuit breaker status',
      mimeType: 'application/json',
    },
    () => makeJsonResource('dockerhub://accounts', { accounts: listConfiguredAccounts(ctx) })
  );
  server.registerResource(
    'guardrails',
    'dockerhub://guardrails',
    {
      description: 'Live D1-D8 guardrails and opt-in write latch configuration',
      mimeType: 'application/json',
    },
    () => makeJsonResource('dockerhub://guardrails', buildGuardrailsState(ctx))
  );
  server.registerResource(
    'endpoints-catalog',
    'dockerhub://endpoints-catalog',
    {
      description:
        'Curated offline catalog of supported Docker Hub/OCI endpoints and blocked retired routes',
      mimeType: 'application/json',
    },
    () => makeJsonResource('dockerhub://endpoints-catalog', ENDPOINTS_CATALOG)
  );
  server.registerResource(
    'rate-limits',
    'dockerhub://rate-limits',
    {
      description: 'Per-account Docker Hub API and OCI pull rate-limit telemetry snapshot',
      mimeType: 'application/json',
    },
    () =>
      makeJsonResource('dockerhub://rate-limits', {
        accounts: ctx.listBundles().map((b) => getRateLimitsSnapshot(ctx, b.account.id)),
      })
  );
  return [...RESOURCE_URIS];
}

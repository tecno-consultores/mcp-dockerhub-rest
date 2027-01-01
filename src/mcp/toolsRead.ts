// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import type { ToolsetProfile } from '../config/profiles.js';
import {
  getRateLimitsSnapshot,
  getWhoami,
  listConfiguredAccounts,
  searchPublicRepositories,
} from '../services/accountService.js';
import { diffNamespaceState, exportComplianceSarif } from '../services/complianceService.js';
import { getImmutableTags, verifyImmutableTags } from '../services/immutableService.js';
import { auditSecurityPosture, verifyOps11xDigest } from '../services/postureService.js';
import { getRepository, listRepositories } from '../services/repoService.js';
import { diffSbomAttestations } from '../services/sbomDiffService.js';
import { compareTags, getTag, inspectOciManifest, listTags } from '../services/tagService.js';
import {
  listAccessTokens,
  listAuditLogs,
  listOrgGroups,
  listOrgMembers,
} from '../services/tokenOrgService.js';
import type { ServiceContext } from '../services/types.js';
import { getWebhookHistory, listWebhooks } from '../services/webhookService.js';
import { definedFields } from '../utils/compact.js';

export interface ToolAnnotations {
  readonly readOnlyHint: boolean;
  readonly destructiveHint: boolean;
  readonly idempotentHint: boolean;
  readonly openWorldHint: boolean;
}

export interface ToolDefinition {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly minProfile: ToolsetProfile;
  readonly annotations: ToolAnnotations;
  readonly inputSchema: Record<string, z.ZodType>;
  readonly handler: (args: Record<string, unknown>, ctx: ServiceContext) => Promise<unknown>;
}

const RO_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

const OPT_ACCOUNT = z.string().min(1).max(64).optional();
const OPT_LIMIT = z.number().int().min(1).max(500).optional();
const OPT_REGISTRY = z.string().min(3).max(253).optional();

function buildAccountReadTools(): ToolDefinition[] {
  return [
    {
      name: 'hub_whoami',
      title: 'Docker Hub Account Identity',
      description:
        'Return active Docker Hub account metadata, auth status, write mode, and circuit state.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: { account: OPT_ACCOUNT },
      handler: async (args, ctx) =>
        Promise.resolve(getWhoami(ctx, args['account'] as string | undefined)),
    },
    {
      name: 'hub_list_accounts',
      title: 'List Configured Accounts',
      description: 'List configured Docker Hub accounts with redacted credential metadata.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {},
      handler: async (_args, ctx) => Promise.resolve({ accounts: listConfiguredAccounts(ctx) }),
    },
    {
      name: 'hub_search_public',
      title: 'Search Public Docker Hub Repositories',
      description: 'Search public Docker Hub repositories with bounded pagination.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        query: z.string().min(1).max(200),
        limit: OPT_LIMIT,
        is_official: z.boolean().optional(),
        is_automated: z.boolean().optional(),
      },
      handler: (args, ctx) =>
        searchPublicRepositories(ctx, {
          query: args['query'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            limit: args['limit'] as number | undefined,
            isOfficial: args['is_official'] as boolean | undefined,
            isAutomated: args['is_automated'] as boolean | undefined,
          }),
        }),
    },
    {
      name: 'hub_get_rate_limits',
      title: 'Get Rate Limits & Quotas',
      description: 'Return Hub API X-RateLimit-* and OCI Registry RateLimit-* quota snapshots.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: { account: OPT_ACCOUNT },
      handler: async (args, ctx) =>
        Promise.resolve(getRateLimitsSnapshot(ctx, args['account'] as string | undefined)),
    },
  ];
}

function buildRepoAndTagReadTools(): ToolDefinition[] {
  return [
    {
      name: 'hub_list_repositories',
      title: 'List Namespace Repositories',
      description: 'List Docker Hub repositories in a namespace with bounded pagination.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        listRepositories(
          ctx,
          args['namespace'] as string,
          args['account'] as string | undefined,
          args['limit'] as number | undefined
        ),
    },
    {
      name: 'hub_get_repository',
      title: 'Get Repository Details',
      description:
        'Retrieve Docker Hub repository metadata, privacy, README, and immutable tag settings.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
      },
      handler: (args, ctx) =>
        getRepository(
          ctx,
          args['namespace'] as string,
          args['repository'] as string,
          args['account'] as string | undefined
        ),
    },
    {
      name: 'hub_list_tags',
      title: 'List Repository Tags',
      description:
        'List tags for a Docker Hub repository with architectures, sizes, and pull timestamps.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        listTags(
          ctx,
          args['namespace'] as string,
          args['repository'] as string,
          definedFields({
            account: args['account'] as string | undefined,
            limit: args['limit'] as number | undefined,
          })
        ),
    },
    {
      name: 'hub_get_tag',
      title: 'Get Tag Details',
      description:
        'Retrieve full details and per-architecture digests for a single Docker Hub tag.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        tag: z.string().min(1).max(128),
      },
      handler: (args, ctx) =>
        getTag(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          tag: args['tag'] as string,
          ...definedFields({ account: args['account'] as string | undefined }),
        }),
    },
    {
      name: 'hub_inspect_oci_manifest',
      title: 'Inspect OCI Manifest / Multi-Arch Index',
      description:
        'Inspect OCI manifest/index digest, platforms, config labels, and attestations without downloading layers (optional opt-in registry).',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        reference: z.string().min(1).max(128),
        registry: OPT_REGISTRY,
        include_config: z.boolean().optional(),
        include_referrers: z.boolean().optional(),
      },
      handler: (args, ctx) =>
        inspectOciManifest(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          reference: args['reference'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            registry: args['registry'] as string | undefined,
            includeConfig: args['include_config'] as boolean | undefined,
            includeReferrers: args['include_referrers'] as boolean | undefined,
          }),
        }),
    },
    {
      name: 'hub_compare_tags',
      title: 'Compare Two Image Tags/Digests',
      description:
        'Compare digests, sizes, and platform matrices between two OCI references (optional opt-in registry).',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        base_ref: z.string().min(1).max(128),
        target_ref: z.string().min(1).max(128),
        registry: OPT_REGISTRY,
      },
      handler: (args, ctx) =>
        compareTags(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          baseRef: args['base_ref'] as string,
          targetRef: args['target_ref'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            registry: args['registry'] as string | undefined,
          }),
        }),
    },
    {
      name: 'hub_diff_sbom_attestations',
      title: 'Diff OCI SBOM & Attestations',
      description:
        'Diff CycloneDX/SPDX SBOM packages, in-toto predicate types, and Cosign/DSSE signers between two OCI references via Referrers API or inline attestations.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        base_ref: z.string().min(1).max(128),
        target_ref: z.string().min(1).max(128),
        registry: OPT_REGISTRY,
        max_attestations: z.number().int().min(1).max(12).optional(),
      },
      handler: (args, ctx) =>
        diffSbomAttestations(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          baseRef: args['base_ref'] as string,
          targetRef: args['target_ref'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            registry: args['registry'] as string | undefined,
            maxAttestations: args['max_attestations'] as number | undefined,
          }),
        }),
    },
  ];
}

function buildGovernanceReadTools(): ToolDefinition[] {
  return [
    {
      name: 'hub_get_immutable_tags',
      title: 'Get Immutable Tags Policy',
      description: 'Read repository immutable tags configuration and regex rules.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
      },
      handler: (args, ctx) =>
        getImmutableTags(
          ctx,
          args['namespace'] as string,
          args['repository'] as string,
          args['account'] as string | undefined
        ),
    },
    {
      name: 'hub_verify_immutable_tags',
      title: 'Verify Immutable Tag Rules (Dry-Run)',
      description: 'Preview which repository tags match proposed immutable tag regex rules.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        rules: z.array(z.string().min(1).max(256)).min(1),
      },
      handler: (args, ctx) =>
        verifyImmutableTags(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          rules: args['rules'] as string[],
          ...definedFields({ account: args['account'] as string | undefined }),
        }),
    },
    {
      name: 'hub_list_webhooks',
      title: 'List Repository Webhooks',
      description: 'List configured webhooks on a repository with URL secrets redacted.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        listWebhooks(ctx, args['namespace'] as string, args['repository'] as string, {
          ...definedFields({
            account: args['account'] as string | undefined,
            limit: args['limit'] as number | undefined,
          }),
        }),
    },
    {
      name: 'hub_get_webhook_history',
      title: 'Get Webhook Delivery History',
      description: 'Inspect recent delivery attempts for a Docker Hub repository webhook.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        slug: z.string().min(1).max(128),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        getWebhookHistory(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          slug: args['slug'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            limit: args['limit'] as number | undefined,
          }),
        }),
    },
    {
      name: 'hub_list_audit_logs',
      title: 'List Docker Hub Audit Logs',
      description:
        'Retrieve Team/Business audit logs (returns PLAN_FEATURE_UNAVAILABLE on Personal accounts).',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        target_account: z.string().min(2).max(255),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        listAuditLogs(
          ctx,
          args['target_account'] as string,
          args['account'] as string | undefined,
          args['limit'] as number | undefined
        ),
    },
    {
      name: 'hub_list_access_tokens',
      title: 'List Personal / Organization Access Tokens',
      description:
        'List Docker Hub PAT or OAT (when org is specified) metadata (secrets redacted).',
      minProfile: 'admin-ops',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        org: z.string().min(2).max(255).optional(),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        listAccessTokens(
          ctx,
          args['account'] as string | undefined,
          args['limit'] as number | undefined,
          args['org'] as string | undefined
        ),
    },
    {
      name: 'hub_list_org_groups',
      title: 'List Organization Groups',
      description: 'List teams/groups in a Docker Hub organization.',
      minProfile: 'admin-ops',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        org: z.string().min(2).max(255),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        listOrgGroups(
          ctx,
          args['org'] as string,
          args['account'] as string | undefined,
          args['limit'] as number | undefined
        ),
    },
    {
      name: 'hub_list_org_members',
      title: 'List Organization Members',
      description: 'List members of a Docker Hub organization.',
      minProfile: 'admin-ops',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        org: z.string().min(2).max(255),
        limit: OPT_LIMIT,
      },
      handler: (args, ctx) =>
        listOrgMembers(
          ctx,
          args['org'] as string,
          args['account'] as string | undefined,
          args['limit'] as number | undefined
        ),
    },
  ];
}

function buildSecOpsReadTools(): ToolDefinition[] {
  return [
    {
      name: 'hub_audit_security_posture',
      title: 'Audit Security Posture (HUB-SEC-001..016)',
      description:
        'Evaluate 16 deterministic Docker Hub SecOps rules with zero hardcoded PASS verdicts.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255).optional(),
        baseline_file: z.string().min(1).optional(),
        ed25519_public_key_file: z.string().min(1).optional(),
      },
      handler: (args, ctx) =>
        auditSecurityPosture(ctx, {
          namespace: args['namespace'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            repository: args['repository'] as string | undefined,
            baselineFile: args['baseline_file'] as string | undefined,
            ed25519PublicKeyFile: args['ed25519_public_key_file'] as string | undefined,
          }),
        }),
    },
    {
      name: 'hub_verify_ops11x_digest',
      title: 'Verify Ops-11X Digest & N-1 Rollback Readiness',
      description:
        'Verify target @sha256: digest exists in OCI registry and a distinct N-1 rollback digest is retained.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255),
        target_digest: z.string().min(71).max(71),
        rollback_digest: z.string().min(71).max(71).optional(),
        required_platforms: z.array(z.string().min(3).max(64)).optional(),
      },
      handler: (args, ctx) =>
        verifyOps11xDigest(ctx, {
          namespace: args['namespace'] as string,
          repository: args['repository'] as string,
          targetDigest: args['target_digest'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            rollbackDigest: args['rollback_digest'] as string | undefined,
            requiredPlatforms: args['required_platforms'] as string[] | undefined,
          }),
        }),
    },
    {
      name: 'hub_diff_namespace_state',
      title: 'Diff Namespace Drift Snapshot',
      description:
        'Capture canonical SHA-256/Ed25519 namespace snapshot and diff against a verified chmod 0600 baseline.',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        baseline_file: z.string().min(1).optional(),
        save_snapshot_path: z.string().min(1).optional(),
        ed25519_private_key_file: z.string().min(1).optional(),
        ed25519_public_key_file: z.string().min(1).optional(),
      },
      handler: (args, ctx) =>
        diffNamespaceState(ctx, {
          namespace: args['namespace'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            baselineFile: args['baseline_file'] as string | undefined,
            saveSnapshotPath: args['save_snapshot_path'] as string | undefined,
            ed25519PrivateKeyFile: args['ed25519_private_key_file'] as string | undefined,
            ed25519PublicKeyFile: args['ed25519_public_key_file'] as string | undefined,
          }),
        }),
    },
    {
      name: 'hub_export_compliance_sarif',
      title: 'Export Compliance SARIF 2.1.0 (0600)',
      description:
        'Run HUB-SEC-001..016 audit and write redacted chmod 0600 SARIF 2.1.0 + .sha256 files (confined to DOCKERHUB_DATA_DIR over HTTP).',
      minProfile: 'sre-ro',
      annotations: RO_ANNOTATIONS,
      inputSchema: {
        account: OPT_ACCOUNT,
        namespace: z.string().min(2).max(255),
        repository: z.string().min(1).max(255).optional(),
        baseline_file: z.string().min(1).optional(),
        ed25519_public_key_file: z.string().min(1).optional(),
        output_path: z.string().min(1),
      },
      handler: (args, ctx) =>
        exportComplianceSarif(ctx, {
          namespace: args['namespace'] as string,
          outputPath: args['output_path'] as string,
          ...definedFields({
            account: args['account'] as string | undefined,
            repository: args['repository'] as string | undefined,
            baselineFile: args['baseline_file'] as string | undefined,
            ed25519PublicKeyFile: args['ed25519_public_key_file'] as string | undefined,
          }),
        }),
    },
  ];
}

export function buildAllReadTools(): ToolDefinition[] {
  return [
    ...buildAccountReadTools(),
    ...buildRepoAndTagReadTools(),
    ...buildGovernanceReadTools(),
    ...buildSecOpsReadTools(),
  ];
}

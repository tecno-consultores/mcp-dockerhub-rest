// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { validationError } from '../../security/errors.js';
import { readSecureFileUtf8 } from '../../security/fileGuard.js';
import type { SignedSafePlan } from '../../security/safeMode.js';
import { validateDigest, validateRepoSlug } from '../../security/validators.js';
import { exportComplianceSarif } from '../../services/complianceService.js';
import { getImmutableTags, updateImmutableTags } from '../../services/immutableService.js';
import { auditSecurityPosture, verifyOps11xDigest } from '../../services/postureService.js';
import { planPruneTags } from '../../services/pruneService.js';
import {
  createRepository,
  getRepository,
  listRepositories,
  planDeleteRepository,
  setRepositoryPrivacy,
  updateRepository,
} from '../../services/repoService.js';
import { executeSafePlan } from '../../services/safePlanExecutor.js';
import {
  compareTags,
  getTag,
  inspectOciManifest,
  listTags,
  planDeleteTag,
} from '../../services/tagService.js';
import type { ServiceContext } from '../../services/types.js';
import { definedFields } from '../../utils/compact.js';
import { getBoolFlag, getNumberFlag, getStringFlag } from '../format.js';

export type CliFlags = ReadonlyMap<string, string | boolean>;

type ActionHandler = (
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
) => Promise<unknown>;

function requirePositional(positionals: readonly string[], index: number, label: string): string {
  const value = positionals[index]?.trim();
  if (!value) throw validationError(`Missing required argument <${label}>.`);
  return value;
}

const REPO_ACTIONS: Readonly<Record<string, ActionHandler>> = {
  ls: (pos, flags, ctx) =>
    listRepositories(
      ctx,
      requirePositional(pos, 1, 'namespace'),
      getStringFlag(flags, 'account'),
      getNumberFlag(flags, 'limit')
    ),
  get: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return getRepository(ctx, namespace, repository, getStringFlag(flags, 'account'));
  },
  create: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return createRepository(ctx, {
      namespace,
      name: repository,
      isPrivate: !getBoolFlag(flags, 'public'),
      ...definedFields({
        account: getStringFlag(flags, 'account'),
        description: getStringFlag(flags, 'description'),
        fullDescription: getStringFlag(flags, 'readme'),
      }),
    });
  },
  update: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return updateRepository(ctx, {
      namespace,
      repository,
      ...definedFields({
        account: getStringFlag(flags, 'account'),
        description: getStringFlag(flags, 'description'),
        fullDescription: getStringFlag(flags, 'readme'),
      }),
    });
  },
  privacy: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return setRepositoryPrivacy(ctx, {
      namespace,
      repository,
      isPrivate: !getBoolFlag(flags, 'public'),
      ...definedFields({ account: getStringFlag(flags, 'account') }),
    });
  },
  'delete-plan': (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return planDeleteRepository(ctx, {
      namespace,
      repository,
      confirmSlug: getStringFlag(flags, 'confirm-slug') ?? '',
      ...definedFields({ account: getStringFlag(flags, 'account') }),
    });
  },
};

export async function runRepoCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<unknown> {
  const action = requirePositional(positionals, 0, 'ls|get|create|update|privacy|delete-plan');
  const handler = REPO_ACTIONS[action];
  if (!handler) throw validationError(`Unknown repo action "${action}".`);
  return handler(positionals, flags, ctx);
}

const TAG_ACTIONS: Readonly<Record<string, ActionHandler>> = {
  ls: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return listTags(
      ctx,
      namespace,
      repository,
      definedFields({
        account: getStringFlag(flags, 'account'),
        limit: getNumberFlag(flags, 'limit'),
      })
    );
  },
  get: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return getTag(ctx, {
      namespace,
      repository,
      tag: requirePositional(pos, 2, 'tag'),
      ...definedFields({ account: getStringFlag(flags, 'account') }),
    });
  },
  inspect: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return inspectOciManifest(ctx, {
      namespace,
      repository,
      reference: requirePositional(pos, 2, 'tag-or-digest'),
      ...definedFields({ account: getStringFlag(flags, 'account') }),
    });
  },
  compare: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return compareTags(ctx, {
      namespace,
      repository,
      baseRef: requirePositional(pos, 2, 'base-ref'),
      targetRef: requirePositional(pos, 3, 'target-ref'),
      ...definedFields({ account: getStringFlag(flags, 'account') }),
    });
  },
  'delete-plan': (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return planDeleteTag(ctx, {
      namespace,
      repository,
      tag: requirePositional(pos, 2, 'tag'),
      ...definedFields({ account: getStringFlag(flags, 'account') }),
    });
  },
  immutable: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    const rulesRaw = getStringFlag(flags, 'rules');
    const account = getStringFlag(flags, 'account');
    if (!rulesRaw) return getImmutableTags(ctx, namespace, repository, account);
    const rules = rulesRaw
      .split(',')
      .map((r) => r.trim())
      .filter(Boolean);
    return updateImmutableTags(ctx, {
      namespace,
      repository,
      enabled: !getBoolFlag(flags, 'disable'),
      rules,
      ...definedFields({ account }),
    });
  },
};

export async function runTagCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<unknown> {
  const action = requirePositional(positionals, 0, 'ls|get|inspect|compare|delete-plan|immutable');
  const handler = TAG_ACTIONS[action];
  if (!handler) throw validationError(`Unknown tag action "${action}".`);
  return handler(positionals, flags, ctx);
}

export async function runPruneCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<{ readonly data: unknown; readonly exitCode: 0 | 5 }> {
  const account = getStringFlag(flags, 'account');
  const executePath = getStringFlag(flags, 'execute');
  if (executePath) {
    const plan = JSON.parse(
      readSecureFileUtf8(executePath, { requireMode0600: true })
    ) as SignedSafePlan;
    const res = await executeSafePlan(ctx, {
      planId: plan.plan_id,
      signature: plan.signature,
      ...definedFields({ account }),
    });
    return { data: res, exitCode: res.partial_failure ? 5 : 0 };
  }
  const { namespace, repository } = validateRepoSlug(requirePositional(positionals, 0, 'ns/repo'));
  const plan = await planPruneTags(ctx, {
    namespace,
    repository,
    ...definedFields({
      account,
      keepLast: getNumberFlag(flags, 'keep-last'),
      olderThanDays: getNumberFlag(flags, 'older-than'),
      stalePullDays: getNumberFlag(flags, 'stale-pull'),
      includeRegex: getStringFlag(flags, 'include'),
      excludeRegex: getStringFlag(flags, 'exclude'),
      maxDelete: getNumberFlag(flags, 'max-delete'),
    }),
  });
  return { data: plan, exitCode: 0 };
}

function parseOps11xRef(ref: string): {
  readonly namespace: string;
  readonly repository: string;
  readonly targetDigest: string;
} {
  const atIdx = ref.indexOf('@');
  if (atIdx < 1) throw validationError('Expected --ops11x-ref <ns/repo@sha256:...>.');
  const { namespace, repository } = validateRepoSlug(ref.slice(0, atIdx));
  return { namespace, repository, targetDigest: validateDigest(ref.slice(atIdx + 1)) };
}

export async function runAuditCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<{ readonly data: unknown; readonly exitCode: 0 | 5 }> {
  const account = getStringFlag(flags, 'account');
  const opsRef = getStringFlag(flags, 'ops11x-ref');
  if (opsRef) {
    const verify = await verifyOps11xDigest(ctx, {
      ...parseOps11xRef(opsRef),
      ...definedFields({ account }),
    });
    return { data: verify, exitCode: verify.gate_passed ? 0 : 5 };
  }
  const namespace = requirePositional(positionals, 0, 'namespace');
  const repository = getStringFlag(flags, 'repo');
  const sarifOut = getStringFlag(flags, 'sarif');
  if (sarifOut) {
    const exported = await exportComplianceSarif(ctx, {
      namespace,
      outputPath: sarifOut,
      ...definedFields({ account, repository }),
    });
    return { data: exported, exitCode: 0 };
  }
  const audit = await auditSecurityPosture(ctx, {
    namespace,
    ...definedFields({ account, repository }),
  });
  return { data: audit, exitCode: audit.summary.fail > 0 ? 5 : 0 };
}

export async function runExportComplianceCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<unknown> {
  const namespace = requirePositional(positionals, 0, 'namespace');
  const outputPath = getStringFlag(flags, 'out') ?? getStringFlag(flags, 'output');
  if (!outputPath) throw validationError('export-compliance requires --out <file.sarif>.');
  return exportComplianceSarif(ctx, {
    namespace,
    outputPath,
    ...definedFields({
      account: getStringFlag(flags, 'account'),
      repository: getStringFlag(flags, 'repo'),
    }),
  });
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseCommaList } from '../../config/env.js';
import { validationError } from '../../security/errors.js';
import { readSecureFileUtf8 } from '../../security/fileGuard.js';
import { validateDigest, validateRepoSlug } from '../../security/validators.js';
import { exportComplianceSarif } from '../../services/complianceService.js';
import {
  getImmutableTags,
  updateImmutableTags,
  verifyImmutableTags,
} from '../../services/immutableService.js';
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
import { executePortableSafePlan } from '../../services/safePlanExecutor.js';
import { diffSbomAttestations } from '../../services/sbomDiffService.js';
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

function parsePlanFileJson(filePath: string): unknown {
  const raw = readSecureFileUtf8(filePath, { requireMode0600: true });
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    throw validationError(`Safe Mode plan file "${filePath}" does not contain valid JSON.`);
  }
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

function runImmutableTagAction(
  namespace: string,
  repository: string,
  flags: CliFlags,
  ctx: ServiceContext
): Promise<unknown> {
  const rulesRaw = getStringFlag(flags, 'rules');
  const account = getStringFlag(flags, 'account');
  const disable = getBoolFlag(flags, 'disable');
  const verify = getBoolFlag(flags, 'verify');
  const rules = parseCommaList(rulesRaw);
  if (verify) {
    if (rules.length === 0) throw validationError('tag immutable --verify requires --rules <csv>.');
    return verifyImmutableTags(ctx, {
      namespace,
      repository,
      rules,
      ...definedFields({ account }),
    });
  }
  if (!rulesRaw && !disable) {
    return getImmutableTags(ctx, namespace, repository, account);
  }
  return updateImmutableTags(ctx, {
    namespace,
    repository,
    enabled: !disable,
    rules,
    ...definedFields({ account }),
  });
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
      ...definedFields({
        account: getStringFlag(flags, 'account'),
        registry: getStringFlag(flags, 'registry'),
      }),
    });
  },
  compare: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return compareTags(ctx, {
      namespace,
      repository,
      baseRef: requirePositional(pos, 2, 'base-ref'),
      targetRef: requirePositional(pos, 3, 'target-ref'),
      ...definedFields({
        account: getStringFlag(flags, 'account'),
        registry: getStringFlag(flags, 'registry'),
      }),
    });
  },
  'sbom-diff': (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return diffSbomAttestations(ctx, {
      namespace,
      repository,
      baseRef: requirePositional(pos, 2, 'base-ref'),
      targetRef: requirePositional(pos, 3, 'target-ref'),
      ...definedFields({
        account: getStringFlag(flags, 'account'),
        registry: getStringFlag(flags, 'registry'),
        maxAttestations: getNumberFlag(flags, 'max-attestations'),
      }),
    });
  },
  'delete-plan': (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return planDeleteTag(ctx, {
      namespace,
      repository,
      tag: requirePositional(pos, 2, 'tag'),
      allowDeleteLatest: getBoolFlag(flags, 'allow-delete-latest'),
      allowDeleteSemver: getBoolFlag(flags, 'allow-delete-semver'),
      allowDeleteNMinus1: getBoolFlag(flags, 'allow-delete-n-minus-1'),
      allowProtectedRepoPrune: getBoolFlag(flags, 'allow-protected-repo-prune'),
      ...definedFields({ account: getStringFlag(flags, 'account') }),
    });
  },
  immutable: (pos, flags, ctx) => {
    const { namespace, repository } = validateRepoSlug(requirePositional(pos, 1, 'ns/repo'));
    return runImmutableTagAction(namespace, repository, flags, ctx);
  },
};

export async function runTagCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<unknown> {
  const action = requirePositional(
    positionals,
    0,
    'ls|get|inspect|compare|sbom-diff|delete-plan|immutable'
  );
  const handler = TAG_ACTIONS[action];
  if (!handler) throw validationError(`Unknown tag action "${action}".`);
  return handler(positionals, flags, ctx);
}

async function executePlanFile(
  planFilePath: string,
  account: string | undefined,
  ctx: ServiceContext
): Promise<{ readonly data: unknown; readonly exitCode: 0 | 5 }> {
  const plan = parsePlanFileJson(planFilePath);
  const res = await executePortableSafePlan(ctx, {
    plan,
    ...definedFields({ account }),
  });
  return { data: res, exitCode: res.partial_failure ? 5 : 0 };
}

export async function runPlanCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<{ readonly data: unknown; readonly exitCode: 0 | 5 }> {
  const action = requirePositional(positionals, 0, 'execute');
  if (action !== 'execute')
    throw validationError(`Unknown plan action "${action}". Expected execute.`);
  const filePath = requirePositional(positionals, 1, 'plan-file');
  return executePlanFile(filePath, getStringFlag(flags, 'account'), ctx);
}

export async function runPruneCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<{ readonly data: unknown; readonly exitCode: 0 | 5 }> {
  const account = getStringFlag(flags, 'account');
  const executePath = getStringFlag(flags, 'execute');
  if (executePath) {
    return executePlanFile(executePath, account, ctx);
  }
  const { namespace, repository } = validateRepoSlug(requirePositional(positionals, 0, 'ns/repo'));
  const plan = await planPruneTags(ctx, {
    namespace,
    repository,
    protectLatest: !getBoolFlag(flags, 'no-protect-latest'),
    protectSemver: !getBoolFlag(flags, 'no-protect-semver'),
    protectNMinus1: !getBoolFlag(flags, 'no-protect-n-minus-1'),
    allowProtectedRepoPrune: getBoolFlag(flags, 'allow-protected-repo-prune'),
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

function exitCodeFromFailCount(failCount: number): 0 | 5 {
  return failCount > 0 ? 5 : 0;
}

async function runOps11xVerifyAudit(
  opsRef: string,
  flags: CliFlags,
  ctx: ServiceContext
): Promise<{ readonly data: unknown; readonly exitCode: 0 | 5 }> {
  const requiredPlatforms = parseCommaList(getStringFlag(flags, 'required-platforms'));
  const verify = await verifyOps11xDigest(ctx, {
    ...parseOps11xRef(opsRef),
    ...definedFields({
      account: getStringFlag(flags, 'account'),
      rollbackDigest: getStringFlag(flags, 'rollback-digest'),
      requiredPlatforms: requiredPlatforms.length > 0 ? requiredPlatforms : undefined,
    }),
  });
  return { data: verify, exitCode: verify.gate_passed ? 0 : 5 };
}

export async function runAuditCommand(
  positionals: readonly string[],
  flags: CliFlags,
  ctx: ServiceContext
): Promise<{ readonly data: unknown; readonly exitCode: 0 | 5 }> {
  const opsRef = getStringFlag(flags, 'ops11x-ref');
  if (opsRef) return runOps11xVerifyAudit(opsRef, flags, ctx);
  const namespace = requirePositional(positionals, 0, 'namespace');
  const common = definedFields({
    account: getStringFlag(flags, 'account'),
    repository: getStringFlag(flags, 'repo'),
    baselineFile: getStringFlag(flags, 'baseline'),
    ed25519PublicKeyFile: getStringFlag(flags, 'public-key'),
  });
  const sarifOut = getStringFlag(flags, 'sarif');
  if (sarifOut) {
    const exported = await exportComplianceSarif(ctx, {
      namespace,
      outputPath: sarifOut,
      ...common,
    });
    return { data: exported, exitCode: exitCodeFromFailCount(exported.summary.fail) };
  }
  const audit = await auditSecurityPosture(ctx, { namespace, ...common });
  return { data: audit, exitCode: exitCodeFromFailCount(audit.summary.fail) };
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
      baselineFile: getStringFlag(flags, 'baseline'),
      ed25519PublicKeyFile: getStringFlag(flags, 'public-key'),
    }),
  });
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as path from 'node:path';
import { HubEndpoints } from '../client/endpoints.js';
import { writeAtomicFile0600 } from '../security/fileGuard.js';
import { resolveConfinedPath } from '../security/pathConfinement.js';
import { redactValue } from '../security/redactor.js';
import { validateNamespace } from '../security/validators.js';
import { compareCodeUnits, definedFields } from '../utils/compact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import {
  auditSecurityPosture,
  hydrateRepoDetails,
  SNAPSHOT_REPO_LIMIT,
  SNAPSHOT_TAG_LIMIT,
} from './postureService.js';
import {
  buildRepoSnapshotState,
  compareRepoStates,
  computeSnapshotCanonicalPayload,
  loadAndVerifyBaseline,
  sha256Hex,
  signEd25519IfConfigured,
  type NamespaceSnapshot,
  type RepoSnapshotState,
} from './snapshotHelper.js';
import type { HubRepoRecord, HubTagRecord, PostureFinding, ServiceContext } from './types.js';

export type { NamespaceSnapshot, RepoSnapshotState } from './snapshotHelper.js';

export interface DiffNamespaceInput {
  readonly account?: string;
  readonly namespace: string;
  readonly baselineFile?: string;
  readonly saveSnapshotPath?: string;
  readonly ed25519PrivateKeyFile?: string;
  readonly ed25519PublicKeyFile?: string;
}

export interface ExportSarifInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository?: string;
  readonly baselineFile?: string;
  readonly ed25519PublicKeyFile?: string;
  readonly outputPath: string;
}

function confineWritePath(ctx: ServiceContext, rawPath: string): string {
  return resolveConfinedPath(rawPath, {
    write: true,
    ...definedFields({
      dataDir: ctx.runtime.dataDir,
      isHttp: ctx.isHttpTransport,
      principalHasMutate: ctx.principalHasMutate,
    }),
  });
}

function persistSnapshotFiles(
  ctx: ServiceContext,
  outputPath: string,
  snapshot: NamespaceSnapshot
): void {
  const safePath = confineWritePath(ctx, outputPath);
  const serialized = `${JSON.stringify(redactValue(snapshot), null, 2)}\n`;
  const written = writeAtomicFile0600(safePath, serialized);
  writeAtomicFile0600(`${written}.sha256`, `${sha256Hex(serialized)}  ${path.basename(written)}\n`);
}

export async function diffNamespaceState(ctx: ServiceContext, input: DiffNamespaceInput) {
  const ns = validateNamespace(input.namespace);
  const { hub } = ctx.getBundle(input.account);
  const reposPage = await hub.paginate<HubRepoRecord>(HubEndpoints.listRepos(ns), {
    limit: SNAPSHOT_REPO_LIMIT,
  });
  const repoStates: RepoSnapshotState[] = [];
  for (const repo of [...reposPage.items].sort((a, b) => compareCodeUnits(a.name, b.name))) {
    const hydrated = await hydrateRepoDetails(ctx, repo, input.account);
    const tags = (
      await hub.paginate<HubTagRecord>(HubEndpoints.listTags(ns, hydrated.name), {
        limit: SNAPSHOT_TAG_LIMIT,
      })
    ).items;
    repoStates.push(buildRepoSnapshotState(hydrated, tags));
  }
  const canonicalPayload = computeSnapshotCanonicalPayload(ns, repoStates);
  const snapshot: NamespaceSnapshot = {
    schema_version: 1,
    namespace: ns,
    captured_at: new Date(ctx.nowMs()).toISOString(),
    repos: repoStates,
    sha256: sha256Hex(canonicalPayload),
    ...definedFields({
      ed25519_signature: signEd25519IfConfigured(
        ctx,
        canonicalPayload,
        input.ed25519PrivateKeyFile
      ),
    }),
  };

  if (input.saveSnapshotPath) {
    persistSnapshotFiles(ctx, input.saveSnapshotPath, snapshot);
  }

  if (!input.baselineFile) {
    return {
      snapshot,
      truncated: reposPage.truncated,
      drift: { compared: false, has_drift: false, added: [], removed: [], changed: [] },
    };
  }
  const baseline = loadAndVerifyBaseline(ctx, input.baselineFile, input.ed25519PublicKeyFile);
  const diff = compareRepoStates(baseline.repos, snapshot.repos);
  return { snapshot, truncated: reposPage.truncated, drift: { compared: true, ...diff } };
}

function mapSarifLevel(finding: PostureFinding): 'error' | 'warning' | 'note' {
  if (finding.status === 'FAIL') return 'error';
  if (finding.status === 'WARN') return 'warning';
  return 'note';
}

function buildSarifDocument(findings: readonly PostureFinding[]) {
  const uniqueRules = [...new Set(findings.map((f) => f.ruleId))].map((ruleId) => ({
    id: ruleId,
    shortDescription: { text: `Docker Hub security posture rule ${ruleId}` },
  }));
  const results = findings
    .filter((f) => f.status !== 'PASS')
    .map((f) => ({
      ruleId: f.ruleId,
      level: mapSarifLevel(f),
      message: { text: f.message },
      locations: [
        {
          logicalLocations: [{ fullyQualifiedName: f.target, kind: 'resource' }],
        },
      ],
      properties: { status: f.status, severity: f.severity },
    }));
  return redactValue({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            rules: uniqueRules,
          },
        },
        results,
      },
    ],
  });
}

export async function exportComplianceSarif(ctx: ServiceContext, input: ExportSarifInput) {
  const safeOutputPath = confineWritePath(ctx, input.outputPath);
  const audit = await auditSecurityPosture(ctx, {
    namespace: input.namespace,
    ...definedFields({
      account: input.account,
      repository: input.repository,
      baselineFile: input.baselineFile,
      ed25519PublicKeyFile: input.ed25519PublicKeyFile,
    }),
  });
  const sarif = buildSarifDocument(audit.findings);
  const serialized = `${JSON.stringify(sarif, null, 2)}\n`;
  const sarifPath = writeAtomicFile0600(safeOutputPath, serialized);
  const digest = sha256Hex(serialized);
  const shaPath = writeAtomicFile0600(
    `${sarifPath}.sha256`,
    `${digest}  ${path.basename(sarifPath)}\n`
  );
  return {
    sarif_path: sarifPath,
    sha256_path: shaPath,
    sha256: digest,
    summary: audit.summary,
  };
}

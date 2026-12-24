// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { HubEndpoints } from '../client/endpoints.js';
import { readSecureFileUtf8, writeAtomicFile0600 } from '../security/fileGuard.js';
import { redactValue } from '../security/redactor.js';
import { canonicalJson } from '../security/safeMode.js';
import { validateNamespace } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import { auditSecurityPosture } from './postureService.js';
import type { HubRepoRecord, HubTagRecord, PostureFinding, ServiceContext } from './types.js';

export interface DiffNamespaceInput {
  readonly account?: string;
  readonly namespace: string;
  readonly baselineFile?: string;
  readonly saveSnapshotPath?: string;
  readonly ed25519PrivateKeyFile?: string;
}

export interface ExportSarifInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository?: string;
  readonly outputPath: string;
}

export interface RepoSnapshotState {
  readonly slug: string;
  readonly is_private: boolean;
  readonly immutable_enabled: boolean;
  readonly tags: Readonly<Record<string, string>>;
}

export interface NamespaceSnapshot {
  readonly schema_version: 1;
  readonly namespace: string;
  readonly captured_at: string;
  readonly repos: readonly RepoSnapshotState[];
  readonly sha256: string;
  readonly ed25519_signature?: string;
}

function sha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function signEd25519IfConfigured(canonicalBody: string, keyPath?: string): string | undefined {
  if (!keyPath) return undefined;
  const pem = readSecureFileUtf8(keyPath, { requireMode0600: true, maxBytes: 16_384 });
  const key = crypto.createPrivateKey(pem);
  return crypto.sign(null, Buffer.from(canonicalBody, 'utf8'), key).toString('base64');
}

function buildTagDigestMap(tags: readonly HubTagRecord[]): Record<string, string> {
  const map: Record<string, string> = {};
  const sorted = [...tags].sort((a, b) => a.name.localeCompare(b.name));
  for (const tag of sorted) {
    map[tag.name] = tag.digest ?? 'unknown';
  }
  return map;
}

function compareRepoStates(prev: readonly RepoSnapshotState[], curr: readonly RepoSnapshotState[]) {
  const prevMap = new Map(prev.map((r) => [r.slug, r]));
  const currMap = new Map(curr.map((r) => [r.slug, r]));
  const added = [...currMap.keys()].filter((k) => !prevMap.has(k));
  const removed = [...prevMap.keys()].filter((k) => !currMap.has(k));
  const changed = [...currMap.keys()].filter((k) => {
    const p = prevMap.get(k);
    const c = currMap.get(k);
    return p !== undefined && c !== undefined && canonicalJson(p) !== canonicalJson(c);
  });
  return { added, removed, changed, has_drift: added.length + removed.length + changed.length > 0 };
}

export async function diffNamespaceState(ctx: ServiceContext, input: DiffNamespaceInput) {
  const ns = validateNamespace(input.namespace);
  const { hub } = ctx.getBundle(input.account);
  const reposPage = await hub.paginate<HubRepoRecord>(HubEndpoints.listRepos(ns), { limit: 100 });
  const repoStates: RepoSnapshotState[] = [];
  for (const repo of [...reposPage.items].sort((a, b) => a.name.localeCompare(b.name))) {
    const tags = (
      await hub.paginate<HubTagRecord>(HubEndpoints.listTags(ns, repo.name), { limit: 200 })
    ).items;
    repoStates.push({
      slug: `${repo.namespace}/${repo.name}`,
      is_private: repo.is_private,
      immutable_enabled: repo.immutable_tags_settings?.enabled === true,
      tags: buildTagDigestMap(tags),
    });
  }
  const canonicalPayload = canonicalJson({ namespace: ns, repos: repoStates });
  const snapshot: NamespaceSnapshot = {
    schema_version: 1,
    namespace: ns,
    captured_at: new Date(ctx.nowMs()).toISOString(),
    repos: repoStates,
    sha256: sha256Hex(canonicalPayload),
    ...definedFields({
      ed25519_signature: signEd25519IfConfigured(canonicalPayload, input.ed25519PrivateKeyFile),
    }),
  };

  if (input.saveSnapshotPath) {
    const serialized = `${JSON.stringify(redactValue(snapshot), null, 2)}\n`;
    const written = writeAtomicFile0600(input.saveSnapshotPath, serialized);
    writeAtomicFile0600(`${written}.sha256`, `${sha256Hex(serialized)}  ${written}\n`);
  }

  if (!input.baselineFile) {
    return {
      snapshot,
      drift: { compared: false, has_drift: false, added: [], removed: [], changed: [] },
    };
  }
  const baseline = JSON.parse(
    readSecureFileUtf8(input.baselineFile, { requireMode0600: true })
  ) as NamespaceSnapshot;
  const diff = compareRepoStates(baseline.repos, snapshot.repos);
  return { snapshot, drift: { compared: true, ...diff } };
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
  const audit = await auditSecurityPosture(
    ctx,
    definedFields({
      account: input.account,
      namespace: input.namespace,
      repository: input.repository,
    }) as { readonly namespace: string; readonly account?: string; readonly repository?: string }
  );
  const sarif = buildSarifDocument(audit.findings);
  const serialized = `${JSON.stringify(sarif, null, 2)}\n`;
  const sarifPath = writeAtomicFile0600(input.outputPath, serialized);
  const digest = sha256Hex(serialized);
  const shaPath = writeAtomicFile0600(`${sarifPath}.sha256`, `${digest}  ${sarifPath}\n`);
  return {
    sarif_path: sarifPath,
    sha256_path: shaPath,
    sha256: digest,
    summary: audit.summary,
  };
}

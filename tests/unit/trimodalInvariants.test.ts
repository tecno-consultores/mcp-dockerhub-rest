// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import * as publicBarrel from '../../src/index.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { auditSecurityPosture } from '../../src/services/postureService.js';
import { listAuditLogs } from '../../src/services/tokenOrgService.js';
import { applyTrimodalFixture } from '../fixtures/trimodalFixtures.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

function collectJsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectJsFiles(full));
    else if (entry.name.endsWith('.js')) out.push(full);
  }
  return out;
}

function extractBarePackageName(specifier: string): string | undefined {
  if (specifier.startsWith('.') || specifier.startsWith('node:')) return undefined;
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return `${parts[0] ?? ''}/${parts[1] ?? ''}`;
  }
  return specifier.split('/')[0];
}

function collectRuntimeSpecifiers(content: string): string[] {
  const found: string[] = [];
  const importRe = /(?:from|import)\s+['"]([^'"]+)['"]/g;
  for (const match of content.matchAll(importRe)) {
    const pkgName = extractBarePackageName(match[1] ?? '');
    if (pkgName) found.push(pkgName);
  }
  return found;
}

describe('REQ-030 QA-11X L13 Trimodal Invariants (Virgin / Nominal / Degraded) & Runtime Dependency Boundary', () => {
  const fake = new FakeDockerHubServer();
  let baseUrl = '';

  beforeAll(async () => {
    baseUrl = await fake.start();
  });

  afterAll(async () => {
    await fake.stop();
  });

  it('L13 evaluates Virgin, Nominal, and Degraded states deterministically with fail-soft SKIPPED and zero crashes', async () => {
    // 1. VIRGIN: anonymous, empty repo with zero tags -> zero hardcoded PASS on unverified checks
    const virgin = applyTrimodalFixture(fake, 'virgin');
    const virginCtx = createServiceContext({
      runtime: loadRuntimeConfig(virgin.env),
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });
    const virginAudit = await auditSecurityPosture(virginCtx, {
      namespace: virgin.namespace,
      repository: virgin.repository,
    });
    expect(virginAudit.findings).toHaveLength(16);
    expect(virginAudit.summary.skipped).toBeGreaterThanOrEqual(10);

    // 2. NOMINAL: authenticated org with multi-arch image, immutable tags, N-1 rollback & protected repo
    const nominal = applyTrimodalFixture(fake, 'nominal');
    const nominalCtx = createServiceContext({
      runtime: loadRuntimeConfig(nominal.env),
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });
    const nominalAudit = await auditSecurityPosture(nominalCtx, {
      namespace: nominal.namespace,
      repository: nominal.repository,
    });
    const nomMap = new Map(nominalAudit.findings.map((f) => [f.ruleId, f.status]));
    expect(nomMap.get('HUB-SEC-004')).toBe('PASS');
    expect(nomMap.get('HUB-SEC-008')).toBe('PASS');
    expect(nomMap.get('HUB-SEC-009')).toBe('PASS');
    expect(nomMap.get('HUB-SEC-015')).toBe('PASS');

    // 3. DEGRADED: OCI 503 + Personal account plan 403 -> fail-soft SKIPPED on OCI & PLAN_FEATURE_UNAVAILABLE on audit logs
    const degraded = applyTrimodalFixture(fake, 'degraded');
    const degradedCtx = createServiceContext({
      runtime: loadRuntimeConfig(degraded.env),
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });
    const degradedAudit = await auditSecurityPosture(degradedCtx, {
      namespace: degraded.namespace,
      repository: degraded.repository,
    });
    const degMap = new Map(degradedAudit.findings.map((f) => [f.ruleId, f.status]));
    expect(degMap.get('HUB-SEC-008')).toBe('SKIPPED');
    expect(degMap.get('HUB-SEC-009')).toBe('SKIPPED');
    await expect(listAuditLogs(degradedCtx, 'personaluser')).rejects.toMatchObject({
      code: 'PLAN_FEATURE_UNAVAILABLE',
    });

    // Clean up virgin repo & reset server
    fake.repos.delete('virgin/empty');
    fake.tags.delete('virgin/empty');
    applyTrimodalFixture(fake, 'nominal');
  });

  it('exports the full programmatic barrel cleanly and ensures dist/ imports zero devDependencies', () => {
    expect(typeof publicBarrel.createDockerHubMcpServer).toBe('function');
    expect(typeof publicBarrel.HardenedStreamableHttpServer).toBe('function');
    expect(typeof publicBarrel.HybridSafeModePlanner).toBe('function');
    expect(typeof publicBarrel.SafePlanJournal).toBe('function');
    expect(typeof publicBarrel.resolveConfinedPath).toBe('function');
    expect(typeof publicBarrel.matchesCidr).toBe('function');
    expect(typeof publicBarrel.runCliAsync).toBe('function');

    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const allowedRuntimeDeps = new Set(Object.keys(pkg.dependencies ?? {}));
    const devDeps = new Set(Object.keys(pkg.devDependencies ?? {}));
    const distDir = path.join(REPO_ROOT, 'dist');
    const jsFiles = collectJsFiles(distDir);
    expect(jsFiles.length).toBeGreaterThan(20);

    for (const file of jsFiles) {
      const content = fs.readFileSync(file, 'utf8');
      for (const barePkg of collectRuntimeSpecifiers(content)) {
        expect(devDeps.has(barePkg), `${file} must not import devDependency ${barePkg}`).toBe(
          false
        );
        expect(
          allowedRuntimeDeps.has(barePkg),
          `${file} imports undeclared runtime dependency ${barePkg}`
        ).toBe(true);
      }
    }
  });
});

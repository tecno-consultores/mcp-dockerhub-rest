// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { diffNamespaceState, exportComplianceSarif } from '../../src/services/complianceService.js';
import { auditSecurityPosture, verifyOps11xDigest } from '../../src/services/postureService.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Wave 2 SecOps HUB-SEC-001..016, Ops-11X Digest/N-1 Verifier, Drift & SARIF 2.1.0 (REQ-020)', () => {
  const fake = new FakeDockerHubServer();
  let baseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    baseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-secops-'));
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function makeCtx(envExtra: Record<string, string> = {}) {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      ...envExtra,
    });
    return createServiceContext({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });
  }

  it('REQ-020 evaluates all 16 HUB-SEC-001..016 rules deterministically with SKIPPED/FAIL/WARN/PASS and zero hardcoded PASS', async () => {
    // Unhealthy public repo exercising FAIL/WARN branches
    fake.repos.set('acme/prod-leaky', {
      namespace: 'acme',
      name: 'prod-leaky',
      description: '',
      full_description: '',
      is_private: false,
      star_count: 0,
      pull_count: 10,
      last_updated: '2026-01-01T00:00:00Z',
      immutable_tags_settings: { enabled: false, rules: [] },
    });
    const manyEphemeral = Array.from({ length: 26 }, (_, idx) => ({
      name: `dev-${String(idx)}`,
      digest: `sha256:${'f'.repeat(64)}`,
      full_size: 2 * 1024 * 1024 * 1024, // > 1024 MiB (HUB-SEC-014)
      last_updated: '2026-01-01T00:00:00Z',
      tag_last_pulled: null,
      tag_status: 'active',
      images: [],
    }));
    fake.tags.set('acme/prod-leaky', manyEphemeral);
    fake.webhooks.set('acme/prod-leaky', [
      {
        slug: 'bad-hook',
        name: 'Bad',
        webhooks: [{ name: 'bad', hook_url: 'http://insecure.example.org/cb?token=abc' }],
        history: [],
      },
    ]);
    fake.manifests.set('acme/prod-leaky:dev-0', {
      digest: `sha256:${'f'.repeat(64)}`,
      mediaType: 'application/vnd.oci.image.manifest.v1+json',
      body: {
        mediaType: 'application/vnd.oci.image.manifest.v1+json',
        config: { digest: `sha256:${'4'.repeat(64)}`, size: 100 },
        layers: [{ size: 100 }],
      },
      configDigest: `sha256:${'4'.repeat(64)}`,
      configBody: { architecture: 'amd64', os: 'linux', config: { Labels: {} } },
      referrers: [],
    });

    const ctxWritesNoProt = makeCtx({ DOCKERHUB_ALLOW_WRITES: 'true' });
    const badAudit = await auditSecurityPosture(ctxWritesNoProt, {
      namespace: 'acme',
      repository: 'prod-leaky',
      driftDetected: true,
    });
    const byRule = new Map(badAudit.findings.map((f) => [f.ruleId, f.status]));
    expect(badAudit.findings).toHaveLength(16);
    expect(byRule.get('HUB-SEC-001')).toBe('FAIL');
    expect(byRule.get('HUB-SEC-002')).toBe('FAIL');
    expect(byRule.get('HUB-SEC-003')).toBe('FAIL');
    expect(byRule.get('HUB-SEC-004')).toBe('FAIL');
    expect(byRule.get('HUB-SEC-005')).toBe('WARN');
    expect(byRule.get('HUB-SEC-006')).toBe('WARN');
    expect(byRule.get('HUB-SEC-007')).toBe('FAIL');
    expect(byRule.get('HUB-SEC-008')).toBe('WARN');
    expect(byRule.get('HUB-SEC-009')).toBe('WARN');
    expect(byRule.get('HUB-SEC-010')).toBe('WARN');
    expect(byRule.get('HUB-SEC-011')).toBe('FAIL');
    expect(byRule.get('HUB-SEC-012')).toBe('WARN');
    expect(byRule.get('HUB-SEC-013')).toBe('WARN');
    expect(byRule.get('HUB-SEC-014')).toBe('WARN');
    expect(byRule.get('HUB-SEC-015')).toBe('FAIL');
    expect(byRule.get('HUB-SEC-016')).toBe('FAIL');

    // Empty repo with anonymous client -> proves rules return SKIPPED, never hardcoded PASS
    fake.repos.set('acme/empty-pub', {
      namespace: 'acme',
      name: 'empty-pub',
      description: 'Public documented',
      full_description: '# Public Readme',
      is_private: false,
      star_count: 1,
      pull_count: 1,
      last_updated: '2026-12-20T00:00:00Z',
      immutable_tags_settings: undefined as any,
    });
    fake.tags.set('acme/empty-pub', []);
    const anonCtx = createServiceContext({
      runtime: loadRuntimeConfig({}),
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      nowMs: () => Date.parse('2026-12-24T00:00:00Z'),
    });
    const skippedAudit = await auditSecurityPosture(anonCtx, {
      namespace: 'acme',
      repository: 'empty-pub',
    });
    const skippedByRule = new Map(skippedAudit.findings.map((f) => [f.ruleId, f.status]));
    expect(skippedByRule.get('HUB-SEC-001')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-002')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-003')).toBe('PASS');
    expect(skippedByRule.get('HUB-SEC-004')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-005')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-007')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-008')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-009')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-010')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-011')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-012')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-014')).toBe('SKIPPED');
    expect(skippedByRule.get('HUB-SEC-016')).toBe('SKIPPED');

    // Clean up extra repos
    fake.repos.delete('acme/prod-leaky');
    fake.tags.delete('acme/prod-leaky');
    fake.repos.delete('acme/empty-pub');
    fake.tags.delete('acme/empty-pub');
  });

  it('REQ-020 verifies Ops-11X target digest existence, platform matrix, and N-1 rollback digest', async () => {
    const ctx = makeCtx();
    const dLatest = `sha256:${'a'.repeat(64)}`;
    const dPrev = `sha256:${'b'.repeat(64)}`;
    const dSynthetic = `sha256:${'0'.repeat(64)}`;

    // Synthetic/nonexistent digest blocked
    const syntheticRes = await verifyOps11xDigest(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      targetDigest: dSynthetic,
    });
    expect(syntheticRes.gate_passed).toBe(false);
    expect(syntheticRes.reason).toContain('OPS-IMG-SYNTHETIC-DIGEST');

    // Valid target + explicit N-1 rollback + platforms pass
    const okRes = await verifyOps11xDigest(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      targetDigest: dLatest,
      rollbackDigest: dPrev,
      requiredPlatforms: ['linux/amd64', 'linux/arm64'],
    });
    expect(okRes.gate_passed).toBe(true);
    expect(okRes.rollback_ready).toBe(true);
    expect(okRes.missing_platforms).toEqual([]);

    // Missing required platform fails gate
    const missingPlat = await verifyOps11xDigest(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      targetDigest: dPrev, // single-arch amd64 only
      rollbackDigest: dLatest,
      requiredPlatforms: ['linux/amd64', 'linux/arm64'],
    });
    expect(missingPlat.gate_passed).toBe(false);
    expect(missingPlat.missing_platforms).toEqual(['linux/arm64']);

    // Same rollback digest as target fails rollback_ready
    const sameRollback = await verifyOps11xDigest(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      targetDigest: dLatest,
      rollbackDigest: dLatest,
    });
    expect(sameRollback.rollback_ready).toBe(false);
    expect(sameRollback.gate_passed).toBe(false);
  });

  it('REQ-020 signs drift snapshots (SHA-256 + Ed25519) and exports redacted 0600 SARIF 2.1.0 + .sha256', async () => {
    const ctx = makeCtx({ DOCKERHUB_PROTECTED_REPOS: 'acme/webapp' });
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const keyPath = path.join(tmpDir, 'ed25519.key');
    writeAtomicFile0600(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());

    const snapPath = path.join(tmpDir, 'baseline.json');
    const initial = await diffNamespaceState(ctx, {
      namespace: 'acme',
      saveSnapshotPath: snapPath,
      ed25519PrivateKeyFile: keyPath,
    });
    expect(initial.snapshot.ed25519_signature).toBeTruthy();
    expect(fs.statSync(snapPath).mode & 0o077).toBe(0);
    expect(fs.existsSync(`${snapPath}.sha256`)).toBe(true);
    expect(publicKey).toBeTruthy();

    // No drift against baseline
    const noDrift = await diffNamespaceState(ctx, {
      namespace: 'acme',
      baselineFile: snapPath,
    });
    expect(noDrift.drift.compared).toBe(true);
    expect(noDrift.drift.has_drift).toBe(false);

    // Mutate tag to trigger drift
    const orig = fake.tags.get('acme/webapp')![0]!.digest;
    fake.tags.get('acme/webapp')![0]!.digest = `sha256:${'7'.repeat(64)}`;
    const drifted = await diffNamespaceState(ctx, {
      namespace: 'acme',
      baselineFile: snapPath,
    });
    expect(drifted.drift.has_drift).toBe(true);
    expect(drifted.drift.changed).toEqual(['acme/webapp']);
    fake.tags.get('acme/webapp')![0]!.digest = orig;

    // Export SARIF 2.1.0 0600 + .sha256
    const sarifOut = path.join(tmpDir, 'posture.sarif');
    const exported = await exportComplianceSarif(ctx, {
      namespace: 'acme',
      outputPath: sarifOut,
    });
    expect(fs.statSync(sarifOut).mode & 0o077).toBe(0);
    expect(fs.statSync(`${sarifOut}.sha256`).mode & 0o077).toBe(0);
    const sarifDoc = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
    expect(sarifDoc.version).toBe('2.1.0');
    expect(sarifDoc.runs[0].tool.driver.name).toBe('@sinfallas/mcp-dockerhub-rest');
    expect(fs.readFileSync(sarifOut, 'utf8')).not.toContain('fake_pat_valid_0001');
    expect(exported.sha256).toMatch(/^[a-f0-9]{64}$/);
  });
});

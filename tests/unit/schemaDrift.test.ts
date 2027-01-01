// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { createDockerHubMcpServer } from '../../src/mcp/server.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/version.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

describe('REQ-024, REQ-025 & REQ-026: Manifest Parity, SKILL.md Budget, Offline Catalog & Sovereign Publishing', () => {
  it('REQ-025 enforces exact SemVer & identifier parity across package.json, server.json, CALM, and dist/cli.js --version', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
      name: string;
      version: string;
      mcpName: string;
      publishConfig: { access: string };
      bin: Record<string, string>;
      files: string[];
    };
    const srv = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'server.json'), 'utf8')) as {
      $schema: string;
      name: string;
      description: string;
      version: string;
      packages: Array<{
        registryType: string;
        identifier: string;
        version: string;
        transport: { type: string };
        packageArguments: Array<{ type: string; value?: string; name?: string }>;
        environmentVariables: Array<{ name: string; isSecret: boolean }>;
      }>;
    };
    const calm = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'architecture/mcp-dockerhub-rest.calm.json'), 'utf8')
    ) as {
      metadata: Array<{ 'qa-11x'?: { version: string } }>;
    };
    const cliVer = execFileSync(
      process.execPath,
      [path.join(REPO_ROOT, 'dist/cli.js'), '--version'],
      {
        encoding: 'utf8',
      }
    ).trim();

    expect(pkg.name).toBe('@sinfallas/mcp-dockerhub-rest');
    expect(pkg.name).toBe(PACKAGE_NAME);
    expect(pkg.mcpName).toBe('io.github.tecno-consultores/mcp-dockerhub-rest');
    expect(pkg.publishConfig.access).toBe('public');
    expect(pkg.bin['mcp-dockerhub-rest']).toBe('dist/cli.js');
    expect(pkg.version).toBe(PACKAGE_VERSION);
    expect(cliVer).toBe(pkg.version);

    expect(srv.$schema).toContain('2025-12-11/server.schema.json');
    expect(srv.name).toBe(pkg.mcpName);
    expect(srv.description.length).toBeLessThanOrEqual(100);
    expect(srv.version).toBe(pkg.version);
    expect(srv.packages[0]?.registryType).toBe('npm');
    expect(srv.packages[0]?.identifier).toBe(pkg.name);
    expect(srv.packages[0]?.version).toBe(pkg.version);
    expect(srv.packages[0]?.transport.type).toBe('stdio');
    expect(srv.packages[0]?.packageArguments).toEqual([
      { type: 'positional', value: 'serve' },
      { type: 'named', name: '--stdio' },
    ]);
    const tokVar = srv.packages[0]?.environmentVariables.find((v) => v.name === 'DOCKERHUB_TOKEN');
    expect(tokVar?.isSecret).toBe(true);
    const dataDirVar = srv.packages[0]?.environmentVariables.find(
      (v) => v.name === 'DOCKERHUB_DATA_DIR'
    );
    expect(dataDirVar?.isSecret).toBe(false);

    expect(calm.metadata[0]?.['qa-11x']?.version).toBe(pkg.version);

    // Strict "files" allowlist excludes specs/, tests/, .env*, reports/
    for (const forbidden of ['specs', 'tests', '.env', 'reports']) {
      expect(pkg.files.some((entry) => entry.includes(forbidden))).toBe(false);
    }
  });

  it('REQ-024, REQ-026 & REQ-033 verify <16 KB SKILL.md, offline endpoints catalog, 37 tools, executable publish scripts, and read-only CI', () => {
    const skillBytes = fs.statSync(path.join(REPO_ROOT, 'assets/SKILL.md')).size;
    expect(skillBytes).toBeGreaterThan(400);
    expect(skillBytes).toBeLessThan(16_384);

    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
      version: string;
    };
    const catalog = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'schemas/dockerhub-endpoints-v2.json'), 'utf8')
    ) as { version: string; operations: unknown[]; retiredEndpointsPermanentlyBlocked: string[] };
    expect(catalog.version).toBe(pkg.version);
    expect(catalog.operations.length).toBeGreaterThanOrEqual(37);
    expect(catalog.retiredEndpointsPermanentlyBlocked).toHaveLength(4);

    const runtime = loadRuntimeConfig({ DOCKERHUB_PROFILE: 'full' });
    const created = createDockerHubMcpServer({ runtime });
    expect(created.registeredToolNames).toHaveLength(37);
    expect(created.registeredToolNames).toContain('hub_diff_sbom_attestations');
    expect(created.registeredResourceUris).toHaveLength(4);
    expect(created.registeredPromptNames).toHaveLength(4);

    for (const script of ['scripts/publicar-mcp.sh', 'scripts/smoke-npmjs-install.sh']) {
      const stat = fs.statSync(path.join(REPO_ROOT, script));
      expect(stat.mode & 0o111).toBeGreaterThan(0);
    }

    const ciYml = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/qa-11x-pr.yml'), 'utf8');
    expect(ciYml).toContain('contents: read');
    expect(ciYml).not.toContain('npm publish');
    expect(ciYml).not.toContain('mcp-publisher');
  });
});

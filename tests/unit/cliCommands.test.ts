// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCliAsync, type CliRuntimeDeps } from '../../src/cli.js';
import type { StartedHttpServer } from '../../src/http/streamableServer.js';
import { checkNpmLatestVersion } from '../../src/cli/doctor.js';
import { isDirectCliInvocation, shouldKeepProcessAlive } from '../../src/cli/entry.js';
import { formatCliOutput, getBoolFlag, getNumberFlag, parseCliArgs } from '../../src/cli/format.js';
import { writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { HybridSafeModePlanner } from '../../src/security/safeMode.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Wave 3 Complete 12-Subcommand Agent-First CLI & Upgrade Check (REQ-022, REQ-023)', () => {
  const fake = new FakeDockerHubServer();
  let baseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    baseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-cli-'));
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function execCli(
    args: string[],
    opts: { readonly isTTY?: boolean; readonly deps?: CliRuntimeDeps } = {}
  ) {
    let stdout = '';
    let stderr = '';
    const code = await runCliAsync(
      args,
      {
        stdout: (t) => {
          stdout += t;
        },
        stderr: (t) => {
          stderr += t;
        },
        isTTY: opts.isTTY ?? false,
      },
      opts.deps
    );
    return { code, stdout, stderr };
  }

  function makeDeps(
    envExtra: Record<string, string> = {},
    planner?: HybridSafeModePlanner
  ): CliRuntimeDeps {
    return {
      env: {
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
        DOCKERHUB_ACCOUNT_TYPE: 'organization',
        DOCKERHUB_PROFILE: 'full',
        DOCKERHUB_ALLOW_WRITES: 'true',
        DOCKERHUB_ALLOW_REPO_DELETE: 'true',
        ...envExtra,
      },
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      ...(planner ? { planner } : {}),
      updateDeps: {
        hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
        ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
        dnsResolver: async () => [{ address: '93.184.216.34' }],
        fetchFn: async () => new Response(JSON.stringify({ version: '99.0.0' }), { status: 200 }),
        npxCacheDir: path.join(tmpDir, 'fake-npx-cache'),
      },
    };
  }

  it('REQ-022 covers format helpers, --quiet-ok <= 512 B, lifecycle commands, serve TTY anti-hang & secret flag exit 6', async () => {
    const parsed = parseCliArgs([
      'repo',
      'ls',
      'acme',
      '--limit=10',
      '--port=abc',
      '--json',
      '--public=true',
    ]);
    expect(parsed.positionals).toEqual(['repo', 'ls', 'acme']);
    expect(getNumberFlag(parsed.flags, 'limit')).toBe(10);
    expect(() => getNumberFlag(parsed.flags, 'port')).toThrowError(/requires an integer value/);
    expect(getNumberFlag(parsed.flags, 'missing')).toBeUndefined();
    expect(getBoolFlag(parsed.flags, 'json')).toBe(true);
    expect(getBoolFlag(parsed.flags, 'public')).toBe(true);
    expect(getBoolFlag(parsed.flags, 'unset')).toBe(false);
    expect(formatCliOutput(undefined)).toBe('null\n');
    expect(formatCliOutput({ x: 1 })).toContain('x: 1');
    expect(formatCliOutput({ items: [{ name: 'a', ok: true }] })).toContain('name\tok');

    // Entry helper tests (symlink resolution + serve keep-alive detection)
    const realFile = path.join(tmpDir, 'entry-target.js');
    writeAtomicFile0600(realFile, '// stub\n');
    const symFile = path.join(tmpDir, 'entry-link.js');
    fs.symlinkSync(realFile, symFile);
    expect(isDirectCliInvocation(`file://${realFile}`, symFile)).toBe(true);
    expect(isDirectCliInvocation(`file://${realFile}`)).toBe(false);
    expect(isDirectCliInvocation(`file://${realFile}`, path.join(tmpDir, 'nope.js'))).toBe(false);
    expect(shouldKeepProcessAlive(['serve', '--transport=http'], true, 0)).toBe(true);
    expect(shouldKeepProcessAlive(['serve', '--stdio'], true, 0)).toBe(true);
    expect(shouldKeepProcessAlive(['serve'], false, 0)).toBe(true);
    expect(shouldKeepProcessAlive(['serve'], true, 0)).toBe(false);
    expect(shouldKeepProcessAlive(['serve', '--transport=http'], true, 2)).toBe(false);
    expect(shouldKeepProcessAlive(['doctor'], false, 0)).toBe(false);

    // --quiet-ok <= 512 bytes even when summary is huge
    const quietSmall = formatCliOutput({ a: 1 }, { quietOk: true, summary: { op: 'done' } });
    expect(Buffer.byteLength(quietSmall, 'utf8')).toBeLessThanOrEqual(512);
    const quietHuge = formatCliOutput({}, { quietOk: true, summary: { big: 'x'.repeat(1000) } });
    expect(Buffer.byteLength(quietHuge, 'utf8')).toBeLessThanOrEqual(512);
    expect(quietHuge).toContain('truncated');

    // Early flags + serve TTY anti-hang + serve stdio + serve http + secret flag exit 6
    expect((await execCli(['--version'])).code).toBe(0);
    expect((await execCli(['--help'])).code).toBe(0);
    expect((await execCli(['serve'], { isTTY: true })).code).toBe(0);
    expect((await execCli(['doctor', '--token=bad'])).code).toBe(6);
    expect((await execCli(['bogus-cmd'])).code).toBe(2);

    // serve --stdio via InMemoryTransport factory
    const [ct, st] = InMemoryTransport.createLinkedPair();
    expect(
      (
        await execCli(['serve', '--stdio'], {
          deps: { ...makeDeps(), stdioTransportFactory: () => st },
        })
      ).code
    ).toBe(0);
    await ct.close();
    await st.close();

    // serve --transport http with immediate clean shutdown (testing both flag & env host/port defaults)
    let startedHttp: StartedHttpServer | undefined;
    const httpServeRes = await execCli(
      ['serve', '--transport', 'http', '--host', '127.0.0.1', '--port', '0'],
      {
        deps: {
          ...makeDeps({
            MCP_HTTP_TOKEN: 'fake-cli-http-token-0123456789abcdef0123',
            MCP_HTTP_ALLOWED_HOSTS: 'localhost,127.0.0.1',
            MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
          }),
          onHttpStarted: (s) => {
            startedHttp = s;
          },
        },
      }
    );
    expect(httpServeRes.code).toBe(0);
    expect(httpServeRes.stderr).toContain('/mcp');
    await startedHttp?.close();

    let startedHttpEnv: StartedHttpServer | undefined;
    const httpServeEnvRes = await execCli(['serve', '--transport', 'http'], {
      deps: {
        ...makeDeps({
          MCP_HTTP_HOST: '127.0.0.1',
          MCP_HTTP_PORT: '0',
          MCP_HTTP_TOKEN: 'fake-cli-http-token-0123456789abcdef0123',
        }),
        onHttpStarted: (s) => {
          startedHttpEnv = s;
        },
      },
    });
    expect(httpServeEnvRes.code).toBe(0);
    await startedHttpEnv?.close();

    // serve --transport invalid rejected fail-closed with exit 2
    expect((await execCli(['serve', '--transport', 'websocket'], { deps: makeDeps() })).code).toBe(
      2
    );

    // serve --transport http with default host/port & invalid MCP_HTTP_PORT fails closed when auth unset
    expect((await execCli(['serve', '--transport', 'http'], { deps: { env: {} } })).code).toBe(2);
    expect(
      (await execCli(['serve', '--transport', 'http'], { deps: { env: { MCP_HTTP_PORT: 'nan' } } }))
        .code
    ).toBe(2);

    // doctor --offline without explicit deps uses process.env fallback
    expect((await execCli(['doctor', '--offline', '--json'])).code).toBe(0);

    // Missing positional command / missing completion shell
    expect((await execCli(['--json'])).code).toBe(2);
    expect((await execCli(['completion'])).code).toBe(2);

    // Unexpected non-DockerHubError in runCliAsync returns exit 1
    let errCaptured = '';
    const err1 = await runCliAsync(['--version'], {
      stdout: () => {
        throw new Error('async stdout fail');
      },
      stderr: (t) => {
        errCaptured += t;
      },
      isTTY: false,
    });
    expect(err1).toBe(1);
    expect(errCaptured).toContain('async stdout fail');

    // init-inventory, install-skill, mcp-config, completion
    const invPath = path.join(tmpDir, 'generated-accounts.yaml');
    expect((await execCli(['init-inventory', '--output', invPath, '--quiet-ok'])).code).toBe(0);
    expect(fs.statSync(invPath).mode & 0o077).toBe(0);
    expect((await execCli(['init-inventory'])).code).toBe(2);

    const skillDir = path.join(tmpDir, 'skills');
    expect(
      (await execCli(['install-skill', '--target', 'unknown-ide', '--dry-run', '--json'])).code
    ).toBe(2);
    expect(
      (await execCli(['install-skill', '--target', 'antigravity', '--dry-run', '--json'])).stdout
    ).toContain('.gemini/config/skills/dockerhub-operator');
    expect((await execCli(['install-skill', '--target', 'auto', '--dry-run', '--json'])).code).toBe(
      0
    );
    expect((await execCli(['install-skill', '--dir', skillDir, '--quiet-ok'])).code).toBe(0);
    expect(fs.existsSync(path.join(skillDir, 'SKILL.md'))).toBe(true);

    const cfgRes = await execCli(['mcp-config']);
    expect(cfgRes.code).toBe(0);
    expect(cfgRes.stdout).toContain('@sinfallas/mcp-dockerhub-rest');
    const vscodeCfg = await execCli(['mcp-config', '--client', 'vscode', '--json']);
    expect(vscodeCfg.code).toBe(0);
    expect(JSON.parse(vscodeCfg.stdout).servers).toBeTruthy();
    expect((await execCli(['mcp-config', '--client', 'bogus'])).code).toBe(2);

    expect((await execCli(['completion', 'bash'])).stdout).toContain('complete -W');
    expect((await execCli(['completion', 'zsh'])).stdout).toContain('#compdef');
    expect((await execCli(['completion', 'fish'])).stdout).toContain('complete -c');
    expect((await execCli(['completion', 'pwsh'])).code).toBe(2);
  });

  it('REQ-022 & REQ-023 run doctor, upgrade (online/offline/cache-only), repo, tag, prune, audit & export-compliance', async () => {
    const planner = new HybridSafeModePlanner();
    const deps = makeDeps({}, planner);

    // doctor offline & --live (with 0600 inventory + --live --offline) + upgrade
    const invOkPath = path.join(tmpDir, 'doc-inv.yaml');
    writeAtomicFile0600(invOkPath, 'accounts:\n  pub:\n    account_type: anonymous\n');
    const docInv = await execCli(['doctor', '--live', '--offline', '--json'], {
      deps: makeDeps({ DOCKERHUB_INVENTORY_FILE: invOkPath }),
    });
    expect(docInv.code).toBe(0);

    const docOff = await execCli(['doctor', '--offline', '--json'], { deps });
    expect(docOff.code).toBe(0);
    expect(JSON.parse(docOff.stdout).offline).toBe(true);

    const docLive = await execCli(['doctor', '--live', '--json'], { deps });
    expect(docLive.code).toBe(0);
    expect(JSON.parse(docLive.stdout).update_check.update_available).toBe(true);

    // checkNpmLatestVersion equal version, 2-part semver & non-string version fallback
    const eqCheck = await checkNpmLatestVersion({
      dnsResolver: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => new Response(JSON.stringify({ version: '1.0' }), { status: 200 }),
    });
    expect(eqCheck.update_available).toBe(false);
    const badVerCheck = await checkNpmLatestVersion({
      dnsResolver: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => new Response(JSON.stringify({}), { status: 200 }),
    });
    expect(badVerCheck.update_available).toBe(false);

    // doctor --live failure branch
    const docFail = await execCli(['doctor', '--live', '--json'], {
      deps: {
        ...deps,
        updateDeps: {
          ...deps.updateDeps,
          hubDeps: {
            baseUrl,
            allowLocalOrigin: baseUrl,
            fetchFn: async () => {
              throw new Error('hub down');
            },
          },
        },
      },
    });
    expect(docFail.code).toBe(5);

    // checkNpmLatestVersion non-200 & offline & upgrade variants (including actual npx cache purge)
    const httpErrCheck = await checkNpmLatestVersion({
      dnsResolver: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => new Response('err', { status: 503 }),
    });
    expect(httpErrCheck.checked).toBe(false);
    expect(httpErrCheck.skipped_reason).toBe('http_503');

    const fakeNpxCache = path.join(tmpDir, 'fake-npx-cache');
    fs.mkdirSync(fakeNpxCache, { recursive: true });
    writeAtomicFile0600(path.join(fakeNpxCache, 'stale.txt'), 'old');
    expect((await execCli(['upgrade', '--dry-run', '--json'], { deps })).code).toBe(0);
    expect(fs.existsSync(fakeNpxCache)).toBe(true);
    expect((await execCli(['upgrade', '--cache-only', '--json'], { deps })).code).toBe(0);
    expect(fs.existsSync(fakeNpxCache)).toBe(false);
    expect((await execCli(['upgrade', '--offline', '--json'], { deps })).stdout).toContain(
      'offline'
    );
    expect((await execCli(['upgrade', '--cache-only', '--json'], { deps })).stdout).toContain(
      'cache_only'
    );

    // repo subcommands: ls, get, create, update, privacy, delete-plan, unknown
    expect((await execCli(['repo', 'ls'], { deps })).code).toBe(2);
    expect((await execCli(['repo', 'ls', 'acme', '--json'], { deps })).code).toBe(0);
    expect((await execCli(['repo', 'get', 'acme/webapp', '--json'], { deps })).code).toBe(0);
    expect(
      (
        await execCli(['repo', 'create', 'acme/cli-tmp', '--description', 'CLI repo', '--json'], {
          deps,
        })
      ).code
    ).toBe(0);
    expect(
      (
        await execCli(['repo', 'update', 'acme/cli-tmp', '--description', 'Updated', '--json'], {
          deps,
        })
      ).code
    ).toBe(0);
    expect(
      (await execCli(['repo', 'privacy', 'acme/cli-tmp', '--public', '--json'], { deps })).code
    ).toBe(0);
    expect(
      (
        await execCli(
          ['repo', 'delete-plan', 'acme/cli-tmp', '--confirm-slug', 'acme/cli-tmp', '--json'],
          { deps }
        )
      ).code
    ).toBe(0);
    expect((await execCli(['repo', 'invalid-action'], { deps })).code).toBe(2);
    fake.repos.delete('acme/cli-tmp');
    fake.tags.delete('acme/cli-tmp');

    // tag subcommands: ls, get, inspect, compare, delete-plan, immutable (read + update), unknown
    expect((await execCli(['tag', 'ls', 'acme/webapp', '--json'], { deps })).code).toBe(0);
    expect((await execCli(['tag', 'get', 'acme/webapp', '1.2.0', '--json'], { deps })).code).toBe(
      0
    );
    expect(
      (await execCli(['tag', 'inspect', 'acme/webapp', '1.2.0', '--json'], { deps })).code
    ).toBe(0);
    expect(
      (await execCli(['tag', 'compare', 'acme/webapp', '1.1.0', '1.2.0', '--json'], { deps })).code
    ).toBe(0);
    // D2 protected tag delete-plan returns exit 6; deletable tag returns exit 0
    expect(
      (await execCli(['tag', 'delete-plan', 'acme/webapp', 'latest', '--json'], { deps })).code
    ).toBe(6);
    expect(
      (await execCli(['tag', 'delete-plan', 'acme/webapp', 'dev-2026-06-01', '--json'], { deps }))
        .code
    ).toBe(0);
    expect((await execCli(['tag', 'immutable', 'acme/webapp', '--json'], { deps })).code).toBe(0);
    expect(
      (
        await execCli(
          ['tag', 'immutable', 'acme/webapp', '--verify', '--rules', '^1\\.', '--json'],
          { deps }
        )
      ).code
    ).toBe(0);
    expect(
      (await execCli(['tag', 'immutable', 'acme/webapp', '--disable', '--json'], { deps })).code
    ).toBe(0);
    expect(
      (
        await execCli(
          ['tag', 'immutable', 'acme/webapp', '--rules', '^v?\\d+\\.\\d+\\.\\d+$', '--json'],
          { deps }
        )
      ).code
    ).toBe(0);
    expect((await execCli(['tag', 'unknown-act', 'acme/webapp'], { deps })).code).toBe(2);

    // plan execute <file> + unknown plan action
    const delPlanOut = await execCli(
      ['tag', 'delete-plan', 'acme/webapp', 'dev-2026-06-01', '--json'],
      { deps }
    );
    const delPlanFile = path.join(tmpDir, 'del-tag-plan.json');
    writeAtomicFile0600(delPlanFile, delPlanOut.stdout);
    expect((await execCli(['plan', 'execute', delPlanFile, '--json'], { deps })).code).toBe(0);
    expect((await execCli(['plan', 'bad-sub'], { deps })).code).toBe(2);
    // Restore deleted dev-2026-06-01 tag
    fake.tags.get('acme/webapp')!.push({
      name: 'dev-2026-06-01',
      digest: `sha256:${'c'.repeat(64)}`,
      full_size: 115_000_000,
      last_updated: '2026-06-01T12:00:00Z',
      tag_last_pulled: '2026-06-05T08:00:00Z',
      tag_status: 'active',
      images: [],
    });

    // prune dry-run + --execute <plan-file>
    fake.tags.get('acme/webapp')!.push({
      name: 'cli-prune-me',
      digest: `sha256:${'8'.repeat(64)}`,
      full_size: 1024,
      last_updated: '2026-01-01T00:00:00Z',
      tag_last_pulled: '2026-01-01T00:00:00Z',
      tag_status: 'active',
      images: [],
    });
    const prunePlanRes = await execCli(
      ['prune', 'acme/webapp', '--keep-last', '0', '--include', '^cli-prune-me$', '--json'],
      { deps }
    );
    expect(prunePlanRes.code).toBe(0);
    const planFile = path.join(tmpDir, 'prune-plan.json');
    writeAtomicFile0600(planFile, prunePlanRes.stdout);
    const pruneExecRes = await execCli(['prune', '--execute', planFile, '--json'], { deps });
    expect(pruneExecRes.code).toBe(0);

    // prune --execute partial failure returns exit 5
    fake.tags.get('acme/webapp')!.push({
      name: 'cli-prune-fail',
      digest: `sha256:${'9'.repeat(64)}`,
      full_size: 1024,
      last_updated: '2026-01-01T00:00:00Z',
      tag_last_pulled: '2026-01-01T00:00:00Z',
      tag_status: 'active',
      images: [],
    });
    fake.failDeleteTags.add('acme/webapp:cli-prune-fail');
    const failPlanRes = await execCli(
      ['prune', 'acme/webapp', '--keep-last', '0', '--include', '^cli-prune-fail$', '--json'],
      { deps }
    );
    const failPlanFile = path.join(tmpDir, 'fail-plan.json');
    writeAtomicFile0600(failPlanFile, failPlanRes.stdout);
    expect((await execCli(['prune', '--execute', failPlanFile, '--json'], { deps })).code).toBe(5);
    fake.failDeleteTags.clear();
    fake.tags.set(
      'acme/webapp',
      fake.tags.get('acme/webapp')!.filter((t) => t.name !== 'cli-prune-fail')
    );

    // audit (posture clean exit 0 & fail exit 5, --sarif, --ops11x-ref pass/fail) & export-compliance
    const cleanAuditDeps = makeDeps({ DOCKERHUB_PROTECTED_REPOS: 'acme/webapp' });
    const origTokens = [...fake.accessTokens];
    fake.accessTokens.splice(1);
    const cleanAuditRes = await execCli(['audit', 'acme', '--repo', 'webapp', '--json'], {
      deps: cleanAuditDeps,
    });
    expect(cleanAuditRes.code).toBe(0);
    fake.accessTokens.splice(0, fake.accessTokens.length, ...origTokens);

    const auditRes = await execCli(['audit', 'acme', '--repo', 'webapp', '--json'], { deps });
    expect(auditRes.code).toBe(5);

    const sarif1 = path.join(tmpDir, 'audit.sarif');
    expect((await execCli(['audit', 'acme', '--sarif', sarif1, '--json'], { deps })).code).toBe(5);
    expect(fs.existsSync(`${sarif1}.sha256`)).toBe(true);

    const opsPass = await execCli(
      ['audit', `--ops11x-ref=acme/webapp@sha256:${'a'.repeat(64)}`, '--json'],
      { deps }
    );
    expect(opsPass.code).toBe(0);
    const opsFail = await execCli(
      ['audit', `--ops11x-ref=acme/webapp@sha256:${'0'.repeat(64)}`, '--json'],
      { deps }
    );
    expect(opsFail.code).toBe(5);
    expect((await execCli(['audit', '--ops11x-ref=bad-no-at'], { deps })).code).toBe(2);

    const sarif2 = path.join(tmpDir, 'compliance.sarif');
    expect(
      (await execCli(['export-compliance', 'acme', '--out', sarif2, '--quiet-ok'], { deps })).code
    ).toBe(0);
    expect((await execCli(['export-compliance', 'acme'], { deps })).code).toBe(2);
  });
});

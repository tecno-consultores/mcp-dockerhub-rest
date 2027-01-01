// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFile, execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { PACKAGE_VERSION } from '../../src/version.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const DIST_CLI = path.join(REPO_ROOT, 'dist/cli.js');
const DIST_INDEX = path.join(REPO_ROOT, 'dist/index.js');

async function runNodeCliStep(
  args: readonly string[],
  env: Record<string, string>,
  hubBaseUrl: string
): Promise<{ readonly exitCode: number; readonly stdout: string; readonly stderr: string }> {
  const script = `
    import { runCliAsync } from ${JSON.stringify(DIST_CLI)};
    let out = '';
    let err = '';
    const code = await runCliAsync(${JSON.stringify(args)}, {
      stdout: (t) => { out += t; },
      stderr: (t) => { err += t; },
      isTTY: false,
    }, {
      env: process.env,
      hubDeps: { baseUrl: ${JSON.stringify(hubBaseUrl)}, allowLocalOrigin: ${JSON.stringify(hubBaseUrl)} },
      ociDeps: { authBaseUrl: ${JSON.stringify(hubBaseUrl)}, registryBaseUrl: ${JSON.stringify(hubBaseUrl)}, allowLocalOrigin: ${JSON.stringify(hubBaseUrl)} },
    });
    process.stdout.write(JSON.stringify({ exitCode: code, stdout: out, stderr: err }));
  `;
  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 15_000,
  });
  return JSON.parse(stdout) as { exitCode: number; stdout: string; stderr: string };
}

describe('Real-World CLI Subprocess, Symlink Bin, Live HTTP/Stdio Pipes & Cross-Process Safe Mode (REQ-022, REQ-029, REQ-030)', () => {
  const fake = new FakeDockerHubServer();
  let hubBaseUrl = '';
  let tmpDir = '';
  let symlinkBin = '';

  beforeAll(async () => {
    hubBaseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-subproc-'));
    const binDir = path.join(tmpDir, 'bin');
    fs.mkdirSync(binDir, { mode: 0o700 });
    symlinkBin = path.join(binDir, 'mcp-dockerhub-rest');
    fs.symlinkSync(DIST_CLI, symlinkBin);
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('invokes dist/cli.js via a real filesystem symlink (simulating npm i -g / npx) and imports dist/index.js cleanly', () => {
    const ver = execFileSync(symlinkBin, ['--version'], {
      encoding: 'utf8',
      timeout: 10_000,
    }).trim();
    expect(ver).toBe(PACKAGE_VERSION);

    const help = execFileSync(symlinkBin, ['--help'], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(help).toContain('plan execute');
    expect(help).toContain('mcp-dockerhub-rest');

    const docOut = execFileSync(symlinkBin, ['doctor', '--offline', '--json'], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(JSON.parse(docOut).ok).toBe(true);

    // Import compiled dist/index.js in an isolated ESM subprocess
    const barrelKeys = execFileSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const m = await import(${JSON.stringify(DIST_INDEX)}); console.log(JSON.stringify(Object.keys(m)));`,
      ],
      { encoding: 'utf8', timeout: 10_000 }
    );
    const exportsList = JSON.parse(barrelKeys) as string[];
    expect(exportsList).toContain('createDockerHubMcpServer');
    expect(exportsList).toContain('HardenedStreamableHttpServer');
    expect(exportsList).toContain('HybridSafeModePlanner');
    expect(exportsList).toContain('SafePlanJournal');
  });

  it('spawns real symlink serve --transport=http --port 0, handles /healthz, /mcp, /metrics, and shuts down cleanly on SIGTERM', async () => {
    const httpToken = 'real-subproc-http-token-0123456789abcdef';
    const child = spawn(
      symlinkBin,
      ['serve', '--transport=http', '--host', '127.0.0.1', '--port', '0'],
      {
        env: {
          ...process.env,
          DOCKERHUB_OFFLINE: 'true',
          MCP_HTTP_TOKEN: httpToken,
          MCP_HTTP_ALLOWED_HOSTS: 'localhost,127.0.0.1',
          MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );

    try {
      const boundBaseUrl = await new Promise<string>((resolve, reject) => {
        let stderrBuf = '';
        const timer = setTimeout(() => {
          reject(new Error(`Timed out waiting for HTTP server startup. stderr=${stderrBuf}`));
        }, 10_000);
        child.stderr.on('data', (chunk: Buffer) => {
          stderrBuf += chunk.toString('utf8');
          const match = /http:\/\/127\.0\.0\.1:(\d+)\/mcp/.exec(stderrBuf);
          if (match?.[1]) {
            clearTimeout(timer);
            resolve(`http://127.0.0.1:${match[1]}`);
          }
        });
        child.once('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`HTTP subprocess exited early with code ${String(code)}: ${stderrBuf}`));
        });
      });

      const health = await fetch(`${boundBaseUrl}/healthz`, {
        headers: { authorization: `Bearer ${httpToken}` },
      });
      expect(health.status).toBe(200);

      const whoami = await fetch(`${boundBaseUrl}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${httpToken}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'hub_whoami', arguments: {} },
        }),
      });
      expect(whoami.status).toBe(200);
      const whoamiJson = (await whoami.json()) as {
        result?: { structuredContent?: { ok: boolean } };
      };
      expect(whoamiJson.result?.structuredContent?.ok).toBe(true);

      const metrics = await fetch(`${boundBaseUrl}/metrics`, {
        headers: { authorization: `Bearer ${httpToken}` },
      });
      expect(metrics.status).toBe(200);
      expect(await metrics.text()).toContain('mcp_dockerhub_http_requests_total');

      const exitCode = await new Promise<number | null>((resolve) => {
        child.once('exit', (code) => resolve(code));
        child.kill('SIGTERM');
      });
      expect(exitCode).toBe(0);
    } finally {
      if (child.exitCode === null) child.kill('SIGKILL');
    }
  });

  it('spawns real symlink serve over non-TTY stdio pipe without --stdio flag, completes JSON-RPC initialize + tools/list, and exits cleanly', async () => {
    const child = spawn(symlinkBin, ['serve'], {
      env: { ...process.env, DOCKERHUB_OFFLINE: 'true' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    try {
      const responses: Array<Record<string, unknown>> = [];
      let stdoutBuf = '';
      const gotBoth = new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error(`Timed out waiting for stdio MCP response. stdout=${stdoutBuf}`));
        }, 10_000);
        child.stdout.on('data', (chunk: Buffer) => {
          stdoutBuf += chunk.toString('utf8');
          const lines = stdoutBuf.split('\n');
          stdoutBuf = lines.pop() ?? '';
          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            responses.push(JSON.parse(trimmed) as Record<string, unknown>);
          }
          if (responses.length >= 2) {
            clearTimeout(timer);
            resolve();
          }
        });
        child.once('exit', (code) => {
          if (responses.length < 2) {
            clearTimeout(timer);
            reject(new Error(`stdio process exited early with code ${String(code)}`));
          }
        });
      });

      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2024-11-05',
            capabilities: {},
            clientInfo: { name: 'real-stdio-test', version: '1.0.0' },
          },
        })}\n`
      );
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`
      );
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);

      await gotBoth;
      expect(responses[0]?.['id']).toBe(1);
      const listResult = responses[1]?.['result'] as { tools?: unknown[] } | undefined;
      expect(listResult?.tools).toHaveLength(20);

      const exitCode = await new Promise<number | null>((resolve) => {
        child.once('exit', (code) => resolve(code));
        child.stdin.end();
      });
      expect(exitCode).toBe(0);
    } finally {
      if (child.exitCode === null) child.kill('SIGKILL');
    }
  });

  it('executes cross-process Safe Mode plan (prune -> plan execute -> anti-replay) and verifies moved SARIF sha256sum -c', async () => {
    const sharedSecret = 'cross-process-hmac-signing-secret-0123456789';
    const journalFile = path.join(tmpDir, 'cross-proc-journal.json');
    const sharedEnv: Record<string, string> = {
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'full',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_PLAN_SIGNING_SECRET: sharedSecret,
      DOCKERHUB_PLAN_JOURNAL_FILE: journalFile,
    };

    fake.tags.get('acme/webapp')!.push({
      name: 'subproc-prune-target',
      digest: `sha256:${'e'.repeat(64)}`,
      full_size: 2048,
      last_updated: '2026-01-01T00:00:00Z',
      tag_last_pulled: '2026-01-01T00:00:00Z',
      tag_status: 'active',
      images: [],
    });

    // Process 1: generate portable HMAC plan
    const step1 = await runNodeCliStep(
      ['prune', 'acme/webapp', '--keep-last', '0', '--include', '^subproc-prune-target$', '--json'],
      sharedEnv,
      hubBaseUrl
    );
    expect(step1.exitCode).toBe(0);
    const planFile = path.join(tmpDir, 'portable-plan.json');
    writeAtomicFile0600(planFile, step1.stdout);

    // Process 2 (fresh Node process, zero shared memory): execute via `plan execute`
    const step2 = await runNodeCliStep(
      ['plan', 'execute', planFile, '--json'],
      sharedEnv,
      hubBaseUrl
    );
    expect(step2.exitCode).toBe(0);
    expect(fake.stats.deletedTags).toContain('acme/webapp:subproc-prune-target');
    expect(fs.statSync(journalFile).mode & 0o077).toBe(0);

    // Process 3 (fresh Node process): replay blocked via persistent 0600 journal with exit 6
    const step3 = await runNodeCliStep(
      ['prune', '--execute', planFile, '--json'],
      sharedEnv,
      hubBaseUrl
    );
    expect(step3.exitCode).toBe(6);
    expect(step3.stderr).toContain('anti-replay');

    // Process 4: export SARIF + .sha256, move BOTH to another directory, verify OS `sha256sum -c`
    const origDir = path.join(tmpDir, 'sarif-orig');
    const movedDir = path.join(tmpDir, 'sarif-moved');
    fs.mkdirSync(origDir, { mode: 0o700 });
    fs.mkdirSync(movedDir, { mode: 0o700 });
    const sarifFile = path.join(origDir, 'report.sarif');
    const step4 = await runNodeCliStep(
      ['export-compliance', 'acme', '--out', sarifFile, '--json'],
      sharedEnv,
      hubBaseUrl
    );
    expect(step4.exitCode).toBe(0);

    fs.renameSync(sarifFile, path.join(movedDir, 'report.sarif'));
    fs.renameSync(`${sarifFile}.sha256`, path.join(movedDir, 'report.sarif.sha256'));
    const checkOut = execFileSync('sha256sum', ['-c', 'report.sarif.sha256'], {
      cwd: movedDir,
      encoding: 'utf8',
    });
    expect(checkOut).toContain('report.sarif: OK');
  });
});

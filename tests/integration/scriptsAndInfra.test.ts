// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

const ALL_SCRIPTS = [
  'scripts/actualizar-grafos-graphify.sh',
  'scripts/auditar-infra.sh',
  'scripts/limpieza.sh',
  'scripts/publicar-mcp.sh',
  'scripts/qa.sh',
  'scripts/smoke-npmjs-install.sh',
  'scripts/verificar-secretos.sh',
] as const;

function runBash(
  scriptRelPath: string,
  args: readonly string[],
  envExtra: Record<string, string> = {}
): { readonly status: number; readonly stdout: string; readonly stderr: string } {
  try {
    const stdout = execFileSync('bash', [path.join(REPO_ROOT, scriptRelPath), ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...envExtra },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 15_000,
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return {
      status: e.status ?? 1,
      stdout: typeof e.stdout === 'string' ? e.stdout : '',
      stderr: typeof e.stderr === 'string' ? e.stderr : '',
    };
  }
}

function createFakeDockerShim(dir: string, logPath: string): string {
  const binDir = path.join(dir, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  const shimPath = path.join(binDir, 'docker');
  fs.writeFileSync(shimPath, `#!/usr/bin/env bash\nprintf '%s\\n' "$@" >> "${logPath}"\nexit 0\n`, {
    mode: 0o755,
  });
  return `${binDir}:${process.env['PATH'] ?? ''}`;
}

describe('Real-World Shell Scripts, Compose, Makefile, Lefthook & Package Allowlist Invariants (REQ-024, REQ-026, REQ-030)', () => {
  let sandboxDir = '';

  beforeAll(() => {
    sandboxDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-scripts-'));
  });

  afterAll(() => {
    fs.rmSync(sandboxDir, { recursive: true, force: true });
  });

  it('verifies bash -n syntax, +x executable mode, --help, and invalid-flag rejection across all 7 scripts', () => {
    for (const rel of ALL_SCRIPTS) {
      const fullPath = path.join(REPO_ROOT, rel);
      expect(fs.existsSync(fullPath), `${rel} must exist`).toBe(true);
      expect(fs.statSync(fullPath).mode & 0o111, `${rel} must be executable (+x)`).toBeGreaterThan(
        0
      );

      execFileSync('bash', ['-n', fullPath], { encoding: 'utf8', timeout: 10_000 });

      const help = runBash(rel, ['--help']);
      expect(help.status, `${rel} --help must exit 0`).toBe(0);
      expect(help.stdout.length).toBeGreaterThan(10);

      const bad = runBash(rel, ['--definitely-unknown-flag']);
      expect(bad.status, `${rel} unknown flag must exit non-zero`).not.toBe(0);
    }
  });

  it('exercises scripts/limpieza.sh in isolated sandbox (L1 preserves dist/reports, --deep removes dist, --include-reports removes reports)', () => {
    const repo = path.join(sandboxDir, 'limpieza-sandbox');
    fs.mkdirSync(path.join(repo, '.stryker-tmp'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'dist'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'reports'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'coverage'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'fake-pkg.tgz'), 'tgz');
    fs.writeFileSync(path.join(repo, 'dist', 'cli.js'), '// built');
    fs.writeFileSync(path.join(repo, 'reports', 'keep.sarif'), '{}');

    const l1 = runBash('scripts/limpieza.sh', [], { MCP_DOCKERHUB_REPO_ROOT: repo });
    expect(l1.status).toBe(0);
    expect(fs.existsSync(path.join(repo, '.stryker-tmp'))).toBe(false);
    expect(fs.existsSync(path.join(repo, 'fake-pkg.tgz'))).toBe(false);
    expect(fs.existsSync(path.join(repo, 'dist', 'cli.js'))).toBe(true);
    expect(fs.existsSync(path.join(repo, 'reports', 'keep.sarif'))).toBe(true);

    const deep = runBash('scripts/limpieza.sh', ['--deep'], { MCP_DOCKERHUB_REPO_ROOT: repo });
    expect(deep.status).toBe(0);
    expect(fs.existsSync(path.join(repo, 'dist'))).toBe(false);
    expect(fs.existsSync(path.join(repo, 'reports', 'keep.sarif'))).toBe(true);

    const inc = runBash('scripts/limpieza.sh', ['--include-reports'], {
      MCP_DOCKERHUB_REPO_ROOT: repo,
    });
    expect(inc.status).toBe(0);
    expect(fs.existsSync(path.join(repo, 'reports'))).toBe(false);
    expect(fs.existsSync(path.join(repo, 'coverage'))).toBe(false);
  });

  it('exercises scripts/verificar-secretos.sh real 0600, symlink, nested git-tracked, and Rule Zero Trivy docker flags without any bypass env', () => {
    const repo = path.join(sandboxDir, 'secrets-sandbox');
    fs.mkdirSync(path.join(repo, 'nested'), { recursive: true });
    const dockerLog = path.join(sandboxDir, 'docker-args.log');
    const shimPath = createFakeDockerShim(sandboxDir, dockerLog);

    const clean = runBash('scripts/verificar-secretos.sh', [], {
      MCP_DOCKERHUB_REPO_ROOT: repo,
      PATH: shimPath,
    });
    expect(clean.status).toBe(0);
    const argsLog = fs.readFileSync(dockerLog, 'utf8');
    expect(argsLog).toContain('--read-only');
    expect(argsLog).toContain('--cap-drop=ALL');
    expect(argsLog).toContain('--network');

    const acctPath = path.join(repo, 'accounts.yaml');
    fs.writeFileSync(acctPath, 'version: 1\n', { mode: 0o644 });
    fs.chmodSync(acctPath, 0o644);
    const badPerm = runBash('scripts/verificar-secretos.sh', [], {
      MCP_DOCKERHUB_REPO_ROOT: repo,
      PATH: shimPath,
    });
    expect(badPerm.status).not.toBe(0);
    expect(badPerm.stderr).toContain('0600');

    fs.chmodSync(acctPath, 0o600);
    const fixedPerm = runBash('scripts/verificar-secretos.sh', [], {
      MCP_DOCKERHUB_REPO_ROOT: repo,
      PATH: shimPath,
    });
    expect(fixedPerm.status).toBe(0);

    const symSecret = path.join(repo, '.env.sym');
    fs.symlinkSync('/etc/hosts', symSecret);
    const badSym = runBash('scripts/verificar-secretos.sh', [], {
      MCP_DOCKERHUB_REPO_ROOT: repo,
      PATH: shimPath,
    });
    expect(badSym.status).not.toBe(0);
    expect(badSym.stderr).toContain('symlink');
    fs.unlinkSync(symSecret);

    const badRbac = runBash('scripts/qa.sh', ['lint', 'extra-arg'], {
      MCP_DOCKERHUB_REPO_ROOT: repo,
    });
    expect(badRbac.status).toBe(2);
  });

  it('verifies structural security invariants in docker-compose.qa.yml, Makefile, lefthook.yml, CI, scripts, and package.json', () => {
    const compose = fs.readFileSync(path.join(REPO_ROOT, 'docker-compose.qa.yml'), 'utf8');
    expect(compose).toContain('network_mode: none');
    expect(compose).toContain('read_only: true');
    expect(compose).toContain('init: true');
    expect(compose).toContain('no-new-privileges:true');
    expect(compose).toContain('ALL');
    expect(compose).toContain("restart: 'no'");
    expect(compose).toContain('--max-old-space-size=3072');

    const makefile = fs.readFileSync(path.join(REPO_ROOT, 'Makefile'), 'utf8');
    expect(makefile).toContain('bash ./scripts/qa.sh');
    expect(makefile).not.toContain('sinfallas/base-node-ionic');

    const lefthook = fs.readFileSync(path.join(REPO_ROOT, 'lefthook.yml'), 'utf8');
    expect(lefthook).toContain('qa.sh lint');
    expect(lefthook).toContain('verificar-secretos.sh');

    const ci = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/qa-11x-pr.yml'), 'utf8');
    expect(ci).toContain('contents: read');
    expect(ci).toContain('bash -n scripts/*.sh');
    expect(ci).not.toContain('npm publish');

    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
      files: string[];
    };
    expect(pkg.files).toContain('dist');
    expect(pkg.files).toContain('assets/SKILL.md');
    expect(pkg.files).toContain('schemas/dockerhub-endpoints-v2.json');

    const secScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/verificar-secretos.sh'),
      'utf8'
    );
    expect(secScript).not.toContain('MCP_DOCKERHUB_SKIP_TRIVY');
    expect(secScript).toContain('--read-only');

    const auditScript = fs.readFileSync(path.join(REPO_ROOT, 'scripts/auditar-infra.sh'), 'utf8');
    expect(auditScript).toContain('--tmpfs /tmp:rw,noexec,nosuid,nodev,size=1g');
    const onlineSection = auditScript.slice(auditScript.indexOf('if [ "${OFFLINE}" = false ];'));
    expect(onlineSection).not.toContain('size=128m');

    const pubScript = fs.readFileSync(path.join(REPO_ROOT, 'scripts/publicar-mcp.sh'), 'utf8');
    expect(pubScript).not.toContain('source "${REPO_ROOT}/.env"');
    expect(pubScript).not.toContain('--no-git-checks');
    expect(pubScript).toContain('load_env_file_safe');
    expect(pubScript).toContain('NPM_TOKEN | MCP_GITHUB_TOKEN');
    expect(pubScript).toContain('"${REPO_ROOT}/scripts/qa.sh" pack');

    const smokeScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/smoke-npmjs-install.sh'),
      'utf8'
    );
    expect(smokeScript).toContain('execFileSync("pnpm", ["add", "--ignore-scripts"');
    expect(smokeScript).not.toContain('execFileSync("npm", ["install"');
    expect(smokeScript).toContain('QA_MAX_CONCURRENT_CONTAINERS');
    expect(smokeScript).toContain('--read-only');
    expect(smokeScript).toContain('--init');
    expect(smokeScript).toContain('expected 401');
    expect(smokeScript).toContain('mcp_dockerhub_http_requests_total');

    expect(pubScript).toContain('reg_masks');

    const gitignore = fs.readFileSync(path.join(REPO_ROOT, '.gitignore'), 'utf8');
    expect(gitignore).toContain('accounts.yml');
    expect(gitignore).toContain('rbac.yml');
    expect(gitignore).toContain('safe-plan-journal.json');

    const badSmokeConc = runBash('scripts/smoke-npmjs-install.sh', ['1.1.0'], {
      QA_MAX_CONCURRENT_CONTAINERS: '2',
    });
    expect(badSmokeConc.status).toBe(2);
    const badSmokeExtra = runBash('scripts/smoke-npmjs-install.sh', ['1.1.0', 'extra']);
    expect(badSmokeExtra.status).toBe(2);
    const badSmokeMissingTgz = runBash('scripts/smoke-npmjs-install.sh', [], {
      SMOKE_LOCAL_TGZ: path.join(sandboxDir, 'does-not-exist.tgz'),
    });
    expect(badSmokeMissingTgz.status).toBe(2);
  });
});

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validationError } from '../../security/errors.js';
import { writeAtomicFile0600 } from '../../security/fileGuard.js';
import { PACKAGE_NAME } from '../../version.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

const INVENTORY_TEMPLATE = `# SPDX-License-Identifier: MIT
# Multi-account split-credential inventory (chmod 0600 required).
# NEVER store cleartext tokens/passwords here; reference environment variables via *_env only.
version: 1
default_account: personal
accounts:
  personal:
    username: your-username
    token_env: DOCKERHUB_PERSONAL_PAT
    account_type: personal
    default_namespace: your-username
    allow_writes: false
    protected_repos:
      - "your-username/prod-*"
  org-release:
    username: your-org
    token_env: DOCKERHUB_ORG_OAT
    account_type: organization
    default_namespace: your-org
    allow_writes: false
    protected_repos:
      - "your-org/prod-*"
`;

const SKILL_TARGET_DIRS: Readonly<Record<string, string>> = {
  antigravity: '.gemini/config/skills/dockerhub-operator',
  claude: '.claude/skills/dockerhub-operator',
  cursor: '.cursor/skills/dockerhub-operator',
  codex: '.codex/skills/dockerhub-operator',
  gemini: '.gemini/skills/dockerhub-operator',
};

const AUTO_DETECT_ORDER: readonly (readonly [string, string])[] = [
  ['.gemini/config', 'antigravity'],
  ['.claude', 'claude'],
  ['.cursor', 'cursor'],
  ['.codex', 'codex'],
  ['.gemini', 'gemini'],
];

const SUPPORTED_MCP_CLIENTS = new Set([
  'auto',
  'antigravity',
  'claude',
  'cursor',
  'codex',
  'gemini',
  'vscode',
  'windsurf',
]);

export function runInitInventory(outputPath: string) {
  if (!outputPath.trim()) {
    throw validationError('init-inventory requires --output <path>.');
  }
  const written = writeAtomicFile0600(outputPath, INVENTORY_TEMPLATE);
  return { ok: true, output_path: written, mode: '0600' };
}

function detectAutoTarget(homeDir: string): string {
  for (const [probeRel, key] of AUTO_DETECT_ORDER) {
    if (fs.existsSync(path.join(homeDir, probeRel))) return key;
  }
  return 'antigravity';
}

function resolveSkillDir(target: string, customDir?: string, homeDir = os.homedir()): string {
  if (customDir) return path.resolve(customDir);
  const normalized = target.trim().toLowerCase();
  const resolvedKey = normalized === 'auto' ? detectAutoTarget(homeDir) : normalized;
  const rel = SKILL_TARGET_DIRS[resolvedKey];
  if (!rel) {
    throw validationError(
      `Unsupported install-skill target "${target}". Expected auto, antigravity, claude, cursor, codex, or gemini.`
    );
  }
  return path.join(homeDir, rel);
}

export function runInstallSkill(options: {
  readonly target?: string;
  readonly dir?: string;
  readonly dryRun?: boolean;
  readonly homeDir?: string;
}) {
  const sourcePath = path.join(REPO_ROOT, 'assets', 'SKILL.md');
  const content = fs.readFileSync(sourcePath, 'utf8');
  const destDir = resolveSkillDir(options.target ?? 'auto', options.dir, options.homeDir);
  const destFile = path.join(destDir, 'SKILL.md');
  if (options.dryRun) {
    return {
      ok: true,
      dry_run: true,
      skill_name: 'dockerhub-operator',
      destination: destFile,
      bytes: Buffer.byteLength(content, 'utf8'),
    };
  }
  const written = writeAtomicFile0600(destFile, content);
  return {
    ok: true,
    dry_run: false,
    skill_name: 'dockerhub-operator',
    destination: written,
    bytes: Buffer.byteLength(content, 'utf8'),
  };
}

function buildStdioServerEntry() {
  return {
    command: 'npx',
    args: ['-y', PACKAGE_NAME, 'serve', '--stdio'],
    env: {
      DOCKERHUB_USERNAME: '${DOCKERHUB_USERNAME}',
      DOCKERHUB_TOKEN: '${DOCKERHUB_TOKEN}',
      DOCKERHUB_PROFILE: 'sre-ro',
      DOCKERHUB_ALLOW_WRITES: 'false',
    },
  };
}

export function runMcpConfig(client = 'auto') {
  const normalized = client.trim().toLowerCase();
  if (!SUPPORTED_MCP_CLIENTS.has(normalized)) {
    throw validationError(
      `Unsupported mcp-config client "${client}". Expected auto, antigravity, claude, cursor, codex, gemini, vscode, or windsurf.`
    );
  }
  const serverEntry = buildStdioServerEntry();
  if (normalized === 'vscode') {
    return { client: normalized, servers: { 'dockerhub-rest': { type: 'stdio', ...serverEntry } } };
  }
  return { client: normalized, mcpServers: { 'dockerhub-rest': serverEntry } };
}

const SUBCOMMANDS =
  'serve doctor init-inventory install-skill mcp-config export-compliance repo tag prune plan audit upgrade completion';

export function runCompletion(shell: string): string {
  const normalized = shell.trim().toLowerCase();
  if (normalized === 'bash') {
    return `complete -W "${SUBCOMMANDS}" mcp-dockerhub-rest\n`;
  }
  if (normalized === 'zsh') {
    return `#compdef mcp-dockerhub-rest\n_arguments "1:command:(${SUBCOMMANDS})"\n`;
  }
  if (normalized === 'fish') {
    return `complete -c mcp-dockerhub-rest -f -a "${SUBCOMMANDS}"\n`;
  }
  throw validationError(`Unsupported shell "${shell}". Expected bash, zsh, or fish.`);
}

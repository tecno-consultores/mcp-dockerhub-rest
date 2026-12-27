#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { HubClientDeps } from './client/hubClient.js';
import type { OciClientDeps } from './client/ociClient.js';
import { parseCommaList } from './config/env.js';
import { loadRuntimeConfig, type RuntimeConfig } from './config/inventory.js';
import {
  runCompletion,
  runInitInventory,
  runInstallSkill,
  runMcpConfig,
} from './cli/commands/lifecycle.js';
import {
  runAuditCommand,
  runExportComplianceCommand,
  runPlanCommand,
  runPruneCommand,
  runRepoCommand,
  runTagCommand,
} from './cli/commands/operations.js';
import { runDoctorCommand, runUpgradeCommand, type UpdateCheckDeps } from './cli/doctor.js';
import { isDirectCliInvocation, shouldKeepProcessAlive } from './cli/entry.js';
import {
  formatCliOutput,
  getBoolFlag,
  getNumberFlag,
  getStringFlag,
  parseCliArgs,
  type ParsedCliArgs,
} from './cli/format.js';
import { HardenedStreamableHttpServer, type StartedHttpServer } from './http/streamableServer.js';
import { createDockerHubMcpServer, createServiceContext } from './mcp/server.js';
import { DockerHubError, securityError, validationError } from './security/errors.js';
import { redactErrorMessage } from './security/redactor.js';
import { HybridSafeModePlanner } from './security/safeMode.js';
import { resolveDefaultJournalPath } from './security/safePlanJournal.js';
import { definedFields } from './utils/compact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './version.js';

const FORBIDDEN_SECRET_FLAGS = ['--token', '--pat', '--oat', '--password', '--secret'];
const VERSION_FLAGS = new Set(['-v', '--version']);
const HELP_FLAGS = new Set(['-h', '--help']);
const VALID_TRANSPORTS = new Set(['stdio', 'http']);

export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly isTTY: boolean;
}

export interface CliRuntimeDeps {
  readonly env?: NodeJS.ProcessEnv;
  readonly hubDeps?: HubClientDeps;
  readonly ociDeps?: OciClientDeps;
  readonly updateDeps?: UpdateCheckDeps;
  readonly planner?: HybridSafeModePlanner;
  readonly nowMs?: () => number;
  readonly onHttpStarted?: (started: StartedHttpServer) => void;
  readonly stdioTransportFactory?: () => Transport;
  readonly registerSignals?: boolean;
}

function isForbiddenSecretFlag(arg: string): boolean {
  const lower = arg.toLowerCase();
  return FORBIDDEN_SECRET_FLAGS.some((flag) => lower === flag || lower.startsWith(`${flag}=`));
}

export function assertNoSecretFlags(args: readonly string[]): void {
  const offending = args.find((arg) => isForbiddenSecretFlag(arg));
  if (!offending) return;
  const flagName = offending.split('=')[0]!;
  throw securityError(
    'SECRET_IN_CLEARTEXT',
    `Cleartext secret CLI flag "${flagName}" is forbidden. Pass secrets via environment variables or chmod 0600 *_env inventory.`
  );
}

export function formatCliHelp(): string {
  return [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} — Zero-trust MCP server & CLI for Docker Hub API v2 and OCI Registry v2`,
    '',
    'Usage: mcp-dockerhub-rest <command> [options]',
    '',
    'Commands:',
    '  serve [--stdio | --transport http]   Start MCP server (default read-only sre-ro)',
    '  doctor [--live] [--offline] [--json] Validate local config, permissions & connectivity',
    '  init-inventory --output <path>       Create chmod 0600 multi-account inventory template',
    '  install-skill [--target auto]        Install packaged SKILL.md into AI client',
    '  mcp-config [--client auto]           Print secret-free MCP JSON client config',
    '  repo <ls|get|create|update|privacy|delete-plan>',
    '  tag <ls|get|inspect|compare|delete-plan|immutable>',
    '  prune <ns/repo> [--keep-last N]      Policy-driven Safe Mode tag pruning',
    '  plan execute <plan-file>             Execute portable HMAC-signed Safe Mode plan',
    '  audit <namespace> [--sarif <path>]   Run HUB-SEC-001..016 & Ops-11X verification',
    '  export-compliance <ns> --out <file>  Export 0600 SARIF 2.1.0 + .sha256',
    '  upgrade [--dry-run] [--offline]      SSRF-safe update check & cache helper',
    '  completion <bash|zsh|fish>           Generate shell completions',
    '',
    'Options:',
    '  --json         Compact redacted JSON output',
    '  --quiet-ok     Ultra-compact <=512 B confirmation on success/status',
    '  -h, --help     Show help and exit 0',
    '  -v, --version  Print package version and exit 0',
  ].join('\n');
}

function handleEarlyFlags(args: readonly string[], io: CliIo): number | undefined {
  if (args.some((arg) => VERSION_FLAGS.has(arg))) {
    io.stdout(`${PACKAGE_VERSION}\n`);
    return 0;
  }
  if (args.length === 0 || args.some((arg) => HELP_FLAGS.has(arg))) {
    io.stdout(`${formatCliHelp()}\n`);
    return 0;
  }
  return undefined;
}

function resolveEnv(deps: CliRuntimeDeps): NodeJS.ProcessEnv {
  return deps.env ?? process.env;
}

function handleCliError(err: unknown, io: CliIo): number {
  const exitCode = err instanceof DockerHubError ? err.exitCode : 1;
  io.stderr(`ERROR: ${redactErrorMessage(err)}\n`);
  return exitCode;
}

function buildCliPlanner(runtime: RuntimeConfig, deps: CliRuntimeDeps): HybridSafeModePlanner {
  if (deps.planner) return deps.planner;
  const journalFile =
    runtime.planJournalFile ??
    (runtime.planSigningSecret ? resolveDefaultJournalPath(runtime.dataDir) : undefined);
  return new HybridSafeModePlanner({
    ...definedFields({
      signingSecret: runtime.planSigningSecret,
      journalFile,
      nowMs: deps.nowMs,
    }),
  });
}

function buildCtx(deps: CliRuntimeDeps) {
  const runtime = loadRuntimeConfig(resolveEnv(deps));
  return createServiceContext({
    runtime,
    planner: buildCliPlanner(runtime, deps),
    ...definedFields({
      hubDeps: deps.hubDeps,
      ociDeps: deps.ociDeps,
      nowMs: deps.nowMs,
    }),
  });
}

function resolveHttpPort(parsed: ParsedCliArgs, env: NodeJS.ProcessEnv): number {
  const flagPort = getNumberFlag(parsed.flags, 'port');
  if (flagPort !== undefined) return flagPort;
  const rawEnv = env['MCP_HTTP_PORT']?.trim();
  if (!rawEnv) return 3000;
  if (!/^\d+$/.test(rawEnv)) {
    throw validationError(`Invalid MCP_HTTP_PORT "${rawEnv}". Expected integer port.`);
  }
  return Number.parseInt(rawEnv, 10);
}

function buildHttpAuthConfig(env: NodeJS.ProcessEnv) {
  return {
    env,
    ...definedFields({
      staticToken: env['MCP_HTTP_TOKEN'],
      rbacFile: env['MCP_HTTP_RBAC_FILE'],
      jwtPublicKeyFile: env['MCP_HTTP_JWT_PUBLIC_KEY_FILE'],
      jwtIssuer: env['MCP_HTTP_JWT_ISSUER'],
      jwtAudience: env['MCP_HTTP_JWT_AUDIENCE'],
    }),
  };
}

function nonEmptyList(list: readonly string[]): readonly string[] | undefined {
  return list.length > 0 ? list : undefined;
}

function buildHttpOptions(parsed: ParsedCliArgs, env: NodeJS.ProcessEnv, deps: CliRuntimeDeps) {
  return {
    runtime: loadRuntimeConfig(env),
    host: getStringFlag(parsed.flags, 'host') ?? env['MCP_HTTP_HOST'] ?? '127.0.0.1',
    port: resolveHttpPort(parsed, env),
    auth: buildHttpAuthConfig(env),
    ...definedFields({
      allowedHosts: nonEmptyList(parseCommaList(env['MCP_HTTP_ALLOWED_HOSTS'])),
      allowedCidrs: nonEmptyList(parseCommaList(env['MCP_HTTP_ALLOWED_CIDRS'])),
      hubDeps: deps.hubDeps,
      ociDeps: deps.ociDeps,
      nowMs: deps.nowMs,
    }),
  };
}

function attachGracefulShutdown(closeFn: () => Promise<void>, enabled: boolean): void {
  if (!enabled) return;
  const shutdown = () => {
    void closeFn().finally(() => process.exit(0));
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

async function startStdioServer(deps: CliRuntimeDeps): Promise<void> {
  const runtime = loadRuntimeConfig(resolveEnv(deps));
  const created = createDockerHubMcpServer({
    runtime,
    planner: buildCliPlanner(runtime, deps),
    ...definedFields({ hubDeps: deps.hubDeps, ociDeps: deps.ociDeps }),
  });
  const transport = deps.stdioTransportFactory
    ? deps.stdioTransportFactory()
    : new StdioServerTransport();
  await created.server.connect(transport);
  attachGracefulShutdown(async () => {
    await created.server.close();
  }, deps.registerSignals === true);
}

function resolveServeTransport(parsed: ParsedCliArgs): 'stdio' | 'http' | undefined {
  const mode = getStringFlag(parsed.flags, 'transport');
  if (!mode) return undefined;
  if (!VALID_TRANSPORTS.has(mode)) {
    throw validationError(`Unsupported --transport "${mode}". Expected stdio or http.`);
  }
  return mode as 'stdio' | 'http';
}

function shouldPrintServeHelp(
  transport: 'stdio' | 'http' | undefined,
  parsed: ParsedCliArgs,
  io: CliIo
): boolean {
  return io.isTTY && !getBoolFlag(parsed.flags, 'stdio') && transport !== 'http';
}

async function handleServeCommand(
  parsed: ParsedCliArgs,
  io: CliIo,
  deps: CliRuntimeDeps
): Promise<void> {
  const transport = resolveServeTransport(parsed);
  if (shouldPrintServeHelp(transport, parsed, io)) {
    io.stdout(`${formatCliHelp()}\n`);
    return;
  }
  if (transport === 'http') {
    const srv = new HardenedStreamableHttpServer(buildHttpOptions(parsed, resolveEnv(deps), deps));
    const started = await srv.start();
    deps.onHttpStarted?.(started);
    attachGracefulShutdown(() => started.close(), deps.registerSignals === true);
    io.stderr(`Streamable HTTP MCP listening at ${started.url}/mcp\n`);
    return;
  }
  await startStdioServer(deps);
}

type ScaffoldHandler = (parsed: ParsedCliArgs, io: CliIo) => void;

const SCAFFOLD_HANDLERS: Readonly<Record<string, ScaffoldHandler>> = {
  'init-inventory': (parsed, io) => {
    const res = runInitInventory(getStringFlag(parsed.flags, 'output') ?? '');
    io.stdout(
      formatCliOutput(res, {
        json: getBoolFlag(parsed.flags, 'json'),
        quietOk: getBoolFlag(parsed.flags, 'quiet-ok'),
        summary: { path: res.output_path },
      })
    );
  },
  'install-skill': (parsed, io) => {
    const res = runInstallSkill(
      definedFields({
        target: getStringFlag(parsed.flags, 'target'),
        dir: getStringFlag(parsed.flags, 'dir'),
        dryRun: getBoolFlag(parsed.flags, 'dry-run'),
      })
    );
    io.stdout(
      formatCliOutput(res, {
        json: getBoolFlag(parsed.flags, 'json'),
        quietOk: getBoolFlag(parsed.flags, 'quiet-ok'),
        summary: { destination: res.destination },
      })
    );
  },
  'mcp-config': (parsed, io) => {
    io.stdout(formatCliOutput(runMcpConfig(getStringFlag(parsed.flags, 'client')), { json: true }));
  },
  completion: (parsed, io) => {
    io.stdout(runCompletion(parsed.positionals[1] ?? ''));
  },
};

async function runDoctorOrUpgrade(
  cmd: 'doctor' | 'upgrade',
  parsed: ParsedCliArgs,
  io: CliIo,
  deps: CliRuntimeDeps
): Promise<number> {
  const json = getBoolFlag(parsed.flags, 'json');
  const quietOk = getBoolFlag(parsed.flags, 'quiet-ok');
  const env = resolveEnv(deps);
  if (cmd === 'doctor') {
    const res = await runDoctorCommand(
      { live: getBoolFlag(parsed.flags, 'live'), offline: getBoolFlag(parsed.flags, 'offline') },
      env,
      deps.updateDeps
    );
    io.stdout(
      formatCliOutput(res, { json, quietOk, ok: res.ok, summary: { version: res.version } })
    );
    return res.ok ? 0 : 5;
  }
  const res = await runUpgradeCommand(
    {
      dryRun: getBoolFlag(parsed.flags, 'dry-run'),
      offline: getBoolFlag(parsed.flags, 'offline'),
      cacheOnly: getBoolFlag(parsed.flags, 'cache-only'),
      syncSkill: getBoolFlag(parsed.flags, 'sync-skill'),
      ...definedFields({ target: getStringFlag(parsed.flags, 'target') }),
    },
    env,
    deps.updateDeps
  );
  io.stdout(formatCliOutput(res, { json, quietOk, ok: res.ok }));
  return 0;
}

async function handleLocalCommand(
  cmd: string,
  parsed: ParsedCliArgs,
  io: CliIo,
  deps: CliRuntimeDeps
): Promise<number | undefined> {
  if (cmd === 'doctor' || cmd === 'upgrade') {
    return runDoctorOrUpgrade(cmd, parsed, io, deps);
  }
  const scaffold = SCAFFOLD_HANDLERS[cmd];
  if (!scaffold) return undefined;
  scaffold(parsed, io);
  return 0;
}

type DomainHandler = (
  rest: readonly string[],
  parsed: ParsedCliArgs,
  deps: CliRuntimeDeps
) => Promise<{ readonly data: unknown; readonly exitCode: number }>;

const DOMAIN_HANDLERS: Readonly<Record<string, DomainHandler>> = {
  repo: async (rest, parsed, deps) => ({
    data: await runRepoCommand(rest, parsed.flags, buildCtx(deps)),
    exitCode: 0,
  }),
  tag: async (rest, parsed, deps) => ({
    data: await runTagCommand(rest, parsed.flags, buildCtx(deps)),
    exitCode: 0,
  }),
  prune: (rest, parsed, deps) => runPruneCommand(rest, parsed.flags, buildCtx(deps)),
  plan: (rest, parsed, deps) => runPlanCommand(rest, parsed.flags, buildCtx(deps)),
  audit: (rest, parsed, deps) => runAuditCommand(rest, parsed.flags, buildCtx(deps)),
  'export-compliance': async (rest, parsed, deps) => ({
    data: await runExportComplianceCommand(rest, parsed.flags, buildCtx(deps)),
    exitCode: 0,
  }),
};

const COMPACT_SUMMARY_KEYS = [
  'plan_id',
  'sarif_path',
  'repository',
  'namespace',
  'gate_passed',
] as const;

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function extractCompactSummary(data: unknown): Record<string, unknown> | undefined {
  if (!isPlainRecord(data)) return undefined;
  const entries: Array<[string, unknown]> = COMPACT_SUMMARY_KEYS.filter(
    (key) => data[key] !== undefined
  ).map((key) => [key, data[key]]);
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

async function handleDomainCommand(
  cmd: string,
  parsed: ParsedCliArgs,
  io: CliIo,
  deps: CliRuntimeDeps
): Promise<number> {
  const handler = DOMAIN_HANDLERS[cmd];
  if (!handler) throw validationError(`Unknown subcommand "${cmd}". Run --help for usage.`);
  const res = await handler(parsed.positionals.slice(1), parsed, deps);
  const summary = extractCompactSummary(res.data);
  io.stdout(
    formatCliOutput(res.data, {
      json: getBoolFlag(parsed.flags, 'json'),
      quietOk: getBoolFlag(parsed.flags, 'quiet-ok'),
      ok: res.exitCode === 0,
      ...definedFields({ summary }),
    })
  );
  return res.exitCode;
}

async function dispatchParsedCommand(
  parsed: ParsedCliArgs,
  io: CliIo,
  deps: CliRuntimeDeps
): Promise<number> {
  const cmd = parsed.positionals[0] ?? '';
  if (cmd === 'serve') {
    await handleServeCommand(parsed, io, deps);
    return 0;
  }
  const localCode = await handleLocalCommand(cmd, parsed, io, deps);
  return localCode !== undefined ? localCode : handleDomainCommand(cmd, parsed, io, deps);
}

export async function runCliAsync(
  args: readonly string[],
  io: CliIo,
  deps: CliRuntimeDeps = {}
): Promise<number> {
  try {
    assertNoSecretFlags(args);
    const early = handleEarlyFlags(args, io);
    return early !== undefined ? early : await dispatchParsedCommand(parseCliArgs(args), io, deps);
  } catch (err) {
    return handleCliError(err, io);
  }
}

/** @deprecated Use runCliAsync for full subcommand support. */
export function runCli(args: readonly string[], io: CliIo): number {
  try {
    assertNoSecretFlags(args);
    const early = handleEarlyFlags(args, io);
    if (early !== undefined) return early;
    io.stderr(`Unknown or async subcommand "${args[0]!}". Use runCliAsync or CLI binary.\n`);
    return 2;
  } catch (err) {
    return handleCliError(err, io);
  }
}

/* v8 ignore start */
if (isDirectCliInvocation(import.meta.url, process.argv[1])) {
  const cliArgs = process.argv.slice(2);
  const isTTY = Boolean(process.stdin.isTTY);
  void runCliAsync(
    cliArgs,
    {
      stdout: (text) => process.stdout.write(text),
      stderr: (text) => process.stderr.write(text),
      isTTY,
    },
    { registerSignals: true }
  ).then((code) => {
    if (!shouldKeepProcessAlive(cliArgs, isTTY, code)) {
      process.exit(code);
    }
  });
}
/* v8 ignore stop */

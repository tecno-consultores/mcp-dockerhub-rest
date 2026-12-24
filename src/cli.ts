#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { fileURLToPath } from 'node:url';
import { DockerHubError, securityError } from './security/errors.js';
import { redactErrorMessage } from './security/redactor.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './version.js';

const FORBIDDEN_SECRET_FLAGS = ['--token', '--pat', '--oat', '--password', '--secret'];
const VERSION_FLAGS = new Set(['-v', '--version']);
const HELP_FLAGS = new Set(['-h', '--help']);

export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly isTTY: boolean;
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
    '  audit <namespace> [--sarif <path>]   Run HUB-SEC-001..016 & Ops-11X verification',
    '  export-compliance <ns> --out <file>  Export 0600 SARIF 2.1.0 + .sha256',
    '  upgrade [--dry-run] [--offline]      SSRF-safe update check & cache helper',
    '  completion <bash|zsh|fish>           Generate shell completions',
    '',
    'Options:',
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

function dispatchCommand(args: readonly string[], io: CliIo): number {
  const early = handleEarlyFlags(args, io);
  if (early !== undefined) return early;
  io.stderr(`Unknown or unimplemented subcommand "${args[0]!}". Run --help for usage.\n`);
  return 2;
}

export function runCli(args: readonly string[], io: CliIo): number {
  try {
    assertNoSecretFlags(args);
    return dispatchCommand(args, io);
  } catch (err) {
    const exitCode = err instanceof DockerHubError ? err.exitCode : 1;
    io.stderr(`ERROR: ${redactErrorMessage(err)}\n`);
    return exitCode;
  }
}

const isDirectEntry =
  process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];

/* v8 ignore start */
if (isDirectEntry) {
  const code = runCli(process.argv.slice(2), {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    isTTY: Boolean(process.stdin.isTTY),
  });
  process.exit(code);
}
/* v8 ignore stop */

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { redactValue } from '../security/redactor.js';

export const QUIET_OK_MAX_BYTES = 512;

export interface ParsedCliArgs {
  readonly positionals: readonly string[];
  readonly flags: ReadonlyMap<string, string | boolean>;
}

const VALUE_FLAG_NAMES = new Set([
  'output',
  'out',
  'target',
  'dir',
  'client',
  'account',
  'transport',
  'host',
  'port',
  'limit',
  'keep-last',
  'older-than',
  'stale-pull',
  'include',
  'exclude',
  'max-delete',
  'execute',
  'sarif',
  'repo',
  'ops11x-ref',
  'description',
  'readme',
  'confirm-slug',
  'rules',
]);

function consumeFlagToken(
  args: readonly string[],
  index: number,
  flags: Map<string, string | boolean>
): number {
  const token = args[index]!;
  const stripped = token.slice(2);
  const eqIdx = stripped.indexOf('=');
  if (eqIdx > 0) {
    flags.set(stripped.slice(0, eqIdx), stripped.slice(eqIdx + 1));
    return index + 1;
  }
  const next = args[index + 1];
  if (VALUE_FLAG_NAMES.has(stripped) && next !== undefined && !next.startsWith('--')) {
    flags.set(stripped, next);
    return index + 2;
  }
  flags.set(stripped, true);
  return index + 1;
}

export function parseCliArgs(args: readonly string[]): ParsedCliArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();
  let i = 0;
  while (i < args.length) {
    const token = args[i]!;
    if (token.startsWith('--')) {
      i = consumeFlagToken(args, i, flags);
    } else {
      positionals.push(token);
      i += 1;
    }
  }
  return { positionals, flags };
}

export function getStringFlag(
  flags: ReadonlyMap<string, string | boolean>,
  name: string
): string | undefined {
  const value = flags.get(name);
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

export function getBoolFlag(flags: ReadonlyMap<string, string | boolean>, name: string): boolean {
  const value = flags.get(name);
  if (typeof value === 'boolean') return value;
  return value === 'true' || value === '1';
}

export function getNumberFlag(
  flags: ReadonlyMap<string, string | boolean>,
  name: string
): number | undefined {
  const raw = getStringFlag(flags, name);
  if (!raw) return undefined;
  const parsed = Number.parseInt(raw, 10);
  return Number.isNaN(parsed) ? undefined : parsed;
}

function toJsonSafe(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value ?? null)) as unknown;
}

function buildQuietOkLine(summary?: Record<string, unknown>): string {
  const payload = redactValue(toJsonSafe({ ok: true, ...summary })) as Record<string, unknown>;
  const raw = JSON.stringify(payload);
  if (Buffer.byteLength(raw, 'utf8') <= QUIET_OK_MAX_BYTES) {
    return `${raw}\n`;
  }
  return `${JSON.stringify({ ok: true, truncated: true })}\n`;
}

export function formatCliOutput(
  data: unknown,
  options: {
    readonly json?: boolean;
    readonly quietOk?: boolean;
    readonly summary?: Record<string, unknown>;
  } = {}
): string {
  if (options.quietOk) return buildQuietOkLine(options.summary);
  const safe = redactValue(toJsonSafe(data));
  return options.json ? `${JSON.stringify(safe)}\n` : `${JSON.stringify(safe, null, 2)}\n`;
}

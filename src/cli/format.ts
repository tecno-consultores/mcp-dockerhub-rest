// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { validationError } from '../security/errors.js';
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
  'required-platforms',
  'rollback-digest',
  'baseline',
  'public-key',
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
  if (raw === undefined) return undefined;
  if (!/^-?\d+$/.test(raw)) {
    throw validationError(`Flag "--${name}" requires an integer value, got "${raw}".`);
  }
  return Number.parseInt(raw, 10);
}

function buildQuietOkLine(ok: boolean, summary?: Record<string, unknown>): string {
  const payload = redactValue({ ok, ...summary });
  const raw = JSON.stringify(payload);
  if (Buffer.byteLength(raw, 'utf8') <= QUIET_OK_MAX_BYTES) {
    return `${raw}\n`;
  }
  return `${JSON.stringify({ ok, truncated: true })}\n`;
}

function isScalarValue(val: unknown): val is string | number | boolean {
  return typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean';
}

function formatScalarValue(val: unknown): string {
  if (val === null || val === undefined) return '-';
  return isScalarValue(val) ? String(val) : JSON.stringify(val);
}

function renderHumanTable(items: readonly Record<string, unknown>[]): string {
  const cols = Object.keys(items[0]!).slice(0, 6);
  const header = cols.join('\t');
  const rows = items.map((row) => cols.map((c) => formatScalarValue(row[c])).join('\t'));
  return `${[header, ...rows].join('\n')}\n`;
}

function isObjectRecordArray(value: unknown): value is readonly Record<string, unknown>[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    typeof value[0] === 'object' &&
    value[0] !== null &&
    !Array.isArray(value[0])
  );
}

function formatHumanOutput(safe: unknown): string {
  if (typeof safe === 'object' && safe !== null && !Array.isArray(safe)) {
    const rec = safe as Record<string, unknown>;
    if (isObjectRecordArray(rec['items'])) {
      return renderHumanTable(rec['items']);
    }
    return `${Object.entries(rec)
      .map(([k, v]) => `${k}: ${formatScalarValue(v)}`)
      .join('\n')}\n`;
  }
  return `${JSON.stringify(safe, null, 2)}\n`;
}

function renderFormattedPayload(data: unknown, json?: boolean): string {
  const safe = redactValue(data === undefined ? null : data);
  return json ? `${JSON.stringify(safe)}\n` : formatHumanOutput(safe);
}

export function formatCliOutput(
  data: unknown,
  options: {
    readonly json?: boolean;
    readonly quietOk?: boolean;
    readonly ok?: boolean;
    readonly summary?: Record<string, unknown>;
  } = {}
): string {
  if (options.quietOk) return buildQuietOkLine(options.ok ?? true, options.summary);
  return renderFormattedPayload(data, options.json);
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import { validationError } from './errors.js';

const NAMESPACE_RE = /^[a-z0-9][a-z0-9._-]{1,254}$/;
const REPO_CHARS_RE = /^[a-z0-9][a-z0-9._-]{0,254}$/;
const REPO_END_RE = /[a-z0-9]$/;
const REPO_DOUBLE_SEP_RE = /[._-]{2}/;
const TAG_RE = /^\w[\w.-]{0,127}$/;
const SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const DIGEST_RE = /^sha256:[a-f0-9]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_REGEX_LEN = 256;
const QUANTIFIERS = new Set(['*', '+', '?', '{']);
const REPEAT_PREV = new Set(['*', '+', '?', '}']);
const LAZY_BASE = new Set(['*', '+', '}']);
const LOOKAROUND_CHARS = new Set(['=', '!']);

interface GroupFrame {
  hasQuantifier: boolean;
  hasAlternation: boolean;
}

export function validateNamespace(value: string): string {
  const trimmed = value.trim();
  if (!NAMESPACE_RE.test(trimmed) || trimmed.includes('..')) {
    throw validationError(
      `Invalid namespace "${trimmed}". Expected 2-255 lowercase alphanumeric/._- characters.`
    );
  }
  return trimmed;
}

function isValidRepositoryName(trimmed: string): boolean {
  return (
    REPO_CHARS_RE.test(trimmed) && REPO_END_RE.test(trimmed) && !REPO_DOUBLE_SEP_RE.test(trimmed)
  );
}

export function validateRepository(value: string): string {
  const trimmed = value.trim();
  if (!isValidRepositoryName(trimmed)) {
    throw validationError(
      `Invalid repository "${trimmed}". Expected lowercase Docker Hub repository name.`
    );
  }
  return trimmed;
}

export function validateRepoSlug(slug: string): {
  readonly namespace: string;
  readonly repository: string;
} {
  const parts = slug.trim().split('/');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw validationError(
      `Invalid repository slug "${slug}". Expected "<namespace>/<repository>".`
    );
  }
  return {
    namespace: validateNamespace(parts[0]),
    repository: validateRepository(parts[1]),
  };
}

export function validateTag(value: string): string {
  const trimmed = value.trim();
  if (!TAG_RE.test(trimmed)) {
    throw validationError(`Invalid tag "${trimmed}". Expected 1-128 valid OCI tag characters.`);
  }
  return trimmed;
}

export function validateWebhookSlug(value: string): string {
  const trimmed = value.trim();
  if (!SLUG_RE.test(trimmed) || trimmed.includes('..')) {
    throw validationError(
      `Invalid webhook slug "${trimmed}". Expected 1-128 alphanumeric/._- characters.`
    );
  }
  return trimmed;
}

export function validateGroupId(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw validationError(`Invalid group_id "${String(value)}". Expected positive integer.`);
  }
  return value;
}

export function validateDigest(value: string): string {
  const trimmed = value.trim();
  if (!DIGEST_RE.test(trimmed)) {
    throw validationError(
      `Invalid digest "${trimmed}". Expected "sha256:" followed by 64 lowercase hex characters.`
    );
  }
  return trimmed;
}

export function validateReference(value: string): string {
  const trimmed = value.trim();
  return trimmed.startsWith('sha256:') ? validateDigest(trimmed) : validateTag(trimmed);
}

export function validateUuid(value: string): string {
  const trimmed = value.trim();
  if (!UUID_RE.test(trimmed)) {
    throw validationError(`Invalid UUID "${trimmed}".`);
  }
  return trimmed;
}

function isBackrefAt(pattern: string, i: number): boolean {
  const next = pattern.charAt(i + 1);
  return next >= '1' && next <= '9';
}

function isLookaroundAt(pattern: string, i: number): boolean {
  if (pattern.charAt(i + 1) !== '?') return false;
  const third = pattern.charAt(i + 2);
  if (LOOKAROUND_CHARS.has(third)) return true;
  return third === '<' && LOOKAROUND_CHARS.has(pattern.charAt(i + 3));
}

function updateCharClass(ch: string, inClass: boolean): boolean {
  if (ch === '[' && !inClass) return true;
  if (ch === ']' && inClass) return false;
  return inClass;
}

function propagateFrameToParent(frame: GroupFrame, stack: GroupFrame[]): void {
  const parent = stack[stack.length - 1];
  if (!parent) return;
  if (frame.hasQuantifier) parent.hasQuantifier = true;
  if (frame.hasAlternation) parent.hasAlternation = true;
}

function handleGroupClose(pattern: string, i: number, stack: GroupFrame[]): void {
  const frame = stack.pop();
  if (!frame) return;
  const isQuantified = QUANTIFIERS.has(pattern.charAt(i + 1));
  if (isQuantified && (frame.hasQuantifier || frame.hasAlternation)) {
    throw validationError(
      'Nested quantified or alternated regex groups are forbidden (ReDoS guard).'
    );
  }
  propagateFrameToParent(frame, stack);
}

function isValidLazyModifier(pattern: string, i: number): boolean {
  if (pattern.charAt(i) !== '?') return false;
  const prev = pattern.charAt(i - 1);
  const prevPrev = i >= 2 ? pattern.charAt(i - 2) : '';
  return LAZY_BASE.has(prev) && !REPEAT_PREV.has(prevPrev);
}

function handleQuantifierToken(pattern: string, i: number, stack: GroupFrame[]): void {
  if (!isValidLazyModifier(pattern, i) && REPEAT_PREV.has(pattern.charAt(i - 1))) {
    throw validationError('Adjacent regex quantifiers are forbidden (ReDoS guard).');
  }
  const top = stack[stack.length - 1];
  if (top) top.hasQuantifier = true;
}

function handleGroupOpen(pattern: string, i: number, stack: GroupFrame[]): void {
  if (isLookaroundAt(pattern, i)) {
    throw validationError('Regex lookarounds are forbidden (ReDoS guard).');
  }
  stack.push({ hasQuantifier: false, hasAlternation: false });
}

function markAlternation(stack: GroupFrame[]): void {
  const top = stack[stack.length - 1];
  if (top) top.hasAlternation = true;
}

function checkTokenSafety(pattern: string, i: number, stack: GroupFrame[]): void {
  const ch = pattern.charAt(i);
  if (ch === '(') handleGroupOpen(pattern, i, stack);
  else if (ch === ')') handleGroupClose(pattern, i, stack);
  else if (ch === '|') markAlternation(stack);
  else if (QUANTIFIERS.has(ch)) handleQuantifierToken(pattern, i, stack);
}

function processEscape(pattern: string, i: number, inClass: boolean): number {
  if (!inClass && isBackrefAt(pattern, i)) {
    throw validationError('Regex backreferences are forbidden (ReDoS guard).');
  }
  return i + 1;
}

function scanGroupSafety(pattern: string): void {
  const stack: GroupFrame[] = [];
  let inClass = false;
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern.charAt(i);
    if (ch === '\\') {
      i = processEscape(pattern, i, inClass) + 1;
      continue;
    }
    inClass = updateCharClass(ch, inClass);
    if (!inClass) checkTokenSafety(pattern, i, stack);
    i += 1;
  }
}

export function validateSafeRegex(pattern: string): RegExp {
  if (pattern.length === 0 || pattern.length > MAX_REGEX_LEN) {
    throw validationError(`Regex length must be between 1 and ${String(MAX_REGEX_LEN)}.`);
  }
  scanGroupSafety(pattern);
  try {
    // eslint-disable-next-line security/detect-non-literal-regexp -- validated by bounded ReDoS scanner above
    return new RegExp(pattern);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw validationError(`Invalid regular expression: ${msg}`);
  }
}

function parseUrlSafe(rawUrl: string): URL {
  try {
    return new URL(rawUrl.trim());
  } catch {
    throw validationError('Invalid webhook URL syntax.');
  }
}

export function validateWebhookUrl(rawUrl: string): URL {
  const parsed = parseUrlSafe(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw validationError('Webhook URL must use https://.');
  }
  if (!parsed.hostname || Boolean(parsed.username) || Boolean(parsed.password)) {
    throw validationError(
      'Webhook URL must specify a host and omit embedded userinfo credentials.'
    );
  }
  return parsed;
}

const UNSAFE_CODE_RANGES: readonly (readonly [number, number])[] = [
  [0x00, 0x08],
  [0x0b, 0x0c],
  [0x0e, 0x1f],
  [0x7f, 0x9f],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2066, 0x2069],
  [0xfeff, 0xfeff],
];

function isUnsafeControlCode(code: number): boolean {
  return UNSAFE_CODE_RANGES.some(([lo, hi]) => code >= lo && code <= hi);
}

const HOST_LABEL_CHARS_RE = /^[a-z0-9-]{1,63}$/;
const MAX_EXTRA_HOSTS = 16;

function isValidHostLabel(label: string): boolean {
  return HOST_LABEL_CHARS_RE.test(label) && !label.startsWith('-') && !label.endsWith('-');
}

function isBlockedHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return true;
  if (net.isIP(host) !== 0) return true;
  return host === 'localhost' || host.endsWith('.localhost');
}

export function validateRegistryHost(value: string): string {
  const host = value.trim().toLowerCase();
  const labels = host.split('.');
  if (isBlockedHostname(host) || labels.length < 2 || !labels.every(isValidHostLabel)) {
    throw validationError(
      `Invalid OCI registry host "${value.trim()}". Expected lowercase public DNS hostname without scheme or port.`
    );
  }
  return host;
}

export function parseExtraHostList(raw: string | undefined, envName: string): readonly string[] {
  const trimmed = raw?.trim() ?? '';
  if (!trimmed) return [];
  const items = trimmed
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  const unique = [...new Set(items.map((item) => validateRegistryHost(item)))];
  if (unique.length > MAX_EXTRA_HOSTS) {
    throw validationError(`${envName} allows at most ${String(MAX_EXTRA_HOSTS)} hosts.`);
  }
  return unique;
}

export function sanitizePromptText(input: string, maxLen = 512): string {
  const safeChars = [...input.normalize('NFKC')].filter(
    (ch) => !isUnsafeControlCode(ch.codePointAt(0) ?? 0)
  );
  return safeChars.slice(0, maxLen).join('').replace(/\s+/g, ' ').trim();
}

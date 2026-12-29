// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { securityError } from './errors.js';

const DEFAULT_MAX_BYTES = 1_048_576;

const FORBIDDEN_CLEARTEXT_KEYS = new Set<string>([
  'token',
  'pat',
  'oat',
  'password',
  'secret',
  'access_token',
  'refresh_token',
  'private_key',
  'passphrase',
  'authorization',
  'webhook_secret',
  'jwt',
  'api_key',
  'client_secret',
]);

const CLEARTEXT_VALUE_PATTERNS: readonly RegExp[] = [
  /\bdckr_pat_[A-Za-z0-9_-]+/,
  /\bdckr_oat_[A-Za-z0-9_-]+/,
  /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_-])/,
];

export interface SafeFileOptions {
  readonly requireMode0600?: boolean;
  readonly maxBytes?: number;
}

function assertNotSymlinkAndCanonical(resolved: string): fs.Stats {
  let lstat: fs.Stats;
  try {
    lstat = fs.lstatSync(resolved);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw securityError('FILE_PERMISSION_ERROR', `Cannot inspect file "${resolved}": ${msg}`);
  }
  if (lstat.isSymbolicLink()) {
    throw securityError('FILE_PERMISSION_ERROR', `Symlink path rejected: "${resolved}".`);
  }
  if (!lstat.isFile()) {
    throw securityError('FILE_PERMISSION_ERROR', `Path is not a regular file: "${resolved}".`);
  }
  return lstat;
}

function assertCanonicalParent(resolved: string): void {
  const dir = path.dirname(resolved);
  const realDir = fs.realpathSync(dir);
  const realFile = fs.realpathSync(resolved);
  if (realDir !== dir || realFile !== resolved) {
    throw securityError(
      'FILE_PERMISSION_ERROR',
      `Path traverses a symbolic link outside its canonical location: "${resolved}".`
    );
  }
}

function assertPermissions0600(stat: fs.Stats, resolved: string, require0600: boolean): void {
  if (!require0600 || (stat.mode & 0o077) === 0) return;
  const octal = (stat.mode & 0o777).toString(8).padStart(4, '0');
  throw securityError(
    'FILE_PERMISSION_ERROR',
    `File "${resolved}" has insecure mode ${octal}; chmod 0600 required.`
  );
}

function assertModeAndSize(stat: fs.Stats, resolved: string, options: SafeFileOptions): void {
  assertPermissions0600(stat, resolved, options.requireMode0600 ?? true);
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  if (stat.size > maxBytes) {
    throw securityError(
      'FILE_PERMISSION_ERROR',
      `File "${resolved}" exceeds maximum size of ${String(maxBytes)} bytes.`
    );
  }
}

export function assertSafeRegularFile(filePath: string, options: SafeFileOptions = {}): string {
  const resolved = path.resolve(filePath);
  const stat = assertNotSymlinkAndCanonical(resolved);
  assertCanonicalParent(resolved);
  assertModeAndSize(stat, resolved, options);
  return resolved;
}

export function readSecureFileUtf8(filePath: string, options: SafeFileOptions = {}): string {
  const resolved = assertSafeRegularFile(filePath, options);
  const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(resolved, flags);
  try {
    assertModeAndSize(fs.fstatSync(fd), resolved, options);
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function lstatOrUndefined(targetPath: string): fs.Stats | undefined {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw err;
  }
}

function findDeepestExistingEntry(dir: string): {
  readonly target: string;
  readonly stat: fs.Stats;
} {
  let cursor = dir;
  for (;;) {
    const stat = lstatOrUndefined(cursor);
    if (stat) return { target: cursor, stat };
    cursor = path.dirname(cursor);
  }
}

function assertAncestorsNotSymlink(dir: string): void {
  const existing = findDeepestExistingEntry(dir);
  if (existing.stat.isSymbolicLink() || fs.realpathSync(existing.target) !== existing.target) {
    throw securityError('FILE_PERMISSION_ERROR', `Target directory contains a symlink: "${dir}".`);
  }
}

function assertWritableTargetSafe(resolved: string): void {
  const dir = path.dirname(resolved);
  assertAncestorsNotSymlink(dir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatOrUndefined(resolved);
  if (stat && (stat.isSymbolicLink() || !stat.isFile())) {
    throw securityError(
      'FILE_PERMISSION_ERROR',
      `Target path is a symlink or non-file: "${resolved}".`
    );
  }
}

function writeTmpAndSync(tmpPath: string, content: string): void {
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(tmpPath, flags, 0o600);
  try {
    fs.writeFileSync(fd, content, { encoding: 'utf8' });
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function writeAtomicFile0600(filePath: string, content: string): string {
  const resolved = path.resolve(filePath);
  assertWritableTargetSafe(resolved);
  const nonce = crypto.randomBytes(8).toString('hex');
  const tmpPath = path.join(path.dirname(resolved), `.${path.basename(resolved)}.${nonce}.tmp`);
  try {
    writeTmpAndSync(tmpPath, content);
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    fs.rmSync(tmpPath, { force: true });
    throw err;
  }
  return resolved;
}

export function appendSecureFile0600(filePath: string, line: string): string {
  const resolved = path.resolve(filePath);
  assertWritableTargetSafe(resolved);
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(resolved, flags, 0o600);
  try {
    const fstat = fs.fstatSync(fd);
    assertModeAndSize(fstat, resolved, { requireMode0600: true, maxBytes: 50_000_000 });
    fs.writeFileSync(fd, line, { encoding: 'utf8' });
  } finally {
    fs.closeSync(fd);
  }
  return resolved;
}

function assertStringCleartextFree(val: string, pathLabel: string): void {
  if (CLEARTEXT_VALUE_PATTERNS.some((pattern) => pattern.test(val))) {
    throw securityError(
      'SECRET_IN_CLEARTEXT',
      `Cleartext credential value is forbidden at ${pathLabel}; use *_env references only.`
    );
  }
}

function assertObjectCleartextFree(obj: Record<string, unknown>, pathLabel: string): void {
  for (const [key, val] of Object.entries(obj)) {
    if (FORBIDDEN_CLEARTEXT_KEYS.has(key.toLowerCase())) {
      throw securityError(
        'SECRET_IN_CLEARTEXT',
        `Cleartext secret field "${key}" is forbidden at ${pathLabel}; use *_env references only.`
      );
    }
    assertNoCleartextSecrets(val, `${pathLabel}.${key}`);
  }
}

export function assertNoCleartextSecrets(node: unknown, pathLabel: string): void {
  if (typeof node === 'string') {
    assertStringCleartextFree(node, pathLabel);
    return;
  }
  if (Array.isArray(node)) {
    node.forEach((item, idx) => assertNoCleartextSecrets(item, `${pathLabel}[${String(idx)}]`));
    return;
  }
  if (typeof node === 'object' && node !== null) {
    assertObjectCleartextFree(node as Record<string, unknown>, pathLabel);
  }
}

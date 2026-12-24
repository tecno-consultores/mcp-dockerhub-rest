// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { securityError } from './errors.js';

const DEFAULT_MAX_BYTES = 1_048_576;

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

function assertWritableTargetSafe(resolved: string): void {
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const realDir = fs.realpathSync(dir);
  if (realDir !== dir) {
    throw securityError('FILE_PERMISSION_ERROR', `Target directory contains a symlink: "${dir}".`);
  }
  if (fs.existsSync(resolved)) {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw securityError(
        'FILE_PERMISSION_ERROR',
        `Target path is a symlink or non-file: "${resolved}".`
      );
    }
  }
}

export function writeAtomicFile0600(filePath: string, content: string): string {
  const resolved = path.resolve(filePath);
  assertWritableTargetSafe(resolved);
  const nonce = crypto.randomBytes(8).toString('hex');
  const tmpPath = path.join(path.dirname(resolved), `.${path.basename(resolved)}.${nonce}.tmp`);
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(tmpPath, flags, 0o600);
  try {
    fs.writeFileSync(fd, content, { encoding: 'utf8' });
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, resolved);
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

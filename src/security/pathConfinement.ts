// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { securityError, validationError } from './errors.js';

export interface PathConfinementOptions {
  readonly dataDir?: string;
  readonly isHttp?: boolean;
  readonly write: boolean;
  readonly principalHasMutate?: boolean;
}

function assertHttpFilePolicy(options: PathConfinementOptions): void {
  if (!options.isHttp) return;
  if (!options.dataDir) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      'Local file I/O over Streamable HTTP requires DOCKERHUB_DATA_DIR to be configured.'
    );
  }
  if (options.write && options.principalHasMutate === false) {
    throw securityError(
      'GUARDRAIL_BLOCKED',
      'HTTP principal lacks required dockerhub:mutate scope for local file writes.'
    );
  }
}

function isWithinBase(candidate: string, baseDir: string): boolean {
  return candidate === baseDir || candidate.startsWith(`${baseDir}${path.sep}`);
}

function resolveRealDataDir(dataDir: string, createIfMissing: boolean): string {
  const absBase = path.resolve(dataDir);
  if (createIfMissing) {
    fs.mkdirSync(absBase, { recursive: true, mode: 0o700 });
  }
  if (!fs.existsSync(absBase)) {
    throw securityError(
      'FILE_PERMISSION_ERROR',
      `DOCKERHUB_DATA_DIR does not exist: "${absBase}".`
    );
  }
  return fs.realpathSync(absBase);
}

function lstatIfPresent(target: string): fs.Stats | undefined {
  try {
    return fs.lstatSync(target);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw err;
  }
}

function assertNoSymlinkSegments(candidate: string, realBase: string, trimmed: string): void {
  let cursor = candidate;
  while (cursor !== realBase) {
    const stat = lstatIfPresent(cursor);
    if (stat?.isSymbolicLink()) {
      throw securityError(
        'FILE_PERMISSION_ERROR',
        `Path "${trimmed}" resolves via symlink outside DOCKERHUB_DATA_DIR.`
      );
    }
    cursor = path.dirname(cursor);
  }
}

function resolveWithinDataDir(trimmed: string, dataDir: string, write: boolean): string {
  const realBase = resolveRealDataDir(dataDir, write);
  const candidate = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(realBase, trimmed);
  if (!isWithinBase(candidate, realBase)) {
    throw securityError(
      'FILE_PERMISSION_ERROR',
      `Path "${trimmed}" escapes configured DOCKERHUB_DATA_DIR boundary.`
    );
  }
  assertNoSymlinkSegments(candidate, realBase, trimmed);
  return candidate;
}

export function resolveConfinedPath(rawPath: string, options: PathConfinementOptions): string {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw validationError('File path must be a non-empty string.');
  }
  assertHttpFilePolicy(options);
  if (!options.dataDir) {
    return path.resolve(trimmed);
  }
  return resolveWithinDataDir(trimmed, options.dataDir, options.write);
}

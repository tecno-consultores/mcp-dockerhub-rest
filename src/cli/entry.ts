// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { getBoolFlag, getStringFlag, parseCliArgs } from './format.js';

export function isDirectCliInvocation(importMetaUrl: string, argv1?: string): boolean {
  if (!argv1) return false;
  try {
    return fs.realpathSync(fileURLToPath(importMetaUrl)) === fs.realpathSync(argv1);
  } catch {
    return false;
  }
}

export function shouldKeepProcessAlive(
  args: readonly string[],
  isTTY: boolean,
  exitCode: number
): boolean {
  if (exitCode !== 0) return false;
  const parsed = parseCliArgs(args);
  if (parsed.positionals[0] !== 'serve') return false;
  const transport = getStringFlag(parsed.flags, 'transport');
  if (transport === 'http') return true;
  if (getBoolFlag(parsed.flags, 'stdio')) return true;
  return !isTTY;
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { readSecureFileUtf8, writeAtomicFile0600 } from './fileGuard.js';

const MAX_JOURNAL_BYTES = 1_048_576;

interface JournalDiskFormat {
  readonly version: 1;
  readonly consumed: Record<string, number>;
}

export function resolveDefaultJournalPath(dataDir?: string): string {
  if (dataDir) {
    return path.join(path.resolve(dataDir), 'safe-plan-journal.json');
  }
  return path.join(os.homedir(), '.config', 'mcp-dockerhub-rest', 'safe-plan-journal.json');
}

function isActiveExpiry(exp: unknown, nowMs: number): exp is number {
  return typeof exp === 'number' && Number.isFinite(exp) && exp >= nowMs;
}

function parseJournalEntries(rawText: string, nowMs: number): Map<string, number> {
  const parsed = JSON.parse(rawText) as { readonly consumed?: unknown };
  const map = new Map<string, number>();
  if (typeof parsed.consumed !== 'object' || parsed.consumed === null) return map;
  for (const [planId, exp] of Object.entries(parsed.consumed as Record<string, unknown>)) {
    if (isActiveExpiry(exp, nowMs)) map.set(planId, exp);
  }
  return map;
}

function pruneMap(entries: Map<string, number>, nowMs: number): void {
  for (const [planId, exp] of entries.entries()) {
    if (exp < nowMs) entries.delete(planId);
  }
}

export class SafePlanJournal {
  private readonly filePath?: string;
  private readonly nowMs: () => number;
  private readonly memory = new Map<string, number>();

  constructor(filePath?: string, nowMs: () => number = Date.now) {
    if (filePath) this.filePath = filePath;
    this.nowMs = nowMs;
  }

  isConsumed(planId: string): boolean {
    const now = this.nowMs();
    pruneMap(this.memory, now);
    if (this.memory.has(planId)) return true;
    const disk = this.loadDiskMap(now);
    return disk.has(planId);
  }

  markConsumed(planId: string, expiresAtMs: number): void {
    const now = this.nowMs();
    pruneMap(this.memory, now);
    const merged = this.loadDiskMap(now);
    for (const [id, exp] of this.memory.entries()) {
      merged.set(id, exp);
    }
    merged.set(planId, expiresAtMs);
    this.memory.set(planId, expiresAtMs);
    this.persistDiskMap(merged);
  }

  private loadDiskMap(now: number): Map<string, number> {
    if (!this.filePath) return new Map<string, number>();
    try {
      fs.lstatSync(this.filePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return new Map<string, number>();
      throw err;
    }
    const raw = readSecureFileUtf8(this.filePath, {
      requireMode0600: true,
      maxBytes: MAX_JOURNAL_BYTES,
    });
    return parseJournalEntries(raw, now);
  }

  private persistDiskMap(entries: ReadonlyMap<string, number>): void {
    if (!this.filePath) return;
    const payload: JournalDiskFormat = {
      version: 1,
      consumed: Object.fromEntries(entries.entries()),
    };
    writeAtomicFile0600(this.filePath, `${JSON.stringify(payload, null, 2)}\n`);
  }
}

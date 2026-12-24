// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { definedFields } from '../utils/compact.js';
import { appendSecureFile0600 } from './fileGuard.js';
import { redactValue } from './redactor.js';

export interface AuditEntry {
  readonly timestamp: string;
  readonly event: string;
  readonly account?: string;
  readonly actor?: string;
  readonly action?: string;
  readonly outcome: 'ALLOW' | 'DENY' | 'ERROR' | 'EXECUTED' | 'PARTIAL';
  readonly details?: Record<string, unknown>;
}

export class AuditLogger {
  private readonly filePath?: string;

  constructor(filePath?: string) {
    if (filePath) {
      this.filePath = filePath;
    }
  }

  record(entry: Omit<AuditEntry, 'timestamp'> & { readonly timestamp?: string }): AuditEntry {
    const fullEntry: AuditEntry = {
      timestamp: entry.timestamp ?? new Date().toISOString(),
      event: entry.event,
      outcome: entry.outcome,
      ...definedFields({
        account: entry.account,
        actor: entry.actor,
        action: entry.action,
        details: entry.details,
      }),
    };
    const safe = redactValue(fullEntry);
    if (this.filePath) {
      appendSecureFile0600(this.filePath, `${JSON.stringify(safe)}\n`);
    }
    return safe;
  }
}

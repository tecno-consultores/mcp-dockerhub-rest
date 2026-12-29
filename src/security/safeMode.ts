// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { compareCodeUnits, definedFields } from '../utils/compact.js';
import { configError, securityError } from './errors.js';
import { SafePlanJournal } from './safePlanJournal.js';

const MAX_TTL_SECONDS = 300;
const MIN_SECRET_BYTES = 32;

const VALID_ACTIONS = new Set<string>([
  'delete_tag',
  'prune_tags',
  'delete_repository',
  'delete_webhook',
  'revoke_access_token',
  'make_repository_public',
]);

export type SafePlanAction =
  | 'delete_tag'
  | 'prune_tags'
  | 'delete_repository'
  | 'delete_webhook'
  | 'revoke_access_token'
  | 'make_repository_public';

export interface SafePlanTarget {
  readonly id: string;
  readonly digest?: string;
  readonly size_bytes?: number;
  readonly metadata?: Readonly<Record<string, string | number | boolean>>;
}

export interface SkippedProtectedItem {
  readonly target: string;
  readonly reason: string;
}

export interface SafePlanPayload {
  readonly plan_id: string;
  readonly version: 1;
  readonly account: string;
  readonly action: SafePlanAction;
  readonly repository?: string;
  readonly targets: readonly SafePlanTarget[];
  readonly skipped_protected: readonly SkippedProtectedItem[];
  readonly warnings: readonly string[];
  readonly estimated_reclaim_bytes: number;
  readonly issued_at: string;
  readonly expires_at: string;
}

export interface SignedSafePlan extends SafePlanPayload {
  readonly signature: string;
}

export interface SafePlanInspection {
  readonly plan: SignedSafePlan;
  readonly consumed: boolean;
  readonly expired: boolean;
  readonly remaining_seconds: number;
}

export interface CreateSafePlanInput {
  readonly account: string;
  readonly action: SafePlanAction;
  readonly repository?: string;
  readonly targets: readonly SafePlanTarget[];
  readonly skipped_protected?: readonly SkippedProtectedItem[];
  readonly warnings?: readonly string[];
  readonly estimated_reclaim_bytes?: number;
  readonly ttlSeconds?: number;
}

export interface SafeModePlannerOptions {
  readonly signingSecret?: string;
  readonly journalFile?: string;
  readonly nowMs?: () => number;
}

interface StoredPlanRecord {
  readonly plan: SignedSafePlan;
  readonly expiresAtMs: number;
  consumed: boolean;
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => canonicalizeValue(item));
  if (typeof value !== 'object' || value === null) return value;
  const record = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort(compareCodeUnits)) {
    sorted[key] = canonicalizeValue(record[key]);
  }
  return sorted;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

function resolveSigningKey(secret?: string): { readonly key: Buffer; readonly explicit: boolean } {
  if (!secret) return { key: crypto.randomBytes(MIN_SECRET_BYTES), explicit: false };
  const buf = Buffer.from(secret, 'utf8');
  if (buf.byteLength < MIN_SECRET_BYTES) {
    throw configError(
      `DOCKERHUB_PLAN_SIGNING_SECRET must be at least ${String(MIN_SECRET_BYTES)} bytes.`
    );
  }
  return { key: buf, explicit: true };
}

function clampTtlSeconds(ttlSeconds?: number): number {
  const raw = ttlSeconds ?? MAX_TTL_SECONDS;
  if (raw < 1 || raw > MAX_TTL_SECONDS) {
    throw configError(
      `Safe Mode plan TTL must be between 1 and ${String(MAX_TTL_SECONDS)} seconds.`
    );
  }
  return raw;
}

function timingSafeEqualsHex(expected: string, provided: string): boolean {
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  return a.byteLength === b.byteLength && crypto.timingSafeEqual(a, b);
}

function stripSignature(plan: SignedSafePlan): SafePlanPayload {
  return Object.fromEntries(
    Object.entries(plan).filter(([k]) => k !== 'signature')
  ) as unknown as SafePlanPayload;
}

const REQUIRED_PLAN_STRING_FIELDS = [
  'plan_id',
  'account',
  'action',
  'issued_at',
  'expires_at',
  'signature',
] as const;

function isPlainPlanObject(candidate: unknown): candidate is Record<string, unknown> {
  return typeof candidate === 'object' && candidate !== null && !Array.isArray(candidate);
}

function hasValidPlanFields(p: Record<string, unknown>): boolean {
  if (p['version'] !== 1 || !Array.isArray(p['targets'])) return false;
  return REQUIRED_PLAN_STRING_FIELDS.every((key) => typeof p[key] === 'string');
}

function isValidPlanShape(candidate: unknown): candidate is SignedSafePlan {
  if (!isPlainPlanObject(candidate) || !hasValidPlanFields(candidate)) return false;
  return VALID_ACTIONS.has(candidate['action'] as SafePlanAction);
}

function parsePlanTimestamps(plan: SignedSafePlan): {
  readonly issuedMs: number;
  readonly expiresMs: number;
} {
  const issuedMs = Date.parse(plan.issued_at);
  const expiresMs = Date.parse(plan.expires_at);
  if (Number.isNaN(issuedMs) || Number.isNaN(expiresMs)) {
    throw securityError('SAFE_PLAN_INVALID', `Plan "${plan.plan_id}" has invalid timestamps.`);
  }
  if (expiresMs <= issuedMs || expiresMs - issuedMs > MAX_TTL_SECONDS * 1000) {
    throw securityError(
      'SAFE_PLAN_INVALID',
      `Plan "${plan.plan_id}" TTL exceeds ${String(MAX_TTL_SECONDS)}s limit.`
    );
  }
  return { issuedMs, expiresMs };
}

export class HybridSafeModePlanner {
  private readonly signingKey: Buffer;
  private readonly hasExplicitSecret: boolean;
  private readonly nowMs: () => number;
  private readonly plans = new Map<string, StoredPlanRecord>();
  private readonly journal: SafePlanJournal;

  constructor(options: SafeModePlannerOptions = {}) {
    const resolved = resolveSigningKey(options.signingSecret);
    this.signingKey = resolved.key;
    this.hasExplicitSecret = resolved.explicit;
    this.nowMs = options.nowMs ?? Date.now;
    this.journal = new SafePlanJournal(options.journalFile, this.nowMs);
  }

  signPayload(payload: SafePlanPayload): string {
    const digest = crypto
      .createHmac('sha256', this.signingKey)
      .update(canonicalJson(payload))
      .digest('hex');
    return `hmac-sha256:${digest}`;
  }

  createPlan(input: CreateSafePlanInput): SignedSafePlan {
    this.evictExpiredMemoryPlans();
    const ttlSeconds = clampTtlSeconds(input.ttlSeconds);
    const issuedMs = this.nowMs();
    const expiresAtMs = issuedMs + ttlSeconds * 1000;
    const payload: SafePlanPayload = {
      plan_id: `plan_${crypto.randomBytes(12).toString('hex')}`,
      version: 1,
      account: input.account,
      action: input.action,
      targets: input.targets,
      skipped_protected: input.skipped_protected ?? [],
      warnings: input.warnings ?? [],
      estimated_reclaim_bytes: input.estimated_reclaim_bytes ?? 0,
      issued_at: new Date(issuedMs).toISOString(),
      expires_at: new Date(expiresAtMs).toISOString(),
      ...definedFields({ repository: input.repository }),
    };
    const signed: SignedSafePlan = { ...payload, signature: this.signPayload(payload) };
    this.plans.set(signed.plan_id, { plan: signed, expiresAtMs, consumed: false });
    return signed;
  }

  inspectPlan(planId: string): SafePlanInspection {
    const record = this.plans.get(planId);
    if (!record) {
      throw securityError('SAFE_PLAN_INVALID', `Unknown Safe Mode plan "${planId}".`);
    }
    const remainingMs = Math.max(record.expiresAtMs - this.nowMs(), 0);
    return {
      plan: record.plan,
      consumed: record.consumed || this.journal.isConsumed(planId),
      expired: this.nowMs() > record.expiresAtMs,
      remaining_seconds: Math.ceil(remainingMs / 1000),
    };
  }

  verifyAndConsume(planId: string, signature: string, expectedAccount: string): SignedSafePlan {
    const record = this.plans.get(planId);
    if (!record) {
      throw securityError('SAFE_PLAN_INVALID', `Unknown Safe Mode plan "${planId}".`);
    }
    this.assertRecordExecutable(record, signature, expectedAccount);
    this.markPlanConsumed(planId, record.expiresAtMs);
    return record.plan;
  }

  verifyPortableWithoutConsuming(
    rawPlan: unknown,
    expectedAccount: string
  ): { readonly plan: SignedSafePlan; readonly expiresAtMs: number } {
    if (!isValidPlanShape(rawPlan)) {
      throw securityError('SAFE_PLAN_INVALID', 'Malformed Safe Mode plan payload.');
    }
    const inMemory = this.plans.get(rawPlan.plan_id);
    if (inMemory) {
      this.assertInMemoryPlanMatches(inMemory, rawPlan, expectedAccount);
      return { plan: inMemory.plan, expiresAtMs: inMemory.expiresAtMs };
    }
    if (!this.hasExplicitSecret) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        'Cross-process Safe Mode execution requires DOCKERHUB_PLAN_SIGNING_SECRET (>=32 bytes).'
      );
    }
    return this.verifyExternalWithoutConsuming(rawPlan, expectedAccount);
  }

  markPlanConsumed(planId: string, expiresAtMs: number): void {
    const inMemory = this.plans.get(planId);
    if (inMemory) inMemory.consumed = true;
    this.journal.markConsumed(planId, expiresAtMs);
  }

  verifyAndConsumePortable(rawPlan: unknown, expectedAccount: string): SignedSafePlan {
    const verified = this.verifyPortableWithoutConsuming(rawPlan, expectedAccount);
    this.markPlanConsumed(verified.plan.plan_id, verified.expiresAtMs);
    return verified.plan;
  }

  private verifyExternalWithoutConsuming(
    plan: SignedSafePlan,
    expectedAccount: string
  ): { readonly plan: SignedSafePlan; readonly expiresAtMs: number } {
    const { expiresMs } = parsePlanTimestamps(plan);
    if (this.journal.isConsumed(plan.plan_id)) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Safe Mode plan "${plan.plan_id}" already executed (anti-replay).`
      );
    }
    this.assertPlanValid(plan, plan.signature, expectedAccount, expiresMs);
    return { plan, expiresAtMs: expiresMs };
  }

  private assertPlanValid(
    plan: SignedSafePlan,
    signature: string,
    expectedAccount: string,
    expiresAtMs: number
  ): void {
    if (this.nowMs() > expiresAtMs) {
      throw securityError('SAFE_PLAN_INVALID', `Safe Mode plan "${plan.plan_id}" has expired.`);
    }
    if (plan.account !== expectedAccount) {
      throw securityError('SAFE_PLAN_INVALID', `Plan account mismatch for "${plan.plan_id}".`);
    }
    const expectedSig = this.signPayload(stripSignature(plan));
    if (!timingSafeEqualsHex(expectedSig, signature)) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Invalid HMAC signature for plan "${plan.plan_id}".`
      );
    }
  }

  private assertInMemoryPlanMatches(
    record: StoredPlanRecord,
    rawPlan: SignedSafePlan,
    expectedAccount: string
  ): void {
    this.assertRecordExecutable(record, rawPlan.signature, expectedAccount);
    if (canonicalJson(stripSignature(rawPlan)) !== canonicalJson(stripSignature(record.plan))) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Safe Mode plan "${rawPlan.plan_id}" payload does not match signed record.`
      );
    }
  }

  private assertRecordExecutable(
    record: StoredPlanRecord,
    signature: string,
    expectedAccount: string
  ): void {
    if (record.consumed || this.journal.isConsumed(record.plan.plan_id)) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Safe Mode plan "${record.plan.plan_id}" already executed (anti-replay).`
      );
    }
    this.assertPlanValid(record.plan, signature, expectedAccount, record.expiresAtMs);
  }

  private evictExpiredMemoryPlans(): void {
    const now = this.nowMs();
    for (const [id, rec] of this.plans.entries()) {
      if (now > rec.expiresAtMs) this.plans.delete(id);
    }
  }
}

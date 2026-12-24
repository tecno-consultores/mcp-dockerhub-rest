// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { configError, securityError } from './errors.js';
import { definedFields } from '../utils/compact.js';

const MAX_TTL_SECONDS = 300;
const MIN_SECRET_BYTES = 32;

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
  for (const key of Object.keys(record).sort((a, b) => a.localeCompare(b))) {
    sorted[key] = canonicalizeValue(record[key]);
  }
  return sorted;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

function resolveSigningKey(secret?: string): Buffer {
  if (!secret) return crypto.randomBytes(MIN_SECRET_BYTES);
  const buf = Buffer.from(secret, 'utf8');
  if (buf.byteLength < MIN_SECRET_BYTES) {
    throw configError(
      `DOCKERHUB_PLAN_SIGNING_SECRET must be at least ${String(MIN_SECRET_BYTES)} bytes.`
    );
  }
  return buf;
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

export class HybridSafeModePlanner {
  private readonly signingKey: Buffer;
  private readonly nowMs: () => number;
  private readonly plans = new Map<string, StoredPlanRecord>();

  constructor(options: SafeModePlannerOptions = {}) {
    this.signingKey = resolveSigningKey(options.signingSecret);
    this.nowMs = options.nowMs ?? Date.now;
  }

  signPayload(payload: SafePlanPayload): string {
    const digest = crypto
      .createHmac('sha256', this.signingKey)
      .update(canonicalJson(payload))
      .digest('hex');
    return `hmac-sha256:${digest}`;
  }

  createPlan(input: CreateSafePlanInput): SignedSafePlan {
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
      consumed: record.consumed,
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
    record.consumed = true;
    return record.plan;
  }

  private assertRecordExecutable(
    record: StoredPlanRecord,
    signature: string,
    expectedAccount: string
  ): void {
    if (record.consumed) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Safe Mode plan "${record.plan.plan_id}" already executed (anti-replay).`
      );
    }
    if (this.nowMs() > record.expiresAtMs) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Safe Mode plan "${record.plan.plan_id}" has expired.`
      );
    }
    if (record.plan.account !== expectedAccount) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Plan account mismatch for "${record.plan.plan_id}".`
      );
    }
    const payload = Object.fromEntries(
      Object.entries(record.plan).filter(([k]) => k !== 'signature')
    ) as unknown as SafePlanPayload;
    const expectedSig = this.signPayload(payload);
    if (!timingSafeEqualsHex(expectedSig, signature)) {
      throw securityError(
        'SAFE_PLAN_INVALID',
        `Invalid HMAC signature for plan "${record.plan.plan_id}".`
      );
    }
  }
}

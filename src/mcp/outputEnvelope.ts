// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { DockerHubError } from '../security/errors.js';
import { redactErrorMessage, redactString, redactValue } from '../security/redactor.js';
import { definedFields } from '../utils/compact.js';

export const MAX_ENVELOPE_BYTES = 16_384;

export const ToolOutputEnvelopeSchema = z.object({
  ok: z.boolean(),
  account: z.string(),
  data: z.unknown().optional(),
  error: z
    .object({
      code: z.string(),
      message: z.string(),
      retryable: z.boolean(),
      hint: z.string().optional(),
    })
    .optional(),
  rate_limit: z.record(z.string(), z.unknown()).optional(),
  meta: z.object({
    duration_ms: z.number(),
    truncated: z.boolean(),
  }),
});

export type ToolOutputEnvelope = z.infer<typeof ToolOutputEnvelopeSchema>;

export interface DualToolResult {
  [key: string]: unknown;
  readonly content: [{ readonly type: 'text'; readonly text: string }];
  readonly structuredContent: ToolOutputEnvelope;
  readonly isError?: boolean;
}

export interface SuccessEnvelopeInput {
  readonly account: string;
  readonly data: unknown;
  readonly durationMs: number;
  readonly rateLimit?: Record<string, unknown>;
  readonly ok?: boolean;
  readonly maxBytes?: number;
}

function makeTruncatedEnvelope(
  base: ToolOutputEnvelope,
  preview: string,
  originalBytes: number,
  includeRateLimit: boolean
): ToolOutputEnvelope {
  return {
    ok: base.ok,
    account: base.account,
    data: { truncated_preview: preview, original_bytes: originalBytes },
    ...definedFields({
      error: base.error,
      rate_limit: includeRateLimit ? base.rate_limit : undefined,
    }),
    meta: { duration_ms: base.meta.duration_ms, truncated: true },
  };
}

function safeSliceNoSurrogate(text: string, len: number): string {
  if (len <= 0) return '';
  const code = text.charCodeAt(len - 1);
  const adjusted = code >= 0xd800 && code <= 0xdbff ? len - 1 : len;
  return text.slice(0, adjusted);
}

function findMaxPreviewLen(
  base: ToolOutputEnvelope,
  fullText: string,
  maxBytes: number,
  includeRateLimit: boolean
): number {
  const originalBytes = Buffer.byteLength(fullText, 'utf8');
  let lo = 0;
  let hi = Math.min(fullText.length, maxBytes);
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const candidate = makeTruncatedEnvelope(
      base,
      safeSliceNoSurrogate(fullText, mid),
      originalBytes,
      includeRateLimit
    );
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

function buildCompactEnvelope(
  base: ToolOutputEnvelope,
  maxBytes: number
): { readonly envelope: ToolOutputEnvelope; readonly text: string } {
  const fullText = JSON.stringify(base);
  const originalBytes = Buffer.byteLength(fullText, 'utf8');
  if (originalBytes <= maxBytes) {
    return { envelope: base, text: fullText };
  }
  const emptyWithRl = makeTruncatedEnvelope(base, '', originalBytes, true);
  const keepRl = Buffer.byteLength(JSON.stringify(emptyWithRl), 'utf8') <= maxBytes;
  const bestLen = findMaxPreviewLen(base, fullText, maxBytes, keepRl);
  const truncatedEnvelope = makeTruncatedEnvelope(
    base,
    safeSliceNoSurrogate(fullText, bestLen),
    originalBytes,
    keepRl
  );
  return { envelope: truncatedEnvelope, text: JSON.stringify(truncatedEnvelope) };
}

function buildInitialEnvelope(input: SuccessEnvelopeInput): ToolOutputEnvelope {
  const safeData = redactValue(input.data === undefined ? null : input.data);
  const safeRate = input.rateLimit
    ? redactValue<Record<string, unknown>>(input.rateLimit)
    : undefined;
  return {
    ok: input.ok ?? true,
    account: input.account,
    data: safeData,
    ...definedFields({ rate_limit: safeRate }),
    meta: { duration_ms: Math.max(0, Math.round(input.durationMs)), truncated: false },
  };
}

export function buildSuccessToolResult(input: SuccessEnvelopeInput): DualToolResult {
  const envelope = buildInitialEnvelope(input);
  const compact = buildCompactEnvelope(envelope, input.maxBytes ?? MAX_ENVELOPE_BYTES);
  return {
    content: [{ type: 'text', text: compact.text }],
    structuredContent: compact.envelope,
    ...(compact.envelope.ok ? {} : { isError: true }),
  };
}

function truncateWithEllipsis(raw: string, maxChars: number): string {
  if (raw.length <= maxChars) return raw;
  return maxChars <= 3
    ? safeSliceNoSurrogate(raw, maxChars)
    : `${safeSliceNoSurrogate(raw, maxChars - 3)}...`;
}

function countErrorFieldChars(
  envelope: ToolOutputEnvelope,
  errObj: NonNullable<ToolOutputEnvelope['error']>
): number {
  const hintLen = errObj.hint ? errObj.hint.length : 0;
  return envelope.account.length + errObj.message.length + hintLen;
}

function buildCappedErrorCandidate(
  envelope: ToolOutputEnvelope,
  errObj: NonNullable<ToolOutputEnvelope['error']>,
  budgetChars: number
): ToolOutputEnvelope {
  const hintBudget = Math.floor(budgetChars / 3);
  const msgBudget = Math.max(0, budgetChars - hintBudget);
  const acctBudget = Math.min(64, Math.max(0, Math.floor(budgetChars / 4)));
  const cappedHint =
    errObj.hint && hintBudget > 0 ? truncateWithEllipsis(errObj.hint, hintBudget) : undefined;
  return {
    ...envelope,
    account: truncateWithEllipsis(envelope.account, acctBudget),
    error: {
      code: errObj.code,
      message: truncateWithEllipsis(errObj.message, msgBudget),
      retryable: errObj.retryable,
      ...definedFields({ hint: cappedHint }),
    },
    meta: { ...envelope.meta, truncated: true },
  };
}

function findMaxErrorCharBudget(
  envelope: ToolOutputEnvelope,
  errObj: NonNullable<ToolOutputEnvelope['error']>,
  maxBytes: number
): number {
  let lo = 0;
  let hi = Math.min(countErrorFieldChars(envelope, errObj), maxBytes);
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const candidate = buildCappedErrorCandidate(envelope, errObj, mid);
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

function capErrorEnvelope(
  envelope: ToolOutputEnvelope,
  maxBytes: number
): { readonly envelope: ToolOutputEnvelope; readonly text: string } {
  const full = JSON.stringify(envelope);
  if (Buffer.byteLength(full, 'utf8') <= maxBytes) return { envelope, text: full };
  const errObj = envelope.error!;
  const budget = findMaxErrorCharBudget(envelope, errObj, maxBytes);
  const bounded = buildCappedErrorCandidate(envelope, errObj, budget);
  return { envelope: bounded, text: JSON.stringify(bounded) };
}

function buildErrorDetail(err: unknown): NonNullable<ToolOutputEnvelope['error']> {
  if (!(err instanceof DockerHubError)) {
    return { code: 'INTERNAL_ERROR', message: redactErrorMessage(err), retryable: false };
  }
  const safeHint = err.hint ? redactString(err.hint) : undefined;
  return {
    code: err.code,
    message: redactErrorMessage(err),
    retryable: err.retryable,
    ...definedFields({ hint: safeHint }),
  };
}

export function buildErrorToolResult(
  err: unknown,
  account: string,
  durationMs: number,
  maxBytes = MAX_ENVELOPE_BYTES
): DualToolResult {
  const envelope: ToolOutputEnvelope = {
    ok: false,
    account: redactString(account),
    error: buildErrorDetail(err),
    meta: { duration_ms: Math.max(0, Math.round(durationMs)), truncated: false },
  };
  const compact = capErrorEnvelope(envelope, maxBytes);
  return {
    content: [{ type: 'text', text: compact.text }],
    structuredContent: compact.envelope,
    isError: true,
  };
}

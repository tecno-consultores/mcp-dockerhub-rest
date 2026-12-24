// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { DockerHubError } from '../security/errors.js';
import { redactErrorMessage, redactValue } from '../security/redactor.js';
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

function toJsonSafe(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value ?? null)) as unknown;
}

function buildCompactEnvelope(
  base: ToolOutputEnvelope,
  maxBytes: number
): { readonly envelope: ToolOutputEnvelope; readonly text: string } {
  const fullText = JSON.stringify(base);
  if (Buffer.byteLength(fullText, 'utf8') <= maxBytes) {
    return { envelope: base, text: fullText };
  }
  const preview = fullText.slice(0, Math.max(256, maxBytes - 512));
  const truncatedEnvelope: ToolOutputEnvelope = {
    ok: base.ok,
    account: base.account,
    data: { truncated_preview: preview, original_bytes: Buffer.byteLength(fullText, 'utf8') },
    ...definedFields({ error: base.error, rate_limit: base.rate_limit }),
    meta: { duration_ms: base.meta.duration_ms, truncated: true },
  };
  return { envelope: truncatedEnvelope, text: JSON.stringify(truncatedEnvelope) };
}

export function buildSuccessToolResult(input: SuccessEnvelopeInput): DualToolResult {
  const safeData = redactValue(toJsonSafe(input.data));
  const safeRate = input.rateLimit
    ? (redactValue(toJsonSafe(input.rateLimit)) as Record<string, unknown>)
    : undefined;
  const envelope: ToolOutputEnvelope = {
    ok: input.ok ?? true,
    account: input.account,
    data: safeData,
    ...definedFields({ rate_limit: safeRate }),
    meta: { duration_ms: Math.max(0, Math.round(input.durationMs)), truncated: false },
  };
  const compact = buildCompactEnvelope(envelope, input.maxBytes ?? MAX_ENVELOPE_BYTES);
  return {
    content: [{ type: 'text', text: compact.text }],
    structuredContent: compact.envelope,
    ...(compact.envelope.ok ? {} : { isError: true }),
  };
}

export function buildErrorToolResult(
  err: unknown,
  account: string,
  durationMs: number
): DualToolResult {
  const isKnown = err instanceof DockerHubError;
  const envelope: ToolOutputEnvelope = {
    ok: false,
    account,
    error: {
      code: isKnown ? err.code : 'INTERNAL_ERROR',
      message: redactErrorMessage(err),
      retryable: isKnown ? err.retryable : false,
      ...definedFields({ hint: isKnown ? err.hint : undefined }),
    },
    meta: { duration_ms: Math.max(0, Math.round(durationMs)), truncated: false },
  };
  const text = JSON.stringify(envelope);
  return {
    content: [{ type: 'text', text }],
    structuredContent: envelope,
    isError: true,
  };
}

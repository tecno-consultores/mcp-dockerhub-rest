// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { profileAllows } from '../config/profiles.js';
import type { ServiceContext } from '../services/types.js';
import { definedFields } from '../utils/compact.js';
import {
  buildErrorToolResult,
  buildSuccessToolResult,
  ToolOutputEnvelopeSchema,
} from './outputEnvelope.js';
import { buildAllReadTools, type ToolDefinition } from './toolsRead.js';
import { buildAllWriteTools } from './toolsWrite.js';

function resolveAccountLabel(args: Record<string, unknown>, ctx: ServiceContext): string {
  const requested = typeof args['account'] === 'string' ? args['account'].trim() : '';
  return requested || ctx.runtime.defaultAccountId;
}

function readRateLimitForEnvelope(
  ctx: ServiceContext,
  accountId: string
): Record<string, unknown> | undefined {
  const bundle = ctx.getBundle(accountId);
  const snap = definedFields({
    hub: bundle.hub.rateLimiter.getSnapshot().hub,
    oci: bundle.oci.rateLimiter.getSnapshot().oci,
  });
  return Object.keys(snap).length > 0 ? snap : undefined;
}

function isPartialFailureData(data: unknown): boolean {
  return (
    typeof data === 'object' &&
    data !== null &&
    (data as { readonly partial_failure?: unknown }).partial_failure === true
  );
}

function registerSingleTool(server: McpServer, spec: ToolDefinition, ctx: ServiceContext): void {
  server.registerTool(
    spec.name,
    {
      title: spec.title,
      description: spec.description,
      inputSchema: spec.inputSchema,
      outputSchema: ToolOutputEnvelopeSchema.shape,
      annotations: { ...spec.annotations },
    },
    async (rawArgs: Record<string, unknown>) => {
      const started = ctx.nowMs();
      const account = resolveAccountLabel(rawArgs, ctx);
      try {
        const data = await spec.handler(rawArgs, ctx);
        const rateLimit = readRateLimitForEnvelope(ctx, account);
        return buildSuccessToolResult({
          account,
          data,
          durationMs: ctx.nowMs() - started,
          ok: !isPartialFailureData(data),
          ...definedFields({ rateLimit }),
        });
      } catch (err) {
        return buildErrorToolResult(err, account, ctx.nowMs() - started);
      }
    }
  );
}

export function registerDockerHubTools(server: McpServer, ctx: ServiceContext): readonly string[] {
  const allTools = [...buildAllReadTools(), ...buildAllWriteTools()];
  const registered: string[] = [];
  for (const spec of allTools) {
    if (!profileAllows(ctx.activeProfile, spec.minProfile)) continue;
    registerSingleTool(server, spec, ctx);
    registered.push(spec.name);
  }
  return registered;
}

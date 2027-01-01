// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { HubClient, type HubClientDeps } from '../client/hubClient.js';
import { OciClient, type OciClientDeps } from '../client/ociClient.js';
import type { RuntimeConfig } from '../config/inventory.js';
import type { ToolsetProfile } from '../config/profiles.js';
import { AuditLogger } from '../security/auditLog.js';
import { configError } from '../security/errors.js';
import { HybridSafeModePlanner } from '../security/safeMode.js';
import type { DnsResolver } from '../security/ssrfGuard.js';
import type { AccountBundle, ServiceContext } from '../services/types.js';
import { definedFields } from '../utils/compact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import { registerDockerHubPrompts } from './prompts.js';
import { registerDockerHubResources } from './resources.js';
import { registerDockerHubTools } from './toolRegistry.js';

export interface DockerHubMcpServerOptions {
  readonly runtime: RuntimeConfig;
  readonly profileOverride?: ToolsetProfile;
  readonly principalHasMutate?: boolean;
  readonly isHttpTransport?: boolean;
  readonly sharedBundles?: ReadonlyMap<string, AccountBundle>;
  readonly hubDeps?: HubClientDeps;
  readonly ociDeps?: OciClientDeps;
  readonly planner?: HybridSafeModePlanner;
  readonly auditLogger?: AuditLogger;
  readonly dnsResolver?: DnsResolver;
  readonly nowMs?: () => number;
}

export interface CreatedDockerHubMcpServer {
  readonly server: McpServer;
  readonly context: ServiceContext;
  readonly registeredToolNames: readonly string[];
  readonly registeredResourceUris: readonly string[];
  readonly registeredPromptNames: readonly string[];
}

export function buildAccountBundles(options: {
  readonly runtime: RuntimeConfig;
  readonly hubDeps?: HubClientDeps;
  readonly ociDeps?: OciClientDeps;
  readonly nowMs?: () => number;
}): Map<string, AccountBundle> {
  const map = new Map<string, AccountBundle>();
  const common = definedFields({
    offline: options.runtime.offline,
    timeoutMs: options.runtime.requestTimeoutMs,
    nowMs: options.nowMs,
  });
  for (const [id, account] of options.runtime.accounts.entries()) {
    const hub = new HubClient(account, { ...common, ...options.hubDeps });
    const oci = new OciClient(account, {
      ...common,
      extraRegistries: options.runtime.ociExtraRegistries,
      extraAuthRealms: options.runtime.ociExtraAuthRealms,
      extraBlobHosts: options.runtime.ociExtraBlobHosts,
      rateLimiter: hub.rateLimiter,
      circuitBreaker: hub.circuitBreaker,
      ...options.ociDeps,
    });
    map.set(id, { account, hub, oci });
  }
  return map;
}

function resolveContextCollaborators(options: DockerHubMcpServerOptions) {
  const nowMs = options.nowMs ?? Date.now;
  const planner =
    options.planner ??
    new HybridSafeModePlanner({
      nowMs,
      ...definedFields({
        signingSecret: options.runtime.planSigningSecret,
        journalFile: options.runtime.planJournalFile,
      }),
    });
  const auditLogger = options.auditLogger ?? new AuditLogger(options.runtime.auditLogFile);
  return { nowMs, planner, auditLogger };
}

export function createServiceContext(options: DockerHubMcpServerOptions): ServiceContext {
  const bundles = options.sharedBundles ?? buildAccountBundles(options);
  const { nowMs, planner, auditLogger } = resolveContextCollaborators(options);
  return {
    runtime: options.runtime,
    activeProfile: options.profileOverride ?? options.runtime.profile,
    planner,
    auditLogger,
    nowMs,
    ...definedFields({
      principalHasMutate: options.principalHasMutate,
      isHttpTransport: options.isHttpTransport,
      dnsResolver: options.dnsResolver,
    }),
    getBundle: (accountId?: string): AccountBundle => {
      const id = accountId?.trim() || options.runtime.defaultAccountId;
      const found = bundles.get(id);
      if (!found) throw configError(`Unknown Docker Hub account "${id}".`);
      return found;
    },
    listBundles: () => [...bundles.values()],
  };
}

export function createDockerHubMcpServer(
  options: DockerHubMcpServerOptions
): CreatedDockerHubMcpServer {
  const context = createServiceContext(options);
  const server = new McpServer({ name: PACKAGE_NAME, version: PACKAGE_VERSION });
  const registeredToolNames = registerDockerHubTools(server, context);
  const registeredResourceUris = registerDockerHubResources(server, context);
  const registeredPromptNames = registerDockerHubPrompts(server);
  return {
    server,
    context,
    registeredToolNames,
    registeredResourceUris,
    registeredPromptNames,
  };
}

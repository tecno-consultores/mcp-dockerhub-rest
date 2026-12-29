// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { HubClientDeps } from '../client/hubClient.js';
import type { OciClientDeps } from '../client/ociClient.js';
import type { RuntimeConfig } from '../config/inventory.js';
import { ALL_TOOL_PROFILES } from '../config/profiles.js';
import { buildAccountBundles, createDockerHubMcpServer } from '../mcp/server.js';
import { AuditLogger } from '../security/auditLog.js';
import { redactErrorMessage } from '../security/redactor.js';
import { HybridSafeModePlanner } from '../security/safeMode.js';
import type { AccountBundle } from '../services/types.js';
import { definedFields } from '../utils/compact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import { HttpAuthenticator, type AuthenticatedPrincipal, type HttpAuthConfig } from './auth.js';
import { HttpMetricsRegistry } from './metrics.js';
import {
  applySecurityHeaders,
  DualRateLimiter,
  isClientIpAllowed,
  isHostAllowed,
  isJsonContentType,
  MAX_HTTP_BODY_BYTES,
  readLimitedJsonBody,
} from './middleware.js';

const MUTATING_TOOL_NAMES = new Set(
  ALL_TOOL_PROFILES.filter((entry) => entry.mutating).map((entry) => entry.name)
);

export interface StreamableHttpServerOptions {
  readonly runtime: RuntimeConfig;
  readonly auth: HttpAuthConfig;
  readonly host?: string;
  readonly port?: number;
  readonly allowedHosts?: readonly string[];
  readonly allowedCidrs?: readonly string[];
  readonly readLimitPerMin?: number;
  readonly mutateLimitPerMin?: number;
  readonly hubDeps?: HubClientDeps;
  readonly ociDeps?: OciClientDeps;
  readonly nowMs?: () => number;
}

export interface StartedHttpServer {
  readonly url: string;
  readonly port: number;
  readonly close: () => Promise<void>;
}

interface JsonReply {
  readonly method: string;
  readonly route: string;
  readonly status: number;
  readonly payload: unknown;
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  applySecurityHeaders(res);
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null;
}

function extractToolCallParamsObject(body: unknown): Record<string, unknown> | undefined {
  if (!isRecord(body) || body['method'] !== 'tools/call') return undefined;
  return isRecord(body['params']) ? body['params'] : undefined;
}

function readToolCallParams(body: unknown): {
  readonly name: string;
  readonly args: Record<string, unknown>;
} {
  const params = extractToolCallParamsObject(body);
  if (!params) return { name: '', args: {} };
  return {
    name: typeof params['name'] === 'string' ? params['name'] : '',
    args: isRecord(params['arguments']) ? params['arguments'] : {},
  };
}

function isFileWritingReadTool(name: string, args: Record<string, unknown>): boolean {
  if (name === 'hub_export_compliance_sarif') return true;
  return name === 'hub_diff_namespace_state' && Boolean(args['save_snapshot_path']);
}

function isMutatingJsonRpcCall(body: unknown): boolean {
  const { name, args } = readToolCallParams(body);
  return MUTATING_TOOL_NAMES.has(name) || isFileWritingReadTool(name, args);
}

function principalCanMutate(principal: AuthenticatedPrincipal): boolean {
  return principal.scopes.has('dockerhub:mutate') || principal.scopes.has('dockerhub:admin');
}

function principalCanRead(principal: AuthenticatedPrincipal): boolean {
  return principal.scopes.has('dockerhub:read') || principalCanMutate(principal);
}

function buildSharedBundles(options: StreamableHttpServerOptions): Map<string, AccountBundle> {
  return buildAccountBundles({
    runtime: options.runtime,
    ...definedFields({
      hubDeps: options.hubDeps,
      ociDeps: options.ociDeps,
      nowMs: options.nowMs,
    }),
  });
}

export class HardenedStreamableHttpServer {
  private readonly options: StreamableHttpServerOptions;
  private readonly authenticator: HttpAuthenticator;
  private readonly rateLimiter: DualRateLimiter;
  private readonly metrics = new HttpMetricsRegistry();
  private readonly auditLogger: AuditLogger;
  private readonly planner: HybridSafeModePlanner;
  private readonly sharedBundles: Map<string, AccountBundle>;
  private readonly allowedHosts: readonly string[];
  private readonly allowedCidrs: readonly string[];
  private server?: http.Server;

  constructor(options: StreamableHttpServerOptions) {
    this.options = options;
    this.authenticator = new HttpAuthenticator(options.auth);
    this.rateLimiter = new DualRateLimiter(
      definedFields({
        readLimitPerMin: options.readLimitPerMin,
        mutateLimitPerMin: options.mutateLimitPerMin,
        nowMs: options.nowMs,
      })
    );
    this.auditLogger = new AuditLogger(options.runtime.auditLogFile);
    this.planner = new HybridSafeModePlanner(
      definedFields({
        signingSecret: options.runtime.planSigningSecret,
        journalFile: options.runtime.planJournalFile,
        nowMs: options.nowMs,
      })
    );
    this.sharedBundles = buildSharedBundles(options);
    this.allowedHosts = options.allowedHosts ?? ['localhost', '127.0.0.1'];
    this.allowedCidrs = options.allowedCidrs ?? ['127.0.0.1/32', '::1/128'];
  }

  async start(): Promise<StartedHttpServer> {
    const host = this.options.host ?? '127.0.0.1';
    const port = this.options.port ?? 3000;
    this.server = http.createServer((req, res) => {
      void this.handleRequestSafe(req, res);
    });
    await new Promise<void>((resolve) => {
      this.server!.listen(port, host, () => resolve());
    });
    const addr = this.server.address() as AddressInfo;
    return {
      url: `http://${host}:${String(addr.port)}`,
      port: addr.port,
      close: () => this.stop(),
    };
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    delete this.server;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }

  private async handleRequestSafe(
    req: http.IncomingMessage,
    res: http.ServerResponse
  ): Promise<void> {
    try {
      await this.handleRequest(req, res);
    } catch (err) {
      const msg = redactErrorMessage(err);
      this.recordSafeError(req, res, msg);
    }
  }

  private recordSafeError(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    message: string
  ): void {
    const { method, route } = this.getMethodAndRoute(req);
    if (!res.headersSent) {
      this.respond(res, {
        method,
        route,
        status: 500,
        payload: { error: 'Internal server error' },
      });
    }
    try {
      this.auditLogger.record({
        event: 'http.internal_error',
        outcome: 'ERROR',
        details: { message },
      });
    } catch {
      // Avoid cascading error loops if audit sink itself threw
    }
  }

  private respond(res: http.ServerResponse, reply: JsonReply): void {
    this.metrics.recordRequest(reply.method, reply.route, reply.status);
    sendJson(res, reply.status, reply.payload);
  }

  private getMethodAndRoute(req: http.IncomingMessage): {
    readonly method: string;
    readonly route: string;
  } {
    return { method: req.method ?? 'GET', route: (req.url ?? '/').split('?')[0]! };
  }

  private authenticateRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    meta: { readonly method: string; readonly route: string }
  ): AuthenticatedPrincipal | undefined {
    try {
      return this.authenticator.authenticate(req.headers.authorization);
    } catch {
      this.auditLogger.record({
        event: 'http.auth.deny',
        outcome: 'DENY',
        details: { route: meta.route },
      });
      this.respond(res, {
        method: meta.method,
        route: meta.route,
        status: 401,
        payload: { error: 'Unauthorized' },
      });
      return undefined;
    }
  }

  private enforceNetworkAllowlists(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    meta: { readonly method: string; readonly route: string }
  ): boolean {
    const hostOk = isHostAllowed(req.headers.host, this.allowedHosts);
    const ipOk = isClientIpAllowed(req.socket.remoteAddress, this.allowedCidrs);
    if (hostOk && ipOk) return true;
    this.auditLogger.record({
      event: 'http.allowlist.deny',
      outcome: 'DENY',
      details: { route: meta.route },
    });
    this.respond(res, {
      method: meta.method,
      route: meta.route,
      status: 403,
      payload: { error: 'Forbidden host or client CIDR' },
    });
    return false;
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const meta = this.getMethodAndRoute(req);
    if (!this.enforceNetworkAllowlists(req, res, meta)) return;
    const principal = this.authenticateRequest(req, res, meta);
    if (!principal) return;
    await this.routeAuthenticated(req, res, meta, principal);
  }

  private handleHealthz(res: http.ServerResponse): void {
    this.respond(res, {
      method: 'GET',
      route: '/healthz',
      status: 200,
      payload: {
        status: 'ok',
        name: PACKAGE_NAME,
        version: PACKAGE_VERSION,
        accounts: this.options.runtime.accounts.size,
      },
    });
  }

  private async routeAuthenticated(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    meta: { readonly method: string; readonly route: string },
    principal: AuthenticatedPrincipal
  ): Promise<void> {
    if (meta.method === 'POST' && meta.route === '/mcp') {
      await this.handleMcpPost(req, res, principal);
      return;
    }
    this.routeGetOrFallback(meta.method, meta.route, res, principal);
  }

  private routeGetOrFallback(
    method: string,
    route: string,
    res: http.ServerResponse,
    principal: AuthenticatedPrincipal
  ): void {
    const key = `${method} ${route}`;
    if (key === 'GET /healthz') {
      this.handleHealthz(res);
      return;
    }
    if (key === 'GET /metrics') {
      this.handleMetrics(res, principal);
      return;
    }
    this.respond(res, {
      method,
      route,
      status: route === '/mcp' ? 405 : 404,
      payload: { error: 'Not found or method not allowed' },
    });
  }

  private handleMetrics(res: http.ServerResponse, principal: AuthenticatedPrincipal): void {
    const allowed =
      principal.scopes.has('dockerhub:metrics') ||
      principal.scopes.has('dockerhub:read') ||
      principal.scopes.has('dockerhub:admin');
    if (!allowed) {
      this.respond(res, {
        method: 'GET',
        route: '/metrics',
        status: 403,
        payload: { error: 'Insufficient scope for /metrics' },
      });
      return;
    }
    applySecurityHeaders(res);
    this.metrics.recordRequest('GET', '/metrics', 200);
    res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' });
    res.end(this.metrics.renderPrometheus([...this.sharedBundles.values()]));
  }

  private async handleMcpPost(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    principal: AuthenticatedPrincipal
  ): Promise<void> {
    if (!isJsonContentType(req.headers['content-type'])) {
      this.respond(res, {
        method: 'POST',
        route: '/mcp',
        status: 415,
        payload: { error: 'Content-Type must be application/json' },
      });
      return;
    }
    const bodyRes = await readLimitedJsonBody(req, MAX_HTTP_BODY_BYTES);
    if (!bodyRes.ok) {
      this.respond(res, {
        method: 'POST',
        route: '/mcp',
        status: bodyRes.status,
        payload: { error: bodyRes.message },
      });
      return;
    }
    if (Array.isArray(bodyRes.body)) {
      this.respond(res, {
        method: 'POST',
        route: '/mcp',
        status: 400,
        payload: { error: 'JSON-RPC batch arrays are forbidden on /mcp.' },
      });
      return;
    }
    await this.dispatchMcpJsonRpc(req, res, principal, bodyRes.body);
  }

  private async dispatchMcpJsonRpc(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    principal: AuthenticatedPrincipal,
    parsedBody: unknown
  ): Promise<void> {
    const mutating = isMutatingJsonRpcCall(parsedBody);
    const authorized = mutating ? principalCanMutate(principal) : principalCanRead(principal);
    if (!authorized) {
      this.auditLogger.record({
        event: 'http.mcp.rbac_deny',
        actor: principal.id,
        outcome: 'DENY',
      });
      this.respond(res, {
        method: 'POST',
        route: '/mcp',
        status: 403,
        payload: {
          error: mutating
            ? 'Insufficient RBAC scope for mutating tool'
            : 'Insufficient RBAC scope for MCP read access',
        },
      });
      return;
    }
    const limit = this.rateLimiter.allow(principal.id, mutating);
    if (!limit.allowed) {
      this.metrics.recordRequest('POST', '/mcp', 429);
      sendJson(
        res,
        429,
        { error: 'Rate limit exceeded' },
        { 'Retry-After': String(limit.retryAfterSec) }
      );
      return;
    }
    await this.executeStatelessMcp(req, res, principal, parsedBody);
  }

  private async executeStatelessMcp(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    principal: AuthenticatedPrincipal,
    parsedBody: unknown
  ): Promise<void> {
    const created = createDockerHubMcpServer({
      runtime: this.options.runtime,
      principalHasMutate: principalCanMutate(principal),
      isHttpTransport: true,
      sharedBundles: this.sharedBundles,
      planner: this.planner,
      auditLogger: this.auditLogger,
      ...definedFields({
        hubDeps: this.options.hubDeps,
        ociDeps: this.options.ociDeps,
        nowMs: this.options.nowMs,
      }),
    });
    const transport = new StreamableHTTPServerTransport({ enableJsonResponse: true });
    applySecurityHeaders(res);
    await created.server.connect(transport);
    try {
      await transport.handleRequest(req, res, parsedBody);
      this.metrics.recordRequest('POST', '/mcp', res.statusCode);
      this.auditLogger.record({
        event: 'http.mcp.call',
        actor: principal.id,
        outcome: 'ALLOW',
        details: { status: res.statusCode },
      });
    } finally {
      await transport.close();
      await created.server.close();
    }
  }
}

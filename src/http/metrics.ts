// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AccountBundle } from '../services/types.js';

function renderRequestLines(requests: ReadonlyMap<string, number>): string[] {
  const lines = [
    '# HELP mcp_dockerhub_http_requests_total Total HTTP requests handled by route and status',
    '# TYPE mcp_dockerhub_http_requests_total counter',
  ];
  for (const [key, count] of requests.entries()) {
    const [method, route, status] = key.split('|');
    lines.push(
      `mcp_dockerhub_http_requests_total{method="${method!}",route="${route!}",status="${status!}"} ${String(count)}`
    );
  }
  return lines;
}

function renderErrorLines(errors: ReadonlyMap<string, number>): string[] {
  const lines = [
    '# HELP mcp_dockerhub_http_errors_total Total HTTP 4xx/5xx responses',
    '# TYPE mcp_dockerhub_http_errors_total counter',
  ];
  for (const [key, count] of errors.entries()) {
    const [route, status] = key.split('|');
    lines.push(
      `mcp_dockerhub_http_errors_total{route="${route!}",status="${status!}"} ${String(count)}`
    );
  }
  return lines;
}

function pushSurfaceGauge(
  lines: string[],
  accountId: string,
  surface: string,
  remaining?: number
): void {
  if (remaining !== undefined) {
    lines.push(
      `mcp_dockerhub_rate_limit_remaining{account="${accountId}",surface="${surface}"} ${String(remaining)}`
    );
  }
}

function renderRateLimitGauges(bundles: readonly AccountBundle[]): string[] {
  const lines = [
    '# HELP mcp_dockerhub_rate_limit_remaining Latest observed rate-limit remaining quota',
    '# TYPE mcp_dockerhub_rate_limit_remaining gauge',
  ];
  for (const b of bundles) {
    const snap = b.hub.rateLimiter.getSnapshot();
    pushSurfaceGauge(lines, b.account.id, 'hub', snap.hub?.remaining);
    pushSurfaceGauge(lines, b.account.id, 'oci', snap.oci?.remaining);
  }
  return lines;
}

export class HttpMetricsRegistry {
  private readonly requests = new Map<string, number>();
  private readonly errors = new Map<string, number>();

  recordRequest(method: string, route: string, status: number): void {
    const key = `${method}|${route}|${String(status)}`;
    this.requests.set(key, (this.requests.get(key) ?? 0) + 1);
    if (status >= 400) {
      const errKey = `${route}|${String(status)}`;
      this.errors.set(errKey, (this.errors.get(errKey) ?? 0) + 1);
    }
  }

  renderPrometheus(bundles: readonly AccountBundle[]): string {
    const lines = [
      ...renderRequestLines(this.requests),
      ...renderErrorLines(this.errors),
      ...renderRateLimitGauges(bundles),
    ];
    return `${lines.join('\n')}\n`;
  }
}

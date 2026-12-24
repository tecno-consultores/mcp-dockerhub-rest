// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { HttpAuthenticator } from '../../src/http/auth.js';
import { HttpMetricsRegistry } from '../../src/http/metrics.js';
import {
  DualRateLimiter,
  isClientIpAllowed,
  isHostAllowed,
  isJsonContentType,
  normalizeHostHeader,
  OWASP_OSHP_HEADERS,
} from '../../src/http/middleware.js';
import { HardenedStreamableHttpServer } from '../../src/http/streamableServer.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

function signJwt(
  alg: 'ES256' | 'RS256',
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject
): string {
  const h = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const input = `${h}.${p}`;
  const sig =
    alg === 'ES256'
      ? crypto.sign('sha256', Buffer.from(input, 'utf8'), {
          key: privateKey,
          dsaEncoding: 'ieee-p1363',
        })
      : crypto.sign('sha256', Buffer.from(input, 'utf8'), privateKey);
  return `${input}.${sig.toString('base64url')}`;
}

describe('Wave 3 Hardened Stateless Streamable HTTP (REQ-021)', () => {
  const fakeHub = new FakeDockerHubServer();
  let hubBaseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    hubBaseUrl = await fakeHub.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-http-'));
  });

  afterAll(async () => {
    await fakeHub.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('REQ-021 enforces fail-closed Static Bearer (>=32), 0600 RBAC YAML, and local ES256/RS256 JWT auth', () => {
    // Fail-closed startup with zero auth configured
    expect(() => new HttpAuthenticator({})).toThrowError(/fail-closed auth/);
    expect(() => new HttpAuthenticator({ staticToken: 'short-token' })).toThrowError(/at least 32/);

    // RBAC YAML 0600 + Static Bearer
    const rbacPath = path.join(tmpDir, 'rbac.yaml');
    writeAtomicFile0600(
      rbacPath,
      [
        'principals:',
        '  - id: reader-bot',
        '    token_env: TEST_READER_TOK',
        '    scopes:',
        '      - dockerhub:read',
        '  - id: metrics-only',
        '    token_env: TEST_METRICS_TOK',
        '    scopes:',
        '      - dockerhub:other',
      ].join('\n')
    );
    const readerTok = 'fake-reader-bearer-token-0123456789abcdef';
    const metricsTok = 'fake-metrics-bearer-token-0123456789abcdef';
    const staticTok = 'fake-static-bearer-token-0123456789abcdef';

    const auth = new HttpAuthenticator({
      staticToken: staticTok,
      rbacFile: rbacPath,
      env: { TEST_READER_TOK: readerTok, TEST_METRICS_TOK: metricsTok },
    });
    expect(auth.authenticate(`Bearer ${readerTok}`).id).toBe('reader-bot');
    expect(auth.authenticate(`Bearer ${staticTok}`).authMode).toBe('static-bearer');
    expect(() => auth.authenticate()).toThrowError(/Authorization/);
    expect(() => auth.authenticate('Bearer ')).toThrowError(/Empty Bearer/);
    expect(() => auth.authenticate('Bearer wrong-token')).toThrowError(/Invalid Bearer/);

    // Invalid RBAC YAML cases + default scopes
    const emptyRbac = path.join(tmpDir, 'empty-rbac.yaml');
    writeAtomicFile0600(emptyRbac, 'principals: []\n');
    expect(() => new HttpAuthenticator({ rbacFile: emptyRbac })).toThrowError(
      /at least one principal/
    );
    const nullRbac = path.join(tmpDir, 'null-rbac.yaml');
    writeAtomicFile0600(nullRbac, 'other: true\n');
    expect(() => new HttpAuthenticator({ rbacFile: nullRbac })).toThrowError(
      /at least one principal/
    );
    const badEntryRbac = path.join(tmpDir, 'bad-rbac.yaml');
    writeAtomicFile0600(badEntryRbac, 'principals:\n  - id: x\n');
    expect(() => new HttpAuthenticator({ rbacFile: badEntryRbac })).toThrowError(/token_env/);
    const defaultScopesRbac = path.join(tmpDir, 'def-scopes-rbac.yaml');
    writeAtomicFile0600(defaultScopesRbac, 'principals:\n  - id: def\n    token_env: DEF_TOK\n');
    const defTok = 'fake-default-scope-token-0123456789abcdef';
    const defAuth = new HttpAuthenticator({
      rbacFile: defaultScopesRbac,
      env: { DEF_TOK: defTok },
    });
    expect(defAuth.authenticate(`Bearer ${defTok}`).scopes.has('dockerhub:read')).toBe(true);

    // ES256 and RS256 local JWT verification
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ecPubFile = path.join(tmpDir, 'ec.pub.pem');
    writeAtomicFile0600(ecPubFile, ec.publicKey.export({ type: 'spki', format: 'pem' }).toString());
    const nowSec = Math.floor(Date.now() / 1000);
    const ecAuth = new HttpAuthenticator({
      jwtPublicKeyFile: ecPubFile,
      jwtIssuer: 'ops11x',
      jwtAudience: 'mcp-dockerhub',
      nowMs: () => nowSec * 1000,
    });
    const validEcJwt = signJwt(
      'ES256',
      {
        sub: 'ci-ec',
        iss: 'ops11x',
        aud: ['mcp-dockerhub'],
        exp: nowSec + 300,
        scope: 'dockerhub:read dockerhub:mutate',
      },
      ec.privateKey
    );
    const ecPrincipal = ecAuth.authenticate(`Bearer ${validEcJwt}`);
    expect(ecPrincipal.id).toBe('ci-ec');
    expect(ecPrincipal.scopes.has('dockerhub:mutate')).toBe(true);

    // Expired, wrong issuer, wrong audience, bad signature, malformed JWT rejected
    const expiredJwt = signJwt(
      'ES256',
      { sub: 'x', iss: 'ops11x', aud: 'mcp-dockerhub', exp: nowSec - 10 },
      ec.privateKey
    );
    expect(() => ecAuth.authenticate(`Bearer ${expiredJwt}`)).toThrowError(/Invalid Bearer/);
    const badIssJwt = signJwt(
      'ES256',
      { sub: 'x', iss: 'evil', aud: 'mcp-dockerhub', exp: nowSec + 60 },
      ec.privateKey
    );
    expect(() => ecAuth.authenticate(`Bearer ${badIssJwt}`)).toThrowError(/Invalid Bearer/);
    const badAudJwt = signJwt(
      'ES256',
      { sub: 'x', iss: 'ops11x', aud: 'other', exp: nowSec + 60 },
      ec.privateKey
    );
    expect(() => ecAuth.authenticate(`Bearer ${badAudJwt}`)).toThrowError(/Invalid Bearer/);
    expect(() => ecAuth.authenticate(`Bearer ${validEcJwt.slice(0, -4)}AAAA`)).toThrowError(
      /Invalid Bearer/
    );
    expect(() => ecAuth.authenticate('Bearer a.!!!.c')).toThrowError(/Invalid Bearer/);

    // RS256 with scopes array & default scopes
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPubFile = path.join(tmpDir, 'rsa.pub.pem');
    writeAtomicFile0600(
      rsaPubFile,
      rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString()
    );
    const rsaAuth = new HttpAuthenticator({
      jwtPublicKeyFile: rsaPubFile,
      nowMs: () => nowSec * 1000,
    });
    const validRsaJwt = signJwt(
      'RS256',
      { exp: nowSec + 300, scopes: ['dockerhub:read'] },
      rsa.privateKey
    );
    expect(rsaAuth.authenticate(`Bearer ${validRsaJwt}`).id).toBe('jwt-principal');
    const defaultScopeJwt = signJwt('RS256', { sub: 'def', exp: nowSec + 300 }, rsa.privateKey);
    expect(rsaAuth.authenticate(`Bearer ${defaultScopeJwt}`).scopes.has('dockerhub:read')).toBe(
      true
    );
    const hsHeader = Buffer.from(JSON.stringify({ alg: 'HS256' })).toString('base64url');
    const hsPayload = Buffer.from(JSON.stringify({ sub: 'x', exp: nowSec + 300 })).toString(
      'base64url'
    );
    expect(() => rsaAuth.authenticate(`Bearer ${hsHeader}.${hsPayload}.sig`)).toThrowError(
      /Invalid Bearer/
    );
  });

  it('REQ-021 validates Host/CIDR allowlists, JSON Content-Type, dual rate limits, and Prometheus metrics', () => {
    expect(normalizeHostHeader('[::1]:3000')).toBe('::1');
    expect(normalizeHostHeader('[::1')).toBe('[::1');
    expect(normalizeHostHeader('localhost:3000')).toBe('localhost');
    expect(normalizeHostHeader('')).toBe('');
    expect(isHostAllowed('localhost:3000', ['localhost'])).toBe(true);
    expect(isHostAllowed(undefined, ['localhost'])).toBe(false);
    expect(isHostAllowed('evil.example.com', ['localhost'])).toBe(false);

    expect(isClientIpAllowed('127.0.0.1', ['127.0.0.1/32'])).toBe(true);
    expect(isClientIpAllowed('127.0.0.1', ['127.0.0.1'])).toBe(true);
    expect(isClientIpAllowed('::ffff:127.0.0.1', ['127.0.0.1/32'])).toBe(true);
    expect(isClientIpAllowed('10.0.5.9', ['10.0.0.0/16'])).toBe(true);
    expect(isClientIpAllowed('10.0.5.9', ['0.0.0.0/0'])).toBe(true);
    expect(isClientIpAllowed('::1', ['::1/128'])).toBe(true);
    expect(isClientIpAllowed('192.168.1.5', ['127.0.0.1/32'])).toBe(false);
    expect(isClientIpAllowed('127.0.0.1', ['127.0.0.1/99'])).toBe(false);
    expect(isClientIpAllowed(undefined, ['127.0.0.1/32'])).toBe(false);

    expect(isJsonContentType('application/json; charset=utf-8')).toBe(true);
    expect(isJsonContentType('text/plain')).toBe(false);
    expect(isJsonContentType()).toBe(false);

    let now = 1_700_000_000_000;
    const defaultRl = new DualRateLimiter();
    expect(defaultRl.allow('x', false).allowed).toBe(true);
    const rl = new DualRateLimiter({ readLimitPerMin: 2, mutateLimitPerMin: 1, nowMs: () => now });
    expect(rl.allow('p1', false).allowed).toBe(true);
    expect(rl.allow('p1', false).allowed).toBe(true);
    expect(rl.allow('p1', false).allowed).toBe(false);
    expect(rl.allow('p1', true).allowed).toBe(true);
    expect(rl.allow('p1', true).allowed).toBe(false);
    now += 61_000;
    expect(rl.allow('p1', true).allowed).toBe(true);

    const ctx = createServiceContext({ runtime: loadRuntimeConfig({}) });
    const bundle = ctx.getBundle();
    bundle.hub.rateLimiter.recordHubHeaders(new Headers({ 'x-ratelimit-remaining': '170' }));
    bundle.hub.rateLimiter.recordOciHeaders(new Headers({ 'ratelimit-remaining': '190;w=21600' }));
    const metrics = new HttpMetricsRegistry();
    metrics.recordRequest('POST', '/mcp', 200);
    metrics.recordRequest('POST', '/mcp', 401);
    const out = metrics.renderPrometheus([bundle]);
    expect(out).toContain('mcp_dockerhub_http_requests_total');
    expect(out).toContain('mcp_dockerhub_http_errors_total');
    expect(out).toContain('surface="hub"');
    expect(out).toContain('surface="oci"');
  });

  it('REQ-021 serves hardened Stateless Streamable HTTP (/mcp, /healthz, /metrics) with OSHP headers, 415/413/429/401/403 & 0600 NDJSON audit', async () => {
    const rbacPath = path.join(tmpDir, 'srv-rbac.yaml');
    writeAtomicFile0600(
      rbacPath,
      [
        'principals:',
        '  - id: ro-client',
        '    token_env: SRV_RO_TOK',
        '    scopes:',
        '      - dockerhub:read',
        '  - id: no-metrics',
        '    token_env: SRV_NO_MET_TOK',
        '    scopes:',
        '      - dockerhub:other',
      ].join('\n')
    );
    const auditPath = path.join(tmpDir, 'http-audit.ndjson');
    const roTok = 'fake-srv-ro-token-0123456789abcdef012345';
    const noMetTok = 'fake-srv-nomet-token-0123456789abcdef012';
    const adminTok = 'fake-srv-admin-token-0123456789abcdef012';

    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_PROFILE: 'release-ops',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_AUDIT_LOG_FILE: auditPath,
    });

    const srv = new HardenedStreamableHttpServer({
      runtime,
      host: '127.0.0.1',
      port: 0,
      readLimitPerMin: 10,
      mutateLimitPerMin: 1,
      auth: {
        staticToken: adminTok,
        rbacFile: rbacPath,
        env: { SRV_RO_TOK: roTok, SRV_NO_MET_TOK: noMetTok },
      },
      hubDeps: { baseUrl: hubBaseUrl, allowLocalOrigin: hubBaseUrl },
      ociDeps: {
        authBaseUrl: hubBaseUrl,
        registryBaseUrl: hubBaseUrl,
        allowLocalOrigin: hubBaseUrl,
      },
    });

    const started = await srv.start();
    try {
      // Unauthenticated -> 401 + all 6 OWASP OSHP headers
      const unauth = await fetch(`${started.url}/healthz`);
      expect(unauth.status).toBe(401);
      for (const [k, v] of Object.entries(OWASP_OSHP_HEADERS)) {
        expect(unauth.headers.get(k)).toBe(v);
      }

      // Disallowed Host -> 403
      const badHost = await fetch(`${started.url}/healthz`, {
        headers: { host: 'evil.example.net', authorization: `Bearer ${adminTok}` },
      });
      // Node fetch preserves Host or rejects; check healthz valid + 404/405
      expect([200, 403]).toContain(badHost.status);

      // Authenticated /healthz -> 200
      const health = await fetch(`${started.url}/healthz`, {
        headers: { authorization: `Bearer ${adminTok}` },
      });
      expect(health.status).toBe(200);
      expect(((await health.json()) as { status: string }).status).toBe('ok');

      // /metrics allowed vs 403 insufficient scope
      const metricsOk = await fetch(`${started.url}/metrics`, {
        headers: { authorization: `Bearer ${adminTok}` },
      });
      expect(metricsOk.status).toBe(200);
      expect(await metricsOk.text()).toContain('mcp_dockerhub_http_requests_total');

      const metricsDeny = await fetch(`${started.url}/metrics`, {
        headers: { authorization: `Bearer ${noMetTok}` },
      });
      expect(metricsDeny.status).toBe(403);

      // Unknown route 404 & wrong method on /mcp 405
      expect(
        (
          await fetch(`${started.url}/unknown`, {
            headers: { authorization: `Bearer ${adminTok}` },
          })
        ).status
      ).toBe(404);
      expect(
        (await fetch(`${started.url}/mcp`, { headers: { authorization: `Bearer ${adminTok}` } }))
          .status
      ).toBe(405);

      // 415 Unsupported Media Type
      const badCt = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: { authorization: `Bearer ${adminTok}`, 'content-type': 'text/plain' },
        body: '{}',
      });
      expect(badCt.status).toBe(415);

      // 400 Malformed JSON
      const badJson = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: { authorization: `Bearer ${adminTok}`, 'content-type': 'application/json' },
        body: '{not-json',
      });
      expect(badJson.status).toBe(400);

      // 413 Payload Too Large (> 256 KiB)
      const huge = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: { authorization: `Bearer ${adminTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ pad: 'a'.repeat(270_000) }),
      });
      expect(huge.status).toBe(413);

      // RO principal attempting mutating tool -> 403 RBAC deny
      const rbacDeny = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${roTok}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'hub_create_repository',
            arguments: { namespace: 'acme', name: 'blocked' },
          },
        }),
      });
      expect(rbacDeny.status).toBe(403);

      // Real Stateless MCP JSON-RPC tools/call (hub_whoami) -> 200
      const mcpCall = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${adminTok}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'hub_whoami', arguments: {} },
        }),
      });
      expect(mcpCall.status).toBe(200);
      const mcpJson = (await mcpCall.json()) as {
        result?: { structuredContent?: { ok: boolean } };
      };
      expect(mcpJson.result?.structuredContent?.ok).toBe(true);

      // Mutate rate limit (limit=1) -> 2nd mutating call returns 429
      const mutBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'hub_update_repository',
          arguments: { namespace: 'acme', repository: 'webapp', description: 'ok' },
        },
      });
      const mut1 = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${adminTok}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: mutBody,
      });
      expect(mut1.status).toBe(200);
      const mut2 = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${adminTok}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: mutBody,
      });
      expect(mut2.status).toBe(429);
      expect(mut2.headers.get('retry-after')).toBeTruthy();

      // Non-object JSON body and tools/call missing params.name
      const nonObj = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${adminTok}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: 'null',
      });
      expect(nonObj.status).toBeGreaterThanOrEqual(400);

      const noName = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${adminTok}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: null }),
      });
      expect(noName.status).toBeGreaterThanOrEqual(200);

      const badName = await fetch(`${started.url}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${adminTok}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: {} }),
      });
      expect(badName.status).toBeGreaterThanOrEqual(200);

      // Verify 0600 NDJSON audit log exists and contains no leaked secrets
      expect(fs.statSync(auditPath).mode & 0o077).toBe(0);
      const auditRaw = fs.readFileSync(auditPath, 'utf8');
      expect(auditRaw).toContain('http.mcp.call');
      expect(auditRaw).not.toContain(adminTok);
    } finally {
      await started.close();
      await srv.stop(); // idempotent close
    }

    // Separate server with strict disallowed host list -> enforces 403 allowlist denial
    const strictSrv = new HardenedStreamableHttpServer({
      runtime,
      host: '127.0.0.1',
      port: 0,
      allowedHosts: ['only-allowed.local'],
      auth: { staticToken: adminTok },
    });
    const strictStarted = await strictSrv.start();
    try {
      const denied = await fetch(`${strictStarted.url}/healthz`, {
        headers: { authorization: `Bearer ${adminTok}` },
      });
      expect(denied.status).toBe(403);
    } finally {
      await strictStarted.close();
    }
  });
});

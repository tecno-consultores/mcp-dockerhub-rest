// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { HardenedStreamableHttpServer } from '../../src/http/streamableServer.js';
import { buildErrorToolResult } from '../../src/mcp/outputEnvelope.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { DockerHubError } from '../../src/security/errors.js';
import { appendSecureFile0600, writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { resolveConfinedPath } from '../../src/security/pathConfinement.js';
import { SafePlanJournal } from '../../src/security/safePlanJournal.js';
import { safeFetch } from '../../src/security/ssrfGuard.js';
import { diffNamespaceState } from '../../src/services/complianceService.js';
import { auditSecurityPosture } from '../../src/services/postureService.js';
import { planDeleteRepository } from '../../src/services/repoService.js';
import { executePortableSafePlan } from '../../src/services/safePlanExecutor.js';
import { listAccessTokens } from '../../src/services/tokenOrgService.js';
import { createWebhook } from '../../src/services/webhookService.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

function rawHttpRequest(
  urlStr: string,
  method: string,
  headers: Record<string, string>,
  body = ''
): Promise<{ readonly status: number; readonly body: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request(
      { host: u.hostname, port: u.port, path: `${u.pathname}${u.search}`, method, headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
        );
      }
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

describe('Convergence Round 1 Security & Runtime Hardening Proofs (REQ-003..REQ-029)', () => {
  let fake: FakeDockerHubServer;
  let baseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    fake = new FakeDockerHubServer();
    baseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-conv-r1-'));
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('blocks executePortableSafePlan action-spoofing bypass, malformed plans, and D1 target.id bypass', async () => {
    const signingSecret = 'FAKE_TEST_ONLY_CONV_R1_SIGNING_SECRET_32B_MIN';
    const fullCtx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R1',
        DOCKERHUB_PROFILE: 'full',
        DOCKERHUB_ALLOW_WRITES: 'true',
        DOCKERHUB_ALLOW_REPO_DELETE: 'true',
        DOCKERHUB_PLAN_SIGNING_SECRET: signingSecret,
      }),
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });

    const delRepoPlan = await planDeleteRepository(fullCtx, {
      namespace: 'acme',
      repository: 'webapp',
      confirmSlug: 'acme/webapp',
    });

    // Attacker tries to spoof action='delete_tag' on an in-memory delete_repository plan under release-ops/D5-off context
    const restrictedCtx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R1',
        DOCKERHUB_PROFILE: 'release-ops',
        DOCKERHUB_ALLOW_WRITES: 'true',
        DOCKERHUB_ALLOW_REPO_DELETE: 'false',
        DOCKERHUB_PLAN_SIGNING_SECRET: signingSecret,
      }),
      planner: fullCtx.planner,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
    });

    // Tampered in-memory portable payload fails SAFE_PLAN_INVALID before guardrails or consumption
    await expect(
      executePortableSafePlan(restrictedCtx, {
        plan: { ...delRepoPlan, action: 'delete_tag' },
      })
    ).rejects.toMatchObject({ code: 'SAFE_PLAN_INVALID' });

    // Unmodified delete_repository plan still fails GUARDRAIL_BLOCKED under release-ops/D5-off without consuming plan
    await expect(
      executePortableSafePlan(restrictedCtx, {
        plan: delRepoPlan,
      })
    ).rejects.toMatchObject({ code: 'GUARDRAIL_BLOCKED' });
    expect(fullCtx.planner.inspectPlan(delRepoPlan.plan_id).consumed).toBe(false);

    // Malformed payload with targets:null fails cleanly with SAFE_PLAN_INVALID (no uncaught TypeError)
    await expect(
      executePortableSafePlan(fullCtx, {
        plan: { action: 'revoke_access_token', targets: null },
      })
    ).rejects.toMatchObject({ code: 'SAFE_PLAN_INVALID' });

    // D1 checks target.id on delete_repository even when optional plan.repository is omitted
    const d1Plan = fullCtx.planner.createPlan({
      account: 'default',
      action: 'delete_repository',
      targets: [{ id: 'acme/protected-svc' }],
    });
    const d1Ctx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R1',
        DOCKERHUB_PROFILE: 'full',
        DOCKERHUB_ALLOW_WRITES: 'true',
        DOCKERHUB_ALLOW_REPO_DELETE: 'true',
        DOCKERHUB_PROTECTED_REPOS: 'acme/protected-*',
        DOCKERHUB_PLAN_SIGNING_SECRET: signingSecret,
      }),
      planner: fullCtx.planner,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
    });
    await expect(executePortableSafePlan(d1Ctx, { plan: d1Plan })).rejects.toMatchObject({
      code: 'GUARDRAIL_BLOCKED',
    });
  });

  it('denies POST /mcp with 403 for metrics-only and empty-scope RBAC principals', async () => {
    const metricsToken = 'FAKE_TEST_ONLY_METRICS_ONLY_TOKEN_32BYTES_OK';
    const emptyToken = 'FAKE_TEST_ONLY_EMPTY_SCOPE_TOKEN_32BYTES_OK1';
    const rbacPath = path.join(tmpDir, 'rbac-r1.yaml');
    writeAtomicFile0600(
      rbacPath,
      [
        'principals:',
        '  - id: metrics-bot',
        '    token_env: METRICS_TOK',
        '    scopes:',
        '      - dockerhub:metrics',
        '  - id: empty-bot',
        '    token_env: EMPTY_TOK',
        '    scopes: []',
        '',
      ].join('\n')
    );
    const srv = new HardenedStreamableHttpServer({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R1',
      }),
      host: '127.0.0.1',
      port: 0,
      allowedHosts: ['127.0.0.1', 'localhost'],
      allowedCidrs: ['127.0.0.1/32', '::1/128'],
      auth: { rbacFile: rbacPath, env: { METRICS_TOK: metricsToken, EMPTY_TOK: emptyToken } },
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    const started = await srv.start();
    try {
      const metOk = await rawHttpRequest(`${started.url}/metrics`, 'GET', {
        authorization: `Bearer ${metricsToken}`,
      });
      expect(metOk.status).toBe(200);

      for (const tok of [metricsToken, emptyToken]) {
        const res = await rawHttpRequest(
          `${started.url}/mcp`,
          'POST',
          {
            authorization: `Bearer ${tok}`,
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
          },
          JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
        );
        expect(res.status).toBe(403);
        expect(res.body).toContain('Insufficient RBAC scope');
      }
    } finally {
      await started.close();
    }
  });

  it('rejects parent symlinks before mkdirSync and rejects dangling symlinks across fileGuard, pathConfinement, and safePlanJournal', () => {
    const outside = path.join(tmpDir, 'outside-dir');
    fs.mkdirSync(outside, { recursive: true });
    const dataDir = path.join(tmpDir, 'confined-data');
    fs.mkdirSync(dataDir, { recursive: true });

    const symParent = path.join(tmpDir, 'sym-parent');
    fs.symlinkSync(outside, symParent);
    const nestedUnderSym = path.join(symParent, 'should-not-create', 'out.json');
    expect(() => writeAtomicFile0600(nestedUnderSym, '{}')).toThrow(/symlink/i);
    expect(fs.existsSync(path.join(outside, 'should-not-create'))).toBe(false);

    // Dangling symlink inside DOCKERHUB_DATA_DIR pointing outside fails closed
    const danglingInData = path.join(dataDir, 'dangling.sarif');
    fs.symlinkSync(path.join(outside, 'never-exists.sarif'), danglingInData);
    expect(() => resolveConfinedPath(danglingInData, { dataDir, write: true })).toThrow(/symlink/i);
    expect(() => writeAtomicFile0600(danglingInData, '{}')).toThrow(/symlink/i);
    expect(() => appendSecureFile0600(danglingInData, '{}\n')).toThrow(/symlink/i);

    const danglingJournal = path.join(tmpDir, 'dangling-journal.json');
    fs.symlinkSync(path.join(outside, 'missing-journal.json'), danglingJournal);
    const journal = new SafePlanJournal(danglingJournal);
    expect(() => journal.isConsumed('plan_abc')).toThrow(/symlink/i);

    // Non-ENOENT filesystem error (ENOTDIR through regular file) propagates cleanly
    const regFile = path.join(dataDir, 'regular-blocker');
    fs.writeFileSync(regFile, 'x', { mode: 0o600 });
    expect(() => writeAtomicFile0600(path.join(regFile, 'child.json'), '{}')).toThrow();
    expect(() =>
      resolveConfinedPath(path.join(regFile, 'child.json'), { dataDir, write: true })
    ).toThrow();
  });

  it('blocks createWebhook in offline mode with 0 DNS calls, redacts error account/hint & caps error envelope, and cancels oversized/redirect bodies', async () => {
    let dnsCalls = 0;
    const offlineCtx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R1',
        DOCKERHUB_PROFILE: 'release-ops',
        DOCKERHUB_ALLOW_WRITES: 'true',
        DOCKERHUB_OFFLINE: 'true',
      }),
      dnsResolver: async () => {
        dnsCalls += 1;
        return [{ address: '93.184.216.34', family: 4 }];
      },
    });
    await expect(
      createWebhook(offlineCtx, {
        namespace: 'acme',
        repository: 'webapp',
        name: 'hook',
        hookUrl: 'https://hooks.example.org/notify',
      })
    ).rejects.toMatchObject({ code: 'OFFLINE_MODE_ACTIVE' });
    expect(dnsCalls).toBe(0);

    // buildErrorToolResult redacts account & hint and enforces maxBytes cap
    const secretErr = new DockerHubError('Failed with Bearer SECRET_MSG_1', {
      code: 'VALIDATION_ERROR',
      exitCode: 2,
      hint: `Retry with dckr_pat_SECRET_HINT_999 ${'x'.repeat(2000)}`,
    });
    const errRes = buildErrorToolResult(secretErr, 'dckr_pat_SECRET_ACCT_123', 12, 400);
    const errText = errRes.content[0]?.text ?? '';
    expect(Buffer.byteLength(errText, 'utf8')).toBeLessThanOrEqual(400);
    expect(errText).not.toContain('SECRET_ACCT_123');
    expect(errText).not.toContain('SECRET_HINT_999');
    expect(errText).not.toContain('SECRET_MSG_1');
    expect(errRes.structuredContent.meta.truncated).toBe(true);

    // Oversized Content-Length cancels real ReadableStream response body cleanly
    let cancelled = false;
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          maxBodyBytes: 10,
          dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
          fetchFn: async () =>
            new Response(
              new ReadableStream<Uint8Array>({
                cancel() {
                  cancelled = true;
                },
              }),
              {
                status: 200,
                headers: { 'content-length': '99999' },
              }
            ),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    expect(cancelled).toBe(true);
  });

  it('keeps diffNamespaceState and auditSecurityPosture snapshots compatible (0 false HUB-SEC-016 drift) and normalizes OAT token records', async () => {
    const customSrv = http.createServer((req, res) => {
      const p = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
      const send = (body: unknown) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(body));
      };
      if (p === '/v2/auth/token') return send({ access_token: 'h.p.s', expires_in: 3600 });
      if (p === '/v2/namespaces/acme/repositories') {
        // Real Docker Hub list endpoint omits immutable_tags_settings
        return send({
          count: 1,
          next: null,
          results: [{ namespace: 'acme', name: 'webapp', is_private: true, description: 'App' }],
        });
      }
      if (p === '/v2/namespaces/acme/repositories/webapp') {
        return send({
          namespace: 'acme',
          name: 'webapp',
          is_private: true,
          description: 'App',
          full_description: 'Full README',
          immutable_tags_settings: { enabled: true, rules: ['^v.*$'] },
        });
      }
      if (p === '/v2/namespaces/acme/repositories/webapp/tags') {
        return send({
          count: 1,
          next: null,
          results: [{ name: 'v1.0.0', digest: `sha256:${'a'.repeat(64)}`, full_size: 1024 }],
        });
      }
      if (p === '/v2/orgs/acme/access-tokens') {
        // Real Docker Hub OAT schema uses { id, label, resources, last_used_at }
        return send({
          count: 3,
          next: null,
          results: [
            {
              id: '33333333-3333-4333-8333-333333333333',
              label: 'org-ci-oat',
              is_active: true,
              resources: [{ scopes: ['repo:read', 'repo:write'] }],
              last_used_at: '2026-06-01T00:00:00Z',
            },
            {
              id: '44444444-4444-4444-8444-444444444444',
              resources: [{}],
            },
            {},
          ],
        });
      }
      res.writeHead(404);
      res.end('{}');
    });
    await new Promise<void>((r) => customSrv.listen(0, '127.0.0.1', r));
    const addr = customSrv.address();
    const customUrl = `http://127.0.0.1:${String((addr as { port: number }).port)}`;

    try {
      const ctx = createServiceContext({
        runtime: loadRuntimeConfig({
          DOCKERHUB_USERNAME: 'acme',
          DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R1',
          DOCKERHUB_ACCOUNT_TYPE: 'organization',
          DOCKERHUB_PROFILE: 'admin-ops',
        }),
        hubDeps: { baseUrl: customUrl, allowLocalOrigin: customUrl },
        ociDeps: {
          authBaseUrl: customUrl,
          registryBaseUrl: customUrl,
          allowLocalOrigin: customUrl,
        },
      });

      const baselineFile = path.join(tmpDir, 'hydrated-baseline.json');
      const diffRes = await diffNamespaceState(ctx, {
        namespace: 'acme',
        saveSnapshotPath: baselineFile,
      });
      expect(diffRes.snapshot.repos[0]?.immutable_enabled).toBe(true);

      const audit = await auditSecurityPosture(ctx, { namespace: 'acme', baselineFile });
      const sec016 = audit.findings.find((f) => f.ruleId === 'HUB-SEC-016');
      expect(sec016?.status).toBe('PASS');

      const oats = await listAccessTokens(ctx, undefined, 50, 'acme');
      expect(oats.items).toHaveLength(3);
      expect(oats.items[0]?.uuid).toBe('33333333-3333-4333-8333-333333333333');
      expect(oats.items[0]?.token_label).toBe('org-ci-oat');
      expect(oats.items[0]?.scopes).toEqual(['repo:read', 'repo:write']);
      expect(oats.items[0]?.last_used).toBe('2026-06-01T00:00:00Z');
      expect(oats.items[1]?.token_label).toBe('unknown');
      expect(oats.items[1]?.scopes).toEqual([]);
      expect(oats.items[2]?.uuid).toBe('');
    } finally {
      await new Promise<void>((r) => customSrv.close(() => r()));
    }
  });
});

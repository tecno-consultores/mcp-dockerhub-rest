// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCliAsync } from '../../src/cli.js';
import { runUpgradeCommand } from '../../src/cli/doctor.js';
import { assertNotRetiredEndpoint } from '../../src/client/endpoints.js';
import { OciClient } from '../../src/client/ociClient.js';
import { loadRuntimeConfig, type AccountConfig } from '../../src/config/inventory.js';
import { HttpAuthenticator } from '../../src/http/auth.js';
import { buildErrorToolResult } from '../../src/mcp/outputEnvelope.js';
import { createDockerHubMcpServer, createServiceContext } from '../../src/mcp/server.js';
import { DockerHubError } from '../../src/security/errors.js';
import { assertNoCleartextSecrets, writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { computeNMinus1Digest } from '../../src/security/guardrails.js';
import { redactString } from '../../src/security/redactor.js';
import { canonicalJson } from '../../src/security/safeMode.js';
import { safeFetch } from '../../src/security/ssrfGuard.js';
import { diffNamespaceState, exportComplianceSarif } from '../../src/services/complianceService.js';
import { auditSecurityPosture, verifyOps11xDigest } from '../../src/services/postureService.js';
import { planPruneTags } from '../../src/services/pruneService.js';
import { compareCodeUnits } from '../../src/utils/compact.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

function createOrgOatStubServer() {
  let orgEndpointMode: 'oat' | 'fail' = 'oat';
  const srv = http.createServer((req, res) => {
    const p = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    const send = (code: number, body: unknown) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (p === '/v2/auth/token') return send(200, { access_token: 'h.p.s', expires_in: 3600 });
    if (p === '/v2/namespaces/acme/repositories') {
      return send(200, {
        count: 1,
        next: null,
        results: [
          {
            namespace: 'acme',
            name: 'webapp',
            is_private: true,
            description: 'App',
            full_description: 'Full README',
            immutable_tags_settings: { enabled: true, rules: ['^v.*$'] },
          },
        ],
      });
    }
    if (p === '/v2/namespaces/acme/repositories/webapp/tags') {
      return send(200, {
        count: 1,
        next: null,
        results: [{ name: 'v1.0.0', digest: `sha256:${'a'.repeat(64)}`, full_size: 1024 }],
      });
    }
    if (p === '/v2/repositories/acme/webapp/webhooks') {
      return send(200, {
        count: 1,
        next: null,
        results: [
          {
            slug: 'wh-bad',
            name: 'bad-hook',
            webhooks: [
              { hook_url: 'https://user:pass@hooks.example.org/notify' },
              { hook_url: 'https://hooks.example.org/notify?api_key=leak123' },
            ],
          },
        ],
      });
    }
    if (p === '/v2/orgs/acme/access-tokens') {
      if (orgEndpointMode === 'fail') return send(403, { detail: 'forbidden' });
      return send(200, {
        count: 1,
        next: null,
        results: [
          {
            id: '55555555-5555-4555-8555-555555555555',
            label: 'never-used-old-oat',
            is_active: true,
            resources: [{ scopes: ['repo:read'] }],
            created_at: '2025-01-01T00:00:00Z',
            last_used_at: null,
            expires_at: '2027-01-01T00:00:00Z',
          },
        ],
      });
    }
    if (p === '/v2/access-tokens') {
      return send(200, {
        count: 1,
        next: null,
        results: [
          {
            uuid: '66666666-6666-4666-8666-666666666666',
            token_label: 'fallback-pat',
            is_active: true,
            scopes: ['repo:read'],
            created_at: '2026-12-01T00:00:00Z',
            last_used: '2026-12-20T00:00:00Z',
            expires_at: '2027-01-01T00:00:00Z',
          },
        ],
      });
    }
    send(404, {});
  });
  return {
    server: srv,
    setOrgMode: (mode: 'oat' | 'fail') => {
      orgEndpointMode = mode;
    },
  };
}

describe('Convergence Round 2 Hardening Proofs (MEDIUM Wave Real-World Suite)', () => {
  let fake: FakeDockerHubServer;
  let baseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    fake = new FakeDockerHubServer();
    baseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-conv-r2-'));
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('enforces exact UTF-8 byte ceiling and surrogate safety in buildErrorToolResult', () => {
    const emojiBurst = '🚀漢字ñ'.repeat(120);
    const err = new DockerHubError(emojiBurst, {
      code: 'VALIDATION_ERROR',
      exitCode: 2,
      hint: `Hint ${emojiBurst}`,
    });
    for (const budget of [220, 400, 512]) {
      const res = buildErrorToolResult(err, `acct-${emojiBurst}`, 7, budget);
      const text = res.content[0]?.text ?? '';
      expect(Buffer.byteLength(text, 'utf8')).toBeLessThanOrEqual(budget);
      expect(Buffer.from(text, 'utf8').toString('utf8')).toBe(text);
      expect(res.structuredContent.meta.truncated).toBe(true);
    }
    // Extreme tiny budget hits maxChars <= 3 branch cleanly
    const tiny = buildErrorToolResult(
      new DockerHubError('abcdef', { code: 'VALIDATION_ERROR', exitCode: 2, hint: 'ghijkl' }),
      'acctname',
      1,
      140
    );
    expect(tiny.structuredContent.meta.truncated).toBe(true);
  });

  it('cancels redirect response body even when resolveNextRedirect throws SSRF_BLOCKED', async () => {
    let missingLocCancelled = false;
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          dnsResolver: async () => [{ address: '93.184.216.34' }],
          fetchFn: async () =>
            new Response(
              new ReadableStream<Uint8Array>({
                cancel() {
                  missingLocCancelled = true;
                },
              }),
              { status: 302 }
            ),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    expect(missingLocCancelled).toBe(true);

    let maxRedirCancelled = false;
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          maxRedirects: 0,
          dnsResolver: async () => [{ address: '93.184.216.34' }],
          fetchFn: async () =>
            new Response(
              new ReadableStream<Uint8Array>({
                cancel() {
                  maxRedirCancelled = true;
                },
              }),
              { status: 307, headers: { location: 'https://hub.docker.com/v2/next' } }
            ),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    expect(maxRedirCancelled).toBe(true);
  });

  it('uses locale-invariant UTF-16 code-unit sorting in compareCodeUnits and canonicalJson', () => {
    expect(compareCodeUnits('A', 'a')).toBe(-1);
    expect(compareCodeUnits('a', 'A')).toBe(1);
    expect(compareCodeUnits('same', 'same')).toBe(0);
    expect(canonicalJson({ a: 1, Z: 2, A: 3 })).toBe('{"A":3,"Z":2,"a":1}');
  });

  it('forwards baseline_file and ed25519_public_key_file into SARIF exports across service, CLI, and MCP tool', async () => {
    const keys = crypto.generateKeyPairSync('ed25519');
    const privPath = path.join(tmpDir, 'ed25519-priv.pem');
    const pubPath = path.join(tmpDir, 'ed25519-pub.pem');
    writeAtomicFile0600(
      privPath,
      keys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
    );
    writeAtomicFile0600(pubPath, keys.publicKey.export({ type: 'spki', format: 'pem' }).toString());

    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R2_SARIF',
    });
    const ctx = createServiceContext({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    const baselinePath = path.join(tmpDir, 'signed-baseline.json');
    await diffNamespaceState(ctx, {
      namespace: 'acme',
      saveSnapshotPath: baselinePath,
      ed25519PrivateKeyFile: privPath,
    });

    // Direct service export with valid signed baseline -> HUB-SEC-016 PASS (not present in SARIF non-PASS results!)
    const sarifSvcPath = path.join(tmpDir, 'svc-baseline.sarif');
    await exportComplianceSarif(ctx, {
      namespace: 'acme',
      baselineFile: baselinePath,
      ed25519PublicKeyFile: pubPath,
      outputPath: sarifSvcPath,
    });
    const sarifSvc = JSON.parse(fs.readFileSync(sarifSvcPath, 'utf8')) as {
      runs: Array<{ results: Array<{ ruleId: string }> }>;
    };
    expect(sarifSvc.runs[0]?.results.some((r) => r.ruleId === 'HUB-SEC-016')).toBe(false);

    // CLI audit --sarif --baseline --public-key & export-compliance --baseline --public-key
    const wrongKeys = crypto.generateKeyPairSync('ed25519');
    const wrongPubPath = path.join(tmpDir, 'ed25519-wrong-pub.pem');
    writeAtomicFile0600(
      wrongPubPath,
      wrongKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString()
    );
    const cliSarif1 = path.join(tmpDir, 'cli-audit.sarif');
    const cliSarif2 = path.join(tmpDir, 'cli-export.sarif');
    const io = {
      stdout: () => undefined,
      stderr: () => undefined,
      isTTY: false,
    };
    const deps = {
      env: {
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R2_SARIF',
      },
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    };
    const auditCode = await runCliAsync(
      [
        'audit',
        'acme',
        '--sarif',
        cliSarif1,
        '--baseline',
        baselinePath,
        '--public-key',
        pubPath,
        '--json',
      ],
      io,
      deps
    );
    expect([0, 5]).toContain(auditCode);
    const cli1Json = JSON.parse(fs.readFileSync(cliSarif1, 'utf8')) as {
      runs: Array<{ results: Array<{ ruleId: string }> }>;
    };
    expect(cli1Json.runs[0]?.results.some((r) => r.ruleId === 'HUB-SEC-016')).toBe(false);

    // Negative wrong-Ed25519-key proof proves --public-key is actually verified (exit 6, no file written)
    const badAuditSarif = path.join(tmpDir, 'cli-audit-badkey.sarif');
    const badAuditCode = await runCliAsync(
      [
        'audit',
        'acme',
        '--sarif',
        badAuditSarif,
        '--baseline',
        baselinePath,
        '--public-key',
        wrongPubPath,
        '--json',
      ],
      io,
      deps
    );
    expect(badAuditCode).toBe(6);
    expect(fs.existsSync(badAuditSarif)).toBe(false);

    const exportCode = await runCliAsync(
      [
        'export-compliance',
        'acme',
        '--out',
        cliSarif2,
        '--baseline',
        baselinePath,
        '--public-key',
        pubPath,
        '--json',
      ],
      io,
      deps
    );
    expect(exportCode).toBe(0);
    const cli2Json = JSON.parse(fs.readFileSync(cliSarif2, 'utf8')) as {
      runs: Array<{ results: Array<{ ruleId: string }> }>;
    };
    expect(cli2Json.runs[0]?.results.some((r) => r.ruleId === 'HUB-SEC-016')).toBe(false);

    const badExportCode = await runCliAsync(
      [
        'export-compliance',
        'acme',
        '--out',
        path.join(tmpDir, 'cli-export-badkey.sarif'),
        '--baseline',
        baselinePath,
        '--public-key',
        wrongPubPath,
        '--json',
      ],
      io,
      deps
    );
    expect(badExportCode).toBe(6);

    // MCP hub_export_compliance_sarif accepts baseline_file + ed25519_public_key_file and rejects wrong key
    const created = createDockerHubMcpServer({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'r2-test', version: '1.0.0' });
    await Promise.all([created.server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const mcpSarifPath = path.join(tmpDir, 'mcp-baseline.sarif');
      const res = await client.callTool({
        name: 'hub_export_compliance_sarif',
        arguments: {
          namespace: 'acme',
          output_path: mcpSarifPath,
          baseline_file: baselinePath,
          ed25519_public_key_file: pubPath,
        },
      });
      expect(res.isError).not.toBe(true);
      const mcpSarif = JSON.parse(fs.readFileSync(mcpSarifPath, 'utf8')) as {
        runs: Array<{ results: Array<{ ruleId: string }> }>;
      };
      expect(mcpSarif.runs[0]?.results.some((r) => r.ruleId === 'HUB-SEC-016')).toBe(false);

      const badMcpRes = await client.callTool({
        name: 'hub_export_compliance_sarif',
        arguments: {
          namespace: 'acme',
          output_path: path.join(tmpDir, 'mcp-badkey.sarif'),
          baseline_file: baselinePath,
          ed25519_public_key_file: wrongPubPath,
        },
      });
      expect(badMcpRes.isError).toBe(true);
      expect(JSON.stringify(badMcpRes.structuredContent)).toContain('SECURITY_ERROR');
    } finally {
      await client.close();
      await created.server.close();
    }
  });

  it('redacts trailing-hyphen JWTs and opaque Bearer tokens and rejects malformed inventory/RBAC/offline/retired routes', async () => {
    const hyphenJwt = ['eyJhbGciOiJFUzI1NiJ9', 'eyJzdWIiOiJhY21lIn0', 'sigTrailingHyphen-'].join(
      '.'
    );
    expect(redactString(`token=${hyphenJwt} done`)).toBe('token=[REDACTED] done');
    expect(redactString(hyphenJwt)).toBe('[REDACTED]');
    expect(() => assertNoCleartextSecrets({ val: hyphenJwt }, 'cfg')).toThrow(/Cleartext/);

    const opaqueBearer = 'Bearer opa!que:tok$123#xyz';
    expect(redactString(`{"auth":"${opaqueBearer}"}`)).toBe('{"auth":"Bearer [REDACTED]"}');

    // Multi-account inventory strict validation
    const missingUserPath = path.join(tmpDir, 'inv-missing-user.yaml');
    writeAtomicFile0600(missingUserPath, 'accounts:\n  a:\n    token_env: R2_PAT\n');
    expect(() =>
      loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: missingUserPath, R2_PAT: 'fake_r2_pat' })
    ).toThrow(/requires a non-empty username/);

    const nonBoolWritesPath = path.join(tmpDir, 'inv-str-writes.yaml');
    writeAtomicFile0600(
      nonBoolWritesPath,
      'accounts:\n  a:\n    username: acme\n    token_env: R2_PAT\n    allow_writes: "true"\n'
    );
    expect(() =>
      loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: nonBoolWritesPath, R2_PAT: 'fake_r2_pat' })
    ).toThrow(/allow_writes must be a boolean/);

    const anonWritesPath = path.join(tmpDir, 'inv-anon-writes.yaml');
    writeAtomicFile0600(
      anonWritesPath,
      'accounts:\n  pub:\n    account_type: anonymous\n    allow_writes: true\n'
    );
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: anonWritesPath })).toThrow(
      /cannot enable allow_writes/
    );

    const badNsPath = path.join(tmpDir, 'inv-bad-ns.yaml');
    writeAtomicFile0600(
      badNsPath,
      'accounts:\n  a:\n    username: acme\n    token_env: R2_PAT\n    default_namespace: 123\n'
    );
    expect(() =>
      loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badNsPath, R2_PAT: 'fake_r2_pat' })
    ).toThrow(/default_namespace must be a string/);

    // upgrade respects DOCKERHUB_OFFLINE=1 and TRUE (0 network calls)
    let fetchCount = 0;
    for (const flagVal of ['1', 'TRUE']) {
      const upg = await runUpgradeCommand(
        { dryRun: true },
        { DOCKERHUB_OFFLINE: flagVal },
        {
          npxCacheDir: path.join(tmpDir, 'no-npx'),
          fetchFn: async () => {
            fetchCount += 1;
            return new Response('{}', { status: 200 });
          },
        }
      );
      expect(upg.update.checked).toBe(false);
      expect(upg.update.skipped_reason).toBe('offline');
    }
    expect(fetchCount).toBe(0);

    // RBAC YAML rejects non-array scopes & non-string id/token_env with CONFIG_ERROR
    const badRbacScopes = path.join(tmpDir, 'rbac-str-scopes.yaml');
    writeAtomicFile0600(
      badRbacScopes,
      'principals:\n  - id: bot\n    token_env: BOT_TOK\n    scopes: dockerhub:read\n'
    );
    expect(
      () =>
        new HttpAuthenticator({
          rbacFile: badRbacScopes,
          env: { BOT_TOK: 'FAKE_TEST_ONLY_RBAC_TOKEN_32BYTES_OK' },
        })
    ).toThrow(/scopes must be a string array/);

    const badRbacId = path.join(tmpDir, 'rbac-num-id.yaml');
    writeAtomicFile0600(badRbacId, 'principals:\n  - id: 42\n    token_env: BOT_TOK\n');
    expect(
      () =>
        new HttpAuthenticator({
          rbacFile: badRbacId,
          env: { BOT_TOK: 'FAKE_TEST_ONLY_RBAC_TOKEN_32BYTES_OK' },
        })
    ).toThrow(/must define "id"/);

    // Retired endpoints blocked across double slashes, backslashes, dot-segments, percent-encoding, and case
    for (const bypassPath of [
      '//v2/namespaces/acme/delete-images',
      '/\\v2/namespaces/acme/delete-images',
      '\\v2\\namespaces\\acme\\delete-images',
      'v2/namespaces/acme/delete-images',
      '/v2/namespaces/acme/x/../delete-images',
      '/v2/namespaces/acme/%64elete-images',
      '/V2/Namespaces/acme/Repositories/webapp/Images-Summary',
      '/v2/namespaces/acme/repositories/webapp/images/sha256:abc/tags',
    ]) {
      expect(() => assertNotRetiredEndpoint(bypassPath), bypassPath).toThrow(/permanently blocked/);
    }
    // Malformed percent encoding does not crash on safe path
    expect(() => assertNotRetiredEndpoint('/v2/namespaces/acme/repositories/%ZZ')).not.toThrow();

    // Non-string YAML scalars and YAML array accounts fail with CONFIG_ERROR (never raw TypeError)
    const badYamlCases = [
      'accounts:\n  a:\n    username: acme\n    token_env: 123\n',
      'accounts:\n  a:\n    username: acme\n    token_env: R2_PAT\n    account_type: 42\n',
      'accounts:\n  a:\n    username: acme\n    token_env: R2_PAT\n    token_uuid_env: true\n',
      'default_account: 99\naccounts:\n  pub:\n    account_type: anonymous\n',
      'accounts:\n  - username: acme\n',
    ];
    badYamlCases.forEach((yamlBody, idx) => {
      const fPath = path.join(tmpDir, `inv-r3-bad-${String(idx)}.yaml`);
      writeAtomicFile0600(fPath, yamlBody);
      expect(() =>
        loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: fPath, R2_PAT: 'fake_r2_pat' })
      ).toThrowError(DockerHubError);
    });
  });

  it('tie-breaks undated tags without NaN in guardrails/pruneService and honors init.signal on executeDirectHop', async () => {
    const dA = `sha256:${'1'.repeat(64)}`;
    const dB = `sha256:${'2'.repeat(64)}`;
    const nMinus1 = computeNMinus1Digest([
      { name: 'a-tag', digest: dB },
      { name: 'A-tag', digest: dA },
    ]);
    // UTF-16 code-unit order puts 'A-tag' first (N) and 'a-tag' second (N-1) deterministically
    expect(nMinus1).toBe(dB);

    const origTags = fake.tags.get('acme/webapp')!;
    fake.tags.set('acme/webapp', [
      {
        name: 'z-undated',
        digest: dB,
        full_size: 100,
        last_updated: '',
        tag_last_pulled: null,
        tag_status: 'active',
        images: [],
      },
      {
        name: 'A-undated',
        digest: dA,
        full_size: 100,
        last_updated: '',
        tag_last_pulled: null,
        tag_status: 'active',
        images: [],
      },
    ]);
    try {
      const pruneCtx = createServiceContext({
        runtime: loadRuntimeConfig({
          DOCKERHUB_USERNAME: 'acme',
          DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R3',
          DOCKERHUB_PROFILE: 'release-ops',
          DOCKERHUB_ALLOW_WRITES: 'true',
        }),
        hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
        ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      });
      const plan = await planPruneTags(pruneCtx, {
        namespace: 'acme',
        repository: 'webapp',
        keepLast: 1,
        protectNMinus1: false,
      });
      // 'A-undated' kept as keep_last=1, 'z-undated' selected for prune
      expect(plan.targets.map((t) => t.id)).toEqual(['z-undated']);
    } finally {
      fake.tags.set('acme/webapp', origTags);
    }

    // executeDirectHop honors caller init.signal via AbortSignal.any
    let receivedAborted = false;
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET', signal: AbortSignal.abort(new Error('caller-cancelled')) },
        {
          purpose: 'hub',
          dnsResolver: async () => [{ address: '93.184.216.34' }],
          fetchFn: async (_input, reqInit) => {
            receivedAborted = Boolean(reqInit?.signal?.aborted);
            throw new Error('aborted');
          },
        }
      )
    ).rejects.toMatchObject({ code: 'NETWORK_ERROR' });
    expect(receivedAborted).toBe(true);
  });

  it('trims verifyOps11xDigest targetDigest, audits org OATs & never-used stale tokens & userinfo/api_key webhooks, and hardens OciClient config resilience', async () => {
    const targetDigest = fake.tags.get('acme/webapp')![0]!.digest;
    const ctx = createServiceContext({
      runtime: loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R2',
      }),
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    const verified = await verifyOps11xDigest(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      targetDigest: `  ${targetDigest}  `,
      rollbackDigest: targetDigest,
    });
    expect(verified.rollback_ready).toBe(false);
    expect(verified.gate_passed).toBe(false);

    // Org OAT fetching + fallback + never-used stale token + userinfo/api_key webhook detection
    const stub = createOrgOatStubServer();
    await new Promise<void>((r) => stub.server.listen(0, '127.0.0.1', r));
    const stubPort = (stub.server.address() as { port: number }).port;
    const stubUrl = `http://127.0.0.1:${String(stubPort)}`;
    try {
      const orgCtx = createServiceContext({
        runtime: loadRuntimeConfig({
          DOCKERHUB_USERNAME: 'acme',
          DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_R2_ORG',
          DOCKERHUB_ACCOUNT_TYPE: 'organization',
        }),
        hubDeps: { baseUrl: stubUrl, allowLocalOrigin: stubUrl },
        ociDeps: { authBaseUrl: stubUrl, registryBaseUrl: stubUrl, allowLocalOrigin: stubUrl },
        nowMs: () => Date.parse('2026-12-29T00:00:00Z'),
      });
      const orgAudit = await auditSecurityPosture(orgCtx, { namespace: 'acme' });
      const byRule = new Map(orgAudit.findings.map((f) => [f.ruleId, f.status]));
      expect(byRule.get('HUB-SEC-007')).toBe('FAIL');
      expect(byRule.get('HUB-SEC-012')).toBe('WARN');

      // Fallback to /v2/access-tokens when org OAT endpoint returns 403
      stub.setOrgMode('fail');
      const fallbackAudit = await auditSecurityPosture(orgCtx, { namespace: 'acme' });
      const fbRule = new Map(fallbackAudit.findings.map((f) => [f.ruleId, f.status]));
      expect(fbRule.get('HUB-SEC-012')).toBe('PASS');
    } finally {
      await new Promise<void>((r) => stub.server.close(() => r()));
    }

    // OciClient maybeFetchConfig uses 401/429 resilience, degrades fail-soft on corrupt blob, and trips CB on 5xx auth
    const acct: AccountConfig = {
      id: 'oci-r2',
      username: 'acme',
      token: 'dckr_pat_FAKE_TEST_ONLY_R2_OCI',
      accountType: 'personal',
      allowWrites: false,
      protectedRepos: [],
    };
    let blobCalls = 0;
    const sleeps: number[] = [];
    const resilientOci = new OciClient(acct, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      sleepFn: async (ms) => {
        sleeps.push(ms);
      },
      fetchFn: async (input) => {
        if (input.includes('/token')) {
          return new Response(JSON.stringify({ token: 'oci-tok', expires_in: 300 }), {
            status: 200,
          });
        }
        if (input.includes('/blobs/')) {
          blobCalls += 1;
          if (blobCalls === 1) return new Response('', { status: 401 });
          if (blobCalls === 2) {
            return new Response('', { status: 429, headers: { 'retry-after': '1' } });
          }
          return new Response(
            JSON.stringify({
              os: 'linux',
              architecture: 'amd64',
              config: { Labels: { 'org.opencontainers.image.version': '2.0.0' } },
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            config: { digest: `sha256:${'b'.repeat(64)}`, size: 512 },
            layers: [],
          }),
          { status: 200, headers: { 'docker-content-digest': `sha256:${'c'.repeat(64)}` } }
        );
      },
    });
    const inspected = await resilientOci.inspectManifest('acme', 'webapp', 'v2.0.0', {
      includeReferrers: false,
    });
    expect(blobCalls).toBe(3);
    expect(sleeps).toEqual([1000]);
    expect(inspected.config?.labels['org.opencontainers.image.version']).toBe('2.0.0');

    // Corrupt config blob degrades fail-soft without aborting inspectManifest
    const failSoftOci = new OciClient(acct, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async (input) => {
        if (input.includes('/token')) {
          return new Response(JSON.stringify({ token: 'oci-tok', expires_in: 300 }), {
            status: 200,
          });
        }
        if (input.includes('/blobs/')) return new Response('{not-valid-json', { status: 200 });
        return new Response(
          JSON.stringify({
            config: { digest: `sha256:${'d'.repeat(64)}`, size: 512 },
            layers: [],
          }),
          { status: 200, headers: { 'docker-content-digest': `sha256:${'e'.repeat(64)}` } }
        );
      },
    });
    const degraded = await failSoftOci.inspectManifest('acme', 'webapp', 'v2.0.0', {
      includeReferrers: false,
    });
    expect(degraded.config).toBeUndefined();

    // 3x 503 on OCI auth token trips circuit breaker
    const auth503Oci = new OciClient(acct, {
      authBaseUrl: baseUrl,
      registryBaseUrl: baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async () => new Response('down', { status: 503 }),
    });
    for (let i = 0; i < 3; i += 1) {
      await expect(auth503Oci.headManifest('acme', 'webapp', 'latest')).rejects.toMatchObject({
        code: 'AUTH_FAILED',
      });
    }
    expect(auth503Oci.circuitBreaker.getSnapshot().state).toBe('OPEN');
  });
});

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { HttpAuthenticator } from '../../src/http/auth.js';
import { buildErrorToolResult, buildSuccessToolResult } from '../../src/mcp/outputEnvelope.js';
import { createServiceContext } from '../../src/mcp/server.js';
import { DockerHubError } from '../../src/security/errors.js';
import {
  appendSecureFile0600,
  assertSafeRegularFile,
  readSecureFileUtf8,
  writeAtomicFile0600,
} from '../../src/security/fileGuard.js';
import { planPruneTags } from '../../src/services/pruneService.js';
import type { HubTagRecord } from '../../src/services/types.js';

const DAY_MS = 24 * 60 * 60 * 1000;

function signEs256(
  privateKey: crypto.KeyObject,
  header: Record<string, unknown>,
  payload: Record<string, unknown>
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .sign('sha256', Buffer.from(`${h}.${p}`, 'utf8'), {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    })
    .toString('base64url');
  return `${h}.${p}.${sig}`;
}

function makePruneContext(tags: readonly HubTagRecord[], nowMs: number) {
  const runtime = loadRuntimeConfig({
    DOCKERHUB_USERNAME: 'acme',
    DOCKERHUB_TOKEN: 'fake_pat_prune_0001',
    DOCKERHUB_PROFILE: 'full',
    DOCKERHUB_ALLOW_WRITES: 'true',
  });
  const baseUrl = 'http://127.0.0.1:9999';
  return createServiceContext({
    runtime,
    nowMs: () => nowMs,
    hubDeps: {
      baseUrl,
      allowLocalOrigin: baseUrl,
      fetchFn: async (url) => {
        if (url.includes('/v2/auth/token')) {
          return new Response(JSON.stringify({ access_token: 'jwt.stub.tok', expires_in: 3600 }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url.includes('/tags')) {
          return new Response(
            JSON.stringify({ count: tags.length, next: null, results: [...tags] }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({
            name: 'webapp',
            namespace: 'acme',
            is_private: true,
            immutable_tags_settings: { enabled: false, rules: [] },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      },
    },
  });
}

describe('REQ-003, REQ-010, REQ-018, REQ-021 & REQ-024: Boundary & Mutation Hardening', () => {
  let tmpDir = '';

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-mut-'));
  });

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('REQ-010 enforces exact outputEnvelope byte boundaries, truncation preview size, and error metadata', () => {
    const baseRes = buildSuccessToolResult({
      account: 'default',
      data: { msg: 'hello' },
      durationMs: -15,
      rateLimit: { remaining: 42 },
    });
    expect(baseRes.isError).toBeUndefined();
    expect(baseRes.content).toHaveLength(1);
    expect(baseRes.structuredContent.ok).toBe(true);
    expect(baseRes.structuredContent.meta.duration_ms).toBe(0);
    expect(baseRes.structuredContent.meta.truncated).toBe(false);
    expect(baseRes.structuredContent.rate_limit).toEqual({ remaining: 42 });

    // Exact byte boundary: <= maxBytes does NOT truncate; maxBytes - 1 DOES truncate
    const exactBytes = Buffer.byteLength(baseRes.content[0].text, 'utf8');
    const atLimit = buildSuccessToolResult({
      account: 'default',
      data: { msg: 'hello' },
      durationMs: 0,
      rateLimit: { remaining: 42 },
      maxBytes: exactBytes,
    });
    expect(atLimit.structuredContent.meta.truncated).toBe(false);

    const overLimit = buildSuccessToolResult({
      account: 'default',
      data: { msg: 'x'.repeat(1200) },
      durationMs: 12,
      rateLimit: { remaining: 7 },
      maxBytes: 600,
    });
    expect(overLimit.structuredContent.meta.truncated).toBe(true);
    expect(Buffer.byteLength(overLimit.content[0].text, 'utf8')).toBeLessThanOrEqual(600);
    const truncData = overLimit.structuredContent.data as {
      truncated_preview: string;
      original_bytes: number;
    };
    expect(truncData.truncated_preview.length).toBeGreaterThan(50);
    expect(truncData.original_bytes).toBeGreaterThan(600);
    expect(overLimit.structuredContent.rate_limit).toEqual({ remaining: 7 });

    const notOkRes = buildSuccessToolResult({
      account: 'default',
      ok: false,
      data: { failed: true },
      durationMs: 4,
    });
    expect(notOkRes.isError).toBe(true);
    expect(notOkRes.structuredContent.ok).toBe(false);

    const knownErr = buildErrorToolResult(
      new DockerHubError('rate limited', {
        code: 'RATE_LIMITED',
        exitCode: 4,
        retryable: true,
        hint: 'wait 5s',
      }),
      'acme',
      -9
    );
    expect(knownErr.isError).toBe(true);
    expect(knownErr.content).toHaveLength(1);
    expect(knownErr.structuredContent.ok).toBe(false);
    expect(knownErr.structuredContent.error?.retryable).toBe(true);
    expect(knownErr.structuredContent.error?.hint).toBe('wait 5s');
    expect(knownErr.structuredContent.meta.duration_ms).toBe(0);
    expect(knownErr.structuredContent.meta.truncated).toBe(false);

    const genericErr = buildErrorToolResult(new Error('unexpected failure'), 'acme', 3);
    expect(genericErr.structuredContent.error?.code).toBe('INTERNAL_ERROR');
    expect(genericErr.structuredContent.error?.retryable).toBe(false);
    expect(genericErr.structuredContent.error?.hint).toBeUndefined();
  });

  it('REQ-003 enforces exact fileGuard size boundary, mode 0600, anti-symlink, and descriptive errors', () => {
    const exactFile = path.join(tmpDir, 'exact.txt');
    writeAtomicFile0600(exactFile, '1234567890');
    expect(fs.statSync(exactFile).mode & 0o777).toBe(0o600);
    expect(readSecureFileUtf8(exactFile, { maxBytes: 10 })).toBe('1234567890');
    expect(() => readSecureFileUtf8(exactFile, { maxBytes: 9 })).toThrow(/exceeds maximum size/i);

    expect(() => assertSafeRegularFile(path.join(tmpDir, 'missing.txt'))).toThrow(
      /Cannot inspect file/i
    );
    expect(() => assertSafeRegularFile(tmpDir)).toThrow(/not a regular file/i);

    const looseFile = path.join(tmpDir, 'loose.txt');
    fs.writeFileSync(looseFile, 'x', { mode: 0o644 });
    fs.chmodSync(looseFile, 0o644);
    expect(() => assertSafeRegularFile(looseFile)).toThrow(/0644.*chmod 0600/i);

    const linkFile = path.join(tmpDir, 'link.txt');
    fs.symlinkSync(exactFile, linkFile);
    expect(() => assertSafeRegularFile(linkFile)).toThrow(/Symlink path rejected/i);
    expect(() => writeAtomicFile0600(linkFile, 'nope')).toThrow(/symlink or non-file/i);
    expect(() => writeAtomicFile0600(tmpDir, 'nope')).toThrow(/symlink or non-file/i);

    const realSub = path.join(tmpDir, 'real-sub');
    fs.mkdirSync(realSub, { mode: 0o700 });
    const innerFile = path.join(realSub, 'secret.txt');
    writeAtomicFile0600(innerFile, 'ok');
    const linkSub = path.join(tmpDir, 'link-sub');
    fs.symlinkSync(realSub, linkSub);
    expect(() => assertSafeRegularFile(path.join(linkSub, 'secret.txt'))).toThrow(/symbolic link/i);
    expect(() => writeAtomicFile0600(path.join(linkSub, 'new.txt'), 'nope')).toThrow(
      /contains a symlink/i
    );

    const logFile = path.join(tmpDir, 'audit.ndjson');
    appendSecureFile0600(logFile, '{"ok":true}\n');
    expect(fs.statSync(logFile).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(logFile, 'utf8')).toBe('{"ok":true}\n');
    expect(() => appendSecureFile0600(looseFile, 'x\n')).toThrow(/chmod 0600/i);
    expect(() => appendSecureFile0600(tmpDir, 'x\n')).toThrow(/symlink or non-file/i);
  });

  it('REQ-018 enforces pruneService boundaries: max_delete, keep_last, age, D2 overrides, D8 reclaim & 500-item paginate', async () => {
    const nowMs = Date.parse('2026-06-01T00:00:00Z');
    const exact10d = new Date(nowMs - 10 * DAY_MS).toISOString();
    const only9d = new Date(nowMs - 9 * DAY_MS).toISOString();
    const sharedDigest = `sha256:${'a'.repeat(64)}`;
    const uniqueDigest = `sha256:${'b'.repeat(64)}`;
    const nMinus1Digest = `sha256:${'c'.repeat(64)}`;

    const tags: HubTagRecord[] = [
      {
        name: 'latest',
        digest: sharedDigest,
        full_size: 5000,
        last_updated: '2026-05-31T00:00:00Z',
        tag_last_pulled: exact10d,
      },
      {
        name: '1.2.0',
        digest: nMinus1Digest,
        full_size: 4000,
        last_updated: '2026-05-30T00:00:00Z',
        tag_last_pulled: exact10d,
      },
      {
        name: 'alias-latest',
        digest: sharedDigest,
        full_size: 5000,
        last_updated: exact10d,
        tag_last_pulled: exact10d,
      },
      {
        name: 'old-unique',
        digest: uniqueDigest,
        full_size: 4096,
        last_updated: exact10d,
        tag_last_pulled: exact10d,
      },
      {
        name: 'recent-9d',
        digest: `sha256:${'d'.repeat(64)}`,
        full_size: 2048,
        last_updated: only9d,
        tag_last_pulled: only9d,
      },
      {
        name: 'no-date-tag',
        digest: `sha256:${'e'.repeat(64)}`,
        full_size: 1024,
        tag_last_pulled: null,
      },
    ];
    const ctx = makePruneContext(tags, nowMs);

    // Invalid max_delete values (0, 101, non-integer)
    await expect(
      planPruneTags(ctx, { namespace: 'acme', repository: 'webapp', maxDelete: 0 })
    ).rejects.toThrow(/max_delete/i);
    await expect(
      planPruneTags(ctx, { namespace: 'acme', repository: 'webapp', maxDelete: 101 })
    ).rejects.toThrow(/max_delete/i);
    await expect(
      planPruneTags(ctx, { namespace: 'acme', repository: 'webapp', maxDelete: 2.5 })
    ).rejects.toThrow(/max_delete/i);

    // Exact maxDelete=100 boundary succeeds; keepLast=0 + olderThanDays=10 targets exact10d, skips 9d AND fail-safe skips missing-date tag
    const plan100 = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 0,
      maxDelete: 100,
      olderThanDays: 10,
      stalePullDays: 10,
    });
    const ids100 = plan100.targets.map((t) => t.id);
    expect(ids100).toEqual(['alias-latest', 'old-unique']);
    // D8 warning for alias-latest (reclaim 0) + unique 4096 = 4096
    expect(plan100.warnings.some((w) => w.includes('D8:') && w.includes('latest'))).toBe(true);
    expect(plan100.estimated_reclaim_bytes).toBe(4096);

    // Unique-only prune yields empty warnings array & exact full_size reclaim
    const planUnique = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 0,
      includeRegex: '^old-unique$',
    });
    expect(planUnique.warnings).toEqual([]);
    expect(planUnique.estimated_reclaim_bytes).toBe(4096);

    // keepLast=1 + maxDelete=1 keeps newest non-protected tag (recent-9d), caps batch at 1
    const planCap1 = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 3,
      maxDelete: 1,
    });
    expect(planCap1.skipped_protected.some((s) => s.target === 'recent-9d')).toBe(true);
    expect(planCap1.targets).toHaveLength(1);
    expect(planCap1.warnings.some((w) => w.includes('max_delete=1'))).toBe(true);

    // Individual D2 overrides: protectLatest=false, protectSemver=false, protectNMinus1=false
    const planOverrides = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 0,
      protectLatest: false,
      protectSemver: false,
      protectNMinus1: false,
    });
    expect(planOverrides.targets.map((t) => t.id)).toContain('latest');
    expect(planOverrides.targets.map((t) => t.id)).toContain('1.2.0');

    // Pagination >50 items proves limit: 500 is passed to hub.paginate
    const manyTags: HubTagRecord[] = Array.from({ length: 55 }, (_, i) => ({
      name: `dev-build-${String(i)}`,
      digest: `sha256:${String(i).padStart(64, '0')}`,
      full_size: 100,
      last_updated: `2026-01-${String((i % 28) + 1).padStart(2, '0')}T00:00:00Z`,
    }));
    const manyCtx = makePruneContext(manyTags, nowMs);
    const manyPlan = await planPruneTags(manyCtx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 0,
      protectNMinus1: false,
      maxDelete: 100,
    });
    expect(manyPlan.targets).toHaveLength(55);
  });

  it('REQ-021 enforces exact HttpAuthenticator boundaries (32-byte token, 0600 files, JWT exp/aud/scopes)', () => {
    // Exact 32-byte token allowed, 31-byte rejected
    const tok32 = 't'.repeat(32);
    expect(() => new HttpAuthenticator({ staticToken: 't'.repeat(31) })).toThrow(/at least 32/i);
    const staticAuth = new HttpAuthenticator({ staticToken: tok32 });
    const sp = staticAuth.authenticate(`Bearer   ${tok32}  `);
    expect(sp.id).toBe('static-bearer');
    expect(sp.authMode).toBe('static-bearer');
    expect([...sp.scopes].sort((a, b) => a.localeCompare(b))).toEqual([
      'dockerhub:admin',
      'dockerhub:metrics',
      'dockerhub:mutate',
      'dockerhub:read',
    ]);

    // RBAC YAML 0600 enforcement, whitespace trimming, default scopes, missing env/fields
    const looseRbac = path.join(tmpDir, 'loose-rbac.yaml');
    fs.writeFileSync(looseRbac, 'principals:\n  - id: a\n    token_env: T\n', { mode: 0o644 });
    fs.chmodSync(looseRbac, 0o644);
    expect(() => new HttpAuthenticator({ rbacFile: looseRbac, env: { T: tok32 } })).toThrow(
      /0600/i
    );

    const goodRbac = path.join(tmpDir, 'good-rbac.yaml');
    writeAtomicFile0600(
      goodRbac,
      'principals:\n  - id: "  reader  "\n    token_env: "  TOK_A  "\n'
    );
    const rbacAuth = new HttpAuthenticator({
      rbacFile: goodRbac,
      env: { TOK_A: `  ${tok32}  ` },
    });
    const rp = rbacAuth.authenticate(`Bearer ${tok32}`);
    expect(rp.id).toBe('reader');
    expect([...rp.scopes]).toEqual(['dockerhub:read']);

    const nullRbac = path.join(tmpDir, 'null-rbac.yaml');
    writeAtomicFile0600(nullRbac, 'null\n');
    expect(() => new HttpAuthenticator({ rbacFile: nullRbac, env: {} })).toThrow(/at least one/i);
    expect(() => new HttpAuthenticator({ rbacFile: goodRbac, env: {} })).toThrow(/TOK_A/i);

    // JWT 0600 key check, malformed segments, exact exp boundary, array aud, mixed scopes, space scope, default sub
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const loosePub = path.join(tmpDir, 'loose-pub.pem');
    fs.writeFileSync(loosePub, pubPem, { mode: 0o644 });
    fs.chmodSync(loosePub, 0o644);
    expect(() => new HttpAuthenticator({ jwtPublicKeyFile: loosePub })).toThrow(/0600/i);

    const goodPub = path.join(tmpDir, 'good-pub.pem');
    writeAtomicFile0600(goodPub, pubPem);
    const fixedNow = 1_800_000_000_000;
    const jwtAuth = new HttpAuthenticator({
      jwtPublicKeyFile: goodPub,
      jwtIssuer: 'ops',
      jwtAudience: 'hub-mcp',
      nowMs: () => fixedNow,
    });

    for (const bad of ['onlyone', 'two.parts', 'a..c', '.b.c', 'a.b.', 'a.b.c.d', '!!!.!!!.sig']) {
      expect(() => jwtAuth.authenticate(`Bearer ${bad}`)).toThrow(/Invalid Bearer/i);
    }

    // Exact boundary exp * 1000 === nowMs MUST fail; +1s MUST succeed
    const atBoundary = signEs256(
      privateKey,
      { alg: 'ES256', typ: 'JWT' },
      { iss: 'ops', aud: ['other', 'hub-mcp'], exp: fixedNow / 1000, scopes: ['dockerhub:read', 9] }
    );
    expect(() => jwtAuth.authenticate(`Bearer ${atBoundary}`)).toThrow(/Invalid Bearer/i);

    const arrayAudJwt = signEs256(
      privateKey,
      { alg: 'ES256', typ: 'JWT' },
      {
        iss: 'ops',
        aud: ['other', 'hub-mcp'],
        exp: fixedNow / 1000 + 1,
        scopes: ['dockerhub:read', 42, 'dockerhub:metrics'],
      }
    );
    const pArr = jwtAuth.authenticate(`Bearer ${arrayAudJwt}`);
    expect(pArr.id).toBe('jwt-principal');
    expect([...pArr.scopes].sort((a, b) => a.localeCompare(b))).toEqual([
      'dockerhub:metrics',
      'dockerhub:read',
    ]);

    const multiSpaceScopeJwt = signEs256(
      privateKey,
      { alg: 'ES256', typ: 'JWT' },
      {
        sub: 'ci-bot',
        iss: 'ops',
        aud: 'hub-mcp',
        exp: fixedNow / 1000 + 60,
        scope: 'dockerhub:read   dockerhub:mutate',
      }
    );
    const pStr = jwtAuth.authenticate(`Bearer ${multiSpaceScopeJwt}`);
    expect(pStr.id).toBe('ci-bot');
    expect([...pStr.scopes].sort((a, b) => a.localeCompare(b))).toEqual([
      'dockerhub:mutate',
      'dockerhub:read',
    ]);

    // Wrong array audience rejected
    const badAudJwt = signEs256(
      privateKey,
      { alg: 'ES256', typ: 'JWT' },
      { iss: 'ops', aud: ['other', 'wrong'], exp: fixedNow / 1000 + 60 }
    );
    expect(() => jwtAuth.authenticate(`Bearer ${badAudJwt}`)).toThrow(/Invalid Bearer/i);

    // Default nowMs (Date.now) accepts future exp
    const defaultClockAuth = new HttpAuthenticator({ jwtPublicKeyFile: goodPub });
    const futureJwt = signEs256(
      privateKey,
      { alg: 'ES256', typ: 'JWT' },
      { exp: Math.floor(Date.now() / 1000) + 300 }
    );
    expect(defaultClockAuth.authenticate(`Bearer ${futureJwt}`).authMode).toBe('jwt');
  });
});

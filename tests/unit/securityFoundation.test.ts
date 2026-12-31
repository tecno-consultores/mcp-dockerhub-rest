// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuditLogger } from '../../src/security/auditLog.js';
import {
  configError,
  DockerHubError,
  securityError,
  validationError,
} from '../../src/security/errors.js';
import {
  appendSecureFile0600,
  assertNoCleartextSecrets,
  assertSafeRegularFile,
  readSecureFileUtf8,
  writeAtomicFile0600,
} from '../../src/security/fileGuard.js';
import { matchesCidr } from '../../src/security/ipRange.js';
import { resolveConfinedPath } from '../../src/security/pathConfinement.js';
import { redactErrorMessage, redactString, redactValue } from '../../src/security/redactor.js';
import {
  assertAllowedOutboundUrl,
  assertPublicHostname,
  isPrivateIpv4,
  isPrivateIpv6,
  isPrivateOrReservedIp,
  safeFetch,
} from '../../src/security/ssrfGuard.js';
import {
  sanitizePromptText,
  validateDigest,
  validateGroupId,
  validateNamespace,
  validateReference,
  validateRepository,
  validateRepoSlug,
  validateSafeRegex,
  validateTag,
  validateUuid,
  validateWebhookSlug,
  validateWebhookUrl,
} from '../../src/security/validators.js';

describe('Wave 1 Security Foundation (REQ-003, REQ-004, REQ-005, REQ-006)', () => {
  let tmpDir: string;

  beforeEach(() => {
    const base = fs.realpathSync(os.tmpdir());
    tmpDir = fs.mkdtempSync(path.join(base, 'mcp-dh-sec-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('REQ-003 enforces 0600 permissions, anti-symlink, atomic writes, and secure NDJSON append', () => {
    const target = path.join(tmpDir, 'secret.yaml');
    writeAtomicFile0600(target, 'version: 1\n');
    expect(readSecureFileUtf8(target)).toBe('version: 1\n');
    expect(assertSafeRegularFile(target, { requireMode0600: false })).toBe(target);

    // Unsafe mode 0644 rejected with exit code 6
    fs.chmodSync(target, 0o644);
    expect(() => readSecureFileUtf8(target)).toThrowError(DockerHubError);
    try {
      readSecureFileUtf8(target);
    } catch (err) {
      expect((err as DockerHubError).exitCode).toBe(6);
      expect((err as DockerHubError).code).toBe('FILE_PERMISSION_ERROR');
    }

    // Oversized file rejected
    fs.chmodSync(target, 0o600);
    expect(() => readSecureFileUtf8(target, { maxBytes: 4 })).toThrowError(DockerHubError);

    // Symlink rejected on read and write
    const linkPath = path.join(tmpDir, 'link.yaml');
    fs.symlinkSync(target, linkPath);
    expect(() => readSecureFileUtf8(linkPath)).toThrowError(/Symlink/);
    expect(() => writeAtomicFile0600(linkPath, 'nope')).toThrowError(/symlink/);

    // Directory symlink traversal rejected
    const realSub = path.join(tmpDir, 'real-sub');
    fs.mkdirSync(realSub, { mode: 0o700 });
    const innerFile = path.join(realSub, 'cfg.yaml');
    writeAtomicFile0600(innerFile, 'ok: true\n');
    const dirLink = path.join(tmpDir, 'dir-link');
    fs.symlinkSync(realSub, dirLink);
    expect(() => readSecureFileUtf8(path.join(dirLink, 'cfg.yaml'))).toThrowError(/canonical/);
    expect(() => writeAtomicFile0600(path.join(dirLink, 'out.yaml'), 'x')).toThrowError(/symlink/);

    // Non-file and missing path rejected
    expect(() => readSecureFileUtf8(realSub)).toThrowError(/not a regular file/);
    expect(() => readSecureFileUtf8(path.join(tmpDir, 'missing.yaml'))).toThrowError(
      /Cannot inspect/
    );

    // Append secure file + AuditLogger
    const auditPath = path.join(tmpDir, 'audit.ndjson');
    const pat = 'dckr_' + 'pat_' + 'fake_audit_token_99999';
    const logger = new AuditLogger(auditPath);
    const rec = logger.record({
      event: 'test.event',
      account: 'acme',
      actor: 'tester',
      action: 'prune',
      outcome: 'ALLOW',
      details: { token: pat, note: `used ${pat}` },
    });
    expect(rec.details?.['token']).toBe('[REDACTED]');
    expect(String(rec.details?.['note'])).not.toContain(pat);
    const rawAudit = fs.readFileSync(auditPath, 'utf8');
    expect(rawAudit).not.toContain(pat);
    appendSecureFile0600(auditPath, '{"extra":true}\n');
    expect(fs.statSync(auditPath).mode & 0o077).toBe(0);

    // No-op audit logger without filePath
    const noopLogger = new AuditLogger();
    expect(noopLogger.record({ event: 'noop', outcome: 'DENY' }).outcome).toBe('DENY');
  });

  it('REQ-004 validates namespaces, repositories, tags, digests, UUIDs, ReDoS-safe regexes, webhook URLs, and SEC-17 prompt text', () => {
    expect(validateNamespace('acme-org.1')).toBe('acme-org.1');
    expect(() => validateNamespace('BAD_NS')).toThrowError(DockerHubError);
    expect(() => validateNamespace('a..b')).toThrowError(DockerHubError);

    expect(validateRepository('base-ops_11x.app')).toBe('base-ops_11x.app');
    expect(() => validateRepository('Bad/Repo')).toThrowError(DockerHubError);
    expect(() => validateRepository('')).toThrowError(DockerHubError);

    expect(validateRepoSlug('acme/webapp')).toEqual({ namespace: 'acme', repository: 'webapp' });
    expect(() => validateRepoSlug('invalid-slug')).toThrowError(DockerHubError);

    expect(validateTag('v1.2.3-rc_1')).toBe('v1.2.3-rc_1');
    expect(() => validateTag('.leading-dot')).toThrowError(DockerHubError);

    const validDigest = `sha256:${'a'.repeat(64)}`;
    expect(validateDigest(validDigest)).toBe(validDigest);
    expect(() => validateDigest('sha256:short')).toThrowError(DockerHubError);

    expect(validateReference(validDigest)).toBe(validDigest);
    expect(validateReference('latest')).toBe('latest');

    expect(validateUuid('11111111-1111-4111-8111-111111111111')).toBe(
      '11111111-1111-4111-8111-111111111111'
    );
    expect(() => validateUuid('not-a-uuid')).toThrowError(DockerHubError);

    // Safe regexes pass (including lazy quantifiers), ReDoS patterns & lookbehinds rejected
    expect(validateSafeRegex('^v?[0-9]+\\.[0-9]+\\.[0-9]+$').test('v1.2.3')).toBe(true);
    expect(validateSafeRegex('^(dev|pr)-[a-z0-9]+$').test('dev-123')).toBe(true);
    expect(validateSafeRegex('^v.*?$').test('v1.2.3')).toBe(true);
    expect(validateSafeRegex('^a+?$').test('aaa')).toBe(true);
    expect(validateSafeRegex('^a{1,3}?$').test('aa')).toBe(true);
    expect(validateSafeRegex('^[a-z\\]]+$').test('a]b')).toBe(true);
    expect(() => validateSafeRegex('')).toThrowError(DockerHubError);
    expect(() => validateSafeRegex('a'.repeat(257))).toThrowError(DockerHubError);
    expect(() => validateSafeRegex('(a+)+$')).toThrowError(/Nested quantified/);
    expect(() => validateSafeRegex('((a+))+')).toThrowError(/Nested quantified/);
    expect(() => validateSafeRegex('(a|aa)+$')).toThrowError(/alternated/i);
    expect(() => validateSafeRegex('a++')).toThrowError(/Adjacent/);
    expect(() => validateSafeRegex('(a)\\1')).toThrowError(/backreferences/);
    expect(() => validateSafeRegex('(?=foo)bar')).toThrowError(/lookarounds/);
    expect(() => validateSafeRegex('(?<=foo)bar')).toThrowError(/lookarounds/);
    expect(() => validateSafeRegex('(?<!foo)bar')).toThrowError(/lookarounds/);
    expect(() => validateSafeRegex('[unterminated')).toThrowError(/Invalid regular expression/);

    // Webhook slugs & group IDs
    expect(validateWebhookSlug('ci-notify_1.0')).toBe('ci-notify_1.0');
    expect(() => validateWebhookSlug('../evil')).toThrowError(DockerHubError);
    expect(() => validateWebhookSlug('')).toThrowError(DockerHubError);
    expect(validateGroupId(10)).toBe(10);
    expect(() => validateGroupId(0)).toThrowError(DockerHubError);
    expect(() => validateGroupId(1.5)).toThrowError(DockerHubError);

    // Cleartext secret detection (keys AND values)
    const samplePat = 'dckr_' + 'pat_' + 'abcdefghijklmnopqrstuvwxyz12';
    expect(() => assertNoCleartextSecrets({ note: samplePat }, 'test')).toThrowError(/Cleartext/);
    expect(() => assertNoCleartextSecrets({ token: 'plain' }, 'test')).toThrowError(/Cleartext/);
    expect(() => assertNoCleartextSecrets({ safe: 'hello' }, 'test')).not.toThrow();

    // Path confinement (DOCKERHUB_DATA_DIR & HTTP fail-closed)
    const dataDir = path.join(tmpDir, 'confined-data');
    fs.mkdirSync(dataDir, { mode: 0o700 });
    expect(() =>
      resolveConfinedPath(path.join(tmpDir, 'a.sarif'), { isHttp: true, write: true })
    ).toThrowError(/DOCKERHUB_DATA_DIR/);
    expect(() =>
      resolveConfinedPath(path.join(dataDir, 'a.sarif'), {
        dataDir,
        isHttp: true,
        write: true,
        principalHasMutate: false,
      })
    ).toThrowError(/dockerhub:mutate/);
    expect(
      resolveConfinedPath('sub/out.sarif', {
        dataDir,
        isHttp: true,
        write: true,
        principalHasMutate: true,
      })
    ).toBe(path.join(dataDir, 'sub', 'out.sarif'));
    expect(() =>
      resolveConfinedPath(path.join(dataDir, '..', 'escape.sarif'), {
        dataDir,
        isHttp: false,
        write: true,
      })
    ).toThrowError(/escapes configured DOCKERHUB_DATA_DIR/);
    const outsideDir = path.join(tmpDir, 'outside');
    fs.mkdirSync(outsideDir, { mode: 0o700 });
    const escapeLink = path.join(dataDir, 'escape-link');
    fs.symlinkSync(outsideDir, escapeLink);
    expect(() =>
      resolveConfinedPath(path.join(escapeLink, 'leak.json'), {
        dataDir,
        isHttp: false,
        write: true,
      })
    ).toThrowError(/symlink outside DOCKERHUB_DATA_DIR/);

    // Webhook URLs
    expect(validateWebhookUrl('https://hooks.example.org/path').hostname).toBe('hooks.example.org');
    expect(() => validateWebhookUrl('not a url')).toThrowError(DockerHubError);
    expect(() => validateWebhookUrl('http://hooks.example.org/path')).toThrowError(/https/);
    expect(() => validateWebhookUrl('https://user:pass@hooks.example.org/path')).toThrowError(
      /userinfo/
    );

    // SEC-17 prompt text sanitization
    const dirty = 'Hello\u202EWorld\u200B\u0000\u0085 \uFEFF  test';
    expect(sanitizePromptText(dirty)).toBe('HelloWorld test');
    expect(sanitizePromptText('abcdefghij', 5)).toBe('abcde');

    // Error helpers coverage
    expect(validationError('bad', 'fix it').hint).toBe('fix it');
    expect(configError('cfg', 'check env').exitCode).toBe(2);
    expect(securityError('SECURITY_ERROR', 'denied', 'nope').exitCode).toBe(6);
  });

  it('REQ-005 recursively redacts secrets fail-closed and throws TypeError on non-JSON objects', () => {
    const fakePat = 'dckr_' + 'pat_' + 'fake_redactor_0123456789';
    const fakeOat = 'dckr_' + 'oat_' + 'fake_redactor_9876543210';
    const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sigValue1234567890';
    const input = {
      ok: true,
      count: 2,
      empty: null,
      undef: undefined,
      token: fakePat,
      nested: {
        password: 'dummy-password-value',
        webhook_secret: 'dummy-wh-secret',
        url: `https://alice:dummyPass@hooks.example.org/cb?token=${fakePat}&ok=1`,
        header: `Bearer ${fakeJwt}`,
        basic: 'Basic ZHVtbXk6cGFzcw==',
        list: [fakeOat, 'safe-value'],
      },
    };
    const copyBefore = JSON.stringify(input);
    const out = redactValue(input);
    expect(JSON.stringify(input)).toBe(copyBefore); // non-mutating
    expect(out.token).toBe('[REDACTED]');
    expect(out.nested.password).toBe('[REDACTED]');
    expect(out.nested.webhook_secret).toBe('[REDACTED]');
    expect(out.nested.url).toBe('https://[REDACTED]@hooks.example.org/cb?token=[REDACTED]&ok=1');
    expect(out.nested.header).toBe('Bearer [REDACTED]');
    expect(out.nested.basic).toBe('Basic [REDACTED]');
    expect(out.nested.list[0]).toBe('[REDACTED]');
    expect(out.nested.list[1]).toBe('safe-value');

    expect(redactString(`leak ${fakeJwt}`)).toBe('leak [REDACTED]');
    expect(redactErrorMessage(new Error(`failed with ${fakePat}`))).toBe('failed with [REDACTED]');
    expect(redactErrorMessage(`raw ${fakeOat}`)).toBe('raw [REDACTED]');

    // Fail-closed TypeError for non-plain objects / non-JSON values / circular refs
    expect(() => redactValue(new Date())).toThrowError(TypeError);
    expect(() => redactValue(new Map())).toThrowError(TypeError);
    expect(() => redactValue(() => 1)).toThrowError(TypeError);
    expect(() => redactValue(Symbol('s'))).toThrowError(TypeError);
    expect(() => redactValue(10n)).toThrowError(TypeError);

    const cyclicObj: Record<string, unknown> = {};
    cyclicObj['self'] = cyclicObj;
    expect(() => redactValue(cyclicObj)).toThrowError(TypeError);

    const cyclicArr: unknown[] = [];
    cyclicArr.push(cyclicArr);
    expect(() => redactValue(cyclicArr)).toThrowError(TypeError);
  });

  it('REQ-006 enforces HTTPS :443 allowlist, anti-SSRF IP/DNS checks, redirects, body caps, and offline mode', async () => {
    const publicV4 = '93.184.216.34';
    const publicV6 = '2606:2800:220:1:248:1893:25c8:1946';

    // IPv4 / IPv6 private & reserved checks (including TEST-NET, doc prefix, IPv4-mapped hex, NAT64)
    expect(isPrivateIpv4('10.0.0.1')).toBe(true);
    expect(isPrivateIpv4('127.0.0.1')).toBe(true);
    expect(isPrivateIpv4('169.254.169.254')).toBe(true);
    expect(isPrivateIpv4('172.16.5.1')).toBe(true);
    expect(isPrivateIpv4('192.168.1.1')).toBe(true);
    expect(isPrivateIpv4('100.64.0.1')).toBe(true);
    expect(isPrivateIpv4('198.18.0.1')).toBe(true);
    expect(isPrivateIpv4('192.0.0.1')).toBe(true);
    expect(isPrivateIpv4('192.0.2.1')).toBe(true);
    expect(isPrivateIpv4('198.51.100.1')).toBe(true);
    expect(isPrivateIpv4('203.0.113.10')).toBe(true);
    expect(isPrivateIpv4('224.0.0.1')).toBe(true);
    expect(isPrivateIpv4('invalid')).toBe(true);
    expect(isPrivateIpv4(publicV4)).toBe(false);

    expect(isPrivateIpv6('::1')).toBe(true);
    expect(isPrivateIpv6('::')).toBe(true);
    expect(isPrivateIpv6('fc00::1')).toBe(true);
    expect(isPrivateIpv6('fd12::1')).toBe(true);
    expect(isPrivateIpv6('fe80::1')).toBe(true);
    expect(isPrivateIpv6('fec0::1')).toBe(true);
    expect(isPrivateIpv6('ff02::1')).toBe(true);
    expect(isPrivateIpv6('2001:db8::1')).toBe(true);
    expect(isPrivateIpv6('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateIpv6('::ffff:7f00:1')).toBe(true);
    expect(isPrivateIpv6('::ffff:a9fe:a9fe')).toBe(true);
    expect(isPrivateIpv6('::127.0.0.1')).toBe(true);
    expect(isPrivateIpv6('64:ff9b::7f00:1')).toBe(true);
    expect(isPrivateIpv6('64:ff9b:1::1')).toBe(true);
    expect(isPrivateIpv6(`::ffff:${publicV4}`)).toBe(false);
    expect(isPrivateIpv6(publicV6)).toBe(false);
    expect(isPrivateIpv6('not:valid:::ipv6')).toBe(true);

    // URL-normalized IPv4-mapped IPv6 literal must be blocked
    const mappedLoopbackUrl = new URL('https://[::ffff:127.0.0.1]/hook');
    expect(isPrivateOrReservedIp(mappedLoopbackUrl.hostname.replace(/^\[|\]$/g, ''))).toBe(true);
    await expect(assertPublicHostname(mappedLoopbackUrl.hostname)).rejects.toThrowError(
      /Private\/reserved IP/
    );

    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('not-an-ip')).toBe(true);
    expect(isPrivateOrReservedIp(publicV4)).toBe(false);
    expect(isPrivateOrReservedIp(publicV6)).toBe(false);

    // CIDR matching (IPv4, mapped IPv6, native IPv6)
    expect(matchesCidr('10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(matchesCidr('::ffff:7f00:1', '127.0.0.1/32')).toBe(true);
    expect(matchesCidr('fd12:3456::1', 'fc00::/7')).toBe(true);
    expect(matchesCidr('2606:2800:220:1::1', '2606:2800::/32')).toBe(true);
    expect(matchesCidr('2606:2800:220:1::1', '::/0')).toBe(true);
    expect(matchesCidr('2606:2800:220:1::1', 'fc00::/7')).toBe(false);
    expect(matchesCidr('2606:2800:220:1::1', 'fc00::/129')).toBe(false);
    expect(matchesCidr('bad-ip', 'bad-cidr')).toBe(false);

    // URL allowlist
    expect(assertAllowedOutboundUrl('https://hub.docker.com/v2/', 'hub').hostname).toBe(
      'hub.docker.com'
    );
    expect(
      assertAllowedOutboundUrl(
        'https://registry.npmjs.org/@sinfallas/mcp-dockerhub-rest/latest',
        'npm-update'
      ).hostname
    ).toBe('registry.npmjs.org');
    expect(
      assertAllowedOutboundUrl('https://cdn.cloudflare.docker.com/blob', 'oci-blob').hostname
    ).toBe('cdn.cloudflare.docker.com');
    expect(
      assertAllowedOutboundUrl('https://production.cloudfront.docker.com/blob', 'oci-blob').hostname
    ).toBe('production.cloudfront.docker.com');
    expect(
      assertAllowedOutboundUrl('https://cdn.cloudfront.docker.com/blob', 'oci-blob').hostname
    ).toBe('cdn.cloudfront.docker.com');
    expect(() =>
      assertAllowedOutboundUrl('https://evil-cloudfront.docker.com/blob', 'oci-blob')
    ).toThrowError(/not allowlisted/);
    expect(() =>
      assertAllowedOutboundUrl('https://evil.cloudfront.net/blob', 'oci-blob')
    ).toThrowError(/not allowlisted/);
    expect(assertAllowedOutboundUrl('https://hooks.example.org/cb', 'webhook').hostname).toBe(
      'hooks.example.org'
    );
    expect(() => assertAllowedOutboundUrl('not-a-url', 'hub')).toThrowError(DockerHubError);
    expect(() => assertAllowedOutboundUrl('http://hub.docker.com/v2/', 'hub')).toThrowError(
      /HTTPS :443/
    );
    expect(() => assertAllowedOutboundUrl('https://hub.docker.com:8443/v2/', 'hub')).toThrowError(
      /HTTPS :443/
    );
    expect(() => assertAllowedOutboundUrl('https://evil.example.com/v2/', 'hub')).toThrowError(
      /not allowlisted/
    );
    expect(() => assertAllowedOutboundUrl('https://localhost/cb', 'webhook')).toThrowError(
      /not allowlisted/
    );

    // DNS checks
    await expect(assertPublicHostname('127.0.0.1')).rejects.toThrowError(/Private\/reserved IP/);
    await expect(assertPublicHostname(publicV4)).resolves.toBeUndefined();
    await expect(assertPublicHostname(publicV6)).resolves.toBeUndefined();
    await expect(
      assertPublicHostname('hub.docker.com', async () => [{ address: '169.254.169.254' }])
    ).rejects.toThrowError(/DNS resolution/);
    await expect(assertPublicHostname('hub.docker.com', async () => [])).rejects.toThrowError(
      /DNS resolution/
    );

    // Offline mode fails closed with 0 egress
    let fetchCalled = false;
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          offline: true,
          fetchFn: async () => {
            fetchCalled = true;
            return new Response('ok');
          },
        }
      )
    ).rejects.toMatchObject({ code: 'OFFLINE_MODE_ACTIVE' });
    expect(fetchCalled).toBe(false);

    // Valid fetch + cross-origin redirect strips Authorization + redirect limit + body cap + network error
    const publicDns = async () => [{ address: publicV4 }];
    let hopCount = 0;
    let secondHopAuth: string | null = 'sentinel';
    const okRes = await safeFetch(
      'https://registry-1.docker.io/v2/acme/webapp/blobs/sha256:' + 'a'.repeat(64),
      { method: 'GET', headers: { authorization: 'Bearer secret-oci-tok', cookie: 'a=b' } },
      {
        purpose: 'oci',
        dnsResolver: publicDns,
        fetchFn: async (_url, init) => {
          hopCount += 1;
          if (hopCount === 1) {
            return new Response(null, {
              status: 307,
              headers: { location: 'https://production.cloudflare.docker.com/blob-1' },
            });
          }
          const h = new Headers(init?.headers);
          secondHopAuth = h.get('authorization');
          expect(h.get('cookie')).toBeNull();
          return new Response('{"ok":true}', { status: 200 });
        },
      }
    );
    expect(okRes.status).toBe(200);
    expect(okRes.bodyText).toBe('{"ok":true}');
    expect(secondHopAuth).toBeNull();

    // Cross-origin 307 redirect to Docker Hub CloudFront OCI blob CDN strips Authorization & Cookie
    let cfHop = 0;
    let cfSecondAuth: string | null = 'sentinel';
    const cfRes = await safeFetch(
      'https://registry-1.docker.io/v2/acme/webapp/blobs/sha256:' + 'b'.repeat(64),
      { method: 'GET', headers: { authorization: 'Bearer secret-oci-tok', cookie: 's=1' } },
      {
        purpose: 'oci',
        dnsResolver: publicDns,
        fetchFn: async (_url, init) => {
          cfHop += 1;
          if (cfHop === 1) {
            return new Response(null, {
              status: 307,
              headers: { location: 'https://production.cloudfront.docker.com/blob-cf' },
            });
          }
          const h = new Headers(init?.headers);
          cfSecondAuth = h.get('authorization');
          expect(h.get('cookie')).toBeNull();
          return new Response('{"cdn":"cloudfront"}', { status: 200 });
        },
      }
    );
    expect(cfRes.status).toBe(200);
    expect(cfRes.bodyText).toBe('{"cdn":"cloudfront"}');
    expect(cfSecondAuth).toBeNull();

    // Redirect to non-allowlisted host blocked
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          dnsResolver: publicDns,
          fetchFn: async () =>
            new Response(null, { status: 302, headers: { location: 'https://evil.example.net/' } }),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    // Redirect exceeding limit blocked
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          maxRedirects: 0,
          dnsResolver: publicDns,
          fetchFn: async () =>
            new Response(null, {
              status: 302,
              headers: { location: 'https://hub.docker.com/v2/next' },
            }),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    // Oversized Content-Length and oversized body blocked
    await expect(
      safeFetch(
        'https://registry.npmjs.org/@sinfallas/mcp-dockerhub-rest/latest',
        { method: 'GET' },
        {
          purpose: 'npm-update',
          dnsResolver: publicDns,
          fetchFn: async () =>
            new Response('tiny', { status: 200, headers: { 'content-length': '9999999' } }),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          maxBodyBytes: 4,
          dnsResolver: publicDns,
          fetchFn: async () => new Response('1234567890', { status: 200 }),
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    // Network failure mapped cleanly
    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          dnsResolver: publicDns,
          fetchFn: async () => {
            throw new Error('ECONNRESET');
          },
        }
      )
    ).rejects.toMatchObject({ code: 'NETWORK_ERROR', exitCode: 4 });
  });
});

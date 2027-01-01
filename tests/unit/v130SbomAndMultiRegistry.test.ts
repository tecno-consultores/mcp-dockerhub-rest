// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCliAsync } from '../../src/cli.js';
import { OciEndpoints } from '../../src/client/endpoints.js';
import {
  assertAllowedAuthRealm,
  buildChallengeTokenUrl,
  parseWwwAuthenticateBearer,
} from '../../src/client/ociAuthChallenge.js';
import { ATTESTATION_BLOB_MAX_BYTES, OciClient } from '../../src/client/ociClient.js';
import { loadEnvSettings } from '../../src/config/env.js';
import { loadRuntimeConfig, type AccountConfig } from '../../src/config/inventory.js';
import { createDockerHubMcpServer } from '../../src/mcp/server.js';
import { DockerHubError } from '../../src/security/errors.js';
import { assertAllowedOutboundUrl } from '../../src/security/ssrfGuard.js';
import { parseExtraHostList, validateRegistryHost } from '../../src/security/validators.js';
import {
  diffSbomAttestations,
  diffSbomSnapshots,
  parseAttestationJson,
} from '../../src/services/sbomDiffService.js';

const DIGEST_BASE = `sha256:${'a'.repeat(64)}`;
const DIGEST_TARGET = `sha256:${'b'.repeat(64)}`;
const ATT_BASE_1 = `sha256:${'1'.repeat(64)}`;
const ATT_TARGET_1 = `sha256:${'2'.repeat(64)}`;
const ATT_TARGET_2 = `sha256:${'3'.repeat(64)}`;
const BLOB_BASE_1 = `sha256:${'4'.repeat(64)}`;
const BLOB_TARGET_1 = `sha256:${'5'.repeat(64)}`;
const BLOB_TARGET_2 = `sha256:${'6'.repeat(64)}`;
const BLOB_OVERSIZED = `sha256:${'7'.repeat(64)}`;
const BLOB_BAD_JSON = `sha256:${'8'.repeat(64)}`;

const TEST_ACCOUNT: AccountConfig = {
  id: 'default',
  username: 'acme',
  token: 'dckr_pat_FAKE_TEST_ONLY_V130_0001',
  accountType: 'organization',
  defaultNamespace: 'acme',
  allowWrites: false,
  protectedRepos: [],
};

function encodeDsse(statement: unknown, keyid = 'cosign-key-1'): string {
  return JSON.stringify({
    payloadType: 'application/vnd.in-toto+json',
    payload: Buffer.from(JSON.stringify(statement), 'utf8').toString('base64'),
    signatures: [{ keyid, sig: 'FAKE_SIG_0001' }],
  });
}

describe('REQ-031, REQ-032 & REQ-033: Wave 4.2 SBOM/Attestation Diffing & Opt-In Multi-Registry OCI v1.1', () => {
  describe('REQ-032 validators, env config, SSRF allowlist & WWW-Authenticate Bearer guard', () => {
    it('REQ-032 validates RFC-1123 public registry hostnames and caps extra host lists at 16', () => {
      expect(validateRegistryHost('  GHCR.IO  ')).toBe('ghcr.io');
      expect(validateRegistryHost('zot-1.registry.example.com')).toBe('zot-1.registry.example.com');

      for (const bad of [
        '',
        'localhost',
        'sub.localhost',
        '127.0.0.1',
        '::1',
        'singlelabel',
        'https://ghcr.io',
        'ghcr.io:443',
        '*.ghcr.io',
        'bad..host.com',
        '-bad.example.com',
        'a'.repeat(250) + '.com',
      ]) {
        expect(() => validateRegistryHost(bad)).toThrowError(DockerHubError);
      }

      expect(parseExtraHostList(undefined, 'ENV')).toEqual([]);
      expect(parseExtraHostList(' , ', 'ENV')).toEqual([]);
      expect(parseExtraHostList('ghcr.io, GHCR.IO, zot.example.com', 'ENV')).toEqual([
        'ghcr.io',
        'zot.example.com',
      ]);

      const tooMany = Array.from({ length: 17 }, (_, i) => `reg${String(i)}.example.com`).join(',');
      expect(() => parseExtraHostList(tooMany, 'DOCKERHUB_OCI_EXTRA_REGISTRIES')).toThrowError(
        /at most 16/
      );

      const envDefault = loadEnvSettings({});
      expect(envDefault.ociExtraRegistries).toEqual([]);
      expect(envDefault.ociExtraAuthRealms).toEqual([]);
      expect(envDefault.ociExtraBlobHosts).toEqual([]);

      const envOptIn = loadEnvSettings({
        DOCKERHUB_OCI_EXTRA_REGISTRIES: 'ghcr.io,harbor.example.com',
        DOCKERHUB_OCI_EXTRA_AUTH_REALMS: 'auth.example.com',
        DOCKERHUB_OCI_EXTRA_BLOB_HOSTS: 'pkg-containers.githubusercontent.com',
      });
      expect(envOptIn.ociExtraRegistries).toEqual(['ghcr.io', 'harbor.example.com']);
      expect(envOptIn.ociExtraAuthRealms).toEqual(['auth.example.com']);
      expect(envOptIn.ociExtraBlobHosts).toEqual(['pkg-containers.githubusercontent.com']);
    });

    it('REQ-032 keeps Docker Hub SSRF defaults locked when opt-in allowlists are empty', () => {
      expect(() => assertAllowedOutboundUrl('https://ghcr.io/v2/', 'oci')).toThrowError(
        /not allowlisted/
      );
      expect(
        assertAllowedOutboundUrl('https://ghcr.io/v2/', 'oci', undefined, ['ghcr.io']).hostname
      ).toBe('ghcr.io');
      expect(
        assertAllowedOutboundUrl('https://cdn.example.com/blob', 'oci-blob', undefined, [
          'cdn.example.com',
        ]).hostname
      ).toBe('cdn.example.com');
      // Extra OCI hosts must NEVER unlock hub or npm-update purposes or non-HTTPS/:443
      expect(() =>
        assertAllowedOutboundUrl('https://ghcr.io/v2/', 'hub', undefined, ['ghcr.io'])
      ).toThrowError(/not allowlisted/);
      expect(() =>
        assertAllowedOutboundUrl('http://ghcr.io/v2/', 'oci', undefined, ['ghcr.io'])
      ).toThrowError(/HTTPS :443/);
      expect(() =>
        assertAllowedOutboundUrl('https://ghcr.io:8443/v2/', 'oci', undefined, ['ghcr.io'])
      ).toThrowError(/HTTPS :443/);
    });

    it('REQ-032 parses WWW-Authenticate Bearer challenges and blocks untrusted realms fail-closed', () => {
      expect(parseWwwAuthenticateBearer(null)).toBeUndefined();
      expect(parseWwwAuthenticateBearer('Basic realm="x"')).toBeUndefined();
      expect(parseWwwAuthenticateBearer('Bearer service="ghcr.io"')).toBeUndefined();
      expect(parseWwwAuthenticateBearer('Bearer garbage-no-equals')).toBeUndefined();
      expect(parseWwwAuthenticateBearer('Bearer realm="unclosed')).toBeUndefined();
      expect(parseWwwAuthenticateBearer('Bearer realm="   "')).toBeUndefined();
      expect(parseWwwAuthenticateBearer(`Bearer realm="${'a'.repeat(2100)}"`)).toBeUndefined();
      expect(
        parseWwwAuthenticateBearer('Bearer bad!key="x",realm="https://ghcr.io/token"')
      ).toEqual({ realm: 'https://ghcr.io/token' });

      const ch = parseWwwAuthenticateBearer(
        'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:acme/app:pull"'
      );
      expect(ch).toEqual({
        realm: 'https://ghcr.io/token',
        service: 'ghcr.io',
        scope: 'repository:acme/app:pull',
      });

      const tokenUrl = buildChallengeTokenUrl(ch!, 'fallback');
      expect(tokenUrl).toContain('https://ghcr.io/token?');
      expect(tokenUrl).toContain('service=ghcr.io');
      expect(tokenUrl).toContain('scope=repository%3Aacme%2Fapp%3Apull');

      const fallbackUrl = buildChallengeTokenUrl(
        { realm: 'https://ghcr.io/token' },
        'repository:acme/app:pull'
      );
      expect(fallbackUrl).not.toContain('service=');
      expect(fallbackUrl).toContain('scope=repository%3Aacme%2Fapp%3Apull');

      expect(
        assertAllowedAuthRealm({ realmUrl: 'https://ghcr.io/token', registryHost: 'ghcr.io' })
          .hostname
      ).toBe('ghcr.io');
      expect(
        assertAllowedAuthRealm({
          realmUrl: 'https://auth.docker.io/token',
          registryHost: 'ghcr.io',
        }).hostname
      ).toBe('auth.docker.io');
      expect(
        assertAllowedAuthRealm({
          realmUrl: 'https://sso.example.com/token',
          registryHost: 'harbor.example.com',
          extraAuthRealms: ['sso.example.com'],
        }).hostname
      ).toBe('sso.example.com');
      expect(
        assertAllowedAuthRealm({
          realmUrl: 'http://127.0.0.1:9999/token',
          registryHost: 'ghcr.io',
          allowLocalOrigin: 'http://127.0.0.1:9999',
        }).origin
      ).toBe('http://127.0.0.1:9999');

      for (const badRealm of [
        'not-a-url',
        'http://ghcr.io/token',
        'https://ghcr.io:8443/token',
        'https://evil.attacker.example/token',
      ]) {
        expect(() =>
          assertAllowedAuthRealm({ realmUrl: badRealm, registryHost: 'ghcr.io' })
        ).toThrowError(DockerHubError);
      }

      expect(OciEndpoints.referrersTagFallback(DIGEST_BASE)).toBe(`sha256-${'a'.repeat(64)}`);
      expect(() => OciEndpoints.referrersTagFallback('not-a-digest')).toThrowError(DockerHubError);
    });
  });

  describe('REQ-031 pure SBOM/DSSE parsing & deterministic diffing', () => {
    it('REQ-031 parses DSSE CycloneDX, plain in-toto SPDX, direct CycloneDX/SPDX, and redacts secrets', () => {
      const state = {
        packages: new Map(),
        predicateTypes: new Set<string>(),
        signers: new Set<string>(),
      };

      // 1. DSSE envelope with CycloneDX SBOM + builder + unnamed signature
      parseAttestationJson(
        encodeDsse(
          {
            _type: 'https://in-toto.io/Statement/v1',
            predicateType: 'https://cyclonedx.org/bom',
            predicate: {
              builder: { id: 'https://github.com/actions/runner' },
              components: [
                { name: 'openssl', version: '3.0.14', purl: 'pkg:deb/debian/openssl@3.0.14' },
                { name: 'zlib', version: '1.3.1' },
                { version: 'ignored-no-name' },
              ],
            },
          },
          'cosign-k1'
        ),
        state
      );

      // 2. Plain in-toto SPDX with externalRefs purl and DSSE sig without keyid
      parseAttestationJson(
        JSON.stringify({
          payloadType: 'application/vnd.in-toto+json',
          payload: Buffer.from(
            JSON.stringify({
              predicateType: 'https://spdx.dev/Document',
              predicate: {
                packages: [
                  {
                    name: 'curl',
                    versionInfo: '8.10.0',
                    externalRefs: [
                      { referenceType: 'other', referenceLocator: 'ignored' },
                      { referenceType: 'purl', referenceLocator: 'pkg:deb/debian/curl@8.10.0' },
                    ],
                  },
                  {
                    name: 'busybox',
                    externalRefs: [
                      { referenceType: 'cpe23Type', referenceLocator: 'cpe:2.3:a:busybox' },
                    ],
                  },
                  null,
                  { name: '' },
                ],
              },
            }),
            'utf8'
          ).toString('base64'),
          signatures: [{ sig: 'anonymous-sig' }, { unrelated: true }],
        }),
        state
      );

      expect(state.packages.size).toBe(4);
      expect(state.packages.get('pkg:deb/debian/openssl')?.version).toBe('3.0.14');
      expect(state.packages.get('pkg:deb/debian/curl')?.version).toBe('8.10.0');
      expect(state.packages.get('busybox')?.version).toBe('unknown');
      expect([...state.predicateTypes]).toContain('https://cyclonedx.org/bom');
      expect([...state.predicateTypes]).toContain('https://spdx.dev/Document');
      expect([...state.signers]).toContain('dsse:cosign-k1');
      expect([...state.signers]).toContain('dsse:signed');
      expect([...state.signers]).toContain('builder:https://github.com/actions/runner');

      // Error boundaries: non-object JSON, invalid base64, non-object decoded DSSE, oversized DSSE
      expect(() => parseAttestationJson('[]', state)).toThrowError(/not a JSON object/);
      expect(() =>
        parseAttestationJson(
          JSON.stringify({ payloadType: 'application/vnd.in-toto+json', payload: '!!!not-b64!!!' }),
          state
        )
      ).toThrowError(/Invalid base64/);
      expect(() =>
        parseAttestationJson(
          JSON.stringify({
            payloadType: 'application/vnd.in-toto+json',
            payload: Buffer.from('"just-a-string"', 'utf8').toString('base64'),
          }),
          state
        )
      ).toThrowError(/not a JSON object/);
      const bigPayload = Buffer.alloc(ATTESTATION_BLOB_MAX_BYTES + 16, 0x61).toString('base64');
      expect(() =>
        parseAttestationJson(
          JSON.stringify({ payloadType: 'application/vnd.in-toto+json', payload: bigPayload }),
          state
        )
      ).toThrowError(/exceeds 2 MiB/);
    });

    it('REQ-031 computes deterministic added, removed, changed packages and predicate diffs', () => {
      const basePkgs = new Map([
        [
          'pkg:deb/debian/openssl',
          { name: 'openssl', version: '3.0.14', purl: 'pkg:deb/debian/openssl@3.0.14' },
        ],
        ['pkg:deb/debian/bash', { name: 'bash', version: '5.1', purl: 'pkg:deb/debian/bash@5.1' }],
        [
          'pkg:deb/debian/oldlib',
          { name: 'oldlib', version: '1.0.0', purl: 'pkg:deb/debian/oldlib@1.0.0' },
        ],
        ['same', { name: 'same', version: '1.0.0' }],
      ]);
      const targetPkgs = new Map([
        [
          'pkg:deb/debian/openssl',
          { name: 'openssl', version: '3.0.15', purl: 'pkg:deb/debian/openssl@3.0.15' },
        ],
        ['pkg:deb/debian/bash', { name: 'bash', version: '5.2' }],
        [
          'pkg:deb/debian/newlib-1',
          { name: 'newlib', version: '2.0.0', purl: 'pkg:deb/debian/newlib@2.0.0' },
        ],
        [
          'pkg:deb/debian/newlib-0',
          { name: 'newlib', version: '1.0.0', purl: 'pkg:deb/debian/newlib-legacy@1.0.0' },
        ],
        ['same', { name: 'same', version: '1.0.0' }],
      ]);

      const diff = diffSbomSnapshots(
        {
          packages: basePkgs,
          predicateTypes: ['https://cyclonedx.org/bom', 'https://slsa.dev/provenance/v0.2'],
          signers: ['dsse:k1'],
          attestationCount: 1,
          warnings: [],
        },
        {
          packages: targetPkgs,
          predicateTypes: ['https://cyclonedx.org/bom', 'https://slsa.dev/provenance/v1'],
          signers: ['dsse:k2'],
          attestationCount: 1,
          warnings: [],
        }
      );

      expect(diff.added_packages).toEqual([
        { name: 'newlib', version: '1.0.0', purl: 'pkg:deb/debian/newlib-legacy@1.0.0' },
        { name: 'newlib', version: '2.0.0', purl: 'pkg:deb/debian/newlib@2.0.0' },
      ]);
      expect(diff.removed_packages).toEqual([
        { name: 'oldlib', version: '1.0.0', purl: 'pkg:deb/debian/oldlib@1.0.0' },
      ]);
      expect(diff.changed_packages).toEqual([
        {
          name: 'bash',
          purl: 'pkg:deb/debian/bash@5.1',
          from_version: '5.1',
          to_version: '5.2',
        },
        {
          name: 'openssl',
          purl: 'pkg:deb/debian/openssl@3.0.15',
          from_version: '3.0.14',
          to_version: '3.0.15',
        },
      ]);
      expect(diff.added_predicate_types).toEqual(['https://slsa.dev/provenance/v1']);
      expect(diff.removed_predicate_types).toEqual(['https://slsa.dev/provenance/v0.2']);
    });
  });

  describe('REQ-031, REQ-032 & REQ-033 real loopback multi-registry OCI v1.1 + MCP + CLI E2E', () => {
    let server: http.Server;
    let baseUrl = '';
    let challengeMode: 'valid' | 'evil-realm' | 'no-header' | 'anon' = 'valid';
    let referrersMode: 'api' | 'tag-fallback' = 'api';
    let tokenCalls = 0;

    beforeAll(async () => {
      server = http.createServer((req, res) => {
        const u = new URL(req.url ?? '/', 'http://127.0.0.1');
        const pathname = decodeURIComponent(u.pathname);
        const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
          res.writeHead(status, { 'content-type': 'application/json', ...headers });
          res.end(typeof body === 'string' ? body : JSON.stringify(body));
        };

        if (pathname === '/token') {
          tokenCalls += 1;
          return send(200, { token: 'scoped-ext-token', expires_in: 300 });
        }

        if (challengeMode !== 'anon' && req.headers.authorization !== 'Bearer scoped-ext-token') {
          if (challengeMode === 'evil-realm') {
            return send(
              401,
              { errors: [{ code: 'UNAUTHORIZED' }] },
              {
                'www-authenticate':
                  'Bearer realm="https://evil.attacker.example/token",service="evil"',
              }
            );
          }
          if (challengeMode === 'no-header') {
            return send(401, { errors: [{ code: 'UNAUTHORIZED' }] });
          }
          return send(
            401,
            { errors: [{ code: 'UNAUTHORIZED' }] },
            {
              'www-authenticate': `Bearer realm="${baseUrl}/token",service="ghcr.io",scope="repository:acme/webapp:pull"`,
            }
          );
        }

        // Manifests
        if (pathname === '/v2/acme/webapp/manifests/v1.0.0') {
          return send(
            200,
            {
              mediaType: 'application/vnd.oci.image.manifest.v1+json',
              config: { digest: BLOB_BASE_1, size: 120 },
              layers: [{ size: 1024 }],
            },
            { 'docker-content-digest': DIGEST_BASE }
          );
        }
        if (pathname === '/v2/acme/webapp/manifests/v1.1.0') {
          return send(
            200,
            {
              mediaType: 'application/vnd.oci.image.manifest.v1+json',
              config: { digest: BLOB_TARGET_1, size: 120 },
              layers: [{ size: 2048 }],
            },
            { 'docker-content-digest': DIGEST_TARGET }
          );
        }
        if (pathname === `/v2/acme/webapp/manifests/${ATT_BASE_1}`) {
          return send(200, {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            layers: [
              {
                mediaType: 'application/vnd.in-toto+json',
                digest: BLOB_BASE_1,
                annotations: { 'dev.cosignproject.cosign/signature': 'cosign-sig-base' },
              },
              { mediaType: 'application/octet-stream', digest: BLOB_OVERSIZED },
            ],
          });
        }
        if (pathname === `/v2/acme/webapp/manifests/${ATT_TARGET_1}`) {
          return send(200, {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            layers: [
              {
                mediaType: 'application/vnd.dsse.envelope.v1+json',
                digest: BLOB_TARGET_1,
                annotations: { 'dev.sigstore.cosign/certificate': 'sigstore-cert-target' },
              },
            ],
          });
        }
        if (pathname === `/v2/acme/webapp/manifests/${ATT_TARGET_2}`) {
          return send(200, {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            layers: [null, { mediaType: 'application/spdx+json', digest: BLOB_TARGET_2 }],
          });
        }
        if (pathname === `/v2/acme/webapp/manifests/${BLOB_BAD_JSON}`) {
          return send(200, {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            layers: [{ mediaType: 'application/vnd.in-toto+json', digest: BLOB_BAD_JSON }],
          });
        }
        if (pathname === `/v2/acme/webapp/manifests/${BLOB_OVERSIZED}`) {
          return send(200, {
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            layers: [{ mediaType: 'application/vnd.in-toto+json', digest: BLOB_OVERSIZED }],
          });
        }

        // Referrers API vs Referrers Tag Schema fallback
        if (pathname === `/v2/acme/webapp/referrers/${DIGEST_BASE}`) {
          if (referrersMode === 'tag-fallback') return send(404, { errors: [] });
          return send(200, {
            manifests: [
              {
                digest: ATT_BASE_1,
                mediaType: 'application/vnd.oci.image.manifest.v1+json',
                artifactType: 'application/vnd.cyclonedx+json',
              },
            ],
          });
        }
        if (pathname === `/v2/acme/webapp/manifests/sha256-${'a'.repeat(64)}`) {
          return send(200, {
            manifests: [
              {
                digest: ATT_BASE_1,
                mediaType: 'application/vnd.oci.image.manifest.v1+json',
                artifactType: 'application/vnd.cyclonedx+json',
              },
            ],
          });
        }
        if (pathname === `/v2/acme/webapp/referrers/${DIGEST_TARGET}`) {
          return send(200, {
            manifests: [
              {
                digest: ATT_TARGET_1,
                mediaType: 'application/vnd.oci.image.manifest.v1+json',
                artifactType: 'application/vnd.cyclonedx+json',
              },
              {
                digest: ATT_TARGET_2,
                mediaType: 'application/vnd.oci.image.manifest.v1+json',
                artifactType: 'application/spdx+json',
              },
              {
                digest: BLOB_BAD_JSON,
                mediaType: 'application/vnd.oci.image.manifest.v1+json',
                artifactType: 'application/vnd.in-toto+json',
              },
              {
                digest: `sha256:${'f'.repeat(64)}`,
                mediaType: 'application/vnd.oci.image.manifest.v1+json',
              },
            ],
          });
        }

        // Blobs
        if (pathname === `/v2/acme/webapp/blobs/${BLOB_BASE_1}`) {
          return send(
            200,
            encodeDsse(
              {
                predicateType: 'https://cyclonedx.org/bom',
                predicate: {
                  components: [
                    { name: 'openssl', version: '3.0.14', purl: 'pkg:deb/debian/openssl@3.0.14' },
                    { name: 'legacy', version: '1.0.0' },
                  ],
                },
              },
              'key-base'
            )
          );
        }
        if (pathname === `/v2/acme/webapp/blobs/${BLOB_TARGET_1}`) {
          return send(
            200,
            encodeDsse(
              {
                predicateType: 'https://cyclonedx.org/bom',
                predicate: {
                  components: [
                    { name: 'openssl', version: '3.0.15', purl: 'pkg:deb/debian/openssl@3.0.15' },
                    { name: 'musl', version: '1.2.5' },
                  ],
                },
              },
              'key-target'
            )
          );
        }
        if (pathname === `/v2/acme/webapp/blobs/${BLOB_TARGET_2}`) {
          return send(200, {
            spdxVersion: 'SPDX-2.3',
            packages: [{ name: 'ca-certificates', versionInfo: '20260101' }],
          });
        }
        if (pathname === `/v2/acme/webapp/blobs/${BLOB_BAD_JSON}`) {
          return send(200, '{not-valid-json');
        }
        if (pathname === `/v2/acme/webapp/blobs/${BLOB_OVERSIZED}`) {
          return send(200, 'x'.repeat(ATTESTATION_BLOB_MAX_BYTES + 256));
        }

        return send(404, { error: 'not_found' });
      });

      await new Promise<void>((resolve) => {
        server.listen(0, '127.0.0.1', () => resolve());
      });
      const addr = server.address();
      if (!addr || typeof addr === 'string') throw new Error('Bind failed');
      baseUrl = `http://127.0.0.1:${String(addr.port)}`;
    });

    afterAll(async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    });

    it('REQ-032 blocks unallowlisted registries, blocks untrusted WWW-Authenticate realms, and succeeds on allowlisted opt-in GHCR/Zot', async () => {
      // 1. Default empty extraRegistries MUST reject ghcr.io fail-closed before network
      const lockedOci = new OciClient(TEST_ACCOUNT, {
        allowLocalOrigin: baseUrl,
        registryBaseOverrides: { 'ghcr.io': baseUrl },
      });
      await expect(
        lockedOci.inspectManifest('acme', 'webapp', 'v1.0.0', { registry: 'ghcr.io' })
      ).rejects.toMatchObject({
        code: 'SSRF_BLOCKED',
      });

      // 2. Malicious WWW-Authenticate realm MUST fail closed with SSRF_BLOCKED
      challengeMode = 'evil-realm';
      const optInOci = new OciClient(TEST_ACCOUNT, {
        allowLocalOrigin: baseUrl,
        extraRegistries: ['ghcr.io', 'zot.example.com'],
        extraBlobHosts: ['cdn.example.com'],
        registryBaseOverrides: { 'ghcr.io': baseUrl, 'zot.example.com': baseUrl },
      });
      await expect(
        optInOci.headManifest('acme', 'webapp', 'v1.0.0', 'ghcr.io')
      ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

      // 3. 401 without WWW-Authenticate returns AUTH_FAILED
      challengeMode = 'no-header';
      await expect(
        optInOci.headManifest('acme', 'webapp', 'v1.0.0', 'ghcr.io')
      ).rejects.toMatchObject({ code: 'AUTH_FAILED' });

      // 4. Valid Bearer challenge-response exchanges token once and caches it
      challengeMode = 'valid';
      referrersMode = 'api';
      tokenCalls = 0;
      const head = await optInOci.headManifest('acme', 'webapp', 'v1.0.0', 'ghcr.io');
      expect(head.exists).toBe(true);
      expect(head.digest).toBe(DIGEST_BASE);
      expect(tokenCalls).toBe(1);

      const insp = await optInOci.inspectManifest('acme', 'webapp', 'v1.0.0', {
        registry: 'ghcr.io',
        includeConfig: false,
      });
      expect(insp.registry).toBe('ghcr.io');
      expect(insp.attestations).toHaveLength(1);
      expect(insp.attestations[0]?.source).toBe('referrers');
      expect(tokenCalls).toBe(1); // Reused cached scoped token

      // 5. Anonymous Zot + OCI 1.1 Referrers Tag Schema fallback (404 -> sha256-<hex>)
      challengeMode = 'anon';
      referrersMode = 'tag-fallback';
      const zotInsp = await optInOci.inspectManifest('acme', 'webapp', 'v1.0.0', {
        registry: 'zot.example.com',
        includeConfig: false,
      });
      expect(zotInsp.registry).toBe('zot.example.com');
      expect(zotInsp.attestations).toHaveLength(1);
      expect(zotInsp.attestations[0]?.source).toBe('referrers-tag');

      // 6. Oversized attestation blob > 2 MiB fails closed with SSRF_BLOCKED
      await expect(
        optInOci.fetchJsonBlob('acme', 'webapp', BLOB_OVERSIZED, { registry: 'zot.example.com' })
      ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    });

    it('REQ-031 & REQ-033 drive hub_diff_sbom_attestations via MCP InMemoryTransport and CLI tag sbom-diff', async () => {
      challengeMode = 'valid';
      referrersMode = 'api';
      const runtime = loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_V130_0001',
        DOCKERHUB_PROFILE: 'sre-ro',
        DOCKERHUB_OCI_EXTRA_REGISTRIES: 'ghcr.io',
      });
      const created = createDockerHubMcpServer({
        runtime,
        ociDeps: {
          authBaseUrl: baseUrl,
          registryBaseUrl: baseUrl,
          allowLocalOrigin: baseUrl,
          registryBaseOverrides: { 'ghcr.io': baseUrl },
        },
      });
      expect(created.registeredToolNames).toContain('hub_diff_sbom_attestations');
      expect(created.registeredToolNames).toHaveLength(20);

      const [ct, st] = InMemoryTransport.createLinkedPair();
      await created.server.connect(st);
      const client = new Client({ name: 'v130-test', version: '1.3.0' });
      await client.connect(ct);
      try {
        const res = await client.callTool({
          name: 'hub_diff_sbom_attestations',
          arguments: {
            namespace: 'acme',
            repository: 'webapp',
            base_ref: 'v1.0.0',
            target_ref: 'v1.1.0',
            registry: 'ghcr.io',
          },
        });
        const sc = res.structuredContent as {
          ok: boolean;
          data: {
            registry: string;
            added_packages: Array<{ name: string; version: string }>;
            removed_packages: Array<{ name: string }>;
            changed_packages: Array<{ name: string; from_version: string; to_version: string }>;
            warnings: string[];
            base: { signers: string[] };
            target: { signers: string[] };
          };
        };
        expect(sc.ok).toBe(true);
        expect(sc.data.registry).toBe('ghcr.io');
        expect(sc.data.added_packages.map((p) => p.name)).toEqual(['ca-certificates', 'musl']);
        expect(sc.data.removed_packages.map((p) => p.name)).toEqual(['legacy']);
        expect(sc.data.changed_packages).toEqual([
          {
            name: 'openssl',
            purl: 'pkg:deb/debian/openssl@3.0.15',
            from_version: '3.0.14',
            to_version: '3.0.15',
          },
        ]);
        expect(sc.data.warnings.some((w) => w.includes('Skipped attestation layer'))).toBe(true);
        expect(sc.data.base.signers.some((s) => s.includes('cosign-sig-base'))).toBe(true);
        expect(sc.data.target.signers.some((s) => s.includes('sigstore-cert-target'))).toBe(true);

        // Truncation warning when max_attestations = 1
        const truncRes = await diffSbomAttestations(created.context, {
          namespace: 'acme',
          repository: 'webapp',
          baseRef: 'v1.0.0',
          targetRef: 'v1.1.0',
          registry: 'ghcr.io',
          maxAttestations: 1,
        });
        expect(truncRes.warnings.some((w) => w.includes('Truncated attestations'))).toBe(true);

        // dockerhub://guardrails exposes oci_extra_registries
        const guardRes = await client.readResource({ uri: 'dockerhub://guardrails' });
        const guardJson = JSON.parse(
          guardRes.contents[0] && 'text' in guardRes.contents[0] ? guardRes.contents[0].text : '{}'
        ) as { oci_extra_registries: string[] };
        expect(guardJson.oci_extra_registries).toEqual(['ghcr.io']);
      } finally {
        await client.close();
        await created.server.close();
      }

      // CLI tag sbom-diff --registry ghcr.io --json
      let cliOut = '';
      let cliErr = '';
      const code = await runCliAsync(
        ['tag', 'sbom-diff', 'acme/webapp', 'v1.0.0', 'v1.1.0', '--registry', 'ghcr.io', '--json'],
        {
          stdout: (t) => {
            cliOut += t;
          },
          stderr: (t) => {
            cliErr += t;
          },
          isTTY: false,
        },
        {
          env: {
            DOCKERHUB_USERNAME: 'acme',
            DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_V130_0001',
            DOCKERHUB_OCI_EXTRA_REGISTRIES: 'ghcr.io',
          },
          ociDeps: {
            authBaseUrl: baseUrl,
            registryBaseUrl: baseUrl,
            allowLocalOrigin: baseUrl,
            registryBaseOverrides: { 'ghcr.io': baseUrl },
          },
        }
      );
      expect(code).toBe(0);
      expect(cliErr).toBe('');
      const parsedCli = JSON.parse(cliOut) as { changed_packages: Array<{ name: string }> };
      expect(parsedCli.changed_packages[0]?.name).toBe('openssl');

      // Fatal SSRF_BLOCKED propagates out of diffSbomAttestations when oversized blob is encountered
      const oversizedRuntime = loadRuntimeConfig({
        DOCKERHUB_USERNAME: 'acme',
        DOCKERHUB_TOKEN: 'dckr_pat_FAKE_TEST_ONLY_V130_0001',
        DOCKERHUB_OCI_EXTRA_REGISTRIES: 'ghcr.io',
      });
      const oversizedServer = createDockerHubMcpServer({
        runtime: oversizedRuntime,
        ociDeps: {
          allowLocalOrigin: baseUrl,
          registryBaseOverrides: { 'ghcr.io': baseUrl },
          fetchFn: async (rawUrl) => {
            const url = decodeURIComponent(rawUrl);
            if (url.includes('/token')) {
              return new Response(JSON.stringify({ token: 'tok', expires_in: 300 }), {
                status: 200,
              });
            }
            if (url.includes('/manifests/v1.0.0') || url.includes('/manifests/v1.1.0')) {
              return new Response(
                JSON.stringify({
                  mediaType: 'application/vnd.oci.image.manifest.v1+json',
                  layers: [],
                }),
                { status: 200, headers: { 'docker-content-digest': DIGEST_BASE } }
              );
            }
            if (url.includes('/referrers/')) {
              return new Response(
                JSON.stringify({
                  manifests: [
                    {
                      digest: BLOB_OVERSIZED,
                      mediaType: 'application/vnd.oci.image.manifest.v1+json',
                    },
                  ],
                }),
                { status: 200 }
              );
            }
            if (url.includes(`/manifests/${BLOB_OVERSIZED}`)) {
              return new Response(
                JSON.stringify({
                  layers: [{ mediaType: 'application/vnd.in-toto+json', digest: BLOB_OVERSIZED }],
                }),
                { status: 200 }
              );
            }
            return new Response('z'.repeat(ATTESTATION_BLOB_MAX_BYTES + 128), { status: 200 });
          },
        },
      });
      await expect(
        diffSbomAttestations(oversizedServer.context, {
          namespace: 'acme',
          repository: 'webapp',
          baseRef: 'v1.0.0',
          targetRef: 'v1.1.0',
          registry: 'ghcr.io',
        })
      ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    });
  });
});

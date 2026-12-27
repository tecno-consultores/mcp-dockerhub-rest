// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { HubEndpoints } from '../../src/client/endpoints.js';
import { HubClient } from '../../src/client/hubClient.js';
import { OciClient } from '../../src/client/ociClient.js';
import type { AccountConfig } from '../../src/config/inventory.js';
import {
  assertPublicHostname,
  createSsrfSafeAgent,
  safeFetch,
} from '../../src/security/ssrfGuard.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Real-World Network Mechanics: Timeout Abort, 307 Auth-Strip CDN, Chunked Cap & Undici DNS Pinning (REQ-006, REQ-008, REQ-011, REQ-028)', () => {
  const fakeHub = new FakeDockerHubServer();
  let hubBaseUrl = '';
  let auxServer: http.Server | undefined;
  let auxBaseUrl = '';
  const cdnReceivedAuthHeaders: Array<string | undefined> = [];

  const authedAccount: AccountConfig = {
    id: 'acme',
    username: 'acme',
    token: 'fake_pat_valid_0001',
    tokenEnvName: 'DOCKERHUB_TOKEN',
    accountType: 'organization',
    defaultNamespace: 'acme',
    allowWrites: false,
    protectedRepos: [],
  };

  beforeAll(async () => {
    hubBaseUrl = await fakeHub.start();

    auxServer = http.createServer((req, res) => {
      const urlPath = req.url ?? '/';
      if (urlPath.startsWith('/cdn-blobs/')) {
        cdnReceivedAuthHeaders.push(req.headers.authorization);
        // Simulate real Cloudflare R2 / S3 presigned URL: REJECTS Authorization header with 400!
        if (req.headers.authorization) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({ error: 'InvalidArgument: Authorization header not allowed on CDN' })
          );
          return;
        }
        const digest = decodeURIComponent(urlPath.slice('/cdn-blobs/'.length));
        const rec = [...fakeHub.manifests.values()].find((m) => m.configDigest === digest);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(rec?.configBody ?? {}));
        return;
      }

      if (urlPath === '/chunked-huge') {
        // Transfer-Encoding: chunked with NO Content-Length header
        res.writeHead(200, { 'content-type': 'text/plain' });
        const chunk = 'A'.repeat(2048);
        let sent = 0;
        const writeNext = () => {
          if (res.destroyed || sent >= 20) {
            if (!res.destroyed) res.end();
            return;
          }
          sent += 1;
          res.write(chunk);
          setTimeout(writeNext, 5);
        };
        writeNext();
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => {
      auxServer?.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = auxServer.address() as AddressInfo;
    auxBaseUrl = `http://127.0.0.1:${String(addr.port)}`;
  });

  afterAll(async () => {
    await fakeHub.stop();
    await new Promise<void>((resolve) => {
      if (!auxServer) return resolve();
      auxServer.close(() => resolve());
    });
  });

  it('aborts real slow TCP socket on timeoutMs and increments HubClient CircuitBreaker', async () => {
    fakeHub.responseDelayMs = 450;
    try {
      const client = new HubClient(authedAccount, {
        baseUrl: hubBaseUrl,
        allowLocalOrigin: hubBaseUrl,
        timeoutMs: 120,
      });
      const started = Date.now();
      await expect(client.get(HubEndpoints.repo('acme', 'webapp'))).rejects.toMatchObject({
        code: 'NETWORK_ERROR',
        exitCode: 4,
      });
      expect(Date.now() - started).toBeLessThan(1500);
      expect(client.circuitBreaker.getSnapshot().consecutiveFailures).toBe(1);
    } finally {
      fakeHub.responseDelayMs = 0;
    }
  });

  it('follows real 307 OCI blob redirect across origins to CDN server while stripping Authorization header', async () => {
    cdnReceivedAuthHeaders.length = 0;
    fakeHub.blobRedirectBaseUrl = auxBaseUrl;
    try {
      const oci = new OciClient(authedAccount, {
        authBaseUrl: hubBaseUrl,
        registryBaseUrl: hubBaseUrl,
        allowLocalOrigin: `${hubBaseUrl},${auxBaseUrl}`,
      });
      // Inspect multi-arch 1.2.0: fetches index -> child manifest -> 307 blob redirect -> CDN 200 OK
      const inspection = await oci.inspectManifest('acme', 'webapp', '1.2.0');
      expect(inspection.isMultiArch).toBe(true);
      expect(inspection.config?.labels['org.opencontainers.image.version']).toBe('1.1.0');
      expect(cdnReceivedAuthHeaders).toHaveLength(1);
      expect(cdnReceivedAuthHeaders[0]).toBeUndefined();
    } finally {
      delete fakeHub.blobRedirectBaseUrl;
    }
  });

  it('cancels real Transfer-Encoding: chunked stream immediately when exceeding maxBodyBytes', async () => {
    await expect(
      safeFetch(
        `${auxBaseUrl}/chunked-huge`,
        { method: 'GET' },
        {
          purpose: 'hub',
          allowLocalOrigin: auxBaseUrl,
          maxBodyBytes: 4096,
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
  });

  it('blocks DNS rebinding via undici.Agent lookup and rejects localhost via defaultDnsResolver', async () => {
    // defaultDnsResolver on real OS 'localhost' resolves to 127.0.0.1 / ::1 and is blocked
    await expect(assertPublicHostname('localhost')).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });

    // Simulate TOCTOU DNS rebinding: 1st call (pre-flight) returns public IP, 2nd call (undici connect lookup) returns 127.0.0.1!
    let calls = 0;
    const rebindingDns = async () => {
      calls += 1;
      return calls === 1 ? [{ address: '93.184.216.34' }] : [{ address: '127.0.0.1' }];
    };

    await expect(
      safeFetch(
        'https://hub.docker.com/v2/',
        { method: 'GET' },
        {
          purpose: 'hub',
          timeoutMs: 2000,
          dnsResolver: rebindingDns,
        }
      )
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    expect(calls).toBeGreaterThanOrEqual(2);

    // Direct createSsrfSafeAgent helper closes cleanly
    const agent = createSsrfSafeAgent(async () => [{ address: '93.184.216.34' }]);
    await agent.close();
  });

  it('retries OciClient 401 token expiry once, backs off on 429, and trips CircuitBreaker on 5xx', async () => {
    let manifestHits = 0;
    let tokenHits = 0;
    const sleeps: number[] = [];
    const oci = new OciClient(authedAccount, {
      authBaseUrl: hubBaseUrl,
      registryBaseUrl: hubBaseUrl,
      allowLocalOrigin: hubBaseUrl,
      sleepFn: async (ms) => {
        sleeps.push(ms);
      },
      fetchFn: async (input) => {
        if (input.includes('/token')) {
          tokenHits += 1;
          return new Response(
            JSON.stringify({ token: `tok-${String(tokenHits)}`, expires_in: 300 }),
            {
              status: 200,
            }
          );
        }
        manifestHits += 1;
        if (manifestHits === 1) return new Response('', { status: 401 });
        if (manifestHits === 2) {
          return new Response('', { status: 429, headers: { 'retry-after': '1' } });
        }
        return new Response('', {
          status: 200,
          headers: { 'docker-content-digest': `sha256:${'a'.repeat(64)}` },
        });
      },
    });
    const head = await oci.headManifest('acme', 'webapp', '1.2.0');
    expect(head.exists).toBe(true);
    expect(tokenHits).toBe(2);
    expect(sleeps).toEqual([1000]);

    // 3x 503 opens OCI CircuitBreaker
    const brokenOci = new OciClient(authedAccount, {
      authBaseUrl: hubBaseUrl,
      registryBaseUrl: hubBaseUrl,
      allowLocalOrigin: hubBaseUrl,
      fetchFn: async (input) =>
        input.includes('/token')
          ? new Response(JSON.stringify({ token: 't', expires_in: 300 }), { status: 200 })
          : new Response('bad gateway', { status: 503 }),
    });
    for (let i = 0; i < 3; i += 1) {
      await expect(brokenOci.headManifest('acme', 'webapp', 'latest')).rejects.toMatchObject({
        code: 'API_ERROR',
      });
    }
    expect(brokenOci.circuitBreaker.getSnapshot().state).toBe('OPEN');
    await expect(brokenOci.headManifest('acme', 'webapp', 'latest')).rejects.toMatchObject({
      code: 'CIRCUIT_OPEN',
    });
  });
});

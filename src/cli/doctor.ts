// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as os from 'node:os';
import * as path from 'node:path';
import { HubEndpoints } from '../client/endpoints.js';
import type { HubClientDeps } from '../client/hubClient.js';
import { loadRuntimeConfig } from '../config/inventory.js';
import { createServiceContext } from '../mcp/server.js';
import { assertSafeRegularFile } from '../security/fileGuard.js';
import { redactErrorMessage } from '../security/redactor.js';
import {
  safeFetch,
  type DnsResolver,
  type FetchFn,
  type SafeFetchResult,
} from '../security/ssrfGuard.js';
import { definedFields } from '../utils/compact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';

const NPM_REGISTRY_LATEST_URL = `https://registry.npmjs.org/${encodeURIComponent(PACKAGE_NAME)}/latest`;
const MAX_UPDATE_BYTES = 64 * 1024;

export interface UpdateCheckDeps {
  readonly offline?: boolean;
  readonly registryUrl?: string;
  readonly allowLocalOrigin?: string;
  readonly dnsResolver?: DnsResolver;
  readonly fetchFn?: FetchFn;
  readonly hubDeps?: HubClientDeps;
}

export interface UpdateCheckResult {
  readonly checked: boolean;
  readonly current_version: string;
  readonly latest_version?: string;
  readonly update_available: boolean;
  readonly skipped_reason?: string;
}

function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => Number.parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i += 1) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function parseLatestVersionResponse(res: SafeFetchResult): UpdateCheckResult {
  if (res.status < 200 || res.status >= 300) {
    return {
      checked: false,
      current_version: PACKAGE_VERSION,
      update_available: false,
      skipped_reason: `http_${String(res.status)}`,
    };
  }
  const parsed = JSON.parse(res.bodyText) as { readonly version?: unknown };
  const latest = typeof parsed.version === 'string' ? parsed.version : PACKAGE_VERSION;
  return {
    checked: true,
    current_version: PACKAGE_VERSION,
    latest_version: latest,
    update_available: compareSemver(latest, PACKAGE_VERSION) > 0,
  };
}

export async function checkNpmLatestVersion(
  deps: UpdateCheckDeps = {}
): Promise<UpdateCheckResult> {
  if (deps.offline) {
    return {
      checked: false,
      current_version: PACKAGE_VERSION,
      update_available: false,
      skipped_reason: 'offline',
    };
  }
  const res = await safeFetch(
    deps.registryUrl ?? NPM_REGISTRY_LATEST_URL,
    { method: 'GET', headers: { accept: 'application/json' } },
    {
      purpose: 'npm-update',
      maxBodyBytes: MAX_UPDATE_BYTES,
      timeoutMs: 8000,
      ...definedFields({
        allowLocalOrigin: deps.allowLocalOrigin,
        dnsResolver: deps.dnsResolver,
        fetchFn: deps.fetchFn,
      }),
    }
  );
  return parseLatestVersionResponse(res);
}

function isNodeVersionSupported(versionStr: string): boolean {
  return compareSemver(versionStr.replace(/^v/, ''), '20.19.0') >= 0;
}

async function runLiveHubCheck(
  env: NodeJS.ProcessEnv,
  deps: UpdateCheckDeps
): Promise<{ readonly hub_reachable: boolean; readonly error?: string }> {
  try {
    const runtime = loadRuntimeConfig(env);
    const ctx = createServiceContext({ runtime, ...definedFields({ hubDeps: deps.hubDeps }) });
    await ctx
      .getBundle()
      .hub.get(HubEndpoints.searchPublic(), { query: { query: 'alpine', page_size: 1 } });
    return { hub_reachable: true };
  } catch (err) {
    return { hub_reachable: false, error: redactErrorMessage(err) };
  }
}

function assertInventoryModeIfSet(env: NodeJS.ProcessEnv): void {
  const invFile = env['DOCKERHUB_INVENTORY_FILE']?.trim();
  if (invFile) assertSafeRegularFile(invFile, { requireMode0600: true });
}

async function runOptionalLiveChecks(
  live: boolean,
  offline: boolean,
  env: NodeJS.ProcessEnv,
  deps: UpdateCheckDeps
) {
  if (!live) return {};
  const liveHub = offline ? undefined : await runLiveHubCheck(env, deps);
  const updateCheck = await checkNpmLatestVersion({ ...deps, offline });
  return definedFields({ live_hub: liveHub, update_check: updateCheck });
}

function isHubCheckHealthy(extras: {
  readonly live_hub?: { readonly hub_reachable: boolean };
}): boolean {
  return extras.live_hub ? extras.live_hub.hub_reachable : true;
}

export async function runDoctorCommand(
  options: { readonly live?: boolean; readonly offline?: boolean },
  env: NodeJS.ProcessEnv = process.env,
  deps: UpdateCheckDeps = {}
) {
  const runtime = loadRuntimeConfig(env);
  const offline = Boolean(options.offline) || runtime.offline;
  assertInventoryModeIfSet(env);
  const liveExtras = await runOptionalLiveChecks(Boolean(options.live), offline, env, deps);
  const nodeOk = isNodeVersionSupported(process.version);
  return {
    ok: nodeOk && isHubCheckHealthy(liveExtras),
    package: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    node_version: process.version,
    node_supported: nodeOk,
    inventory_permissions_0600_ok: true,
    offline,
    profile: runtime.profile,
    allow_writes: runtime.allowWrites,
    accounts: [...runtime.accounts.keys()],
    ...liveExtras,
  };
}

export async function runUpgradeCommand(
  options: { readonly dryRun?: boolean; readonly offline?: boolean; readonly cacheOnly?: boolean },
  env: NodeJS.ProcessEnv = process.env,
  deps: UpdateCheckDeps = {}
) {
  const offline = options.offline === true || env['DOCKERHUB_OFFLINE'] === 'true';
  const npxCacheDir = path.join(os.homedir(), '.npm', '_npx');
  const update = options.cacheOnly
    ? {
        checked: false,
        current_version: PACKAGE_VERSION,
        update_available: false,
        skipped_reason: 'cache_only',
      }
    : await checkNpmLatestVersion({ ...deps, offline });
  return {
    ok: true,
    package: PACKAGE_NAME,
    dry_run: options.dryRun === true,
    cache_only: options.cacheOnly === true,
    npx_cache_dir: npxCacheDir,
    recommended_command: `npx --yes ${PACKAGE_NAME}@latest --version`,
    update,
  };
}

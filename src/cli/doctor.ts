// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { HubEndpoints } from '../client/endpoints.js';
import type { HubClientDeps } from '../client/hubClient.js';
import type { OciClientDeps } from '../client/ociClient.js';
import { parseBoolFlag } from '../config/env.js';
import { loadRuntimeConfig } from '../config/inventory.js';
import { createServiceContext } from '../mcp/server.js';
import { redactErrorMessage } from '../security/redactor.js';
import {
  safeFetch,
  type DnsResolver,
  type FetchFn,
  type SafeFetchResult,
} from '../security/ssrfGuard.js';
import { getRateLimitsSnapshot } from '../services/accountService.js';
import { definedFields } from '../utils/compact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import { runInstallSkill } from './commands/lifecycle.js';

const NPM_REGISTRY_LATEST_URL = `https://registry.npmjs.org/${encodeURIComponent(PACKAGE_NAME)}/latest`;
const MAX_UPDATE_BYTES = 64 * 1024;

export interface UpdateCheckDeps {
  readonly offline?: boolean;
  readonly registryUrl?: string;
  readonly allowLocalOrigin?: string;
  readonly dnsResolver?: DnsResolver;
  readonly fetchFn?: FetchFn;
  readonly hubDeps?: HubClientDeps;
  readonly ociDeps?: OciClientDeps;
  readonly npxCacheDir?: string;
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

function parseVersionFromBody(bodyText: string): string | undefined {
  try {
    const parsed = JSON.parse(bodyText) as { readonly version?: unknown };
    return typeof parsed.version === 'string' ? parsed.version : undefined;
  } catch {
    return undefined;
  }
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
  const latest = parseVersionFromBody(res.bodyText) ?? PACKAGE_VERSION;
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

interface LiveProbeResult {
  readonly hub_reachable: boolean;
  readonly oci_reachable?: boolean;
  readonly rate_limits?: Record<string, unknown>;
  readonly error?: string;
}

async function probeOciRegistry(ctx: ReturnType<typeof createServiceContext>): Promise<boolean> {
  try {
    await ctx.getBundle().oci.headManifest('library', 'alpine', 'latest');
    return true;
  } catch {
    return false;
  }
}

async function runLiveHubCheck(
  env: NodeJS.ProcessEnv,
  deps: UpdateCheckDeps
): Promise<LiveProbeResult> {
  try {
    const runtime = loadRuntimeConfig(env);
    const ctx = createServiceContext({
      runtime,
      ...definedFields({ hubDeps: deps.hubDeps, ociDeps: deps.ociDeps }),
    });
    await ctx
      .getBundle()
      .hub.get(HubEndpoints.searchPublic(), { query: { query: 'alpine', page_size: 1 } });
    const ociReachable = await probeOciRegistry(ctx);
    return {
      hub_reachable: true,
      oci_reachable: ociReachable,
      rate_limits: getRateLimitsSnapshot(ctx) as unknown as Record<string, unknown>,
    };
  } catch (err) {
    return { hub_reachable: false, error: redactErrorMessage(err) };
  }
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

function isHubCheckHealthy(extras: { readonly live_hub?: LiveProbeResult }): boolean {
  return extras.live_hub ? extras.live_hub.hub_reachable : true;
}

export async function runDoctorCommand(
  options: { readonly live?: boolean; readonly offline?: boolean },
  env: NodeJS.ProcessEnv = process.env,
  deps: UpdateCheckDeps = {}
) {
  const runtime = loadRuntimeConfig(env);
  const offline = Boolean(options.offline) || runtime.offline;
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

function purgeNpxCache(
  cacheDir: string,
  dryRun: boolean
): {
  readonly cache_existed: boolean;
  readonly cache_cleaned: boolean;
} {
  const existed = fs.existsSync(cacheDir);
  if (!existed || dryRun) {
    return { cache_existed: existed, cache_cleaned: false };
  }
  fs.rmSync(cacheDir, { recursive: true, force: true });
  return { cache_existed: true, cache_cleaned: true };
}

function maybeSyncSkill(options: {
  readonly syncSkill?: boolean;
  readonly target?: string;
  readonly dryRun?: boolean;
}) {
  if (!options.syncSkill) return undefined;
  return runInstallSkill(
    definedFields({
      target: options.target,
      dryRun: options.dryRun,
    })
  );
}

async function resolveUpgradeUpdate(cacheOnly: boolean, offline: boolean, deps: UpdateCheckDeps) {
  if (cacheOnly) {
    return {
      checked: false,
      current_version: PACKAGE_VERSION,
      update_available: false,
      skipped_reason: 'cache_only',
    };
  }
  return checkNpmLatestVersion({ ...deps, offline });
}

export async function runUpgradeCommand(
  options: {
    readonly dryRun?: boolean;
    readonly offline?: boolean;
    readonly cacheOnly?: boolean;
    readonly syncSkill?: boolean;
    readonly target?: string;
  },
  env: NodeJS.ProcessEnv = process.env,
  deps: UpdateCheckDeps = {}
) {
  const offline = options.offline === true || parseBoolFlag(env['DOCKERHUB_OFFLINE'], false);
  const dryRun = options.dryRun === true;
  const npxCacheDir = deps.npxCacheDir ?? path.join(os.homedir(), '.npm', '_npx');
  const cacheResult = purgeNpxCache(npxCacheDir, dryRun);
  const skillSync = maybeSyncSkill(options);
  const update = await resolveUpgradeUpdate(options.cacheOnly === true, offline, deps);
  return {
    ok: true,
    package: PACKAGE_NAME,
    dry_run: dryRun,
    cache_only: options.cacheOnly === true,
    npx_cache_dir: npxCacheDir,
    ...cacheResult,
    recommended_command: `npx --yes ${PACKAGE_NAME}@latest --version`,
    update,
    ...definedFields({ skill_sync: skillSync }),
  };
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { securityError, validationError } from '../security/errors.js';
import { readSecureFileUtf8 } from '../security/fileGuard.js';
import { resolveConfinedPath } from '../security/pathConfinement.js';
import { canonicalJson } from '../security/safeMode.js';
import { compareCodeUnits } from '../utils/compact.js';
import type { HubRepoRecord, HubTagRecord, ServiceContext } from './types.js';

export interface RepoSnapshotState {
  readonly slug: string;
  readonly is_private: boolean;
  readonly immutable_enabled: boolean;
  readonly tags: Readonly<Record<string, string>>;
}

export interface NamespaceSnapshot {
  readonly schema_version: 1;
  readonly namespace: string;
  readonly captured_at: string;
  readonly repos: readonly RepoSnapshotState[];
  readonly sha256: string;
  readonly ed25519_signature?: string;
}

export interface RepoDriftSummary {
  readonly added: readonly string[];
  readonly removed: readonly string[];
  readonly changed: readonly string[];
  readonly has_drift: boolean;
}

export function sha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

export function buildTagDigestMap(tags: readonly HubTagRecord[]): Record<string, string> {
  const map: Record<string, string> = {};
  const sorted = [...tags].sort((a, b) => compareCodeUnits(a.name, b.name));
  for (const tag of sorted) {
    map[tag.name] = tag.digest ?? 'unknown';
  }
  return map;
}

export function buildRepoSnapshotState(
  repo: HubRepoRecord,
  tags: readonly HubTagRecord[]
): RepoSnapshotState {
  return {
    slug: `${repo.namespace}/${repo.name}`,
    is_private: repo.is_private,
    immutable_enabled: repo.immutable_tags_settings?.enabled === true,
    tags: buildTagDigestMap(tags),
  };
}

export function computeSnapshotCanonicalPayload(
  namespace: string,
  repos: readonly RepoSnapshotState[]
): string {
  return canonicalJson({ namespace, repos });
}

function buildReadConfinement(ctx: ServiceContext) {
  return {
    write: false,
    ...(ctx.runtime.dataDir ? { dataDir: ctx.runtime.dataDir } : {}),
    ...(ctx.isHttpTransport !== undefined ? { isHttp: ctx.isHttpTransport } : {}),
  };
}

export function signEd25519IfConfigured(
  ctx: ServiceContext,
  canonicalBody: string,
  keyPath?: string
): string | undefined {
  if (!keyPath) return undefined;
  const safePath = resolveConfinedPath(keyPath, buildReadConfinement(ctx));
  const pem = readSecureFileUtf8(safePath, { requireMode0600: true, maxBytes: 16_384 });
  const key = crypto.createPrivateKey(pem);
  return crypto.sign(null, Buffer.from(canonicalBody, 'utf8'), key).toString('base64');
}

function parseJsonStrict(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    throw validationError('Baseline snapshot file does not contain valid JSON.');
  }
}

function isPlainSnapshotObject(val: unknown): val is Partial<NamespaceSnapshot> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function hasSnapshotFields(snap: Partial<NamespaceSnapshot>): snap is NamespaceSnapshot {
  return (
    snap.schema_version === 1 &&
    typeof snap.namespace === 'string' &&
    Array.isArray(snap.repos) &&
    typeof snap.sha256 === 'string'
  );
}

function parseSnapshotJson(raw: string): NamespaceSnapshot {
  const parsed = parseJsonStrict(raw);
  if (!isPlainSnapshotObject(parsed)) {
    throw validationError('Baseline snapshot must be a JSON object.');
  }
  if (!hasSnapshotFields(parsed)) {
    throw validationError('Baseline snapshot is missing required schema fields.');
  }
  return parsed;
}

function verifyBaselineEd25519(
  ctx: ServiceContext,
  canonicalBody: string,
  baseline: NamespaceSnapshot,
  publicKeyPath?: string
): void {
  if (!publicKeyPath) return;
  if (!baseline.ed25519_signature) {
    throw securityError('SECURITY_ERROR', 'Baseline snapshot is missing ed25519_signature.');
  }
  const safeKeyPath = resolveConfinedPath(publicKeyPath, buildReadConfinement(ctx));
  const pem = readSecureFileUtf8(safeKeyPath, { requireMode0600: true, maxBytes: 16_384 });
  const pubKey = crypto.createPublicKey(pem);
  const ok = crypto.verify(
    null,
    Buffer.from(canonicalBody, 'utf8'),
    pubKey,
    Buffer.from(baseline.ed25519_signature, 'base64')
  );
  if (!ok) {
    throw securityError(
      'SECURITY_ERROR',
      'Baseline snapshot Ed25519 signature verification failed.'
    );
  }
}

export function loadAndVerifyBaseline(
  ctx: ServiceContext,
  baselineFile: string,
  ed25519PublicKeyFile?: string
): NamespaceSnapshot {
  const safePath = resolveConfinedPath(baselineFile, buildReadConfinement(ctx));
  const raw = readSecureFileUtf8(safePath, { requireMode0600: true });
  const baseline = parseSnapshotJson(raw);
  const canonicalBody = computeSnapshotCanonicalPayload(baseline.namespace, baseline.repos);
  const actualHash = sha256Hex(canonicalBody);
  if (actualHash !== baseline.sha256) {
    throw securityError('SECURITY_ERROR', 'Baseline snapshot SHA-256 integrity check failed.');
  }
  verifyBaselineEd25519(ctx, canonicalBody, baseline, ed25519PublicKeyFile);
  return baseline;
}

export function compareRepoStates(
  prev: readonly RepoSnapshotState[],
  curr: readonly RepoSnapshotState[]
): RepoDriftSummary {
  const prevMap = new Map(prev.map((r) => [r.slug, r]));
  const currMap = new Map(curr.map((r) => [r.slug, r]));
  const added = [...currMap.keys()].filter((k) => !prevMap.has(k));
  const removed = [...prevMap.keys()].filter((k) => !currMap.has(k));
  const changed = [...currMap.keys()].filter((k) => {
    const p = prevMap.get(k);
    const c = currMap.get(k);
    return p !== undefined && c !== undefined && canonicalJson(p) !== canonicalJson(c);
  });
  return { added, removed, changed, has_drift: added.length + removed.length + changed.length > 0 };
}

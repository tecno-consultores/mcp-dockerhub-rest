// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { securityError } from '../security/errors.js';
import { definedFields } from '../utils/compact.js';

export interface OciBearerChallenge {
  readonly realm: string;
  readonly service?: string;
  readonly scope?: string;
}

export interface RealmValidationOptions {
  readonly realmUrl: string;
  readonly registryHost: string;
  readonly extraAuthRealms?: readonly string[];
  readonly allowLocalOrigin?: string;
}

const BEARER_PREFIX = 'bearer ';
const MAX_CHALLENGE_LEN = 2048;
const KEY_RE = /^[a-z0-9_-]{1,32}$/;

function extractParamKey(segment: string): string | undefined {
  const parts = segment.split(',');
  const cleaned = parts[parts.length - 1]!.trim().toLowerCase();
  return KEY_RE.test(cleaned) ? cleaned : undefined;
}

function readNextQuotedParam(
  raw: string,
  cursor: number
): { readonly key?: string; readonly value: string; readonly nextCursor: number } | undefined {
  const eqIdx = raw.indexOf('="', cursor);
  if (eqIdx === -1) return undefined;
  const valStart = eqIdx + 2;
  const valEnd = raw.indexOf('"', valStart);
  if (valEnd === -1) return undefined;
  const key = extractParamKey(raw.slice(cursor, eqIdx));
  return {
    ...definedFields({ key }),
    value: raw.slice(valStart, valEnd),
    nextCursor: valEnd + 1,
  };
}

function extractQuotedParams(rawParams: string): Map<string, string> {
  const params = new Map<string, string>();
  let cursor = 0;
  while (cursor < rawParams.length) {
    const next = readNextQuotedParam(rawParams, cursor);
    if (!next) break;
    if (next.key) params.set(next.key, next.value);
    cursor = next.nextCursor;
  }
  return params;
}

function nonEmptyTrimmed(raw?: string): string | undefined {
  const trimmed = raw?.trim();
  return trimmed || undefined;
}

function extractBearerBody(header: string | null): string | undefined {
  if (!header || header.length > MAX_CHALLENGE_LEN) return undefined;
  const trimmed = header.trim();
  return trimmed.toLowerCase().startsWith(BEARER_PREFIX)
    ? trimmed.slice(BEARER_PREFIX.length)
    : undefined;
}

export function parseWwwAuthenticateBearer(header: string | null): OciBearerChallenge | undefined {
  const body = extractBearerBody(header);
  if (!body) return undefined;
  const params = extractQuotedParams(body);
  const realm = nonEmptyTrimmed(params.get('realm'));
  if (!realm) return undefined;
  return {
    realm,
    ...definedFields({
      service: nonEmptyTrimmed(params.get('service')),
      scope: nonEmptyTrimmed(params.get('scope')),
    }),
  };
}

function parseRealmUrl(realmUrl: string): URL {
  try {
    return new URL(realmUrl);
  } catch {
    throw securityError('SSRF_BLOCKED', 'Malformed OCI WWW-Authenticate realm URL rejected.');
  }
}

function isLocalAllowed(origin: string, allowLocalOrigin?: string): boolean {
  if (!allowLocalOrigin) return false;
  return allowLocalOrigin.split(',').some((entry) => entry.trim() === origin);
}

function isHttps443Url(parsed: URL): boolean {
  return parsed.protocol === 'https:' && (parsed.port === '' || parsed.port === '443');
}

function collectAllowedRealmHosts(
  registryHost: string,
  extraAuthRealms?: readonly string[]
): Set<string> {
  const allowed = new Set<string>(['auth.docker.io', registryHost.toLowerCase()]);
  for (const host of extraAuthRealms ?? []) {
    allowed.add(host.toLowerCase());
  }
  return allowed;
}

export function assertAllowedAuthRealm(options: RealmValidationOptions): URL {
  const parsed = parseRealmUrl(options.realmUrl);
  if (isLocalAllowed(parsed.origin, options.allowLocalOrigin)) return parsed;
  if (!isHttps443Url(parsed)) {
    throw securityError('SSRF_BLOCKED', 'OCI auth realm must use HTTPS :443.');
  }
  const allowed = collectAllowedRealmHosts(options.registryHost, options.extraAuthRealms);
  if (!allowed.has(parsed.hostname.toLowerCase())) {
    throw securityError(
      'SSRF_BLOCKED',
      `OCI auth realm host "${parsed.hostname}" is not allowlisted for registry "${options.registryHost}".`
    );
  }
  return parsed;
}

export function buildChallengeTokenUrl(
  challenge: OciBearerChallenge,
  scopeFallback: string
): string {
  const url = parseRealmUrl(challenge.realm);
  if (challenge.service) url.searchParams.set('service', challenge.service);
  url.searchParams.set('scope', challenge.scope ?? scopeFallback);
  return url.toString();
}

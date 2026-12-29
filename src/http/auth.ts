// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as yaml from 'yaml';
import { configError, DockerHubError } from '../security/errors.js';
import { assertNoCleartextSecrets, readSecureFileUtf8 } from '../security/fileGuard.js';

const MIN_TOKEN_BYTES = 32;
const ALLOWED_JWT_ALGS = new Set(['ES256', 'RS256']);

export type HttpAuthMode = 'static-bearer' | 'rbac-yaml' | 'jwt';

export interface AuthenticatedPrincipal {
  readonly id: string;
  readonly scopes: ReadonlySet<string>;
  readonly authMode: HttpAuthMode;
}

export interface HttpAuthConfig {
  readonly staticToken?: string;
  readonly rbacFile?: string;
  readonly jwtPublicKeyFile?: string;
  readonly jwtIssuer?: string;
  readonly jwtAudience?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly nowMs?: () => number;
}

interface RbacPrincipalRecord {
  readonly id: string;
  readonly token: string;
  readonly scopes: ReadonlySet<string>;
}

interface RawRbacEntry {
  readonly id?: unknown;
  readonly token_env?: unknown;
  readonly scopes?: unknown;
}

interface RawRbacFile {
  readonly principals?: readonly unknown[];
}

interface ParsedJwt {
  readonly header: { readonly alg?: string };
  readonly payload: {
    readonly sub?: string;
    readonly exp?: number;
    readonly nbf?: number;
    readonly iss?: string;
    readonly aud?: string | readonly string[];
    readonly scope?: string;
    readonly scopes?: readonly string[];
  };
  readonly signingInput: string;
  readonly sigB64: string;
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.byteLength === bufB.byteLength && crypto.timingSafeEqual(bufA, bufB);
}

function assertMinTokenLength(token: string, label: string): string {
  if (Buffer.byteLength(token, 'utf8') < MIN_TOKEN_BYTES) {
    throw configError(`${label} must be at least ${String(MIN_TOKEN_BYTES)} bytes.`);
  }
  return token;
}

function requireNonEmpty(val: unknown, message: string): string {
  if (typeof val !== 'string' || !val.trim()) throw configError(message);
  return val.trim();
}

function parseRbacScopes(rawScopes: unknown, principalId: string): ReadonlySet<string> {
  if (rawScopes === undefined) return new Set(['dockerhub:read']);
  if (!Array.isArray(rawScopes) || rawScopes.some((s) => typeof s !== 'string' || !s.trim())) {
    throw configError(`RBAC principal "${principalId}" scopes must be a string array.`);
  }
  return new Set(rawScopes.map((s) => (s as string).trim()));
}

function assertRbacEntryObject(raw: unknown): RawRbacEntry {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw configError('RBAC principal entry must be a YAML/JSON object.');
  }
  return raw;
}

function parseRbacPrincipal(rawItem: unknown, env: NodeJS.ProcessEnv): RbacPrincipalRecord {
  const raw = assertRbacEntryObject(rawItem);
  const id = requireNonEmpty(raw.id, 'RBAC principal entry must define "id" and "token_env".');
  const envName = requireNonEmpty(
    raw.token_env,
    'RBAC principal entry must define "id" and "token_env".'
  );
  const token = assertMinTokenLength(env[envName]?.trim() ?? '', `RBAC token env "${envName}"`);
  return { id, token, scopes: parseRbacScopes(raw.scopes, id) };
}

function parseRbacYaml(content: string): RawRbacFile | null {
  try {
    return yaml.parse(content) as RawRbacFile | null;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw configError(`Invalid RBAC YAML syntax: ${msg}`);
  }
}

function loadRbacPrincipals(
  filePath: string,
  env: NodeJS.ProcessEnv
): readonly RbacPrincipalRecord[] {
  const content = readSecureFileUtf8(filePath, { requireMode0600: true });
  const parsed = parseRbacYaml(content);
  assertNoCleartextSecrets(parsed, 'rbac');
  const list = Array.isArray(parsed?.principals) ? parsed.principals : [];
  if (list.length === 0) {
    throw configError('RBAC YAML must define at least one principal under "principals".');
  }
  return list.map((item) => parseRbacPrincipal(item, env));
}

function loadJwtPublicKey(filePath: string): crypto.KeyObject {
  const pem = readSecureFileUtf8(filePath, { requireMode0600: true, maxBytes: 32_768 });
  return crypto.createPublicKey(pem);
}

function decodeBase64Json<T>(segment: string): T {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as T;
}

function splitJwtParts(token: string): readonly [string, string, string] | undefined {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) return undefined;
  return [parts[0]!, parts[1]!, parts[2]!];
}

function parseJwtHeaderAndPayload(token: string): ParsedJwt | undefined {
  const parts = splitJwtParts(token);
  if (!parts) return undefined;
  try {
    return {
      header: decodeBase64Json<ParsedJwt['header']>(parts[0]),
      payload: decodeBase64Json<ParsedJwt['payload']>(parts[1]),
      signingInput: `${parts[0]}.${parts[1]}`,
      sigB64: parts[2],
    };
  } catch {
    return undefined;
  }
}

function verifyJwtSignature(
  alg: string,
  signingInput: string,
  sigB64: string,
  key: crypto.KeyObject
): boolean {
  try {
    const sig = Buffer.from(sigB64, 'base64url');
    const data = Buffer.from(signingInput, 'utf8');
    if (alg === 'ES256') {
      return crypto.verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig);
    }
    return crypto.verify('sha256', data, key, sig);
  } catch {
    return false;
  }
}

function matchesAudience(
  actual: string | readonly string[] | undefined,
  expected?: string
): boolean {
  if (!expected) return true;
  if (typeof actual === 'string') return actual === expected;
  return Array.isArray(actual) && actual.includes(expected);
}

function isWithinJwtTimeWindow(payload: ParsedJwt['payload'], nowMs: number): boolean {
  if (typeof payload.exp !== 'number' || payload.exp * 1000 <= nowMs) return false;
  return (
    payload.nbf === undefined || (typeof payload.nbf === 'number' && payload.nbf * 1000 <= nowMs)
  );
}

function extractJwtScopes(payload: ParsedJwt['payload']): Set<string> {
  if (Array.isArray(payload.scopes)) {
    return new Set<string>(payload.scopes.filter((s): s is string => typeof s === 'string'));
  }
  if (typeof payload.scope === 'string') {
    return new Set<string>(payload.scope.split(/\s+/).filter(Boolean));
  }
  return new Set<string>(['dockerhub:read']);
}

function unauthorized(message: string): DockerHubError {
  return new DockerHubError(message, { code: 'AUTH_FAILED', exitCode: 4, httpStatus: 401 });
}

function extractBearerToken(headerValue?: string): string {
  if (!headerValue || !headerValue.startsWith('Bearer ')) {
    throw unauthorized('Missing or malformed Authorization: Bearer header.');
  }
  const token = headerValue.slice(7).trim();
  if (!token) throw unauthorized('Empty Bearer token.');
  return token;
}

function resolveOptionalStaticToken(token?: string): string | undefined {
  return token ? assertMinTokenLength(token, 'MCP_HTTP_TOKEN') : undefined;
}

function resolveOptionalJwtKey(keyPath?: string): crypto.KeyObject | undefined {
  return keyPath ? loadJwtPublicKey(keyPath) : undefined;
}

export class HttpAuthenticator {
  private readonly staticToken: string | undefined;
  private readonly rbacPrincipals: readonly RbacPrincipalRecord[];
  private readonly jwtKey: crypto.KeyObject | undefined;
  private readonly jwtIssuer: string | undefined;
  private readonly jwtAudience: string | undefined;
  private readonly nowMs: () => number;

  constructor(config: HttpAuthConfig) {
    const env = config.env ?? process.env;
    this.nowMs = config.nowMs ?? Date.now;
    this.staticToken = resolveOptionalStaticToken(config.staticToken);
    this.rbacPrincipals = config.rbacFile ? loadRbacPrincipals(config.rbacFile, env) : [];
    this.jwtKey = resolveOptionalJwtKey(config.jwtPublicKeyFile);
    this.jwtIssuer = config.jwtIssuer;
    this.jwtAudience = config.jwtAudience;
    this.assertConfigured();
  }

  authenticate(authHeader?: string): AuthenticatedPrincipal {
    const token = extractBearerToken(authHeader);
    const matched = this.tryRbac(token) ?? this.tryStatic(token) ?? this.tryJwt(token);
    if (!matched) throw unauthorized('Invalid Bearer credentials.');
    return matched;
  }

  private assertConfigured(): void {
    if (!this.staticToken && this.rbacPrincipals.length === 0 && !this.jwtKey) {
      throw configError(
        'Streamable HTTP requires fail-closed auth: configure MCP_HTTP_TOKEN (>=32 chars), MCP_HTTP_RBAC_FILE (0600), or MCP_HTTP_JWT_PUBLIC_KEY_FILE (0600).'
      );
    }
  }

  private tryRbac(token: string): AuthenticatedPrincipal | undefined {
    const found = this.rbacPrincipals.find((p) => timingSafeEqualStr(p.token, token));
    return found ? { id: found.id, scopes: found.scopes, authMode: 'rbac-yaml' } : undefined;
  }

  private tryStatic(token: string): AuthenticatedPrincipal | undefined {
    if (!this.staticToken || !timingSafeEqualStr(this.staticToken, token)) return undefined;
    return {
      id: 'static-bearer',
      scopes: new Set([
        'dockerhub:read',
        'dockerhub:mutate',
        'dockerhub:admin',
        'dockerhub:metrics',
      ]),
      authMode: 'static-bearer',
    };
  }

  private isValidJwt(decoded: ParsedJwt, key: crypto.KeyObject): boolean {
    const alg = decoded.header.alg ?? '';
    return (
      ALLOWED_JWT_ALGS.has(alg) &&
      this.validateJwtClaims(decoded.payload) &&
      verifyJwtSignature(alg, decoded.signingInput, decoded.sigB64, key)
    );
  }

  private tryJwt(token: string): AuthenticatedPrincipal | undefined {
    if (!this.jwtKey) return undefined;
    const decoded = parseJwtHeaderAndPayload(token);
    if (!decoded || !this.isValidJwt(decoded, this.jwtKey)) return undefined;
    return {
      id: decoded.payload.sub ?? 'jwt-principal',
      scopes: extractJwtScopes(decoded.payload),
      authMode: 'jwt',
    };
  }

  private validateJwtClaims(payload: ParsedJwt['payload']): boolean {
    if (!isWithinJwtTimeWindow(payload, this.nowMs())) return false;
    if (this.jwtIssuer && payload.iss !== this.jwtIssuer) return false;
    return matchesAudience(payload.aud, this.jwtAudience);
  }
}

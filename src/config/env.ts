// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { configError } from '../security/errors.js';
import { parseExtraHostList, validateNamespace } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import { parseToolsetProfile, type ToolsetProfile } from './profiles.js';

export type AccountType = 'personal' | 'organization' | 'anonymous';

export interface EnvSettings {
  readonly username?: string;
  readonly token?: string;
  readonly defaultNamespace?: string;
  readonly accountType: AccountType;
  readonly inventoryFile?: string;
  readonly profile: ToolsetProfile;
  readonly allowWrites: boolean;
  readonly accountAllowWrites?: boolean;
  readonly allowRepoDelete: boolean;
  readonly allowTokenMutations: boolean;
  readonly allowOrgMutations: boolean;
  readonly offline: boolean;
  readonly protectedRepos: readonly string[];
  readonly ociExtraRegistries: readonly string[];
  readonly ociExtraAuthRealms: readonly string[];
  readonly ociExtraBlobHosts: readonly string[];
  readonly planSigningSecret?: string;
  readonly planJournalFile?: string;
  readonly dataDir?: string;
  readonly auditLogFile?: string;
  readonly requestTimeoutMs: number;
  readonly tokenUuid?: string;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_TIMEOUT_MS = 15_000;
const TRUE_VALUES = new Set(['true', '1']);
const FALSE_VALUES = new Set(['false', '0']);
const ACCOUNT_TYPES = new Set<string>(['personal', 'organization', 'anonymous']);

function normLower(raw: string | undefined): string {
  return raw ? raw.trim().toLowerCase() : '';
}

function normTrim(raw: string | undefined): string {
  return raw ? raw.trim() : '';
}

export function parseBoolFlag(raw: string | undefined, defaultValue = false): boolean {
  const normalized = normLower(raw);
  if (normalized === '') return defaultValue;
  if (TRUE_VALUES.has(normalized)) return true;
  if (FALSE_VALUES.has(normalized)) return false;
  throw configError(`Invalid boolean value "${normTrim(raw)}". Expected true or false.`);
}

export function parseAccountType(raw: string | undefined): AccountType {
  const normalized = normLower(raw);
  if (normalized === '') return 'personal';
  if (ACCOUNT_TYPES.has(normalized)) return normalized as AccountType;
  throw configError(
    `Invalid DOCKERHUB_ACCOUNT_TYPE "${normTrim(raw)}". Expected personal, organization, or anonymous.`
  );
}

export function parseCommaList(raw: string | undefined): readonly string[] {
  const trimmed = normTrim(raw);
  if (!trimmed) return [];
  return trimmed
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function isValidTimeout(parsed: number): boolean {
  return !Number.isNaN(parsed) && parsed >= 100 && parsed <= MAX_TIMEOUT_MS;
}

function parseTimeoutMs(raw: string | undefined): number {
  const trimmed = normTrim(raw);
  if (!trimmed) return DEFAULT_TIMEOUT_MS;
  if (!/^\d+$/.test(trimmed)) {
    throw configError(
      `DOCKERHUB_TIMEOUT_MS must be an integer between 100 and ${String(MAX_TIMEOUT_MS)}.`
    );
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!isValidTimeout(parsed)) {
    throw configError(`DOCKERHUB_TIMEOUT_MS must be between 100 and ${String(MAX_TIMEOUT_MS)}.`);
  }
  return parsed;
}

function parseOptionalString(raw: string | undefined): string | undefined {
  const trimmed = raw?.trim() ?? '';
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseOptionalNamespace(raw: string | undefined): string | undefined {
  const value = parseOptionalString(raw);
  return value ? validateNamespace(value) : undefined;
}

function parseOptionalBool(raw: string | undefined): boolean | undefined {
  const trimmed = raw?.trim() ?? '';
  return trimmed === '' ? undefined : parseBoolFlag(trimmed);
}

export function loadEnvSettings(env: NodeJS.ProcessEnv = process.env): EnvSettings {
  return {
    accountType: parseAccountType(env['DOCKERHUB_ACCOUNT_TYPE']),
    profile: parseToolsetProfile(env['DOCKERHUB_PROFILE']),
    allowWrites: parseBoolFlag(env['DOCKERHUB_ALLOW_WRITES'], false),
    allowRepoDelete: parseBoolFlag(env['DOCKERHUB_ALLOW_REPO_DELETE'], false),
    allowTokenMutations: parseBoolFlag(env['DOCKERHUB_ALLOW_TOKEN_MUTATIONS'], false),
    allowOrgMutations: parseBoolFlag(env['DOCKERHUB_ALLOW_ORG_MUTATIONS'], false),
    offline: parseBoolFlag(env['DOCKERHUB_OFFLINE'], false),
    protectedRepos: parseCommaList(env['DOCKERHUB_PROTECTED_REPOS']),
    ociExtraRegistries: parseExtraHostList(
      env['DOCKERHUB_OCI_EXTRA_REGISTRIES'],
      'DOCKERHUB_OCI_EXTRA_REGISTRIES'
    ),
    ociExtraAuthRealms: parseExtraHostList(
      env['DOCKERHUB_OCI_EXTRA_AUTH_REALMS'],
      'DOCKERHUB_OCI_EXTRA_AUTH_REALMS'
    ),
    ociExtraBlobHosts: parseExtraHostList(
      env['DOCKERHUB_OCI_EXTRA_BLOB_HOSTS'],
      'DOCKERHUB_OCI_EXTRA_BLOB_HOSTS'
    ),
    requestTimeoutMs: parseTimeoutMs(env['DOCKERHUB_TIMEOUT_MS']),
    ...definedFields({
      username: parseOptionalString(env['DOCKERHUB_USERNAME']),
      token: parseOptionalString(env['DOCKERHUB_TOKEN']),
      defaultNamespace: parseOptionalNamespace(env['DOCKERHUB_DEFAULT_NAMESPACE']),
      inventoryFile: parseOptionalString(env['DOCKERHUB_INVENTORY_FILE']),
      accountAllowWrites: parseOptionalBool(env['DOCKERHUB_ACCOUNT_ALLOW_WRITES']),
      planSigningSecret: parseOptionalString(env['DOCKERHUB_PLAN_SIGNING_SECRET']),
      planJournalFile: parseOptionalString(env['DOCKERHUB_PLAN_JOURNAL_FILE']),
      dataDir: parseOptionalString(env['DOCKERHUB_DATA_DIR']),
      auditLogFile: parseOptionalString(env['DOCKERHUB_AUDIT_LOG_FILE']),
      tokenUuid: parseOptionalString(env['DOCKERHUB_TOKEN_UUID']),
    }),
  };
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as yaml from 'yaml';
import { configError, securityError } from '../security/errors.js';
import { readSecureFileUtf8 } from '../security/fileGuard.js';
import { validateNamespace } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import { loadEnvSettings, parseAccountType, type AccountType, type EnvSettings } from './env.js';
import type { ToolsetProfile } from './profiles.js';

const FORBIDDEN_CLEARTEXT_KEYS = new Set<string>([
  'token',
  'pat',
  'oat',
  'password',
  'secret',
  'access_token',
  'refresh_token',
  'private_key',
  'passphrase',
]);

export interface AccountConfig {
  readonly id: string;
  readonly username?: string;
  readonly token?: string;
  readonly tokenEnvName?: string;
  readonly accountType: AccountType;
  readonly defaultNamespace?: string;
  readonly allowWrites: boolean;
  readonly protectedRepos: readonly string[];
  readonly tokenUuid?: string;
}

export interface RuntimeConfig {
  readonly accounts: ReadonlyMap<string, AccountConfig>;
  readonly defaultAccountId: string;
  readonly profile: ToolsetProfile;
  readonly allowWrites: boolean;
  readonly allowRepoDelete: boolean;
  readonly allowTokenMutations: boolean;
  readonly allowOrgMutations: boolean;
  readonly offline: boolean;
  readonly protectedRepos: readonly string[];
  readonly planSigningSecret?: string;
  readonly auditLogFile?: string;
  readonly requestTimeoutMs: number;
}

interface RawInventoryFile {
  readonly version?: number;
  readonly default_account?: string;
  readonly accounts?: Record<string, RawAccountEntry>;
}

interface RawAccountEntry {
  readonly username?: string;
  readonly token_env?: string;
  readonly account_type?: string;
  readonly default_namespace?: string;
  readonly allow_writes?: boolean;
  readonly protected_repos?: readonly string[];
  readonly token_uuid_env?: string;
}

function assertObjectCleartextFree(obj: Record<string, unknown>, pathLabel: string): void {
  for (const [key, val] of Object.entries(obj)) {
    if (FORBIDDEN_CLEARTEXT_KEYS.has(key.toLowerCase())) {
      throw securityError(
        'SECRET_IN_CLEARTEXT',
        `Cleartext secret field "${key}" is forbidden at ${pathLabel}; use *_env references only.`
      );
    }
    assertNoCleartextSecrets(val, `${pathLabel}.${key}`);
  }
}

function assertNoCleartextSecrets(node: unknown, pathLabel: string): void {
  if (Array.isArray(node)) {
    node.forEach((item, idx) => assertNoCleartextSecrets(item, `${pathLabel}[${String(idx)}]`));
    return;
  }
  if (typeof node === 'object' && node !== null) {
    assertObjectCleartextFree(node as Record<string, unknown>, pathLabel);
  }
}

function readRequiredEnv(env: NodeJS.ProcessEnv, envName: string, accountId: string): string {
  const secretValue = env[envName]?.trim() ?? '';
  if (!secretValue) {
    throw configError(`Environment variable "${envName}" for account "${accountId}" is not set.`);
  }
  return secretValue;
}

function resolveAccountToken(
  id: string,
  entry: RawAccountEntry,
  accountType: AccountType,
  env: NodeJS.ProcessEnv
): { readonly token?: string; readonly tokenEnvName?: string } {
  if (accountType === 'anonymous') return {};
  const envName = entry.token_env?.trim() ?? '';
  if (!envName) {
    throw configError(`Account "${id}" requires token_env for account_type "${accountType}".`);
  }
  return { token: readRequiredEnv(env, envName, id), tokenEnvName: envName };
}

function resolveNamespaceForEntry(
  entry: RawAccountEntry,
  accountType: AccountType
): string | undefined {
  if (accountType === 'anonymous') return undefined;
  const candidate = (entry.default_namespace ?? entry.username ?? '').trim();
  return candidate ? validateNamespace(candidate.toLowerCase()) : undefined;
}

function resolveOptionalUuid(entry: RawAccountEntry, env: NodeJS.ProcessEnv): string | undefined {
  const key = entry.token_uuid_env?.trim();
  if (!key) return undefined;
  const val = env[key]?.trim();
  return val || undefined;
}

function buildAccountFromRaw(
  id: string,
  entry: RawAccountEntry,
  env: NodeJS.ProcessEnv
): AccountConfig {
  const accountType = parseAccountType(entry.account_type);
  const tokenInfo = resolveAccountToken(id, entry, accountType, env);
  return {
    id,
    accountType,
    allowWrites: entry.allow_writes === true,
    protectedRepos: entry.protected_repos ?? [],
    ...tokenInfo,
    ...definedFields({
      username: entry.username?.trim() || undefined,
      defaultNamespace: resolveNamespaceForEntry(entry, accountType),
      tokenUuid: resolveOptionalUuid(entry, env),
    }),
  };
}

function parseInventoryContent(rawText: string): RawInventoryFile {
  const parsed: unknown = yaml.parse(rawText);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw configError('Inventory file must contain a YAML/JSON object.');
  }
  assertNoCleartextSecrets(parsed, 'inventory');
  return parsed;
}

function resolveDefaultAccountId(
  parsed: RawInventoryFile,
  accounts: ReadonlyMap<string, AccountConfig>
): string {
  const firstId = [...accounts.keys()][0]!;
  const defaultId = parsed.default_account?.trim() || firstId;
  if (!accounts.has(defaultId)) {
    throw configError(`default_account "${defaultId}" does not exist in inventory.`);
  }
  return defaultId;
}

function loadInventoryAccounts(
  inventoryFile: string,
  env: NodeJS.ProcessEnv
): { readonly accounts: Map<string, AccountConfig>; readonly defaultAccountId: string } {
  const parsed = parseInventoryContent(
    readSecureFileUtf8(inventoryFile, { requireMode0600: true })
  );
  const entries = Object.entries(parsed.accounts ?? {});
  if (entries.length === 0) {
    throw configError('Inventory file must define at least one account under "accounts".');
  }
  const accounts = new Map<string, AccountConfig>();
  for (const [id, entry] of entries) {
    accounts.set(id, buildAccountFromRaw(id, entry, env));
  }
  return { accounts, defaultAccountId: resolveDefaultAccountId(parsed, accounts) };
}

function isAnonymousSingle(settings: EnvSettings): boolean {
  return !settings.username || !settings.token || settings.accountType === 'anonymous';
}

function buildSingleAccountRuntime(settings: EnvSettings): {
  readonly accounts: Map<string, AccountConfig>;
  readonly defaultAccountId: string;
} {
  const accounts = new Map<string, AccountConfig>();
  if (isAnonymousSingle(settings)) {
    accounts.set('anonymous', {
      id: 'anonymous',
      accountType: 'anonymous',
      allowWrites: false,
      protectedRepos: [],
    });
    return { accounts, defaultAccountId: 'anonymous' };
  }
  const username = settings.username!;
  accounts.set('default', {
    id: 'default',
    username,
    token: settings.token!,
    tokenEnvName: 'DOCKERHUB_TOKEN',
    accountType: settings.accountType,
    defaultNamespace: settings.defaultNamespace ?? validateNamespace(username.toLowerCase()),
    allowWrites: settings.accountAllowWrites ?? settings.allowWrites,
    protectedRepos: settings.protectedRepos,
    ...definedFields({ tokenUuid: settings.tokenUuid }),
  });
  return { accounts, defaultAccountId: 'default' };
}

export function loadRuntimeConfig(env: NodeJS.ProcessEnv = process.env): RuntimeConfig {
  const settings = loadEnvSettings(env);
  const loaded = settings.inventoryFile
    ? loadInventoryAccounts(settings.inventoryFile, env)
    : buildSingleAccountRuntime(settings);
  return {
    accounts: loaded.accounts,
    defaultAccountId: loaded.defaultAccountId,
    profile: settings.profile,
    allowWrites: settings.allowWrites,
    allowRepoDelete: settings.allowRepoDelete,
    allowTokenMutations: settings.allowTokenMutations,
    allowOrgMutations: settings.allowOrgMutations,
    offline: settings.offline,
    protectedRepos: settings.protectedRepos,
    requestTimeoutMs: settings.requestTimeoutMs,
    ...definedFields({
      planSigningSecret: settings.planSigningSecret,
      auditLogFile: settings.auditLogFile,
    }),
  };
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as yaml from 'yaml';
import { configError } from '../security/errors.js';
import { assertNoCleartextSecrets, readSecureFileUtf8 } from '../security/fileGuard.js';
import { validateNamespace } from '../security/validators.js';
import { definedFields } from '../utils/compact.js';
import { loadEnvSettings, parseAccountType, type AccountType, type EnvSettings } from './env.js';
import type { ToolsetProfile } from './profiles.js';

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
  readonly ociExtraRegistries: readonly string[];
  readonly ociExtraAuthRealms: readonly string[];
  readonly ociExtraBlobHosts: readonly string[];
  readonly planSigningSecret?: string;
  readonly planJournalFile?: string;
  readonly dataDir?: string;
  readonly auditLogFile?: string;
  readonly requestTimeoutMs: number;
}

interface RawInventoryFile {
  readonly version?: unknown;
  readonly default_account?: unknown;
  readonly accounts?: unknown;
}

interface RawAccountEntry {
  readonly username?: unknown;
  readonly token_env?: unknown;
  readonly account_type?: unknown;
  readonly default_namespace?: unknown;
  readonly allow_writes?: unknown;
  readonly protected_repos?: unknown;
  readonly token_uuid_env?: unknown;
}

function readOptionalStringField(raw: unknown, label: string): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string') {
    throw configError(`${label} must be a string.`);
  }
  return raw;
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
  const envName =
    readOptionalStringField(entry.token_env, `Account "${id}" token_env`)?.trim() ?? '';
  if (!envName) {
    throw configError(`Account "${id}" requires token_env for account_type "${accountType}".`);
  }
  return { token: readRequiredEnv(env, envName, id), tokenEnvName: envName };
}

function resolveAccountUsername(
  id: string,
  entry: RawAccountEntry,
  accountType: AccountType
): string | undefined {
  if (accountType === 'anonymous') return undefined;
  const raw = entry.username;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw configError(
      `Account "${id}" requires a non-empty username for account_type "${accountType}".`
    );
  }
  return raw.trim();
}

function resolveAllowWritesFlag(
  raw: unknown,
  accountId: string,
  accountType: AccountType
): boolean {
  if (raw === undefined) return false;
  if (typeof raw !== 'boolean') {
    throw configError(`Account "${accountId}" allow_writes must be a boolean.`);
  }
  if (raw && accountType === 'anonymous') {
    throw configError(`Anonymous account "${accountId}" cannot enable allow_writes.`);
  }
  return raw;
}

function resolveNamespaceForEntry(
  entry: RawAccountEntry,
  accountType: AccountType,
  username?: string
): string | undefined {
  if (accountType === 'anonymous') return undefined;
  const rawNs = readOptionalStringField(
    entry.default_namespace,
    'Account default_namespace'
  )?.trim();
  return validateNamespace((rawNs || username!).toLowerCase());
}

function resolveOptionalUuid(
  id: string,
  entry: RawAccountEntry,
  env: NodeJS.ProcessEnv
): string | undefined {
  const key = readOptionalStringField(
    entry.token_uuid_env,
    `Account "${id}" token_uuid_env`
  )?.trim();
  if (!key) return undefined;
  const val = env[key]?.trim();
  return val || undefined;
}

function parseProtectedReposField(raw: unknown, accountId: string): readonly string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.some((item) => typeof item !== 'string')) {
    throw configError(`Account "${accountId}" protected_repos must be a string array.`);
  }
  return raw as readonly string[];
}

function assertAccountEntryObject(raw: unknown, id: string): RawAccountEntry {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw configError(`Inventory account "${id}" must be a YAML/JSON object.`);
  }
  return raw;
}

function buildAccountFromRaw(id: string, rawEntry: unknown, env: NodeJS.ProcessEnv): AccountConfig {
  const entry = assertAccountEntryObject(rawEntry, id);
  const rawType = readOptionalStringField(entry.account_type, `Account "${id}" account_type`);
  const accountType = parseAccountType(rawType);
  const username = resolveAccountUsername(id, entry, accountType);
  const tokenInfo = resolveAccountToken(id, entry, accountType, env);
  return {
    id,
    accountType,
    allowWrites: resolveAllowWritesFlag(entry.allow_writes, id, accountType),
    protectedRepos: parseProtectedReposField(entry.protected_repos, id),
    ...tokenInfo,
    ...definedFields({
      username,
      defaultNamespace: resolveNamespaceForEntry(entry, accountType, username),
      tokenUuid: resolveOptionalUuid(id, entry, env),
    }),
  };
}

function parseYamlSafe(rawText: string): unknown {
  try {
    return yaml.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw configError(`Invalid inventory YAML/JSON syntax: ${msg}`);
  }
}

function assertInventoryObject(parsed: unknown): RawInventoryFile {
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw configError('Inventory file must contain a YAML/JSON object.');
  }
  return parsed;
}

function assertInventoryVersion(version: unknown): void {
  if (version !== undefined && version !== 1) {
    throw configError(
      `Unsupported inventory schema version "${JSON.stringify(version)}". Expected 1.`
    );
  }
}

function parseInventoryContent(rawText: string): RawInventoryFile {
  const file = assertInventoryObject(parseYamlSafe(rawText));
  assertInventoryVersion(file.version);
  assertNoCleartextSecrets(file, 'inventory');
  return file;
}

function extractAccountsRecord(rawAccounts: unknown): Record<string, unknown> {
  if (typeof rawAccounts !== 'object' || rawAccounts === null || Array.isArray(rawAccounts)) {
    throw configError('Inventory file must define at least one account under "accounts".');
  }
  return rawAccounts as Record<string, unknown>;
}

function resolveDefaultAccountId(
  parsed: RawInventoryFile,
  accounts: ReadonlyMap<string, AccountConfig>
): string {
  const firstId = [...accounts.keys()][0]!;
  const rawDefault = readOptionalStringField(parsed.default_account, 'default_account')?.trim();
  const defaultId = rawDefault || firstId;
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
  const entries = Object.entries(extractAccountsRecord(parsed.accounts));
  if (entries.length === 0) {
    throw configError('Inventory file must define at least one account under "accounts".');
  }
  const accounts = new Map<string, AccountConfig>();
  for (const [id, entry] of entries) {
    accounts.set(id, buildAccountFromRaw(id, entry, env));
  }
  return { accounts, defaultAccountId: resolveDefaultAccountId(parsed, accounts) };
}

function assertConsistentSingleCredentials(settings: EnvSettings): void {
  if (settings.accountType === 'anonymous') return;
  const hasUser = Boolean(settings.username);
  const hasToken = Boolean(settings.token);
  if (hasUser !== hasToken) {
    throw configError(
      'Partial Docker Hub credentials detected: set both DOCKERHUB_USERNAME and DOCKERHUB_TOKEN, or omit both for anonymous mode.'
    );
  }
}

function isAnonymousSingle(settings: EnvSettings): boolean {
  assertConsistentSingleCredentials(settings);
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
    ociExtraRegistries: settings.ociExtraRegistries,
    ociExtraAuthRealms: settings.ociExtraAuthRealms,
    ociExtraBlobHosts: settings.ociExtraBlobHosts,
    requestTimeoutMs: settings.requestTimeoutMs,
    ...definedFields({
      planSigningSecret: settings.planSigningSecret,
      planJournalFile: settings.planJournalFile,
      dataDir: settings.dataDir,
      auditLogFile: settings.auditLogFile,
    }),
  };
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  loadEnvSettings,
  parseAccountType,
  parseBoolFlag,
  parseCommaList,
} from '../../src/config/env.js';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import {
  ALL_TOOL_PROFILES,
  getToolsForProfile,
  parseToolsetProfile,
  profileAllows,
} from '../../src/config/profiles.js';
import { writeAtomicFile0600 } from '../../src/security/fileGuard.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/version.js';

describe('Wave 1 Config, Profiles & Split-Credential Inventory (REQ-001, REQ-002, REQ-003, REQ-015)', () => {
  let tmpDir: string;

  beforeEach(() => {
    const base = fs.realpathSync(os.tmpdir());
    tmpDir = fs.mkdtempSync(path.join(base, 'mcp-dh-cfg-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('REQ-001 exposes package metadata and enforces exact 19/28/35/36 profile tool counts', () => {
    expect(PACKAGE_NAME).toBe('@sinfallas/mcp-dockerhub-rest');
    expect(PACKAGE_VERSION).toMatch(/^\d+\.\d+\.\d+/);

    expect(ALL_TOOL_PROFILES).toHaveLength(36);
    expect(getToolsForProfile('sre-ro')).toHaveLength(19);
    expect(getToolsForProfile('release-ops')).toHaveLength(28);
    expect(getToolsForProfile('admin-ops')).toHaveLength(35);
    expect(getToolsForProfile('full')).toHaveLength(36);

    expect(parseToolsetProfile(undefined)).toBe('sre-ro');
    expect(parseToolsetProfile('release-ops')).toBe('release-ops');
    expect(parseToolsetProfile('admin-ops')).toBe('admin-ops');
    expect(parseToolsetProfile('full')).toBe('full');
    expect(() => parseToolsetProfile('invalid-profile')).toThrowError(/Invalid DOCKERHUB_PROFILE/);
    expect(profileAllows('admin-ops', 'release-ops')).toBe(true);
    expect(profileAllows('sre-ro', 'release-ops')).toBe(false);
  });

  it('REQ-002 loads single-account, anonymous, and boolean/timeout env settings', () => {
    expect(parseBoolFlag(undefined, false)).toBe(false);
    expect(parseBoolFlag('true')).toBe(true);
    expect(parseBoolFlag('1')).toBe(true);
    expect(parseBoolFlag('false')).toBe(false);
    expect(parseBoolFlag('0')).toBe(false);
    expect(() => parseBoolFlag('maybe')).toThrowError(/Invalid boolean/);

    expect(parseAccountType(undefined)).toBe('personal');
    expect(parseAccountType('organization')).toBe('organization');
    expect(parseAccountType('anonymous')).toBe('anonymous');
    expect(() => parseAccountType('enterprise')).toThrowError(/Invalid DOCKERHUB_ACCOUNT_TYPE/);

    expect(parseCommaList(undefined)).toEqual([]);
    expect(parseCommaList('acme/prod-*, acme/base-*')).toEqual(['acme/prod-*', 'acme/base-*']);

    // Default anonymous when no creds provided
    const anonCfg = loadRuntimeConfig({});
    expect(anonCfg.defaultAccountId).toBe('anonymous');
    expect(anonCfg.profile).toBe('sre-ro');
    expect(anonCfg.allowWrites).toBe(false);
    expect(anonCfg.accounts.get('anonymous')?.accountType).toBe('anonymous');

    // Single authenticated account with full flags
    const singleCfg = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_env_0001',
      DOCKERHUB_DEFAULT_NAMESPACE: 'acme-ns',
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'release-ops',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_ACCOUNT_ALLOW_WRITES: 'false',
      DOCKERHUB_ALLOW_REPO_DELETE: 'true',
      DOCKERHUB_ALLOW_TOKEN_MUTATIONS: 'true',
      DOCKERHUB_ALLOW_ORG_MUTATIONS: 'true',
      DOCKERHUB_OFFLINE: 'true',
      DOCKERHUB_PROTECTED_REPOS: 'acme/prod-*',
      DOCKERHUB_PLAN_SIGNING_SECRET: 'dummy-signing-secret-0123456789abcdef',
      DOCKERHUB_AUDIT_LOG_FILE: path.join(tmpDir, 'audit.ndjson'),
      DOCKERHUB_DATA_DIR: tmpDir,
      DOCKERHUB_PLAN_JOURNAL_FILE: path.join(tmpDir, 'journal.json'),
      DOCKERHUB_TIMEOUT_MS: '5000',
      DOCKERHUB_TOKEN_UUID: '11111111-1111-4111-8111-111111111111',
    });
    expect(singleCfg.defaultAccountId).toBe('default');
    expect(singleCfg.allowWrites).toBe(true);
    expect(singleCfg.dataDir).toBe(tmpDir);
    expect(singleCfg.planJournalFile).toBe(path.join(tmpDir, 'journal.json'));
    expect(singleCfg.accounts.get('default')?.allowWrites).toBe(false);
    expect(singleCfg.accounts.get('default')?.defaultNamespace).toBe('acme-ns');
    expect(singleCfg.accounts.get('default')?.tokenUuid).toBe(
      '11111111-1111-4111-8111-111111111111'
    );
    expect(singleCfg.requestTimeoutMs).toBe(5000);

    // Invalid timeouts (out-of-range or trailing suffix) and partial single-account creds rejected
    expect(() => loadEnvSettings({ DOCKERHUB_TIMEOUT_MS: '999999' })).toThrowError(
      /DOCKERHUB_TIMEOUT_MS/
    );
    expect(() => loadEnvSettings({ DOCKERHUB_TIMEOUT_MS: '5000ms' })).toThrowError(
      /DOCKERHUB_TIMEOUT_MS/
    );
    expect(() => loadRuntimeConfig({ DOCKERHUB_USERNAME: 'acme' })).toThrowError(
      /Partial Docker Hub credentials/
    );
    expect(() => loadRuntimeConfig({ DOCKERHUB_TOKEN: 'fake_only_tok' })).toThrowError(
      /Partial Docker Hub credentials/
    );
  });

  it('REQ-002 & REQ-003 loads 0600 multi-account YAML/JSON inventory with *_env refs and rejects cleartext secrets', () => {
    const invPath = path.join(tmpDir, 'accounts.yaml');
    writeAtomicFile0600(
      invPath,
      [
        'version: 1',
        'default_account: org-release',
        'accounts:',
        '  pub:',
        '    account_type: anonymous',
        '  org-release:',
        '    username: acme',
        '    token_env: TEST_DH_OAT',
        '    token_uuid_env: TEST_DH_UUID',
        '    account_type: organization',
        '    default_namespace: acme',
        '    allow_writes: true',
        '    protected_repos:',
        '      - "acme/prod-*"',
      ].join('\n')
    );

    const cfg = loadRuntimeConfig({
      DOCKERHUB_INVENTORY_FILE: invPath,
      TEST_DH_OAT: 'fake_oat_env_0001',
      TEST_DH_UUID: '11111111-1111-4111-8111-111111111111',
    });
    expect(cfg.defaultAccountId).toBe('org-release');
    expect(cfg.accounts.size).toBe(2);
    expect(cfg.accounts.get('org-release')?.token).toBe('fake_oat_env_0001');
    expect(cfg.accounts.get('org-release')?.allowWrites).toBe(true);
    expect(cfg.accounts.get('pub')?.accountType).toBe('anonymous');

    // Missing referenced env var fails
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: invPath })).toThrowError(
      /TEST_DH_OAT/
    );

    // Cleartext secret key rejected with exit code 6
    const badSecretPath = path.join(tmpDir, 'bad-secret.yaml');
    writeAtomicFile0600(
      badSecretPath,
      'accounts:\n  bad:\n    username: acme\n    token: fake_plaintext\n'
    );
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badSecretPath })).toThrowError(
      /Cleartext secret field/
    );

    // Cleartext inside array rejected too
    const badArrPath = path.join(tmpDir, 'bad-arr.yaml');
    writeAtomicFile0600(badArrPath, 'accounts:\n  bad:\n    notes:\n      - password: fake\n');
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badArrPath })).toThrowError(
      /Cleartext secret field/
    );

    // Missing token_env, missing accounts, invalid default_account, non-object YAML
    const noTokenEnv = path.join(tmpDir, 'no-token-env.yaml');
    writeAtomicFile0600(noTokenEnv, 'accounts:\n  a:\n    username: acme\n');
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: noTokenEnv })).toThrowError(
      /requires token_env/
    );

    const emptyAccounts = path.join(tmpDir, 'empty.yaml');
    writeAtomicFile0600(emptyAccounts, 'version: 1\naccounts: {}\n');
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: emptyAccounts })).toThrowError(
      /at least one account/
    );

    const badDefault = path.join(tmpDir, 'bad-default.yaml');
    writeAtomicFile0600(
      badDefault,
      'default_account: ghost\naccounts:\n  pub:\n    account_type: anonymous\n'
    );
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badDefault })).toThrowError(
      /does not exist/
    );

    const nonObject = path.join(tmpDir, 'scalar.yaml');
    writeAtomicFile0600(nonObject, '- a\n- b\n');
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: nonObject })).toThrowError(
      /YAML\/JSON object/
    );

    const badVer = path.join(tmpDir, 'bad-ver.yaml');
    writeAtomicFile0600(badVer, 'version: 2\naccounts:\n  pub:\n    account_type: anonymous\n');
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badVer })).toThrowError(
      /schema version/
    );

    const badYaml = path.join(tmpDir, 'bad-yaml.yaml');
    writeAtomicFile0600(badYaml, 'accounts:\n  a: [unterminated\n');
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badYaml })).toThrowError(
      /YAML\/JSON syntax/
    );

    const badEntry = path.join(tmpDir, 'bad-entry.yaml');
    writeAtomicFile0600(badEntry, 'accounts:\n  a: null\n');
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badEntry })).toThrowError(
      /YAML\/JSON object/
    );

    const badProt = path.join(tmpDir, 'bad-prot.yaml');
    writeAtomicFile0600(
      badProt,
      'accounts:\n  pub:\n    account_type: anonymous\n    protected_repos: "not-array"\n'
    );
    expect(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: badProt })).toThrowError(
      /string array/
    );

    // Optional defaults in inventory (no default_account, no default_namespace, unset token_uuid_env) & single-account fallback
    const minimalInv = path.join(tmpDir, 'minimal.yaml');
    writeAtomicFile0600(
      minimalInv,
      [
        'accounts:',
        '  minimal:',
        '    username: acme',
        '    token_env: TEST_MIN_PAT',
        '    token_uuid_env: UNSET_UUID_VAR',
        '  nouser:',
        '    token_env: TEST_MIN_PAT',
      ].join('\n')
    );
    const minCfg = loadRuntimeConfig({
      DOCKERHUB_INVENTORY_FILE: minimalInv,
      TEST_MIN_PAT: 'fake_pat_min_01',
    });
    expect(minCfg.defaultAccountId).toBe('minimal');
    expect(minCfg.accounts.get('minimal')?.defaultNamespace).toBe('acme');
    expect(minCfg.accounts.get('minimal')?.tokenUuid).toBeUndefined();
    expect(minCfg.accounts.get('nouser')?.defaultNamespace).toBeUndefined();

    const simpleSingle = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_single_01',
    });
    expect(simpleSingle.accounts.get('default')?.defaultNamespace).toBe('acme');
    expect(simpleSingle.accounts.get('default')?.allowWrites).toBe(false);
  });
});

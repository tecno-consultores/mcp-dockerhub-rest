// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import type { ToolsetProfile } from '../../src/config/profiles.js';
import { createDockerHubMcpServer } from '../../src/mcp/server.js';
import { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

describe('Wave 2 Real MCP SDK InMemoryTransport Contract (REQ-012..REQ-015, REQ-019)', () => {
  const fake = new FakeDockerHubServer();
  let baseUrl = '';
  let tmpDir = '';

  beforeAll(async () => {
    baseUrl = await fake.start();
    tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mcp-dh-sdk-'));
  });

  afterAll(async () => {
    await fake.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function connectWithProfile(
    profile: ToolsetProfile,
    envExtra: Record<string, string> = {}
  ) {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: profile,
      DOCKERHUB_TOKEN_UUID: '11111111-1111-4111-8111-111111111111',
      ...envExtra,
    });
    const created = createDockerHubMcpServer({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
      dnsResolver: async () => [{ address: '93.184.216.34' }],
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await created.server.connect(st);
    const client = new Client({ name: 'qa-11x-sdk-contract', version: '1.0.0' });
    await client.connect(ct);
    return {
      client,
      created,
      close: async () => {
        await client.close();
        await created.server.close();
      },
    };
  }

  it('REQ-019 & REQ-033 expose exact 20/29/36/37 tools across 4 profiles plus 4 resources and 4 SEC-17 prompts over InMemoryTransport', async () => {
    const expected: Array<[ToolsetProfile, number]> = [
      ['sre-ro', 20],
      ['release-ops', 29],
      ['admin-ops', 36],
      ['full', 37],
    ];
    for (const [profile, count] of expected) {
      const conn = await connectWithProfile(profile);
      try {
        const tools = await conn.client.listTools();
        expect(tools.tools).toHaveLength(count);
        expect(conn.created.registeredToolNames).toHaveLength(count);
        for (const tool of tools.tools) {
          expect(tool.outputSchema, `${tool.name} must expose outputSchema`).toBeDefined();
          expect(tool.annotations, `${tool.name} must expose annotations`).toBeDefined();
          expect(typeof tool.annotations?.readOnlyHint).toBe('boolean');
          expect(typeof tool.annotations?.destructiveHint).toBe('boolean');
          expect(typeof tool.annotations?.idempotentHint).toBe('boolean');
          expect(typeof tool.annotations?.openWorldHint).toBe('boolean');
          if (profile === 'sre-ro') {
            expect(tool.annotations?.readOnlyHint).toBe(true);
            expect(tool.annotations?.destructiveHint).toBe(false);
          }
        }

        const resources = await conn.client.listResources();
        expect(resources.resources).toHaveLength(4);

        const prompts = await conn.client.listPrompts();
        expect(prompts.prompts).toHaveLength(4);
      } finally {
        await conn.close();
      }
    }

    // Read all 4 resources & invoke all 4 prompts with SEC-17 control chars
    const conn = await connectWithProfile('sre-ro');
    try {
      for (const uri of [
        'dockerhub://accounts',
        'dockerhub://guardrails',
        'dockerhub://endpoints-catalog',
        'dockerhub://rate-limits',
      ]) {
        const res = await conn.client.readResource({ uri });
        const text = res.contents[0] && 'text' in res.contents[0] ? res.contents[0].text : '';
        expect(text).not.toContain('fake_pat_valid_0001');
        expect(JSON.parse(text)).toBeTruthy();
      }

      const p1 = await conn.client.getPrompt({
        name: 'sop_safe_tag_pruning',
        arguments: { repository: 'acme/webapp\u202E' },
      });
      expect(JSON.stringify(p1.messages)).toContain('acme/webapp');
      expect(JSON.stringify(p1.messages)).not.toContain('\u202E');

      const p2 = await conn.client.getPrompt({
        name: 'sop_ops11x_release_gate',
        arguments: { repository: 'acme/webapp', target_digest: `sha256:${'a'.repeat(64)}` },
      });
      expect(JSON.stringify(p2.messages)).toContain('hub_verify_ops11x_digest');

      const p3 = await conn.client.getPrompt({
        name: 'sop_repository_hardening',
        arguments: { namespace: 'acme' },
      });
      expect(JSON.stringify(p3.messages)).toContain('hub_export_compliance_sarif');

      const p4 = await conn.client.getPrompt({
        name: 'sop_token_rotation_audit',
        arguments: {},
      });
      expect(JSON.stringify(p4.messages)).toContain('D7');
    } finally {
      await conn.close();
    }
  });

  it('REQ-012, REQ-013, REQ-014 & REQ-015 drive full lifecycle across all 36 tools via InMemoryTransport with Safe Mode & partial batch check', async () => {
    const conn = await connectWithProfile('full', {
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_ALLOW_REPO_DELETE: 'true',
      DOCKERHUB_ALLOW_TOKEN_MUTATIONS: 'true',
      DOCKERHUB_ALLOW_ORG_MUTATIONS: 'true',
      DOCKERHUB_AUDIT_LOG_FILE: path.join(tmpDir, 'sdk-audit.ndjson'),
    });
    try {
      const call = async (name: string, args: Record<string, unknown> = {}) => {
        const res = await conn.client.callTool({ name, arguments: args });
        const contentItems = res.content as Array<{ type: string; text?: string }>;
        expect(contentItems.length).toBeGreaterThan(0);
        expect(contentItems[0]?.type).toBe('text');
        const parsedText = JSON.parse(contentItems[0]?.text ?? '{}') as Record<string, unknown>;
        expect(parsedText['ok']).toBe((res.structuredContent as { ok: boolean }).ok);
        return res.structuredContent as {
          ok: boolean;
          account: string;
          data?: any;
          error?: { code: string; message: string };
        };
      };

      // Account & discovery tools
      expect((await call('hub_whoami')).data.authenticated).toBe(true);
      expect((await call('hub_list_accounts')).data.accounts).toHaveLength(1);
      expect(
        (await call('hub_search_public', { query: 'webapp' })).data.items.length
      ).toBeGreaterThan(0);
      expect((await call('hub_get_rate_limits')).ok).toBe(true);

      // Repo CRUD + private-by-default + D4 privacy Safe Plan + D5 delete repo plan
      expect(
        (await call('hub_list_repositories', { namespace: 'acme' })).data.items.length
      ).toBeGreaterThan(0);
      expect(
        (await call('hub_get_repository', { namespace: 'acme', repository: 'webapp' })).data.name
      ).toBe('webapp');

      const created = await call('hub_create_repository', {
        namespace: 'acme',
        name: 'ephemeral-svc',
        description: 'Temp service',
      });
      expect(created.ok).toBe(true);
      expect(created.data.is_private).toBe(true); // private by default

      const updated = await call('hub_update_repository', {
        namespace: 'acme',
        repository: 'ephemeral-svc',
        description: 'Updated temp',
        full_description: '# Readme',
      });
      expect(updated.data.description).toBe('Updated temp');

      // D4 private -> public returns Safe Plan
      const pubPlanRes = await call('hub_set_repository_privacy', {
        namespace: 'acme',
        repository: 'ephemeral-svc',
        is_private: false,
      });
      expect(pubPlanRes.data.mode).toBe('SAFE_PLAN_REQUIRED');
      const pubPlan = pubPlanRes.data.plan;
      const insp = await call('hub_inspect_safe_plan', { plan_id: pubPlan.plan_id });
      expect(insp.data.consumed).toBe(false);
      const pubExec = await call('hub_execute_safe_plan', {
        plan_id: pubPlan.plan_id,
        signature: pubPlan.signature,
      });
      expect(pubExec.ok).toBe(true);
      expect(pubExec.data.results[0].status).toBe('UPDATED');

      // Setting back to private applies directly
      const privRes = await call('hub_set_repository_privacy', {
        namespace: 'acme',
        repository: 'ephemeral-svc',
        is_private: true,
      });
      expect(privRes.data.mode).toBe('APPLIED');

      // Tags, OCI inspection, compare, immutable tags
      expect(
        (await call('hub_list_tags', { namespace: 'acme', repository: 'webapp' })).data.items.length
      ).toBeGreaterThan(0);
      expect(
        (await call('hub_get_tag', { namespace: 'acme', repository: 'webapp', tag: '1.2.0' })).data
          .name
      ).toBe('1.2.0');
      expect(
        (
          await call('hub_inspect_oci_manifest', {
            namespace: 'acme',
            repository: 'webapp',
            reference: '1.2.0',
          })
        ).data.isMultiArch
      ).toBe(true);
      expect(
        (
          await call('hub_compare_tags', {
            namespace: 'acme',
            repository: 'webapp',
            base_ref: '1.1.0',
            target_ref: '1.2.0',
          })
        ).data.same_digest
      ).toBe(false);
      expect(
        (await call('hub_get_immutable_tags', { namespace: 'acme', repository: 'webapp' })).data
          .enabled
      ).toBe(true);
      expect(
        (
          await call('hub_verify_immutable_tags', {
            namespace: 'acme',
            repository: 'webapp',
            rules: ['^1\\.'],
          })
        ).data.matched_tags
      ).toContain('1.2.0');
      expect(
        (
          await call('hub_update_immutable_tags', {
            namespace: 'acme',
            repository: 'ephemeral-svc',
            enabled: true,
            rules: ['^v\\d+'],
          })
        ).data.enabled
      ).toBe(true);

      // Delete tag plan on D2-protected single tag throws GUARDRAIL_BLOCKED (strict REQ-016)
      const protTagPlan = await call('hub_delete_tag_plan', {
        namespace: 'acme',
        repository: 'webapp',
        tag: 'latest',
      });
      expect(protTagPlan.ok).toBe(false);
      expect(protTagPlan.error?.code).toBe('GUARDRAIL_BLOCKED');

      fake.tags.get('acme/webapp')!.push(
        {
          name: 'tmp-del-ok',
          digest: `sha256:${'5'.repeat(64)}`,
          full_size: 1000,
          last_updated: '2026-01-01T00:00:00Z',
          tag_last_pulled: '2026-01-01T00:00:00Z',
          tag_status: 'active',
          images: [],
        },
        {
          name: 'tmp-del-fail',
          digest: `sha256:${'6'.repeat(64)}`,
          full_size: 1000,
          last_updated: '2026-01-02T00:00:00Z',
          tag_last_pulled: '2026-01-02T00:00:00Z',
          tag_status: 'active',
          images: [],
        }
      );
      fake.failDeleteTags.add('acme/webapp:tmp-del-fail');
      const prunePlan = (
        await call('hub_prune_tags_plan', {
          namespace: 'acme',
          repository: 'webapp',
          include_regex: '^tmp-del-',
          keep_last: 0,
        })
      ).data;
      expect(prunePlan.targets).toHaveLength(2);
      const partialExec = await call('hub_execute_safe_plan', {
        plan_id: prunePlan.plan_id,
        signature: prunePlan.signature,
      });
      expect(partialExec.ok).toBe(false);
      expect(partialExec.data.partial_failure).toBe(true);
      expect(partialExec.data.results.map((r: any) => r.status).sort()).toEqual([
        'DELETED',
        'FAILED',
      ]);
      fake.failDeleteTags.clear();

      // Webhooks CRUD + REQ-014 URL secret redaction + SSRF/HTTP block + Safe Mode delete
      expect(
        (await call('hub_list_webhooks', { namespace: 'acme', repository: 'webapp' })).data.items
      ).toHaveLength(1);
      expect(
        (
          await call('hub_get_webhook_history', {
            namespace: 'acme',
            repository: 'webapp',
            slug: 'ci-notify',
          })
        ).data.items
      ).toHaveLength(1);
      const createdWithSecret = await call('hub_create_webhook', {
        namespace: 'acme',
        repository: 'webapp',
        name: 'release-hook',
        hook_url: 'https://hooks.example.org/release?token=SECRET_HOOK_VAL',
      });
      expect(createdWithSecret.ok).toBe(true);
      expect(JSON.stringify(createdWithSecret.data)).not.toContain('SECRET_HOOK_VAL');
      const blockedHttpHook = await call('hub_create_webhook', {
        namespace: 'acme',
        repository: 'webapp',
        name: 'bad-http',
        hook_url: 'http://hooks.example.org/plain',
      });
      expect(blockedHttpHook.ok).toBe(false);
      const blockedSsrfHook = await call('hub_create_webhook', {
        namespace: 'acme',
        repository: 'webapp',
        name: 'bad-ssrf',
        hook_url: 'https://127.0.0.1/internal',
      });
      expect(blockedSsrfHook.ok).toBe(false);
      const delHookPlan = (
        await call('hub_delete_webhook_plan', {
          namespace: 'acme',
          repository: 'webapp',
          slug: 'release-hook',
        })
      ).data;
      expect(
        (
          await call('hub_execute_safe_plan', {
            plan_id: delHookPlan.plan_id,
            signature: delHookPlan.signature,
          })
        ).ok
      ).toBe(true);

      // Tokens (D6, D7), Org groups/members, Audit logs
      expect((await call('hub_list_access_tokens')).data.items.length).toBeGreaterThanOrEqual(2);
      const newTok = await call('hub_create_access_token', {
        token_label: 'ci-ro-temp',
        scopes: ['repo:read'],
      });
      expect(newTok.ok).toBe(true);
      expect(JSON.stringify(newTok)).not.toContain('dckr_' + 'pat_');

      // D7 blocks self-token revocation
      const d7Block = await call('hub_revoke_access_token_plan', {
        token_uuid: '11111111-1111-4111-8111-111111111111',
      });
      expect(d7Block.ok).toBe(false);
      expect(d7Block.error?.code).toBe('GUARDRAIL_BLOCKED');

      const revokePlan = (
        await call('hub_revoke_access_token_plan', {
          token_uuid: '33333333-3333-4333-8333-333333333333',
        })
      ).data;
      expect(
        (
          await call('hub_execute_safe_plan', {
            plan_id: revokePlan.plan_id,
            signature: revokePlan.signature,
          })
        ).data.results[0].status
      ).toBe('REVOKED');

      // Organization Access Token (OAT) lifecycle via org parameter
      const newOat = await call('hub_create_access_token', {
        org: 'acme',
        token_label: 'org-ci-oat',
        scopes: ['repo:read'],
      });
      expect(newOat.ok).toBe(true);
      expect(JSON.stringify(newOat)).not.toContain('dckr_' + 'oat_');
      expect((await call('hub_list_access_tokens', { org: 'acme' })).data.items).toHaveLength(1);
      const revokeOatPlan = (
        await call('hub_revoke_access_token_plan', {
          org: 'acme',
          token_uuid: '44444444-4444-4444-8444-444444444444',
        })
      ).data;
      expect(
        (
          await call('hub_execute_safe_plan', {
            plan_id: revokeOatPlan.plan_id,
            signature: revokeOatPlan.signature,
          })
        ).data.results[0].status
      ).toBe('REVOKED');

      expect((await call('hub_list_org_groups', { org: 'acme' })).data.items).toHaveLength(1);
      expect((await call('hub_list_org_members', { org: 'acme' })).data.items).toHaveLength(2);
      expect(
        (
          await call('hub_manage_repo_group_access', {
            namespace: 'acme',
            repository: 'webapp',
            group_id: 10,
            action: 'grant',
            permission: 'write',
          })
        ).ok
      ).toBe(true);
      expect(
        (
          await call('hub_manage_repo_group_access', {
            namespace: 'acme',
            repository: 'webapp',
            group_id: 10,
            action: 'update',
            permission: 'read',
          })
        ).ok
      ).toBe(true);
      expect(
        (
          await call('hub_manage_repo_group_access', {
            namespace: 'acme',
            repository: 'webapp',
            group_id: 10,
            action: 'remove',
          })
        ).data.removed
      ).toBe(true);
      expect(
        (await call('hub_list_audit_logs', { target_account: 'acme' })).data.items
      ).toHaveLength(1);

      // SecOps tools over MCP
      expect(
        (await call('hub_audit_security_posture', { namespace: 'acme', repository: 'webapp' })).data
          .findings
      ).toHaveLength(16);
      expect(
        (
          await call('hub_verify_ops11x_digest', {
            namespace: 'acme',
            repository: 'webapp',
            target_digest: `sha256:${'a'.repeat(64)}`,
            required_platforms: ['linux/amd64', 'linux/arm64'],
          })
        ).data.gate_passed
      ).toBe(true);
      const snapPath = path.join(tmpDir, 'snap.json');
      expect(
        (
          await call('hub_diff_namespace_state', {
            namespace: 'acme',
            save_snapshot_path: snapPath,
          })
        ).data.snapshot.sha256
      ).toMatch(/^[a-f0-9]{64}$/);
      const sarifPath = path.join(tmpDir, 'compliance.sarif');
      expect(
        (await call('hub_export_compliance_sarif', { namespace: 'acme', output_path: sarifPath }))
          .data.sarif_path
      ).toBe(sarifPath);

      // Delete ephemeral repo via D5 Safe Mode plan
      const delRepoPlan = (
        await call('hub_delete_repository_plan', {
          namespace: 'acme',
          repository: 'ephemeral-svc',
          confirm_slug: 'acme/ephemeral-svc',
        })
      ).data;
      expect(
        (
          await call('hub_execute_safe_plan', {
            plan_id: delRepoPlan.plan_id,
            signature: delRepoPlan.signature,
          })
        ).data.results[0].status
      ).toBe('DELETED');

      // Unknown account error cleanly returned as MCP error envelope
      const badAcct = await call('hub_whoami', { account: 'nonexistent' });
      expect(badAcct.ok).toBe(false);
      expect(badAcct.error?.code).toBe('CONFIG_ERROR');

      // Zero retired endpoint hits across the entire suite
      expect(fake.stats.retiredEndpointHits).toBe(0);
    } finally {
      await conn.close();
    }
  });
});

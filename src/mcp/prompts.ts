// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sanitizePromptText } from '../security/validators.js';

export const PROMPT_NAMES = [
  'sop_safe_tag_pruning',
  'sop_ops11x_release_gate',
  'sop_repository_hardening',
  'sop_token_rotation_audit',
] as const;

function makePromptMessage(text: string) {
  return {
    messages: [{ role: 'user' as const, content: { type: 'text' as const, text } }],
  };
}

export function registerDockerHubPrompts(server: McpServer): readonly string[] {
  server.registerPrompt(
    'sop_safe_tag_pruning',
    {
      description: 'Guided Safe Mode tag pruning workflow enforcing D1-D3, D8, and human approval.',
      argsSchema: {
        repository: z.string().min(3).max(256),
        keep_last: z.string().optional(),
      },
    },
    (args) => {
      const repo = sanitizePromptText(args.repository, 128);
      const keep = sanitizePromptText(args.keep_last ?? '2', 16);
      return makePromptMessage(
        `Execute Safe Mode tag pruning SOP for "${repo}" (keep_last=${keep}): ` +
          '1) hub_list_tags, 2) hub_get_immutable_tags, 3) hub_prune_tags_plan (verify D1-D3/D8 skipped_protected), ' +
          '4) present plan summary for explicit human approval, 5) hub_execute_safe_plan.'
      );
    }
  );

  server.registerPrompt(
    'sop_ops11x_release_gate',
    {
      description:
        'Ops-11X pre-deploy image verification SOP (digest existence, multi-arch, attestations, N-1 rollback).',
      argsSchema: {
        repository: z.string().min(3).max(256),
        target_digest: z.string().min(10).max(128),
      },
    },
    (args) => {
      const repo = sanitizePromptText(args.repository, 128);
      const digest = sanitizePromptText(args.target_digest, 80);
      return makePromptMessage(
        `Run Ops-11X release gate for "${repo}@${digest}": ` +
          '1) hub_verify_ops11x_digest (confirm target exists and distinct N-1 rollback digest exists), ' +
          '2) hub_inspect_oci_manifest (verify platforms and attestations), ' +
          '3) hub_audit_security_posture (confirm zero HIGH failures).'
      );
    }
  );

  server.registerPrompt(
    'sop_repository_hardening',
    {
      description:
        'Namespace hardening SOP: HUB-SEC-001..016 audit, immutable tags enablement, and SARIF 2.1.0 export.',
      argsSchema: { namespace: z.string().min(2).max(128) },
    },
    (args) => {
      const ns = sanitizePromptText(args.namespace, 128);
      return makePromptMessage(
        `Harden Docker Hub namespace "${ns}": ` +
          '1) hub_audit_security_posture, 2) hub_verify_immutable_tags for SemVer rules, ' +
          '3) hub_export_compliance_sarif (0600 + .sha256) and hub_diff_namespace_state.'
      );
    }
  );

  server.registerPrompt(
    'sop_token_rotation_audit',
    {
      description:
        'PAT/OAT rotation SOP identifying stale or over-privileged tokens while enforcing non-overridable D7.',
      argsSchema: { account: z.string().optional() },
    },
    (args) => {
      const acct = sanitizePromptText(args.account ?? 'default', 64);
      return makePromptMessage(
        `Audit PAT/OAT rotation for account "${acct}": ` +
          '1) hub_list_access_tokens (identify tokens without expiry or unused >90d), ' +
          '2) confirm active session token is excluded (D7 non-overridable), ' +
          '3) generate hub_revoke_access_token_plan only after operator approval.'
      );
    }
  );

  return [...PROMPT_NAMES];
}

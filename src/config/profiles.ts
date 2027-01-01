// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { configError } from '../security/errors.js';

export type ToolsetProfile = 'sre-ro' | 'release-ops' | 'admin-ops' | 'full';

const PROFILE_RANK: Readonly<Record<ToolsetProfile, number>> = {
  'sre-ro': 0,
  'release-ops': 1,
  'admin-ops': 2,
  full: 3,
};

export interface ToolProfileEntry {
  readonly name: string;
  readonly minProfile: ToolsetProfile;
  readonly mutating: boolean;
}

export const ALL_TOOL_PROFILES: readonly ToolProfileEntry[] = [
  // sre-ro (20)
  { name: 'hub_whoami', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_list_accounts', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_search_public', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_get_rate_limits', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_list_repositories', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_get_repository', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_list_tags', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_get_tag', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_inspect_oci_manifest', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_compare_tags', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_diff_sbom_attestations', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_get_immutable_tags', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_verify_immutable_tags', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_list_webhooks', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_get_webhook_history', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_list_audit_logs', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_audit_security_posture', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_verify_ops11x_digest', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_diff_namespace_state', minProfile: 'sre-ro', mutating: false },
  { name: 'hub_export_compliance_sarif', minProfile: 'sre-ro', mutating: false },
  // release-ops (+9 => 29)
  { name: 'hub_create_repository', minProfile: 'release-ops', mutating: true },
  { name: 'hub_update_repository', minProfile: 'release-ops', mutating: true },
  { name: 'hub_delete_tag_plan', minProfile: 'release-ops', mutating: false },
  { name: 'hub_prune_tags_plan', minProfile: 'release-ops', mutating: false },
  { name: 'hub_inspect_safe_plan', minProfile: 'release-ops', mutating: false },
  { name: 'hub_execute_safe_plan', minProfile: 'release-ops', mutating: true },
  { name: 'hub_update_immutable_tags', minProfile: 'release-ops', mutating: true },
  { name: 'hub_create_webhook', minProfile: 'release-ops', mutating: true },
  { name: 'hub_delete_webhook_plan', minProfile: 'release-ops', mutating: false },
  // admin-ops (+7 => 36)
  { name: 'hub_set_repository_privacy', minProfile: 'admin-ops', mutating: true },
  { name: 'hub_list_access_tokens', minProfile: 'admin-ops', mutating: false },
  { name: 'hub_create_access_token', minProfile: 'admin-ops', mutating: true },
  { name: 'hub_revoke_access_token_plan', minProfile: 'admin-ops', mutating: false },
  { name: 'hub_list_org_groups', minProfile: 'admin-ops', mutating: false },
  { name: 'hub_list_org_members', minProfile: 'admin-ops', mutating: false },
  { name: 'hub_manage_repo_group_access', minProfile: 'admin-ops', mutating: true },
  // full (+1 => 37)
  { name: 'hub_delete_repository_plan', minProfile: 'full', mutating: false },
];

const VALID_PROFILES = new Set<string>(['sre-ro', 'release-ops', 'admin-ops', 'full']);

export function parseToolsetProfile(raw: string | undefined): ToolsetProfile {
  const value = (raw ?? 'sre-ro').trim();
  if (VALID_PROFILES.has(value)) {
    return value as ToolsetProfile;
  }
  throw configError(
    `Invalid DOCKERHUB_PROFILE "${value}". Expected sre-ro, release-ops, admin-ops, or full.`
  );
}

export function profileAllows(active: ToolsetProfile, required: ToolsetProfile): boolean {
  return PROFILE_RANK[active] >= PROFILE_RANK[required];
}

export function getToolsForProfile(profile: ToolsetProfile): readonly ToolProfileEntry[] {
  return ALL_TOOL_PROFILES.filter((entry) => profileAllows(profile, entry.minProfile));
}

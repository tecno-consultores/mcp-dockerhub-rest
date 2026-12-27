// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { HubClient } from '../client/hubClient.js';
import type { OciClient } from '../client/ociClient.js';
import type { AccountConfig, RuntimeConfig } from '../config/inventory.js';
import type { ToolsetProfile } from '../config/profiles.js';
import type { AuditLogger } from '../security/auditLog.js';
import type { HybridSafeModePlanner } from '../security/safeMode.js';
import type { DnsResolver } from '../security/ssrfGuard.js';

export interface HubRepoRecord {
  readonly namespace: string;
  readonly name: string;
  readonly description?: string;
  readonly full_description?: string;
  readonly is_private: boolean;
  readonly star_count?: number;
  readonly pull_count?: number;
  readonly last_updated?: string;
  readonly immutable_tags_settings?: {
    readonly enabled: boolean;
    readonly rules: readonly string[];
  };
}

export interface HubTagImageRecord {
  readonly architecture: string;
  readonly os: string;
  readonly variant?: string;
  readonly digest?: string;
  readonly size?: number;
  readonly status?: string;
}

export interface HubTagRecord {
  readonly name: string;
  readonly digest?: string;
  readonly full_size?: number;
  readonly last_updated?: string;
  readonly tag_last_pulled?: string | null;
  readonly tag_status?: string;
  readonly images?: readonly HubTagImageRecord[];
}

export interface HubWebhookRecord {
  readonly slug: string;
  readonly name: string;
  readonly webhooks?: readonly { readonly name: string; readonly hook_url: string }[];
}

export interface HubAccessTokenRecord {
  readonly uuid: string;
  readonly token_label: string;
  readonly scopes: readonly string[];
  readonly is_active: boolean;
  readonly is_current_session?: boolean;
  readonly created_at?: string;
  readonly last_used?: string | null;
  readonly expires_at?: string | null;
}

export interface AccountBundle {
  readonly account: AccountConfig;
  readonly hub: HubClient;
  readonly oci: OciClient;
}

export interface ServiceContext {
  readonly runtime: RuntimeConfig;
  readonly activeProfile: ToolsetProfile;
  readonly planner: HybridSafeModePlanner;
  readonly auditLogger: AuditLogger;
  readonly principalHasMutate?: boolean;
  readonly isHttpTransport?: boolean;
  readonly dnsResolver?: DnsResolver;
  readonly nowMs: () => number;
  readonly getBundle: (accountId?: string) => AccountBundle;
  readonly listBundles: () => readonly AccountBundle[];
}

export type PostureStatus = 'PASS' | 'FAIL' | 'WARN' | 'SKIPPED';
export type PostureSeverity = 'HIGH' | 'MEDIUM' | 'LOW';

export interface PostureFinding {
  readonly ruleId: string;
  readonly severity: PostureSeverity;
  readonly status: PostureStatus;
  readonly target: string;
  readonly message: string;
}

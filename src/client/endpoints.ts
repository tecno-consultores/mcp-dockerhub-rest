// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { securityError } from '../security/errors.js';
import {
  validateDigest,
  validateGroupId,
  validateNamespace,
  validateReference,
  validateRepository,
  validateTag,
  validateUuid,
  validateWebhookSlug,
} from '../security/validators.js';

export const HUB_API_BASE_URL = 'https://hub.docker.com';
export const OCI_AUTH_BASE_URL = 'https://auth.docker.io';
export const OCI_REGISTRY_BASE_URL = 'https://registry-1.docker.io';

const RETIRED_PATTERNS: readonly RegExp[] = [
  /^\/v2\/namespaces\/[^/]+\/delete-images(?:\/|$)/i,
  /^\/v2\/namespaces\/[^/]+\/repositories\/[^/]+\/images(?:\/|$)/i,
  /^\/v2\/namespaces\/[^/]+\/repositories\/[^/]+\/images-summary(?:\/|$)/i,
];

function decodePathSafely(rawPath: string): string {
  try {
    return decodeURIComponent(rawPath);
  } catch {
    return rawPath;
  }
}

function normalizeEndpointPath(endpointPath: string): string {
  const withoutQuery = endpointPath.split(/[?#]/)[0]!;
  const decoded = decodePathSafely(withoutQuery);
  const collapsed = decoded.replace(/\\/g, '/').replace(/\/+/g, '/');
  const prefixed = collapsed.startsWith('/') ? collapsed : `/${collapsed}`;
  return new URL(prefixed, HUB_API_BASE_URL).pathname.replace(/\/+/g, '/');
}

export function assertNotRetiredEndpoint(endpointPath: string): void {
  const normalized = normalizeEndpointPath(endpointPath);
  if (RETIRED_PATTERNS.some((pattern) => pattern.test(normalized))) {
    throw securityError(
      'RETIRED_ENDPOINT_FORBIDDEN',
      `Retired Docker Hub Image Management endpoint "${normalized}" is permanently blocked (removed Dec 2023).`
    );
  }
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

export const HubEndpoints = {
  authToken: (): string => '/v2/auth/token',
  searchPublic: (): string => '/v2/search/repositories/',
  listRepos: (ns: string): string => `/v2/namespaces/${enc(validateNamespace(ns))}/repositories`,
  repo: (ns: string, repo: string): string =>
    `/v2/namespaces/${enc(validateNamespace(ns))}/repositories/${enc(validateRepository(repo))}`,
  repoPrivacy: (ns: string, repo: string): string =>
    `/v2/namespaces/${enc(validateNamespace(ns))}/repositories/${enc(validateRepository(repo))}/privacy`,
  listTags: (ns: string, repo: string): string =>
    `/v2/namespaces/${enc(validateNamespace(ns))}/repositories/${enc(validateRepository(repo))}/tags`,
  tag: (ns: string, repo: string, tag: string): string =>
    `/v2/namespaces/${enc(validateNamespace(ns))}/repositories/${enc(validateRepository(repo))}/tags/${enc(validateTag(tag))}`,
  immutableTags: (ns: string, repo: string): string =>
    `/v2/namespaces/${enc(validateNamespace(ns))}/repositories/${enc(validateRepository(repo))}/immutabletags`,
  verifyImmutableTags: (ns: string, repo: string): string =>
    `/v2/namespaces/${enc(validateNamespace(ns))}/repositories/${enc(validateRepository(repo))}/immutabletags/verify`,
  webhooks: (ns: string, repo: string): string =>
    `/v2/repositories/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/webhooks`,
  webhook: (ns: string, repo: string, slug: string): string =>
    `/v2/repositories/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/webhooks/${enc(validateWebhookSlug(slug))}`,
  webhookHistory: (ns: string, repo: string, slug: string): string =>
    `/v2/repositories/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/webhooks/${enc(validateWebhookSlug(slug))}/history`,
  accessTokens: (): string => '/v2/access-tokens',
  accessToken: (uuid: string): string => `/v2/access-tokens/${enc(validateUuid(uuid))}`,
  orgAccessTokens: (org: string): string => `/v2/orgs/${enc(validateNamespace(org))}/access-tokens`,
  orgAccessToken: (org: string, id: string): string =>
    `/v2/orgs/${enc(validateNamespace(org))}/access-tokens/${enc(validateUuid(id))}`,
  orgGroups: (org: string): string => `/v2/orgs/${enc(validateNamespace(org))}/groups`,
  orgMembers: (org: string): string => `/v2/orgs/${enc(validateNamespace(org))}/members`,
  repoGroups: (ns: string, repo: string): string =>
    `/v2/repositories/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/groups`,
  repoGroup: (ns: string, repo: string, groupId: number): string =>
    `/v2/repositories/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/groups/${String(validateGroupId(groupId))}`,
  auditLogs: (account: string): string => `/v2/auditlogs/${enc(validateNamespace(account))}`,
} as const;

export const OciEndpoints = {
  tokenUrl: (ns: string, repo: string, baseUrl = OCI_AUTH_BASE_URL): string => {
    const scope = `repository:${validateNamespace(ns)}/${validateRepository(repo)}:pull`;
    return `${baseUrl}/token?service=registry.docker.io&scope=${encodeURIComponent(scope)}`;
  },
  manifestUrl: (ns: string, repo: string, ref: string, baseUrl = OCI_REGISTRY_BASE_URL): string =>
    `${baseUrl}/v2/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/manifests/${enc(validateReference(ref))}`,
  blobUrl: (ns: string, repo: string, digest: string, baseUrl = OCI_REGISTRY_BASE_URL): string =>
    `${baseUrl}/v2/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/blobs/${enc(validateDigest(digest))}`,
  referrersUrl: (
    ns: string,
    repo: string,
    digest: string,
    baseUrl = OCI_REGISTRY_BASE_URL
  ): string =>
    `${baseUrl}/v2/${enc(validateNamespace(ns))}/${enc(validateRepository(repo))}/referrers/${enc(validateDigest(digest))}`,
  referrersTagFallback: (digest: string): string => {
    const valid = validateDigest(digest);
    return valid.replace(':', '-');
  },
} as const;

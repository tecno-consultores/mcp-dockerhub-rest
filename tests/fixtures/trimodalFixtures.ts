// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FakeDockerHubServer } from '../helpers/fakeDockerHubServer.js';

export type TrimodalState = 'virgin' | 'nominal' | 'degraded';

export interface TrimodalEnvFixture {
  readonly state: TrimodalState;
  readonly env: Record<string, string>;
  readonly namespace: string;
  readonly repository: string;
}

export function applyTrimodalFixture(
  fake: FakeDockerHubServer,
  state: TrimodalState
): TrimodalEnvFixture {
  fake.forceAuthStatus = 200;
  fake.forceOciAuthStatus = 200;
  fake.forceOciManifestStatus = 200;
  fake.inject429Count = 0;
  fake.inject503Count = 0;
  fake.enableReferrers = true;

  if (state === 'virgin') {
    fake.repos.set('virgin/empty', {
      namespace: 'virgin',
      name: 'empty',
      description: '',
      full_description: '',
      is_private: false,
      star_count: 0,
      pull_count: 0,
      last_updated: '2026-12-24T00:00:00Z',
      immutable_tags_settings: { enabled: false, rules: [] },
    });
    fake.tags.set('virgin/empty', []);
    return {
      state,
      env: {},
      namespace: 'virgin',
      repository: 'empty',
    };
  }

  if (state === 'degraded') {
    fake.forceOciManifestStatus = 503;
    fake.enableReferrers = false;
    return {
      state,
      env: {
        DOCKERHUB_USERNAME: 'personaluser',
        DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
        DOCKERHUB_ACCOUNT_TYPE: 'personal',
        DOCKERHUB_PROFILE: 'sre-ro',
      },
      namespace: 'acme',
      repository: 'webapp',
    };
  }

  return {
    state: 'nominal',
    env: {
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: 'fake_pat_valid_0001',
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'sre-ro',
      DOCKERHUB_PROTECTED_REPOS: 'acme/webapp',
    },
    namespace: 'acme',
    repository: 'webapp',
  };
}

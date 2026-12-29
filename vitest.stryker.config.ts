// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    pool: 'threads',
    poolOptions: {
      threads: {
        singleThread: true,
        isolate: false,
      },
    },
    include: [
      'tests/unit/**/*.test.ts',
      'tests/integration/networkRealWorld.test.ts',
      'tests/protocol/mcpSdkContract.test.ts',
    ],
    exclude: ['tests/unit/schemaDrift.test.ts', 'tests/unit/trimodalInvariants.test.ts'],
    testTimeout: 15000,
    hookTimeout: 15000,
  },
});

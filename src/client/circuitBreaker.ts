// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { DockerHubError } from '../security/errors.js';

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitSnapshot {
  readonly state: CircuitState;
  readonly consecutiveFailures: number;
  readonly openedAtMs?: number;
}

export interface CircuitBreakerOptions {
  readonly failureThreshold?: number;
  readonly cooldownMs?: number;
  readonly nowMs?: () => number;
}

export class CircuitBreaker {
  private state: CircuitState = 'CLOSED';
  private consecutiveFailures = 0;
  private openedAtMs?: number;
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;
  private readonly nowMs: () => number;

  constructor(options: CircuitBreakerOptions = {}) {
    this.failureThreshold = options.failureThreshold ?? 3;
    this.cooldownMs = options.cooldownMs ?? 30_000;
    this.nowMs = options.nowMs ?? Date.now;
  }

  beforeRequest(accountId: string): void {
    if (this.state !== 'OPEN') return;
    if (this.nowMs() - this.openedAtMs! >= this.cooldownMs) {
      this.state = 'HALF_OPEN';
      return;
    }
    throw new DockerHubError(`Circuit breaker OPEN for account "${accountId}".`, {
      code: 'CIRCUIT_OPEN',
      exitCode: 4,
      retryable: true,
      hint: 'Wait for cooldown before retrying upstream Docker Hub calls.',
    });
  }

  recordSuccess(): void {
    this.state = 'CLOSED';
    this.consecutiveFailures = 0;
    delete this.openedAtMs;
  }

  recordFailure(): void {
    this.consecutiveFailures += 1;
    if (this.state === 'HALF_OPEN' || this.consecutiveFailures >= this.failureThreshold) {
      this.state = 'OPEN';
      this.openedAtMs = this.nowMs();
    }
  }

  getSnapshot(): CircuitSnapshot {
    return {
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      ...(this.openedAtMs !== undefined ? { openedAtMs: this.openedAtMs } : {}),
    };
  }
}

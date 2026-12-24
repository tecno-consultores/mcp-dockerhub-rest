// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export type ErrorCode =
  | 'API_ERROR'
  | 'INTERNAL_ERROR'
  | 'VALIDATION_ERROR'
  | 'CONFIG_ERROR'
  | 'AUTH_FAILED'
  | 'INSUFFICIENT_SCOPE'
  | 'RATE_LIMITED'
  | 'CIRCUIT_OPEN'
  | 'NETWORK_ERROR'
  | 'OFFLINE_MODE_ACTIVE'
  | 'PLAN_FEATURE_UNAVAILABLE'
  | 'PARTIAL_FAILURE'
  | 'SECURITY_ERROR'
  | 'FILE_PERMISSION_ERROR'
  | 'SECRET_IN_CLEARTEXT'
  | 'RETIRED_ENDPOINT_FORBIDDEN'
  | 'SSRF_BLOCKED'
  | 'GUARDRAIL_BLOCKED'
  | 'SAFE_PLAN_INVALID';

export type CliExitCode = 0 | 1 | 2 | 4 | 5 | 6;

export interface DockerHubErrorOptions {
  readonly code: ErrorCode;
  readonly exitCode: CliExitCode;
  readonly retryable?: boolean;
  readonly httpStatus?: number;
  readonly hint?: string;
}

export class DockerHubError extends Error {
  readonly code: ErrorCode;
  readonly exitCode: CliExitCode;
  readonly retryable: boolean;
  readonly httpStatus?: number;
  readonly hint?: string;

  constructor(message: string, options: DockerHubErrorOptions) {
    super(message);
    this.name = 'DockerHubError';
    this.code = options.code;
    this.exitCode = options.exitCode;
    this.retryable = options.retryable ?? false;
    if (options.httpStatus !== undefined) {
      this.httpStatus = options.httpStatus;
    }
    if (options.hint !== undefined) {
      this.hint = options.hint;
    }
  }
}

export function validationError(message: string, hint?: string): DockerHubError {
  return new DockerHubError(message, {
    code: 'VALIDATION_ERROR',
    exitCode: 2,
    ...(hint ? { hint } : {}),
  });
}

export function configError(message: string, hint?: string): DockerHubError {
  return new DockerHubError(message, {
    code: 'CONFIG_ERROR',
    exitCode: 2,
    ...(hint ? { hint } : {}),
  });
}

export function securityError(
  code:
    | 'SECURITY_ERROR'
    | 'FILE_PERMISSION_ERROR'
    | 'SECRET_IN_CLEARTEXT'
    | 'RETIRED_ENDPOINT_FORBIDDEN'
    | 'SSRF_BLOCKED'
    | 'GUARDRAIL_BLOCKED'
    | 'SAFE_PLAN_INVALID',
  message: string,
  hint?: string
): DockerHubError {
  return new DockerHubError(message, {
    code,
    exitCode: 6,
    ...(hint ? { hint } : {}),
  });
}

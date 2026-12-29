// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// L14 Enterprise Property-Based, Metamorphic, Stateful MBT & Bounded Fuzzing Suite (deterministic seeded PRNG).

import { describe, expect, it } from 'vitest';
import { buildErrorToolResult, buildSuccessToolResult } from '../../src/mcp/outputEnvelope.js';
import { DockerHubError } from '../../src/security/errors.js';
import { getTagProtectionReason, computeNMinus1Digest } from '../../src/security/guardrails.js';
import { isPrivateOrReservedIp } from '../../src/security/ipRange.js';
import { redactString, redactValue } from '../../src/security/redactor.js';
import { canonicalJson, HybridSafeModePlanner } from '../../src/security/safeMode.js';
import {
  sanitizePromptText,
  validateDigest,
  validateNamespace,
  validateRepository,
  validateSafeRegex,
  validateTag,
} from '../../src/security/validators.js';

function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pickInt(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

function randomString(rng: () => number, alphabet: string, len: number): string {
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += alphabet[pickInt(rng, 0, alphabet.length - 1)] ?? 'a';
  }
  return out;
}

describe('L14 Enterprise Property-Based, Metamorphic & Bounded Fuzzing Suite (REQ-004..REQ-029)', () => {
  it('fuzzes validators with 200 seeded adversarial strings without uncaught non-DockerHubError exceptions', () => {
    const rng = createSeededRng(0x11c2026);
    const alphabet = 'abcXYZ0123._-/:\\?&#%$@!*+()\r\n\t\x00\u202e\u200bñ🚀';
    const validators = [validateNamespace, validateRepository, validateTag, validateDigest];

    for (let i = 0; i < 200; i += 1) {
      const candidate = randomString(rng, alphabet, pickInt(rng, 0, 80));
      for (const fn of validators) {
        try {
          const valid = fn(candidate);
          expect(valid.includes('\0')).toBe(false);
          expect(valid.includes('..')).toBe(false);
        } catch (err) {
          expect(err).toBeInstanceOf(DockerHubError);
        }
      }
      const cleaned = sanitizePromptText(candidate);
      expect(cleaned.includes('\u202e')).toBe(false);
      expect(cleaned.includes('\u200b')).toBe(false);
      expect(cleaned.includes('\x00')).toBe(false);
    }

    // ReDoS nested-quantifier fuzzing always fails closed
    for (const badRegex of ['(a+)+$', '([a-z]+)*b', '(a|aa)+$', '(?<=foo)bar']) {
      expect(() => validateSafeRegex(badRegex)).toThrow(DockerHubError);
    }
  });

  it('proves SEC-06/SEC-10 redaction never mutates input and never leaks seeded PAT/OAT/Bearer/JWT secrets', () => {
    const rng = createSeededRng(0x5ec0610);
    const alpha = ['abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', '0123456789_'].join(
      ''
    );

    for (let i = 0; i < 120; i += 1) {
      const pat = `dckr_pat_${randomString(rng, alpha, 20)}`;
      const oat = `dckr_oat_${randomString(rng, alpha, 20)}`;
      const bearer = `Bearer ${randomString(rng, alpha, 24)}`;
      const jwt = `eyJ${randomString(rng, alpha, 12)}.eyJ${randomString(rng, alpha, 12)}.${randomString(rng, alpha, 16)}`;

      const original = {
        nested: {
          note: `leak ${pat} and ${oat} and ${bearer} and ${jwt}`,
          token: randomString(rng, alpha, 16),
          safe: 'keep-me',
        },
      };
      const snapshot = JSON.stringify(original);
      const redacted = redactValue(original);

      // Non-mutation property
      expect(JSON.stringify(original)).toBe(snapshot);

      const serialized = JSON.stringify(redacted);
      expect(serialized).not.toContain(pat);
      expect(serialized).not.toContain(oat);
      expect(serialized).not.toContain(bearer);
      expect(serialized).not.toContain(jwt);
      expect(serialized).not.toContain(original.nested.token);
      expect(serialized).toContain('keep-me');
      expect(redactString(pat)).not.toContain(pat);
    }
  });

  it('proves metamorphic IPv4 <-> ::ffff:IPv4 classification parity across 200 seeded addresses (REQ-028)', () => {
    const rng = createSeededRng(0x282828);
    for (let i = 0; i < 200; i += 1) {
      const a = pickInt(rng, 0, 255);
      const b = pickInt(rng, 0, 255);
      const c = pickInt(rng, 0, 255);
      const d = pickInt(rng, 0, 255);
      const ipv4 = `${String(a)}.${String(b)}.${String(c)}.${String(d)}`;
      const mapped = `::ffff:${ipv4}`;
      expect(isPrivateOrReservedIp(mapped)).toBe(isPrivateOrReservedIp(ipv4));
      expect(isPrivateOrReservedIp(`64:ff9b::${ipv4}`)).toBe(true);
    }
  });

  it('proves canonicalJson permutation invariance and HMAC single-nibble tamper rejection across 100 seeded plans', () => {
    const rng = createSeededRng(0x5afe01);
    const planner = new HybridSafeModePlanner({
      signingSecret: 'FAKE_TEST_ONLY_L14_PBT_SIGNING_SECRET_32BYTES',
    });

    for (let i = 0; i < 100; i += 1) {
      const keys = ['zeta', 'alpha', 'mid', 'beta'];
      const shuffled = [...keys].sort(() => rng() - 0.5);
      const objA: Record<string, number> = {};
      const objB: Record<string, number> = {};
      for (const k of keys) objA[k] = i;
      for (const k of shuffled) objB[k] = i;
      expect(canonicalJson(objA)).toBe(canonicalJson(objB));

      const plan = planner.createPlan({
        account: 'default',
        action: 'delete_tag',
        repository: 'acme/webapp',
        targets: [{ id: `tag-${String(i)}` }],
      });
      const lastChar = plan.signature.slice(-1);
      const flipped = lastChar === '0' ? '1' : '0';
      const tamperedSig = `${plan.signature.slice(0, -1)}${flipped}`;
      expect(() => planner.verifyAndConsume(plan.plan_id, tamperedSig, 'default')).toThrow(
        /Invalid HMAC signature/i
      );
    }
  });

  it('proves exact UTF-8 byte ceiling <= maxBytes on multibyte payloads in outputEnvelope', () => {
    const rng = createSeededRng(0xeb0016);
    const multiChars = 'abcñéíóú🚀漢字\u202e';

    for (let i = 0; i < 80; i += 1) {
      const items = Array.from({ length: pickInt(rng, 1, 40) }, () => ({
        name: randomString(rng, multiChars, pickInt(rng, 5, 45)),
      }));
      const maxBytes = pickInt(rng, 512, 2048);
      const res = buildSuccessToolResult({
        account: 'default',
        data: { items },
        durationMs: 5,
        maxBytes,
      });
      const text = res.content[0]?.text ?? '';
      expect(Buffer.byteLength(text, 'utf8')).toBeLessThanOrEqual(maxBytes);
      expect(() => JSON.parse(text)).not.toThrow();

      const errRes = buildErrorToolResult(
        new Error(randomString(rng, multiChars, 400)),
        'default',
        5,
        512
      );
      const errText = errRes.content[0]?.text ?? '';
      expect(Buffer.byteLength(errText, 'utf8')).toBeLessThanOrEqual(512);
      expect(Buffer.from(errText, 'utf8').toString('utf8')).toBe(errText);
      expect(() => JSON.parse(errText)).not.toThrow();
    }
  });

  it('proves stateful D2/D3 tag protection invariants across 100 randomized tag graphs', () => {
    const rng = createSeededRng(0xd2d300);
    const hexChars = '0123456789abcdef';

    for (let i = 0; i < 100; i += 1) {
      const dLatest = `sha256:${randomString(rng, hexChars, 64)}`;
      const dPrev = `sha256:${randomString(rng, hexChars, 64)}`;
      const dOld = `sha256:${randomString(rng, hexChars, 64)}`;
      const tags = [
        { name: 'latest', digest: dLatest, last_updated: '2026-06-10T00:00:00Z' },
        { name: '2.0.0', digest: dLatest, last_updated: '2026-06-09T00:00:00Z' },
        { name: '1.9.0', digest: dPrev, last_updated: '2026-06-01T00:00:00Z' },
        { name: 'prev-alias', digest: dPrev, last_updated: '2026-05-30T00:00:00Z' },
        { name: 'release-locked', digest: dOld, last_updated: '2026-05-01T00:00:00Z' },
        { name: `prunable-${String(i)}`, digest: dOld, last_updated: '2026-01-01T00:00:00Z' },
      ];
      const nMinus1 = computeNMinus1Digest(tags);
      const opts = {
        immutable: { enabled: true, rules: ['^release-.*$'] },
        ...(nMinus1 ? { nMinus1Digest: nMinus1 } : {}),
      };

      expect(getTagProtectionReason(tags[0]!, opts)).toBe('D2_PROTECTED_LATEST');
      expect(getTagProtectionReason(tags[1]!, opts)).toBe('D2_PROTECTED_SEMVER');
      expect(getTagProtectionReason(tags[2]!, opts)).toBe('D2_PROTECTED_SEMVER');
      if (dPrev !== dLatest) {
        expect(getTagProtectionReason(tags[3]!, opts)).toBe('D2_PROTECTED_N_MINUS_1');
      }
      expect(getTagProtectionReason(tags[4]!, opts)).toBe('D3_IMMUTABLE_TAG');
      if (dOld !== dPrev) {
        expect(getTagProtectionReason(tags[5]!, opts)).toBeUndefined();
      }
    }
  });
});

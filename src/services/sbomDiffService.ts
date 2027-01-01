// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  ATTESTATION_BLOB_MAX_BYTES,
  type OciAttestationEntry,
  type OciClient,
  type OciManifestInspection,
} from '../client/ociClient.js';
import { DockerHubError } from '../security/errors.js';
import { redactString } from '../security/redactor.js';
import {
  validateNamespace,
  validateReference,
  validateRegistryHost,
  validateRepository,
} from '../security/validators.js';
import { compareCodeUnits, definedFields } from '../utils/compact.js';
import type { ServiceContext } from './types.js';

export const MAX_ATTESTATIONS_PER_REF = 12;
const MAX_PACKAGES_PER_REF = 5000;
const BASE64_RE = /^[A-Za-z0-9+/=_-]+$/;
const SIGNER_ANNOTATION_KEYS = [
  'dev.sigstore.cosign/certificate',
  'dev.cosignproject.cosign/signature',
  'org.opencontainers.image.authors',
] as const;

export interface SbomPackageEntry {
  readonly name: string;
  readonly version: string;
  readonly purl?: string;
}

export interface SbomPackageChange {
  readonly name: string;
  readonly purl?: string;
  readonly from_version: string;
  readonly to_version: string;
}

export interface ParsedAttestationSnapshot {
  readonly packages: ReadonlyMap<string, SbomPackageEntry>;
  readonly predicateTypes: readonly string[];
  readonly signers: readonly string[];
  readonly attestationCount: number;
  readonly warnings: readonly string[];
}

export interface SbomDiffResult {
  readonly registry?: string;
  readonly repository: string;
  readonly base: {
    readonly ref: string;
    readonly digest: string;
    readonly attestation_count: number;
    readonly package_count: number;
    readonly predicate_types: readonly string[];
    readonly signers: readonly string[];
  };
  readonly target: {
    readonly ref: string;
    readonly digest: string;
    readonly attestation_count: number;
    readonly package_count: number;
    readonly predicate_types: readonly string[];
    readonly signers: readonly string[];
  };
  readonly added_packages: readonly SbomPackageEntry[];
  readonly removed_packages: readonly SbomPackageEntry[];
  readonly changed_packages: readonly SbomPackageChange[];
  readonly added_predicate_types: readonly string[];
  readonly removed_predicate_types: readonly string[];
  readonly warnings: readonly string[];
}

export interface DiffSbomAttestationsInput {
  readonly account?: string;
  readonly namespace: string;
  readonly repository: string;
  readonly baseRef: string;
  readonly targetRef: string;
  readonly registry?: string;
  readonly maxAttestations?: number;
}

interface RawRecord {
  readonly [key: string]: unknown;
}

function asRecord(value: unknown): RawRecord | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  return value as RawRecord;
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

const JSON_MEDIA_TOKENS = ['in-toto', 'dsse', 'spdx', 'cyclonedx', 'application/json'] as const;

function isJsonAttestationMediaType(mediaType: string): boolean {
  const lower = mediaType.toLowerCase();
  return lower.endsWith('+json') || JSON_MEDIA_TOKENS.some((tok) => lower.includes(tok));
}

function extractSpdxPurl(pkg: RawRecord): string | undefined {
  const refs = pkg['externalRefs'];
  if (!Array.isArray(refs)) return undefined;
  for (const item of refs) {
    const rec = asRecord(item);
    if (rec?.['referenceType'] === 'purl') {
      return asNonEmptyString(rec['referenceLocator']);
    }
  }
  return undefined;
}

function toPackageKey(name: string, purl?: string): string {
  if (!purl) return name.toLowerCase();
  return purl.split('@')[0]!.toLowerCase();
}

function recordPackage(target: Map<string, SbomPackageEntry>, entry: SbomPackageEntry): void {
  if (target.size >= MAX_PACKAGES_PER_REF) return;
  const key = toPackageKey(entry.name, entry.purl);
  target.set(key, entry);
}

function buildRedactedPackage(
  name: string,
  version: string | undefined,
  purl: string | undefined
): SbomPackageEntry {
  return {
    name: redactString(name),
    version: redactString(version ?? 'unknown'),
    ...definedFields({ purl: purl ? redactString(purl) : undefined }),
  };
}

function parseCycloneDxComponent(raw: unknown, out: Map<string, SbomPackageEntry>): void {
  const rec = asRecord(raw);
  const name = asNonEmptyString(rec?.['name']);
  if (!name) return;
  recordPackage(
    out,
    buildRedactedPackage(name, asNonEmptyString(rec?.['version']), asNonEmptyString(rec?.['purl']))
  );
}

function parseSpdxPackage(raw: unknown, out: Map<string, SbomPackageEntry>): void {
  const rec = asRecord(raw);
  if (!rec) return;
  const name = asNonEmptyString(rec['name']);
  if (!name) return;
  recordPackage(
    out,
    buildRedactedPackage(name, asNonEmptyString(rec['versionInfo']), extractSpdxPurl(rec))
  );
}

function parsePackageArray(
  items: unknown,
  parser: (raw: unknown, out: Map<string, SbomPackageEntry>) => void,
  out: Map<string, SbomPackageEntry>
): void {
  if (!Array.isArray(items)) return;
  for (const item of items) parser(item, out);
}

function extractPackagesFromDocument(doc: RawRecord, out: Map<string, SbomPackageEntry>): void {
  parsePackageArray(doc['components'], parseCycloneDxComponent, out);
  parsePackageArray(doc['packages'], parseSpdxPackage, out);
}

function extractBuilderSigner(predicate: RawRecord, signers: Set<string>): void {
  const builder = asRecord(predicate['builder']);
  const builderId = asNonEmptyString(builder?.['id']);
  if (builderId) signers.add(`builder:${redactString(builderId)}`);
}

function recordSingleDsseSig(sig: unknown, signers: Set<string>): void {
  const rec = asRecord(sig);
  const keyId = asNonEmptyString(rec?.['keyid']);
  if (keyId) {
    signers.add(`dsse:${redactString(keyId)}`);
    return;
  }
  if (asNonEmptyString(rec?.['sig'])) signers.add('dsse:signed');
}

function extractDsseSignatureIds(raw: RawRecord, signers: Set<string>): void {
  const sigs = raw['signatures'];
  if (!Array.isArray(sigs)) return;
  for (const sig of sigs) recordSingleDsseSig(sig, signers);
}

function decodeBase64Payload(rawPayload: string): unknown {
  const compact = rawPayload.replace(/\s+/g, '');
  if (!compact || !BASE64_RE.test(compact)) {
    throw new Error('Invalid base64 payload in DSSE envelope.');
  }
  const buf = Buffer.from(compact, 'base64');
  if (buf.byteLength > ATTESTATION_BLOB_MAX_BYTES) {
    throw new Error('Decoded DSSE payload exceeds 2 MiB safety limit.');
  }
  return JSON.parse(buf.toString('utf8')) as unknown;
}

function unwrapStatementOrDoc(raw: RawRecord, signers: Set<string>): RawRecord {
  const payload = asNonEmptyString(raw['payload']);
  if (payload && asNonEmptyString(raw['payloadType'])) {
    extractDsseSignatureIds(raw, signers);
    const decoded = asRecord(decodeBase64Payload(payload));
    if (!decoded) throw new Error('Decoded DSSE payload is not a JSON object.');
    return decoded;
  }
  return raw;
}

function extractAnnotationSigners(
  annotations: Readonly<Record<string, string>> | undefined,
  signers: Set<string>
): void {
  if (!annotations) return;
  for (const key of SIGNER_ANNOTATION_KEYS) {
    const val = asNonEmptyString(annotations[key]);
    if (val) signers.add(`${key}:${redactString(val.slice(0, 64))}`);
  }
}

export function parseAttestationJson(
  bodyText: string,
  state: {
    readonly packages: Map<string, SbomPackageEntry>;
    readonly predicateTypes: Set<string>;
    readonly signers: Set<string>;
  }
): void {
  const parsed = asRecord(JSON.parse(bodyText) as unknown);
  if (!parsed) throw new Error('Attestation blob is not a JSON object.');
  const doc = unwrapStatementOrDoc(parsed, state.signers);
  const predType = asNonEmptyString(doc['predicateType']);
  if (predType) state.predicateTypes.add(redactString(predType));
  const predicate = asRecord(doc['predicate']);
  if (predicate) {
    extractBuilderSigner(predicate, state.signers);
    extractPackagesFromDocument(predicate, state.packages);
  }
  extractPackagesFromDocument(doc, state.packages);
}

interface AttestationLayerRef {
  readonly digest: string;
  readonly mediaType: string;
  readonly annotations?: Readonly<Record<string, string>>;
}

function isValidJsonLayer(digest: string | undefined, mediaType: string): digest is string {
  return Boolean(digest && digest.startsWith('sha256:') && isJsonAttestationMediaType(mediaType));
}

function readLayerAnnotations(rec: RawRecord): Record<string, string> | undefined {
  const rawAnn = asRecord(rec['annotations']);
  return rawAnn ? toStringRecord(rawAnn) : undefined;
}

function toLayerRef(item: unknown): AttestationLayerRef | undefined {
  const rec = asRecord(item);
  if (!rec) return undefined;
  const digest = asNonEmptyString(rec['digest']);
  const mediaType = asNonEmptyString(rec['mediaType']) ?? '';
  if (!isValidJsonLayer(digest, mediaType)) return undefined;
  return { digest, mediaType, ...definedFields({ annotations: readLayerAnnotations(rec) }) };
}

function toStringRecord(raw: RawRecord): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string') out[k] = redactString(v);
  }
  return out;
}

function extractAttestationLayers(manifest: Record<string, unknown>): AttestationLayerRef[] {
  const layers = manifest['layers'];
  if (!Array.isArray(layers)) return [];
  const out: AttestationLayerRef[] = [];
  for (const item of layers) {
    const ref = toLayerRef(item);
    if (ref) out.push(ref);
  }
  return out;
}

function isFatalSecurityOrOfflineError(err: unknown): boolean {
  if (!(err instanceof DockerHubError)) return false;
  return err.code === 'SSRF_BLOCKED' || err.code === 'OFFLINE_MODE_ACTIVE';
}

interface CollectTargetContext {
  readonly oci: OciClient;
  readonly ns: string;
  readonly repo: string;
  readonly registry?: string;
}

interface MutableAttestationState {
  readonly packages: Map<string, SbomPackageEntry>;
  readonly predicateTypes: Set<string>;
  readonly signers: Set<string>;
  readonly warnings: string[];
}

function recordAttestationError(err: unknown, label: string, warnings: string[]): void {
  if (isFatalSecurityOrOfflineError(err)) throw err;
  const msg = err instanceof Error ? err.message : String(err);
  warnings.push(`Skipped ${label}: ${redactString(msg)}`);
}

async function processAttestationLayer(
  target: CollectTargetContext,
  layer: AttestationLayerRef,
  state: MutableAttestationState
): Promise<void> {
  extractAnnotationSigners(layer.annotations, state.signers);
  try {
    const bodyText = await target.oci.fetchJsonBlob(target.ns, target.repo, layer.digest, {
      ...definedFields({ registry: target.registry }),
      maxBodyBytes: ATTESTATION_BLOB_MAX_BYTES,
    });
    parseAttestationJson(bodyText, state);
  } catch (err) {
    recordAttestationError(err, `attestation layer ${layer.digest}`, state.warnings);
  }
}

async function fetchAndProcessLayers(
  target: CollectTargetContext,
  digest: string,
  state: MutableAttestationState
): Promise<void> {
  const manifest = await target.oci.fetchRawManifest(
    target.ns,
    target.repo,
    digest,
    target.registry
  );
  for (const layer of extractAttestationLayers(manifest)) {
    await processAttestationLayer(target, layer, state);
  }
}

async function processSingleAttestation(
  target: CollectTargetContext,
  entry: OciAttestationEntry,
  state: MutableAttestationState
): Promise<void> {
  extractAnnotationSigners(entry.annotations, state.signers);
  if (entry.artifactType) state.predicateTypes.add(redactString(entry.artifactType));
  try {
    await fetchAndProcessLayers(target, entry.digest, state);
  } catch (err) {
    recordAttestationError(err, `attestation ${entry.digest}`, state.warnings);
  }
}

async function collectAttestationSnapshot(
  target: CollectTargetContext,
  inspection: OciManifestInspection,
  limit: number
): Promise<ParsedAttestationSnapshot> {
  const state: MutableAttestationState = {
    packages: new Map(),
    predicateTypes: new Set(),
    signers: new Set(),
    warnings: [],
  };
  const bounded = inspection.attestations.slice(0, limit);
  if (inspection.attestations.length > limit) {
    state.warnings.push(
      `Truncated attestations for ${inspection.reference} to ${String(limit)} of ${String(inspection.attestations.length)}.`
    );
  }
  for (const entry of bounded) {
    await processSingleAttestation(target, entry, state);
  }
  return {
    packages: state.packages,
    predicateTypes: [...state.predicateTypes].sort(compareCodeUnits),
    signers: [...state.signers].sort(compareCodeUnits),
    attestationCount: inspection.attestations.length,
    warnings: state.warnings,
  };
}

function sortPackages(items: readonly SbomPackageEntry[]): SbomPackageEntry[] {
  return [...items].sort(
    (a, b) => compareCodeUnits(a.name, b.name) || compareCodeUnits(a.version, b.version)
  );
}

function sortPackageChanges(items: readonly SbomPackageChange[]): SbomPackageChange[] {
  return [...items].sort((a, b) => compareCodeUnits(a.name, b.name));
}

export function diffSbomSnapshots(
  base: ParsedAttestationSnapshot,
  target: ParsedAttestationSnapshot
): {
  readonly added_packages: readonly SbomPackageEntry[];
  readonly removed_packages: readonly SbomPackageEntry[];
  readonly changed_packages: readonly SbomPackageChange[];
  readonly added_predicate_types: readonly string[];
  readonly removed_predicate_types: readonly string[];
} {
  const added: SbomPackageEntry[] = [];
  const changed: SbomPackageChange[] = [];
  for (const [key, tPkg] of target.packages.entries()) {
    const bPkg = base.packages.get(key);
    if (!bPkg) added.push(tPkg);
    else if (bPkg.version !== tPkg.version) {
      changed.push({
        name: tPkg.name,
        from_version: bPkg.version,
        to_version: tPkg.version,
        ...definedFields({ purl: tPkg.purl ?? bPkg.purl }),
      });
    }
  }
  const removed = [...base.packages.entries()]
    .filter(([key]) => !target.packages.has(key))
    .map(([, pkg]) => pkg);
  return {
    added_packages: sortPackages(added),
    removed_packages: sortPackages(removed),
    changed_packages: sortPackageChanges(changed),
    added_predicate_types: target.predicateTypes.filter((p) => !base.predicateTypes.includes(p)),
    removed_predicate_types: base.predicateTypes.filter((p) => !target.predicateTypes.includes(p)),
  };
}

function clampMaxAttestations(raw?: number): number {
  if (raw === undefined) return MAX_ATTESTATIONS_PER_REF;
  return Math.max(1, Math.min(raw, MAX_ATTESTATIONS_PER_REF));
}

export async function diffSbomAttestations(
  ctx: ServiceContext,
  input: DiffSbomAttestationsInput
): Promise<SbomDiffResult> {
  const ns = validateNamespace(input.namespace);
  const repo = validateRepository(input.repository);
  const baseRef = validateReference(input.baseRef);
  const targetRef = validateReference(input.targetRef);
  const registry = input.registry ? validateRegistryHost(input.registry) : undefined;
  const limit = clampMaxAttestations(input.maxAttestations);
  const { oci } = ctx.getBundle(input.account);
  const inspectOpts = {
    includeConfig: false,
    includeReferrers: true,
    ...definedFields({ registry }),
  };
  const [baseInsp, targetInsp] = await Promise.all([
    oci.inspectManifest(ns, repo, baseRef, inspectOpts),
    oci.inspectManifest(ns, repo, targetRef, inspectOpts),
  ]);
  const collectCtx: CollectTargetContext = { oci, ns, repo, ...definedFields({ registry }) };
  const [baseSnap, targetSnap] = await Promise.all([
    collectAttestationSnapshot(collectCtx, baseInsp, limit),
    collectAttestationSnapshot(collectCtx, targetInsp, limit),
  ]);
  const diff = diffSbomSnapshots(baseSnap, targetSnap);
  return {
    repository: `${ns}/${repo}`,
    ...definedFields({ registry: baseInsp.registry }),
    base: {
      ref: baseInsp.reference,
      digest: baseInsp.digest,
      attestation_count: baseSnap.attestationCount,
      package_count: baseSnap.packages.size,
      predicate_types: baseSnap.predicateTypes,
      signers: baseSnap.signers,
    },
    target: {
      ref: targetInsp.reference,
      digest: targetInsp.digest,
      attestation_count: targetSnap.attestationCount,
      package_count: targetSnap.packages.size,
      predicate_types: targetSnap.predicateTypes,
      signers: targetSnap.signers,
    },
    ...diff,
    warnings: [...baseSnap.warnings, ...targetSnap.warnings],
  };
}

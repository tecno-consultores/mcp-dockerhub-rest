// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';

// Numeric IPv4 private/reserved CIDR ranges [startU32, endU32] (incl. RFC 5737 TEST-NET)
const PRIVATE_IPV4_RANGES: readonly (readonly [number, number])[] = [
  [0x00000000, 0x00ffffff], // 0.0.0.0/8
  [0x0a000000, 0x0affffff], // 10.0.0.0/8
  [0x64400000, 0x647fffff], // 100.64.0.0/10
  [0x7f000000, 0x7fffffff], // 127.0.0.0/8
  [0xa9fe0000, 0xa9feffff], // 169.254.0.0/16
  [0xac100000, 0xac1fffff], // 172.16.0.0/12
  [0xc0000000, 0xc00000ff], // 192.0.0.0/24
  [0xc0000200, 0xc00002ff], // 192.0.2.0/24 (TEST-NET-1)
  [0xc0a80000, 0xc0a8ffff], // 192.168.0.0/16
  [0xc6120000, 0xc613ffff], // 198.18.0.0/15
  [0xc6336400, 0xc63364ff], // 198.51.100.0/24 (TEST-NET-2)
  [0xcb007100, 0xcb0071ff], // 203.0.113.0/24 (TEST-NET-3)
  [0xe0000000, 0xffffffff], // 224.0.0.0/4 + reserved
];

const IPV6_RESERVED_PREFIXES: readonly (readonly [bigint, bigint])[] = [
  [32n, 0n], // ::/96 (unspecified, loopback ::1, IPv4-compatible)
  [32n, 0x0064ff9b0000000000000000n], // 64:ff9b::/96 (NAT64 well-known)
  [80n, 0x0064ff9b0001n], // 64:ff9b:1::/48 (NAT64 local)
  [64n, 0x0100000000000000n], // 100::/64 (discard)
  [96n, 0x20010db8n], // 2001:db8::/32 (documentation)
  [121n, 0x7en], // fc00::/7 (ULA)
  [118n, 0x3fan], // fe80::/10 (link-local)
  [118n, 0x3fbn], // fec0::/10 (site-local)
  [120n, 0xffn], // ff00::/8 (multicast)
];

const IPV4_MAPPED_PREFIX = 0xffffn;
const LOW32_MASK = 0xffffffffn;

export function parseIpv4ToU32(ip: string): number | undefined {
  if (net.isIP(ip) !== 4) return undefined;
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

function isPrivateIpv4U32(num: number): boolean {
  return PRIVATE_IPV4_RANGES.some(([lo, hi]) => num >= lo && num <= hi);
}

export function isPrivateIpv4(ip: string): boolean {
  const num = parseIpv4ToU32(ip);
  return num === undefined ? true : isPrivateIpv4U32(num);
}

function stripIpv6BracketsAndZone(ip: string): string {
  const unbracketed = ip
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  return unbracketed.split('%')[0]!;
}

function expandEmbeddedIpv4(raw: string): string {
  const lastColon = raw.lastIndexOf(':');
  const ipv4Tail = raw.slice(lastColon + 1);
  if (!ipv4Tail.includes('.')) return raw;
  const u32 = parseIpv4ToU32(ipv4Tail) ?? 0;
  const hi = (u32 >>> 16).toString(16);
  const lo = (u32 & 0xffff).toString(16);
  return `${raw.slice(0, lastColon + 1)}${hi}:${lo}`;
}

function splitNonEmpty(segment: string): string[] {
  return segment === '' ? [] : segment.split(':');
}

function expandIpv6Groups(normalized: string): string[] {
  const halves = normalized.split('::');
  const left = splitNonEmpty(halves[0]!);
  if (halves.length === 1) return left;
  const right = splitNonEmpty(halves[1]!);
  const missing = 8 - left.length - right.length;
  return [...left, ...Array.from({ length: missing }, () => '0'), ...right];
}

export function parseIpv6ToBigInt(ip: string): bigint | undefined {
  const cleaned = stripIpv6BracketsAndZone(ip);
  if (net.isIP(cleaned) !== 6) return undefined;
  const groups = expandIpv6Groups(expandEmbeddedIpv4(cleaned));
  return groups.reduce((acc, hex) => (acc << 16n) | BigInt(Number.parseInt(hex, 16)), 0n);
}

export function isPrivateIpv6(ip: string): boolean {
  const value = parseIpv6ToBigInt(ip);
  if (value === undefined) return true;
  if (value >> 32n === IPV4_MAPPED_PREFIX) {
    return isPrivateIpv4U32(Number(value & LOW32_MASK));
  }
  return IPV6_RESERVED_PREFIXES.some(([shift, prefix]) => value >> shift === prefix);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = stripIpv6BracketsAndZone(ip);
  const kind = net.isIP(cleaned);
  if (kind === 4) return isPrivateIpv4(cleaned);
  if (kind === 6) return isPrivateIpv6(cleaned);
  return true;
}

function parsePrefixLen(rawPrefix: string | undefined, maxBits: number): number | undefined {
  if (rawPrefix === undefined) return maxBits;
  if (!/^\d+$/.test(rawPrefix)) return undefined;
  const len = Number.parseInt(rawPrefix, 10);
  return len >= 0 && len <= maxBits ? len : undefined;
}

function matchesIpv4Cidr(ip: string, network: string, rawPrefix?: string): boolean {
  const prefix = parsePrefixLen(rawPrefix, 32);
  const ipNum = parseIpv4ToU32(ip);
  const netNum = parseIpv4ToU32(network);
  if (prefix === undefined || ipNum === undefined || netNum === undefined) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function matchesIpv6Cidr(ip: string, network: string, rawPrefix?: string): boolean {
  const prefix = parsePrefixLen(rawPrefix, 128);
  const ipBig = parseIpv6ToBigInt(ip);
  const netBig = parseIpv6ToBigInt(network);
  if (prefix === undefined || ipBig === undefined || netBig === undefined) return false;
  if (prefix === 0) return true;
  const shift = BigInt(128 - prefix);
  return ipBig >> shift === netBig >> shift;
}

function extractMappedIpv4FromBigInt(ip: string): string | undefined {
  const big = parseIpv6ToBigInt(ip);
  if (big === undefined || big >> 32n !== IPV4_MAPPED_PREFIX) return undefined;
  const low = Number(big & LOW32_MASK);
  return `${String((low >>> 24) & 0xff)}.${String((low >>> 16) & 0xff)}.${String((low >>> 8) & 0xff)}.${String(low & 0xff)}`;
}

function matchIpv4Target(cleanedIp: string, cleanedNet: string, rawPrefix?: string): boolean {
  const candidateV4 =
    net.isIP(cleanedIp) === 4 ? cleanedIp : extractMappedIpv4FromBigInt(cleanedIp);
  return candidateV4 !== undefined && matchesIpv4Cidr(candidateV4, cleanedNet, rawPrefix);
}

export function matchesCidr(remoteIp: string, cidr: string): boolean {
  const [rawNet = '', rawPrefix] = cidr.trim().toLowerCase().split('/');
  const cleanedIp = stripIpv6BracketsAndZone(remoteIp);
  const cleanedNet = stripIpv6BracketsAndZone(rawNet);
  const netVersion = net.isIP(cleanedNet);
  if (netVersion === 4) return matchIpv4Target(cleanedIp, cleanedNet, rawPrefix);
  if (netVersion === 6) return matchesIpv6Cidr(cleanedIp, cleanedNet, rawPrefix);
  return false;
}

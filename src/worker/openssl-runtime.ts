import { parseRuntimeVersion } from '../shared/advisories';
import type { DiscoveredPort, HttpObservation, HttpxObservation, ToolName } from '../shared/types';

export interface OpenSslRuntimeDetection {
  present: boolean;
  version: string | null;
  source: string | null;
  sources: ToolName[];
}

const OPENSSL_VERSION_RE = /openssl[\/\s:-]*(\d+\.\d+\.\d+[a-z]?)/i;

/**
 * Passively detect an exposed OpenSSL version from Server banners, WhatWeb,
 * httpx, and Nmap service version strings.
 */
export function detectOpenSslRuntime(input: {
  technologies: Array<{ name: string; version: string | null }>;
  http: HttpObservation | null;
  httpx?: HttpxObservation | null;
  ports?: DiscoveredPort[];
}): OpenSslRuntimeDetection {
  const sources = new Set<ToolName>();
  const candidates: Array<{ version: string | null; source: string }> = [];

  for (const tech of input.technologies) {
    if (!tech.name.toLowerCase().includes('openssl')) continue;
    const v = tech.version ? parseRuntimeVersion(tech.version)?.raw ?? tech.version : OPENSSL_VERSION_RE.exec(tech.name)?.[1] ?? null;
    candidates.push({ version: v, source: 'whatweb OpenSSL plugin' });
    sources.add('whatweb');
  }

  const server = input.http?.server ?? input.http?.headers['server'] ?? null;
  if (server && /openssl/i.test(server)) {
    candidates.push({ version: OPENSSL_VERSION_RE.exec(server)?.[1] ?? null, source: 'Server header' });
    sources.add('http');
  }

  const httpxServer = input.httpx?.server ?? input.httpx?.headers['server'] ?? null;
  if (httpxServer && /openssl/i.test(httpxServer)) {
    candidates.push({ version: OPENSSL_VERSION_RE.exec(httpxServer)?.[1] ?? null, source: 'httpx Server header' });
    sources.add('httpx');
  }

  for (const tech of input.httpx?.technologies ?? []) {
    if (!/openssl/i.test(tech)) continue;
    candidates.push({ version: OPENSSL_VERSION_RE.exec(tech)?.[1] ?? null, source: 'httpx tech-detect' });
    sources.add('httpx');
  }

  for (const p of input.ports ?? []) {
    if (p.version && /openssl/i.test(p.version)) {
      candidates.push({ version: OPENSSL_VERSION_RE.exec(p.version)?.[1] ?? null, source: `nmap port ${p.port}` });
      sources.add('nmap');
    }
  }

  if (candidates.length === 0) {
    return { present: false, version: null, source: null, sources: [] };
  }

  const withVersion = candidates.find((c) => c.version && parseRuntimeVersion(c.version));
  const chosen = withVersion ?? candidates[0];
  return {
    present: true,
    version: chosen.version,
    source: chosen.source,
    sources: Array.from(sources),
  };
}

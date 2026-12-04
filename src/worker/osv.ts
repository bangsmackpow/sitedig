import type { CveContextFinding } from '../shared/types';

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns';
const TIMEOUT_MS = 20_000;
const VULN_TIMEOUT_MS = 5_000;
const MAX_PACKAGES = 15;
const MAX_HYDRATE_VULNS = 20;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

const vulnSeverityCache = new Map<string, string>();

export interface OsvPackageQuery {
  ecosystem: string;
  name: string;
  version: string;
}

const TECH_OSV_MAPPING: Array<[string, string, string]> = (
  [
    ['jquery-ui', 'npm', 'jquery-ui'],
    ['angularjs', 'npm', 'angular'],
    ['bootstrap', 'npm', 'bootstrap'],
    ['angular', 'npm', 'angular'],
    ['symfony', 'Packagist', 'symfony/symfony'],
    ['laravel', 'Packagist', 'laravel/framework'],
    ['express', 'npm', 'express'],
    ['jquery', 'npm', 'jquery'],
    ['lodash', 'npm', 'lodash'],
    ['moment', 'npm', 'moment'],
    ['drupal', 'Packagist', 'drupal/core'],
    ['rails', 'RubyGems', 'rails'],
    ['react', 'npm', 'react'],
    ['rack', 'RubyGems', 'rack'],
    ['vue', 'npm', 'vue'],
  ] as Array<[string, string, string]>
).sort((a, b) => b[0].length - a[0].length);

/** Map a whatweb plugin name to an OSV ecosystem/package (longest-needle match). */
export function mapTechnologyToOsv(name: string, version: string | null): OsvPackageQuery | null {
  if (!version) return null;
  const lower = name.toLowerCase();
  for (const [needle, ecosystem, pkg] of TECH_OSV_MAPPING) {
    if (lower.includes(needle)) return { ecosystem, name: pkg, version };
  }
  return null;
}

interface OsvVulnRecord {
  id?: unknown;
  severity?: Array<{ type?: unknown; score?: unknown }>;
  database_specific?: { severity?: unknown };
}

function parseSeverity(v: OsvVulnRecord): string | null {
  const db = v.database_specific?.severity;
  if (typeof db === 'string') {
    const norm = db.toLowerCase();
    if (norm === 'moderate') return 'medium';
    if (norm === 'critical' || norm === 'high' || norm === 'medium' || norm === 'low') return norm;
  }
  const s = v.severity?.[0]?.score;
  if (typeof s === 'string') {
    const cvss = Number(s.split('/')[0]);
    if (!Number.isNaN(cvss)) {
      return cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';
    }
  }
  return null;
}

async function hydrateVulnSeverity(id: string): Promise<string> {
  const cached = vulnSeverityCache.get(id);
  if (cached) return cached;
  try {
    const res = await fetch(`${OSV_VULN_URL}/${encodeURIComponent(id)}`, {
      method: 'GET',
      signal: AbortSignal.timeout(VULN_TIMEOUT_MS),
    });
    if (!res.ok) return 'medium';
    const data = (await res.json()) as OsvVulnRecord;
    const sev = parseSeverity(data) ?? 'medium';
    vulnSeverityCache.set(id, sev);
    return sev;
  } catch {
    return 'medium';
  }
}

/**
 * Enrich detected technologies with CVE data from the OSV database (batch
 * query + bounded severity hydration). Returns one entry per matched package.
 */
export async function osvLookup(packages: OsvPackageQuery[]): Promise<CveContextFinding[]> {
  const queries = packages.slice(0, MAX_PACKAGES).map((p) => ({ package: { ecosystem: p.ecosystem, name: p.name }, version: p.version }));
  if (queries.length === 0) return [];

  const findings: CveContextFinding[] = [];
  try {
    const res = await fetch(OSV_BATCH_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) return [];
    const declared = Number(res.headers.get('content-length') ?? '');
    if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) return [];
    const text = await res.text();
    if (text.length > MAX_RESPONSE_BYTES) return [];
    const data = JSON.parse(text) as { results?: Array<{ vulns?: OsvVulnRecord[] } | null> };
    const results = data.results ?? [];

    // OSV /v1/querybatch returns `{ id, modified }` without severity; hydrate a
    // bounded set of missing IDs concurrently.
    const toHydrate: string[] = [];
    const seenIds = new Set<string>();
    for (let i = 0; i < packages.length; i++) {
      for (const v of results[i]?.vulns ?? []) {
        if (parseSeverity(v) === null && typeof v.id === 'string' && !seenIds.has(v.id)) {
          seenIds.add(v.id);
          if (toHydrate.length < MAX_HYDRATE_VULNS) toHydrate.push(v.id);
        }
      }
    }
    for (let i = 0; i < toHydrate.length; i += 5) {
      await Promise.all(toHydrate.slice(i, i + 5).map((id) => hydrateVulnSeverity(id)));
    }

    for (let i = 0; i < packages.length; i++) {
      const pkg = packages[i];
      const vulns = results[i]?.vulns ?? [];
      if (vulns.length === 0) continue;
      const severities: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const v of vulns) {
        const direct = parseSeverity(v);
        const sev = direct ?? (typeof v.id === 'string' ? vulnSeverityCache.get(v.id) : undefined) ?? 'medium';
        if (sev in severities) severities[sev] += 1;
      }
      findings.push({
        id: `${pkg.name}@${pkg.version}`,
        ecosystem: pkg.ecosystem,
        name: pkg.name,
        version: pkg.version,
        cveCount: vulns.length,
        severities,
      });
    }
    return findings;
  } catch {
    return [];
  }
}

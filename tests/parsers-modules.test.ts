import { afterEach, describe, expect, it, vi } from 'vitest';
import { mapTechnologyToOsv, osvLookup } from '../src/worker/osv';
import {
  parseDnsxJson,
  parseFeroxJson,
  parseHttpxJsonl,
  parseNucleiJsonl,
  parseRetireJson,
  parseSubfinderJson,
  parseTestsslJson,
  parseWaybackUrls,
} from '../src/worker/parsers';

describe('parseSubfinderJson', () => {
  it('parses JSONL subdomains', () => {
    const raw = [
      JSON.stringify({ host: 'api.example.com', source: 'crt.sh' }),
      JSON.stringify({ host: 'www.example.com', source: 'certspotter' }),
      JSON.stringify({ host: 'api.example.com', source: 'crtsh' }),
    ].join('\n');
    const out = parseSubfinderJson(raw);
    expect(out).toHaveLength(2);
    expect(out[0].host).toBe('api.example.com');
  });
});

describe('parseDnsxJson', () => {
  it('parses JSONL DNS records and skips errors', () => {
    const raw = [
      JSON.stringify({ host: 'example.com', type: 'A', value: '1.2.3.4' }),
      JSON.stringify({ host: 'example.com', type: 'NS', value: 'ns1.example.com' }),
      JSON.stringify({ host: 'example.com', type: 'A', error: 'nxdomain' }),
    ].join('\n');
    const out = parseDnsxJson(raw);
    expect(out).toHaveLength(2);
    expect(out[0]).toEqual({ type: 'A', name: 'example.com', value: '1.2.3.4' });
  });
});

describe('parseNucleiJsonl', () => {
  it('parses nuclei findings and filters matcher-status false', () => {
    const raw = [
      JSON.stringify({ 'template-id': 't1', info: { name: 'Thing', severity: 'high', description: 'desc' }, 'matched-at': 'https://x/', 'matcher-status': true }),
      JSON.stringify({ 'template-id': 't2', info: { name: 'NoMatch', severity: 'low' }, 'matched-at': 'https://x/', 'matcher-status': false }),
    ].join('\n');
    const out = parseNucleiJsonl(raw);
    expect(out).toHaveLength(1);
    expect(out[0].severity).toBe('high');
    expect(out[0].source).toBe('nuclei');
  });

  it('deduplicates repeated template results', () => {
    const raw = [
      JSON.stringify({ 'template-id': 'ssl/weak', info: { name: 'Weak Cipher', severity: 'low' }, 'matched-at': 'example.com:443', 'matcher-status': true }),
      JSON.stringify({ 'template-id': 'ssl/weak', info: { name: 'Weak Cipher', severity: 'low' }, 'matched-at': 'example.com:443', 'matcher-status': true }),
      JSON.stringify({ 'template-id': 'ssl/weak', info: { name: 'Weak Cipher', severity: 'low' }, 'matched-at': 'example.com:8443', 'matcher-status': true }),
    ].join('\n');
    const out = parseNucleiJsonl(raw);
    expect(out).toHaveLength(2);
  });
});

describe('parseRetireJson', () => {
  it('parses retire.js results into vulnerability findings', () => {
    const raw = JSON.stringify({
      results: [
        {
          component: 'jquery',
          version: '2.2.4',
          vulnerabilities: [{ identifiers: { CVE: ['CVE-2015-9251'], summary: 'XSS' }, severity: 'medium' }],
        },
      ],
    });
    const out = parseRetireJson(raw);
    expect(out).toHaveLength(1);
    expect(out[0].title).toContain('jquery');
    expect(out[0].source).toBe('retire');
  });
});

describe('parseTestsslJson', () => {
  it('extracts weaknesses from testssl JSON', () => {
    const raw = JSON.stringify([
      { id: 'SSLv2', severity: 'CRITICAL', finding: 'SSLv2 is offered', vuln: true },
      { id: 'TLS1', severity: 'HIGH', finding: 'TLS 1.0 offered', vuln: true },
      { id: 'cipher', severity: 'OK', finding: 'nothing', vuln: false },
    ]);
    const out = parseTestsslJson(raw);
    expect(out.finished).toBe(true);
    expect(out.weaknesses.length).toBe(2);
    expect(out.weaknesses[0].severity).toBe('CRITICAL');
  });

  it('deduplicates repeated weaknesses', () => {
    const raw = JSON.stringify([
      { id: 'BREACH', severity: 'MEDIUM', finding: 'BREACH vulnerable', vuln: true },
      { id: 'BREACH', severity: 'MEDIUM', finding: 'BREACH vulnerable', vuln: true },
      { id: 'overall_grade', severity: 'MEDIUM', finding: 'B', vuln: true },
    ]);
    const out = parseTestsslJson(raw);
    expect(out.weaknesses.length).toBe(2);
  });
});

describe('parseFeroxJson', () => {
  it('parses feroxbuster JSONL paths and filters wildcard', () => {
    const raw = [
      JSON.stringify({ url: 'https://example.com/admin', status: 200, content_length: 512, content_type: 'text/html' }),
      JSON.stringify({ url: 'https://example.com/wc', status: 200, wildcard: true }),
    ].join('\n');
    const out = parseFeroxJson(raw);
    expect(out).toHaveLength(1);
    expect(out[0].path).toBe('/admin');
  });

  it('filters empty or invalid rows', () => {
    const raw = [
      JSON.stringify({ url: '', status: 0 }),
      JSON.stringify({ url: 'not a url', status: 200 }),
      JSON.stringify({ url: 'https://example.com/ok', status: 200 }),
    ].join('\n');
    const out = parseFeroxJson(raw);
    expect(out).toHaveLength(1);
    expect(out[0].path).toBe('/ok');
  });
});

describe('parseHttpxJsonl', () => {
  it('parses status, server, tech, headers and cookie flags', () => {
    const raw = JSON.stringify({
      url: 'https://example.com/',
      status_code: 200,
      webserver: 'nginx',
      tech: ['PHP', 'nginx'],
      headers: { Server: ['nginx'], 'Set-Cookie': ['a=1; Path=/; Secure; HttpOnly', 'b=2; Path=/'] },
    });
    const out = parseHttpxJsonl(raw);
    expect(out).not.toBeNull();
    expect(out?.status).toBe(200);
    expect(out?.server).toBe('nginx');
    expect(out?.technologies).toEqual(['PHP', 'nginx']);
    expect(out?.headers['set-cookie']).toContain('a=1');
    expect(out?.cookies).toHaveLength(2);
    expect(out?.cookies[0]).toEqual({ name: 'a', secure: true, httpOnly: true });
    expect(out?.cookies[1]).toEqual({ name: 'b', secure: false, httpOnly: false });
  });

  it('returns null when no JSON record is present', () => {
    expect(parseHttpxJsonl('not json\nrandom text')).toBeNull();
  });
});

describe('parseWaybackUrls', () => {
  it('keeps exact-host URLs, strips dates, and classifies exposures', () => {
    const raw = [
      '2021-01-02T03:04:05Z https://example.com/index.html',
      'https://example.com/.git/config',
      'https://example.com/wp-config.php.bak',
      'https://example.com/export?api_key=abcdef123456',
      'https://evil.example.net/admin',
      'https://sub.example.com/admin',
    ].join('\n');
    const out = parseWaybackUrls(raw, 'example.com');
    // evil.example.net and sub.example.com are both filtered (exact-host only)
    expect(out).toHaveLength(4);
    expect(out.some((a) => a.path === '/index.html' && a.category === 'other')).toBe(true);
    expect(out.find((a) => a.path === '/.git/config')?.category).toBe('sensitive-path');
    expect(out.find((a) => a.path === '/wp-config.php.bak')?.category).toBe('sensitive-path');
    const cred = out.find((a) => a.category === 'credential-in-url');
    expect(cred?.tokenParam).toBe('api_key');
    expect(cred?.url).not.toContain('abcdef123456'); // value never stored separately
  });
});

describe('osv mapping and severity hydration', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('matches jquery-ui before jquery and drops invalid OpenSSL/nginx mappings', () => {
    expect(mapTechnologyToOsv('jQuery-UI', '1.13.0')?.name).toBe('jquery-ui');
    expect(mapTechnologyToOsv('jQuery', '3.6.0')?.name).toBe('jquery');
    expect(mapTechnologyToOsv('OpenSSL', '3.0.10')).toBeNull();
    expect(mapTechnologyToOsv('nginx', '1.25.0')).toBeNull();
  });

  it('hydrates severities from OSV /v1/vulns when querybatch omits severity', async () => {
    vi.stubGlobal('fetch', async (url: string | URL) => {
      const s = String(url);
      if (s.includes('/v1/querybatch')) {
        return new Response(JSON.stringify({ results: [{ vulns: [{ id: 'GHSA-1111' }, { id: 'GHSA-2222' }] }] }), { status: 200 });
      }
      if (s.endsWith('/GHSA-1111')) {
        return new Response(JSON.stringify({ id: 'GHSA-1111', database_specific: { severity: 'CRITICAL' } }), { status: 200 });
      }
      return new Response(JSON.stringify({ id: 'GHSA-2222', database_specific: { severity: 'HIGH' } }), { status: 200 });
    });

    const out = await osvLookup([{ ecosystem: 'npm', name: 'jquery', version: '2.2.4' }]);
    expect(out).toHaveLength(1);
    expect(out[0].severities.critical).toBe(1);
    expect(out[0].severities.high).toBe(1);
    expect(out[0].severities.medium).toBe(0);
  });
});

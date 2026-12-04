import { describe, expect, it } from 'vitest';
import { evaluatePhpAdvisory, OPENSSL_DEC_2026, parseRuntimeVersion } from '../src/shared/advisories';
import {
  classifyAutomationHint,
  evaluateCertLifetime,
  evaluateCryptoHygiene,
  expiryWarningDays,
  hasDeprecatedPublicClientAuth,
  matchDistrustedCa,
} from '../src/shared/tls-advisories';
import { buildReportPresentation } from '../src/shared/report-presentation';
import { renderMarkdown } from '../src/shared/report';
import type { ReportModel, TlsObservation } from '../src/shared/types';
import { buildFindings } from '../src/worker/findings';
import { detectOpenSslRuntime } from '../src/worker/openssl-runtime';

function baseTls(overrides: Partial<TlsObservation> = {}): TlsObservation {
  return {
    connected: true,
    port: 443,
    protocol: 'TLSv1.3',
    authorized: true,
    authorizationError: null,
    subjectCn: 'example.com',
    issuerCn: 'R10',
    issuerO: "Let's Encrypt",
    validFrom: '2026-10-01T00:00:00Z',
    validTo: '2026-12-30T00:00:00Z',
    daysRemaining: 45,
    validityDays: 90,
    selfSigned: false,
    hostnameMatches: true,
    keyType: 'EC',
    keyBits: 256,
    signatureAlgorithm: 'ecdsa-with-SHA256',
    extKeyUsage: ['1.3.6.1.5.5.7.3.1'],
    hasClientAuthEku: false,
    hasOcspMustStaple: false,
    cipherName: 'TLS_AES_256_GCM_SHA384',
    ephemeralKeyInfo: 'X25519 (253)',
    pqcHybridNegotiated: false,
    chainLength: 2,
    automationHint: 'acme-automated',
    error: null,
    ...overrides,
  };
}

describe('2026 SSL/TLS upgrade-readiness evaluation', () => {
  it('adapts expiry thresholds for 47d, 90d, and legacy certificates', () => {
    expect(expiryWarningDays(47)).toBe(10);
    expect(expiryWarningDays(90)).toBe(21);
    expect(expiryWarningDays(200)).toBe(30);
    expect(expiryWarningDays(null)).toBe(30);
  });

  it('evaluates CA/B Forum SC-081v3 short-lived certificate compliance', () => {
    expect(evaluateCertLifetime(baseTls({ validityDays: 90 })).status).toBe('ready');
    expect(evaluateCertLifetime(baseTls({ validityDays: 180 })).status).toBe('upgrade-100d-2027');
    expect(evaluateCertLifetime(baseTls({ validityDays: 365 })).status).toBe('non-compliant-200d');
    expect(evaluateCertLifetime(baseTls({ selfSigned: true, validityDays: 365 })).status).toBe('unknown');
  });

  it('detects eMudhra/emSign, Entrust, and Chunghwa distrusted CAs in chain', () => {
    const emudhra = matchDistrustedCa(
      baseTls({
        issuerCn: 'emSign SSL CA - G1',
        issuerO: 'eMudhra Technologies Limited',
        chain: [
          {
            subjectCn: 'example.com',
            subjectO: null,
            issuerCn: 'emSign SSL CA - G1',
            issuerO: 'eMudhra Technologies Limited',
            validFrom: null,
            validTo: null,
            fingerprint256: null,
            serialNumber: null,
            selfSigned: false,
          },
        ],
      }),
    );
    expect(emudhra?.advisory.id).toBe('emudhra-2026');
    expect(emudhra?.advisory.severity).toBe('critical');

    const entrust = matchDistrustedCa(baseTls({ issuerCn: 'Entrust Certification Authority - L1K', issuerO: 'Entrust, Inc.' }));
    expect(entrust?.advisory.id).toBe('entrust-2024');
  });

  it('flags public certificates carrying deprecated clientAuth EKU', () => {
    expect(hasDeprecatedPublicClientAuth(baseTls({ hasClientAuthEku: true, selfSigned: false }))).toBe(true);
    expect(hasDeprecatedPublicClientAuth(baseTls({ hasClientAuthEku: true, selfSigned: true }))).toBe(false);
    expect(hasDeprecatedPublicClientAuth(baseTls({ hasClientAuthEku: false }))).toBe(false);
  });

  it('flags weak RSA/EC keys and SHA-1 signatures', () => {
    const weak = evaluateCryptoHygiene(baseTls({ keyType: 'RSA', keyBits: 1024, signatureAlgorithm: 'sha1WithRSAEncryption' }));
    expect(weak.weakKey).toBe(true);
    expect(weak.weakSignature).toBe(true);
    expect(weak.reasons).toHaveLength(2);
  });

  it('classifies automation hints accurately', () => {
    expect(classifyAutomationHint({ selfSigned: false, issuerCn: 'R10', issuerO: "Let's Encrypt", validityDays: 90 })).toBe('acme-automated');
    expect(classifyAutomationHint({ selfSigned: false, issuerCn: 'WE1', issuerO: 'Google Trust Services', validityDays: 90 })).toBe('acme-automated');
    expect(classifyAutomationHint({ selfSigned: false, issuerCn: 'Cloudflare Origin', issuerO: 'Cloudflare', validityDays: 365 })).toBe('managed-edge');
    expect(classifyAutomationHint({ selfSigned: false, issuerCn: 'DigiCert TLS RSA SHA256 2020 CA1', issuerO: 'DigiCert Inc', validityDays: 365 })).toBe('commercial-manual');
  });
});

describe('TLS findings, OpenSSL advisories, and report presentation', () => {
  it('emits findings for eMudhra distrust, 365d lifespan, clientAuth EKU, OCSP Must-Staple, and hostname mismatch', () => {
    const tls = baseTls({
      authorized: false,
      authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID',
      hostnameMatches: false,
      issuerCn: 'emSign SSL CA',
      issuerO: 'eMudhra',
      validityDays: 365,
      hasClientAuthEku: true,
      hasOcspMustStaple: true,
      extKeyUsage: ['1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2'],
    });
    const findings = buildFindings({
      ports: [],
      http: null,
      tls,
      technologies: [],
      wordpressDetected: false,
      wpscan: null,
      wpscanRan: false,
      wpscanError: null,
      wpscanExitNote: null,
      vulnerabilities: [],
      discoveredPaths: [],
      cveContext: [],
      host: 'example.com',
      path: '/',
    });

    expect(findings.some((f) => f.playbookKey === 'cert-distrusted-ca' && f.severity === 'critical')).toBe(true);
    expect(findings.some((f) => f.playbookKey === 'cert-hostname-mismatch' && f.severity === 'high')).toBe(true);
    expect(findings.some((f) => f.playbookKey === 'cert-short-lived-readiness' && f.severity === 'medium')).toBe(true);
    expect(findings.some((f) => f.playbookKey === 'cert-client-auth-eku' && f.severity === 'medium')).toBe(true);
    expect(findings.some((f) => f.playbookKey === 'cert-ocsp-must-staple' && f.severity === 'low')).toBe(true);
    expect(findings.some((f) => f.playbookKey === 'tls-modern-upgrade' && f.severity === 'informational')).toBe(true);
  });

  it('does not false-alarm on a 90-day automated cert at 25 days remaining', () => {
    const findings = buildFindings({
      ports: [],
      http: null,
      tls: baseTls({ validityDays: 90, daysRemaining: 25 }),
      technologies: [],
      wordpressDetected: false,
      wpscan: null,
      wpscanRan: false,
      wpscanError: null,
      wpscanExitNote: null,
      vulnerabilities: [],
      discoveredPaths: [],
      cveContext: [],
      host: 'example.com',
      path: '/',
    });
    expect(findings.some((f) => f.playbookKey === 'cert-expiring')).toBe(false);
  });

  it('detects and flags OpenSSL versions below December 2026 patches or EOL', () => {
    const detection = detectOpenSslRuntime({
      technologies: [{ name: 'OpenSSL', version: '3.4.0' }],
      http: { status: 200, finalUrl: 'https://example.com/', server: 'Apache/2.4.62 (Ubuntu) OpenSSL/3.4.0', poweredBy: null, headers: {}, redirects: [], error: null },
    });
    expect(detection.present).toBe(true);
    expect(detection.version).toBe('3.4.0');
    const evalRes = evaluatePhpAdvisory(OPENSSL_DEC_2026, parseRuntimeVersion(detection.version));
    expect(evalRes.state).toBe('vulnerable');

    const patched = evaluatePhpAdvisory(OPENSSL_DEC_2026, parseRuntimeVersion('3.5.10'));
    expect(patched.state).toBe('fixed');
  });

  it('renders TLS upgrade readiness in ReportPresentation and Markdown', () => {
    const tls = baseTls({ validityDays: 365, hasClientAuthEku: true, pqcHybridNegotiated: true, ephemeralKeyInfo: 'X25519MLKEM768' });
    const report: ReportModel = {
      meta: {
        target: 'https://example.com/',
        host: 'example.com',
        path: '/',
        profile: 'tls',
        portScope: 'common',
        startedAt: '2026-12-03T00:00:00Z',
        finishedAt: '2026-12-03T00:00:10Z',
        durationMs: 10_000,
        toolVersions: [],
        status: 'completed',
        warnings: [],
        modules: [],
      },
      executiveSummary: 'Summary',
      findings: [],
      ports: [],
      http: null,
      tls,
      technologies: [],
      wordpress: null,
      subdomains: [],
      dnsRecords: [],
      whois: null,
      vulnerabilities: [],
      tlsHardening: null,
      discoveredPaths: [],
      cveContext: [],
      toolResults: [],
      limitations: [],
    };
    const presentation = buildReportPresentation(report);
    expect(presentation.tlsPosture.some((c) => c.label === 'Short-Lived (SC-081v3)' && c.status === 'fail')).toBe(true);
    expect(presentation.tlsPosture.some((c) => c.label === 'EKU Policy' && c.status === 'warn')).toBe(true);
    expect(presentation.tlsPosture.some((c) => c.label === 'TLS 1.3 & PQC' && c.status === 'pass')).toBe(true);

    const md = renderMarkdown(report);
    expect(md).toContain('TLS Certificate Inspection');
    expect(md).toContain('X25519MLKEM768 (PQC hybrid)');
  });
});

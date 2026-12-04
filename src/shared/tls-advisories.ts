import type { TlsAutomationHint, TlsChainCert, TlsObservation } from './types';

export const SC081_200_DAY_CUTOFF = '2026-03-15T00:00:00Z';
export const SC081_100_DAY_CUTOFF = '2027-03-15T00:00:00Z';
export const SC081_47_DAY_CUTOFF = '2029-03-15T00:00:00Z';

export interface DistrustedCaAdvisory {
  id: string;
  name: string;
  severity: 'critical' | 'high';
  patterns: RegExp[];
  summary: string;
  remediation: string;
  references: string[];
}

export const DISTRUSTED_CA_ADVISORIES: DistrustedCaAdvisory[] = [
  {
    id: 'emudhra-2026',
    name: 'eMudhra / emSign intermediate CA distrust (Oct–Nov 2026)',
    severity: 'critical',
    patterns: [/\beMudhra\b/i, /\bemSign\b/i],
    summary:
      'Certificates chaining to compromised or revoked eMudhra (emSign) intermediate CAs were distrusted across Microsoft (Nov 16, 2026), Apple (Nov 30, 2026), Mozilla, and container trust stores (certifi 2026.10.18+) due to weak key generation.',
    remediation:
      'Replace the certificate immediately with one issued from an unaffected public CA (e.g. Let\'s Encrypt, DigiCert, Sectigo, or SSL.com) and verify full chain trust.',
    references: ['https://ccadb.org/', 'https://support.apple.com/'],
  },
  {
    id: 'entrust-2024',
    name: 'Entrust / AffirmTrust root program distrust',
    severity: 'high',
    patterns: [/\bEntrust\b/i, /\bAffirmTrust\b/i],
    summary:
      'Google Chrome and Mozilla distrusted newly issued Entrust/AffirmTrust TLS certificates following repeated compliance failures. Browsers reject or warn on affected chains.',
    remediation: 'Migrate TLS certificate issuance to an actively trusted public CA and update ACME/CLM automation.',
    references: ['https://security.googleblog.com/2024/06/sustaining-digital-certificate-security.html'],
  },
  {
    id: 'chunghwa-netlock-2025',
    name: 'Chunghwa Telecom / NetLock root program distrust',
    severity: 'high',
    patterns: [/\bChunghwa\s+Telecom\b/i, /\bePKI\s+Root\b/i, /\bNetLock\b/i],
    summary:
      'Major browser root programs distrusted Chunghwa Telecom and NetLock roots for newly issued TLS certificates due to CA compliance failures.',
    remediation: 'Re-issue the certificate under an actively trusted public CA.',
    references: ['https://www.chromium.org/Home/chromium-security/root-ca-policy/'],
  },
];

export interface DistrustedCaMatch {
  advisory: DistrustedCaAdvisory;
  matchedIn: string;
}

export function computeValidityDays(validFrom: string | null | undefined, validTo: string | null | undefined): number | null {
  if (!validFrom || !validTo) return null;
  const fromMs = Date.parse(validFrom);
  const toMs = Date.parse(validTo);
  if (!Number.isFinite(fromMs) || !Number.isFinite(toMs) || toMs <= fromMs) return null;
  return Math.round((toMs - fromMs) / 86_400_000);
}

/**
 * Adaptive expiry warning window aligned with short-lived certificates:
 * - <= 50 days (47d target): warn at <= 10 days
 * - <= 110 days (90d / 100d certs): warn at <= 21 days (avoids 30d ACME noise)
 * - > 110 days (or unknown legacy): warn at <= 30 days
 */
export function expiryWarningDays(validityDays: number | null | undefined): number {
  if (validityDays === null || validityDays === undefined || !Number.isFinite(validityDays)) return 30;
  if (validityDays <= 50) return 10;
  if (validityDays <= 110) return 21;
  return 30;
}

export type CertLifetimeStatus = 'non-compliant-200d' | 'upgrade-100d-2027' | 'ready' | 'unknown';

export interface CertLifetimeEvaluation {
  status: CertLifetimeStatus;
  validityDays: number | null;
  issuedAfter200dCutoff: boolean;
  reason: string;
}

export function evaluateCertLifetime(tls: TlsObservation): CertLifetimeEvaluation {
  const validityDays = tls.validityDays ?? computeValidityDays(tls.validFrom, tls.validTo);
  if (validityDays === null || tls.selfSigned) {
    return { status: 'unknown', validityDays, issuedAfter200dCutoff: false, reason: 'Certificate lifespan could not be evaluated.' };
  }
  const validFromMs = tls.validFrom ? Date.parse(tls.validFrom) : NaN;
  const cutoff200Ms = Date.parse(SC081_200_DAY_CUTOFF);
  const issuedAfter200dCutoff = Number.isFinite(validFromMs) && validFromMs >= cutoff200Ms;

  if (validityDays > 200) {
    return {
      status: 'non-compliant-200d',
      validityDays,
      issuedAfter200dCutoff,
      reason: `Certificate has a ${validityDays}-day lifespan, exceeding the 200-day maximum enforced since March 15, 2026 (CA/B Forum Ballot SC-081v3, dropping to 100 days on March 15, 2027 and 47 days in 2029).`,
    };
  }
  if (validityDays > 100) {
    return {
      status: 'upgrade-100d-2027',
      validityDays,
      issuedAfter200dCutoff,
      reason: `Certificate has a ${validityDays}-day lifespan, which exceeds the 100-day maximum taking effect March 15, 2027 (and 47 days in 2029). Ensure automated ACME/CLM renewal is active.`,
    };
  }
  return {
    status: 'ready',
    validityDays,
    issuedAfter200dCutoff,
    reason: `Certificate uses a ${validityDays}-day lifespan compatible with the 2026–2027 short-lived certificate schedule.`,
  };
}

export function matchDistrustedCa(tls: TlsObservation): DistrustedCaMatch | null {
  const candidates: string[] = [];
  if (tls.issuerCn) candidates.push(`issuer CN=${tls.issuerCn}`);
  if (tls.issuerO) candidates.push(`issuer O=${tls.issuerO}`);
  for (const cert of tls.chain ?? ([] as TlsChainCert[])) {
    if (cert.subjectCn) candidates.push(`chain subject CN=${cert.subjectCn}`);
    if (cert.subjectO) candidates.push(`chain subject O=${cert.subjectO}`);
    if (cert.issuerCn) candidates.push(`chain issuer CN=${cert.issuerCn}`);
    if (cert.issuerO) candidates.push(`chain issuer O=${cert.issuerO}`);
  }
  for (const advisory of DISTRUSTED_CA_ADVISORIES) {
    for (const label of candidates) {
      if (advisory.patterns.some((p) => p.test(label))) {
        return { advisory, matchedIn: label };
      }
    }
  }
  return null;
}

export function hasDeprecatedPublicClientAuth(tls: TlsObservation): boolean {
  return Boolean(tls.hasClientAuthEku && !tls.selfSigned);
}

export function classifyAutomationHint(tls: {
  selfSigned: boolean;
  issuerCn: string | null;
  issuerO?: string | null;
  validityDays?: number | null;
}): TlsAutomationHint {
  if (tls.selfSigned) return 'self-signed';
  const issuer = `${tls.issuerO ?? ''} ${tls.issuerCn ?? ''}`.toLowerCase();
  if (/cloudflare|amazon|aws|fastly|akamai/.test(issuer)) return 'managed-edge';
  if (/let's encrypt|letsencrypt|zerossl|google trust services|gts|buypass/.test(issuer)) return 'acme-automated';
  if (tls.validityDays !== null && tls.validityDays !== undefined && tls.validityDays <= 95) return 'acme-automated';
  if (tls.validityDays !== null && tls.validityDays !== undefined && tls.validityDays > 100) return 'commercial-manual';
  return 'unknown';
}

export function evaluateCryptoHygiene(tls: TlsObservation): {
  weakKey: boolean;
  weakSignature: boolean;
  reasons: string[];
} {
  const reasons: string[] = [];
  let weakKey = false;
  let weakSignature = false;

  const keyType = (tls.keyType ?? '').toUpperCase();
  const bits = tls.keyBits ?? null;
  if (keyType === 'RSA' && bits !== null && bits < 2048) {
    weakKey = true;
    reasons.push(`RSA key is ${bits}-bit (minimum 2048-bit required; 3072-bit or ECDSA P-256 recommended).`);
  } else if (keyType === 'EC' && bits !== null && bits < 256) {
    weakKey = true;
    reasons.push(`EC key is ${bits}-bit (minimum P-256 / 256-bit required).`);
  }

  const sig = (tls.signatureAlgorithm ?? '').toLowerCase();
  if (sig && (sig.includes('sha1') || sig.includes('md5'))) {
    weakSignature = true;
    reasons.push(`Weak certificate signature algorithm: ${tls.signatureAlgorithm}.`);
  }

  return { weakKey, weakSignature, reasons };
}

import { X509Certificate } from 'node:crypto';
import { connect as tlsConnect, type DetailedPeerCertificate, type TLSSocket } from 'node:tls';
import { isIP } from 'node:net';
import {
  DEFAULT_USER_AGENT,
  HTTP_CHECK_TIMEOUT_MS,
  MAX_HTTP_REDIRECTS,
  TLS_CHECK_TIMEOUT_MS,
} from '../shared/constants';
import { formatTargetOrigin } from '../shared/targets';
import { classifyAutomationHint, computeValidityDays } from '../shared/tls-advisories';
import type { HttpObservation, NormalizedTarget, TlsChainCert, TlsObservation } from '../shared/types';
import { resolveAndValidate, resolveRedirectLocation, validateRedirect, type DnsResolver } from './dns';
import { pinnedFetch } from './pinned-fetch';

export interface HttpCheckDeps {
  userAgent?: string;
  followRedirects: boolean;
  resolver?: DnsResolver;
}

export async function httpCheck(target: NormalizedTarget, deps: HttpCheckDeps): Promise<HttpObservation> {
  const userAgent = deps.userAgent || DEFAULT_USER_AGENT;
  const redirects: Array<{ status: number; to: string }> = [];
  const baseUrl = `${formatTargetOrigin(target)}${target.path}`;

  let attemptScheme: 'http' | 'https' = target.scheme;
  let currentUrl = new URL(baseUrl);
  let error: string | null = null;
  let finalStatus: number | null = null;
  let finalHeaders: Record<string, string> = {};
  let finalUrl: string | null = null;

  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt > 0 && attemptScheme !== 'http') {
      attemptScheme = 'http';
      currentUrl = new URL(`${formatTargetOrigin({ scheme: 'http', host: target.host, port: target.port })}${target.path}`);
    }

    try {
      let hops = 0;
      for (;;) {
        // Re-validate immediately before each request and pin the validated IP.
        const resolved = await resolveAndValidate(currentUrl.hostname, deps.resolver);
        const res = await pinnedFetch(currentUrl, {
          pinnedIp: resolved.addresses[0],
          timeoutMs: HTTP_CHECK_TIMEOUT_MS,
          maxBytes: 0,
          headers: { 'user-agent': userAgent, accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' },
        });

        if (res.status >= 300 && res.status < 400) {
          const location = res.headers['location'];
          if (!location) {
            finalStatus = res.status;
            finalHeaders = collectHeaders(res.headers);
            finalUrl = currentUrl.toString();
            break;
          }
          if (!deps.followRedirects) {
            finalStatus = res.status;
            finalHeaders = collectHeaders(res.headers);
            finalUrl = currentUrl.toString();
            break;
          }
          if (hops >= MAX_HTTP_REDIRECTS) {
            error = `Too many redirects (limit ${MAX_HTTP_REDIRECTS})`;
            break;
          }
          const next = resolveRedirectLocation(location, currentUrl);
          if (!next) {
            error = `Invalid redirect Location: ${location}`;
            break;
          }
          // Validate the redirect destination before following it.
          try {
            await validateRedirect(next, deps.resolver);
          } catch (e) {
            error = `Blocked redirect to ${next.hostname}: ${(e as Error).message}`;
            break;
          }
          redirects.push({ status: res.status, to: next.toString() });
          hops += 1;
          currentUrl = next;
          continue;
        }

        finalStatus = res.status;
        finalHeaders = collectHeaders(res.headers);
        finalUrl = currentUrl.toString();
        break;
      }
      break; // success path
    } catch (e) {
      error = (e as Error).message;
      if (attemptScheme === 'https' && attempt === 0) {
        continue; // try http fallback
      }
      break;
    }
  }

  return {
    status: finalStatus,
    finalUrl,
    server: finalHeaders['server'] ?? null,
    poweredBy: finalHeaders['x-powered-by'] ?? null,
    headers: finalHeaders,
    redirects,
    error,
  };
}

function collectHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  let count = 0;
  for (const [key, value] of Object.entries(headers)) {
    if (count >= 200) break;
    const lower = key.toLowerCase();
    // Never persist cookie values in the report model; the header-posture
    // check records cookie names/flags only.
    if (lower === 'set-cookie') continue;
    out[lower] = value.slice(0, 2000);
    count += 1;
  }
  return out;
}

const OCSP_MUST_STAPLE_OID_DER = Buffer.from('06082b06010505070118', 'hex');
const SHA1_RSA_OID_DER = Buffer.from('06092a864886f70d010105', 'hex');
const MD5_RSA_OID_DER = Buffer.from('06092a864886f70d010104', 'hex');

function parseSanList(sanRaw: string | undefined): { dns: string[]; ips: string[] } {
  const dns: string[] = [];
  const ips: string[] = [];
  if (!sanRaw) return { dns, ips };
  for (const part of sanRaw.split(',')) {
    const trimmed = part.trim();
    if (trimmed.startsWith('DNS:')) {
      const val = trimmed.slice(4).trim().replace(/^"|"$/g, '');
      if (val) dns.push(val);
    } else if (trimmed.startsWith('IP Address:')) {
      const val = trimmed.slice('IP Address:'.length).trim().replace(/^"|"$/g, '');
      if (val) ips.push(val);
    }
  }
  return { dns, ips };
}

function ecCurveBits(curve: string | undefined): number | null {
  if (!curve) return null;
  const c = curve.toLowerCase();
  if (c.includes('256') || c === 'prime256v1' || c === 'secp256r1') return 256;
  if (c.includes('384') || c === 'secp384r1') return 384;
  if (c.includes('521') || c === 'secp521r1') return 521;
  return null;
}

function firstField(val: string | string[] | undefined): string | null {
  return Array.isArray(val) ? (val[0] ?? null) : (val ?? null);
}

function normalizeCertEntry(cert: DetailedPeerCertificate): TlsChainCert {
  const subjCn = firstField(cert.subject?.CN);
  const subjO = firstField(cert.subject?.O);
  const issCn = firstField(cert.issuer?.CN);
  const issO = firstField(cert.issuer?.O);
  const sameSubject =
    subjCn === issCn &&
    subjO === issO &&
    Boolean(subjCn || subjO);
  return {
    subjectCn: subjCn,
    subjectO: subjO,
    issuerCn: issCn,
    issuerO: issO,
    validFrom: cert.valid_from ?? null,
    validTo: cert.valid_to ?? null,
    fingerprint256: cert.fingerprint256 ?? null,
    serialNumber: cert.serialNumber ?? null,
    selfSigned: sameSubject,
  };
}

function collectChain(leaf: DetailedPeerCertificate): TlsChainCert[] {
  const chain: TlsChainCert[] = [];
  const seen = new Set<string>();
  let cursor: DetailedPeerCertificate | undefined = leaf;
  for (let depth = 0; depth < 10 && cursor; depth += 1) {
    if (!cursor.subject && !cursor.issuer && !cursor.fingerprint256) break;
    const fp = cursor.fingerprint256 ?? `${cursor.subject?.CN ?? ''}:${cursor.serialNumber ?? depth}`;
    if (seen.has(fp)) break;
    seen.add(fp);
    chain.push(normalizeCertEntry(cursor));
    const next = cursor.issuerCertificate as DetailedPeerCertificate | undefined;
    if (!next || next === cursor || (next.fingerprint256 && next.fingerprint256 === cursor.fingerprint256)) break;
    cursor = next;
  }
  return chain;
}

function detectSignatureAlgorithm(x509: X509Certificate | null, raw: Buffer | undefined): string | null {
  const nativeAlg = x509 ? (x509 as unknown as { signatureAlgorithm?: string }).signatureAlgorithm : undefined;
  if (nativeAlg) return nativeAlg;
  if (raw) {
    if (raw.includes(SHA1_RSA_OID_DER)) return 'sha1WithRSAEncryption';
    if (raw.includes(MD5_RSA_OID_DER)) return 'md5WithRSAEncryption';
  }
  return null;
}

export interface TlsCheckDeps {
  resolver?: DnsResolver;
}

export async function tlsCheck(target: NormalizedTarget, deps: TlsCheckDeps = {}): Promise<TlsObservation> {
  const port = target.port ?? 443;
  const resolved = await resolveAndValidate(target.host, deps.resolver);
  const pinnedIp = resolved.addresses[0];
  return new Promise<TlsObservation>((resolvePromise) => {
    const servername = isIP(target.host) ? undefined : target.host;
    const socket: TLSSocket = tlsConnect({
      host: pinnedIp,
      port,
      servername,
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      timeout: TLS_CHECK_TIMEOUT_MS,
    });

    let settled = false;
    const finish = (value: TlsObservation) => {
      if (!settled) {
        settled = true;
        resolvePromise(value);
      }
    };

    const failObs = (error: string): TlsObservation => ({
      connected: false,
      protocol: null,
      subjectCn: null,
      issuerCn: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      selfSigned: false,
      error,
    });

    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerCertificate(true) as DetailedPeerCertificate;
        const protocol = socket.getProtocol() ?? null;
        const daysRemaining = cert.valid_to ? Math.floor((Date.parse(cert.valid_to) - Date.now()) / 86_400_000) : null;
        const subjectCn = firstField(cert.subject?.CN);
        const subjectO = firstField(cert.subject?.O);
        const issuerCn = firstField(cert.issuer?.CN);
        const issuerO = firstField(cert.issuer?.O);
        const chain = collectChain(cert);
        const validityDays = computeValidityDays(cert.valid_from, cert.valid_to);

        let x509: X509Certificate | null = null;
        if (cert.raw && Buffer.isBuffer(cert.raw)) {
          try {
            x509 = new X509Certificate(cert.raw);
          } catch {
            x509 = null;
          }
        }

        const san = parseSanList(x509?.subjectAltName ?? cert.subjectaltname);
        const hostnameMatches = x509
          ? isIP(target.host)
            ? Boolean(x509.checkIP(target.host))
            : Boolean(x509.checkHost(target.host))
          : null;

        let keyType: string | null = null;
        let keyBits: number | null = null;
        if (x509) {
          const rawType = x509.publicKey.asymmetricKeyType ?? null;
          keyType = rawType ? rawType.toUpperCase() : null;
          const details = x509.publicKey.asymmetricKeyDetails as { modulusLength?: number; namedCurve?: string } | undefined;
          if (rawType === 'rsa' && details?.modulusLength) keyBits = details.modulusLength;
          else if (rawType === 'ec') keyBits = ecCurveBits(details?.namedCurve);
          else if (rawType === 'ed25519') keyBits = 256;
          else if (rawType === 'ed448') keyBits = 448;
        }

        const extKeyUsage = Array.isArray(cert.ext_key_usage) ? cert.ext_key_usage.map(String) : [];
        const hasClientAuthEku = extKeyUsage.some((eku) => eku === '1.3.6.1.5.5.7.3.2' || /clientauth/i.test(eku));
        const hasOcspMustStaple = Boolean(cert.raw && Buffer.isBuffer(cert.raw) && cert.raw.includes(OCSP_MUST_STAPLE_OID_DER));
        const signatureAlgorithm = detectSignatureAlgorithm(x509, cert.raw);

        const cipher = socket.getCipher?.();
        const eph = socket.getEphemeralKeyInfo?.() as { type?: string; name?: string; size?: number } | null | undefined;
        const ephemeralKeyInfo = eph?.name ? `${eph.name}${eph.size ? ` (${eph.size})` : ''}` : eph?.type ? `${eph.type}${eph.size ? ` (${eph.size})` : ''}` : null;
        const pqcHybridNegotiated = ephemeralKeyInfo ? /mlkem|kyber|sntrup/i.test(ephemeralKeyInfo) : protocol === 'TLSv1.3' ? false : null;

        const authErrRaw = socket.authorizationError ? String(socket.authorizationError) : null;
        const authorized = Boolean(socket.authorized);
        const selfSigned = Boolean(
          (chain.length <= 1 && subjectCn && issuerCn && subjectCn === issuerCn) ||
            (authErrRaw && /DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN/i.test(authErrRaw) && chain.length <= 1),
        );
        const incompleteChain = Boolean(authErrRaw && /UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT/i.test(authErrRaw));
        const automationHint = classifyAutomationHint({ selfSigned, issuerCn, issuerO, validityDays });

        socket.end();
        finish({
          connected: true,
          port,
          protocol,
          authorized,
          authorizationError: authorized ? null : authErrRaw,
          subjectCn,
          subjectO,
          issuerCn,
          issuerO,
          validFrom: cert.valid_from ?? null,
          validTo: cert.valid_to ?? null,
          daysRemaining,
          validityDays,
          selfSigned,
          alpnProtocol: socket.alpnProtocol || null,
          sanDnsNames: san.dns,
          sanIpAddresses: san.ips,
          hostnameMatches,
          keyType,
          keyBits,
          signatureAlgorithm,
          extKeyUsage,
          hasClientAuthEku,
          hasOcspMustStaple,
          cipherName: cipher?.name ?? null,
          cipherVersion: cipher?.version ?? null,
          ephemeralKeyInfo,
          pqcHybridNegotiated,
          chain,
          chainLength: chain.length,
          incompleteChain,
          automationHint,
          error: null,
        });
      } catch (e) {
        socket.destroy();
        finish(failObs((e as Error).message));
      }
    });

    socket.once('error', (e) => {
      finish(failObs(e.message));
    });

    socket.once('timeout', () => {
      socket.destroy();
      finish(failObs('TLS handshake timed out'));
    });
  });
}

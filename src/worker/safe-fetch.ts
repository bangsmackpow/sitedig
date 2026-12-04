import { DEFAULT_USER_AGENT, MAX_HTTP_REDIRECTS } from '../shared/constants';
import { resolveAndValidate, validateRedirect, type DnsResolver } from './dns';
import { pinnedFetch } from './pinned-fetch';

export interface SafeFetchOptions {
  method?: 'GET' | 'HEAD';
  userAgent?: string;
  accept?: string;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  allowRedirects?: boolean;
  sameHostOnly?: boolean;
  resolver?: DnsResolver;
  signal?: AbortSignal;
}

export interface SafeFetchResult {
  status: number;
  finalUrl: string;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
  truncated: boolean;
}

const DEFAULT_TIMEOUT_MS = 12_000;
const DEFAULT_MAX_BYTES = 512 * 1024;

/**
 * Fetch a URL with the same target-safety guarantees as the scanner checks:
 * every hop is resolved, validated against blocked ranges, and pinned on the
 * socket, redirects are capped, and response size/time are bounded.
 */
export async function safeFetchText(url: URL, opts: SafeFetchOptions = {}): Promise<SafeFetchResult> {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol: ${url.protocol}`);
  }
  const resolver = opts.resolver;
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = opts.maxRedirects ?? MAX_HTTP_REDIRECTS;
  const allowRedirects = opts.allowRedirects ?? true;
  const sameHostOnly = opts.sameHostOnly ?? false;
  const initialHost = url.hostname.toLowerCase();
  let current = url;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    if (hop > 0 && sameHostOnly && current.hostname.toLowerCase() !== initialHost) {
      throw new Error(`Blocked cross-host redirect to ${current.hostname}`);
    }
    const resolved = await resolveAndValidate(current.hostname, resolver);

    if (opts.signal?.aborted) throw new Error('Request was cancelled.');
    const res = await pinnedFetch(current, {
      pinnedIp: resolved.addresses[0],
      method: opts.method ?? 'GET',
      timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxBytes,
      signal: opts.signal,
      headers: {
        'user-agent': opts.userAgent ?? DEFAULT_USER_AGENT,
        accept: opts.accept ?? '*/*',
      },
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers['location'];
      if (!location || !allowRedirects) {
        return {
          status: res.status,
          finalUrl: current.toString(),
          headers: res.headers,
          setCookies: res.setCookies,
          body: '',
          truncated: false,
        };
      }
      let next: URL;
      try {
        next = new URL(location, current);
      } catch {
        throw new Error(`Invalid redirect location: ${location}`);
      }
      await validateRedirect(next, resolver);
      current = next;
      continue;
    }

    return {
      status: res.status,
      finalUrl: current.toString(),
      headers: res.headers,
      setCookies: res.setCookies,
      body: res.body,
      truncated: res.truncated,
    };
  }

  throw new Error(`Too many redirects (limit ${maxRedirects})`);
}


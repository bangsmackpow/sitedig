import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { isIP } from 'node:net';

const NATIVE_FETCH = globalThis.fetch;

export interface PinnedFetchOptions {
  pinnedIp: string;
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxBytes?: number;
  signal?: AbortSignal;
}

export interface PinnedFetchResponse {
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
  truncated: boolean;
}

function collectFetchHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

function collectFetchSetCookies(headers: Headers): string[] {
  const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === 'function') return getSetCookie.call(headers);
  const raw = headers.get('set-cookie');
  if (!raw) return [];
  return raw.split(/,(?=[^;]+?=)/g).map((s) => s.trim()).filter(Boolean);
}

async function readFetchBody(res: Response, maxBytes: number): Promise<{ body: string; truncated: boolean }> {
  if (!res.body || maxBytes <= 0) {
    await res.body?.cancel().catch(() => undefined);
    return { body: '', truncated: false };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    if (total + value.byteLength > maxBytes) {
      const remaining = Math.max(0, maxBytes - total);
      if (remaining > 0) chunks.push(value.slice(0, remaining));
      total += remaining;
      truncated = true;
      await reader.cancel().catch(() => undefined);
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  return { body: Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8'), truncated };
}

function createPinnedLookup(pinnedIp: string): LookupFunction {
  const family = isIP(pinnedIp) === 6 ? 6 : 4;
  return ((
    _hostname: string,
    options: { all?: boolean } | ((err: NodeJS.ErrnoException | null, address?: string | Array<{ address: string; family: number }>, family?: number) => void),
    callback?: (err: NodeJS.ErrnoException | null, address?: string | Array<{ address: string; family: number }>, family?: number) => void,
  ) => {
    const cb = typeof options === 'function' ? options : callback!;
    const all = typeof options === 'object' && options !== null && options.all === true;
    if (all) {
      cb(null, [{ address: pinnedIp, family }]);
    } else {
      cb(null, pinnedIp, family);
    }
  }) as LookupFunction;
}

function collectNodeHeaders(raw: http.IncomingHttpHeaders): { headers: Record<string, string>; setCookies: string[] } {
  const headers: Record<string, string> = {};
  let setCookies: string[] = [];
  for (const [key, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    const lower = key.toLowerCase();
    if (lower === 'set-cookie') {
      setCookies = Array.isArray(value) ? value : [value];
      headers[lower] = setCookies.join(', ');
    } else if (Array.isArray(value)) {
      headers[lower] = value.join(', ');
    } else {
      headers[lower] = value;
    }
  }
  return { headers, setCookies };
}

/**
 * Perform an HTTP/HTTPS request pinned to a previously validated IP address so
 * the socket never performs a second OS DNS lookup (prevents TOCTOU rebinding).
 */
export async function pinnedFetch(url: URL, opts: PinnedFetchOptions): Promise<PinnedFetchResponse> {
  const method = opts.method ?? 'GET';
  const maxBytes = opts.maxBytes ?? 512 * 1024;
  const timeoutMs = opts.timeoutMs ?? 12_000;

  if (opts.signal?.aborted) {
    throw opts.signal.reason instanceof Error ? opts.signal.reason : new Error('Request was cancelled.');
  }

  // Respect globalThis.fetch when stubbed in unit tests.
  if (globalThis.fetch !== NATIVE_FETCH) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('Request timed out.')), timeoutMs);
    timer.unref?.();
    const onAbort = () => controller.abort(opts.signal?.reason);
    opts.signal?.addEventListener('abort', onAbort, { once: true });
    try {
      const res = await globalThis.fetch(url, {
        method,
        redirect: 'manual',
        signal: controller.signal,
        headers: opts.headers,
      });
      const isRedirect = res.status >= 300 && res.status < 400;
      const { body, truncated } =
        method === 'HEAD' || isRedirect ? (await res.body?.cancel().catch(() => undefined), { body: '', truncated: false }) : await readFetchBody(res, maxBytes);
      return {
        status: res.status,
        headers: collectFetchHeaders(res.headers),
        setCookies: collectFetchSetCookies(res.headers),
        body,
        truncated,
      };
    } finally {
      opts.signal?.removeEventListener('abort', onAbort);
      clearTimeout(timer);
    }
  }

  const isHttps = url.protocol === 'https:';
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
  const hostname = url.hostname.startsWith('[') && url.hostname.endsWith(']') ? url.hostname.slice(1, -1) : url.hostname;
  const servername = isIP(hostname) ? undefined : hostname;

  return new Promise<PinnedFetchResponse>((resolvePromise, rejectPromise) => {
    let settled = false;
    let timer: NodeJS.Timeout | null = null;
    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      opts.signal?.removeEventListener('abort', onAbort);
    };
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectPromise(err);
    };
    const succeed = (value: PinnedFetchResponse) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(value);
    };

    const requestOptions: https.RequestOptions = {
      protocol: url.protocol,
      hostname,
      port,
      path: `${url.pathname || '/'}${url.search}`,
      method,
      headers: {
        ...opts.headers,
        host: url.host,
      },
      lookup: createPinnedLookup(opts.pinnedIp),
      ...(isHttps ? { servername } : {}),
    };

    const req = (isHttps ? https.request : http.request)(requestOptions, (res) => {
      const status = res.statusCode ?? 0;
      const { headers, setCookies } = collectNodeHeaders(res.headers);
      const isRedirect = status >= 300 && status < 400;

      if (method === 'HEAD' || isRedirect || maxBytes <= 0) {
        res.destroy();
        succeed({ status, headers, setCookies, body: '', truncated: false });
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      let truncated = false;

      res.on('data', (chunk: Buffer) => {
        if (settled || truncated) return;
        if (total + chunk.length > maxBytes) {
          const remaining = Math.max(0, maxBytes - total);
          if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
          total += remaining;
          truncated = true;
          res.destroy();
          succeed({ status, headers, setCookies, body: Buffer.concat(chunks).toString('utf8'), truncated: true });
          return;
        }
        chunks.push(chunk);
        total += chunk.length;
      });

      res.on('end', () => {
        succeed({ status, headers, setCookies, body: Buffer.concat(chunks).toString('utf8'), truncated });
      });

      res.on('close', () => {
        if (!settled) {
          succeed({ status, headers, setCookies, body: Buffer.concat(chunks).toString('utf8'), truncated });
        }
      });

      res.on('error', (err) => fail(err instanceof Error ? err : new Error(String(err))));
    });

    const onAbort = () => {
      const reason = opts.signal?.reason;
      const err = reason instanceof Error ? reason : new Error('Request was cancelled.');
      req.destroy(err);
      fail(err);
    };
    opts.signal?.addEventListener('abort', onAbort, { once: true });

    timer = setTimeout(() => {
      const err = new Error('Request timed out.');
      req.destroy(err);
      fail(err);
    }, timeoutMs);
    timer.unref?.();

    req.on('error', (err) => fail(err instanceof Error ? err : new Error(String(err))));
    req.end();
  });
}

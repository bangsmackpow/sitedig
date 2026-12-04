import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { safeFetchText } from '../src/worker/safe-fetch';
import { pinnedFetch } from '../src/worker/pinned-fetch';
import type { DnsResolver } from '../src/worker/dns';

const resolver: DnsResolver = {
  resolve: async (host) => (host === '169.254.169.254' ? ['169.254.169.254'] : ['93.184.216.34']),
};

describe('safeFetchText', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('caps response body size', async () => {
    vi.stubGlobal('fetch', async () => new Response('abcdefghij', { status: 200 }));
    const res = await safeFetchText(new URL('https://example.com/'), { resolver, maxBytes: 5 });
    expect(res.body).toBe('abcde');
    expect(res.truncated).toBe(true);
  });

  it('rejects redirects to blocked addresses', async () => {
    vi.stubGlobal(
      'fetch',
      async () => new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } }),
    );
    await expect(safeFetchText(new URL('https://example.com/'), { resolver })).rejects.toThrow(/blocked/i);
  });

  it('rejects cross-host redirects when sameHostOnly is set', async () => {
    vi.stubGlobal('fetch', async () => new Response(null, { status: 302, headers: { location: 'https://other.example.net/' } }));
    await expect(safeFetchText(new URL('https://example.com/'), { resolver, sameHostOnly: true })).rejects.toThrow(/cross-host/i);
  });

  it('connects to the pinned IP without an OS DNS lookup', async () => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': ['a=1; HttpOnly', 'b=2; Secure'] });
      res.end(`host=${req.headers.host}`);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      // Use a non-existent hostname; only works if pinnedIp (127.0.0.1) is used directly.
      const res = await pinnedFetch(new URL(`http://nonexistent.invalid:${port}/test`), {
        pinnedIp: '127.0.0.1',
        maxBytes: 1024,
      });
      expect(res.status).toBe(200);
      expect(res.body).toBe(`host=nonexistent.invalid:${port}`);
      expect(res.setCookies).toHaveLength(2);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

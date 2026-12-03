/**
 * m24-quality, QA-1: the client address comes from a header the platform sets, never from one a client can pick.
 */
import { describe, expect, it } from 'vitest';
import { clientKey } from '@/lib/limits';

const h = (o: Record<string, string>): Headers => new Headers(o);

describe('QA-1 client key by platform', () => {
  it('QA-1.5 a spoofed fly-client-ip on Vercel does not change the key', () => {
    const env = { VERCEL: '1' };
    expect(clientKey(h({ 'fly-client-ip': '198.51.100.9' }), env)).toBe('shared');
    expect(clientKey(h({ 'fly-client-ip': '198.51.100.9', 'x-vercel-forwarded-for': '203.0.113.7' }), env)).toBe('203.0.113.7');
  });

  it('QA-1.1 Vercel uses x-vercel-forwarded-for, then x-real-ip', () => {
    const env = { VERCEL: '1' };
    expect(clientKey(h({ 'x-vercel-forwarded-for': '203.0.113.7' }), env)).toBe('203.0.113.7');
    expect(clientKey(h({ 'x-real-ip': '203.0.113.8' }), env)).toBe('203.0.113.8');
    expect(clientKey(h({ 'x-vercel-forwarded-for': '203.0.113.7', 'x-real-ip': '203.0.113.8' }), env)).toBe('203.0.113.7');
  });

  it('QA-1.2 Fly uses fly-client-ip and ignores the Vercel headers', () => {
    const env = { FLY_APP_NAME: 'exorcist' };
    expect(clientKey(h({ 'fly-client-ip': '203.0.113.7' }), env)).toBe('203.0.113.7');
    expect(clientKey(h({ 'x-vercel-forwarded-for': '203.0.113.7' }), env)).toBe('shared');
  });

  it('QA-1.3 EXORCIST_CLIENT_IP_HEADER overrides the platform', () => {
    const env = { VERCEL: '1', EXORCIST_CLIENT_IP_HEADER: 'X-Custom-IP' };
    expect(clientKey(h({ 'x-custom-ip': '203.0.113.9', 'x-vercel-forwarded-for': '203.0.113.7' }), env)).toBe('203.0.113.9');
    expect(clientKey(h({ 'x-custom-ip': '203.0.113.9' }), { EXORCIST_CLIENT_IP_HEADER: 'x-custom-ip' })).toBe('203.0.113.9');
  });

  it('QA-1.4 an unknown platform with no override shares one bucket', () => {
    for (const name of ['fly-client-ip', 'x-vercel-forwarded-for', 'x-real-ip', 'x-forwarded-for']) {
      expect(clientKey(h({ [name]: '203.0.113.7' }), {}), name).toBe('shared');
    }
  });

  it('QA-1.6 a value that is not an address gives shared', () => {
    expect(clientKey(h({ 'x-vercel-forwarded-for': '<script>' }), { VERCEL: '1' })).toBe('shared');
  });
});

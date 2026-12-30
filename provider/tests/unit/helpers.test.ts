import { describe, expect, test } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { html } from '../../src/html.js';
import { ipKey } from '../../src/rate-limit.js';

describe('html', () => {
  test('escapes inserted text but not nested html', () => {
    const name = `<script>alert("x")</script>'&`;

    expect(html`<b title="${name}">${html`<i>ok</i>`}</b>`.value).toBe(
      '<b title="&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&#39;&amp;"><i>ok</i></b>',
    );
  });
});

describe('ipKey', () => {
  test.each([
    ['203.0.113.9', '203.0.113.9'],
    ['::ffff:203.0.113.9', '203.0.113.9'],
    ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2'],
    ['2001:0db8:1:2::9', '2001:db8:1:2'],
    ['2001:db8::1', '2001:db8:0:0'],
    ['::1', '0:0:0:0'],
    [undefined, 'unknown'],
  ])('%s counts as %s', (ip, key) => {
    expect(ipKey(ip)).toBe(key);
  });
});

describe('ISSUER', () => {
  const load = (ISSUER: string) => loadConfig({ DATABASE_URL: 'postgres://u:p@h/d', ISSUER }).issuer;

  test('accepts https, and http on localhost only', () => {
    expect(load('https://auth.example.com')).toBe('https://auth.example.com');
    expect(load('http://localhost:3000')).toBe('http://localhost:3000');
    expect(() => load('http://auth.example.com')).toThrow(/ISSUER/);
  });

  test('rejects a trailing slash or path, which would break exact comparison', () => {
    expect(() => load('https://auth.example.com/')).toThrow(/ISSUER/);
    expect(() => load('https://auth.example.com/x')).toThrow(/ISSUER/);
  });
});

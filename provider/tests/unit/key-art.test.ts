import { expect, test } from 'vitest';
import { keyPath } from '../../public/key-art.js';
import { sha256 } from '../../src/crypto.js';
import { homePage } from '../../src/pages.js';

test('draws a complete key for every kind of fingerprint the server sends', () => {
  for (const fingerprint of ['AZaz09-_', sha256('token').slice(0, 8)]) {
    expect(keyPath(fingerprint)).not.toMatch(/NaN|undefined/);
  }
});

test('different fingerprints give different keys', () => {
  expect(keyPath('e1FqhT3J')).not.toBe(keyPath('N7pBmi0V'));
});

test('the keys on the home page match the ones the demo draws', () => {
  const home = homePage({ signedIn: false });

  expect(home).toContain(keyPath('e1FqhT3J'));
  expect(home).toContain(keyPath('N7pBmi0V'));
});

import { describe, expect, test } from 'vitest';
import { failedPage, signedInPage, signedOutPage, type DemoApp } from '../../src/demo-app/pages.js';

const appA: DemoApp = {
  name: 'Demo app A',
  clientId: 'demo-a',
  issuer: 'https://auth.example.com',
  otherAppUrl: 'https://demo-b.example.com',
};
const user = {
  name: 'Asha',
  email: 'asha@example.com',
  subject: 'user-1',
  authTime: Date.UTC(2027, 0, 2, 3, 4, 5) / 1000,
};

describe('signed-in page', () => {
  test('escapes a hostile name and email', () => {
    const attack = '"><script>alert(1)</script>';

    const page = signedInPage(appA, { ...user, name: attack, email: attack });

    expect(page).not.toContain('<script');
    expect(page).toContain('<dd>&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;</dd>');
  });

  test('links to the other app and shows when the person signed in', () => {
    const page = signedInPage(appA, user);

    expect(page).toContain('href="https://demo-b.example.com"');
    expect(page).toContain('<time datetime="2027-01-02T03:04:05.000Z">2027-01-02 03:04:05 UTC</time>');
  });

  test('leaves out a missing sign-in time', () => {
    const page = signedInPage(appA, { ...user, authTime: undefined });

    expect(page).not.toContain('<time');
    expect(page).not.toContain('undefined');
  });
});

test('the first sign-in link on the signed-out page starts the sign-in', () => {
  const links = [...signedOutPage(appA).matchAll(/<a [^>]*href="([^"]*)"[^>]*>(.*?)<\/a>/g)];

  expect(links.find(([, , text]) => /sign in|log in/i.test(text ?? ''))?.[1]).toBe('/login');
});

test('the two apps have different themes and marks', () => {
  const look = (page: string) => [/<body class="([^"]+)"/, /<svg.*<\/svg>/].map((part) => part.exec(page)?.[0]);
  const [themeA, markA] = look(failedPage(appA));
  const [themeB, markB] = look(failedPage({ ...appA, clientId: 'demo-b' }));

  expect(themeA).toContain('demo-app-a');
  expect(themeB).toContain('demo-app-b');
  expect(markA).toBeDefined();
  expect(markB).not.toBe(markA);
});

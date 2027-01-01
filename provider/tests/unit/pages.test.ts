import { describe, expect, test } from 'vitest';
import { codePage, homePage, loginPage } from '../../src/pages.js';

describe('homePage', () => {
  test('links the demo apps in order, only when they are configured', () => {
    const demoAppUrls = ['https://a.example', 'https://b.example'];
    const linked = homePage({ signedIn: false, demoAppUrls });
    expect(linked).toContain('href="https://a.example">Open demo app A</a>');
    expect(linked).toContain('href="https://b.example">Open demo app B</a>');

    expect(homePage({ signedIn: false })).not.toContain('Open demo app');
    expect(homePage({ signedIn: false, demoAppUrls: [] })).not.toContain('Open demo app');
  });

  test('has exactly one h1', () => {
    expect(homePage({ signedIn: true }).match(/<h1[\s>]/g)).toHaveLength(1);
  });
});

describe('loginPage', () => {
  test('escapes the client name and the email address', () => {
    const page = loginPage({ clientName: '<img src=x>', email: '"><script>alert(1)</script>' });
    expect(page).toContain('<strong>&lt;img src=x&gt;</strong>');
    expect(page).toContain('value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(page).not.toContain('<img src=x>');
    expect(page).not.toContain('<script>alert');
  });
});

test('a wrong code is tied to its field and announced in the title', () => {
  const wrong = codePage({ error: "That code isn't right.", invalid: true });

  expect(wrong).toContain('<title>Error: Check your email');
  expect(wrong).toContain('aria-describedby="error code-help" aria-invalid="true"');
  expect(codePage()).not.toContain('aria-invalid');
});

/** The demo app's pages. They only take data, so tests can build them without starting the server. */
import { html, type Html } from '../html.js';

export interface DemoApp {
  readonly name: string;
  readonly clientId: string;
  readonly issuer: string;
  readonly otherAppUrl: string;
}

/** What the pages may show about a signed-in person. Tokens stay in server.ts. */
export interface SignedInUser {
  readonly name: string;
  readonly email: string;
  readonly subject: string;
  /** When they signed in to the provider, in seconds since 1970. */
  readonly authTime?: number | undefined;
}

interface Theme {
  readonly className: string;
  readonly mark: Html;
}

const markSvg = (shapes: Html) =>
  html`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32" aria-hidden="true">${shapes}</svg>`;

const THEME_A: Theme = {
  className: 'demo-app-a',
  mark: markSvg(
    html`<rect width="32" height="32" fill="#1f4e9e"/><path d="M8 24 16 8l8 16M11.5 18h9" fill="none" stroke="#fff" stroke-width="3"/>`,
  ),
};
const THEME_B: Theme = {
  className: 'demo-app-b',
  mark: markSvg(
    html`<circle cx="16" cy="16" r="16" fill="#85366f"/><path d="M12 8v16h5a4.5 4.5 0 0 0 0-9h-5 4a3.5 3.5 0 0 0 0-7z" fill="none" stroke="#fff" stroke-width="3" stroke-linejoin="round"/>`,
  ),
};

const themeFor = (clientId: string): Theme => (clientId === 'demo-b' ? THEME_B : THEME_A);

/** The two apps look unrelated on purpose, so that sharing one sign-in stands out. */
function page(app: DemoApp, title: string, body: Html): string {
  const { className, mark } = themeFor(app.clientId);
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · ${app.name}</title>
<link rel="icon" href="data:image/svg+xml,${encodeURIComponent(mark.value)}">
<link rel="stylesheet" href="/style.css">
<link rel="stylesheet" href="/demo-app.css">
</head>
<body class="${className}">
<a class="skip" href="#main">Skip to content</a>
<header class="demo-app-header">
<a class="demo-app-brand" href="/">${mark}<span>${app.name}</span></a>
<p class="demo-app-label">A demo, not a real product</p>
</header>
<main id="main" class="demo-app-main">
<h1>${title}</h1>
${body}
</main>
<footer class="demo-app-footer">${app.name} exists to show single sign-on with <a href="${app.issuer}">Rekeyed</a>.</footer>
</body>
</html>`.value;
}

export function signedOutPage(app: DemoApp): string {
  return page(
    app,
    'One sign-in, two apps',
    html`<p class="demo-app-lead">${app.name} is one of two small apps that use Rekeyed for sign-in. Sign in to one, and the other won't ask you for a code.</p>
<p><a class="button" href="/login">Sign in with Rekeyed</a></p>
<h2>What will happen</h2>
<ol class="demo-app-steps">
<li>This app sends you to <a href="${app.issuer}">Rekeyed</a>.</li>
<li>You sign in there. If you already have, it sends you straight back.</li>
<li>This app gets a signed ID token that says who you are. It never sees how you signed in.</li>
</ol>`,
  );
}

function signInTime(authTime: number): Html {
  const iso = new Date(authTime * 1000).toISOString();
  return html`<dt>Signed in to Rekeyed</dt>
<dd><time datetime="${iso}">${iso.slice(0, 19).replace('T', ' ')} UTC</time>
<span class="demo-app-note">The other app shows the same time, because it is the same sign-in.</span></dd>`;
}

export function signedInPage(app: DemoApp, user: SignedInUser): string {
  return page(
    app,
    `Hello, ${user.name}`,
    html`<p class="demo-app-lead">You're signed in to ${app.name}.</p>
<section class="demo-app-next" aria-labelledby="next">
<h2 id="next">Next, try the other app</h2>
<p>Open it and sign in there. It won't ask for a code, because Rekeyed already knows you.</p>
<p><a class="button" href="${app.otherAppUrl}">Open the other app</a></p>
<p class="demo-app-note">${new URL(app.otherAppUrl).host}</p>
</section>
<h2>What this app received</h2>
<p>Your name and email come from Rekeyed's userinfo endpoint. The rest comes from the signed ID token.</p>
<dl class="demo-app-facts">
<dt>Name</dt><dd>${user.name}</dd>
<dt>Email</dt><dd>${user.email}</dd>
<dt>User ID <span class="demo-app-note">sub</span></dt><dd class="mono">${user.subject}</dd>
<dt>Issuer <span class="demo-app-note">iss</span></dt><dd class="mono">${app.issuer}</dd>
<dt>Audience <span class="demo-app-note">aud</span></dt><dd class="mono">${app.clientId}</dd>
${user.authTime === undefined ? undefined : signInTime(user.authTime)}
</dl>
<h2>What it checked first</h2>
<ul class="demo-app-checks">
<li><strong>Signature:</strong> Rekeyed signed the ID token, and nobody changed it.</li>
<li><strong>Issuer:</strong> the token names Rekeyed as its sender.</li>
<li><strong>Audience:</strong> it was made for this app, not another one.</li>
<li><strong>Nonce:</strong> it answers the sign-in this browser started.</li>
</ul>
<h2>Sign out</h2>
<p>This app forgets you, then sends you to Rekeyed, which asks you to confirm.</p>
<form method="post" action="/logout"><button class="secondary">Sign out</button></form>`,
  );
}

export function failedPage(app: DemoApp): string {
  return page(
    app,
    "Sign-in didn't finish",
    html`<p class="error" role="alert">You're not signed in to ${app.name}. The sign-in may have expired, been cancelled, or started in another browser.</p>
<p><a class="button" href="/login">Try again</a></p>`,
  );
}

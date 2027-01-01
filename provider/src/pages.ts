import { assetUrl } from './assets.js';
import { html, type Html } from './html.js';
import { GRACE_SECONDS } from './tokens.js';

export const SERVICE_NAME = 'Rekeyed';

const SOURCE_URL = 'https://github.com/namanagg17/authentication-prototype-1/tree/main/provider';

/** card: one small form. wide: a page of sections. full: the page lays itself out, with its own h1. */
type Layout = 'card' | 'wide' | 'full';

interface PageOptions {
  readonly layout?: Layout;
  /** Files in public/, loaded after style.css. */
  readonly style?: string;
  readonly script?: string;
  readonly passkeys?: boolean;
  /** Says so in the title, which screen readers read first. */
  readonly hasError?: boolean;
}

export function page(title: string, body: Html, options: PageOptions = {}): string {
  const layout = options.layout ?? 'card';
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${options.hasError ? 'Error: ' : ''}${title} · ${SERVICE_NAME}</title>
<link rel="icon" href="${assetUrl('icon.svg')}">
<link rel="stylesheet" href="${assetUrl('style.css')}">
${options.style ? html`<link rel="stylesheet" href="${assetUrl(options.style)}">` : undefined}
${options.passkeys ? html`<script defer src="/static/vendor/index.umd.min.js"></script>
<script type="module" src="${assetUrl('passkeys.js')}"></script>` : undefined}
${options.script ? html`<script type="module" src="${assetUrl(options.script)}"></script>` : undefined}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="site"><a class="brand" href="/"><img src="${assetUrl('icon.svg')}" alt="" width="28" height="28">${SERVICE_NAME}</a>
<nav aria-label="Main"><a href="/demo">Stolen-token demo</a><a href="/account">Account</a></nav></header>
<main id="main" class="${layout}">
${layout === 'full' ? undefined : html`<h1>${title}</h1>`}
${body}
</main>
<footer class="site"><a href="/privacy">Privacy</a><a href="${SOURCE_URL}">Source code</a></footer>
</body>
</html>`.value;
}

export const errorNote = (message: string | undefined) =>
  message ? html`<p class="error" id="error" role="alert">${message}</p>` : undefined;

/** Ties a field to its help text and to the error above it. */
export function fieldNotes(options: { error?: string | undefined; invalid?: boolean | undefined; help?: string }): Html {
  const ids = [options.error ? 'error' : undefined, options.help].filter(Boolean).join(' ');
  return html`${ids ? html` aria-describedby="${ids}"` : undefined}${options.invalid ? html` aria-invalid="true"` : undefined}`;
}

const requestField = (requestId: string | undefined) =>
  requestId ? html`<input type="hidden" name="request" value="${requestId}">` : undefined;

export function messagePage(title: string, message: string): string {
  return page(title, html`<p>${message}</p>
<p><a href="/">Go to the home page</a></p>`);
}

// Two fixed tokens, drawn the way public/key-art.js draws real ones.
const TOKEN_1 =
  'M48.8 16H186L195 25L186 42L177 40L169 40L162 29L154 29L147 37L139 37L132 34L124 34L117 32L109 32L102 41L94 41L87 29L79 29L72 35L64 35L56 42H47.5A24 24 0 1 1 48.8 16ZM11 28a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0z';
const TOKEN_2 =
  'M48.8 16H186L195 25L186 42L177 37L169 37L162 30L154 30L147 34L139 34L132 33L124 33L117 42L109 42L102 32L94 32L87 28L79 28L72 39L64 39L56 42H47.5A24 24 0 1 1 48.8 16ZM11 28a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0z';

const FAMILY = [
  { name: 'Token 1', path: TOKEN_1, state: 'used', text: 'Used by the app' },
  { name: 'Token 1 again', path: TOKEN_1, state: 'stolen', text: 'Used again by a thief' },
  { name: 'Token 2', path: TOKEN_2, state: 'cancelled', text: 'Cancelled with the whole family' },
] as const;

const familyFigure = () => html`<figure class="home-family">
<ol role="list">
${FAMILY.map(
  ({ name, path, state, text }) => html`<li class="home-${state}">
<svg viewBox="0 0 200 56" aria-hidden="true"><path fill-rule="evenodd" d="${path}"/></svg>
<p><strong>${name}</strong> <span>${text}</span></p>
</li>
`,
)}</ol>
<figcaption>Each refresh token is drawn as a key, cut from its fingerprint. Every refresh cuts a new one.</figcaption>
</figure>`;

const singleSignOn = (demoAppUrls: readonly string[]) => html`<section class="home-section">
<h2>Single sign-on</h2>
<div>
<p>Sign in to the first app, then open the second. It doesn't ask for a code.</p>
<p class="home-actions">${demoAppUrls.map(
  (url, index) => html`<a class="button secondary" href="${url}">Open demo app ${String.fromCharCode(65 + index)}</a>`,
)}</p>
</div>
</section>`;

export function homePage(options: { signedIn: boolean; demoAppUrls?: readonly string[] | undefined }): string {
  return page(
    'Sign in once',
    html`<div class="home-hero">
<div>
<h1>Sign in once. Reusing a stolen token ends the session.</h1>
<p class="home-lead">${SERVICE_NAME} is the service behind a "Sign in with ..." button. You sign in with an emailed code or a passkey, never a password, and your apps get refresh tokens that work only once.</p>
<p class="home-actions"><a class="button" href="/demo">Try the stolen-token demo</a><a class="button secondary" href="/account">${options.signedIn ? 'Your account' : 'Sign in'}</a></p>
</div>
${familyFigure()}
</div>
${options.demoAppUrls?.length ? singleSignOn(options.demoAppUrls) : undefined}
<section class="home-section">
<h2>How it works</h2>
<dl class="home-facts">
<dt>Sign-in</dt>
<dd>Emailed 6-digit codes and passkeys. No passwords.</dd>
<dt>Refresh tokens</dt>
<dd>Each one works once. Using it again cancels all the tokens that app got from the sign-in. The first ${GRACE_SECONDS} seconds are a grace window, because two requests from the same app can cross.</dd>
<dt>Conformance</dt>
<dd>Passes the OpenID Foundation's Basic OP and Config OP conformance tests: 36 tests, none failed, on 1 January 2027.</dd>
<dt>For developers</dt>
<dd>The discovery document is at <a class="mono" href="/.well-known/openid-configuration">/.well-known/openid-configuration</a>.</dd>
</dl>
</section>`,
    { layout: 'full', style: 'home.css' },
  );
}

export function loginPage(options: {
  requestId?: string | undefined;
  clientName?: string | undefined;
  email?: string | undefined;
  error?: string | undefined;
  /** The error is about the email address itself. */
  invalid?: boolean;
}): string {
  return page(
    'Sign in',
    html`<p>${options.clientName ? html`Continue to <strong>${options.clientName}</strong>. We email you a code, no password needed.` : 'We email you a code. No password needed.'}</p>
${errorNote(options.error)}
<form method="post" action="/login/email">
${requestField(options.requestId)}
<label for="email">Email address</label>
<input id="email" name="email" type="email" autocomplete="username webauthn" required maxlength="254" value="${options.email ?? ''}"${fieldNotes(options)}${options.invalid ? html` autofocus` : undefined}>
<button>Email me a code</button>
</form>
<p class="hint">New here? The code also creates your account.</p>
<div id="passkey-login" data-request="${options.requestId ?? ''}" hidden>
<p class="divider">or</p>
<button type="button" class="secondary">Use a passkey</button>
<p class="error" role="alert" hidden></p>
</div>`,
    { passkeys: true, hasError: Boolean(options.error) },
  );
}

export function codePage(options: { error?: string; invalid?: boolean } = {}): string {
  return page(
    'Check your email',
    html`<p id="code-help">Enter the 6-digit code we emailed you. It works for 10 minutes, in this browser only.</p>
${errorNote(options.error)}
<form method="post" action="/login/code">
<label for="code">Code</label>
<input id="code" name="code" class="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus${fieldNotes({ ...options, help: 'code-help' })}>
<button>Sign in</button>
</form>
<p class="hint"><a href="/login">Use a different email or send a new code</a></p>`,
    { hasError: Boolean(options.error) },
  );
}

export function logoutPage(fields: Record<string, string | undefined>): string {
  const hidden = Object.entries(fields)
    .filter((entry): entry is [string, string] => entry[1] !== undefined)
    .map(([name, value]) => html`<input type="hidden" name="${name}" value="${value}">`);
  return page(
    'Sign out?',
    html`<p>You'll be signed out here, and apps lose the access they got from this sign-in.</p>
<form method="post" action="/logout/confirm">${hidden}<button>Sign out</button></form>
<p class="hint"><a href="/account">Stay signed in</a></p>`,
  );
}

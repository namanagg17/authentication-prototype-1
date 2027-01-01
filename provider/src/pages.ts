import { html, type Html } from './html.js';

export const SERVICE_NAME = 'Rekeyed';

interface PageOptions {
  readonly script?: string;
  readonly passkeys?: boolean;
  readonly wide?: boolean;
}

export function page(title: string, body: Html, options: PageOptions = {}): string {
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · ${SERVICE_NAME}</title>
<link rel="icon" href="/static/icon.svg">
<link rel="stylesheet" href="/static/style.css">
${options.passkeys ? html`<script defer src="/static/vendor/index.umd.min.js"></script>
<script type="module" src="/static/passkeys.js"></script>` : undefined}
${options.script ? html`<script type="module" src="${options.script}"></script>` : undefined}
</head>
<body>
<header><a href="/">${SERVICE_NAME}</a></header>
<main${options.wide ? html` class="wide"` : undefined}>
<h1>${title}</h1>
${body}
</main>
<footer><a href="/privacy">Privacy</a></footer>
</body>
</html>`.value;
}

const errorNote = (message: string | undefined) =>
  message ? html`<p class="error" role="alert">${message}</p>` : undefined;

const requestField = (requestId: string | undefined) =>
  requestId ? html`<input type="hidden" name="request" value="${requestId}">` : undefined;

export function messagePage(title: string, message: string): string {
  return page(title, html`<p>${message}</p>`);
}

export function homePage(signedIn: boolean): string {
  return page(
    'Sign in once, use every app',
    html`<p>This is an OpenID Connect provider: the service behind a "Sign in with" button.</p>
<p class="actions"><a class="button" href="/account">${signedIn ? 'Your account' : 'Sign in'}</a> <a class="button secondary" href="/demo">Replay a stolen token</a></p>`,
  );
}

export function loginPage(options: {
  requestId?: string | undefined;
  clientName?: string | undefined;
  email?: string | undefined;
  error?: string | undefined;
}): string {
  return page(
    'Sign in',
    html`<p>${options.clientName ? html`to continue to <strong>${options.clientName}</strong>` : 'We email you a code. No password needed.'}</p>
${errorNote(options.error)}
<form method="post" action="/login/email">
${requestField(options.requestId)}
<label for="email">Email address</label>
<input id="email" name="email" type="email" autocomplete="username webauthn" required maxlength="254" value="${options.email ?? ''}">
<button>Email me a code</button>
</form>
<div id="passkey-login" data-request="${options.requestId ?? ''}" hidden>
<p class="divider">or</p>
<button type="button" class="secondary">Use a passkey</button>
<p class="error" role="alert" hidden></p>
</div>
<p class="hint">New here? The code also creates your account.</p>`,
    { passkeys: true },
  );
}

export function codePage(options: { error?: string | undefined } = {}): string {
  return page(
    'Check your email',
    html`<p>Enter the 6-digit code we sent you. It works for 10 minutes, in this browser only.</p>
${errorNote(options.error)}
<form method="post" action="/login/code">
<label for="code">Code</label>
<input id="code" name="code" class="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus>
<button>Sign in</button>
</form>
<p class="hint"><a href="/login">Use a different email or send a new code</a></p>`,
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

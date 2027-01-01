import { html, type Html } from './html.js';
import { page } from './pages.js';
import type { Session } from './sessions.js';

export interface AccountData {
  readonly session: Session;
  readonly sessions: readonly { id: string; userAgent: string; authTime: Date }[];
  readonly passkeys: readonly { id: string; createdAt: Date; lastUsedAt: Date | null }[];
}

const formatDate = (date: Date) =>
  html`<time datetime="${date.toISOString()}">${date.toISOString().slice(0, 16).replace('T', ' ')} UTC</time>`;

/** A rough label to tell sessions apart, such as "Chrome on macOS". */
export function describeBrowser(userAgent: string): string {
  const find = (names: [pattern: RegExp, name: string][]) =>
    names.find(([pattern]) => pattern.test(userAgent))?.[1];
  const browser = find([
    [/Edg\//, 'Edge'],
    [/Firefox\/|FxiOS/, 'Firefox'],
    [/Chrome\/|CriOS/, 'Chrome'],
    [/Safari\//, 'Safari'],
  ]);
  const system = find([
    [/iPhone|iPad/, 'iOS'],
    [/Android/, 'Android'],
    [/Mac OS X/, 'macOS'],
    [/Windows/, 'Windows'],
    [/Linux/, 'Linux'],
  ]);
  return browser && system ? `${browser} on ${system}` : 'Unknown browser';
}

const rowForm = (action: string, id: string, label: string): Html =>
  html`<form method="post" action="${action}"><input type="hidden" name="id" value="${id}"><button class="secondary">${label}</button></form>`;

export function accountPage({ session, sessions, passkeys }: AccountData): string {
  return page(
    'Your account',
    html`<p>Signed in as <strong>${session.email}</strong></p>

<form method="post" action="/account/name">
<label for="name">Name shown to apps</label>
<input id="name" name="name" required maxlength="80" autocomplete="name" value="${session.displayName}">
<button class="secondary">Save name</button>
</form>

<h2>Passkeys</h2>
<p class="hint">Sign in with your fingerprint, face or screen lock instead of an emailed code.</p>
<ul class="rows">${passkeys.map(
      (passkey) => html`<li><span>Added ${formatDate(passkey.createdAt)}<small>${passkey.lastUsedAt ? html`Last used ${formatDate(passkey.lastUsedAt)}` : 'Not used yet'}</small></span>${rowForm('/account/passkeys/remove', passkey.id, 'Remove')}</li>`,
    )}</ul>
<div id="passkey-add" hidden>
<button type="button" class="secondary">Add a passkey</button>
<p class="error" role="alert" hidden></p>
</div>

<h2>Where you're signed in</h2>
<ul class="rows">${sessions.map(
      (item) => html`<li><span>${describeBrowser(item.userAgent)}<small>Signed in ${formatDate(item.authTime)}</small></span>${item.id === session.id ? html`<small>This browser</small>` : rowForm('/account/sessions/end', item.id, 'Sign out')}</li>`,
    )}</ul>

<div class="inline">
<form method="get" action="/logout"><button class="secondary">Sign out</button></form>
<form method="post" action="/account/sessions/end-all"><button class="secondary">Sign out everywhere</button></form>
</div>

<h2>Delete account</h2>
<p><a href="/account/delete">Delete my account and all its data</a></p>`,
    { wide: true, passkeys: true },
  );
}

export function deleteAccountPage(email: string): string {
  return page(
    'Delete your account?',
    html`<p>This removes <strong>${email}</strong>, your passkeys and every app's access. It can't be undone.</p>
<form method="post" action="/account/delete"><button class="danger">Delete my account</button></form>
<p class="hint"><a href="/account">Keep my account</a></p>`,
  );
}

export function privacyPage(contact: string | undefined): string {
  return page(
    'Privacy',
    html`<h2>What is stored</h2>
<ul>
<li>Your email address and the name you choose.</li>
<li>Your active sign-ins, with the browser's description of itself.</li>
<li>The public half of your passkeys. Your fingerprint or face never leaves your device.</li>
<li>Security logs with IP addresses, such as sign-ins and blocked attempts. They are deleted after 90 days.</li>
</ul>
<p>Sign-in codes go through an outside email provider, which sees your address and the message.</p>
<h2>What is not done with it</h2>
<p>No ads, no tracking and no selling. Apps you sign in to receive your user ID, and your name and email if they ask for them.</p>
<h2>Deleting it</h2>
<p>Delete your account from <a href="/account">your account page</a>. It takes effect immediately. Security logs stay for up to 90 days without a link to your account, and backups for up to 14 days.</p>
${contact ? html`<h2>Contact</h2><p>Questions or security reports: <a href="mailto:${contact}">${contact}</a></p>` : undefined}`,
    { wide: true },
  );
}

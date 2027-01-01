import { html, type Html } from './html.js';
import { errorNote, fieldNotes, page } from './pages.js';
import type { Session } from './sessions.js';

export interface AccountData {
  readonly session: Session;
  readonly sessions: readonly { id: string; userAgent: string; authTime: Date }[];
  readonly passkeys: readonly { id: string; createdAt: Date; lastUsedAt: Date | null }[];
  readonly nameError?: string | undefined;
}

const utcText = (date: Date) => `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`;

const formatDate = (date: Date) => html`<time datetime="${date.toISOString()}">${utcText(date)}</time>`;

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

/** `description` tells screen readers which item the button acts on. It starts with the visible label. */
const rowForm = (action: string, id: string, label: string, description: string): Html =>
  html`<form method="post" action="${action}"><input type="hidden" name="id" value="${id}"><button class="secondary" aria-label="${description}">${label}</button></form>`;

const passkeyRow = (passkey: AccountData['passkeys'][number]): Html =>
  html`<li><div class="account-item"><strong>Added ${formatDate(passkey.createdAt)}</strong>
<span class="account-detail">${passkey.lastUsedAt ? html`Last used ${formatDate(passkey.lastUsedAt)}` : 'Not used yet'}</span></div>
${rowForm('/account/passkeys/remove', passkey.id, 'Remove', `Remove passkey added ${utcText(passkey.createdAt)}`)}</li>`;

function sessionRow(item: AccountData['sessions'][number], isCurrent: boolean): Html {
  const browser = describeBrowser(item.userAgent);
  return html`<li><div class="account-item"><strong>${browser}</strong>
<span class="account-detail">Signed in ${formatDate(item.authTime)}</span></div>
${isCurrent ? html`<span class="account-current">This browser</span>` : rowForm('/account/sessions/end', item.id, 'Sign out', `Sign out ${browser}, signed in ${utcText(item.authTime)}`)}</li>`;
}

export function accountPage({ session, sessions, passkeys, nameError }: AccountData): string {
  const current = sessions.filter((item) => item.id === session.id);
  const others = sessions.filter((item) => item.id !== session.id);
  return page(
    'Your account',
    html`<p class="account-identity">Signed in as <strong>${session.email}</strong></p>

<section class="account-section">
<div class="account-intro">
<h2>Your name</h2>
<p>Apps you sign in to can ask for it.</p>
</div>
<form class="account-panel" method="post" action="/account/name">
${errorNote(nameError)}
<label for="name">Name shown to apps</label>
<div class="account-name">
<input id="name" name="name" required maxlength="80" autocomplete="name" value="${session.displayName}"${fieldNotes({ error: nameError, invalid: Boolean(nameError) })}${nameError ? html` autofocus` : undefined}>
<button class="secondary">Save name</button>
</div>
</form>
</section>

<section class="account-section">
<div class="account-intro">
<h2>Passkeys</h2>
<p>Sign in with your fingerprint, face or screen lock instead of an emailed code.</p>
</div>
<div class="account-panel">
${passkeys.length > 0
  ? html`<ul class="account-list" role="list">${passkeys.map(passkeyRow)}</ul>`
  : html`<p class="account-empty"><strong>No passkeys yet</strong>
<span class="account-detail">For now, you need a new emailed code each time you sign in. A passkey skips that wait, and it only works on this site, so a fake sign-in page can't use it.</span></p>`}
<div id="passkey-add" class="account-actions" hidden>
<button type="button"${passkeys.length > 0 ? html` class="secondary"` : undefined}>Add a passkey</button>
<p class="error" role="alert" hidden></p>
</div>
</div>
</section>

<section class="account-section">
<div class="account-intro">
<h2>Where you're signed in</h2>
<p>Signing out also ends the access apps got from that sign-in.</p>
</div>
<div class="account-panel">
<ul class="account-list" role="list">${current.map((item) => sessionRow(item, true))}${others.map((item) => sessionRow(item, false))}</ul>
<div class="account-actions">
<form method="get" action="/logout"><button class="secondary" aria-label="Sign out of this browser">Sign out</button></form>
<form method="post" action="/account/sessions/end-all"><button class="secondary">Sign out everywhere</button></form>
<p class="account-detail">Sign out everywhere includes this browser.</p>
</div>
</div>
</section>

<section class="account-section account-delete">
<div class="account-intro">
<h2>Delete account</h2>
<p>Removes your account and every app's access to it. You confirm on the next page.</p>
</div>
<div><a class="button account-danger" href="/account/delete">Delete my account</a></div>
</section>`,
    { layout: 'wide', style: 'account.css', passkeys: true, hasError: Boolean(nameError) },
  );
}

export function deleteAccountPage(email: string): string {
  return page(
    'Delete your account?',
    html`<p class="account-consequence">This removes <strong>${email}</strong>, your passkeys and every app's access. It can't be undone.</p>
<p class="hint">You need to have signed in within the last 10 minutes.</p>
<form method="post" action="/account/delete"><button class="danger">Delete my account</button></form>
<a class="button secondary account-keep" href="/account">Keep my account</a>`,
    { layout: 'card', style: 'account.css' },
  );
}

export function privacyPage(contact: string | undefined): string {
  return page(
    'Privacy',
    html`<section class="privacy-section">
<h2>What is stored</h2>
<div>
<ul>
<li>Your email address and the name you choose.</li>
<li>Your active sign-ins, with the browser's description of itself.</li>
<li>The public half of your passkeys. Your fingerprint or face never leaves your device.</li>
<li>Security logs with IP addresses, such as sign-ins and blocked attempts. They are deleted after 90 days.</li>
</ul>
<p>Sign-in codes go through an outside email provider, which sees your address and the message.</p>
</div>
</section>
<section class="privacy-section">
<h2>What is not done with it</h2>
<p>No ads, no tracking and no selling. Apps you sign in to receive your user ID, and your name and email if they ask for them.</p>
</section>
<section class="privacy-section">
<h2>Deleting it</h2>
<p>Delete your account from <a href="/account">your account page</a>. It takes effect immediately. Security logs stay for up to 90 days without a link to your account, and backups for up to 14 days.</p>
</section>
${contact ? html`<section class="privacy-section">
<h2>Contact</h2>
<p>Questions or security reports: <a href="mailto:${contact}">${contact}</a></p>
</section>` : undefined}`,
    { layout: 'wide', style: 'account.css' },
  );
}

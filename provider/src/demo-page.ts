import { html } from './html.js';
import { page } from './pages.js';
import { GRACE_SECONDS } from './tokens.js';

const sides = html`<div class="demo-sides">
<section class="demo-side" aria-labelledby="app-title">
<h2 id="app-title">The app</h2>
<p class="hint">Swaps its key for a new one to stay signed in.</p>
<div class="demo-slot" id="app-key"><p>No key yet</p></div>
<p class="demo-held" id="app-held">Gets token 1 when the session starts.</p>
<button type="button" id="refresh" class="secondary" disabled>App: refresh</button>
</section>
<section class="demo-side" aria-labelledby="thief-title">
<h2 id="thief-title">The thief</h2>
<p class="hint">Copies token 1 and tries to use it later.</p>
<div class="demo-slot" id="thief-key"><p>No key yet</p></div>
<p class="demo-held" id="thief-held">Copies token 1 when the session starts.</p>
<button type="button" id="replay" class="danger" disabled>Thief: replay token 1</button>
</section>
</div>`;

// The bar is hidden from screen readers because the text next to it says the same.
const graceWindow = html`<section class="demo-grace" aria-labelledby="grace-title">
<h2 id="grace-title">Grace window</h2>
<progress id="grace-bar" max="${GRACE_SECONDS}" value="0" aria-hidden="true"></progress>
<p id="grace-text">Opens when the app uses token 1.</p>
</section>`;

const records = html`<div class="demo-records">
<section aria-labelledby="tokens-title">
<h2 id="tokens-title">Token family</h2>
<ol id="tokens" class="demo-tokens" role="list"><li class="demo-empty">No tokens yet</li></ol>
</section>
<section aria-labelledby="log-title">
<h2 id="log-title">What the server answered</h2>
<ol id="log" class="demo-log" role="list" aria-live="polite"><li class="demo-empty">No answers yet. The newest will be on top.</li></ol>
</section>
</div>`;

export function demoPage(): string {
  return page(
    'Replay a stolen token',
    html`<div class="demo-intro">
<h1>Replay a stolen token</h1>
<p>An app stays signed in with a refresh token: a key that works once and is then swapped for a newly cut one. If an old key shows up again, someone copied it, and the server shuts the session down.</p>
<p class="hint">Play both sides here. The account is a throwaway, deleted within about an hour.</p>
<noscript><p class="error">This demo needs JavaScript.</p></noscript>
</div>
<div id="demo" data-grace="${GRACE_SECONDS}">
<div class="demo-next">
<button type="button" id="start">Start a session</button>
<p id="hint" aria-live="polite">Start a session. The app gets token 1, and the thief copies it.</p>
</div>
${sides}
${graceWindow}
${records}
</div>
<section class="demo-why" aria-labelledby="why-title">
<h2 id="why-title">Why there is a grace window</h2>
<p>Two requests from the same app can cross, so a token used again within ${GRACE_SECONDS} seconds isn't treated as theft. That caller gets a one-minute access token, but never a refresh token. A thief who replays a used token that fast gains only one minute.</p>
</section>`,
    { layout: 'full', style: 'demo.css', script: 'demo.js' },
  );
}

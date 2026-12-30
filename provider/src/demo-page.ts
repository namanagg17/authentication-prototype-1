import { html } from './html.js';
import { page } from './pages.js';
import { GRACE_SECONDS } from './tokens.js';

export function demoPage(): string {
  return page(
    'Replay a stolen token',
    html`<p>An app keeps a refresh token to stay signed in. Each one works once: using it returns a new one. So if an old token shows up again, someone copied it.</p>
<p>Play both sides here, with a throwaway account that is deleted within about an hour.</p>
<div id="demo" data-grace="${GRACE_SECONDS}">
<div class="inline">
<button type="button" id="start">Start a session</button>
<button type="button" id="refresh" class="secondary" disabled>App: refresh</button>
<button type="button" id="replay" class="danger" disabled>Thief: replay token 1</button>
</div>
<p id="hint" class="hint" aria-live="polite">Start a session to get token 1.</p>
<h2>Token family</h2>
<ol id="tokens" class="rows"><li>No tokens yet</li></ol>
<h2>What the server answered</h2>
<ol id="log" class="log" aria-live="polite"></ol>
</div>
<h2>Why there is a grace window</h2>
<p>Two requests from the same app can cross, so a token used again within ${GRACE_SECONDS} seconds isn't treated as theft. That caller gets a one-minute access token, but never a refresh token. A thief who is that fast gains one minute.</p>
<noscript><p class="error">This demo needs JavaScript.</p></noscript>`,
    { wide: true, script: '/static/demo.js' },
  );
}

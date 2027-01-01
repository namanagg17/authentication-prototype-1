import { KEY_VIEW_BOX, keyPath } from './key-art.js';

const TICK_MS = 250;
const byId = (id) => document.getElementById(id);
const buttons = { start: byId('start'), refresh: byId('refresh'), replay: byId('replay') };
const graceSeconds = Number(byId('demo').dataset.grace);

const NO_SESSION = {
  family: null,
  app: null, // { token, number }: the newest token the app holds
  thief: null, // the same shape, always token 1
  graceStart: null, // when token 1 was used, by this browser's clock
  answers: { app: '', thief: '' }, // the last answer each side got
  cutNew: false, // the last answer added a token
  appRefused: false, // the app has tried its newest token since the theft
};
let state = { ...NO_SESSION, busy: false, notice: '' };

const HINTS = {
  idle: 'Start a session. The app gets token 1, and the thief copies it.',
  ready: 'Both sides hold the same key. Refresh as the app: that uses token 1 up and cuts token 2.',
  grace: 'Token 1 is used up, but the grace window is open. Replay it now to see the mild answer, or wait for the window to close.',
  over: 'The grace window is closed. Replay token 1 as the thief.',
  revoked: 'Theft detected. The session is shut down. Refresh as the app to see that its newest token is dead too.',
  lockedOut: 'The session is shut down and both sides are locked out. A real user would now sign in again.',
};

const FAILURES = {
  too_many_attempts: 'Too many tries from your network. Please come back later.',
  demo_expired: 'This session has ended. Start a new one.',
  unreachable: 'The server could not be reached. Check your connection, then try again.',
};

const LOCKED_OUT = 'Locked out. This key is cancelled.';
const HELD = {
  app: { Current: 'This key works.', Used: 'This key is used up.', Cancelled: LOCKED_OUT },
  thief: { Current: 'An exact copy, with the same cuts.', Used: 'The app has used this key, so the copy is old.', Cancelled: LOCKED_OUT },
};

// Reading the state

const graceLeft = () =>
  Math.min(graceSeconds, Math.max(0, graceSeconds - (Date.now() - state.graceStart) / 1000));

function phase() {
  if (!state.family) return 'idle';
  if (state.family.revokedReason) return state.appRefused ? 'lockedOut' : 'revoked';
  if (state.graceStart === null) return 'ready';
  return graceLeft() > 0 ? 'grace' : 'over';
}

function tokenState(token) {
  if (state.family.revokedReason) return 'Cancelled';
  return token.rotatedAt ? 'Used' : 'Current';
}

// Drawing it

function element(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children);
  return node;
}

function svgElement(tag, attributes) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
}

function drawKey(token, isNew) {
  const look = tokenState(token).toLowerCase();
  const svg = svgElement('svg', {
    viewBox: KEY_VIEW_BOX,
    class: `demo-key demo-key-${look}${isNew ? ' demo-key-new' : ''}`,
    'aria-hidden': 'true',
  });
  svg.append(svgElement('path', { d: keyPath(token.fingerprint) }));
  if (look === 'cancelled') svg.append(svgElement('path', { d: 'M60 52L170 4', class: 'demo-strike' }));
  return svg;
}

const isNewKey = (number) => state.cutNew && number === state.family.tokens.length;

// Screen readers announce every write to a live region, so write only real changes.
function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

function renderSide(side) {
  const held = state[side];
  if (!held) {
    byId(`${side}-key`).replaceChildren(element('p', '', 'No key yet'));
    byId(`${side}-held`).textContent = `${side === 'app' ? 'Gets' : 'Copies'} token 1 when the session starts.`;
    return;
  }
  const token = state.family.tokens[held.number - 1];
  byId(`${side}-key`).replaceChildren(drawKey(token, isNewKey(held.number)));
  byId(`${side}-held`).replaceChildren(
    element('strong', '', `Token ${held.number}`),
    ' ',
    element('span', 'mono', token.fingerprint),
    element('span', 'demo-note', HELD[side][tokenState(token)]),
    element('span', 'demo-note', state.answers[side] && `Last answer: ${state.answers[side]}`),
  );
}

function tokenRow(token, index) {
  const label = tokenState(token);
  return element(
    'li',
    '',
    drawKey(token, isNewKey(index + 1)),
    element(
      'div',
      '',
      element('strong', '', `Token ${index + 1}`),
      element('span', 'demo-note', 'Fingerprint ', element('span', 'mono', token.fingerprint)),
      element('span', 'demo-note', `Issued ${new Date(token.createdAt).toLocaleTimeString()}`),
    ),
    element('strong', `demo-state demo-state-${label.toLowerCase()}`, label),
  );
}

function renderFamily() {
  const empty = [element('li', 'demo-empty', 'No tokens yet')];
  byId('tokens').replaceChildren(...(state.family?.tokens.map(tokenRow) ?? empty));
}

function renderButtons(now) {
  buttons.start.disabled = state.busy;
  buttons.start.textContent = state.family ? 'Start over' : 'Start a session';
  buttons.start.className = state.family ? 'secondary' : '';
  buttons.refresh.disabled = state.busy || !state.app;
  buttons.refresh.className = now === 'ready' || now === 'revoked' ? '' : 'secondary';
  buttons.replay.disabled = state.busy || state.graceStart === null;
}

/** The only part that changes with time. */
function renderClock() {
  const now = phase();
  const unopened = 'Opens when the app uses token 1.';
  const left = now === 'grace' ? graceLeft() : 0;
  const texts = {
    idle: unopened,
    ready: unopened,
    grace: `${Math.ceil(left)} s left. A replay now counts as a crossed request.`,
    over: 'Closed. A replay now counts as theft.',
  };
  byId('grace-bar').value = left;
  setText(byId('grace-text'), texts[now] ?? 'Closed. The replay counted as theft.');
  setText(byId('hint'), state.notice || HINTS[now]);
}

function update(changes) {
  state = { ...state, ...changes };
  const now = phase();
  byId('demo').classList.toggle('demo-ended', now === 'revoked' || now === 'lockedOut');
  byId('hint').classList.toggle('error', Boolean(state.notice));
  renderSide('app');
  renderSide('thief');
  renderFamily();
  renderButtons(now);
  renderClock();
}

function logEntry(who, { outcome, text, tone }) {
  const title = element('strong', `demo-outcome-${tone}`, outcome);
  return element('li', '', element('span', 'demo-note', who), title, element('p', '', text));
}

// Talking to the server

async function post(path, body = {}) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(body),
  }).catch(() => {
    throw new Error('unreachable');
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.family) throw new Error(data.error ?? 'server_error');
  return data;
}

function explain(number, { status, body, family }) {
  const minutes = Math.round(body.expires_in / 60);
  if (body.refresh_token) {
    const text = `Token ${number} is used up. The caller gets token ${family.tokens.length} and a ${minutes}-minute access token.`;
    return { outcome: `${status} New refresh token`, text, tone: 'good' };
  }
  if (status === 200) {
    const text = `Token ${number} was used moments ago, so this may be a crossed request. The caller gets a ${minutes}-minute access token and no refresh token.`;
    return { outcome: `${status} Access token only`, text, tone: 'grace' };
  }
  if (family.revokedReason && !state.family.revokedReason) {
    const text = `Token ${number} came back after the grace window. The server cancels every token in the family.`;
    return { outcome: `${status} Theft detected`, text, tone: 'bad' };
  }
  return { outcome: `${status} Refused`, text: `${body.error_description}.`, tone: 'bad' };
}

async function startSession() {
  const { token, family } = await post('/demo/start');
  byId('log').replaceChildren(
    logEntry('App', { outcome: 'Signed in', text: 'The app gets token 1. The thief copies it.', tone: 'good' }),
  );
  const held = { token, number: 1 };
  return { ...NO_SESSION, family, app: held, thief: held, cutNew: true };
}

async function presentToken(side, who) {
  const { token, number } = state[side];
  const answer = await post('/demo/refresh', { token });
  const { family, body } = answer;
  const explained = explain(number, answer);
  byId('log').prepend(logEntry(`${who}, with token ${number}`, explained));
  const renewed = side === 'app' && body.refresh_token;
  return {
    family,
    app: renewed ? { token: body.refresh_token, number: family.tokens.length } : state.app,
    graceStart: state.graceStart ?? (family.tokens[0].rotatedAt ? Date.now() : null),
    answers: { ...state.answers, [side]: explained.outcome },
    cutNew: Boolean(renewed),
    appRefused: state.appRefused || (side === 'app' && Boolean(state.family.revokedReason)),
  };
}

function failure({ message }) {
  const notice = FAILURES[message] ?? 'The server had a problem. Please try again.';
  return message === 'demo_expired' ? { ...NO_SESSION, notice } : { cutNew: false, notice };
}

async function run(button, action) {
  const hadFocus = document.activeElement === button;
  update({ busy: true, cutNew: false, notice: '' });
  update({ ...(await action().catch(failure)), busy: false });
  // On a phone the message can be off screen.
  if (state.notice) byId('hint').scrollIntoView({ block: 'nearest' });
  // Disabling a button drops its focus. Give it back, unless the visitor has moved on.
  if (hadFocus && [document.body, button].includes(document.activeElement)) (button.disabled ? buttons.start : button).focus({ preventScroll: true });
}

buttons.start.addEventListener('click', () => run(buttons.start, startSession));
buttons.refresh.addEventListener('click', () => run(buttons.refresh, () => presentToken('app', 'App')));
buttons.replay.addEventListener('click', () => run(buttons.replay, () => presentToken('thief', 'Thief')));
setInterval(renderClock, TICK_MS);

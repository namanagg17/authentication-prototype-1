const byId = (id) => document.getElementById(id);
const graceSeconds = Number(byId('demo').dataset.grace);
const buttons = { start: byId('start'), refresh: byId('refresh'), replay: byId('replay') };

let stolen; // token 1
let current; // the newest token the app holds
let family;
let rotatedAt; // when token 1 was used, by this browser's clock

const graceLeft = () =>
  rotatedAt === undefined ? 0 : Math.max(0, Math.ceil(graceSeconds - (Date.now() - rotatedAt) / 1000));

async function post(path, body = {}) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

function tokenState(token) {
  if (family.revokedReason) return 'Cancelled';
  return token.rotatedAt ? 'Used' : 'Current';
}

function showFamily() {
  byId('tokens').replaceChildren(
    ...family.tokens.map((token, index) => {
      const row = document.createElement('li');
      const label = document.createElement('span');
      const detail = document.createElement('small');
      const state = document.createElement('strong');
      detail.textContent = `Fingerprint ${token.fingerprint}, issued ${new Date(token.createdAt).toLocaleTimeString()}`;
      label.append(`Token ${index + 1}`, detail);
      state.textContent = tokenState(token);
      state.className = state.textContent.toLowerCase();
      row.append(label, state);
      return row;
    }),
  );
}

function showHint() {
  if (!family) return;
  const left = graceLeft();
  if (family.revokedReason) {
    byId('hint').textContent = 'The whole family is cancelled. Press "App: refresh" to see that the newest token is dead too.';
  } else if (rotatedAt === undefined) {
    byId('hint').textContent = 'The thief has copied token 1. Let the app refresh, which uses token 1 up.';
  } else if (left > 0) {
    byId('hint').textContent = `Grace window: ${left} s left. Replay now to see it, or wait for the theft response.`;
  } else {
    byId('hint').textContent = 'The grace window is over. Replay token 1 now.';
  }
}

function addLog(who, text) {
  const item = document.createElement('li');
  const name = document.createElement('strong');
  name.textContent = `${who}: `;
  item.append(name, text);
  byId('log').append(item);
}

function describe({ status, body }) {
  if (status !== 200) return `${status} ${body.error}. ${body.error_description}.`;
  if (body.refresh_token) return `200, a new refresh token and a ${body.expires_in}-second access token.`;
  return `200, but only a ${body.expires_in}-second access token. No refresh token.`;
}

async function run(action) {
  for (const button of Object.values(buttons)) button.disabled = true;
  try {
    await action();
    showFamily();
  } catch (error) {
    addLog('Demo', error.message === 'too_many_attempts' ? 'too many tries, please come back later.' : 'the session has ended. Start a new one.');
  }
  buttons.start.disabled = false;
  buttons.refresh.disabled = !current;
  buttons.replay.disabled = rotatedAt === undefined;
  showHint();
}

buttons.start.addEventListener('click', () =>
  run(async () => {
    const started = await post('/demo/start');
    ({ family } = started);
    stolen = started.token;
    current = started.token;
    rotatedAt = undefined;
    byId('log').replaceChildren();
    buttons.start.textContent = 'Start over';
    buttons.start.className = 'secondary';
    addLog('App', 'signed in and got token 1.');
  }),
);

buttons.refresh.addEventListener('click', () =>
  run(async () => {
    const answer = await post('/demo/refresh', { token: current });
    ({ family } = answer);
    if (answer.body.refresh_token) {
      if (current === stolen) rotatedAt = Date.now();
      current = answer.body.refresh_token;
    }
    addLog('App', describe(answer));
  }),
);

buttons.replay.addEventListener('click', () =>
  run(async () => {
    const answer = await post('/demo/refresh', { token: stolen });
    ({ family } = answer);
    addLog('Thief', describe(answer));
  }),
);

setInterval(showHint, 500);

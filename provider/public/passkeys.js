/* global SimpleWebAuthnBrowser */
const { browserSupportsWebAuthn, startAuthentication, startRegistration } = SimpleWebAuthnBrowser;

const MESSAGES = {
  passkey_not_accepted: "That passkey wasn't accepted. Try again or use an emailed code.",
  too_many_attempts: 'Too many attempts. Please try again later.',
};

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

function connect(container, run) {
  if (!container || !browserSupportsWebAuthn()) return;
  const button = container.querySelector('button');
  const errorNote = container.querySelector('.error');
  container.hidden = false;
  button.addEventListener('click', async () => {
    button.disabled = true;
    errorNote.hidden = true;
    try {
      window.location.assign((await run()).next);
    } catch (error) {
      if (error.message === 'sign_in_again') {
        window.location.assign('/login');
        return;
      }
      button.disabled = false;
      // The person closed the browser's passkey window. That needs no message.
      if (error.name === 'NotAllowedError') return;
      errorNote.textContent = MESSAGES[error.message] ?? "The passkey didn't work. Please try again.";
      errorNote.hidden = false;
    }
  });
}

const login = document.getElementById('passkey-login');
connect(login, async () => {
  const response = await startAuthentication({ optionsJSON: await post('/passkeys/login/options') });
  return post('/passkeys/login/verify', { response, request: login.dataset.request || undefined });
});

connect(document.getElementById('passkey-add'), async () => {
  const response = await startRegistration({ optionsJSON: await post('/passkeys/register/options') });
  return post('/passkeys/register/verify', { response });
});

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
  const showError = (...content) => {
    errorNote.replaceChildren(...content);
    errorNote.hidden = false;
  };
  button.addEventListener('click', async () => {
    button.disabled = true;
    errorNote.hidden = true;
    try {
      window.location.assign((await run()).next);
    } catch (error) {
      button.disabled = false;
      // Disabling a button drops its focus.
      if (document.activeElement === document.body) button.focus();
      // The person closed the browser's passkey window. That needs no message.
      if (error.name === 'NotAllowedError') return;
      if (error.message === 'sign_in_again') {
        const link = document.createElement('a');
        link.href = '/login';
        link.textContent = 'Sign in again';
        showError(link, ' first. Adding a passkey needs a sign-in from the last 10 minutes.');
        return;
      }
      showError(MESSAGES[error.message] ?? "The passkey didn't work. Please try again.");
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

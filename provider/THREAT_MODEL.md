# Threat model

What this service protects: the ability to sign in as someone, in every connected app. It stores an email address, a display name, sessions, public passkeys and security logs. No passwords.

## What it defends against

| Attack | Defence | Checked by |
|---|---|---|
| Stolen refresh token | Works once. A second use cancels the family, including the newest token. | `refresh.test.ts` |
| Stolen login code (the one-time code sent to an app) | Single use, 60 seconds, tied to one app, one address and PKCE. A second use cancels the tokens from the first. | `protocol.test.ts` |
| Sending the code to an attacker's site | Redirect addresses must match exactly. Errors about them are shown here, never redirected. | `protocol.test.ts` |
| Forged tokens | Only RS256 is accepted. Unsigned tokens, HMAC tricks and swapped token types are rejected. | `protocol.test.ts` |
| Guessing emailed codes | 5 tries per code, 5 codes an hour and 15 a day per address, and only in the browser that asked | `login.test.ts` |
| Finding out who has an account | Same reply, same work, for known and unknown addresses | `login.test.ts` |
| Phishing | Passkeys only work on the real domain. Emailed codes can still be phished. | `account.test.ts` |
| Forms submitted by other sites | The browser's own `Sec-Fetch-Site` and `Origin` headers are checked | `login.test.ts`, `account.test.ts` |
| Someone at an unlocked computer | Adding a passkey or deleting the account needs a sign-in within 10 minutes | `account.test.ts` |
| Leaked database | Tokens, codes and client secrets are stored hashed. Signing keys aren't in the database. | `login.test.ts` |
| Compromised GitHub workflow | No AWS keys on GitHub. The role can only push an image and run one fixed deploy script. | Not tested on AWS yet |

## What it does not defend against

- **A thief inside the 10-second grace window.** They get one 60-second access token and no refresh token.
- **A thief who refreshes before the app does.** They hold the newest token until the app's next refresh, which then cancels the family.
- **Access tokens after revocation.** Apps that only check the signature accept them for up to 5 minutes.
- **A stolen email account.** Whoever reads the email can sign in. That includes the mailbox that sends the codes: its Sent folder holds them, so it is used for nothing else.
- **A phished emailed code.** A fake page can ask for the code, but must relay it through the browser session that requested it.
- **Locking someone out.** Knowing an address is enough to use up its codes. Passkeys still work.
- **A compromised server.** Root on the server can read the signing keys, and every container on it can use the server's AWS role.
- **Large denial-of-service attacks.** There is one small server.
- **A malicious app that was registered.** Apps are added by hand, and there is no consent screen.

## If something goes wrong

| Event | Do this |
|---|---|
| Replay alarm | Find the `grant_id` in `security_events`. The family is already cancelled. |
| Signing key leaked | Add and activate a new key, then set the old key's `retired_at` to two days ago so it is no longer published. |
| Sending mailbox's password leaked | Revoke the app password in the Google account, create a new one, replace `/oidc/smtp-password` and deploy again. |
| Database leaked | Tell users. Cancel all sessions and grants, and register new client secrets. |

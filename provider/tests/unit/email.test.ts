import { afterEach, describe, expect, test, vi } from 'vitest';
import { createEmailSender } from '../../src/email.js';
import { startMailServer, type MailServer } from '../support/mail-server.js';

const ISSUER = 'https://auth.example.com';
const FROM = 'codes@example.com';
const email = { to: 'person@example.org', subject: '123456 is your code', text: 'Your code is 123456.' };

let server: MailServer | undefined;
afterEach(async () => {
  await server?.close();
  server = undefined;
});

describe('createEmailSender', () => {
  test('delivers the message over SMTP', async () => {
    server = await startMailServer();
    const send = createEmailSender(
      { EMAIL_FROM: FROM, SMTP_HOST: '127.0.0.1', SMTP_PORT: String(server.port) },
      ISSUER,
    );

    await send(email);

    expect(server.messages).toHaveLength(1);
    expect(server.messages[0]).toMatch(/^From: .*codes@example\.com/m);
    expect(server.messages[0]).toMatch(/^To: person@example\.org/m);
    expect(server.messages[0]).toMatch(/^Subject: 123456 is your code/m);
    expect(server.messages[0]).toContain('Your code is 123456.');
  });

  test('never sends the password over an unencrypted connection', async () => {
    const onAuth = vi.fn();
    server = await startMailServer({ allowInsecureAuth: true, onAuth });
    const send = createEmailSender(
      { EMAIL_FROM: FROM, SMTP_HOST: '127.0.0.1', SMTP_PORT: String(server.port), SMTP_PASSWORD: 'secret' },
      ISSUER,
    );

    await expect(send(email)).rejects.toThrow();

    expect(onAuth).not.toHaveBeenCalled();
    expect(server.messages).toHaveLength(0);
  });

  test('fails when the mail server refuses the message', async () => {
    server = await startMailServer({
      onRcptTo: (_address, _session, done) => done(new Error('Mailbox unavailable')),
    });
    const send = createEmailSender(
      { EMAIL_FROM: FROM, SMTP_HOST: '127.0.0.1', SMTP_PORT: String(server.port) },
      ISSUER,
    );

    await expect(send(email)).rejects.toThrow(/Mailbox unavailable/);
  });

  test('refuses to start without a sender outside local development', () => {
    expect(() => createEmailSender({}, ISSUER)).toThrow(/EMAIL_FROM/);
    expect(() => createEmailSender({ EMAIL_FROM: FROM }, ISSUER)).toThrow(/SMTP_HOST/);
  });

  test('prints the message on localhost when no sender is set', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);

    await createEmailSender({}, 'http://localhost:3000')(email);

    expect(log).toHaveBeenCalledWith(expect.stringContaining('123456 is your code'));
    log.mockRestore();
  });
});

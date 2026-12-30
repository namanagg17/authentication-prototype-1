import { SendEmailCommand, SESv2Client } from '@aws-sdk/client-sesv2';
import { z } from 'zod';
import { parseEnv } from './config.js';

export interface Email {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
}

export type SendEmail = (email: Email) => Promise<void>;

/** Uses Amazon SES when EMAIL_FROM is set. Locally, prints the email instead. */
export function createEmailSender(env: NodeJS.ProcessEnv, issuer: string): SendEmail {
  const { EMAIL_FROM } = parseEnv(z.object({ EMAIL_FROM: z.email().optional() }), env);
  if (!EMAIL_FROM) {
    if (!issuer.startsWith('http://localhost')) {
      throw new Error('EMAIL_FROM is required outside local development');
    }
    return (email) => {
      console.log(`[email to ${email.to}] ${email.subject}\n${email.text}`);
      return Promise.resolve();
    };
  }
  const ses = new SESv2Client();
  return async ({ to, subject, text }) => {
    await ses.send(
      new SendEmailCommand({
        FromEmailAddress: EMAIL_FROM,
        Destination: { ToAddresses: [to] },
        Content: { Simple: { Subject: { Data: subject }, Body: { Text: { Data: text } } } },
      }),
    );
  };
}

import { createTransport } from 'nodemailer';
import { z } from 'zod';
import { parseEnv } from './config.js';
import { SERVICE_NAME } from './pages.js';

const IMPLICIT_TLS_PORT = 465;
const SMTP_TIMEOUT_MS = 10_000;

export interface Email {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
}

export type SendEmail = (email: Email) => Promise<void>;

const smtpSchema = z.object({
  EMAIL_FROM: z.email(),
  SMTP_HOST: z.string().min(1),
  SMTP_PORT: z.coerce.number().int().min(1).max(65_535).default(IMPLICIT_TLS_PORT),
  // Signs in as EMAIL_FROM. Only a local test server works without one.
  SMTP_PASSWORD: z.string().min(1).optional(),
});

/** Sends over SMTP when EMAIL_FROM is set. Locally, prints the email instead. */
export function createEmailSender(env: NodeJS.ProcessEnv, issuer: string): SendEmail {
  if (!env.EMAIL_FROM) {
    if (!issuer.startsWith('http://localhost')) {
      throw new Error('EMAIL_FROM is required outside local development');
    }
    return (email) => {
      console.log(`[email to ${email.to}] ${email.subject}\n${email.text}`);
      return Promise.resolve();
    };
  }
  const smtp = parseEnv(smtpSchema, env);
  const transport = createTransport({
    host: smtp.SMTP_HOST,
    port: smtp.SMTP_PORT,
    secure: smtp.SMTP_PORT === IMPLICIT_TLS_PORT,
    // Without encryption, give up before the password is sent.
    requireTLS: smtp.SMTP_PASSWORD !== undefined,
    ...(smtp.SMTP_PASSWORD && { auth: { user: smtp.EMAIL_FROM, pass: smtp.SMTP_PASSWORD } }),
    connectionTimeout: SMTP_TIMEOUT_MS,
    greetingTimeout: SMTP_TIMEOUT_MS,
    socketTimeout: SMTP_TIMEOUT_MS,
  });
  return async (email) => {
    await transport.sendMail({
      from: { name: SERVICE_NAME, address: smtp.EMAIL_FROM },
      ...email,
    });
  };
}

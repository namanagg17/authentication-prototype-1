import type { CookieOptions, Request, RequestHandler, Response } from 'express';
import type { Context } from './context.js';
import { findSession, SESSION_LIFETIME_DAYS, type Session } from './sessions.js';

const DAY_MS = 86_400_000;

export type CookieName = 'session' | 'login' | 'passkey';

/** The __Host- prefix makes browsers refuse the cookie if a sibling domain set it. */
function cookieName(issuer: string, name: CookieName): string {
  return issuer.startsWith('https:') ? `__Host-${name}` : name;
}

function cookieOptions(issuer: string): CookieOptions {
  return { httpOnly: true, secure: issuer.startsWith('https:'), sameSite: 'lax', path: '/' };
}

export function readCookie(req: Request, issuer: string, name: CookieName): string | undefined {
  const prefix = `${cookieName(issuer, name)}=`;
  return req.headers.cookie
    ?.split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(prefix))
    ?.slice(prefix.length);
}

export function setCookie(
  res: Response,
  issuer: string,
  name: CookieName,
  value: string,
  maxAgeMs = SESSION_LIFETIME_DAYS * DAY_MS,
): void {
  res.cookie(cookieName(issuer, name), value, { ...cookieOptions(issuer), maxAge: maxAgeMs });
}

export function clearCookie(res: Response, issuer: string, name: CookieName): void {
  res.clearCookie(cookieName(issuer, name), cookieOptions(issuer));
}

export async function currentSession(
  { db, issuer }: Pick<Context, 'db' | 'issuer'>,
  req: Request,
): Promise<Session | undefined> {
  const token = readCookie(req, issuer, 'session');
  return token ? findSession(db, token) : undefined;
}

const RECENT_SIGN_IN_MS = 10 * 60_000;

export function isRecentSignIn(session: Session): boolean {
  return Date.now() - session.authTime.getTime() < RECENT_SIGN_IN_MS;
}

/**
 * Stops other sites from submitting our forms with the visitor's cookies. Browsers
 * set these headers themselves, so a page can't fake them.
 */
export function requireSameOrigin(issuer: string): RequestHandler {
  return (req, res, next) => {
    const site = req.get('sec-fetch-site');
    const allowed = site ? site === 'same-origin' : req.get('origin') === issuer;
    if (allowed) {
      next();
      return;
    }
    res.status(403).json({ error: 'cross_site_request' });
  };
}

export const noStore: RequestHandler = (_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
};

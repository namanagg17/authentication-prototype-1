/** An error the OAuth standards define, safe to show to the client app. */
export class OAuthError extends Error {
  constructor(
    readonly code: string,
    readonly description: string,
    readonly status = 400,
  ) {
    super(description);
    this.name = 'OAuthError';
  }
}

export const invalidGrant = (description: string) => new OAuthError('invalid_grant', description);
export const invalidRequest = (description: string) =>
  new OAuthError('invalid_request', description);
export const invalidClient = () =>
  new OAuthError('invalid_client', 'Client authentication failed', 401);

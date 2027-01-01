import type { Page } from 'playwright-core';

/** Where a run happens: which suite tests which provider, and how the browser signs in. */
export interface Target {
  /** Both end with a slash. */
  readonly suite: string;
  readonly api: string;
  readonly suiteHeaders?: Readonly<Record<string, string>>;
  readonly provider: string;
  readonly alias: string;
  readonly callback: string;
  readonly description: string;
  readonly browserArgs?: readonly string[];
  /** The secrets of the test clients, by client ID. */
  readonly secrets: Readonly<Record<ClientId, string>>;
  beforeTest(): Promise<void>;
  /** The page shows the sign-in form. */
  signIn(page: Page): Promise<void>;
  close(): Promise<void>;
}

export const CLIENT_IDS = ['conformance-1', 'conformance-2', 'conformance-post'] as const;
export type ClientId = (typeof CLIENT_IDS)[number];
export const TEST_USER = 'conformance@example.com';

export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

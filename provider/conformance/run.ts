/**
 * Runs the Basic OP and Config OP plans with a real, headless Chrome, and saves the
 * results. Pass test names to run only those: npm run conformance -- oidcc-server
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { chromium, request, type APIRequestContext, type BrowserContext, type Page } from 'playwright-core';
import { z } from 'zod';
import { saveClient } from '../src/clients.js';
import { createPool } from '../src/db.js';

const SUITE = 'https://localhost:8443/api/';
const OP = 'https://op.test:9443';
const ALIAS = 'oidc-provider';
const CALLBACK = `https://localhost.emobix.co.uk:8443/test/a/${ALIAS}/callback`;
const TEST_USER = 'conformance@example.com';
const RESULTS_DIR = new URL('./results/', import.meta.url);
const MAIL_PORT = 9444;
const TEST_TIMEOUT_MS = 120_000;
const POLL_MS = 250;

const planSchema = z.object({
  id: z.string(),
  modules: z.array(z.object({ testModule: z.string(), variant: z.unknown() })),
});
const infoSchema = z.object({ status: z.string(), result: z.string().nullish() });
const logSchema = z.array(
  z.looseObject({
    src: z.string().nullish(),
    msg: z.string().nullish(),
    result: z.string().nullish(),
    upload: z.string().nullish(),
    img: z.string().nullish(),
  }),
);
const sesEmail = z.object({
  Content: z.object({ Simple: z.object({ Subject: z.object({ Data: z.string() }) }) }),
});

interface Outcome {
  readonly test: string;
  readonly result: string;
  readonly notes: readonly string[];
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Stands in for Amazon SES and keeps the codes it is asked to send. */
function startMailCatcher() {
  const codes: string[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk: Buffer) => (body += chunk.toString()));
    req.on('end', () => {
      const subject = sesEmail.parse(JSON.parse(body)).Content.Simple.Subject.Data;
      codes.push(/\d{6}/.exec(subject)?.[0] ?? '');
      res.setHeader('Content-Type', 'application/json').end('{"MessageId":"local"}');
    });
  });
  server.listen(MAIL_PORT, process.platform === 'linux' ? '0.0.0.0' : '127.0.0.1');
  return {
    async nextCode(): Promise<string> {
      for (let i = 0; i < 40; i += 1) {
        const code = codes.shift();
        if (code) return code;
        await sleep(POLL_MS);
      }
      throw new Error('No sign-in code arrived');
    },
    close: () => server.close(),
  };
}

const mail = startMailCatcher();
const db = createPool(
  `postgres://oidc:${process.env.POSTGRES_PASSWORD ?? 'localdev'}@127.0.0.1:5433/oidc`,
);
const api: APIRequestContext = await request.newContext({ baseURL: SUITE, ignoreHTTPSErrors: true });
const browser = await chromium.launch({
  channel: 'chrome',
  args: ['--host-resolver-rules=MAP op.test 127.0.0.1, MAP localhost.emobix.co.uk 127.0.0.1'],
});

async function call(method: 'get' | 'post', path: string, options: object = {}): Promise<unknown> {
  const response = await api[method](path, options);
  if (!response.ok()) throw new Error(`${path}: ${response.status()} ${await response.text()}`);
  return response.status() === 204 ? undefined : response.json();
}

async function fillPlaceholders(testId: string, page: Page): Promise<void> {
  const log = logSchema.parse(await call('get', `log/${testId}`));
  for (const { upload } of log.filter((entry) => entry.upload && !entry.img)) {
    const image = (await page.screenshot({ type: 'png' })).toString('base64');
    await call('post', `log/${testId}/images/${upload}`, {
      headers: { 'Content-Type': 'text/plain' },
      data: `data:image/png;base64,${image}`,
    });
  }
}

/** Does what a person would: signs in when asked, otherwise lets the page finish. */
async function visit(testId: string, context: BrowserContext, url: string): Promise<void> {
  await call('post', `runner/browser/${testId}/visit`, { params: { url } });
  const page = await context.newPage();
  await page.goto(url);
  if (page.url().startsWith(OP)) await fillPlaceholders(testId, page);
  if (page.url().startsWith(`${OP}/login`)) {
    await page.getByLabel('Email address').fill(TEST_USER);
    await page.getByRole('button', { name: 'Email me a code' }).click();
    await page.getByLabel('Code').fill(await mail.nextCode());
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.waitForURL((current) => !current.href.startsWith(`${OP}/login`));
  }
  if (page.url().startsWith(CALLBACK)) {
    await page.locator('#submission_complete').waitFor({ state: 'attached', timeout: 15_000 });
  }
  await page.close();
}

async function runTest(planId: string, name: string, variant: unknown): Promise<Outcome> {
  await db.query('DELETE FROM rate_limits');
  const { id } = z.object({ id: z.string() }).parse(
    await call('post', 'runner', { params: { test: name, plan: planId, variant: JSON.stringify(variant ?? {}) } }),
  );
  // Some tests need a browser that has never signed in, so each one gets its own.
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const deadline = Date.now() + TEST_TIMEOUT_MS;
  const seen = new Set<string>();
  let info = infoSchema.parse(await call('get', `info/${id}`));
  while (!['FINISHED', 'INTERRUPTED'].includes(info.status) && Date.now() < deadline) {
    if (info.status === 'CONFIGURED') await call('post', `runner/${id}`);
    if (info.status === 'WAITING') {
      const { urls } = z
        .object({ urls: z.array(z.string()) })
        .parse(await call('get', `runner/browser/${id}`));
      for (const url of urls.filter((candidate) => !seen.has(candidate))) {
        seen.add(url);
        await visit(id, context, url);
      }
    }
    await sleep(POLL_MS);
    info = infoSchema.parse(await call('get', `info/${id}`));
  }
  await context.close();
  const log = logSchema.parse(await call('get', `log/${id}`));
  const notes = log
    .filter((entry) => entry.result === 'WARNING' || entry.result === 'FAILURE')
    .map((entry) => `${entry.result}: ${entry.src}: ${entry.msg}`);
  const result = info.status === 'FINISHED' ? (info.result ?? 'UNKNOWN') : info.status;
  return { test: name, result, notes };
}

async function runPlan(planName: string, variant: object, config: object, only: readonly string[]) {
  const plan = planSchema.parse(
    await call('post', 'plan', {
      params: { planName, variant: JSON.stringify(variant) },
      data: config,
    }),
  );
  const outcomes: Outcome[] = [];
  for (const { testModule, variant: moduleVariant } of plan.modules) {
    if (only.length > 0 && !only.includes(testModule)) continue;
    const outcome = await runTest(plan.id, testModule, moduleVariant).catch(
      (error: unknown): Outcome => ({ test: testModule, result: 'ERROR', notes: [String(error)] }),
    );
    outcomes.push(outcome);
    console.log([`${outcome.result.padEnd(8)} ${testModule}`, ...outcome.notes].join('\n           '));
  }
  return { plan: planName, url: `https://localhost.emobix.co.uk:8443/plan-detail.html?plan=${plan.id}`, outcomes };
}

try {
  const only = process.argv.slice(2);
  const client = (id: string) => ({ id, name: id, redirectUris: [CALLBACK], requirePkce: false });
  const [first, second, post] = await Promise.all(
    ['conformance-1', 'conformance-2', 'conformance-post'].map((id) => saveClient(db, client(id))),
  );
  const config = {
    alias: ALIAS,
    description: 'Local run',
    server: { discoveryUrl: `${OP}/.well-known/openid-configuration`, login_hint: TEST_USER },
    client: { client_id: 'conformance-1', client_secret: first },
    client2: { client_id: 'conformance-2', client_secret: second },
    client_secret_post: { client_id: 'conformance-post', client_secret: post },
  };
  const plans = [
    await runPlan('oidcc-basic-certification-test-plan', { server_metadata: 'discovery', client_registration: 'static_client' }, config, only),
    await runPlan('oidcc-config-certification-test-plan', {}, config, only),
  ];
  await mkdir(RESULTS_DIR, { recursive: true });
  await writeFile(new URL('latest.json', RESULTS_DIR), `${JSON.stringify(plans, null, 2)}\n`);
  const bad = plans.flatMap(({ outcomes }) => outcomes).filter(({ result }) => !['PASSED', 'WARNING', 'REVIEW', 'SKIPPED'].includes(result));
  for (const { plan, url, outcomes } of plans) console.log(`${plan}: ${outcomes.length} tests, details at ${url}`);
  process.exitCode = bad.length > 0 ? 1 : 0;
} finally {
  await Promise.all([browser.close(), api.dispose(), db.end()]);
  mail.close();
}

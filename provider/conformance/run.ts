/**
 * Runs the Basic OP and Config OP plans with a real, headless Chrome, and saves the
 * results. Pass test names to run only those: npm run conformance -- oidcc-server
 * Runs locally, or with --official on the OpenID Foundation's site against the live provider.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { chromium, request, type APIRequestContext, type BrowserContext, type Page } from 'playwright-core';
import { z } from 'zod';
import { localTarget } from './local.js';
import { officialTarget } from './official.js';
import { sleep, TEST_USER, type ClientId } from './target.js';

const RESULTS_DIR = new URL('./results/', import.meta.url);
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

interface Outcome {
  readonly test: string;
  readonly result: string;
  readonly notes: readonly string[];
}

const { values: flags, positionals: only } = parseArgs({
  options: { official: { type: 'boolean', default: false } },
  allowPositionals: true,
});
const target = await (flags.official ? officialTarget() : localTarget());
const loginUrl = `${target.provider}/login`;
const api: APIRequestContext = await request.newContext({
  baseURL: target.api,
  // Only the local suite has a self-signed certificate.
  ignoreHTTPSErrors: !flags.official,
  extraHTTPHeaders: { ...target.suiteHeaders },
});
const browser = await chromium.launch({ channel: 'chrome', args: [...(target.browserArgs ?? [])] });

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
  await page.goto(url, { waitUntil: 'domcontentloaded' });
  if (page.url().startsWith(target.provider)) await fillPlaceholders(testId, page);
  if (page.url().startsWith(loginUrl)) {
    await target.signIn(page);
    // The suite's own page can take long to load fully, and only its script matters here.
    await page.waitForURL((current) => !current.href.startsWith(loginUrl), { waitUntil: 'commit' });
  }
  if (page.url().startsWith(target.callback)) {
    await page.locator('#submission_complete').waitFor({ state: 'attached', timeout: 30_000 });
  }
  await page.close();
}

async function runTest(planId: string, name: string, variant: unknown): Promise<Outcome> {
  await target.beforeTest();
  const { id } = z.object({ id: z.string() }).parse(
    await call('post', 'runner', { params: { test: name, plan: planId, variant: JSON.stringify(variant ?? {}) } }),
  );
  // Some tests need a browser that has never signed in, so each one gets its own.
  const context = await browser.newContext({ ignoreHTTPSErrors: !flags.official });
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

async function runPlan(planName: string, variant: object, config: object) {
  const plan = planSchema.parse(
    await call('post', 'plan', {
      params: { planName, variant: JSON.stringify(variant) },
      data: config,
    }),
  );
  const outcomes: Outcome[] = [];
  for (const { testModule, variant: moduleVariant } of plan.modules) {
    if (only.length > 0 && !only.includes(testModule)) continue;
    const attempt = () =>
      runTest(plan.id, testModule, moduleVariant).catch(
        (error: unknown): Outcome => ({ test: testModule, result: 'ERROR', notes: [String(error)] }),
      );
    let outcome = await attempt();
    // An error means this script or the network broke. A failed test is never repeated.
    if (outcome.result === 'ERROR') {
      console.log(`Repeating ${testModule}: ${outcome.notes.join(' ')}`);
      outcome = await attempt();
    }
    outcomes.push(outcome);
    console.log([`${outcome.result.padEnd(8)} ${testModule}`, ...outcome.notes].join('\n           '));
  }
  return { plan: planName, url: `${target.suite}plan-detail.html?plan=${plan.id}`, outcomes };
}

try {
  await call('get', 'currentuser');
  const client = (id: ClientId) => ({ client_id: id, client_secret: target.secrets[id] });
  const config = {
    alias: target.alias,
    description: target.description,
    server: {
      discoveryUrl: `${target.provider}/.well-known/openid-configuration`,
      login_hint: TEST_USER,
    },
    client: client('conformance-1'),
    client2: client('conformance-2'),
    client_secret_post: client('conformance-post'),
  };
  const plans = [
    await runPlan('oidcc-basic-certification-test-plan', { server_metadata: 'discovery', client_registration: 'static_client' }, config),
    await runPlan('oidcc-config-certification-test-plan', {}, config),
  ];
  await mkdir(RESULTS_DIR, { recursive: true });
  await writeFile(new URL(flags.official ? 'official.json' : 'latest.json', RESULTS_DIR), `${JSON.stringify(plans, null, 2)}\n`);
  const bad = plans.flatMap(({ outcomes }) => outcomes).filter(({ result }) => !['PASSED', 'WARNING', 'REVIEW', 'SKIPPED'].includes(result));
  for (const { plan, url, outcomes } of plans) console.log(`${plan}: ${outcomes.length} tests, details at ${url}`);
  process.exitCode = bad.length > 0 ? 1 : 0;
} finally {
  await Promise.all([browser.close(), api.dispose(), target.close()]);
}

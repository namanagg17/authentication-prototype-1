/* global __ENV, __VU, open */
// Every virtual user keeps rotating its own refresh token, as a real app would.
// See load/README.md. No emails are sent.
import encoding from 'k6/encoding';
import http from 'k6/http';
import { check, fail } from 'k6';

const seed = JSON.parse(open(__ENV.SEED_FILE));
const authorization = `Basic ${encoding.b64encode(`${seed.clientId}:${seed.secret}`)}`;

export const options = {
  scenarios: {
    refresh: { executor: 'constant-vus', vus: Number(__ENV.VUS || 20), duration: __ENV.DURATION || '60s' },
  },
  thresholds: { http_req_failed: ['rate<0.001'], checks: ['rate>0.999'] },
};

let token;

export default function refresh() {
  token = token || seed.tokens[__VU - 1];
  if (!token) fail('Seed at least as many tokens as virtual users');
  const response = http.post(
    `${__ENV.ISSUER}/token`,
    { grant_type: 'refresh_token', refresh_token: token },
    { headers: { Authorization: authorization } },
  );
  const next = response.status === 200 ? response.json('refresh_token') : undefined;
  check(response, { 'got a new refresh token': () => Boolean(next) });
  token = next || token;
}

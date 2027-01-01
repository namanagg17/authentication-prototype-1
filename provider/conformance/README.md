# Conformance tests

Runs the [OpenID Foundation's conformance suite](https://gitlab.com/openid/conformance-suite) on your machine, with a real headless Chrome doing the sign-ins. The same run happens in GitHub Actions on every change.

```bash
npm run conformance:up
```

```bash
npm run conformance
```

```bash
npm run conformance:down
```

To run one test, add its name: `npm run conformance -- oidcc-server`. The suite's own pages, with full logs, are at the address printed at the end. Your browser will warn about its self-signed certificate.

## Results

The live site, on certification.openid.net with suite v5.3.7, 1 January 2027. Local runs give the same numbers.

| Plan | Passed | Warning | Review | Skipped | Failed |
|---|---|---|---|---|---|
| Basic OP | 24 | 3 | 4 | 4 | 0 |
| Config OP | 1 | 0 | 0 | 0 | 0 |

![The official results page: 24 passed, 3 warnings, 4 for review, 4 skipped](official-results.jpg)

**Warnings** are about optional features:

| Test | Why |
|---|---|
| `oidcc-scope-profile` | Only `name` is returned. The service doesn't store birthdays, photos and so on. |
| `oidcc-ensure-request-with-acr-values-succeeds` | No `acr` claim, because the service doesn't rate how strong a sign-in was. |
| `oidcc-claims-essential` | The `claims` parameter isn't supported, and discovery says so. |

**Review** means a person must look at a screenshot. The script uploads them: two show the second sign-in page, two show the error for an unregistered address.

**Skipped** tests cover the `address` and `phone` scopes and request objects, which discovery doesn't offer.

## Repeat the official run

Needs the deployed site.

1. Sign in at https://www.certification.openid.net and create a temporary token on its Tokens page.
2. Sign in to AWS, then run this. Paste the token when it waits for input; nothing is shown.

```bash
read -rs CONFORMANCE_TOKEN && export CONFORMANCE_TOKEN && AWS_REGION=ap-south-1 ISSUER=https://auth.example.com EC2_INSTANCE=i-... npm run conformance -- --official
```

It creates three test clients and a test account on the live site, signs in with a passkey made for the run, and removes all of them at the end. If it is interrupted, the next run removes them. It takes about 10 minutes, because it waits whenever it reaches the live sign-in limit.

Passing means the service "passes the conformance tests". It is not "OpenID Certified", which is a separate paid submission.

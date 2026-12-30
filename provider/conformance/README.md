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

Suite v5.3.6, 30 December 2026, run locally:

| Plan | Passed | Warning | Review | Skipped | Failed |
|---|---|---|---|---|---|
| Basic OP | 24 | 3 | 4 | 4 | 0 |
| Config OP | 1 | 0 | 0 | 0 | 0 |

**Warnings** are about optional features:

| Test | Why |
|---|---|
| `oidcc-scope-profile` | Only `name` is returned. The service doesn't store birthdays, photos and so on. |
| `oidcc-ensure-request-with-acr-values-succeeds` | No `acr` claim, because the service doesn't rate how strong a sign-in was. |
| `oidcc-claims-essential` | The `claims` parameter isn't supported, and discovery says so. |

**Review** means a person must look at a screenshot. The script uploads them: two show the second sign-in page, two show the error for an unregistered address.

**Skipped** tests cover the `address` and `phone` scopes and request objects, which discovery doesn't offer.

## The official run

Needs the deployed site.

1. Register three clients: two for `client_secret_basic` and one for `client_secret_post`. Use `--no-pkce` and the redirect address `https://www.certification.openid.net/test/a/<ALIAS>/callback`.
2. Run the Basic OP and Config OP plans at https://www.certification.openid.net with those clients.
3. Save the results page, then delete the three clients. The logs can contain their secrets.

Passing means the service "passes the conformance tests". It is not "OpenID Certified", which is a separate paid submission.

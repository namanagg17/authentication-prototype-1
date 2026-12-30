# Load test

Measures `/token`: every virtual user keeps rotating its own refresh token. No emails are sent.

Run [k6](https://grafana.com/docs/k6/latest/set-up/install-k6/) on a **different machine** from the server. Otherwise the two compete for the same processor and the numbers mean nothing.

1. On the server, create the tokens. The accounts delete themselves after two hours.

   ```bash
   docker compose run --rm -T app node dist/cli/seed-load-test.js 50 > seed.json
   ```

2. Copy `seed.json` to the other machine, then:

   ```bash
   k6 run -e ISSUER=https://auth.example.com -e SEED_FILE=$PWD/seed.json -e VUS=50 load/refresh.js
   ```

3. Repeat with more virtual users until p95 latency climbs. Watch `docker stats` to see what runs out first.
4. Delete `seed.json`. A seed works once, because the tokens rotate.

| Date | Server | Virtual users | Requests/sec | p95 | Bottleneck |
|---|---|---|---|---|---|
| Not measured on the server yet | | | | | |

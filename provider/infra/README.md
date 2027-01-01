# Deploy to AWS

One small server, its backups and alarms, and deploys from GitHub. [aws.yml](aws.yml) passes `cfn-lint`, and the production containers were run locally, but **the template has not been run on AWS yet**. Expect to fix something the first time.

Do these once, from the `provider/` folder. Steps 1 to 4 need you: they involve your identity and passwords.

1. **Get a domain.** One you own works, and so does a free name from [DuckDNS](https://www.duckdns.org), such as `name.duckdns.org`. Choose carefully: passkeys are tied to it, and changing it breaks them all.
2. **Create a mailbox that only sends the codes.** With Gmail, turn on 2-Step Verification and create an app password. Don't use the mailbox your AWS account belongs to: the server holds this password.
3. **Open an AWS account** and sign in with `aws login`. Either [sign-up option](https://docs.aws.amazon.com/accounts/latest/reference/sign-up-for-aws.html) should work. With the newer one, AWS picks the region from your address. With the advanced one, turn on MFA for the root user and create an administrator user for daily work. On the free plan, AWS closes the account after six months or when the credits run out.
4. **Create the secrets.** They go to Parameter Store, encrypted, and are never shown. The script asks for the app password.

   ```bash
   infra/create-secrets.sh
   ```

5. **Look up the server image.** Keep this ID for later updates: a different one replaces the server.

   ```bash
   aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text
   ```

6. **Create everything.** Replace the five values.

   ```bash
   aws cloudformation deploy --stack-name oidc-provider --template-file infra/aws.yml --capabilities CAPABILITY_IAM --parameter-overrides Domain=example.com EmailFrom=codes@gmail.com AlertEmail=you@example.com ContactEmail=hello@example.com ImageId=ami-...
   ```

7. **Read the outputs.**

   ```bash
   aws cloudformation describe-stacks --stack-name oidc-provider --query 'Stacks[0].Outputs'
   ```

   - Point `auth`, `demo-a` and `demo-b` on your domain at `ServerAddress`. On DuckDNS, set the name's IP once; it covers all three.
   - In the GitHub repository, under Settings, Secrets and variables, Actions, Variables, add `AWS_REGION`, `ISSUER` (`https://auth.<domain>`), `AWS_DEPLOY_ROLE`, `ECR_REPOSITORY`, `EC2_INSTANCE` and `DEPLOY_DOCUMENT`. None of them is secret.
   - Confirm the alert subscription email from AWS.

8. **Deploy:** push to `main`, or re-run the latest Provider workflow.

To change the app password later, delete the old one with `aws ssm delete-parameter --name /oidc/smtp-password`, run the script again and deploy.

If AWS refuses the GitHub role, compare the `sub` value in the CloudTrail event with the one in `DeployRole`.

## Everyday tasks

Get a shell. There is no SSH.

```bash
aws ssm start-session --target INSTANCE_ID
```

| Task | How |
|---|---|
| Logs | CloudWatch, log group `/oidc-provider` |
| Backup now | `sudo systemctl start oidc-backup` on the server. It also runs nightly and before each deploy. |
| Test a backup | Download one from S3 with your own AWS login (the server can't read them), then `deploy/restore-check.sh FILE.dump` |
| Roll back | Revert the commit and push. A deploy that isn't healthy goes back by itself. |

Deleting the stack keeps the server and the backups, so remove those by hand if you mean it.

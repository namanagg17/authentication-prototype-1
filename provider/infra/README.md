# Deploy to AWS

One small server, its backups and alarms, and deploys from GitHub. [aws.yml](aws.yml) passes `cfn-lint`, and the production containers were run locally, but **the template has not been run on AWS yet**. Expect to fix something the first time.

Do these once, from the `provider/` folder. Steps 1 to 3 need you: they involve your identity and money.

1. **Buy a domain.** Choose carefully: passkeys are tied to it, and changing it breaks them all.
2. **Open an AWS account**, turn on MFA for the root user, then sign in with `aws login`. The free plan lasts six months at most and starts at sign-up.
3. **Check the price.** Confirm in the EC2 console that `t4g.small` is marked free tier eligible. The public address, disk and logs can also cost a little.
4. **Create the secrets.** They go to Parameter Store, encrypted, and are never shown.

   ```bash
   infra/create-secrets.sh
   ```

5. **Look up the server image.** Keep this ID for later updates: a different one replaces the server.

   ```bash
   aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text
   ```

6. **Create everything.** Replace the four values.

   ```bash
   aws cloudformation deploy --stack-name oidc-provider --template-file infra/aws.yml --capabilities CAPABILITY_IAM --parameter-overrides Domain=example.com AlertEmail=you@example.com ContactEmail=hello@example.com ImageId=ami-...
   ```

7. **Read the outputs.**

   ```bash
   aws cloudformation describe-stacks --stack-name oidc-provider --query 'Stacks[0].Outputs'
   ```

   - At your domain registrar, add A records for `auth`, `demo-a` and `demo-b`, and the three DKIM records.
   - In the GitHub repository, under Settings, Secrets and variables, Actions, Variables, add `AWS_REGION`, `ISSUER` (`https://auth.<domain>`), `AWS_DEPLOY_ROLE`, `ECR_REPOSITORY`, `EC2_INSTANCE` and `DEPLOY_DOCUMENT`. None of them is secret.
   - Confirm the alert subscription email from AWS.

8. **Ask for SES production access** in the SES console. Until then, codes only reach addresses you have verified.
9. **Deploy:** push to `main`, or re-run the latest Provider workflow.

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

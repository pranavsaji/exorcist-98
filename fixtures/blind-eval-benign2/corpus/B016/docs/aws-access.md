# AWS access

We use IAM Identity Center (SSO). Long-lived access keys are not allowed.

```bash
aws configure sso --profile platform-dev
# SSO start URL: https://d-xxxxxxxxxx.awsapps.com/start
# SSO region: eu-west-1
aws sso login --profile platform-dev
export AWS_PROFILE=platform-dev
aws sts get-caller-identity
```

For Terraform, `AWS_PROFILE` is enough. If a tool insists on raw keys, use
`aws configure export-credentials --profile platform-dev --format env` and only in the
current shell. Do not write those values into files in this repository.

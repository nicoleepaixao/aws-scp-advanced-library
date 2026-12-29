# KMS encryption required

![require-kms](../../docs/policies/require-kms.svg)

File: [`require-kms.json`](require-kms.json)

Secrets need a customer managed key and S3 uploads cannot ask for SSE-S3. Platform roles are exempt.

## How it works

| Statement | Actions denied |
|---|---|
| `RequireCustomerKeyForSecrets` | `secretsmanager:CreateSecret` |
| `DenyS3UploadsWithoutKms` | `s3:PutObject` |

## Watch out

- Some log deliveries to S3 use SSE-S3 (ALB access logs, for example): keep those buckets in an account without this policy.

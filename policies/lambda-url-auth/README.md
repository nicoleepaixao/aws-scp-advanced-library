# Authenticated Lambda function URLs

![lambda-url-auth](../../docs/policies/lambda-url-auth.svg)

File: [`require-lambda-url-auth.json`](require-lambda-url-auth.json)

Lambda function URLs must use IAM authentication. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `RequireIamAuthOnFunctionUrls` | `lambda:CreateFunctionUrlConfig`, `lambda:UpdateFunctionUrlConfig` |

## Watch out

- Public webhooks must move behind API Gateway or a load balancer, or use an exempt role.

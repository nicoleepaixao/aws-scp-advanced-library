# No resource sharing outside the organization

![external-sharing](../../docs/policies/external-sharing.svg)

File: [`deny-external-resource-sharing.json`](deny-external-resource-sharing.json)

AWS RAM shares cannot allow principals from outside the organization. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyExternalResourceShares` | `ram:CreateResourceShare`, `ram:UpdateResourceShare` |

## Watch out

- Resource policies (S3, KMS, SQS) can still grant cross account access: review them with IAM Access Analyzer.

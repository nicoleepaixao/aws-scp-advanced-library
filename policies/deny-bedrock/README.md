# Block Amazon Bedrock

![deny-bedrock](../../docs/policies/deny-bedrock.svg)

File: [`deny-bedrock.json`](deny-bedrock.json)

Models cannot be invoked, customized or provisioned. Platform roles are exempt.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyBedrockModelUse` | `bedrock:InvokeModel*`, `bedrock:CreateModelInvocationJob`, `bedrock:CreateModelCustomizationJob`, `bedrock:CreateProvisionedModelThroughput` |

## Watch out

- Attach only to OUs that are not allowed to use generative AI.
- The Converse APIs are authorized by the InvokeModel actions, so they are blocked too.

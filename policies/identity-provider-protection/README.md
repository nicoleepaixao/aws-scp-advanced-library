# Identity provider protection

![identity-provider-protection](../../docs/policies/identity-provider-protection.svg)

File: [`protect-identity-providers.json`](protect-identity-providers.json)

SAML and OpenID Connect providers can only be managed by platform roles. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `ProtectIdentityProviders` | `iam:CreateSAMLProvider`, `iam:UpdateSAMLProvider`, `iam:DeleteSAMLProvider`, `iam:CreateOpenIDConnectProvider`, `iam:DeleteOpenIDConnectProvider`, `iam:UpdateOpenIDConnectProviderThumbprint`, `iam:AddClientIDToOpenIDConnectProvider` |

## Watch out

- EKS IRSA and CI federation create OpenID Connect providers: give the pipeline an exempt role or create them centrally.

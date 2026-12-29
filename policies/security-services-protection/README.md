# Detection services protection

![security-services-protection](../../docs/policies/security-services-protection.svg)

File: [`protect-security-services.json`](protect-security-services.json)

IAM Access Analyzer, Macie, Inspector and Detective cannot be turned off. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `ProtectDetectionServices` | `access-analyzer:DeleteAnalyzer`, `macie2:DisableMacie`, `macie2:DisableOrganizationAdminAccount`, `inspector2:Disable`, `inspector2:DisableDelegatedAdminAccount`, `detective:DeleteGraph`, `detective:DisassociateMembership` |

## Watch out

- CloudTrail, Config, GuardDuty and Security Hub are covered by iam-lockdown.

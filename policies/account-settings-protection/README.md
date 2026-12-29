# Account settings protection

![account-settings-protection](../../docs/policies/account-settings-protection.svg)

File: [`protect-account-settings.json`](protect-account-settings.json)

Accounts cannot be closed and their contacts and enabled Regions cannot be changed. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `ProtectAccountSettings` | `account:CloseAccount`, `account:PutContactInformation`, `account:PutAlternateContact`, `account:DeleteAlternateContact`, `account:EnableRegion`, `account:DisableRegion` |

## Watch out

- Security notices from AWS go to these contacts, which is why they are protected.

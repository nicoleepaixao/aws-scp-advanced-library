# KMS key protection

![kms-key-protection](../../docs/policies/kms-key-protection.svg)

File: [`protect-kms-keys.json`](protect-kms-keys.json)

Keys cannot be disabled, scheduled for deletion or lose automatic rotation. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `ProtectKmsKeys` | `kms:DisableKey`, `kms:ScheduleKeyDeletion`, `kms:DisableKeyRotation`, `kms:DeleteImportedKeyMaterial` |

## Watch out

- Destroying test environments that create keys needs an exempt role.
- A deleted key makes its data unreadable forever, which is why this is protected.

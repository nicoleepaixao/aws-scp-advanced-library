# Backup protection

![backup-protection](../../docs/policies/backup-protection.svg)

File: [`protect-backups.json`](protect-backups.json)

Backup vaults, recovery points and plans cannot be deleted or weakened. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `ProtectBackups` | `backup:DeleteBackupVault`, `backup:DeleteRecoveryPoint`, `backup:DeleteBackupPlan`, `backup:DeleteBackupSelection`, `backup:DeleteBackupVaultLockConfiguration`, `backup:DeleteBackupVaultAccessPolicy`, `backup:PutBackupVaultAccessPolicy`, `backup:UpdateRecoveryPointLifecycle` |

## Watch out

- Ransomware deletes backups first. Add AWS Backup Vault Lock for protection that even the platform roles cannot remove.

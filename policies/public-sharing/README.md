# No public snapshots or images

![public-sharing](../../docs/policies/public-sharing.svg)

File: [`deny-public-sharing.json`](deny-public-sharing.json)

EBS snapshots and AMIs cannot be shared with everyone and the public access blocks cannot be turned off. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyPublicImagesAndSnapshots` | `ec2:ModifyImageAttribute`, `ec2:ModifySnapshotAttribute` |
| `ProtectBlockPublicAccess` | `ec2:DisableImageBlockPublicAccess`, `ec2:DisableSnapshotBlockPublicAccess` |

## Watch out

- Sharing with specific account ids stays allowed.

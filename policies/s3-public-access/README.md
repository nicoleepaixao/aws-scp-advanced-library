# S3 public access protection

![s3-public-access](../../docs/policies/s3-public-access.svg)

File: [`protect-s3-public-access.json`](protect-s3-public-access.json)

Account level Block Public Access cannot be changed and objects or buckets cannot receive public ACLs. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `ProtectAccountBlockPublicAccess` | `s3:PutAccountPublicAccessBlock` |
| `DenyPublicAcls` | `s3:CreateBucket`, `s3:PutBucketAcl`, `s3:PutObject`, `s3:PutObjectAcl` |

## Watch out

- Turn on account level Block Public Access before attaching: this policy freezes whatever is set.
- Bucket policies can still grant public access where Block Public Access is off.

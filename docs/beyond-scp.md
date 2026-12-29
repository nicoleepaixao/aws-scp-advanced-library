# Beyond SCPs

An SCP only sees the condition keys a service publishes. These risks need another control.

| Risk | Why an SCP cannot stop it | Control |
|---|---|---|
| Security group open to the internet on port 22 or 3389 | Ports and source addresses are not condition keys of `ec2:AuthorizeSecurityGroupIngress` | AWS Config rule `restricted-ssh` with automatic remediation, or AWS Firewall Manager; use Session Manager instead of SSH |
| Public S3 bucket through a bucket policy | The policy document is not a condition key | Account level S3 Block Public Access |
| Resource left without encryption before the policy existed | SCPs act on new requests only | AWS Config rules `encrypted-volumes` and `rds-storage-encrypted` |
| No CloudTrail trail at all | SCPs can protect a trail, not create one | Organization trail created from the management account |
| IMDSv1 on running instances | SCPs act on new requests only | `aws ec2 modify-instance-metadata-defaults` and fix existing instances |

None of these controls was deployed or tested as part of this repository.

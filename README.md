<div align="center">

# AWS SCP Advanced Library

[![CI](https://github.com/nicoleepaixao/aws-scp-advanced-library/actions/workflows/ci.yml/badge.svg)](https://github.com/nicoleepaixao/aws-scp-advanced-library/actions/workflows/ci.yml)
![AWS Organizations](https://img.shields.io/badge/AWS-Organizations-232F3E?logo=amazonwebservices&logoColor=white)
![Python](https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

**[Implementation guide (PDF)](docs/implementation-guide.pdf)**

</div>

---

## Overview

Service control policies (SCPs) for AWS Organizations, validated by IAM Access Analyzer and covered by automated tests that simulate what each one blocks and what it must keep working.

---

## Architecture

![Architecture](docs/arquitetura.en.svg)

- **Member account request:** evaluated against every SCP above the account.
- **Deny lists:** attached next to the default `FullAWSAccess` policy.
- **Platform roles:** `OrganizationAccountAccessRole`, `AWSControlTowerExecution` and `break-glass-admin` are exempt where it makes sense, so the platform team can always recover an account.

---

## Key Information

| Item | Value |
|---|---|
| Policies | 24 |
| Scope | AWS Organizations member accounts |
| Automated tests | 105 |
| Real account run | November 2026, 19 of 19 checks as expected, 5 policies |

---

## Tech Stack

| Technology | Why |
|---|---|
| SCP (JSON) | The guardrail AWS Organizations enforces |
| pytest and a small evaluator | Shows what each policy denies without touching AWS |
| IAM Access Analyzer | Validates the policy grammar |
| GitHub Actions | Runs the tests on every push |

---

## Getting Started

### 1. Create the policy

```bash
# minified, because the CLI counts whitespace
aws organizations create-policy \
  --name region-restriction \
  --type SERVICE_CONTROL_POLICY \
  --description "Only us-east-1 and sa-east-1" \
  --content "$(jq -c . policies/region-restriction/deny-non-approved-regions.json)"
```

### 2. Attach it to a sandbox OU

```bash
aws organizations attach-policy --policy-id p-xxxxxxxx --target-id ou-xxxx-xxxxxxxx
```

### 3. Watch, then expand

Roll out one policy at a time and watch CloudTrail for `AccessDenied` with `explicit deny in a service control policy` before moving to production OUs.

---

## Running Tests

```bash
pip install pytest
pytest
```

- `tests/test_structure.py`: valid SCP syntax (version, unique Sids, deny only, no `Principal`) and the 10,240 character quota when minified.
- `tests/test_behavior.py`: scenarios run against `tests/scp_eval.py`, for example "an instance without the `environment` tag is denied".

Before publishing a change, also run IAM Access Analyzer:

```bash
for f in policies/*/*.json; do
  aws accessanalyzer validate-policy --policy-type SERVICE_CONTROL_POLICY \
    --policy-document "file://$f" --query 'findings[].[findingType,issueCode]' --output text
done
```

The evaluator covers only the condition operators used here. A passing test shows the policy logic is right; it does not replace a rollout in a sandbox OU.

### Validated in a real AWS account

`scripts/real-account-test.sh` attaches each policy to a sandbox member account, one at a time, as a role that is **not** exempt. Every call is a `--dry-run` or targets a resource that does not exist, so it creates nothing and costs nothing. It first runs the checks with no test policy attached, to prove each denial comes from the SCP.

Last run: November 2026, `us-east-1`. **19 of 19 checks as expected**, every test policy and role deleted at the end.

| Policy | Denied | Still allowed |
|---|---|---|
| region-restriction | EC2 in `eu-west-1` | EC2 in `us-east-1`, IAM (global) |
| iam-lockdown | create IAM user, change `OrganizationAccountAccessRole`, stop CloudTrail | change a regular role |
| require-encryption | unencrypted EBS volume, disable EBS default encryption | encrypted EBS volume |
| tag-enforcement | EC2 without the required tags | EC2 with `owner`, `cost-center`, `environment` |
| imdsv2-enforcement | EC2 with IMDSv1 | EC2 with IMDSv2 and hop limit 2 |

### Policies added in December 2026

These were tested on a real account in a different way: each document was attached as an inline deny policy to a temporary administrator role, not as an SCP through AWS Organizations. An explicit deny is evaluated the same way, but this does not replace a rollout in a sandbox OU.

| Result | Policies |
|---|---|
| Denied what was tested | `kms-key-protection`, `network-logging-protection`, `external-sharing`, `lambda-url-auth`, `security-services-protection`, `backup-protection`, `identity-provider-protection`, `no-internet-access`, `require-gp3`, `deny-public-database`, `deny-public-ip`, `deny-bedrock`, `private-eks-endpoint`, `restrict-instance-types`, `require-kms` (S3 statement only) |
| Partly tested | `public-sharing`: image block public access is denied; the snapshot statement is not proven |
| Not proven | `s3-public-access`: the request was already refused without the policy |
| Not tested on AWS | `account-settings-protection`, the Secrets Manager statement of `require-kms` |
| Partly tested on AWS | `geo-restriction`: IAM policy simulator with sample addresses (Brazil and US allowed; China, Russia, Germany and North Korea blocked; one address from an Asian range passed, as expected from a coarse filter) and a temporary role for allow and deny. Not attached through AWS Organizations |

---

## Project Structure

```
aws-scp-advanced-library/
├── policies/       one folder per policy: JSON and README
├── tests/          structure and behaviour tests
├── automation/     Lambda and Terraform that update geo-restriction
├── scripts/        real account test
└── docs/           implementation guide, diagrams and study notes
```

---

## Features

| Policy | What it enforces | Size (minified) |
|---|---|---|
| [region-restriction](policies/region-restriction/) | Only `us-east-1` and `sa-east-1`; global services keep working | 1,094 |
| [iam-lockdown](policies/iam-lockdown/) | No IAM users or access keys, protected platform roles, audit services cannot be turned off, no leaving the organization, no root user | 2,012 |
| [require-encryption](policies/require-encryption/) | TLS for S3, approved S3 encryption, encrypted EBS, RDS and EFS | 1,213 |
| [tag-enforcement](policies/tag-enforcement/) | `owner`, `cost-center` and `environment` on EC2, EBS, RDS and Lambda | 1,606 |
| [imdsv2-enforcement](policies/imdsv2-enforcement/) | IMDSv2 and hop limit 2 on new instances | 439 |
| [geo-restriction](policies/geo-restriction/) | Coarse block of requests from outside Brazil and the US, with an [optional updater Lambda](automation/geo-updater/src/geo_updater.py) | 10,237 |
| [s3-public-access](policies/s3-public-access/) | Account level Block Public Access cannot be changed and objects or buckets cannot receive public ACLs | 583 |
| [kms-key-protection](policies/kms-key-protection/) | Keys cannot be disabled, scheduled for deletion or lose automatic rotation | 394 |
| [network-logging-protection](policies/network-logging-protection/) | VPC Flow Logs cannot be deleted and the EC2 serial console cannot be enabled | 610 |
| [public-sharing](policies/public-sharing/) | EBS snapshots and AMIs cannot be shared with everyone and the public access blocks cannot be turned off | 570 |
| [external-sharing](policies/external-sharing/) | AWS RAM shares cannot allow principals from outside the organization | 414 |
| [lambda-url-auth](policies/lambda-url-auth/) | Lambda function URLs must use IAM authentication | 433 |
| [security-services-protection](policies/security-services-protection/) | IAM Access Analyzer, Macie, Inspector and Detective cannot be turned off | 522 |
| [account-settings-protection](policies/account-settings-protection/) | Accounts cannot be closed and their contacts and enabled Regions cannot be changed | 467 |
| [backup-protection](policies/backup-protection/) | Backup vaults, recovery points and plans cannot be deleted or weakened | 564 |
| [identity-provider-protection](policies/identity-provider-protection/) | SAML and OpenID Connect providers can only be managed by platform roles | 532 |
| [no-internet-access](policies/no-internet-access/) | No internet gateway, egress only gateway or Global Accelerator can be created | 455 |
| [require-gp3](policies/require-gp3/) | New volumes cannot be gp2, io1 or standard | 418 |
| [deny-public-database](policies/deny-public-database/) | RDS instances cannot be created, restored or changed to publicly accessible | 418 |
| [deny-public-ip](policies/deny-public-ip/) | Instances cannot be launched asking for a public IP address | 400 |
| [deny-bedrock](policies/deny-bedrock/) | Models cannot be invoked, customized or provisioned | 438 |
| [require-kms](policies/require-kms/) | Secrets need a customer managed key and S3 uploads cannot ask for SSE-S3 | 720 |
| [private-eks-endpoint](policies/private-eks-endpoint/) | EKS clusters cannot enable the public API endpoint | 390 |
| [restrict-instance-types](policies/restrict-instance-types/) | Accelerated, metal and very large instances cannot be launched | 450 |

Some risks cannot be stopped by an SCP, such as an open SSH port: see [beyond SCPs](docs/beyond-scp.md). AWS limits how many SCPs can be attached to one target, so group statements before a wide rollout.

Study notes: [English](docs/apostila.en.pdf) · [Português](docs/apostila.pdf). References: [SCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html), [syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html), [quotas](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html).

---

## Connect

<div align="center">

[![GitHub](https://img.shields.io/badge/GitHub-nicoleepaixao-181717?style=for-the-badge&logo=github)](https://github.com/nicoleepaixao)
[![Website](https://img.shields.io/badge/Website-nicloud.me-0A66C2?style=for-the-badge)](https://nicloud.me)
[![Substack](https://img.shields.io/badge/Substack-Nicloud-FF6719?style=for-the-badge&logo=substack&logoColor=white)](https://nicoleepaixao.substack.com)

</div>

---

## Disclaimer

Study and portfolio project under the MIT License. Test every policy in a sandbox OU before using it.

Last updated: December 2026

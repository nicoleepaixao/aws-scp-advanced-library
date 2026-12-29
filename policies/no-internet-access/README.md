# No internet access (isolated accounts)

![no-internet-access](../../docs/policies/no-internet-access.svg)

File: [`deny-internet-access.json`](deny-internet-access.json)

No internet gateway, egress only gateway or Global Accelerator can be created. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyInternetGateways` | `ec2:CreateInternetGateway`, `ec2:AttachInternetGateway`, `ec2:CreateEgressOnlyInternetGateway`, `ec2:CreateDefaultVpc`, `globalaccelerator:CreateAccelerator` |

## Watch out

- Only for OUs that must stay private. Attaching it to a general OU stops normal networking.

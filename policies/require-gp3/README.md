# Current generation EBS volumes

![require-gp3](../../docs/policies/require-gp3.svg)

File: [`require-gp3.json`](require-gp3.json)

New volumes cannot be gp2, io1 or standard. Platform roles are exempt.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyOldVolumeTypes` | `ec2:RunInstances`, `ec2:CreateVolume` |

## Watch out

- Many AMIs still declare gp2: set the volume type to gp3 in the launch request or template.

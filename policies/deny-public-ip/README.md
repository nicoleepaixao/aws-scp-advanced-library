# No public IP on new instances

![deny-public-ip](../../docs/policies/deny-public-ip.svg)

File: [`deny-public-ip.json`](deny-public-ip.json)

Instances cannot be launched asking for a public IP address. Platform roles are exempt.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyPublicIpOnLaunch` | `ec2:RunInstances` |

## Watch out

- A launch that omits the option follows the subnet setting: turn off automatic public IPs on subnets too.

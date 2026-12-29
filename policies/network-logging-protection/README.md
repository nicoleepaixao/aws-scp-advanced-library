# Network logging and console protection

![network-logging-protection](../../docs/policies/network-logging-protection.svg)

File: [`protect-network-logging.json`](protect-network-logging.json)

VPC Flow Logs cannot be deleted and the EC2 serial console cannot be enabled. Platform roles are exempt where the statement lists them.

## How it works

| Statement | Actions denied |
|---|---|
| `ProtectFlowLogs` | `ec2:DeleteFlowLogs` |
| `DenyEc2SerialConsole` | `ec2:EnableSerialConsoleAccess` |

## Watch out

- Tearing down a VPC with flow logs needs an exempt role.

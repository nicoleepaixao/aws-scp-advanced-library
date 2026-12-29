# No GPU or very large instances

![restrict-instance-types](../../docs/policies/restrict-instance-types.svg)

File: [`restrict-instance-types.json`](restrict-instance-types.json)

Accelerated, metal and very large instances cannot be launched. Platform roles are exempt.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyExpensiveInstances` | `ec2:RunInstances` |

## Watch out

- Stolen credentials are often used for crypto mining on these types.
- Accounts that train models need an exception.

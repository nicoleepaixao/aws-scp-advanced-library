# No public RDS instances

![deny-public-database](../../docs/policies/deny-public-database.svg)

File: [`deny-public-database.json`](deny-public-database.json)

RDS instances cannot be created, restored or changed to publicly accessible. Platform roles are exempt.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyPublicRds` | `rds:CreateDBInstance`, `rds:ModifyDBInstance`, `rds:RestoreDBInstanceFromDBSnapshot` |

## Watch out

- The rule matches when the request sets the option. Also keep databases in private subnets: a request that omits it follows the subnet group.

# Private EKS API endpoint

![private-eks-endpoint](../../docs/policies/private-eks-endpoint.svg)

File: [`private-eks-endpoint.json`](private-eks-endpoint.json)

EKS clusters cannot enable the public API endpoint. Platform roles are exempt.

## How it works

| Statement | Actions denied |
|---|---|
| `DenyPublicEksEndpoint` | `eks:CreateCluster`, `eks:UpdateClusterConfig` |

## Watch out

- The public endpoint is on by default: set it to false in the request.
- Pipelines and people need a private network path to the cluster.

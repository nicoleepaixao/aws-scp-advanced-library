# Geo restriction: deny API calls from outside Brazil and the US

![geo-restriction](../../docs/policies/geo-restriction.svg)

> [!IMPORTANT]
> This is a coarse filter, not an exact country block. Every Brazilian and US block registered at LACNIC and ARIN is allowed, and about 16% of the addresses of the rest of the world also pass. US addresses registered at RIPE or APNIC can be denied, and every IPv6 request is denied. Test in a sandbox OU first.

File: [`deny-access-from-non-allowed-countries.json`](deny-access-from-non-allowed-countries.json)

Denies any AWS API call whose source IP is not in the allowed list of 270 CIDR blocks (Brazil from LACNIC, the US from ARIN, aggregated into `/13`).

## How it works

`NotIpAddress` on `aws:SourceIp` denies everything that is **not** in the list. Two exceptions keep AWS working:

| Condition | Why |
|---|---|
| `BoolIfExists aws:ViaAWSService = false` | Calls made by an AWS service on your behalf (Lambda to DynamoDB, ECS pulling from ECR) do not carry your IP. Without this, internal calls break. |
| `StringNotLike aws:SourceVpce = vpce-*` | Traffic through a VPC endpoint has no public IP. Without this, everything behind PrivateLink stops. |

Add fixed `/32` addresses (corporate VPN, CI runners) to the list when needed.

## Where the IP blocks come from

[`geo_updater.py`](../../automation/geo-updater/src/geo_updater.py) reads the delegation files of LACNIC and ARIN, keeps the `BR` and `US` entries (32,175 blocks on 29 December 2026) and merges neighbours, cheapest first, until the list fits the 10,240 character quota (600 blocks). It refuses to produce a list that leaves any of those blocks out.

```bash
./generate-country-cidrs.sh
```

Send the policy minified: the indented file is larger than the quota. Platform roles are exempt, so a bad list cannot lock the platform team out.

## Automatic updates

[`automation/geo-updater`](../../automation/geo-updater/) runs the same code in a Lambda function every Monday. It starts in dry run, refuses truncated registry files, holds changes larger than 10% for review and reports by email. Deploy it in the management account or in a delegated administrator:

```bash
cd automation/geo-updater/terraform
terraform init
terraform apply -var policy_id=p-xxxxxxxx -var alert_email=you@example.com
```

Put the corporate VPN in `always_allow`. Set `dry_run=false` only after reading a few reports. The function was tested locally with a fake AWS client; it has not been deployed.

## Limitations

1. **Not exact.** Some addresses from other countries are allowed.
2. **VPN or proxy.** An attacker with an allowed address passes. This reduces the attack surface; it is not authentication.
3. **IPv4 only.** Requests over IPv6 are denied.
4. **Exact control** is only possible with a short list of your own addresses, such as the VPN egress.

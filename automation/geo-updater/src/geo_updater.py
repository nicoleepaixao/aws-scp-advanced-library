"""Keeps the geo-restriction SCP up to date from the official IP registry files.

The full list of Brazilian and US blocks does not fit in an SCP (10,240 characters),
so blocks are merged into larger ones. Every allowed block stays covered; the price
is that some addresses from other countries are allowed too.
"""
import heapq
import ipaddress
import json
import os
import urllib.request

SOURCES = (
    "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
)
COUNTRIES = ("BR", "US")
MAX_CHARS = 10240


def parse(text, countries=COUNTRIES):
    """IPv4 ranges (first, last) allocated or assigned to the given countries."""
    ranges = []
    for line in text.splitlines():
        f = line.split("|")
        if len(f) > 6 and f[1] in countries and f[2] == "ipv4" and f[6] in ("allocated", "assigned"):
            first = int(ipaddress.IPv4Address(f[3]))
            ranges.append((first, first + int(f[4]) - 1))
    return ranges


def exact_blocks(ranges):
    nets = []
    for first, last in ranges:
        nets.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)))
    return list(ipaddress.collapse_addresses(nets))


def _size(net):
    """Characters one block takes in the minified policy: quotes and comma included."""
    return len(str(net)) + 3


def cover(nets, budget):
    """Merge neighbours, cheapest first, until the list takes at most `budget` characters."""
    nodes = {i: n for i, n in enumerate(nets)}
    nxt = {i: i + 1 for i in range(len(nets) - 1)}
    prv = {i + 1: i for i in range(len(nets) - 1)}
    used = sum(_size(n) for n in nets)

    def merge_of(i):
        a, b = nodes[i], nodes[nxt[i]]
        low, high = int(a.network_address), int(b.broadcast_address)
        bits = (low ^ high).bit_length()
        sup = ipaddress.ip_network((low >> bits << bits, 32 - bits))
        absorbed, j = [i, nxt[i]], i
        while j in prv and nodes[prv[j]].subnet_of(sup):
            j = prv[j]
            absorbed.insert(0, j)
        j = nxt[i]
        while j in nxt and nodes[nxt[j]].subnet_of(sup):
            j = nxt[j]
            absorbed.append(j)
        extra = sup.num_addresses - sum(nodes[k].num_addresses for k in absorbed)
        return extra, sup, absorbed

    heap = [(merge_of(i)[0], i) for i in nxt]
    heapq.heapify(heap)
    while used > budget and heap:
        cost, i = heapq.heappop(heap)
        if i not in nodes or i not in nxt:
            continue
        extra, sup, absorbed = merge_of(i)
        if extra > cost:  # stale entry: put it back with the current price
            heapq.heappush(heap, (extra, i))
            continue
        head, tail = absorbed[0], absorbed[-1]
        after = nxt.get(tail)
        for k in absorbed:
            used -= _size(nodes[k])
            if k != head:
                del nodes[k]
                nxt.pop(k, None)
                prv.pop(k, None)
        nodes[head] = sup
        used += _size(sup)
        if after is None:
            nxt.pop(head, None)
        else:
            nxt[head], prv[after] = after, head
        for k in (prv.get(head), head):
            if k is not None and k in nxt:
                heapq.heappush(heap, (merge_of(k)[0], k))
    return [nodes[k] for k in sorted(nodes, key=lambda k: int(nodes[k].network_address))]


def minify(policy):
    return json.dumps(policy, separators=(",", ":"))


def source_ips(policy):
    return policy["Statement"][0]["Condition"]["NotIpAddress"]["aws:SourceIp"]


def build(template, ranges, always_allow=()):
    """Return the policy with a new IP list that fits the quota and covers every range."""
    policy = json.loads(json.dumps(template))
    condition = policy["Statement"][0]["Condition"]["NotIpAddress"]
    fixed = [str(ipaddress.ip_network(c)) for c in always_allow]
    condition["aws:SourceIp"] = fixed
    budget = MAX_CHARS - len(minify(policy))
    exact = exact_blocks(ranges)
    merged = cover(exact, budget)
    condition["aws:SourceIp"] = [str(n) for n in merged] + fixed
    check(policy, exact)
    return policy, exact, merged


def check(policy, exact):
    """Refuse to hand over a policy that is too big or leaves an allowed block out."""
    if len(minify(policy)) > MAX_CHARS:
        raise ValueError(f"policy has {len(minify(policy))} characters, the quota is {MAX_CHARS}")
    allowed = list(ipaddress.collapse_addresses(ipaddress.ip_network(c) for c in source_ips(policy)))
    i = 0
    for block in exact:
        while i < len(allowed) and allowed[i].broadcast_address < block.network_address:
            i += 1
        if i == len(allowed) or not block.subnet_of(allowed[i]):
            raise ValueError(f"{block} would be blocked")


def addresses(cidrs):
    return sum(n.num_addresses for n in ipaddress.collapse_addresses(ipaddress.ip_network(c) for c in cidrs))


def change_ratio(old_cidrs, new_cidrs):
    old = addresses(old_cidrs)
    return abs(addresses(new_cidrs) - old) / old


def download(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read().decode()


def collect(texts, minimum):
    """Parse every file and refuse a truncated or empty one."""
    ranges = []
    for text, floor in zip(texts, minimum):
        found = parse(text)
        if len(found) < floor:
            raise ValueError(f"registry file has {len(found)} ranges, expected at least {floor}")
        ranges.extend(found)
    return ranges


def handler(event, context):
    import boto3

    policy_id = os.environ["POLICY_ID"]
    dry_run = os.environ.get("DRY_RUN", "true").lower() != "false"
    always = [c for c in os.environ.get("ALWAYS_ALLOW", "").split(",") if c]
    minimum = [int(n) for n in os.environ.get("MIN_RANGES", "5000,40000").split(",")]
    max_change = float(os.environ.get("MAX_CHANGE", "0.10"))

    org = boto3.client("organizations", region_name="us-east-1")
    current = json.loads(org.describe_policy(PolicyId=policy_id)["Policy"]["Content"])
    ranges = collect([download(u) for u in SOURCES], minimum)
    policy, exact, merged = build(current, ranges, always)

    old, new = source_ips(current), source_ips(policy)
    report = {"ranges": len(exact), "blocks": len(merged), "characters": len(minify(policy)),
              "changed": sorted(old) != sorted(new), "dry_run": dry_run}
    if report["changed"]:
        report["change_ratio"] = round(change_ratio(old, new), 4)
        if report["change_ratio"] > max_change and not event.get("force"):
            report["result"] = "not applied: the list changed more than MAX_CHANGE, review it"
        elif dry_run:
            report["result"] = "not applied: dry run"
        else:
            org.update_policy(PolicyId=policy_id, Content=minify(policy))
            report["result"] = "updated"
    else:
        report["result"] = "already up to date"

    topic = os.environ.get("TOPIC_ARN")
    if topic and report["result"] != "already up to date":
        boto3.client("sns").publish(TopicArn=topic, Subject="geo-restriction SCP updater", Message=json.dumps(report, indent=2))
    print(json.dumps(report))
    return report


def main(path):
    """Regenerate the policy file of this repository from the registry files."""
    with open(path) as f:
        template = json.load(f)
    ranges = collect([download(u) for u in SOURCES], [5000, 40000])
    policy, exact, merged = build(template, ranges)
    with open(path, "w") as f:
        f.write(json.dumps(policy, indent=2) + "\n")
    print(f"{len(exact)} blocks merged into {len(merged)}, {len(minify(policy))} characters")


if __name__ == "__main__":
    import sys

    main(sys.argv[1])

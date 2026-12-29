"""The geo-restriction updater: nothing allowed may be left out, and the SCP must fit."""
import ipaddress
import random
import sys

import pytest
from scp_eval import ROOT, is_denied, load

sys.path.insert(0, str(ROOT / "automation/geo-updater/src"))
import geo_updater as geo  # noqa: E402

TEMPLATE = load("geo-restriction/deny-access-from-non-allowed-countries.json")


def line(cc, start, count, status="allocated"):
    return f"arin|{cc}|ipv4|{start}|{count}|20200101|{status}|id"


def random_ranges(n=3000, seed=1):
    rnd = random.Random(seed)
    out = []
    for _ in range(n):
        first = rnd.randrange(1 << 24, 223 << 24, 256)
        out.append((first, first + rnd.choice([256, 512, 1024, 4096]) - 1))
    return out


def test_parse_keeps_only_the_wanted_countries_and_statuses():
    text = "\n".join([line("US", "3.0.0.0", 256), line("BR", "200.160.0.0", 768),
                      line("CN", "1.2.0.0", 256), line("US", "4.0.0.0", 256, "reserved")])
    assert len(geo.parse(text)) == 2


def test_block_bigger_than_13_is_kept_whole():
    exact = geo.exact_blocks(geo.parse(line("US", "3.0.0.0", 1 << 24)))
    assert exact == [ipaddress.ip_network("3.0.0.0/8")]


def test_policy_fits_and_covers_every_range():
    ranges = random_ranges()
    policy, exact, merged = geo.build(TEMPLATE, ranges)
    assert len(geo.minify(policy)) <= geo.MAX_CHARS
    assert len(merged) < len(exact)
    for first, last in random.Random(2).sample(ranges, 200):
        for address in (first, last):
            ip = str(ipaddress.IPv4Address(address))
            assert not is_denied(policy, "ec2:RunInstances", context={"aws:SourceIp": ip, "aws:ViaAWSService": "false"}), ip


def test_always_allow_is_kept_exactly():
    policy, _, _ = geo.build(TEMPLATE, random_ranges(), ["198.51.100.7/32"])
    assert "198.51.100.7/32" in geo.source_ips(policy)


def test_address_outside_every_block_is_denied():
    policy, _, _ = geo.build(TEMPLATE, [(int(ipaddress.IPv4Address("3.0.0.0")), int(ipaddress.IPv4Address("3.255.255.255")))])
    assert is_denied(policy, "ec2:RunInstances", context={"aws:SourceIp": "110.1.1.1", "aws:ViaAWSService": "false"})


def test_truncated_registry_file_is_refused():
    with pytest.raises(ValueError):
        geo.collect([line("US", "3.0.0.0", 256)], [1000])


def test_check_refuses_a_list_that_blocks_an_allowed_range():
    policy, _, _ = geo.build(TEMPLATE, [(0x03000000, 0x030000FF)])
    with pytest.raises(ValueError):
        geo.check(policy, [ipaddress.ip_network("8.8.8.0/24")])


def test_change_ratio():
    assert geo.change_ratio(["10.0.0.0/24"], ["10.0.0.0/23"]) == 1.0


class FakeOrg:
    def __init__(self, policy):
        self.policy, self.updates = policy, []

    def describe_policy(self, PolicyId):
        return {"Policy": {"Content": geo.minify(self.policy)}}

    def update_policy(self, PolicyId, Content):
        self.updates.append(Content)


def run(monkeypatch, current, registry, **env):
    org = FakeOrg(current)
    monkeypatch.setitem(sys.modules, "boto3", type("B", (), {"client": staticmethod(lambda *a, **k: org)}))
    monkeypatch.setattr(geo, "download", lambda url: registry)
    for key, value in {"POLICY_ID": "p-test", "MIN_RANGES": "1,1", **env}.items():
        monkeypatch.setenv(key, value)
    return geo.handler({}, None), org


CURRENT, _, _ = geo.build(TEMPLATE, [(0x03000000, 0x03FFFFFF)])
GROWN = line("US", "3.0.0.0", (1 << 24) + 65536)


def test_handler_dry_run_is_the_default(monkeypatch):
    report, org = run(monkeypatch, CURRENT, GROWN)
    assert report["changed"] and org.updates == []


def test_handler_updates_when_dry_run_is_off(monkeypatch):
    report, org = run(monkeypatch, CURRENT, GROWN, DRY_RUN="false", MAX_CHANGE="100")
    assert report["result"] == "updated" and len(org.updates) == 1


def test_handler_holds_a_big_change_for_review(monkeypatch):
    report, org = run(monkeypatch, CURRENT, line("US", "3.0.0.0", 256), DRY_RUN="false")
    assert report["result"].startswith("not applied") and org.updates == []

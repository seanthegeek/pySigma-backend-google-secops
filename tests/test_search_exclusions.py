"""Exclusions in UDM searches look at all of a field's values (#199).

A UDM search tests a condition on one value of a field at a time, != and NOT net.ip_in_range_cidr(...) included, so an
event with an excluded value and another one would still be found. With "all" in front of the field name, every value
has to meet the condition
(https://docs.cloud.google.com/chronicle/docs/investigation/udm-search-best-practices). SecOps doesn't accept "all" in
front of a grouped field such as ip, so an exclusion on one is written for each of its member fields.

tests/test_repeated_fields.py has each kind of value on repeated fields in both formats, and random rules.
"""

import ipaddress
import itertools
import random
import re

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.backends.secops.secops import _network_pattern
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from sigma.types import SigmaCIDRExpression
from tests.query_oracle import Event, Scalar, UnsupportedQuery, compile_query, disagreements

RULE = """
title: Exclusion
logsource: {{{logsource}}}
detection:
    sel:
        {sel}
    other:
        principal.hostname: h
    condition: {condition}
"""
OTHER = 'principal.hostname = "h" nocase'


def _collection(sel: str, condition: str, logsource: str = "product: nosuchproduct") -> SigmaCollection:
    return SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition, logsource=logsource))


def _search(sel: str, condition: str = "not sel", logsource: str = "product: nosuchproduct") -> str:
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(_collection(sel, condition, logsource))
    return query


# The member fields of each grouped field, with "all " in front of those that can hold several values. They are written
# out here, so that a change in the bundled schema shows up.
MEMBERS: dict[str, list[str]] = {
    "domain": [
        "all about.administrative_domain",
        "all about.asset.network_domain",
        "all network.dns.questions.name",
        "network.dns_domain",
        "principal.administrative_domain",
        "principal.asset.network_domain",
        "target.administrative_domain",
        "target.asset.hostname",
        "target.asset.network_domain",
        "target.hostname",
    ],
    "email": [
        "all intermediary.user.email_addresses",
        "network.email.from",
        "all network.email.to",
        "all principal.user.email_addresses",
        "all security_result.about.user.email_addresses",
        "all target.user.email_addresses",
    ],
    "file_path": [
        "principal.file.full_path",
        "principal.process.file.full_path",
        "principal.process.parent_process.file.full_path",
        "target.file.full_path",
        "target.process.file.full_path",
        "target.process.parent_process.file.full_path",
    ],
    "hash": [
        "all about.file.md5",
        "all about.file.sha1",
        "all about.file.sha256",
        "principal.process.file.md5",
        "principal.process.file.sha1",
        "principal.process.file.sha256",
        "all security_result.about.file.sha256",
        "target.file.md5",
        "target.file.sha1",
        "target.file.sha256",
        "target.process.file.md5",
        "target.process.file.sha1",
        "target.process.file.sha256",
    ],
    "hostname": [
        "all intermediary.hostname",
        "observer.hostname",
        "principal.asset.hostname",
        "principal.hostname",
        "src.asset.hostname",
        "src.hostname",
        "target.asset.hostname",
        "target.hostname",
    ],
    "ip": [
        "all intermediary.ip",
        "all observer.ip",
        "principal.artifact.ip",
        "all principal.asset.ip",
        "all principal.ip",
        "src.artifact.ip",
        "all src.asset.ip",
        "all src.ip",
        "target.artifact.ip",
        "all target.asset.ip",
        "all target.ip",
    ],
    "namespace": [
        "principal.namespace",
        "src.namespace",
        "target.namespace",
    ],
    "process_id": [
        "principal.process.parent_process.pid",
        "principal.process.parent_process.product_specific_process_id",
        "principal.process.pid",
        "principal.process.product_specific_process_id",
        "target.process.parent_process.pid",
        "target.process.parent_process.product_specific_process_id",
        "target.process.pid",
        "target.process.product_specific_process_id",
    ],
    "user": [
        "all about.user.userid",
        "observer.user.userid",
        "principal.user.user_display_name",
        "principal.user.userid",
        "principal.user.windows_sid",
        "src.user.userid",
        "target.user.user_display_name",
        "target.user.userid",
        "target.user.windows_sid",
    ],
}


def _none(alias: str, text: str, ending: str = "") -> str:
    """The text for each member, or for each whose name ends with ending, joined with AND."""
    return " AND ".join(f"{member} {text}" for member in MEMBERS[alias] if member.endswith(ending))


# Whole searches.

LOCAL = r"/^10\./"
LINK_LOCAL = "/^fe8[0-9a-f]:|^fe9[0-9a-f]:|^fea[0-9a-f]:|^feb[0-9a-f]:/ nocase"


@pytest.mark.parametrize(
    ("sel", "query"),
    [
        ("DestinationIp: 192.0.2.1", 'all target.ip != "192.0.2.1" nocase'),
        ("DestinationIp|startswith: '10.'", r"all target.ip != /^10\./ nocase"),
        (
            "DestinationIp|startswith: ['10.', '127.']",
            r"(all target.ip != /^10\./ nocase AND all target.ip != /^127\./ nocase)",
        ),
        ("DestinationIp|cidr: 10.0.0.0/8", f"all target.ip != {LOCAL}"),
        ("DestinationIp|cidr: 0.0.0.0/0", r"all target.ip != /^[0-9]+\./"),
        ("DestinationIp|cidr: 192.0.2.1/32", r"all target.ip != /^192\.0\.2\.1$/"),
        ("DestinationIp|cidr: fe80::/10", f"all target.ip != {LINK_LOCAL}"),
        ("DestinationIp|cidr: ::/0", "all target.ip != /:/ nocase"),
        (
            "DestinationIp|cidr: [10.0.0.0/8, 'fe80::/10']",
            f"all target.ip != {LOCAL} AND all target.ip != {LINK_LOCAL}",
        ),
        # A field that holds one value keeps the function call.
        ("principal.artifact.ip|cidr: 10.0.0.0/8", '(NOT net.ip_in_range_cidr(principal.artifact.ip, "10.0.0.0/8"))'),
    ],
)
def test_an_excluded_address(sel: str, query: str):
    logsource = "category: network_connection, product: windows"
    assert _search(sel, logsource=logsource) == f'metadata.event_type = "NETWORK_CONNECTION" AND {query}'


def test_a_field_that_isnt_set_needs_no_not():
    assert _search("target.ip: null", "sel") == 'all target.ip = ""'
    assert _search("target.ip: null", "not sel") == 'target.ip != ""'


@pytest.mark.parametrize(
    ("condition", "query"),
    [
        ("sel", 'target.ip = "192.0.2.1" nocase'),
        ("not not sel", 'target.ip = "192.0.2.1" nocase'),
        ("other and not sel", f'{OTHER} AND all target.ip != "192.0.2.1" nocase'),
        ("other or not sel", f'{OTHER} OR (all target.ip != "192.0.2.1" nocase)'),
        ("not (sel or other)", 'all target.ip != "192.0.2.1" nocase AND principal.hostname != "h" nocase'),
        ("not (sel and other)", '(all target.ip != "192.0.2.1" nocase) OR (principal.hostname != "h" nocase)'),
        ("not (other and not sel)", '(principal.hostname != "h" nocase) OR target.ip = "192.0.2.1" nocase'),
    ],
)
def test_an_exclusion_in_each_kind_of_condition(condition: str, query: str):
    assert _search("target.ip: 192.0.2.1", condition) == query


def test_one_of_several_filters():
    rule = """
title: Filters
logsource: {category: network_connection, product: windows}
detection:
    selection: {Image|endswith: '\\\\a.exe'}
    filter_ranges: {DestinationIp|cidr: [127.0.0.0/8, '::1/128']}
    filter_address: {DestinationIp: 192.0.2.1}
    filter_unset: {DestinationIp: null}
    condition: selection and not 1 of filter_*
"""
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule)) == [
        r'metadata.event_type = "NETWORK_CONNECTION" AND principal.process.file.full_path = /\\a\.exe$/ nocase AND '
        r"all target.ip != /^127\./ AND all target.ip != /^::1$|^0:0:0:0:0:0:0:1$/ nocase AND "
        'all target.ip != "192.0.2.1" nocase AND target.ip != ""'
    ]


# Grouped fields.


@pytest.mark.parametrize("alias", MEMBERS)
def test_an_exclusion_on_a_grouped_field_is_written_for_each_member(alias: str):
    assert set(MEMBERS) == set(SecOpsBackend.udm_schema["GroupedFields"])
    not_a = _none(alias, '!= "a" nocase')
    is_a, is_empty, is_set = f'{alias} = "a" nocase', _none(alias, '= ""'), f'{alias} != ""'
    for sel, condition, query in (
        (f"{alias}: a", "sel", is_a),
        (f"{alias}: a", "not not sel", is_a),
        (f"{alias}: a", "not sel", not_a),
        (f"{alias}|neq: a", "sel", not_a),
        (f"{alias}|contains: a", "not sel", _none(alias, "!= /a/ nocase")),
        (f"{alias}|re: a", "not sel", _none(alias, "!= /a/")),
        (f"{alias}: a", "other or not sel", f"{OTHER} OR ({not_a})"),
        # "No member is set" is about every member, and "some member is set" isn't.
        (f"{alias}: null", "sel", f"({is_empty})"),
        (f"{alias}: ''", "sel", "(" + _none(alias, '= "" nocase') + ")"),
        (f"{alias}|exists: false", "sel", f"({is_empty})"),
        (f"{alias}|exists: true", "not sel", is_empty),
        (f"{alias}: '*'", "not sel", is_empty),
        (f"{alias}: null", "not sel", is_set),
        (f"{alias}: ''", "not sel", f'{alias} != "" nocase'),
        (f"{alias}|exists: false", "not sel", is_set),
        (f"{alias}|exists: true", "sel", is_set),
        (f"{alias}: '*'", "sel", is_set),
    ):
        assert _search(sel, condition) == query, (sel, condition)


def test_a_list_on_a_grouped_field():
    each = " AND ".join(f"({member} != /^a$/ nocase AND {member} != /^b/ nocase)" for member in MEMBERS["user"])
    assert _search("user: [a, 'b*']") == each
    assert _search("user: [a, 'b*']", "sel") == "user = /^a$|^b/ nocase"


def test_the_members_that_hold_one_address_keep_the_function_call():
    parts = [
        f"{member} != {LOCAL}" if member.startswith("all ") else f'(NOT net.ip_in_range_cidr({member}, "10.0.0.0/8"))'
        for member in MEMBERS["ip"]
    ]
    assert _search("ip|cidr: 10.0.0.0/8") == " AND ".join(parts)
    assert _search("ip|cidr: 10.0.0.0/8", "sel") == 'net.ip_in_range_cidr(ip, "10.0.0.0/8")'


def test_the_pattern_of_an_excluded_range_is_built_once(monkeypatch: pytest.MonkeyPatch):
    expanded: list[str] = []
    expand = SigmaCIDRExpression.expand

    def counted(cidr: SigmaCIDRExpression, wildcard: str = "*") -> list[str]:
        expanded.append(cidr.cidr)
        return expand(cidr, wildcard)

    monkeypatch.setattr(SigmaCIDRExpression, "expand", counted)
    _network_pattern.cache_clear()
    network = "2001:db8:5c00::/38"
    pattern = (
        "/^2001:db8:5c[0-9a-f][0-9a-f]:|^2001:db8:5d[0-9a-f][0-9a-f]:|"
        "^2001:db8:5e[0-9a-f][0-9a-f]:|^2001:db8:5f[0-9a-f][0-9a-f]:/ nocase"
    )
    parts = [
        f"{member} != {pattern}" if member.startswith("all ") else f'(NOT net.ip_in_range_cidr({member}, "{network}"))'
        for member in MEMBERS["ip"]
    ]

    # Eight member fields need the pattern, for each of the two places the rule names the range.
    assert _search(f"ip|cidr: ['{network}', '{network}']") == " AND ".join(parts + parts)
    assert expanded == ["2001:db8:5c00::/40", "2001:db8:5d00::/40", "2001:db8:5e00::/40", "2001:db8:5f00::/40"]


def test_an_excluded_hash_goes_to_the_members_for_its_algorithm():
    digest = "d41d8cd98f00b204e9800998ecf8427e"
    for sel in (f"Hashes: 'MD5={digest}'", f"md5: {digest}", f"hash: {digest}"):
        assert _search(sel) == _none("hash", f'!= "{digest}" nocase', "md5")
        assert _search(sel, "sel") == f'hash = "{digest}" nocase'
    both = "Hashes: ['MD5=aa', 'SHA1=bb']"
    texts = {"md5": "aa", "sha1": "bb"}
    assert _search(both) == " AND ".join(
        f"({member} != /^{texts[member.rpartition('.')[2]]}$/ nocase)"
        for member in MEMBERS["hash"]
        if not member.endswith("sha256")
    )


def test_a_rejected_value_names_the_grouped_field_as_the_rule_does():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _search("user|gt: 5")
    assert str(error.value) == (
        "A comparison (|gt) can't be used on the string field 'user': SecOps compares a string field only as text, "
        "not by size"
    )


def test_a_lookup_keeps_the_grouped_field():
    # tests/test_negated_lookups.py has which lookups can be negated.
    pipeline = secops_udm_pipeline() + ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    for condition, query in (("sel", "namespace in %t.c"), ("not sel", "(NOT namespace in %t.c)")):
        rules = _collection("namespace|expand: '%t.c%'", condition)
        assert SecOpsBackend(pipeline).convert(rules) == [query]


# Meaning: an event is left out when any of its values is excluded.


@pytest.mark.parametrize(
    "sel",
    [
        "target.ip|cidr: 10.0.0.0/8",
        "target.ip|cidr: [10.0.0.0/30, 'fe80::/10']",
        "target.ip|cidr: ::/0",
        "target.ip|cidr: 0.0.0.0/0",
    ],
)
@pytest.mark.parametrize("condition", ["not sel", "other and not sel", "other or not sel", "not not sel"])
def test_an_excluded_range_leaves_out_an_event_with_one_address_in_it(sel: str, condition: str):
    addresses = ["10.0.0.1", "110.0.0.1", "10.0.0.4", "fe80:0:0:0:0:0:0:1", "fe80::1", "fec0::1"]
    lists: list[list[Scalar]] = [
        list(held) for count in range(3) for held in itertools.product(addresses, repeat=count)
    ]
    hosts: list[Scalar] = ["h", "x"]
    events: list[Event] = [{"target.ip": held, "principal.hostname": host} for held in lists for host in hosts]
    rule = _collection(sel, condition).rules[0]
    assert isinstance(rule, SigmaRule)
    assert list(disagreements(rule.detection.parsed_condition[0].parsed, _search(sel, condition), events)) == []


def test_the_evaluator_reads_a_search_as_secops_does():
    # The results on a SecOps tenant (#55, #199) for events that hold an address and others.
    event: Event = {"principal.ip": ["10.0.0.1", "192.0.2.1"], "src.ip": []}
    found = {
        'principal.ip != "10.0.0.1"': True,
        r"principal.ip != /^10\.0\./": True,
        r"all principal.ip != /^10\.0\./": False,
        r"all principal.ip != /^203\.0\.113\./": True,
        r'src.ip = "" AND all src.ip != /^10\.0\./': True,
        '(NOT net.ip_in_range_cidr(principal.ip, "10.0.0.1/32"))': True,
        'net.ip_in_range_cidr(principal.ip, "10.0.0.1/32")': True,
    }
    assert {query: compile_query(query)(event) for query in found} == found
    with pytest.raises(UnsupportedQuery, match='SecOps doesn\'t accept "all" with a grouped alias'):
        compile_query('all ip != "10.0.0.1"')


# The patterns for network ranges.


@pytest.mark.parametrize(
    ("network", "pattern"),
    [
        ("0.0.0.0/0", r"^[0-9]+\."),
        ("10.0.0.0/8", r"^10\."),
        ("172.16.0.0/14", r"^172\.(16|17|18|19)\."),
        ("192.0.2.0/24", r"^192\.0\.2\."),
        ("192.0.2.4/30", r"^192\.0\.2\.(4|5|6|7)$"),
        ("192.0.2.1/32", r"^192\.0\.2\.1$"),
        ("::/0", ":"),
        ("fc00::/7", "^fc[0-9a-f][0-9a-f]:|^fd[0-9a-f][0-9a-f]:"),
        ("2001:db8::/32", "^2001:db8:"),
        # "::" can stand for more groups than the two that the range fixes, so what follows it is limited.
        ("::/64", "^::([0-9a-f]{1,4}(:[0-9a-f]{1,4}){0,3})?$|^0:0:0:0:"),
        ("::1/128", "^::1$|^0:0:0:0:0:0:0:1$"),
        # Python 3.13 and later write such an address with dots.
        ("::ffff:192.0.2.1/128", "^::ffff:c000:201$|^0:0:0:0:0:ffff:c000:201$"),
    ],
)
def test_the_pattern_of_a_network(network: str, pattern: str):
    assert _network_pattern(ipaddress.ip_network(network)) == pattern


def _spellings(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[str]:
    """An IPv6 address in full without leading zeros, and as RFC 5952 (section 4.2) shortens it, all in hex digits."""
    if isinstance(address, ipaddress.IPv4Address):
        return [str(address)]
    groups = [f"{int(address) >> 16 * place & 0xFFFF:x}" for place in reversed(range(8))]
    runs = [(sum(1 for _ in run), zero) for zero, run in itertools.groupby(groups, lambda group: group == "0")]
    longest = max((count for count, zero in runs if zero), default=0)
    if longest < 2:
        return [":".join(groups)]
    start = 0
    for count, zero in runs:
        if zero and count == longest:
            break
        start += count
    return [":".join(groups), ":".join(groups[:start]) + "::" + ":".join(groups[start + longest :])]


def test_the_spellings():
    for text, spellings in {
        "fe80::1": ["fe80:0:0:0:0:0:0:1", "fe80::1"],
        "2001:db8:0:0:1:0:0:1": ["2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"],
        "2001:0:1:0:1:0:1:0": ["2001:0:1:0:1:0:1:0"],
        "::": ["0:0:0:0:0:0:0:0", "::"],
    }.items():
        assert _spellings(ipaddress.ip_address(text)) == spellings


def _random_address(rng: random.Random, bits: int) -> int:
    """A number for an address, with many zero groups, which "::" shortens."""
    values = [0, 0, 0, 1, 0xFF, 0x1000, rng.getrandbits(16)]
    number = 0
    for _ in range(bits // 16):
        number = number << 16 | rng.choice(values)
    return number


def test_a_pattern_finds_the_addresses_of_its_network_and_no_others():
    rng = random.Random(199)
    inside = outside = 0
    for case in range(6000):
        # Every prefix length, a third of the networks IPv4.
        bits = 32 if case % 3 == 0 else 128
        kind = ipaddress.IPv4Network if bits == 32 else ipaddress.IPv6Network
        network = kind((_random_address(rng, bits), case // 3 % (bits + 1)), strict=False)
        pattern = re.compile(_network_pattern(network), 0 if bits == 32 else re.IGNORECASE)
        for _ in range(12):
            # An address in the network, sometimes with one bit changed.
            number = int(network.network_address) | _random_address(rng, bits) & int(network.hostmask)
            address = type(network.network_address)(number ^ rng.choice([0, 1 << rng.randrange(bits)]))
            for text in _spellings(address):
                assert (pattern.search(text) is not None) == (address in network), (network, text)
                assert bits == 32 or pattern.search(text.upper()) is not None or address not in network
            inside, outside = inside + (address in network), outside + (address not in network)
        other = ipaddress.IPv6Address if bits == 32 else ipaddress.IPv4Address
        for text in _spellings(other(_random_address(rng, 160 - bits))):
            assert pattern.search(text) is None, (network, text)
    assert inside > 20000 and outside > 10000

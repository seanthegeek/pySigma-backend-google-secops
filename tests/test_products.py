"""Rules that name a product: the condition on its log types (#114) and its field mappings (#127).

The condition on the kind of Zeek log is tested in test_zeek_rules.py."""

import json
import re
from importlib import resources
from pathlib import Path

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.pipelines.secops import event_types, transformations
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.pipelines.secops.postprocessing import YaraLPostprocessingTransformation
from sigma.pipelines.secops.validators import is_valid_udm_field
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import ReplaceQueryTransformation
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from tests.correlation_helpers import (
    NETWORK,
    NETWORK_QUERY,
    NETWORK_TYPES,
    collection,
    correlation,
    expected_rule,
    for_event,
    new_backend,
)

PAGE = Path(__file__).resolve().parent.parent / "docs" / "products.md"
UDM_SCHEMA = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)

LOG = '$event1.metadata.log_type = "GITHUB"'
ACTION = '$event1.metadata.product_event_type = "x" nocase'


def _yaml(
    detection: str = "{action: x}",
    logsource: str = "product: github, service: audit",
    extra: str = "",
    condition: str = "sel",
) -> str:
    other = "  other: {repo: a/b}\n" if "other" in condition else ""
    return (
        f"title: Test rule\n{extra}logsource: {{{logsource}}}\n"
        f"detection:\n  sel: {detection}\n{other}  condition: {condition}\n"
    )


def _search(yaml: str, prepend_metadata: bool = True) -> str:
    [query] = new_backend(prepend_metadata=prepend_metadata).convert(SigmaCollection.from_yaml(yaml))
    return query


def _yara_l(yaml: str, prepend_metadata: bool = True) -> str:
    [rule] = new_backend(prepend_metadata=prepend_metadata).convert(SigmaCollection.from_yaml(yaml), "yara_l")
    return rule


def _rule_with(*events: str) -> str:
    """The whole YARA-L rule for _yaml()'s rule, from the lines of its events: section."""
    lines = "\n".join(f"    {line}" for line in events)
    return (
        f'rule test_rule {{\n  meta:\n    rule_name = "Test rule"\n\n  events:\n{lines}\n\n'
        "  condition:\n    $event1\n}"
    )


def _set_sources(monkeypatch: pytest.MonkeyPatch, **log_types_of: tuple[str, ...]) -> None:
    """Replace the table with products that have these log types, for every service, and field groups of their names."""
    sources = {
        (product, None): event_types.ProductSource(product, log_types) for product, log_types in log_types_of.items()
    }
    monkeypatch.setattr(event_types, "PRODUCT_SOURCES", sources)


@pytest.fixture
def two_log_types(monkeypatch: pytest.MonkeyPatch) -> None:
    """GitHub with two log types. They aren't in sorted order in the table."""
    _set_sources(monkeypatch, github=("GITHUB_B", "GITHUB_A"))


# The field mappings


@pytest.mark.parametrize(
    ("field", "udm"),
    [
        ("action", "metadata.product_event_type"),
        ("actor", "principal.user.userid"),
        ("actor_location.country_code", "principal.location.country_or_region"),
        ("user", "target.user.userid"),
        ("org", "target.administrative_domain"),
        ("repo", "target.resource.name"),
        ("user_agent", "network.http.user_agent"),
        ("oauth_application", "principal.application"),
        ("hashed_token", "network.session_id"),
    ],
)
def test_each_github_field(field: str, udm: str):
    yaml = _yaml(f"{{{field}: x}}")
    assert _search(yaml) == f'metadata.log_type = "GITHUB" AND {udm} = "x" nocase'
    assert _yara_l(yaml) == _rule_with(LOG, f'$event1.{udm} = "x" nocase')


def test_the_github_field_that_can_hold_several_values():
    yaml = _yaml("{actor_ip: 192.0.2.1}")
    assert _search(yaml) == 'metadata.log_type = "GITHUB" AND principal.ip = "192.0.2.1" nocase'
    assert _yara_l(yaml) == _rule_with(LOG, 'any $event1.principal.ip = "192.0.2.1" nocase')


@pytest.mark.parametrize(
    ("detection", "condition", "query"),
    [
        ("{action: [org.a, org.b]}", "sel", r"FIELD = /^org\.a$|^org\.b$/ nocase"),
        ("{action: org.a}", "not sel", 'FIELD != "org.a" nocase'),
        ("{action|contains: org.}", "sel", r"FIELD = /org\./ nocase"),
        ("{action|re: '^org.[ab]$'}", "sel", "FIELD = /^org.[ab]$/"),
    ],
)
def test_value_shapes_on_a_github_field(detection: str, condition: str, query: str):
    yaml = _yaml(detection, condition=condition)
    assert _search(yaml) == 'metadata.log_type = "GITHUB" AND ' + query.replace("FIELD", "metadata.product_event_type")
    assert _yara_l(yaml) == _rule_with(LOG, query.replace("FIELD", "$event1.metadata.product_event_type"))


@pytest.mark.parametrize("field", ["user_id", "business", "operation_type"])
def test_a_github_field_without_a_mapping_is_an_error(field: str):
    with pytest.raises(SigmaTransformationError, match=f"^Field '{field}' isn't a UDM field"):
        _search(_yaml(f"{{{field}: x}}"))


@pytest.mark.parametrize("logsource", ["product: windows", "product: GitHub", "service: github", "category: github"])
def test_only_product_github_has_its_mappings(logsource: str):
    with pytest.raises(SigmaTransformationError, match="^Field 'action' isn't a UDM field"):
        _search(_yaml(logsource=logsource))


def test_user_is_the_grouped_field_in_other_rules():
    assert _search(_yaml("{user: x}", "product: other")) == 'user = "x" nocase'


@pytest.mark.parametrize("field", ["User", "AccountName", "grouped.user"])
def test_a_second_conversion_maps_the_grouped_field_user(field: str):
    # The first conversion makes `user` from these names, and in a GitHub rule that is also the name of GitHub's field.
    rule = SigmaRule.from_yaml(_yaml(f"{{{field}: x}}"))
    first = 'metadata.log_type = "GITHUB" AND user = "x" nocase'
    second = 'metadata.log_type = "GITHUB" AND target.user.userid = "x" nocase'
    assert new_backend().convert_rule(rule) == [first]
    saved = rule.to_dict()
    assert new_backend().convert_rule(rule) == [second]
    assert new_backend().convert_rule(SigmaRule.from_dict(saved)) == [second]


@pytest.fixture
def overlapping_mappings(monkeypatch: pytest.MonkeyPatch) -> None:
    """GitHub's group with a field of the process_creation group and one of the process group. It shares none now."""
    mappings = get_field_mappings()
    assert "Product" in mappings["process_creation"] and "CommandLine" in mappings["process"]
    # A new table, because get_field_mappings() returns the one all conversions share.
    changed = {**mappings, "github": {"Product": "target.resource.name", "CommandLine": "network.session_id"}}
    monkeypatch.setattr(transformations, "get_field_mappings", lambda: changed)


@pytest.mark.usefixtures("overlapping_mappings")
@pytest.mark.parametrize(
    ("logsource", "extra"),
    [
        # The groups come from the category.
        ("product: github, category: process_creation", ""),
        # The groups come from the rule's own event types.
        ("product: github", "event_types: PROCESS_LAUNCH\n"),
    ],
)
def test_the_products_group_wins_over_the_others(logsource: str, extra: str):
    assert _search(_yaml("{Product: x, CommandLine: y, Image: z}", logsource, extra)) == (
        'metadata.log_type = "GITHUB" AND metadata.event_type = "PROCESS_LAUNCH" AND '
        'target.resource.name = "x" nocase AND network.session_id = "y" nocase AND '
        'target.process.file.full_path = "z" nocase'
    )


def test_every_product_has_a_group_of_udm_fields():
    mappings = get_field_mappings()
    for source in event_types.PRODUCT_SOURCES.values():
        assert mappings[source.field_group]
        assert [udm for udm in mappings[source.field_group].values() if not is_valid_udm_field(udm, UDM_SCHEMA)] == []


# The condition on the log types


@pytest.mark.parametrize(
    "logsource",
    [
        "product: windows",
        "product: windows, service: security",
        "product: linux",
        "product: macos",
        "product: other",
        "product: GitHub",
        "product: github_enterprise",
        "service: github",
        "category: github",
    ],
)
def test_other_rules_have_no_log_type_condition(logsource: str):
    yaml = _yaml("{metadata.product_event_type: x}", logsource)
    assert _search(yaml) == 'metadata.product_event_type = "x" nocase'
    assert _yara_l(yaml) == _rule_with(ACTION)


@pytest.mark.parametrize(
    ("types", "search", "lines"),
    [
        ("", "", []),
        (
            "event_types: USER_LOGIN\n",
            'metadata.event_type = "USER_LOGIN" AND ',
            ['$event1.metadata.event_type = "USER_LOGIN"'],
        ),
        (
            "event_types: [USER_LOGIN, STATUS_UPDATE]\n",
            '(metadata.event_type = "STATUS_UPDATE" OR metadata.event_type = "USER_LOGIN") AND ',
            ['($event1.metadata.event_type = "STATUS_UPDATE" OR $event1.metadata.event_type = "USER_LOGIN")'],
        ),
    ],
)
def test_one_log_type_with_the_rules_own_event_types(types: str, search: str, lines: list[str]):
    yaml = _yaml(extra=types)
    query = 'metadata.product_event_type = "x" nocase'
    assert _search(yaml) == f'metadata.log_type = "GITHUB" AND {search}{query}'
    assert _yara_l(yaml) == _rule_with(LOG, *lines, ACTION)
    # The mappings stay without the two conditions.
    assert _search(yaml, prepend_metadata=False) == query
    assert _yara_l(yaml, prepend_metadata=False) == _rule_with(ACTION)


@pytest.mark.usefixtures("two_log_types")
def test_several_log_types_are_in_parentheses():
    names = 'metadata.log_type = "GITHUB_A" OR metadata.log_type = "GITHUB_B"'
    line = '($event1.metadata.log_type = "GITHUB_A" OR $event1.metadata.log_type = "GITHUB_B")'
    query = 'metadata.product_event_type = "x" nocase'
    assert _search(_yaml()) == f"({names}) AND {query}"
    assert _yara_l(_yaml()) == _rule_with(line, ACTION)
    login = _yaml(extra="event_types: USER_LOGIN\n")
    assert _search(login) == f'({names}) AND metadata.event_type = "USER_LOGIN" AND {query}'
    assert _yara_l(login) == _rule_with(line, '$event1.metadata.event_type = "USER_LOGIN"', ACTION)


def test_a_query_with_an_or_keeps_its_parentheses():
    yaml = _yaml(condition="sel or other")
    assert _search(yaml) == (
        'metadata.log_type = "GITHUB" AND '
        '(metadata.product_event_type = "x" nocase OR target.resource.name = "a/b" nocase)'
    )
    assert _yara_l(yaml) == _rule_with(LOG, f'({ACTION} OR $event1.target.resource.name = "a/b" nocase)')


@pytest.mark.parametrize("extra", ["", "event_types: USER_LOGIN\n"])
def test_a_saved_rule_converts_to_the_same_query(extra: str):
    rule = SigmaRule.from_yaml(_yaml("{action: x, user: y}", extra=extra))
    [query] = new_backend().convert_rule(rule)
    types = 'metadata.event_type = "USER_LOGIN" AND ' if extra else ""
    assert query == (
        f'metadata.log_type = "GITHUB" AND {types}'
        'metadata.product_event_type = "x" nocase AND target.user.userid = "y" nocase'
    )
    saved = rule.to_dict()
    # Nothing about the log type is stored on the rule.
    assert "GITHUB" not in json.dumps(saved)
    assert new_backend().convert_rule(SigmaRule.from_dict(saved)) == [query]


@pytest.mark.parametrize("name", ["github", 'GITHUB" OR a = "b', "GITHUB\n", ""])
def test_a_log_type_that_isnt_a_plain_name_is_refused(name: str, monkeypatch: pytest.MonkeyPatch):
    _set_sources(monkeypatch, github=(name,))
    with pytest.raises(SigmaTransformationError) as excinfo:
        _search(_yaml())
    assert str(excinfo.value) == f"Invalid SecOps log type: {name!r}"


def test_a_data_table_exclusion_with_a_log_type():
    lookup = QueryExpressionPlaceholderTransformation(expression="{field} in %{id}", mapping={"known": "lists.known"})
    backend = new_backend(ProcessingPipeline([ProcessingItem(lookup)]))
    yaml = _yaml("{action: x}", condition="sel and not known").replace(
        "  condition:", "  known: {actor_ip|expand: '%known%'}\n  condition:"
    )
    assert backend.convert(SigmaCollection.from_yaml(yaml), "yara_l") == [
        'rule test_rule {\n  meta:\n    rule_name = "Test rule"\n\n'
        f"  events:\n    {LOG}\n    {ACTION}\n"
        "    $event_id = $event1.metadata.id\n    $listed = $event1.principal.ip\n    $listed = %lists.known\n\n"
        "  match:\n    $event_id over 5m\n\n  condition:\n    $event1 and #lists = 0\n}"
    ]


# Correlation rules

GITHUB = _yaml(extra="name: github\n")
GITHUB_REPO = _yaml("{repo: a/b}", extra="name: repo\nevent_types: USER_LOGIN\n")
REPO = '$event1.target.resource.name = "a/b" nocase'
LOGIN = '$event1.metadata.event_type = "USER_LOGIN"'
GROUP = "$group_principal_ip = $event1.principal.ip"


def _correlated(*rules: str, prepend_metadata: bool = True) -> str:
    [rule] = new_backend(prepend_metadata=prepend_metadata).convert(collection(*rules), "yara_l")
    return rule


def test_a_correlation_of_one_github_rule():
    rules = (GITHUB, correlation(rules="[github]"))
    assert _correlated(*rules) == expected_rule([LOG, ACTION, GROUP], "#event1 >= 10")
    assert _correlated(*rules, prepend_metadata=False) == expected_rule([ACTION, GROUP], "#event1 >= 10")


def test_a_correlation_of_two_rules_of_one_product():
    rules = (GITHUB, GITHUB_REPO, correlation(rules="[github, repo]"))
    line = f"((({LOG}) AND ({ACTION})) OR (({LOG}) AND ({LOGIN}) AND ({REPO})))"
    assert _correlated(*rules) == expected_rule([line, GROUP], "#event1 >= 10")
    assert _correlated(*rules, prepend_metadata=False) == expected_rule(
        [f"(({ACTION}) OR ({REPO}))", GROUP], "#event1 >= 10"
    )


def test_a_correlation_of_a_product_and_a_rule_without_one():
    line = f"((({LOG}) AND ({ACTION})) OR (({NETWORK_TYPES}) AND ({NETWORK_QUERY})))"
    assert _correlated(GITHUB, NETWORK, correlation(rules="[github, network]")) == expected_rule(
        [line, GROUP], "#event1 >= 10"
    )


def test_a_correlation_of_two_products(monkeypatch: pytest.MonkeyPatch):
    # Another product, which borrows GitHub's field mappings.
    mappings = {**get_field_mappings(), "acme": get_field_mappings()["github"]}
    monkeypatch.setattr("sigma.pipelines.secops.transformations.get_field_mappings", lambda: mappings)
    _set_sources(monkeypatch, github=("GITHUB",), acme=("ACME_A", "ACME_B"))
    acme = _yaml("{repo: a/b}", "product: acme", "name: acme\n")
    acme_log = '$event1.metadata.log_type = "ACME_A" OR $event1.metadata.log_type = "ACME_B"'
    assert _correlated(GITHUB, acme, correlation("temporal", "[github, acme]", condition="{gte: 2}")) == expected_rule(
        [LOG, ACTION, GROUP, *for_event(2, f"({acme_log})", REPO, GROUP)], "$event1 and $event2"
    )
    line = f"((({LOG}) AND ({ACTION})) OR (({acme_log}) AND ({REPO})))"
    assert _correlated(GITHUB, acme, correlation(rules="[github, acme]")) == expected_rule(
        [line, GROUP], "#event1 >= 10"
    )


# Reading the YARA-L text again


CONDITIONS_MESSAGE = (
    "The text before the last blank line of the YARA-L query isn't exactly the conditions on the log type, the "
    "kind of log or event and the event type that the backend writes for this rule, so the query can't be put in the "
    "events: section"
)


def _read(text: str, logsource: str = "product: github") -> str:
    """The rule the YARA-L step writes from text, for a rule whose own event type is USER_LOGIN."""
    rule = SigmaRule.from_yaml(_yaml(logsource=logsource, extra="event_types: USER_LOGIN\n"))
    return YaraLPostprocessingTransformation().apply(rule, text)


def test_the_conditions_of_the_rule_are_read():
    assert _read(f"{LOG}\n\n{LOGIN}\n\na = 1") == _rule_with(LOG, LOGIN, "(a = 1)")
    assert _read(f"{LOGIN}\n\na = 1", "product: other") == _rule_with(LOGIN, "(a = 1)")
    # prepend_metadata=False
    assert _read("a = 1") == _rule_with("(a = 1)")


@pytest.mark.parametrize(
    "conditions",
    [
        [LOGIN, LOG],
        [LOG, LOG],
        [LOG, LOG, LOGIN],
        [LOG, LOGIN, LOGIN],
        [LOG, LOGIN, "b = 2"],
        ["b = 2", LOG, LOGIN],
        [LOG, "b = 2"],
        [LOG, '$event1.metadata.product_name = "GITHUB"'],
        ['$event1.metadata.log_type = "OKTA"', LOGIN],
        [f'{LOG} OR $event1.metadata.log_type = "OKTA"', LOGIN],
        [LOG, '$event1.metadata.event_type = "USER_LOGOUT"'],
        [f"({LOG})", LOGIN],
        [f"{LOG} nocase", LOGIN],
        [LOG.replace("$event1", "$event2"), LOGIN],
        # One of the two alone, which the backend doesn't write for this rule.
        [LOG],
        [LOGIN],
        [""],
    ],
)
def test_any_other_text_in_front_of_the_query_is_refused(conditions: list[str]):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _read("\n\n".join([*conditions, "a = 1"]))
    assert str(excinfo.value) == CONDITIONS_MESSAGE


def test_a_log_type_condition_is_refused_for_a_rule_without_a_listed_product():
    with pytest.raises(SigmaTransformationError) as excinfo:
        _read(f"{LOG}\n\n{LOGIN}\n\na = 1", "product: other")
    assert str(excinfo.value) == CONDITIONS_MESSAGE


def test_a_step_that_changes_the_log_type_is_an_error_in_yara_l():
    step = QueryPostprocessingItem(ReplaceQueryTransformation(pattern="GITHUB", replacement="OKTA"))
    backend = new_backend(ProcessingPipeline(postprocessing_items=[step]))
    # The step does change the condition: a search has the other log type.
    assert backend.convert(SigmaCollection.from_yaml(_yaml())) == [
        'metadata.log_type = "OKTA" AND metadata.product_event_type = "x" nocase'
    ]
    with pytest.raises(SigmaTransformationError) as excinfo:
        backend.convert(SigmaCollection.from_yaml(_yaml()), "yara_l")
    assert str(excinfo.value) == CONDITIONS_MESSAGE


def test_text_of_a_rule_that_looks_like_a_condition_stays_in_the_query():
    # A condition of the rule on the same field is part of its query line.
    assert _yara_l(_yaml("{metadata.log_type: OKTA}")) == _rule_with(LOG, '$event1.metadata.log_type = "OKTA" nocase')
    assert _yara_l(_yaml("{metadata.log_type: GITHUB}", "product: other")) == _rule_with(
        '$event1.metadata.log_type = "GITHUB" nocase'
    )
    # A value stays inside its quotes.
    assert _yara_l(_yaml(f"{{action: '{LOG}'}}")) == _rule_with(
        LOG, r'$event1.metadata.product_event_type = "$event1.metadata.log_type = \"GITHUB\"" nocase'
    )


def test_a_value_with_a_blank_line_is_refused():
    value = f"{LOG}\n\nx"
    for logsource in ("product: github", "product: other"):
        with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
            _yara_l(_yaml(f"{{metadata.product_event_type: {json.dumps(value)}}}", logsource))
        # The message starts with the value, in which the double quotes are escaped.
        assert str(excinfo.value).endswith(
            "\\n\\nx' contains the line break character U+000A, which the SecOps backend can't write into a query"
        )


# docs/products.md


def _page_tables() -> list[tuple[str, list[tuple[str, ...]]]]:
    """The tables of the page, each with the ## heading it is under, and its rows without the header."""
    tables: list[tuple[str, list[tuple[str, ...]]]] = []
    heading, previous = "", ""
    for line in PAGE.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            heading = line[3:]
        elif re.fullmatch(r"\|( -+ \|)+", line):
            tables.append((heading, []))
        elif line.startswith("|") and previous.startswith("|"):
            tables[-1][1].append(tuple(cell.strip() for cell in line.strip("|").split("|")))
        previous = line
    return tables


def test_the_tables_of_the_page_match_the_code():
    names = ["GitHub", "OneLogin", "Duo", "FortiGate", "Okta", "Entra ID audit logs", "Entra ID sign-in logs"]
    sources = dict(event_types.PRODUCT_SOURCES)
    zeek = {key: sources.pop(key) for key in list(sources) if key[0] == "zeek"}
    products, sections = [], []
    for ((product, service), source), name in zip(sources.items(), names, strict=True):
        log_source = f"`product: {product}`" + (f", `service: {service}`" if service else "")
        products.append(
            (
                f"[{name}](#{name.lower().replace(' ', '-')})",
                log_source,
                ", ".join(f"`{log}`" for log in source.log_types),
            )
        )
        mappings = get_field_mappings()[source.field_group].items()
        sections.append((name, [(f"`{sigma}`", f"`{udm}`") for sigma, udm in mappings]))
    # Zeek's kinds of log have one row and one table together. The connection fields have a row for all kinds with them.
    services = [f"`{service}`" for _, service in zeek]
    log_source = f"`product: zeek`, `service: {', '.join(services[:-1])[1:]} or {services[-1]}"
    products.append(("[Zeek](#zeek)", log_source, "`BRO_JSON`"))
    mappings = {service: get_field_mappings()[source.field_group] for (_, service), source in zeek.items()}
    connection = mappings["rdp"]
    assert [service for service in mappings if not connection.items() <= mappings[service].items()] == ["x509"]
    rows = [("all but `x509`", f"`{sigma}`", f"`{udm}`") for sigma, udm in connection.items()]
    for service, fields in mappings.items():
        rows += [(f"`{service}`", f"`{sigma}`", f"`{udm}`") for sigma, udm in fields.items() if sigma not in connection]
    assert _page_tables() == [("Which products", products), *sections, ("Zeek", rows)]


def test_the_queries_of_the_page():
    text = PAGE.read_text(encoding="utf-8")
    yaml = _yaml("{action: org.disable_two_factor_requirement}")
    assert f"```text\n{_search(yaml)}\n```" in text
    events = _yara_l(yaml).split("  events:\n")[1].split("\n\n")[0]
    assert f"```text\n{events}\n```" in text
    assert f"```text\n{_search(_yaml('{operation: JobAdd}', 'product: zeek, service: dce_rpc'))}\n```" in text


# OneLogin, Duo and FortiGate

# For each log source: its logsource, its log type, and each Sigma field with its UDM field and whether that field can
# hold several values.
NEW_PRODUCTS = {
    "onelogin": (
        "product: onelogin, service: onelogin.events",
        "ONELOGIN_SSO",
        {"event_type_id": ("metadata.product_event_type", False)},
    ),
    "duo": (
        "product: cisco, service: duo",
        "DUO_AUTH",
        {"event_type": ("metadata.product_event_type", False), "reason": ("security_result.summary", True)},
    ),
    "fortigate": (
        "product: fortigate, service: event",
        "FORTINET_FIREWALL",
        {
            "action": ("security_result.action_details", True),
            "cfgpath": ('additional.fields["cfgpath"]', False),
        },
    ),
}
NEW_FIELDS = [(product, field) for product, (_, _, fields) in NEW_PRODUCTS.items() for field in fields]


def _log_line(log_type: str, event: int = 1) -> str:
    return f'$event{event}.metadata.log_type = "{log_type}"'


@pytest.mark.parametrize(("product", "field"), NEW_FIELDS)
@pytest.mark.parametrize(
    ("modifier", "value", "condition", "query", "several"),
    [
        ("", "a", "sel", 'FIELD = "a" nocase', "any"),
        ("", "[a.b, c]", "sel", r"FIELD = /^a\.b$|^c$/ nocase", "any"),
        ("", "a", "not sel", 'FIELD != "a" nocase', "all"),
        ("|contains", "a.b", "sel", r"FIELD = /a\.b/ nocase", "any"),
        ("|re", "'^a[bc]$'", "sel", "FIELD = /^a[bc]$/", "any"),
    ],
)
def test_each_field_of_the_new_products(
    product: str, field: str, modifier: str, value: str, condition: str, query: str, several: str
):
    logsource, log_type, fields = NEW_PRODUCTS[product]
    udm, repeated = fields[field]
    yaml = _yaml(f"{{'{field}{modifier}': {value}}}", logsource, condition=condition)
    # A search never writes `any`, which is what a bare name means there.
    searched = f"all {udm}" if repeated and several == "all" else udm
    assert _search(yaml) == f'metadata.log_type = "{log_type}" AND ' + query.replace("FIELD", searched)
    name = f"{several} $event1.{udm}" if repeated else f"$event1.{udm}"
    assert _yara_l(yaml) == _rule_with(_log_line(log_type), query.replace("FIELD", name))


@pytest.mark.parametrize(
    ("value", "query"),
    [("532", 'FIELD = "532" nocase'), ("[532, 553]", "FIELD = /^532$|^553$/ nocase")],
)
def test_a_onelogin_event_type_id_number_is_written_as_text(value: str, query: str):
    yaml = _yaml(f"{{event_type_id: {value}}}", NEW_PRODUCTS["onelogin"][0])
    udm = "metadata.product_event_type"
    assert _search(yaml) == 'metadata.log_type = "ONELOGIN_SSO" AND ' + query.replace("FIELD", udm)
    assert _yara_l(yaml) == _rule_with(_log_line("ONELOGIN_SSO"), query.replace("FIELD", f"$event1.{udm}"))


@pytest.mark.parametrize("product", NEW_PRODUCTS)
def test_a_field_without_a_mapping_is_an_error(product: str):
    logsource, log_type, fields = NEW_PRODUCTS[product]
    # A mapped field converts, so the error below is for the unmapped one only.
    [field] = list(fields)[:1]
    assert _search(_yaml(f"{{{field}: x}}", logsource)).startswith(f'metadata.log_type = "{log_type}" AND ')
    with pytest.raises(SigmaTransformationError, match="^Field 'nope' isn't a UDM field"):
        _search(_yaml("{nope: x}", logsource))


@pytest.mark.parametrize(
    ("product", "log_source"),
    [
        ("cisco", "product: cisco"),
        ("cisco", "product: cisco, service: aaa"),
        ("cisco", "product: cisco, service: bgp"),
        ("cisco", "product: cisco, service: ldp"),
        ("cisco", "product: cisco, service: syslog"),
        ("cisco", "product: cisco, service: other"),
        ("cisco", "product: cisco, service: Duo"),
        ("cisco", "product: Cisco, service: duo"),
        ("cisco", "service: duo"),
        ("onelogin", "product: onelogin"),
        ("onelogin", "product: onelogin, service: other"),
        ("onelogin", "service: onelogin.events"),
        ("fortigate", "product: fortigate"),
        ("fortigate", "product: fortigate, service: traffic"),
        ("fortigate", "product: fortigate, service: Event"),
        ("fortigate", "product: FortiGate, service: event"),
    ],
)
def test_only_the_listed_service_gets_the_log_type_and_mappings(product: str, log_source: str):
    name = "duo" if product == "cisco" else product
    logsource, log_type, fields = NEW_PRODUCTS[name]
    field, (udm, repeated) = next(iter(fields.items()))
    listed = _yaml(f"{{{field}: x}}", logsource)
    assert _search(listed) == f'metadata.log_type = "{log_type}" AND {udm} = "x" nocase'
    other = _yaml("{metadata.product_event_type: x}", log_source)
    assert _search(other) == 'metadata.product_event_type = "x" nocase'
    assert _yara_l(other) == _rule_with(ACTION)
    # `action`, `event_type` and the others aren't UDM fields, so without the mappings they are an error.
    with pytest.raises(SigmaTransformationError, match=f"^Field '{field}' isn't a UDM field"):
        _search(_yaml(f"{{{field}: x}}", log_source))


@pytest.mark.parametrize("product", NEW_PRODUCTS)
def test_a_new_product_with_the_rules_own_event_types(product: str):
    logsource, log_type, fields = NEW_PRODUCTS[product]
    field, (udm, repeated) = next(iter(fields.items()))
    yaml = _yaml(f"{{{field}: x}}", logsource, "event_types: USER_LOGIN\n")
    assert _search(yaml) == (
        f'metadata.log_type = "{log_type}" AND metadata.event_type = "USER_LOGIN" AND {udm} = "x" nocase'
    )
    name = f"any $event1.{udm}" if repeated else f"$event1.{udm}"
    assert _yara_l(yaml) == _rule_with(_log_line(log_type), LOGIN, f'{name} = "x" nocase')


@pytest.mark.parametrize("product", NEW_PRODUCTS)
def test_a_saved_rule_of_a_new_product_converts_to_the_same_query(product: str):
    logsource, log_type, fields = NEW_PRODUCTS[product]
    detection = ", ".join(f"{field}: x" for field in fields)
    rule = SigmaRule.from_yaml(_yaml(f"{{{detection}}}", logsource))
    conditions = " AND ".join(f'{udm} = "x" nocase' for udm, _ in fields.values())
    query = f'metadata.log_type = "{log_type}" AND {conditions}'
    assert new_backend().convert_rule(rule) == [query]
    saved = rule.to_dict()
    assert log_type not in json.dumps(saved)
    assert new_backend().convert_rule(SigmaRule.from_dict(saved)) == [query]


def test_a_correlation_of_two_of_the_new_products():
    onelogin = _yaml("{event_type_id: 532}", NEW_PRODUCTS["onelogin"][0], "name: onelogin\n")
    duo = _yaml("{reason: bypass_user}", NEW_PRODUCTS["duo"][0], "name: duo\n")
    locked = '$event1.metadata.product_event_type = "532" nocase'
    onelogin_log = _log_line("ONELOGIN_SSO")
    bypass = 'any $event2.security_result.summary = "bypass_user" nocase'
    assert _correlated(
        onelogin, duo, correlation("temporal", "[onelogin, duo]", condition="{gte: 2}")
    ) == expected_rule(
        [onelogin_log, locked, GROUP, *for_event(2, _log_line("DUO_AUTH", 2), bypass, GROUP)], "$event1 and $event2"
    )
    either = bypass.replace("$event2", "$event1")
    line = f"((({onelogin_log}) AND ({locked})) OR (({_log_line('DUO_AUTH')}) AND ({either})))"
    assert _correlated(onelogin, duo, correlation(rules="[onelogin, duo]")) == expected_rule(
        [line, GROUP], "#event1 >= 10"
    )


# Okta and Microsoft Entra ID (#121, #122, #123)

OKTA_SOURCE = "product: okta, service: okta"
AUDIT_SOURCE = "product: azure, service: auditlogs"
SIGNIN_SOURCE = "product: azure, service: signinlogs"

# For each log source: the condition on its log types in a search and in the events: section.
IDENTITY_LOG_TYPES = {
    OKTA_SOURCE: ('metadata.log_type = "OKTA"', '$event1.metadata.log_type = "OKTA"'),
    AUDIT_SOURCE: ('metadata.log_type = "AZURE_AD_AUDIT"', '$event1.metadata.log_type = "AZURE_AD_AUDIT"'),
    SIGNIN_SOURCE: (
        '(metadata.log_type = "AZURE_AD" OR metadata.log_type = "AZURE_AD_SIGNIN")',
        '($event1.metadata.log_type = "AZURE_AD" OR $event1.metadata.log_type = "AZURE_AD_SIGNIN")',
    ),
}

# Each Sigma field, its UDM field, and whether that field can hold several values. `securityContext.isProxy` is a bool
# field and has its own test.
IDENTITY_FIELDS = [
    (OKTA_SOURCE, "eventType", "metadata.product_event_type", False),
    (OKTA_SOURCE, "displayMessage", "security_result.summary", True),
    (OKTA_SOURCE, "outcome.result", "security_result.action_details", True),
    (OKTA_SOURCE, "outcome.reason", "security_result.category_details", True),
    (OKTA_SOURCE, "legacyEventType", 'security_result.detection_fields["legacyEventType"]', False),
    (OKTA_SOURCE, "actor.alternateId", "principal.user.email_addresses", True),
    (OKTA_SOURCE, "debugContext.debugData.behaviors", "security_result.description", True),
    (OKTA_SOURCE, "debugContext.debugData.requestUri", "target.url", False),
    (AUDIT_SOURCE, "properties.message", "metadata.product_event_type", False),
    (AUDIT_SOURCE, "operationName", "metadata.product_event_type", False),
    (AUDIT_SOURCE, "OperationName", "metadata.product_event_type", False),
    (AUDIT_SOURCE, "ActivityDisplayName", "metadata.product_event_type", False),
    (AUDIT_SOURCE, "Category", "security_result.category_details", True),
    (AUDIT_SOURCE, "category", "security_result.category_details", True),
    (AUDIT_SOURCE, "LoggedByService", 'additional.fields["loggedByService"]', False),
    (AUDIT_SOURCE, "Status", "security_result.summary", True),
    (AUDIT_SOURCE, "properties.result", "security_result.summary", True),
    (SIGNIN_SOURCE, "userAgent", "network.http.user_agent", False),
    (SIGNIN_SOURCE, "ClientApp", "principal.application", False),
]


@pytest.mark.parametrize(("logsource", "field", "udm", "repeated"), IDENTITY_FIELDS)
@pytest.mark.parametrize(
    ("modifier", "value", "condition", "parts", "word"),
    [
        ("", "a", "sel", ['FIELD = "a" nocase'], "any"),
        ("", "[a.b, c]", "sel", [r"FIELD = /^a\.b$|^c$/ nocase"], "any"),
        ("", "a", "not sel", ['FIELD != "a" nocase'], "all"),
        ("|contains|all", "[a.b, c]", "sel", [r"FIELD = /a\.b/ nocase", "FIELD = /c/ nocase"], "any"),
        ("|re", "'^a[bc]$'", "sel", ["FIELD = /^a[bc]$/"], "any"),
        ("", "null", "sel", ['FIELD = ""'], "all"),
        ("", "''", "sel", ['FIELD = "" nocase'], "all"),
    ],
)
def test_each_okta_and_entra_field(
    logsource: str,
    field: str,
    udm: str,
    repeated: bool,
    modifier: str,
    value: str,
    condition: str,
    parts: list[str],
    word: str,
):
    search_type, rule_type = IDENTITY_LOG_TYPES[logsource]
    yaml = _yaml(f"{{'{field}{modifier}': {value}}}", logsource, condition=condition)
    # A search never writes `any`, which is what a bare name means there.
    searched = f"all {udm}" if repeated and word == "all" else udm
    assert _search(yaml) == f"{search_type} AND " + " AND ".join(part.replace("FIELD", searched) for part in parts)
    name = f"{word} $event1.{udm}" if repeated else f"$event1.{udm}"
    assert _yara_l(yaml) == _rule_with(rule_type, " AND ".join(part.replace("FIELD", name) for part in parts))


@pytest.mark.parametrize(
    ("value", "literal"), [("'true'", "true"), ("true", "true"), ("false", "false"), ("'false'", "false")]
)
def test_the_okta_proxy_field(value: str, literal: str):
    yaml = _yaml(f"{{securityContext.isProxy: {value}}}", OKTA_SOURCE)
    assert _search(yaml) == f'metadata.log_type = "OKTA" AND network.is_proxy = {literal}'
    assert _yara_l(yaml) == _rule_with('$event1.metadata.log_type = "OKTA"', f"$event1.network.is_proxy = {literal}")


@pytest.mark.parametrize("logsource", IDENTITY_LOG_TYPES)
@pytest.mark.parametrize("extra", ["", "event_types: USER_LOGIN\n"])
def test_a_saved_okta_or_entra_rule_converts_to_the_same_query(logsource: str, extra: str):
    field, udm = {
        OKTA_SOURCE: ("eventType", "metadata.product_event_type"),
        AUDIT_SOURCE: ("properties.message", "metadata.product_event_type"),
        SIGNIN_SOURCE: ("ClientApp", "principal.application"),
    }[logsource]
    rule = SigmaRule.from_yaml(_yaml(f"{{{field}: x}}", logsource, extra))
    types = 'metadata.event_type = "USER_LOGIN" AND ' if extra else ""
    query = f'{IDENTITY_LOG_TYPES[logsource][0]} AND {types}{udm} = "x" nocase'
    assert new_backend().convert_rule(rule) == [query]
    assert new_backend().convert_rule(SigmaRule.from_dict(rule.to_dict())) == [query]


def test_a_correlation_of_sign_in_and_okta_rules():
    signin = _yaml("{userAgent: x}", SIGNIN_SOURCE, "name: signin\n")
    okta = _yaml("{eventType: y}", OKTA_SOURCE, "name: okta\n")
    signin_line = IDENTITY_LOG_TYPES[SIGNIN_SOURCE][1]
    agent = '$event1.network.http.user_agent = "x" nocase'
    assert _correlated(signin, correlation(rules="[signin]")) == expected_rule(
        [signin_line, agent, GROUP], "#event1 >= 10"
    )
    event = '$event1.metadata.product_event_type = "y" nocase'
    line = (
        '((($event1.metadata.log_type = "AZURE_AD" OR $event1.metadata.log_type = "AZURE_AD_SIGNIN") AND '
        f'({agent})) OR (($event1.metadata.log_type = "OKTA") AND ({event})))'
    )
    assert _correlated(signin, okta, correlation(rules="[signin, okta]")) == expected_rule(
        [line, GROUP], "#event1 >= 10"
    )


@pytest.mark.parametrize(
    "logsource",
    [
        "product: azure",
        "product: azure, service: activitylogs",
        "product: azure, service: AuditLogs",
        "product: Azure, service: auditlogs",
        "product: azure, service: riskdetection",
        "product: azure, service: pim",
        "service: signinlogs",
        "product: okta",
        "product: okta, service: other",
        "service: okta",
    ],
)
def test_other_azure_and_okta_rules_are_unchanged(logsource: str):
    # The listed log source of the same product does get its log type and mappings.
    listed, field = (OKTA_SOURCE, "eventType") if "okta" in logsource else (AUDIT_SOURCE, "operationName")
    assert _search(_yaml(f"{{{field}: x}}", listed)) == (
        f'{IDENTITY_LOG_TYPES[listed][0]} AND metadata.product_event_type = "x" nocase'
    )
    yaml = _yaml("{metadata.product_event_type: x}", logsource)
    assert _search(yaml) == 'metadata.product_event_type = "x" nocase'
    assert _yara_l(yaml) == _rule_with(ACTION)
    # No mappings and no reason: the plain message.
    for field in ("eventType", "operationName", "ResultType", "target.displayName"):
        with pytest.raises(SigmaTransformationError) as excinfo:
            _search(_yaml(f"{{{field}: x}}", logsource))
        assert str(excinfo.value) == (
            f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
        )


_PARTS = (
    "Google's parser for Entra audit logs stores the parts of this list or object in many different fields, so no one "
    "UDM field holds all of it"
)
_TARGET = (
    "Google's page for Entra audit logs has no field Target, only parts such as target.displayName and target.id, "
    "which it stores in different fields"
)
_CHANGED = (
    "Google's parser for Entra audit logs stores a changed property in a field that depends on the activity and the "
    "property's name, or in labels without saying under which key"
)
_TYPE = "Google's page and change log for Entra audit logs give different UDM fields for a target's type"
_NO_KEY = (
    "Google's change log for Entra audit logs puts properties.ActivityType in additional.fields without saying under "
    "which key"
)
_NO_NAME = (
    "Google's pages for Entra audit logs don't name additionalInfo: they put AdditionalDetails as a whole in "
    "additional.fields, and send single entries of additionalDetails to other fields"
)
_NO_FIELD = "Google's pages for Entra audit logs have no field of this name"
_PARSERS = "Google's two parsers for Entra sign-in logs (AZURE_AD and AZURE_AD_SIGNIN)"
_DIFFER = f"{_PARSERS} store it in different fields, so no one UDM field finds it in both"
_RESULT_TYPE = (
    "Google's page for AZURE_AD_SIGNIN puts it in security_result.rule_id, and AZURE_AD's page and change log, which "
    "name it only with a small r (resultType), put it in additional.fields"
)
_RESULT_DESCRIPTION = (
    "Google's change log for AZURE_AD_SIGNIN puts it in security_result.summary, and the one for AZURE_AD, which names "
    "it only with a small r (resultDescription), in security_result.description"
)
_DEVICE_ID = (
    "Google's pages for Entra sign-in logs give different UDM fields for it: AZURE_AD's puts "
    "record_DeviceDetail_deviceId in principal.asset.asset_id, and AZURE_AD_SIGNIN's puts "
    "DeviceDetail.deviceId in security_result.detection_fields"
)
_RESOURCE_NAME = (
    f"The latest change log entries about it for {_PARSERS} put it in target.resource.attribute.labels without saying "
    "under which key"
)
_GROUP_OF_VALUES = (
    f"In the sign-in log it is a group of values, such as errorCode and failureReason, which {_PARSERS} store in "
    "different fields, so no one UDM field holds all of it"
)
_UNNAMED = (
    f"The pages of {_PARSERS} put this value, in the spellings they name, among labels or additional fields without "
    "saying under which key"
)
_ABSENT = f"The pages of {_PARSERS} have no field of this name"
_RISK = "Google's pages for its Entra ID parsers don't say under which key riskEventType is stored"
_PIM = (
    "Google's list of parsers names none for Entra Privileged Identity Management alerts, so no UDM field is "
    "documented for riskEventType"
)
_LOG_ONLY = (
    "Google's parser for Okta stores the parts of logOnlySecurityData in different fields, so no one UDM field holds "
    "all of it"
)
_DISPLAY_NAME = "Google's parser for Okta stores a target's name in a field that depends on the target's type"

# Every field that the rules in SigmaHQ's rules/ folder of these log sources use and that isn't mapped, with the
# modifiers they use.
REFUSED = [
    (AUDIT_SOURCE, "Initiatedby", "", _PARTS),
    (AUDIT_SOURCE, "TargetResources", "|contains", _PARTS),
    (AUDIT_SOURCE, "TargetResources.modifiedProperties", "|contains", _PARTS),
    (AUDIT_SOURCE, "properties.targetResources", "|contains", _PARTS),
    (AUDIT_SOURCE, "Target", "|contains", _TARGET),
    (AUDIT_SOURCE, "TargetResources.ModifiedProperties.DisplayName", "", _CHANGED),
    (AUDIT_SOURCE, "TargetResources.ModifiedProperties.NewValue", "|contains", _CHANGED),
    (AUDIT_SOURCE, "TargetResources.modifiedProperties.newValue", "|contains", _CHANGED),
    (AUDIT_SOURCE, "targetResources.type", "", _TYPE),
    (AUDIT_SOURCE, "ActivityType", "|contains", _NO_KEY),
    (AUDIT_SOURCE, "activityType", "|contains", _NO_KEY),
    (AUDIT_SOURCE, "additionalDetails.additionalInfo", "|contains", _NO_NAME),
    (AUDIT_SOURCE, "ConsentContext.IsAdminConsent", "", _NO_FIELD),
    (AUDIT_SOURCE, "failure_status_reason", "", _NO_FIELD),
    (SIGNIN_SOURCE, "AuthenticationRequirement", "", _DIFFER),
    (SIGNIN_SOURCE, "DeviceDetail.deviceId", "", _DEVICE_ID),
    (SIGNIN_SOURCE, "DeviceDetail.isCompliant", "", _UNNAMED),
    (SIGNIN_SOURCE, "ResourceDisplayName", "", _RESOURCE_NAME),
    (SIGNIN_SOURCE, "ResultDescription", "|contains", _RESULT_DESCRIPTION),
    (SIGNIN_SOURCE, "ResultType", "", _RESULT_TYPE),
    (SIGNIN_SOURCE, "Status", "|contains", _GROUP_OF_VALUES),
    (SIGNIN_SOURCE, "DeviceDetail.trusttype", "", _UNNAMED),
    (SIGNIN_SOURCE, "NetworkLocationDetails", "", _UNNAMED),
    (SIGNIN_SOURCE, "RiskState", "", _UNNAMED),
    (SIGNIN_SOURCE, "conditionalAccessStatus", "", _UNNAMED),
    (SIGNIN_SOURCE, "ActivityDetails", "", _ABSENT),
    (SIGNIN_SOURCE, "Username", "", _ABSENT),
    (SIGNIN_SOURCE, "properties.message", "", _ABSENT),
    ("product: azure, service: riskdetection", "riskEventType", "", _RISK),
    ("product: azure, service: pim", "riskEventType", "", _PIM),
    (OKTA_SOURCE, "debugContext.debugData.logOnlySecurityData", "|contains", _LOG_ONLY),
    (OKTA_SOURCE, "target.displayName", "", _DISPLAY_NAME),
]


@pytest.mark.parametrize(("logsource", "field", "modifier", "why"), REFUSED)
def test_a_refused_okta_or_entra_field_says_why(logsource: str, field: str, modifier: str, why: str):
    message = (
        f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one: {why}. In the rule, "
        f"write the UDM field your parser fills, or map {field} to it in a processing pipeline of your own that runs "
        "before secops_udm"
    )
    for convert in (_search, _yara_l):
        with pytest.raises(SigmaTransformationError) as excinfo:
            convert(_yaml(f"{{'{field}{modifier}': x}}", logsource))
        assert str(excinfo.value) == message

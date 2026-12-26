"""Expected text for repeated fields in a YARA-L rule: "all" and "any" in front of the field name (#75, #179).

REPEATED names the repeated fields (and fields inside a repeated message) that other test modules use. The list is
written by hand from the "Label" column of Google's UDM field list page
(https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list), so that the expected text doesn't come from the
backend's own look-up.
"""

import re

REPEATED = frozenset(
    {
        # The top-level event fields about, intermediary and security_result are repeated.
        "about.file.md5",
        "about.file.sha1",
        "about.file.sha256",
        "about.user.userid",
        "intermediary.hostname",
        "security_result.about.file.sha256",
        "security_result.risk_score",
        "security_result.verdict_info.ml_priority_score",
        # A noun's security_result, its ip, an asset's ip, and a DNS message's questions and answers are repeated.
        "principal.security_result.severity",
        "principal.ip",
        "src.ip",
        "target.ip",
        "observer.ip",
        "intermediary.ip",
        "principal.asset.ip",
        "src.asset.ip",
        "target.asset.ip",
        "network.dns.answers.data",
        "network.dns.questions.name",
        "network.dns.questions.type",
    }
)

_CONDITION = re.compile(r"(\$event[0-9]+\.([A-Za-z0-9_.]+))(?= (?:=|!=|<|<=|>|>=) )")
_CALL = re.compile(r"(net\.ip_in_range_cidr\()(\$event[0-9]+\.([A-Za-z0-9_.]+))")


def every_value(text: str) -> str:
    """The text of YARA-L conditions that are negated, or that mean "not set", with "all" or "any" where it belongs.

    text is written without them. Conditions on fields that aren't in REPEATED stay as they are.
    """
    return _marked(text, "all")


def any_value(text: str) -> str:
    """The same for conditions that aren't negated, or that mean "set": they have "any" (#179)."""
    return _marked(text, "any")


def _marked(text: str, word: str) -> str:
    # A function call has "any" inside it, negated or not.
    text = _CONDITION.sub(lambda m: (f"{word} " if m[2] in REPEATED else "") + m[1], text)
    return _CALL.sub(lambda m: m[1] + ("any " if m[3] in REPEATED else "") + m[2], text)

"""Expected text for repeated fields in a YARA-L rule: "all" and "any" in front of the field name (#75).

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
        # A noun's security_result, its ip, and a DNS message's questions and answers are repeated.
        "principal.security_result.severity",
        "principal.ip",
        "target.ip",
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
    text = _CONDITION.sub(lambda m: ("all " if m[2] in REPEATED else "") + m[1], text)
    return _CALL.sub(lambda m: m[1] + ("any " if m[3] in REPEATED else "") + m[2], text)

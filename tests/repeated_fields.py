"""Expected text for repeated fields: "all" and "any" in front of the field name (#75, #179, #199).

REPEATED names the repeated fields (and fields inside a repeated message) that other test modules use. The list is
written by hand from the "Label" column of Google's UDM field list page
(https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list), so that the expected text doesn't come from the
backend's own look-up.
"""

import re

REPEATED = frozenset(
    {
        # The top-level event fields about, intermediary and security_result are repeated.
        "about.administrative_domain",
        "about.asset.network_domain",
        "about.file.md5",
        "about.file.sha1",
        "about.file.sha256",
        "about.user.userid",
        "intermediary.hostname",
        "security_result.about.file.sha256",
        "security_result.risk_score",
        "security_result.verdict_info.ml_priority_score",
        # A noun's security_result, its ip, an asset's ip, a user's email_addresses, an email's to, and a DNS message's
        # questions and answers are repeated.
        "principal.security_result.severity",
        "principal.ip",
        "src.ip",
        "target.ip",
        "observer.ip",
        "intermediary.ip",
        "principal.asset.ip",
        "src.asset.ip",
        "target.asset.ip",
        "intermediary.user.email_addresses",
        "network.email.to",
        "principal.user.email_addresses",
        "security_result.about.user.email_addresses",
        "target.user.email_addresses",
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


def search_text(text: str) -> str:
    """The UDM search for the text of YARA-L conditions: no event variable, and "all" but never "any" (#199).

    Not for a negated |cidr value on a field in REPEATED, which a search writes as a pattern.
    """
    return text.replace("$event1.", "").replace("any ", "")


def _marked(text: str, word: str) -> str:
    # A function call has "any" inside it, negated or not.
    text = _CONDITION.sub(lambda m: (f"{word} " if m[2] in REPEATED else "") + m[1], text)
    return _CALL.sub(lambda m: m[1] + ("any " if m[3] in REPEATED else "") + m[2], text)

"""Write text from a rule between double quotes, for UDM search queries and YARA-L rules.

Both the backend (query values) and the YARA-L postprocessing step (rule metadata) use these
helpers. This module imports nothing from the backend, so the pipeline modules can import it
without a circular import.
"""

from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation

# Every character Python's str.splitlines() treats as a line boundary
# (https://docs.python.org/3/library/stdtypes.html#str.splitlines): line feed, carriage
# return, line tabulation (\v), form feed (\f), the file, group and record separators,
# next line (U+0085), and the Unicode line and paragraph separators. Google doesn't document
# which characters UDM search or YARA-L treat as the end of a line, so values containing
# any of them are rejected.
LINE_BREAK_CHARS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")


def _check_value_text(text: str, source: SigmaRuleLocation | None, label: str = "Value") -> None:
    """Reject lone surrogates and line breaks in text that goes into a query or a YARA-L rule.

    A surrogate (U+D800 to U+DFFF) is half of a pair that UTF-16 uses for one character. It isn't a
    character by itself and can't be encoded as UTF-8, so writing the query to a file would fail
    (#90). A rule read with SigmaCollection.from_yaml can hold one, written as an escape such as
    "\\uD800". Both halves of a pair written as two such escapes stay two surrogates in Python text,
    so they are rejected too.

    The query must stay on the one line the backend writes: the YARA-L template puts it in
    parentheses on one line and raises if it has a line break, and a "//" comment runs to the end
    of a line. The error message starts with label, followed by the text.
    """
    for c in text:
        if "\ud800" <= c <= "\udfff":
            raise SigmaFeatureNotSupportedByBackendError(
                f"{label} {text!r} contains a lone surrogate U+{ord(c):04X}, which can't be encoded as UTF-8",
                source=source,
            )
        if c in LINE_BREAK_CHARS:
            raise SigmaFeatureNotSupportedByBackendError(
                f"{label} {text!r} contains the line break character U+{ord(c):04X}, which the SecOps backend "
                "can't write into a query",
                source=source,
            )


def quoted_string(text: str, source: SigmaRuleLocation | None = None, label: str = "Value") -> str:
    """Write text as a double-quoted string.

    Query values without wildcards (the backend's _string_literal) and YARA-L meta values
    (_meta_line in postprocessing.py) are written by this function. A map key in a field name, such as
    additional.fields["key"], is accepted only when it is written exactly as this function writes it (split_map_key in
    field_types.py). Two other places write text derived from a rule between double quotes, each with its own guard:
    - the backend's CIDR template, net.ip_in_range_cidr(field, "..."), in
      convert_condition_field_eq_val_cidr, which writes str() of the parsed network and rejects
      a line break, a lone surrogate and an IPv6 scope ID, the only part of a network that can hold arbitrary text;
    - PrependMetadataPostprocessingTransformation (postprocessing.py), which writes event type
      names only after checking each against [A-Z0-9_]+.

    Every backslash is doubled and every double quote gets a backslash in front of it: Google
    documents \\\\ and \\" as the escapes for a backslash and a double quote in quoted strings
    (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference and
    https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). Nothing else is changed.
    Text containing a character from LINE_BREAK_CHARS is rejected, because Google doesn't
    document a line break inside a quoted string, and so is a lone surrogate, which can't be
    encoded as UTF-8 (see _check_value_text). The check runs on the escaped text, so the
    error message shows the value as it would have been written; label starts the message.
    """
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    _check_value_text(escaped, source, label)
    return f'"{escaped}"'

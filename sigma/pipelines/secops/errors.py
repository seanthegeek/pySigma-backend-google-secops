from sigma.exceptions import SigmaRuleLocation, SigmaTransformationError

from .mappings import UNMAPPED_FIELD_REASONS


class InvalidUDMFieldError(SigmaTransformationError):
    """
    Raised for a field that isn't a UDM field and that the pipeline didn't map to one.

    For a field in `UNMAPPED_FIELD_REASONS` (`mappings.py`), which is left unmapped on purpose, the message says why.
    The caller can give a `reason` instead, which it does for some fields that an image load or driver load rule can't
    use (#108), for `username` in a firewall rule (#210), for some fields of proxy and web server rules (#228, #229,
    #235, #236), for some fields of rules with `category: network` and `service: connection` (#236), for some fields of
    rules about events that Sysmon records (#236), and for some fields of Microsoft Entra ID, Okta and Zeek rules (#121,
    #122, #123, #129).

    It is a pySigma error, so sigma-cli prints it as one line, and `collect_errors` (`sigma convert -s`) skips the
    rule instead of stopping. `field` is the field name, and `message` is the text without the rule file.

    `source` is where the rule came from. pySigma adds it to `str()` as " in <path>", so the message names the rule
    file when the rule was loaded from a file (without a line number). A rule parsed from a string has no source:
    `source` is `None` and the message has no suffix.
    """

    def __init__(self, field: str, source: SigmaRuleLocation | None = None, reason: str | None = None):
        self.field = field
        self.reason = reason
        self.message = f"Field {field!r} isn't a UDM field, and the secops_udm pipeline didn't map it to one"
        if reason := reason or UNMAPPED_FIELD_REASONS.get(field):
            self.message += f": {reason}"
        super().__init__(self.message, source=source)

    def __reduce__(self):
        # The default rebuilds the error from `args`, which holds the message and not `field`, so a copy or a
        # pickle round trip would build a different message.
        return (type(self), (self.field, self.source, self.reason))

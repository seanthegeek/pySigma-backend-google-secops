"""A pipeline step for tests that stands in for an operator's own step."""

from dataclasses import dataclass

from sigma.processing.transformations.base import StringValueTransformation


@dataclass
class RemoveText(StringValueTransformation):
    """Removes a text (by default "pre") from each text part of a string value, as an operator's pipeline might.

    pySigma's map_str_parts keeps a part that becomes empty, so "pre*" has the parts "" and "*" afterwards, which
    mean "*".
    """

    text: str = "pre"

    def apply_string_value(self, field, val):
        return val.map_str_parts(lambda text: text.replace(self.text, ""))

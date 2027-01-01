"""What differs between the pySigma versions the tests run on, and the value types pySigma has."""

from importlib.metadata import version

import sigma.modifiers
from sigma.types import SigmaString, SigmaType

PYSIGMA_2_6_OR_NEWER = tuple(int(part) for part in version("pysigma").split(".")[:2]) >= (2, 6)


def all_subclasses(root: type) -> list[type]:
    """Every class derived from root, directly or not."""
    found: list[type] = []
    for sub in root.__subclasses__():
        found.append(sub)
        found.extend(all_subclasses(sub))
    return found


def value_types() -> list[type]:
    """The subclasses of SigmaType that pySigma and this package define, not those that other tests define."""
    return [t for t in all_subclasses(SigmaType) if t.__module__.startswith("sigma.")]


def encoded_strings(text: str) -> dict[type, SigmaType]:
    """A value of each of pySigma's strings that carry encoded bytes, by its type. Before 2.6.0 it has none.

    `|wide` (also written `|utf16le`), `|utf16` and `|utf16be` make one to hand the bytes to a `|base64` or
    `|base64offset` that follows (with or without `|cased`), which turns it into one or several ordinary strings. So no
    parsed rule keeps one, and a test puts one in place after parsing.
    """
    found: dict[type, SigmaType] = {}
    for name in ("_EncodedSigmaString", "_EncodedSigmaCasedString"):
        value_type = getattr(sigma.modifiers, name, None)
        if value_type is not None:
            found[value_type] = value_type.with_encoded_bytes(SigmaString(text), text.encode("utf-16le"))
    return found

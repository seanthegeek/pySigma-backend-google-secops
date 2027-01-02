"""Hash values: the algorithm a rule names for a value, and where an import hash goes (#110).

Sigma rules write Sysmon's ``Hashes`` values as ``ALGO=value`` (``MD5=09D2...``, ``IMPHASH=AAAA``), and some as
``ALGO|value``. UDM keeps each digest alone in a field for its algorithm, so the pipeline's hash step
(``RemoveHashAlgoFromValueTransformation`` in ``transformations.py``) removes the prefix and records the algorithm on
the value with ``with_hash_algorithm``. ``hash_algorithm`` reads it back.

The algorithm is kept as a plain Python attribute of the value object, which a rule's YAML can't set. A later step
that builds a new value object loses it; the value is then treated as a hash of unknown algorithm.

pySigma's ``to_dict()`` doesn't save the attribute, so the hash step gives it the value with ``MD5=``, ``SHA1=`` or
``SHA256=`` in front again (#191). Converting the saved rule with ``secops_udm`` removes and records the prefix as
before. An import hash is saved without one, because its field already says what it is.

Google's WINDOWS_SYSMON parser page
(https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) says: "The KV filter is used
to extract the IMPHASH from the Hashes log field. IMPHASH extracted field is mapped to the
target.process.file.file_metadata.pe.import_hash UDM field." The grouped ``hash`` field has no import hash member, so
an import hash value goes to ``IMPORT_HASH_FIELD`` instead (not yet checked on a tenant, #55 M6).

The events of an endpoint product can have it in another field, or in several. The product's pipeline (``edr.py``) then
records them on the rule with ``record_import_hash_fields``, and the hash step uses them in place of
``IMPORT_HASH_FIELD``. They are kept as a plain attribute of the rule object, which a rule file can't set.
"""

from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule
from sigma.types import SigmaString

IMPORT_HASH_FIELD = "target.process.file.file_metadata.pe.import_hash"
"""The UDM field Google's WINDOWS_SYSMON parser writes the IMPHASH value of ``Hashes`` to."""

VIRUSTOTAL_IMPORT_HASH_FIELD = "target.process.file.pe_file.imphash"
"""The UDM field that has the import hash of a process's file when SecOps adds it from VirusTotal (#214)."""

TARGET_FILE_IMPORT_HASH_FIELD = "target.file.pe_file.imphash"
"""The same field of the file that an event is about. In CrowdStrike Falcon's events about a loaded driver, both have
values (#214)."""

IMPHASH = "imphash"

KNOWN_ALGORITHMS = frozenset({"md5", "sha1", "sha256", IMPHASH})
"""The algorithms a prefix may name, in lower case. A prefix is compared with them in lower case and without ``-``
and ``_``. Any other ``ALGO=`` prefix is rejected, and so is ``SHA512|``."""

_ALGORITHM_ATTRIBUTE = "_secops_hash_algorithm"
_IMPORT_HASH_FIELDS_ATTRIBUTE = "_secops_import_hash_fields"


def with_hash_algorithm(value: SigmaString, algorithm: str) -> SigmaString:
    """Record the algorithm, one of ``KNOWN_ALGORITHMS``, on value and return value."""
    setattr(value, _ALGORITHM_ATTRIBUTE, algorithm)
    return value


def hash_algorithm(value: object) -> str | None:
    """The algorithm the hash step recorded on value, or None when it recorded none."""
    algorithm = getattr(value, _ALGORITHM_ATTRIBUTE, None)
    return algorithm if isinstance(value, SigmaString) and algorithm in KNOWN_ALGORITHMS else None


def record_import_hash_fields(rule: SigmaRule | SigmaCorrelationRule, fields: tuple[str, ...]) -> None:
    """Record the UDM fields that can have the import hash in the events a rule is about."""
    setattr(rule, _IMPORT_HASH_FIELDS_ATTRIBUTE, fields)


def import_hash_fields_of(rule: SigmaRule | SigmaCorrelationRule) -> tuple[str, ...]:
    """The fields recorded for a rule, or only ``IMPORT_HASH_FIELD`` when none were."""
    return getattr(rule, _IMPORT_HASH_FIELDS_ATTRIBUTE, (IMPORT_HASH_FIELD,))

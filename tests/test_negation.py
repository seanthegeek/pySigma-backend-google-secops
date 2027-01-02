"""Negation is written by structure, not dropped or misplaced (#30, AttackIQ#7).

Each Sigma value shape is converted under conditions that negate it alone, inside AND and OR, through De Morgan's
laws (NOT (a AND b) is (NOT a) OR (NOT b), and NOT (a OR b) is (NOT a) AND (NOT b)) and through a double negation.
The expected text was worked out from those rules, not copied from the backend's output. The default output and
the whole YARA-L rule are compared as complete strings.

A negated value list on a string field is one != per value, each value anchored and escaped as it is alone (#18, #28;
tests/test_value_lists.py checks the list shapes), and without nocase when the values are |cased (#29).

The queries are also checked against the rule's meaning on sample events (tests/query_oracle.py), which guards the
grouping and the AND/OR swap, and every Sigma value type is checked to be negated or rejected.
"""

import re
from collections.abc import Iterable
from typing import TypeVar

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.device_paths import DevicePath
from sigma.pipelines.secops.registry import FixedPattern, RegistryPath
from sigma.pipelines.secops.transformations import _ExistsFromStar
from sigma.pipelines.secops.web import UrlPattern
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import DropDetectionItemTransformation, QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaRegularExpression,
    SigmaString,
    SigmaTimestampPart,
    SigmaType,
)
from tests.pysigma_versions import all_subclasses, encoded_strings, value_types
from tests.query_oracle import (
    SAMPLES,
    Event,
    UnsupportedQuery,
    compile_query,
    disagreements,
    has_or_outside_parentheses,
    sample_events,
    sigma_matches,
)

# The UDM fields the network_connection mappings give for the Sigma fields below. The expected text uses the short
# names, which _expected replaces.
FIELDS = {
    "IMG": "principal.process.file.full_path",  # Image
    "USER": "principal.user.userid",  # User
    "PORT": "target.port",  # DestinationPort
    "IP": "target.ip",  # DestinationIp
    "PROTO": "network.ip_protocol",  # Protocol, an enum field
}

# The value shapes under test, each the body of the "sel" section. |neq negates the section itself.
SHAPES: dict[str, str] = {
    "number": "DestinationPort: 80",
    "neq": "Image|neq: 'a.exe'",
    "cidr": "DestinationIp|cidr: 10.0.0.0/8",
    "cidr list": "DestinationIp|cidr: [10.0.0.0/8, 192.168.0.0/16]",
    "lt": "DestinationPort|lt: 1024",
    "gte": "DestinationPort|gte: 1024",
    "gte zero": "DestinationPort|gte: 0",
    "gt": "DestinationPort|gt: 1024",
    "lte": "DestinationPort|lte: 1024",
    "exists true": "Image|exists: true",
    "exists false": "Image|exists: false",
    "null": "Image: null",
    "re": "Image|re: 'a.c'",
    "re list": "Image|re: ['a.c', 'd.f']",
    "re i": "Image|re|i: 'a.c'",
    "re i list": "Image|re|i: ['a.c', 'd.f']",
    "plain string": "Image: 'a.exe'",
    "contains": "Image|contains: 'abc'",
    "cased contains": "Image|cased|contains: 'Abc'",
    "cased startswith": "Image|cased|startswith: 'Abc'",
    "cased endswith": "Image|cased|endswith: 'Abc'",
    "contains all": "Image|contains|all: ['abc', 'def']",
    "two fields": "Image: 'a.exe'\n        DestinationPort: 80",
    "two maps": "- Image: 'a.exe'\n        - DestinationPort: 80",
    "windash": "Image|windash|contains: ' -c '",
    "number list": "DestinationPort: [80, 443]",
    "number null": "DestinationPort: null",
    "number empty string": "DestinationPort: ''",
    "number exists": "DestinationPort|exists: true",
    "number not exists": "DestinationPort|exists: false",
    "string list": "Image: ['a.exe', 'b.exe']",
    "cased list": "Image|cased: ['Abc', 'b.exe']",
    "enum value": "Protocol: tcp",
    "enum list": "Protocol: [tcp, udp]",
    "enum startswith": "Protocol|startswith: ic",
    "enum re": "Protocol|re: 'ICMP|IGMP'",
    "enum any": "Protocol: '*'",
    "enum null": "Protocol: null",
    "enum empty string": "Protocol: ''",
    "enum exists": "Protocol|exists: true",
    "enum not exists": "Protocol|exists: false",
    "enum re or unset": "Protocol|re: '^(TCP)?$'",
    "field reference": "Image|fieldref: User",
}

CONDITIONS = [
    "not sel",
    "other and not sel",
    "other or not sel",
    "not (sel and other)",
    "not (sel or other)",
    "not 1 of sel*",
    "not all of sel*",
    "not (not sel)",
    "not (other and not sel)",
    "other and not (not sel)",
]

# The query for each shape and condition, before the event-type condition is put in front. "sel" is the shape
# without negation, as the backend wrote it before this change. sel2 (in "1 of sel*" and "all of sel*") is
# User: bob, and other is User: alice.
EXPECTED: dict[str, dict[str, str]] = {
    "field reference": {
        "sel": '(IMG = USER nocase AND IMG != "")',
        "not sel": '(IMG != USER nocase OR IMG = "" OR USER = "")',
        "other and not sel": 'USER = "alice" nocase AND (IMG != USER nocase OR IMG = "" OR USER = "")',
        "other or not sel": 'USER = "alice" nocase OR ((IMG != USER nocase OR IMG = "" OR USER = ""))',
        "not (sel and other)": '((IMG != USER nocase OR IMG = "" OR USER = "")) OR (USER != "alice" nocase)',
        "not (sel or other)": '(IMG != USER nocase OR IMG = "" OR USER = "") AND USER != "alice" nocase',
        "not 1 of sel*": '(IMG != USER nocase OR IMG = "" OR USER = "") AND USER != "bob" nocase',
        "not all of sel*": '((IMG != USER nocase OR IMG = "" OR USER = "")) OR (USER != "bob" nocase)',
        "not (not sel)": '(IMG = USER nocase AND IMG != "")',
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG = USER nocase AND IMG != "")',
        "other and not (not sel)": 'USER = "alice" nocase AND (IMG = USER nocase AND IMG != "")',
    },
    "number": {
        "sel": "PORT = 80",
        "not sel": "PORT != 80",
        "other and not sel": 'USER = "alice" nocase AND PORT != 80',
        "other or not sel": 'USER = "alice" nocase OR (PORT != 80)',
        "not (sel and other)": '(PORT != 80) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT != 80 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT != 80 AND USER != "bob" nocase',
        "not all of sel*": '(PORT != 80) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT = 80",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT = 80',
        "other and not (not sel)": 'USER = "alice" nocase AND PORT = 80',
    },
    "neq": {
        "sel": 'IMG != "a.exe" nocase',
        "not sel": 'IMG = "a.exe" nocase',
        "other and not sel": 'USER = "alice" nocase AND IMG = "a.exe" nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG = "a.exe" nocase)',
        "not (sel and other)": 'IMG = "a.exe" nocase OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG = "a.exe" nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG = "a.exe" nocase AND USER != "bob" nocase',
        "not all of sel*": 'IMG = "a.exe" nocase OR (USER != "bob" nocase)',
        "not (not sel)": 'IMG != "a.exe" nocase',
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG != "a.exe" nocase)',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG != "a.exe" nocase',
    },
    "cidr": {
        "sel": 'net.ip_in_range_cidr(IP, "10.0.0.0/8")',
        "not sel": '(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8"))',
        "other and not sel": 'USER = "alice" nocase AND (NOT net.ip_in_range_cidr(IP, "10.0.0.0/8"))',
        "other or not sel": 'USER = "alice" nocase OR ((NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")))',
        "not (sel and other)": '((NOT net.ip_in_range_cidr(IP, "10.0.0.0/8"))) OR (USER != "alice" nocase)',
        "not (sel or other)": '(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND USER != "alice" nocase',
        "not 1 of sel*": '(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND USER != "bob" nocase',
        "not all of sel*": '((NOT net.ip_in_range_cidr(IP, "10.0.0.0/8"))) OR (USER != "bob" nocase)',
        "not (not sel)": 'net.ip_in_range_cidr(IP, "10.0.0.0/8")',
        "not (other and not sel)": '(USER != "alice" nocase) OR net.ip_in_range_cidr(IP, "10.0.0.0/8")',
        "other and not (not sel)": 'USER = "alice" nocase AND net.ip_in_range_cidr(IP, "10.0.0.0/8")',
    },
    "cidr list": {
        "sel": '(net.ip_in_range_cidr(IP, "10.0.0.0/8") OR net.ip_in_range_cidr(IP, "192.168.0.0/16"))',
        "not sel": '(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND (NOT net.ip_in_range_cidr(IP, "192.168.0.0/16"))',
        "other and not sel": 'USER = "alice" nocase AND (NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND (NOT net.ip_in_range_cidr(IP, "192.168.0.0/16"))',
        "other or not sel": 'USER = "alice" nocase OR ((NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND (NOT net.ip_in_range_cidr(IP, "192.168.0.0/16")))',
        "not (sel and other)": '((NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND (NOT net.ip_in_range_cidr(IP, "192.168.0.0/16"))) OR (USER != "alice" nocase)',
        "not (sel or other)": '(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND (NOT net.ip_in_range_cidr(IP, "192.168.0.0/16")) AND USER != "alice" nocase',
        "not 1 of sel*": '(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND (NOT net.ip_in_range_cidr(IP, "192.168.0.0/16")) AND USER != "bob" nocase',
        "not all of sel*": '((NOT net.ip_in_range_cidr(IP, "10.0.0.0/8")) AND (NOT net.ip_in_range_cidr(IP, "192.168.0.0/16"))) OR (USER != "bob" nocase)',
        "not (not sel)": '(net.ip_in_range_cidr(IP, "10.0.0.0/8") OR net.ip_in_range_cidr(IP, "192.168.0.0/16"))',
        "not (other and not sel)": '(USER != "alice" nocase) OR (net.ip_in_range_cidr(IP, "10.0.0.0/8") OR net.ip_in_range_cidr(IP, "192.168.0.0/16"))',
        "other and not (not sel)": 'USER = "alice" nocase AND ((net.ip_in_range_cidr(IP, "10.0.0.0/8") OR net.ip_in_range_cidr(IP, "192.168.0.0/16")))',
    },
    "lt": {
        "sel": "(PORT < 1024 AND PORT != 0)",
        "not sel": "(PORT >= 1024 OR PORT = 0)",
        "other and not sel": 'USER = "alice" nocase AND (PORT >= 1024 OR PORT = 0)',
        "other or not sel": 'USER = "alice" nocase OR ((PORT >= 1024 OR PORT = 0))',
        "not (sel and other)": '((PORT >= 1024 OR PORT = 0)) OR (USER != "alice" nocase)',
        "not (sel or other)": '(PORT >= 1024 OR PORT = 0) AND USER != "alice" nocase',
        "not 1 of sel*": '(PORT >= 1024 OR PORT = 0) AND USER != "bob" nocase',
        "not all of sel*": '((PORT >= 1024 OR PORT = 0)) OR (USER != "bob" nocase)',
        "not (not sel)": "(PORT < 1024 AND PORT != 0)",
        "not (other and not sel)": '(USER != "alice" nocase) OR (PORT < 1024 AND PORT != 0)',
        "other and not (not sel)": 'USER = "alice" nocase AND (PORT < 1024 AND PORT != 0)',
    },
    "gte": {
        "sel": "PORT >= 1024",
        "not sel": "PORT < 1024",
        "other and not sel": 'USER = "alice" nocase AND PORT < 1024',
        "other or not sel": 'USER = "alice" nocase OR (PORT < 1024)',
        "not (sel and other)": '(PORT < 1024) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT < 1024 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT < 1024 AND USER != "bob" nocase',
        "not all of sel*": '(PORT < 1024) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT >= 1024",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT >= 1024',
        "other and not (not sel)": 'USER = "alice" nocase AND PORT >= 1024',
    },
    "gte zero": {
        "sel": "(PORT >= 0 AND PORT != 0)",
        "not sel": "(PORT < 0 OR PORT = 0)",
        "other and not sel": 'USER = "alice" nocase AND (PORT < 0 OR PORT = 0)',
        "other or not sel": 'USER = "alice" nocase OR ((PORT < 0 OR PORT = 0))',
        "not (sel and other)": '((PORT < 0 OR PORT = 0)) OR (USER != "alice" nocase)',
        "not (sel or other)": '(PORT < 0 OR PORT = 0) AND USER != "alice" nocase',
        "not 1 of sel*": '(PORT < 0 OR PORT = 0) AND USER != "bob" nocase',
        "not all of sel*": '((PORT < 0 OR PORT = 0)) OR (USER != "bob" nocase)',
        "not (not sel)": "(PORT >= 0 AND PORT != 0)",
        "not (other and not sel)": '(USER != "alice" nocase) OR (PORT >= 0 AND PORT != 0)',
        "other and not (not sel)": 'USER = "alice" nocase AND (PORT >= 0 AND PORT != 0)',
    },
    "gt": {
        "sel": "PORT > 1024",
        "not sel": "PORT <= 1024",
        "other and not sel": 'USER = "alice" nocase AND PORT <= 1024',
        "other or not sel": 'USER = "alice" nocase OR (PORT <= 1024)',
        "not (sel and other)": '(PORT <= 1024) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT <= 1024 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT <= 1024 AND USER != "bob" nocase',
        "not all of sel*": '(PORT <= 1024) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT > 1024",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT > 1024',
        "other and not (not sel)": 'USER = "alice" nocase AND PORT > 1024',
    },
    "lte": {
        "sel": "(PORT <= 1024 AND PORT != 0)",
        "not sel": "(PORT > 1024 OR PORT = 0)",
        "other and not sel": 'USER = "alice" nocase AND (PORT > 1024 OR PORT = 0)',
        "other or not sel": 'USER = "alice" nocase OR ((PORT > 1024 OR PORT = 0))',
        "not (sel and other)": '((PORT > 1024 OR PORT = 0)) OR (USER != "alice" nocase)',
        "not (sel or other)": '(PORT > 1024 OR PORT = 0) AND USER != "alice" nocase',
        "not 1 of sel*": '(PORT > 1024 OR PORT = 0) AND USER != "bob" nocase',
        "not all of sel*": '((PORT > 1024 OR PORT = 0)) OR (USER != "bob" nocase)',
        "not (not sel)": "(PORT <= 1024 AND PORT != 0)",
        "not (other and not sel)": '(USER != "alice" nocase) OR (PORT <= 1024 AND PORT != 0)',
        "other and not (not sel)": 'USER = "alice" nocase AND (PORT <= 1024 AND PORT != 0)',
    },
    "exists true": {
        "sel": 'IMG != ""',
        "not sel": 'IMG = ""',
        "other and not sel": 'USER = "alice" nocase AND IMG = ""',
        "other or not sel": 'USER = "alice" nocase OR (IMG = "")',
        "not (sel and other)": '(IMG = "") OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG = "" AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG = "" AND USER != "bob" nocase',
        "not all of sel*": '(IMG = "") OR (USER != "bob" nocase)',
        "not (not sel)": 'IMG != ""',
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG != ""',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG != ""',
    },
    "exists false": {
        "sel": 'IMG = ""',
        "not sel": 'IMG != ""',
        "other and not sel": 'USER = "alice" nocase AND IMG != ""',
        "other or not sel": 'USER = "alice" nocase OR (IMG != "")',
        "not (sel and other)": '(IMG != "") OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != "" AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != "" AND USER != "bob" nocase',
        "not all of sel*": '(IMG != "") OR (USER != "bob" nocase)',
        "not (not sel)": 'IMG = ""',
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = ""',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = ""',
    },
    "null": {
        "sel": 'IMG = ""',
        "not sel": 'IMG != ""',
        "other and not sel": 'USER = "alice" nocase AND IMG != ""',
        "other or not sel": 'USER = "alice" nocase OR (IMG != "")',
        "not (sel and other)": '(IMG != "") OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != "" AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != "" AND USER != "bob" nocase',
        "not all of sel*": '(IMG != "") OR (USER != "bob" nocase)',
        "not (not sel)": 'IMG = ""',
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = ""',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = ""',
    },
    "re": {
        "sel": "IMG = /a.c/",
        "not sel": "IMG != /a.c/",
        "other and not sel": 'USER = "alice" nocase AND IMG != /a.c/',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /a.c/)',
        "not (sel and other)": '(IMG != /a.c/) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /a.c/ AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /a.c/ AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /a.c/) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /a.c/",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /a.c/',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /a.c/',
    },
    "re i": {
        "sel": "IMG = /(?i)a.c/ nocase",
        "not sel": "IMG != /(?i)a.c/ nocase",
        "other and not sel": 'USER = "alice" nocase AND IMG != /(?i)a.c/ nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /(?i)a.c/ nocase)',
        "not (sel and other)": '(IMG != /(?i)a.c/ nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /(?i)a.c/ nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /(?i)a.c/ nocase AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /(?i)a.c/ nocase) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /(?i)a.c/ nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /(?i)a.c/ nocase',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /(?i)a.c/ nocase',
    },
    "re list": {
        "sel": "(IMG = /a.c/ OR IMG = /d.f/)",
        "not sel": "IMG != /a.c/ AND IMG != /d.f/",
        "other and not sel": 'USER = "alice" nocase AND IMG != /a.c/ AND IMG != /d.f/',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /a.c/ AND IMG != /d.f/)',
        "not (sel and other)": '(IMG != /a.c/ AND IMG != /d.f/) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /a.c/ AND IMG != /d.f/ AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /a.c/ AND IMG != /d.f/ AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /a.c/ AND IMG != /d.f/) OR (USER != "bob" nocase)',
        "not (not sel)": "(IMG = /a.c/ OR IMG = /d.f/)",
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG = /a.c/ OR IMG = /d.f/)',
        "other and not (not sel)": 'USER = "alice" nocase AND ((IMG = /a.c/ OR IMG = /d.f/))',
    },
    "re i list": {
        "sel": "(IMG = /(?i)a.c/ nocase OR IMG = /(?i)d.f/ nocase)",
        "not sel": "IMG != /(?i)a.c/ nocase AND IMG != /(?i)d.f/ nocase",
        "other and not sel": 'USER = "alice" nocase AND IMG != /(?i)a.c/ nocase AND IMG != /(?i)d.f/ nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /(?i)a.c/ nocase AND IMG != /(?i)d.f/ nocase)',
        "not (sel and other)": '(IMG != /(?i)a.c/ nocase AND IMG != /(?i)d.f/ nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /(?i)a.c/ nocase AND IMG != /(?i)d.f/ nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /(?i)a.c/ nocase AND IMG != /(?i)d.f/ nocase AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /(?i)a.c/ nocase AND IMG != /(?i)d.f/ nocase) OR (USER != "bob" nocase)',
        "not (not sel)": "(IMG = /(?i)a.c/ nocase OR IMG = /(?i)d.f/ nocase)",
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG = /(?i)a.c/ nocase OR IMG = /(?i)d.f/ nocase)',
        "other and not (not sel)": 'USER = "alice" nocase AND ((IMG = /(?i)a.c/ nocase OR IMG = /(?i)d.f/ nocase))',
    },
    "plain string": {
        "sel": 'IMG = "a.exe" nocase',
        "not sel": 'IMG != "a.exe" nocase',
        "other and not sel": 'USER = "alice" nocase AND IMG != "a.exe" nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG != "a.exe" nocase)',
        "not (sel and other)": '(IMG != "a.exe" nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != "a.exe" nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != "a.exe" nocase AND USER != "bob" nocase',
        "not all of sel*": '(IMG != "a.exe" nocase) OR (USER != "bob" nocase)',
        "not (not sel)": 'IMG = "a.exe" nocase',
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = "a.exe" nocase',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = "a.exe" nocase',
    },
    "contains": {
        "sel": "IMG = /abc/ nocase",
        "not sel": "IMG != /abc/ nocase",
        "other and not sel": 'USER = "alice" nocase AND IMG != /abc/ nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /abc/ nocase)',
        "not (sel and other)": '(IMG != /abc/ nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /abc/ nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /abc/ nocase AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /abc/ nocase) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /abc/ nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /abc/ nocase',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /abc/ nocase',
    },
    "cased contains": {
        "sel": "IMG = /Abc/",
        "not sel": "IMG != /Abc/",
        "other and not sel": 'USER = "alice" nocase AND IMG != /Abc/',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /Abc/)',
        "not (sel and other)": '(IMG != /Abc/) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /Abc/ AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /Abc/ AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /Abc/) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /Abc/",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /Abc/',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /Abc/',
    },
    "cased startswith": {
        "sel": "IMG = /^Abc/",
        "not sel": "IMG != /^Abc/",
        "other and not sel": 'USER = "alice" nocase AND IMG != /^Abc/',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /^Abc/)',
        "not (sel and other)": '(IMG != /^Abc/) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /^Abc/ AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /^Abc/ AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /^Abc/) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /^Abc/",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /^Abc/',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /^Abc/',
    },
    "cased endswith": {
        "sel": "IMG = /Abc$/",
        "not sel": "IMG != /Abc$/",
        "other and not sel": 'USER = "alice" nocase AND IMG != /Abc$/',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /Abc$/)',
        "not (sel and other)": '(IMG != /Abc$/) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /Abc$/ AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /Abc$/ AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /Abc$/) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /Abc$/",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /Abc$/',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /Abc$/',
    },
    "contains all": {
        "sel": "IMG = /abc/ nocase AND IMG = /def/ nocase",
        "not sel": "(IMG != /abc/ nocase) OR (IMG != /def/ nocase)",
        "other and not sel": 'USER = "alice" nocase AND ((IMG != /abc/ nocase) OR (IMG != /def/ nocase))',
        "other or not sel": 'USER = "alice" nocase OR ((IMG != /abc/ nocase) OR (IMG != /def/ nocase))',
        "not (sel and other)": '(IMG != /abc/ nocase) OR (IMG != /def/ nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": '((IMG != /abc/ nocase) OR (IMG != /def/ nocase)) AND USER != "alice" nocase',
        "not 1 of sel*": '((IMG != /abc/ nocase) OR (IMG != /def/ nocase)) AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /abc/ nocase) OR (IMG != /def/ nocase) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /abc/ nocase AND IMG = /def/ nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG = /abc/ nocase AND IMG = /def/ nocase)',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /abc/ nocase AND IMG = /def/ nocase',
    },
    "two fields": {
        "sel": 'IMG = "a.exe" nocase AND PORT = 80',
        "not sel": '(IMG != "a.exe" nocase) OR (PORT != 80)',
        "other and not sel": 'USER = "alice" nocase AND ((IMG != "a.exe" nocase) OR (PORT != 80))',
        "other or not sel": 'USER = "alice" nocase OR ((IMG != "a.exe" nocase) OR (PORT != 80))',
        "not (sel and other)": '(IMG != "a.exe" nocase) OR (PORT != 80) OR (USER != "alice" nocase)',
        "not (sel or other)": '((IMG != "a.exe" nocase) OR (PORT != 80)) AND USER != "alice" nocase',
        "not 1 of sel*": '((IMG != "a.exe" nocase) OR (PORT != 80)) AND USER != "bob" nocase',
        "not all of sel*": '(IMG != "a.exe" nocase) OR (PORT != 80) OR (USER != "bob" nocase)',
        "not (not sel)": 'IMG = "a.exe" nocase AND PORT = 80',
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG = "a.exe" nocase AND PORT = 80)',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = "a.exe" nocase AND PORT = 80',
    },
    "two maps": {
        "sel": '(IMG = "a.exe" nocase OR PORT = 80)',
        "not sel": 'IMG != "a.exe" nocase AND PORT != 80',
        "other and not sel": 'USER = "alice" nocase AND IMG != "a.exe" nocase AND PORT != 80',
        "other or not sel": 'USER = "alice" nocase OR (IMG != "a.exe" nocase AND PORT != 80)',
        "not (sel and other)": '(IMG != "a.exe" nocase AND PORT != 80) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != "a.exe" nocase AND PORT != 80 AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != "a.exe" nocase AND PORT != 80 AND USER != "bob" nocase',
        "not all of sel*": '(IMG != "a.exe" nocase AND PORT != 80) OR (USER != "bob" nocase)',
        "not (not sel)": '(IMG = "a.exe" nocase OR PORT = 80)',
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG = "a.exe" nocase OR PORT = 80)',
        "other and not (not sel)": 'USER = "alice" nocase AND ((IMG = "a.exe" nocase OR PORT = 80))',
    },
    "windash": {
        "sel": "IMG = / -c / nocase OR IMG = / \\/c / nocase OR IMG = / \u2013c / nocase OR IMG = / \u2014c / nocase OR IMG = / \u2015c / nocase",
        "not sel": "IMG != / -c / nocase AND IMG != / \\/c / nocase AND IMG != / \u2013c / nocase AND IMG != / \u2014c / nocase AND IMG != / \u2015c / nocase",
        "other and not sel": 'USER = "alice" nocase AND IMG != / -c / nocase AND IMG != / \\/c / nocase AND IMG != / \u2013c / nocase AND IMG != / \u2014c / nocase AND IMG != / \u2015c / nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG != / -c / nocase AND IMG != / \\/c / nocase AND IMG != / \u2013c / nocase AND IMG != / \u2014c / nocase AND IMG != / \u2015c / nocase)',
        "not (sel and other)": '(IMG != / -c / nocase AND IMG != / \\/c / nocase AND IMG != / \u2013c / nocase AND IMG != / \u2014c / nocase AND IMG != / \u2015c / nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != / -c / nocase AND IMG != / \\/c / nocase AND IMG != / \u2013c / nocase AND IMG != / \u2014c / nocase AND IMG != / \u2015c / nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != / -c / nocase AND IMG != / \\/c / nocase AND IMG != / \u2013c / nocase AND IMG != / \u2014c / nocase AND IMG != / \u2015c / nocase AND USER != "bob" nocase',
        "not all of sel*": '(IMG != / -c / nocase AND IMG != / \\/c / nocase AND IMG != / \u2013c / nocase AND IMG != / \u2014c / nocase AND IMG != / \u2015c / nocase) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = / -c / nocase OR IMG = / \\/c / nocase OR IMG = / \u2013c / nocase OR IMG = / \u2014c / nocase OR IMG = / \u2015c / nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = / -c / nocase OR IMG = / \\/c / nocase OR IMG = / \u2013c / nocase OR IMG = / \u2014c / nocase OR IMG = / \u2015c / nocase',
        "other and not (not sel)": 'USER = "alice" nocase AND (IMG = / -c / nocase OR IMG = / \\/c / nocase OR IMG = / \u2013c / nocase OR IMG = / \u2014c / nocase OR IMG = / \u2015c / nocase)',
    },
    # A list on a numeric field is written as one = comparison per value, never as a regular expression, which
    # SecOps rejects on a numeric field (#83). The old /80|443/ also matched 8080 (AttackIQ#10).
    "number list": {
        "sel": "(PORT = 80 OR PORT = 443)",
        "not sel": "PORT != 80 AND PORT != 443",
        "other and not sel": 'USER = "alice" nocase AND PORT != 80 AND PORT != 443',
        "other or not sel": 'USER = "alice" nocase OR (PORT != 80 AND PORT != 443)',
        "not (sel and other)": '(PORT != 80 AND PORT != 443) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT != 80 AND PORT != 443 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT != 80 AND PORT != 443 AND USER != "bob" nocase',
        "not all of sel*": '(PORT != 80 AND PORT != 443) OR (USER != "bob" nocase)',
        "not (not sel)": "(PORT = 80 OR PORT = 443)",
        "not (other and not sel)": '(USER != "alice" nocase) OR (PORT = 80 OR PORT = 443)',
        "other and not (not sel)": 'USER = "alice" nocase AND ((PORT = 80 OR PORT = 443))',
    },
    # null, an empty string and exists on a numeric field compare with 0, a number's zero value (#83).
    "number null": {
        "sel": "PORT = 0",
        "not sel": "PORT != 0",
        "other and not sel": 'USER = "alice" nocase AND PORT != 0',
        "other or not sel": 'USER = "alice" nocase OR (PORT != 0)',
        "not (sel and other)": '(PORT != 0) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT != 0 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT != 0 AND USER != "bob" nocase',
        "not all of sel*": '(PORT != 0) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT = 0",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT = 0',
        "other and not (not sel)": 'USER = "alice" nocase AND PORT = 0',
    },
    "number empty string": {
        "sel": "PORT = 0",
        "not sel": "PORT != 0",
        "other and not sel": 'USER = "alice" nocase AND PORT != 0',
        "other or not sel": 'USER = "alice" nocase OR (PORT != 0)',
        "not (sel and other)": '(PORT != 0) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT != 0 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT != 0 AND USER != "bob" nocase',
        "not all of sel*": '(PORT != 0) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT = 0",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT = 0',
        "other and not (not sel)": 'USER = "alice" nocase AND PORT = 0',
    },
    "number exists": {
        "sel": "PORT != 0",
        "not sel": "PORT = 0",
        "other and not sel": 'USER = "alice" nocase AND PORT = 0',
        "other or not sel": 'USER = "alice" nocase OR (PORT = 0)',
        "not (sel and other)": '(PORT = 0) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT = 0 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT = 0 AND USER != "bob" nocase',
        "not all of sel*": '(PORT = 0) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT != 0",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT != 0',
        "other and not (not sel)": 'USER = "alice" nocase AND PORT != 0',
    },
    "number not exists": {
        "sel": "PORT = 0",
        "not sel": "PORT != 0",
        "other and not sel": 'USER = "alice" nocase AND PORT != 0',
        "other or not sel": 'USER = "alice" nocase OR (PORT != 0)',
        "not (sel and other)": '(PORT != 0) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT != 0 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT != 0 AND USER != "bob" nocase',
        "not all of sel*": '(PORT != 0) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT = 0",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT = 0',
        "other and not (not sel)": 'USER = "alice" nocase AND PORT = 0',
    },
    "string list": {
        "sel": "IMG = /^a\\.exe$|^b\\.exe$/ nocase",
        "not sel": "(IMG != /^a\\.exe$/ nocase AND IMG != /^b\\.exe$/ nocase)",
        "other and not sel": 'USER = "alice" nocase AND (IMG != /^a\\.exe$/ nocase AND IMG != /^b\\.exe$/ nocase)',
        "other or not sel": 'USER = "alice" nocase OR ((IMG != /^a\\.exe$/ nocase AND IMG != /^b\\.exe$/ nocase))',
        "not (sel and other)": (
            '((IMG != /^a\\.exe$/ nocase AND IMG != /^b\\.exe$/ nocase)) OR (USER != "alice" nocase)'
        ),
        "not (sel or other)": '(IMG != /^a\\.exe$/ nocase AND IMG != /^b\\.exe$/ nocase) AND USER != "alice" nocase',
        "not 1 of sel*": '(IMG != /^a\\.exe$/ nocase AND IMG != /^b\\.exe$/ nocase) AND USER != "bob" nocase',
        "not all of sel*": '((IMG != /^a\\.exe$/ nocase AND IMG != /^b\\.exe$/ nocase)) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /^a\\.exe$|^b\\.exe$/ nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /^a\\.exe$|^b\\.exe$/ nocase',
        "other and not (not sel)": 'USER = "alice" nocase AND IMG = /^a\\.exe$|^b\\.exe$/ nocase',
    },
}

# The same texts with a |cased list's first value, and without nocase after its regular expressions (#29).
EXPECTED["cased list"] = {
    condition: text.replace("a\\.exe", "Abc").replace("/ nocase", "/")
    for condition, text in EXPECTED["string list"].items()
}


def _enum_expected(names: list[str], *, double_parens: bool = False) -> dict[str, str]:
    """The expected text for a shape that matches several enum names: an OR of = comparisons, one AND of != if negated.

    The positive OR is written in parentheses. A rule that lists several values (double_parens) is an OR of separate
    conditions, so under "other and not (not sel)" it gets a second pair of parentheses.
    """
    pos = "(" + " OR ".join(f'PROTO = "{name}"' for name in names) + ")"
    neg = " AND ".join(f'PROTO != "{name}"' for name in names)
    return _enum_texts(pos, neg, double_parens=double_parens)


def _enum_texts(pos: str, neg: str, *, double_parens: bool = False) -> dict[str, str]:
    """The expected text under each condition, given the text for sel (pos) and for not sel (neg)."""
    return {
        "sel": pos,
        "not sel": neg,
        "other and not sel": f'USER = "alice" nocase AND {neg}',
        "other or not sel": f'USER = "alice" nocase OR ({neg})',
        "not (sel and other)": f'({neg}) OR (USER != "alice" nocase)',
        "not (sel or other)": f'{neg} AND USER != "alice" nocase',
        "not 1 of sel*": f'{neg} AND USER != "bob" nocase',
        "not all of sel*": f'({neg}) OR (USER != "bob" nocase)',
        "not (not sel)": pos,
        "not (other and not sel)": f'(USER != "alice" nocase) OR {pos}',
        "other and not (not sel)": f'USER = "alice" nocase AND {"(" + pos + ")" if double_parens else pos}',
    }


# On an enum field SecOps rejects a regular expression and nocase (#79, #33), so the backend matches the rule's value
# against the enum's names and writes the names it matches as = "NAME". The wrong-case value tcp becomes "TCP",
# ic* matches ICMP and ICMP6. "*" alone means that the field is set (#187). The backend never writes "" on an enum
# field: it treats an unset enum field as holding its first name (only network.ip_protocol was checked on a tenant,
# #55), so null and exists compare with UNKNOWN_IP_PROTOCOL, and a |re pattern that matches the empty string matches
# that name too.
EXPECTED["enum value"] = {
    "sel": 'PROTO = "TCP"',
    "not sel": 'PROTO != "TCP"',
    "other and not sel": 'USER = "alice" nocase AND PROTO != "TCP"',
    "other or not sel": 'USER = "alice" nocase OR (PROTO != "TCP")',
    "not (sel and other)": '(PROTO != "TCP") OR (USER != "alice" nocase)',
    "not (sel or other)": 'PROTO != "TCP" AND USER != "alice" nocase',
    "not 1 of sel*": 'PROTO != "TCP" AND USER != "bob" nocase',
    "not all of sel*": '(PROTO != "TCP") OR (USER != "bob" nocase)',
    "not (not sel)": 'PROTO = "TCP"',
    "not (other and not sel)": '(USER != "alice" nocase) OR PROTO = "TCP"',
    "other and not (not sel)": 'USER = "alice" nocase AND PROTO = "TCP"',
}
EXPECTED["enum list"] = _enum_expected(["TCP", "UDP"], double_parens=True)
EXPECTED["enum startswith"] = _enum_expected(["ICMP", "ICMP6"])
EXPECTED["enum re"] = _enum_expected(["ICMP", "ICMP6", "IGMP"])
EXPECTED["enum null"] = _enum_texts('PROTO = "UNKNOWN_IP_PROTOCOL"', 'PROTO != "UNKNOWN_IP_PROTOCOL"')
EXPECTED["enum exists"] = _enum_texts('PROTO != "UNKNOWN_IP_PROTOCOL"', 'PROTO = "UNKNOWN_IP_PROTOCOL"')
EXPECTED["enum any"] = EXPECTED["enum exists"]
EXPECTED["enum empty string"] = EXPECTED["enum null"]
EXPECTED["enum not exists"] = EXPECTED["enum null"]
EXPECTED["enum re or unset"] = _enum_expected(["UNKNOWN_IP_PROTOCOL", "TCP"])


def _rule(sel: str, condition: str, sel3: str | None = None) -> str:
    """A rule with the sections sel, sel2 and other, and sel3 only when it is given (so "1 of sel*" is unchanged)."""
    extra = "" if sel3 is None else f"\n    sel3:\n        {sel3}"
    return f"""
title: t
status: test
logsource:
    category: network_connection
    product: windows
detection:
    sel:
        {sel}
    sel2:
        User: bob
    other:
        User: alice{extra}
    condition: {condition}
"""


def _convert(rule: str, output_format: str, pipeline: ProcessingPipeline | None = None) -> list[str]:
    processing = secops_udm_pipeline() if pipeline is None else secops_udm_pipeline() + pipeline
    return SecOpsBackend(processing).convert(SigmaCollection.from_yaml(rule), output_format)


def _fields(query: str, prefix: str) -> str:
    return re.sub(r"\b(IMG|USER|PORT|IP|PROTO)\b", lambda match: prefix + FIELDS[match[1]], query)


def _template(events: str) -> str:
    return (
        f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
        f"  events:\n{events}\n\n  condition:\n    $event1\n}}"
    )


def _expected(query: str, output_format: str, proved: bool = True) -> str:
    """The whole output for a query written with the short field names of FIELDS.

    The query is put in parentheses after the single event type when its text has an OR outside parentheses
    (has_or_outside_parentheses, which reads the text without the backend's code), or when the backend can't prove
    it hasn't (proved=False, for plain text such as a query expression) (#102).
    """
    prefix = "" if output_format == "default" else "$event1."
    if output_format == "yara_l":
        # target.ip can hold several addresses. "any" makes the call about all of them, so NOT means that none is in the
        # network (#75, #179).
        query = query.replace("net.ip_in_range_cidr(IP", "net.ip_in_range_cidr(any IP")
    else:
        # A search has patterns for a negated range on such a field (#199).
        for network, pattern in {"10.0.0.0/8": r"/^10\./", "192.168.0.0/16": r"/^192\.168\./"}.items():
            query = query.replace(f'(NOT net.ip_in_range_cidr(IP, "{network}"))', f"all IP != {pattern}")
    written = _fields(query, prefix)
    line = f"({written})" if not proved or has_or_outside_parentheses(written) else written
    if output_format == "default":
        return f'metadata.event_type = "NETWORK_CONNECTION" AND {line}'
    return _template(f'    $event1.metadata.event_type = "NETWORK_CONNECTION"\n    {line}')


FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("shape", SHAPES)
def test_negated_condition(shape: str, condition: str, output_format: str):
    assert _convert(_rule(SHAPES[shape], condition), output_format) == [
        _expected(EXPECTED[shape][condition], output_format)
    ]


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
def test_unnegated_output_is_unchanged(shape: str, output_format: str):
    assert _convert(_rule(SHAPES[shape], "sel"), output_format) == [_expected(EXPECTED[shape]["sel"], output_format)]


# A query expression is text a pipeline supplies for a placeholder (|expand). The backend can write it, but writes
# its opposite only for the lookups in tests/test_negated_lookups.py, which this text isn't.
FIELD_EXPRESSION = ProcessingPipeline(
    [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %{id}"))]
)
KEYWORD_EXPRESSION = ProcessingPipeline([ProcessingItem(QueryExpressionPlaceholderTransformation(expression="%{id}"))])


@FORMATS
@pytest.mark.parametrize(
    ("sel", "pipeline", "query", "message"),
    [
        pytest.param(
            "Image|expand: '%admins%'",
            FIELD_EXPRESSION,
            "IMG = %admins",
            (
                "A negated query expression on the field 'principal.process.file.full_path' isn't supported by the "
                "SecOps backend. Under "
                '"not" it writes only a data table or reference list lookup, with exactly the text "{field} in %{id}", '
                '"{field} in regex %{id}" (either can end in " nocase") or "{field} in cidr %{id}", and a list name of '
                'ASCII letters, digits and "_", with at most one "." before a column name'
            ),
            id="with-field",
        ),
        pytest.param(
            "'|expand': '%admins%'",
            KEYWORD_EXPRESSION,
            "%admins",
            "A negated SigmaQueryExpression value without a field isn't supported by the SecOps backend",
            id="without-field",
        ),
    ],
)
def test_negated_plain_text_condition_is_rejected(sel, pipeline, query, message, output_format):
    # A query expression is plain text, so the backend can't prove it has no OR and keeps the parentheses.
    assert _convert(_rule(sel, "sel"), output_format, pipeline) == [_expected(query, output_format, proved=False)]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(_rule(sel, "not sel"), output_format, pipeline)
    assert str(excinfo.value) == message
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(_rule(sel, "other and not sel"), output_format, pipeline)
    assert str(excinfo.value) == message


def _leaf_types(cond: object) -> Iterable[type]:
    """The value types of every field condition in a parsed condition tree."""
    if isinstance(cond, ConditionFieldEqualsValueExpression):
        yield type(cond.value)
        if isinstance(cond.value, SigmaExpansion):
            yield from (type(value) for value in cond.value.values)
    for arg in getattr(cond, "args", []):
        yield from _leaf_types(arg)


def _parsed_tree(collection: SigmaCollection) -> object:
    """The condition tree of the collection's one rule."""
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    return rule.detection.parsed_condition[0].parsed


def _tree(rule: str) -> object:
    """The parsed condition of a rule, after the backend has converted it (and so mapped its field names)."""
    collection = SigmaCollection.from_yaml(rule)
    SecOpsBackend(secops_udm_pipeline()).convert(collection)
    return _parsed_tree(collection)


# The other list shapes, an endswith list (#18) among them, are checked on sample events in tests/test_value_lists.py,
# and more |cased lists (#29) in tests/test_value_list_values.py.
EVENTS = sample_events()


@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("shape", SHAPES)
def test_query_matches_rule_on_sample_events(shape: str, condition: str):
    rule = _rule(SHAPES[shape], condition)
    collection = SigmaCollection.from_yaml(rule)
    query = SecOpsBackend(secops_udm_pipeline()).convert(collection)[0]
    # The conversion has mapped the field names, so the tree uses the same names as the query.
    tree = _parsed_tree(collection)
    assert list(disagreements(tree, query, EVENTS)) == []


# The positive conditions, checked for the enum shapes, whose positive text the backend writes in a way of its own.
@pytest.mark.parametrize("condition", ["sel", "other and sel", "sel or other"])
@pytest.mark.parametrize("shape", [shape for shape in SHAPES if shape.startswith("enum ")])
def test_enum_query_matches_rule_on_sample_events_without_negation(shape: str, condition: str):
    collection = SigmaCollection.from_yaml(_rule(SHAPES[shape], condition))
    query = SecOpsBackend(secops_udm_pipeline()).convert(collection)[0]
    assert list(disagreements(_parsed_tree(collection), query, EVENTS)) == []


@pytest.mark.parametrize(
    "query",
    [
        'a.b = "x" XOR c.d = "y"',
        'a.b = "x" AND',
        '(a.b = "x"',
        'a.b = "x") AND c.d = "y"',
        "a.b = 5 nocase",
        'a.b < "x"',
        'a.b IN ("x")',
        "NOT",
    ],
)
def test_the_evaluator_rejects_query_syntax_it_doesnt_understand(query: str):
    with pytest.raises(UnsupportedQuery):
        compile_query(query)({"a.b": 5, "c.d": "y"})


@pytest.mark.parametrize("operator", ["=", "!="])
def test_the_evaluator_rejects_an_empty_string_on_an_enum_field(operator: str):
    # The backend never writes "" on an enum field; the oracle says so by name if it ever does, rather than only
    # disagreeing with the rule on some events. A string field still compares with "" as usual.
    query = f'network.ip_protocol {operator} ""'
    event: Event = {"network.ip_protocol": "TCP", "principal.user.userid": ""}
    with pytest.raises(UnsupportedQuery) as error:
        compile_query(query)(event)
    assert str(error.value) == (
        'A comparison with "" on an enum field, which didn\'t compile for network.ip_protocol on a SecOps tenant '
        f"(#55): {query!r}"
    )
    assert compile_query(f'principal.user.userid {operator} ""')(event) is (operator == "=")


@pytest.mark.parametrize("literal", ['"80"', "/80/"])
def test_the_evaluator_rejects_a_quoted_value_or_regex_on_a_numeric_field(literal: str):
    # SecOps rejects both on a numeric field (#55, #83); the oracle says so by name if the backend ever writes one.
    query = f"target.port = {literal}"
    with pytest.raises(UnsupportedQuery) as error:
        compile_query(query)({"target.port": 80})
    assert str(error.value) == (
        f"A quoted value or a regular expression on a numeric field, which SecOps rejects (#55, #83): {query!r}"
    )
    assert compile_query("target.port = 80")({"target.port": 80}) is True


# Lists of comparisons on target.port, each value of which is written by itself, some with the extra "!= 0".
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize(
    "sel", ["DestinationPort|lt: [5, 1024]", "DestinationPort|lt|all: [1024, 2000]", "DestinationPort|gte: [0, 1024]"]
)
def test_a_list_of_comparisons_matches_rule_on_sample_events(sel: str, condition: str):
    collection = SigmaCollection.from_yaml(_rule(sel, condition))
    query = SecOpsBackend(secops_udm_pipeline()).convert(collection)[0]
    assert list(disagreements(_parsed_tree(collection), query, EVENTS)) == []


@pytest.mark.parametrize(("condition", "matches"), [("sel", False), ("not sel", True)])
def test_a_negative_value_on_a_signed_field_is_below_gte_zero(condition: str, matches: bool):
    # target.port is a signed int32, so an event can hold -1. -1 is below |gte: 0, so the rule and the query both
    # leave it out, and both keep it under not. A query written as target.port != 0 would match it.
    collection = SigmaCollection.from_yaml(_rule("DestinationPort|gte: 0", condition))
    query = SecOpsBackend(secops_udm_pipeline()).convert(collection)[0]
    tree = _parsed_tree(collection)
    negative = [event for event in EVENTS if event["target.port"] == -1]
    assert negative
    assert all(sigma_matches(tree, event) is matches for event in negative)
    assert all(compile_query(query)(event) is matches for event in negative)
    assert compile_query("target.port != 0")(negative[0]) is True


def test_the_evaluator_rejects_a_negative_number_by_name():
    # The backend never writes a negative number; the message says so rather than calling it a quoted value.
    query = "target.port = -1"
    with pytest.raises(UnsupportedQuery) as error:
        compile_query(query)({"target.port": 80})
    assert str(error.value) == (
        f"A negative number, which Google documents no literal for and the backend never writes: {query!r}"
    )


def test_the_evaluator_treats_a_port_of_0_as_unset_in_a_comparison():
    # A comparison doesn't match a missing field in Sigma, and the oracle's 0 stands for an unset port, so the rule
    # side of |lt: 1024 is false for it. The query side follows SecOps, where target.port < 1024 is true for it (#55).
    tree = _tree(_rule(SHAPES["lt"], "sel"))
    assert [d.event["target.port"] for d in disagreements(tree, "target.port < 1024", EVENTS)] == [0] * (
        len(EVENTS) // len(SAMPLES["target.port"])
    )
    assert list(disagreements(tree, "(target.port < 1024 AND target.port != 0)", EVENTS)) == []


def _not_covered(types: Iterable[type], covered: Iterable[type]) -> list[type]:
    """The types that are none of the covered types, sorted by name."""
    covered_set = set(covered)
    return sorted((t for t in types if t not in covered_set), key=lambda t: t.__name__)


# How each Sigma value type is handled when negated: a shape in SHAPES that is written with the opposite meaning,
# or an expected error.
NEGATED_BY_SHAPE: dict[type, str] = {
    SigmaString: "plain string",
    SigmaCasedString: "cased contains",
    SigmaNumber: "number",
    SigmaRegularExpression: "re",
    SigmaCompareExpression: "lt",
    SigmaNull: "null",
    SigmaExists: "exists true",
    _ExistsFromStar: "enum any",  # the type of "*" alone, from this package
    SigmaCIDRExpression: "cidr",
    SigmaExpansion: "windash",
    SigmaFieldReference: "field reference",
}
# Since pySigma 2.4.1, its writer raises SigmaFeatureNotSupportedByBackendError for booleans.
# The backend rejects timestamp parts before writing a number (#64).
# Check each writer's full message and the error type sigma-cli needs to skip the rule with -s.
REJECTED: dict[type, tuple[str, str]] = {
    # A boolean on an enum field is rejected with that writer's own message, or on network.direction turned into a
    # name by the pipeline (tests/test_enum_fields.py), so a string field is used here.
    SigmaBool: ("Image: true", "Boolean value True not supported by the backend."),
    SigmaTimestampPart: ("DestinationPort|hour: 3", "The SecOps backend doesn't support the timestamp modifier |hour"),
}
# A query expression is written positively and rejected when negated: test_negated_plain_text_condition_is_rejected.
REJECTED_WHEN_NEGATED = SigmaQueryExpression
# A condition on the URL of a proxy or web server rule: tests/test_web_rules.py has the negated ones.
TESTED_WITH_WEB_RULES = UrlPattern
# A condition on a registry path for an EDR product: tests/test_registry_rules.py has the negated ones.
TESTED_WITH_REGISTRY_RULES = RegistryPath
# A condition on a file path for an EDR product that logs the names of devices: tests/test_device_paths.py has the
# negated ones.
TESTED_WITH_DEVICE_PATHS = DevicePath
# pySigma 2.6.0's strings with encoded bytes (tests/pysigma_versions.py), which no parsed rule keeps, so each is put in
# place of the value of "Image: a.exe" after parsing. The queries for sel and for not sel.
ENCODED_VALUES = encoded_strings("abc")
ENCODED_QUERIES: dict[type, tuple[str, str]] = {
    value_type: ('IMG = "abc"', 'IMG != "abc"')
    if issubclass(value_type, SigmaCasedString)
    else ('IMG = "abc" nocase', 'IMG != "abc" nocase')
    for value_type in ENCODED_VALUES
}


def test_the_walker_reports_a_type_nobody_handles():
    class Base: ...

    class Handled(Base): ...

    class Nested(Handled): ...

    class New(Base): ...

    assert all_subclasses(Base) == [Handled, Nested, New]
    assert _not_covered(all_subclasses(Base), [Handled]) == [Nested, New]
    assert _not_covered(all_subclasses(Base), [Handled, Nested, New]) == []


def test_every_value_type_is_negated_or_rejected():
    tested_elsewhere = [TESTED_WITH_WEB_RULES, TESTED_WITH_REGISTRY_RULES, TESTED_WITH_DEVICE_PATHS]
    handled = [*NEGATED_BY_SHAPE, *REJECTED, REJECTED_WHEN_NEGATED, *tested_elsewhere, *ENCODED_QUERIES]
    assert _not_covered(value_types(), handled) == []


@FORMATS
@pytest.mark.parametrize("value_type", ENCODED_QUERIES, ids=lambda t: t.__name__)
def test_a_string_with_encoded_bytes_is_written_and_negated(value_type: type, output_format: str):
    for condition, query in zip(("sel", "not sel"), ENCODED_QUERIES[value_type], strict=True):
        collection = _with_value(SHAPES["plain string"], ENCODED_VALUES[value_type], condition)
        backend = SecOpsBackend(secops_udm_pipeline())
        assert backend.convert(collection, output_format) == [_expected(query, output_format)], condition


@pytest.mark.parametrize("value_type", NEGATED_BY_SHAPE, ids=lambda t: t.__name__)
def test_the_shape_for_a_value_type_uses_that_type(value_type: type):
    shape = NEGATED_BY_SHAPE[value_type]
    assert value_type in set(_leaf_types(_tree(_rule(SHAPES[shape], "not sel"))))


@FORMATS
@pytest.mark.parametrize("value_type", REJECTED, ids=lambda t: t.__name__)
def test_a_value_type_without_a_negated_form_is_rejected(value_type: type, output_format: str):
    sel, message = REJECTED[value_type]
    assert value_type in set(_leaf_types(_parsed_tree(SigmaCollection.from_yaml(_rule(sel, "not sel")))))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(_rule(sel, "sel"), output_format)
    assert str(excinfo.value) == message
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(_rule(sel, "not sel"), output_format)
    assert str(excinfo.value) == message


# A keyword (a value without a field) is rejected with the backend's own message, negated or not, for every value
# type except a query expression, which test_negated_plain_text_condition_is_rejected covers. The backend checks for
# the one type it writes rather than listing the types it rejects. The cases below are built for every subclass of
# SigmaType that pySigma or this package defines, so a type that a later pySigma adds fails
# test_every_value_type_has_a_keyword_case until it is given one. pySigma 2.4.1's own convert_condition_val, with this
# backend's settings, would refuse every one of these keywords too, but with several different messages.
KEYWORD_ERROR = "Keyword searches (values without a field name) aren't supported by the SecOps backend"
# The body of the "sel" section for a keyword of each type.
KEYWORD_SELS: dict[type, str] = {
    SigmaString: "- abc",
    SigmaCasedString: "'|cased': Abc",
    SigmaNumber: "- 5",
    SigmaTimestampPart: "'|hour': 3",
    SigmaBool: "- true",
    SigmaRegularExpression: "'|re': a.c",
    SigmaCIDRExpression: "'|cidr': 10.0.0.0/8",
    SigmaCompareExpression: "'|lt': 5",
    SigmaFieldReference: "'|fieldref': User",
    SigmaNull: "- null",
    SigmaExpansion: "'|windash': '-a'",
}
# pySigma refuses "|exists" without a field when it parses the rule (SigmaValueError), but a pipeline could still
# leave an exists value without a field, so these are put in place of the keyword after parsing.
KEYWORD_VALUES: dict[type, SigmaType] = {
    SigmaExists: SigmaExists(True),
    _ExistsFromStar: _ExistsFromStar(True, "*"),
    UrlPattern: UrlPattern("a"),
    RegistryPath: RegistryPath("target.registry.registry_value_name", ((SigmaString("a"),),)),
    DevicePath: DevicePath(((FixedPattern("^a"), (SigmaString("b"),)),)),
    **encoded_strings("a"),
}
KEYWORD_TYPES = _not_covered(value_types(), [REJECTED_WHEN_NEGATED])


def _keyword_rule(value_type: type, condition: str) -> SigmaCollection:
    """A rule whose "sel" section is one keyword of value_type."""
    if value_type in KEYWORD_SELS:
        return SigmaCollection.from_yaml(_rule(KEYWORD_SELS[value_type], condition))
    return _with_value("- placeholder", KEYWORD_VALUES[value_type], condition)


def _with_value(sel: str, value: SigmaType, condition: str) -> SigmaCollection:
    """The parsed rule with the "sel" section sel, with value put in place of its first item's values."""
    collection = SigmaCollection.from_yaml(_rule(sel, condition))
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    item.value = [value]
    return collection


def _keyword_types(cond: object) -> Iterable[type]:
    """The value types of every keyword in a parsed condition tree."""
    if isinstance(cond, ConditionValueExpression):
        yield type(cond.value)
    for arg in getattr(cond, "args", []):
        yield from _keyword_types(arg)


def test_every_value_type_has_a_keyword_case():
    assert _not_covered(KEYWORD_TYPES, [*KEYWORD_SELS, *KEYWORD_VALUES]) == []


@pytest.mark.parametrize("value_type", KEYWORD_TYPES, ids=lambda t: t.__name__)
def test_the_keyword_case_for_a_value_type_uses_that_type(value_type: type):
    collection = _keyword_rule(value_type, "sel")
    # Read the tree without converting, which would raise.
    assert set(_keyword_types(_parsed_tree(collection))) == {value_type}


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel", "other and sel", "other and not sel"])
@pytest.mark.parametrize("value_type", KEYWORD_TYPES, ids=lambda t: t.__name__)
def test_a_keyword_is_rejected_as_a_keyword(value_type: type, condition: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert(_keyword_rule(value_type, condition), output_format)
    assert str(excinfo.value) == KEYWORD_ERROR


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value_type", KEYWORD_TYPES, ids=lambda t: t.__name__)
def test_a_rejected_keyword_is_collected_when_errors_are_collected(
    value_type: type, condition: str, output_format: str
):
    # sigma-cli's -s option skips a rule only when the error is a SigmaError that pySigma collects (#136).
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(_keyword_rule(value_type, condition), output_format) == []
    assert [(type(error), str(error)) for _, error in backend.errors] == [
        (SigmaFeatureNotSupportedByBackendError, KEYWORD_ERROR)
    ]


@FORMATS
@pytest.mark.parametrize("value_type", REJECTED, ids=lambda t: t.__name__)
def test_a_value_type_without_a_negated_form_is_collected_when_errors_are_collected(
    value_type: type, output_format: str
):
    sel, message = REJECTED[value_type]
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(SigmaCollection.from_yaml(_rule(sel, "sel")), output_format) == []
    assert [(type(error), str(error)) for _, error in backend.errors] == [
        (SigmaFeatureNotSupportedByBackendError, message)
    ]


@FORMATS
@pytest.mark.parametrize("condition", ["not (sel or other)", "other or not sel"])
def test_a_keyword_with_windash_is_rejected_as_a_keyword(condition: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(_rule("'|windash': '-a'", condition), output_format)
    assert str(excinfo.value) == KEYWORD_ERROR


# A pipeline can remove a detection item with DropDetectionItemTransformation. pySigma 2.4.1 leaves a removed item
# out of the query whether or not it is negated (its convert_condition_not returns None for it), and the backend
# does the same, so removing "sel" from "other and not sel" leaves "other", as removing it from "other and sel"
# does. Here the target.port conditions are removed.
DROP_PORT = ProcessingPipeline(
    [ProcessingItem(DropDetectionItemTransformation(), field_name_conditions=[IncludeFieldCondition(["target.port"])])]
)
# Two port conditions, joined by AND and by OR.
BOTH_PORTS_AND = "DestinationPort|gt: 1\n        DestinationPort|lt: 9"
BOTH_PORTS_OR = "- DestinationPort|gt: 1\n        - DestinationPort|lt: 9"


@FORMATS
@pytest.mark.parametrize(
    ("sel", "condition", "query"),
    [
        pytest.param("DestinationPort: 80", "sel", None, id="sel"),
        pytest.param("DestinationPort: 80", "not sel", None, id="not sel"),
        pytest.param("DestinationPort: 80", "not (not sel)", None, id="not (not sel)"),
        pytest.param("DestinationPort: 80", "other and sel", 'USER = "alice" nocase', id="other and sel"),
        pytest.param("DestinationPort: 80", "other and not sel", 'USER = "alice" nocase', id="other and not sel"),
        pytest.param("DestinationPort: 80", "other or not sel", 'USER = "alice" nocase', id="other or not sel"),
        pytest.param("DestinationPort: 80", "not (sel or other)", 'USER != "alice" nocase', id="not (sel or other)"),
        # The OR that De Morgan's laws give keeps one part, which is put in parentheses as any part of an OR is.
        pytest.param(
            "DestinationPort: 80", "not (other and not sel)", '(USER != "alice" nocase)', id="not (other and not sel)"
        ),
        # Only the port half of the section is removed.
        pytest.param(SHAPES["two fields"], "not sel", 'IMG != "a.exe" nocase', id="half of not sel"),
        pytest.param(
            SHAPES["two fields"],
            "other and not sel",
            'USER = "alice" nocase AND IMG != "a.exe" nocase',
            id="half of other and not sel",
        ),
        # Every item of the section is removed, so the AND or OR it stands for is removed too. A map whose items
        # are all removed is left out of the tree by pySigma (None), so the backend never sees an AND for it; a
        # list of two maps is an OR whose two parts are both None. test_a_removed_item_empties_a_condition_and_or
        # has an AND whose parts are all None.
        pytest.param(BOTH_PORTS_AND, "other and sel", 'USER = "alice" nocase', id="every item of an AND section"),
        pytest.param(BOTH_PORTS_AND, "other and not sel", 'USER = "alice" nocase', id="all of a negated AND"),
        pytest.param(BOTH_PORTS_AND, "other and not (not sel)", 'USER = "alice" nocase', id="all of a double negation"),
        pytest.param(BOTH_PORTS_OR, "other and sel", 'USER = "alice" nocase', id="all of an OR"),
        pytest.param(BOTH_PORTS_OR, "other and not sel", 'USER = "alice" nocase', id="all of a negated OR"),
    ],
)
def test_a_removed_item_is_left_out_negated_or_not(sel: str, condition: str, query: str | None, output_format: str):
    expected = [] if query is None else [_expected(query, output_format)]
    assert _convert(_rule(sel, condition), output_format, DROP_PORT) == expected


# An AND or OR written in the condition whose sections were both removed. Here the backend's _and_written
# (or _or_written) gets every part as None, and must return None, not an empty string: an empty string
# would be written as "()" or as a dangling "AND".
@FORMATS
@pytest.mark.parametrize(
    ("condition", "query"),
    [
        pytest.param("sel and sel3", None, id="sel and sel3"),
        pytest.param("other and (sel and sel3)", 'USER = "alice" nocase', id="other and (sel and sel3)"),
        pytest.param("other or (sel and sel3)", 'USER = "alice" nocase', id="other or (sel and sel3)"),
        pytest.param("sel or sel3", None, id="sel or sel3"),
        pytest.param("other and (sel or sel3)", 'USER = "alice" nocase', id="other and (sel or sel3)"),
    ],
)
def test_a_removed_item_empties_a_condition_and_or(condition: str, query: str | None, output_format: str):
    expected = [] if query is None else [_expected(query, output_format)]
    assert _convert(_rule(BOTH_PORTS_AND, condition, sel3="DestinationPort: 5"), output_format, DROP_PORT) == expected


# The public convert_condition_* methods are pySigma's hooks for each kind of condition. The backend's own
# convert_condition writes the whole tree without calling them, so a caller or subclass that calls one directly gets
# the same text: pySigma 2.4.1's own convert_condition_not, for example, would write NOT in front of a group.
PUBLIC_WRITERS_RULE = """
title: t
status: test
logsource: {category: test_category, product: test_product}
detection:
    a: {principal.hostname: x}
    b: {principal.user.userid: y}
    w: {principal.process.command_line|windash|contains: ' -c '}
    condition: CONDITION
"""
HOST = 'principal.hostname = "x" nocase'
NOT_HOST = 'principal.hostname != "x" nocase'
NOT_USER = 'principal.user.userid != "y" nocase'


_Parsed = TypeVar("_Parsed")


def _parsed_condition(condition: str, kind: type[_Parsed]) -> _Parsed:
    rule = SigmaRule.from_yaml(PUBLIC_WRITERS_RULE.replace("CONDITION", condition))
    parsed = rule.detection.parsed_condition[0].parsed
    assert isinstance(parsed, kind)
    return parsed


def test_the_public_condition_writers_give_the_backends_text():
    backend = SecOpsBackend(ProcessingPipeline())
    state = ConversionState()
    or_cond = _parsed_condition("a or not b", ConditionOR)
    assert backend.convert_condition_or(or_cond, state) == f"{HOST} OR ({NOT_USER})"
    and_cond = _parsed_condition("a and not b", ConditionAND)
    assert backend.convert_condition_and(and_cond, state) == f"{HOST} AND {NOT_USER}"
    not_cond = _parsed_condition("not (a or b)", ConditionNOT)
    assert backend.convert_condition_not(not_cond, state) == f"{NOT_HOST} AND {NOT_USER}"
    host = _parsed_condition("a", ConditionFieldEqualsValueExpression)
    assert backend.convert_condition_field_eq_val(host, state) == HOST
    assert backend.convert_condition_field_eq_val(host, state, negated=True) == NOT_HOST
    windash = _parsed_condition("w", ConditionFieldEqualsValueExpression)
    assert backend.convert_condition_field_eq_val(windash, state, negated=True) == (
        "principal.process.command_line != / -c / nocase AND principal.process.command_line != / \\/c / nocase"
        " AND principal.process.command_line != / –c / nocase AND principal.process.command_line != / —c / nocase"
        " AND principal.process.command_line != / ―c / nocase"
    )


def test_the_public_writers_return_none_for_a_removed_condition():
    backend = SecOpsBackend(ProcessingPipeline())
    assert backend.convert_condition_or(ConditionOR([None]), ConversionState()) is None
    assert backend.convert_condition_and(ConditionAND([None]), ConversionState()) is None
    assert backend.convert_condition_not(ConditionNOT([None]), ConversionState()) is None

"""Negation is written by structure, not dropped or misplaced (#30, AttackIQ#7).

Each Sigma value shape is converted under conditions that negate it alone, inside AND and OR, through De Morgan's
laws (NOT (a AND b) is (NOT a) OR (NOT b), and NOT (a OR b) is (NOT a) AND (NOT b)) and through a double negation.
The expected text was worked out from those rules, not copied from the backend's output. The default output and
the whole YARA-L rule are compared as complete strings.

Negated value lists keep the text they had before this change: the endswith-list (#18) and cased-list (#29) bugs
are out of scope here, so those shapes aren't listed.
"""

import re

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation

# The UDM fields the network_connection mappings give for the Sigma fields below. The expected text uses the short
# names, which _expected replaces.
FIELDS = {
    "IMG": "principal.process.file.full_path",  # Image
    "USER": "principal.user.userid",  # User
    "PORT": "target.port",  # DestinationPort
    "IP": "target.ip",  # DestinationIp
}

# The value shapes under test, each the body of the "sel" section. |neq negates the section itself.
SHAPES: dict[str, str] = {
    "number": "DestinationPort: 80",
    "neq": "Image|neq: 'a.exe'",
    "cidr": "DestinationIp|cidr: 10.0.0.0/8",
    "cidr list": "DestinationIp|cidr: [10.0.0.0/8, 192.168.0.0/16]",
    "lt": "DestinationPort|lt: 1024",
    "gte": "DestinationPort|gte: 1024",
    "exists true": "Image|exists: true",
    "exists false": "Image|exists: false",
    "null": "Image: null",
    "re": "Image|re: 'a.c'",
    "re list": "Image|re: ['a.c', 'd.f']",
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
    "string list": "Image: ['a.exe', 'b.exe']",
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
]

# The query for each shape and condition, before the event-type condition is put in front. "sel" is the shape
# without negation, as the backend wrote it before this change. sel2 (in "1 of sel*" and "all of sel*") is
# User: bob, and other is User: alice.
EXPECTED: dict[str, dict[str, str]] = {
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
    },
    "lt": {
        "sel": "PORT < 1024",
        "not sel": "PORT >= 1024",
        "other and not sel": 'USER = "alice" nocase AND PORT >= 1024',
        "other or not sel": 'USER = "alice" nocase OR (PORT >= 1024)',
        "not (sel and other)": '(PORT >= 1024) OR (USER != "alice" nocase)',
        "not (sel or other)": 'PORT >= 1024 AND USER != "alice" nocase',
        "not 1 of sel*": 'PORT >= 1024 AND USER != "bob" nocase',
        "not all of sel*": '(PORT >= 1024) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT < 1024",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT < 1024',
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
    },
    "re": {
        "sel": "IMG = /a.c/ nocase",
        "not sel": "IMG != /a.c/ nocase",
        "other and not sel": 'USER = "alice" nocase AND IMG != /a.c/ nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /a.c/ nocase)',
        "not (sel and other)": '(IMG != /a.c/ nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /a.c/ nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /a.c/ nocase AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /a.c/ nocase) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /a.c/ nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /a.c/ nocase',
    },
    "re list": {
        "sel": "(IMG = /a.c/ nocase OR IMG = /d.f/ nocase)",
        "not sel": "IMG != /a.c/ nocase AND IMG != /d.f/ nocase",
        "other and not sel": 'USER = "alice" nocase AND IMG != /a.c/ nocase AND IMG != /d.f/ nocase',
        "other or not sel": 'USER = "alice" nocase OR (IMG != /a.c/ nocase AND IMG != /d.f/ nocase)',
        "not (sel and other)": '(IMG != /a.c/ nocase AND IMG != /d.f/ nocase) OR (USER != "alice" nocase)',
        "not (sel or other)": 'IMG != /a.c/ nocase AND IMG != /d.f/ nocase AND USER != "alice" nocase',
        "not 1 of sel*": 'IMG != /a.c/ nocase AND IMG != /d.f/ nocase AND USER != "bob" nocase',
        "not all of sel*": '(IMG != /a.c/ nocase AND IMG != /d.f/ nocase) OR (USER != "bob" nocase)',
        "not (not sel)": "(IMG = /a.c/ nocase OR IMG = /d.f/ nocase)",
        "not (other and not sel)": '(USER != "alice" nocase) OR (IMG = /a.c/ nocase OR IMG = /d.f/ nocase)',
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
    },
    "number list": {
        "sel": "PORT = /80|443/ nocase",
        "not sel": "(PORT != /80/ nocase AND PORT != /443/ nocase)",
        "other and not sel": 'USER = "alice" nocase AND (PORT != /80/ nocase AND PORT != /443/ nocase)',
        "other or not sel": 'USER = "alice" nocase OR ((PORT != /80/ nocase AND PORT != /443/ nocase))',
        "not (sel and other)": '((PORT != /80/ nocase AND PORT != /443/ nocase)) OR (USER != "alice" nocase)',
        "not (sel or other)": '(PORT != /80/ nocase AND PORT != /443/ nocase) AND USER != "alice" nocase',
        "not 1 of sel*": '(PORT != /80/ nocase AND PORT != /443/ nocase) AND USER != "bob" nocase',
        "not all of sel*": '((PORT != /80/ nocase AND PORT != /443/ nocase)) OR (USER != "bob" nocase)',
        "not (not sel)": "PORT = /80|443/ nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR PORT = /80|443/ nocase',
    },
    "string list": {
        "sel": "IMG = /a.exe|b.exe/ nocase",
        "not sel": "(IMG != /a.exe/ nocase AND IMG != /b.exe/ nocase)",
        "other and not sel": 'USER = "alice" nocase AND (IMG != /a.exe/ nocase AND IMG != /b.exe/ nocase)',
        "other or not sel": 'USER = "alice" nocase OR ((IMG != /a.exe/ nocase AND IMG != /b.exe/ nocase))',
        "not (sel and other)": '((IMG != /a.exe/ nocase AND IMG != /b.exe/ nocase)) OR (USER != "alice" nocase)',
        "not (sel or other)": '(IMG != /a.exe/ nocase AND IMG != /b.exe/ nocase) AND USER != "alice" nocase',
        "not 1 of sel*": '(IMG != /a.exe/ nocase AND IMG != /b.exe/ nocase) AND USER != "bob" nocase',
        "not all of sel*": '((IMG != /a.exe/ nocase AND IMG != /b.exe/ nocase)) OR (USER != "bob" nocase)',
        "not (not sel)": "IMG = /a.exe|b.exe/ nocase",
        "not (other and not sel)": '(USER != "alice" nocase) OR IMG = /a.exe|b.exe/ nocase',
    },
}


def _rule(sel: str, condition: str) -> str:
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
        User: alice
    condition: {condition}
"""


def _convert(rule: str, output_format: str, pipeline: ProcessingPipeline | None = None) -> list[str]:
    processing = secops_udm_pipeline() if pipeline is None else secops_udm_pipeline() + pipeline
    return SecOpsBackend(processing).convert(SigmaCollection.from_yaml(rule), output_format)


def _fields(query: str, prefix: str) -> str:
    return re.sub(r"\b(IMG|USER|PORT|IP)\b", lambda match: prefix + FIELDS[match[1]], query)


def _template(events: str) -> str:
    return (
        f'\nrule sigma_t {{\n  meta:\n    rule_name = "t"\n\n  events:\n{events}\n\n  condition:\n    $event1\n}}\n    '
    )


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query written with the short field names of FIELDS."""
    if output_format == "default":
        return f'(metadata.event_type = "NETWORK_CONNECTION") AND ({_fields(query, "")})'
    return _template(f'    ($event1.metadata.event_type = "NETWORK_CONNECTION")\n    ({_fields(query, "$event1.")})')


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


# A query expression is text a pipeline supplies for a placeholder (|expand). The backend can write it, but has no
# way to write its opposite.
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
            "A negated SigmaQueryExpression condition isn't supported by the SecOps backend",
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
    assert _convert(_rule(sel, "sel"), output_format, pipeline) == [_expected(query, output_format)]
    with pytest.raises(NotImplementedError, match=re.escape(message)):
        _convert(_rule(sel, "not sel"), output_format, pipeline)
    with pytest.raises(NotImplementedError, match=re.escape(message)):
        _convert(_rule(sel, "other and not sel"), output_format, pipeline)

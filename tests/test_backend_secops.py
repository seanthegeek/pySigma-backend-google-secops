import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule


@pytest.fixture
def secops_backend():
    return SecOpsBackend(processing_pipeline=secops_udm_pipeline(prepend_metadata=False))


def test_secops_and_expression(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine: valueA
                    User: valueB
                condition: sel
        """
        )
    ) == ['target.process.command_line = "valueA" nocase AND target.user.userid = "valueB" nocase']


def test_secops_or_expression(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel1:
                    CommandLine: valueA
                sel2:
                    User: valueB
                condition: 1 of sel*
        """
        )
    ) == ['target.process.command_line = "valueA" nocase OR target.user.userid = "valueB" nocase']


def test_secops_or_expression_parens(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel1:
                    CommandLine: valueA
                    Image: cmd.exe
                sel2:
                    User: valueB
                condition: 1 of sel*
        """
        )
    ) == [
        '(target.process.command_line = "valueA" nocase AND target.process.file.full_path = "cmd.exe" nocase) OR target.user.userid = "valueB" nocase'
    ]


def test_secops_and_or_expression(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine:
                        - valueA1
                        - valueA2
                    ProcessId:
                        - valueB1
                        - valueB2
                condition: sel
        """
        )
    ) == ["target.process.command_line = /valueA1|valueA2/ nocase AND target.process.pid = /valueB1|valueB2/ nocase"]


def test_secops_or_and_expression(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel1:
                    CommandLine: valueA1
                    ProcessId: valueB1
                sel2:
                    CommandLine: valueA2
                    ProcessId: valueB2
                condition: 1 of sel*
        """
        )
    ) == [
        '(target.process.command_line = "valueA1" nocase AND target.process.pid = "valueB1" nocase) OR (target.process.command_line = "valueA2" nocase AND target.process.pid = "valueB2" nocase)'
    ]


def test_secops_in_expression(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine:
                        - valueA
                        - valueB
                        - valueC
                condition: sel
        """
        )
    ) == ["target.process.command_line = /valueA|valueB|valueC/ nocase"]


def test_secops_regex_query(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|re: foo.*bar
                    ProcessId: pid:1234
                condition: sel
        """
        )
    ) == ['target.process.command_line = /foo.*bar/ nocase AND target.process.pid = "pid:1234" nocase']


def test_secops_cidr_query(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: network_connection
                product: windows
            detection:
                sel:
                    SourceIp|cidr: 192.168.0.0/16
                condition: sel
        """
        )
    ) == ['net.ip_in_range_cidr(principal.ip, "192.168.0.0/16")']


def test_secops_negation_basic(secops_backend: SecOpsBackend):
    assert (
        secops_backend.convert_rule(
            SigmaRule.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                selection:
                    Image: '*\process.exe'
                    CommandLine: 'this'
                filter:
                    CommandLine: 'notthis'  
                condition: selection and not filter
        """
            )
        )[0]
        == 'target.process.file.full_path = /\\\\process\\.exe$/ nocase AND target.process.command_line = "this" nocase AND target.process.command_line != "notthis" nocase'
    )


def test_secops_negation_contains(secops_backend: SecOpsBackend):
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            r"""
            title: Test
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                selection:
                    Image:
                        - '*\process.exe'
                    CommandLine:
                        - '*this*'
                filter:
                    CommandLine:
                        - '*notthis*'
                condition: selection and not filter
        """
        )
    ) == [
        "target.process.file.full_path = /\\\\process\\.exe$/ nocase AND target.process.command_line = /this/ nocase AND target.process.command_line != /notthis/ nocase"
    ]


def test_secops_grouping(secops_backend: SecOpsBackend):
    assert (
        secops_backend.convert_rule(
            SigmaRule.from_yaml(
                r"""
            title: Net connection logic test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                selection:
                    Image:
                        - '*\powershell.exe'
                        - '*\pwsh.exe'
                    CommandLine: 
                        - '*pastebin.com*'
                        - '*anothersite.com*'
                condition: selection
    """
            )
        )[0]
        == "target.process.file.full_path = /\\\\powershell\\.exe|\\\\pwsh\\.exe/ nocase AND target.process.command_line = /pastebin\\.com|anothersite\\.com/ nocase"
    )


def test_secops_escape_cmdline_slash(secops_backend: SecOpsBackend):
    assert (
        secops_backend.convert_rule(
            SigmaRule.from_yaml(
                r"""
            title: Delete All Scheduled Tasks
            id: 220457c1-1c9f-4c2e-afe6-9598926222c1
            status: test
            description: Detects the usage of schtasks with the delete flag and the asterisk symbol to delete all tasks from the schedule of the local computer, including tasks scheduled by other users.
            references:
                - https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-delete
            author: Nasreddine Bencherchali (Nextron Systems)
            date: 2022-09-09
            tags:
                - attack.impact
                - attack.t1489
            logsource:
                category: process_creation
                product: windows
            detection:
                selection:
                    Image|endswith: '\schtasks.exe'
                    CommandLine|contains|all:
                        - ' /delete '
                        - '/tn \*'
                        - ' /f'
                condition: selection
            falsepositives:
                - Unlikely
            level: high
        """
            )
        )[0]
        == "target.process.file.full_path = /\\\\schtasks\\.exe$/ nocase AND target.process.command_line = / \\/delete / nocase AND target.process.command_line = /\\/tn \\*/ nocase AND target.process.command_line = / \\/f/ nocase"
    )


def test_secops_cmdline_filters(secops_backend: SecOpsBackend):
    assert (
        secops_backend.convert_rule(
            SigmaRule.from_yaml(
                r"""
            title: New Firewall Rule Added Via Netsh.EXE
            id: cd5cfd80-aa5f-44c0-9c20-108c4ae12e3c
            status: test
            description: Detects the addition of a new rule to the Windows firewall via netsh
            references:
                - https://www.operationblockbuster.com/wp-content/uploads/2016/02/Operation-Blockbuster-RAT-and-Staging-Report.pdf
            author: Markus Neis, Sander Wiebing
            date: 2019-01-29
            modified: 2023-02-10
            tags:
                - attack.defense_evasion
                - attack.t1562.004
                - attack.s0246
            logsource:
                category: process_creation
                product: windows
            detection:
                selection_img:
                    - Image|endswith: '\netsh.exe'
                selection_cli:
                    CommandLine|contains|all:
                        - ' firewall '
                        - ' add '
                filter_optional_dropbox:
                    CommandLine|contains:
                        - 'advfirewall firewall add rule name=Dropbox dir=in action=allow "program=?:\Program Files (x86)\Dropbox\Client\Dropbox.exe" enable=yes profile=Any'
                        - 'advfirewall firewall add rule name=Dropbox dir=in action=allow "program=?:\Program Files\Dropbox\Client\Dropbox.exe" enable=yes profile=Any'
                condition: all of selection_* and not 1 of filter_optional_*
            falsepositives:
                - Legitimate administration activity
                - Software installations
            level: medium
            """
            )
        )[0]
        == 'target.process.file.full_path = /\\\\netsh\\.exe$/ nocase AND target.process.command_line = / firewall / nocase AND target.process.command_line = / add / nocase AND (target.process.command_line != /advfirewall firewall add rule name=Dropbox dir=in action=allow "program=.:\\\\Program Files \\(x86\\)\\\\Dropbox\\\\Client\\\\Dropbox\\.exe" enable=yes profile=Any/ nocase AND target.process.command_line != /advfirewall firewall add rule name=Dropbox dir=in action=allow "program=.:\\\\Program Files\\\\Dropbox\\\\Client\\\\Dropbox\\.exe" enable=yes profile=Any/ nocase)'
    )


def test_secops_yara_l_output_format(secops_backend: SecOpsBackend):
    output = secops_backend.convert_rule(
        SigmaRule.from_yaml(
            r"""
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine: valueA
                    User: valueB
                condition: sel
            """
        ),
        output_format="yara_l",
    )
    assert output == [
        '\nrule sigma_test {\n  meta:\n    rule_name = "Test"\n\n  events:\n'
        '    ($event1.target.process.command_line = "valueA" nocase'
        ' AND $event1.target.user.userid = "valueB" nocase)\n\n'
        "  condition:\n    $event1\n}\n    "
    ]


def test_secops_or_grouping_regex_escaping(secops_backend: SecOpsBackend):
    assert (
        secops_backend.convert_rule(
            SigmaRule.from_yaml(
                r"""
title: Suspicious Dev Tunnel Process
id: 0ef42ab3-e707-490e-ab9e-b0564a72acdc
related:
    - id: b3e6418f-7c7a-4fad-993a-93b65027a9f1
      type: derived
    - id: 9661ec9d-4439-4a7a-abed-d9be4ca43b6d
      type: similar
    - id: 54c8fdd3-6e84-43c4-bb30-25c2e4861bdd
      type: similar
status: stable
description: Rule to detect suspicious devtunnel.exe processes
references:
    - https://blueteamops.medium.com/detecting-dev-tunnels-16f0994dc3e2
    - https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/file/file_event/file_event_win_vscode_tunnel_indicators.yml
author: MBOWER
date: 2023-11-01
tags:
    - attack.t1071.001
    - attack.command-and-control
logsource:
    product: windows
    category: process_creation
detection:
    CommandLine:
        CommandLine|contains:
            - devtunnel
    Image:
        Image|endswith:
            - \devtunnel.exe
    Filter:
        ParentImage|contains:
            - \Teams.exe
            - \devenv.exe
            - \git
            - 'Code Helper (Plugin)'
            - 'GitHub Desktop Helper (Renderer)'
    condition: (CommandLine or Image) and not Filter
falsepositives:
    - Legitimate developer activity
level: medium
    
    """
            )
        )[0]
        == "(target.process.command_line = /devtunnel/ nocase OR target.process.file.full_path = /\\\\devtunnel\\.exe$/ nocase) AND (principal.process.file.full_path != /\\\\Teams\\.exe/ nocase AND principal.process.file.full_path != /\\\\devenv\\.exe/ nocase AND principal.process.file.full_path != /\\\\git/ nocase AND principal.process.file.full_path != /Code Helper \\(Plugin\\)/ nocase AND principal.process.file.full_path != /GitHub Desktop Helper \\(Renderer\\)/ nocase)"
    )


def test_secops_or_filtering(secops_backend: SecOpsBackend):
    assert (
        secops_backend.convert_rule(
            SigmaRule.from_yaml(
                r"""
title: Exports Registry Key To a File
id: f0e53e89-8d22-46ea-9db5-9d4796ee2f8a
related:
    - id: 82880171-b475-4201-b811-e9c826cd5eaa
      type: similar
status: test
description: Detects the export of the target Registry key to a file.
references:
    - https://lolbas-project.github.io/lolbas/Binaries/Regedit/
    - https://gist.github.com/api0cradle/cdd2d0d0ec9abb686f0e89306e277b8f
author: Oddvar Moe, Sander Wiebing, oscd.community
date: 2020-10-07
modified: 2024-03-13
tags:
    - attack.exfiltration
    - attack.t1012
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\regedit.exe'
        - OriginalFileName: 'REGEDIT.EXE'
    selection_cli:
        CommandLine|contains: ' -E '
    filter_1:   # filters to avoid intersection with critical keys rule
        CommandLine|contains:
            - 'hklm'
            - 'hkey_local_machine'
    filter_2:
        CommandLine|endswith:
            - '\system'
            - '\sam'
            - '\security'
    condition: all of selection_* and not 1 of filter_*
fields:
    - ParentImage
    - CommandLine
falsepositives:
    - Legitimate export of keys
level: low
                """
            )
        )[0]
        == '(target.process.file.full_path = /\\\\regedit\\.exe$/ nocase OR target.process.file.names = "REGEDIT.EXE" nocase) AND target.process.command_line = / -E / nocase AND ((target.process.command_line != /hklm/ nocase AND target.process.command_line != /hkey_local_machine/ nocase) OR (target.process.command_line != /\\\\system/ nocase AND target.process.command_line != /\\\\sam/ nocase AND target.process.command_line != /\\\\security/ nocase))'
    )


def test_secops_numeric_value(secops_backend: SecOpsBackend):
    """Test numeric field values (SigmaNumber)."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    ProcessId: 1234
                condition: sel
        """
        )
    ) == ["target.process.pid = 1234"]


def test_secops_compare_expression_gt(secops_backend: SecOpsBackend):
    """Test compare expression with greater than operator."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    ProcessId|gt: 1000
                condition: sel
        """
        )
    ) == ["target.process.pid > 1000"]


def test_secops_compare_expression_lt(secops_backend: SecOpsBackend):
    """Test compare expression with less than operator."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    ProcessId|lt: 500
                condition: sel
        """
        )
    ) == ["target.process.pid < 500"]


def test_secops_compare_expression_gte(secops_backend: SecOpsBackend):
    """Test compare expression with greater than or equal operator."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    ProcessId|gte: 100
                condition: sel
        """
        )
    ) == ["target.process.pid >= 100"]


def test_secops_compare_expression_lte(secops_backend: SecOpsBackend):
    """Test compare expression with less than or equal operator."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    ProcessId|lte: 999
                condition: sel
        """
        )
    ) == ["target.process.pid <= 999"]


def test_secops_null_value(secops_backend: SecOpsBackend):
    """Test null field value expression."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine: null
                condition: sel
        """
        )
    ) == ['target.process.command_line = ""']


def test_secops_exists_true(secops_backend: SecOpsBackend):
    """Test field exists expression (exists: true)."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|exists: true
                condition: sel
        """
        )
    ) == ['target.process.command_line != ""']


def test_secops_exists_false(secops_backend: SecOpsBackend):
    """Test field not exists expression (exists: false)."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|exists: false
                condition: sel
        """
        )
    ) == ['target.process.command_line = ""']


def test_secops_case_sensitive_contains(secops_backend: SecOpsBackend):
    """Test case-sensitive string matching with contains."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|contains|cased: SensitiveValue
                condition: sel
        """
        )
    ) == ["target.process.command_line = /SensitiveValue/"]


def test_secops_case_sensitive_startswith(secops_backend: SecOpsBackend):
    """Test case-sensitive string matching with startswith."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|startswith|cased: StartValue
                condition: sel
        """
        )
    ) == ["target.process.command_line = /^StartValue/"]


def test_secops_case_sensitive_endswith(secops_backend: SecOpsBackend):
    """Test case-sensitive string matching with endswith."""
    assert secops_backend.convert_rule(
        SigmaRule.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                sel:
                    CommandLine|endswith|cased: EndValue
                condition: sel
        """
        )
    ) == ["target.process.command_line = /EndValue$/"]


def test_secops_unbound_keyword_string(secops_backend: SecOpsBackend):
    """Keywords (values with no field) are rejected; they used to be quoted twice (#25)."""
    with pytest.raises(NotImplementedError) as excinfo:
        secops_backend.convert_rule(
            SigmaRule.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: process_creation
                product: windows
            detection:
                keywords:
                    - malware
                    - suspicious
                condition: keywords
        """
            )
        )
    assert str(excinfo.value) == (
        "Keyword searches (values without a field name) aren't supported by the SecOps backend"
        " (while converting rule None)"
    )


# A field name that, written into the query unchanged, adds an OR condition of its own.
INJECTION_FIELD = 'principal.hostname.x = "a" OR principal.hostname'


def _collection(detection: str) -> SigmaCollection:
    """Parse a fresh rule for each conversion, since pipelines change the rules they convert."""
    return SigmaCollection.from_yaml(
        f"""
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
{detection}
    condition: sel
"""
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_field_name_with_query_syntax_is_rejected_by_the_pipeline(output_format):
    backend = SecOpsBackend(secops_udm_pipeline())
    with pytest.raises(InvalidUDMFieldError) as excinfo:
        backend.convert(_collection(f"        '{INJECTION_FIELD}': evil"), output_format)
    assert str(excinfo.value) == (
        'Invalid UDM field: Field principal.hostname.x = "a" OR principal.hostname is not a valid UDM field'
        " (while applying processing pipeline on rule None)"
    )


@pytest.mark.parametrize(
    ("output_format", "field_prefix"),
    [("default", ""), ("yara_l", "$event1.")],
)
@pytest.mark.parametrize(
    "detection",
    [
        pytest.param("        '{field}': evil", id="string"),
        pytest.param("        '{field}':\n            - a\n            - b", id="in-list"),
        pytest.param("        '{field}|cidr': 10.0.0.0/8", id="cidr"),
        pytest.param("        '{field}|re': 'a.*b'", id="regex"),
        pytest.param("        '{field}|exists': true", id="exists"),
        pytest.param("        '{field}': null", id="null"),
        pytest.param("        '{field}|gt': 5", id="gt"),
        pytest.param("        '{field}': 5", id="number"),
    ],
)
def test_backend_rejects_field_name_with_query_syntax(detection, output_format, field_prefix):
    """Without a validating pipeline, the backend itself refuses the field name."""
    backend = SecOpsBackend(ProcessingPipeline())
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(_collection(detection.format(field=INJECTION_FIELD)), output_format)
    assert str(excinfo.value) == (
        f"Field name '{field_prefix}principal.hostname.x = \"a\" OR principal.hostname' can't be used in a SecOps"
        " query: field names may contain only ASCII letters, digits and underscores, in dot-separated parts that don't"
        " start with a digit"
    )


@pytest.mark.parametrize(
    ("output_format", "field_prefix"),
    [("default", ""), ("yara_l", "$event1.")],
)
def test_backend_rejects_field_reference_to_field_name_with_query_syntax(output_format, field_prefix):
    """The referenced field's name is checked too, not only the field the condition is on.

    pySigma passes both names through escape_and_quote_field before it finds that this backend
    has no field-reference expression, so the guard's error comes first.
    """
    backend = SecOpsBackend(ProcessingPipeline())
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(_collection("        'principal.hostname|fieldref': 'a b'"), output_format)
    assert str(excinfo.value) == (
        f"Field name '{field_prefix}a b' can't be used in a SecOps query: field names may contain only ASCII letters,"
        " digits and underscores, in dot-separated parts that don't start with a digit"
    )


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        (
            "default",
            '(metadata.event_type = "PROCESS_LAUNCH") AND '
            "(principal.process.parent_process.file.full_path = /a\\.exe$/ nocase)",
        ),
        (
            "yara_l",
            '\nrule sigma_test {\n  meta:\n    rule_name = "Test"\n\n  events:\n'
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH")\n'
            "    ($event1.principal.process.parent_process.file.full_path = /a\\.exe$/ nocase)\n\n"
            "  condition:\n    $event1\n}\n    ",
        ),
    ],
)
def test_deep_field_path_converts(output_format, expected):
    backend = SecOpsBackend(secops_udm_pipeline())
    assert backend.convert(
        _collection("        'principal.process.parent_process.file.full_path|endswith': a.exe"), output_format
    ) == [expected]


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        (
            "default",
            '(metadata.event_type = "PROCESS_LAUNCH") AND (target.process.command_line = /-a/ nocase OR '
            "target.process.command_line = /\\/a/ nocase OR target.process.command_line = /–a/ nocase OR "
            "target.process.command_line = /—a/ nocase OR target.process.command_line = /―a/ nocase)",
        ),
        (
            "yara_l",
            '\nrule sigma_test {\n  meta:\n    rule_name = "Test"\n\n  events:\n'
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH")\n'
            "    ($event1.target.process.command_line = /-a/ nocase"
            " OR $event1.target.process.command_line = /\\/a/ nocase"
            " OR $event1.target.process.command_line = /–a/ nocase"
            " OR $event1.target.process.command_line = /—a/ nocase"
            " OR $event1.target.process.command_line = /―a/ nocase)\n\n"
            "  condition:\n    $event1\n}\n    ",
        ),
    ],
)
def test_windash_expansion_converts(output_format, expected):
    """pySigma builds a condition for each windash variant during conversion; those conditions
    have no source location, and the field-name check must still accept them."""
    backend = SecOpsBackend(secops_udm_pipeline())
    assert backend.convert(_collection("        CommandLine|windash|contains: '-a'"), output_format) == [expected]


GUARD_MESSAGE_SUFFIX = (
    " can't be used in a SecOps query: field names may contain only ASCII letters, digits and underscores,"
    " in dot-separated parts that don't start with a digit"
)


def _rule_from_dict(field: str, value: object = "evil", modifier: str = "") -> SigmaRule:
    """Build a rule without YAML, so a field name that YAML can't write as a key, or that the
    YAML loader would change (a trailing newline, for example), reaches the backend as given."""
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"sel": {field + modifier: value}, "condition": "sel"},
        }
    )


@pytest.mark.parametrize(
    ("output_format", "field_prefix"),
    [("default", ""), ("yara_l", "$event1.")],
)
@pytest.mark.parametrize(
    "field_name",
    [
        pytest.param('additional.fields["k"]', id="map-syntax"),
        pytest.param("a-b", id="hyphen"),
        pytest.param("1a", id="starts-with-digit"),
        pytest.param("a.1b", id="later-part-starts-with-digit"),
        pytest.param("a..b", id="empty-part"),
        pytest.param("a.", id="trailing-dot"),
        pytest.param("principal.hostname\n", id="trailing-newline"),
        pytest.param("principal.hostnamé", id="non-ascii-letter"),
        pytest.param("$x.$y.z", id="two-event-variables"),
        pytest.param('$e = "a" OR $e.principal.hostname', id="event-variable-injection"),
        pytest.param("a b", id="space"),
    ],
)
@pytest.mark.parametrize(
    ("value", "modifier"),
    [
        pytest.param("evil", "", id="string"),
        pytest.param(["a", "b"], "", id="in-list"),
        pytest.param("10.0.0.0/8", "|cidr", id="cidr"),
    ],
)
def test_backend_rejects_each_unsafe_field_name_with_the_exact_message(
    field_name, value, modifier, output_format, field_prefix
):
    backend = SecOpsBackend(ProcessingPipeline())
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(SigmaCollection([_rule_from_dict(field_name, value, modifier)]), output_format)
    assert str(excinfo.value) == f"Field name {field_prefix + field_name!r}{GUARD_MESSAGE_SUFFIX}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_backend_rejects_unsafe_field_name_in_negated_in_list(output_format):
    """The negated in-list conversion has its own override, which checks the name too."""
    backend = SecOpsBackend(ProcessingPipeline())
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"sel": {"a b": ["x", "y"]}, "condition": "not sel"},
        }
    )
    prefix = "$event1." if output_format == "yara_l" else ""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(SigmaCollection([rule]), output_format)
    assert str(excinfo.value) == f"Field name {prefix + 'a b'!r}{GUARD_MESSAGE_SUFFIX}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("detection", "condition"),
    [
        pytest.param("    'a b':\n      - x\n      - y\n", "sel", id="in-list"),
        pytest.param("    'a b':\n      - x\n      - y\n", "not sel", id="negated-in-list"),
        pytest.param("    'a b': x\n", "sel", id="string"),
        pytest.param("    'a b|cidr': 10.0.0.0/8\n", "sel", id="cidr"),
    ],
)
def test_field_name_error_names_the_rule_file(tmp_path, detection, condition, output_format):
    """The error for a rule loaded from a file ends with the file's path, for the condition shapes
    parametrized above: in-list conditions carry the location because their overrides check the name
    themselves. A field reference (`|fieldref`) with an unsafe referenced name gets no location, because
    only `escape_and_quote_field` checks it and that override has no location."""
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(
        "title: Test\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
        f"detection:\n  sel:\n{detection}  condition: {condition}\n"
    )
    prefix = "$event1." if output_format == "yara_l" else ""
    backend = SecOpsBackend(ProcessingPipeline())
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(SigmaCollection.load_ruleset([str(rule_file)]), output_format)
    assert str(excinfo.value) == f"Field name {prefix + 'a b'!r}{GUARD_MESSAGE_SUFFIX} in {rule_file}"


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("default", '$event1.principal.hostname = "evil" nocase'),
        (
            "yara_l",
            '\nrule sigma_test {\n  meta:\n    rule_name = "Test"\n\n  events:\n'
            '    ($event1.principal.hostname = "evil" nocase)\n\n'
            "  condition:\n    $event1\n}\n    ",
        ),
    ],
)
def test_backend_accepts_event_variable_prefixed_name(output_format, expected):
    """A name with the "$event1." prefix that the yara_l pipeline adds still converts. For
    "default", the prefix is written into the field name by hand."""
    field = "$event1.principal.hostname" if output_format == "default" else "principal.hostname"
    backend = SecOpsBackend(ProcessingPipeline())
    assert backend.convert(SigmaCollection([_rule_from_dict(field)]), output_format) == [expected]


def _enum_rule(detection: str, condition: str = "sel") -> SigmaRule:
    return SigmaRule.from_yaml(
        "title: Test\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
        f"detection:\n  sel:\n{detection}\n  condition: {condition}\n"
    )


REGISTRY_PAIR = 'metadata.event_type = "REGISTRY_CREATION" OR metadata.event_type = "REGISTRY_DELETION"'
REGISTRY_PAIR_NOT = 'metadata.event_type != "REGISTRY_CREATION" AND metadata.event_type != "REGISTRY_DELETION"'


@pytest.mark.parametrize(
    ("detection", "condition", "expected"),
    [
        # The issue's example: a |re alternation of two enum names.
        ("    metadata.event_type|re: 'REGISTRY_(CREATION|DELETION)'", "sel", f"({REGISTRY_PAIR})"),
        # Negation turns "=" into "!=" and OR into AND.
        ("    metadata.event_type|re: 'REGISTRY_(CREATION|DELETION)'", "not sel", f"({REGISTRY_PAIR_NOT})"),
        # A |re value is case-insensitive here, as the "nocase" after other patterns is.
        ("    metadata.event_type|re: 'registry_(creation|deletion)'", "sel", f"({REGISTRY_PAIR})"),
        ("    metadata.event_type|re|i: '^registry_creation$'", "sel", 'metadata.event_type = "REGISTRY_CREATION"'),
        # A |re value matches anywhere in the name; ^ and $ anchor it.
        ("    metadata.event_type|re: '^REGISTRY_C'", "sel", 'metadata.event_type = "REGISTRY_CREATION"'),
        # Wildcards: the whole name must match.
        (
            "    metadata.event_type|startswith: 'REGISTRY_'",
            "sel",
            '(metadata.event_type = "REGISTRY_UNCATEGORIZED" OR metadata.event_type = "REGISTRY_CREATION" '
            'OR metadata.event_type = "REGISTRY_MODIFICATION" OR metadata.event_type = "REGISTRY_DELETION")',
        ),
        ("    metadata.event_type: 'REGISTRY_CREATI?N'", "sel", 'metadata.event_type = "REGISTRY_CREATION"'),
        ("    metadata.event_type|contains: 'ISTRY_CREATI'", "sel", 'metadata.event_type = "REGISTRY_CREATION"'),
        # A list of plain names has no regular expression either.
        (
            "    metadata.event_type:\n      - REGISTRY_CREATION\n      - REGISTRY_DELETION",
            "sel",
            f"({REGISTRY_PAIR})",
        ),
        (
            "    metadata.event_type:\n      - REGISTRY_CREATION\n      - REGISTRY_DELETION",
            "not sel",
            f"({REGISTRY_PAIR_NOT})",
        ),
        # A list can mix plain names and wildcards; repeated names are written once.
        (
            "    metadata.event_type|startswith:\n      - REGISTRY_CREATI\n      - REGISTRY_DELETI",
            "sel",
            f"({REGISTRY_PAIR})",
        ),
        (
            "    metadata.event_type:\n      - REGISTRY_CREATION\n      - REGISTRY_CREATI*\n      - REGISTRY_DELETION",
            "sel",
            f"({REGISTRY_PAIR})",
        ),
        # A list of |re values.
        (
            "    metadata.event_type|re:\n      - '^REGISTRY_C'\n      - 'REGISTRY_DELETION'",
            "sel",
            '(metadata.event_type = "REGISTRY_CREATION" OR metadata.event_type = "REGISTRY_DELETION")',
        ),
        # A field name that differs from its enum's name, and a field below a noun.
        ("    security_result.severity|re: '^CRIT'", "sel", 'security_result.severity = "CRITICAL"'),
        ("    network.ip_protocol|re: '^ICMP$'", "sel", 'network.ip_protocol = "ICMP"'),
        # Fields that aren't enums keep their regular expressions.
        ("    target.process.command_line|re: 'a|b'", "sel", "target.process.command_line = /a|b/ nocase"),
        ("    target.process.command_line|contains: 'ab'", "sel", "target.process.command_line = /ab/ nocase"),
        (
            "    target.process.command_line:\n      - a\n      - b",
            "sel",
            "target.process.command_line = /a|b/ nocase",
        ),
        # A plain name on an enum field is unchanged.
        ("    metadata.event_type: REGISTRY_CREATION", "sel", 'metadata.event_type = "REGISTRY_CREATION"'),
    ],
)
def test_secops_enum_field_patterns_are_written_as_comparisons(
    secops_backend: SecOpsBackend, detection, condition, expected
):
    """YARA-L has no regular expression on an enum field (issue #79), so a pattern on one becomes
    comparisons with the enum names it matches, joined with OR (AND when negated)."""
    rule = _enum_rule(detection, condition)
    result = secops_backend.convert_rule(rule)
    assert result == [expected]


def test_secops_enum_field_pattern_matching_no_name_is_rejected(secops_backend: SecOpsBackend):
    rule = _enum_rule("    metadata.event_type|re: 'NO_SUCH_EVENT_TYPE'")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="matches no name of the enum"):
        secops_backend.convert_rule(rule)


def test_secops_enum_field_cased_wildcard_value_is_case_sensitive(secops_backend: SecOpsBackend):
    lower = _enum_rule("    metadata.event_type|cased|startswith: 'registry_creat'")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="matches no name"):
        secops_backend.convert_rule(lower)
    upper = _enum_rule("    metadata.event_type|cased|startswith: 'REGISTRY_CREAT'")
    assert secops_backend.convert_rule(upper) == ['metadata.event_type = "REGISTRY_CREATION"']


def test_secops_enum_field_pattern_in_yara_l_keeps_event_variable(secops_backend: SecOpsBackend):
    backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline(prepend_metadata=False))
    rule = _enum_rule("    network.ip_protocol|re: '^(TCP|UDP)$'")
    output = backend.convert(SigmaCollection([rule]), "yara_l")[0]
    assert output == (
        '\nrule sigma_test {\n  meta:\n    rule_name = "Test"\n\n  events:\n'
        '    (($event1.network.ip_protocol = "TCP" OR $event1.network.ip_protocol = "UDP"))\n\n'
        "  condition:\n    $event1\n}\n    "
    )

"""Tests for the hierarchical config parser and scoped rules.

The point of these tests is the bug that flat regex matching allows: a line that
looks like a violation but is not inside the block the rule is about.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import ComplianceChecker, Rule, RuleError, RuleType, Severity
from src.parser import SCOPE_GLOBAL, parse_config

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"


def rule(**overrides) -> Rule:
    defaults = {
        "id": "T-01",
        "name": "test",
        "description": "d",
        "severity": Severity.HIGH,
        "type": RuleType.MUST_CONTAIN,
        "pattern": "transport input ssh",
    }
    defaults.update(overrides)
    return Rule(**defaults)


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def test_parser_builds_blocks_from_indentation() -> None:
    doc = parse_config(
        "hostname r1\n"
        "line vty 0 4\n"
        " transport input ssh\n"
        " login local\n"
        "line vty 5 15\n"
        " transport input ssh\n"
    )

    headers = [b.name for b in doc.blocks]
    assert headers == ["line vty 0 4", "line vty 5 15"]
    assert doc.blocks[0].lines == ("transport input ssh", "login local")
    assert doc.blocks[1].lines == ("transport input ssh",)


def test_parser_keeps_top_level_lines_separate() -> None:
    doc = parse_config(
        "hostname r1\n"
        "ip domain name lab.local\n"
        "interface Gi0/1\n"
        " description x\n"
    )

    assert [line.text for line in doc.global_lines] == [
        "hostname r1",
        "ip domain name lab.local",
        "interface Gi0/1",
    ]
    assert doc.global_text == "hostname r1\nip domain name lab.local\ninterface Gi0/1"


def test_parser_handles_nested_blocks() -> None:
    doc = parse_config(
        "router bgp 65000\n"
        " address-family ipv4 unicast\n"
        "  network 10.0.0.0 mask 255.255.255.0\n"
        " exit-address-family\n"
    )

    outer = doc.blocks[0]
    assert outer.name == "router bgp 65000"
    assert [c.name for c in outer.children] == ["address-family ipv4 unicast"]
    assert "network 10.0.0.0 mask 255.255.255.0" in outer.lines


def test_parser_works_with_two_space_indent() -> None:
    doc = parse_config("line vty 0 4\n  transport input ssh\n  login local\n")
    assert doc.blocks[0].lines == ("transport input ssh", "login local")


def test_parser_skips_banner_bodies() -> None:
    doc = parse_config(
        "banner motd ^C\n"
        "line vty 0 4\n"
        "transport input telnet\n"
        "^C\n"
        "hostname r1\n"
        "line vty 0 4\n"
        " transport input ssh\n"
    )

    assert [b.name for b in doc.blocks] == ["line vty 0 4"]
    assert doc.blocks[0].lines == ("transport input ssh",)
    assert not doc.find("transport input")


def test_parser_handles_inline_banner() -> None:
    doc = parse_config("banner login #Authorised access only#\nhostname r1\n")
    assert [line.text for line in doc.global_lines] == [
        "banner login #Authorised access only#",
        "hostname r1",
    ]


def test_parser_drops_separators_and_blank_lines() -> None:
    doc = parse_config("!\nhostname r1\n!\n!\nline con 0\n login\n")
    assert [line.text for line in doc.global_lines] == ["hostname r1", "line con 0"]


def test_find_is_case_insensitive_and_recursive() -> None:
    doc = parse_config("interface Gi0/1\n description x\nLINE VTY 0 4\n transport input ssh\n")
    assert [b.name for b in doc.find("^line vty")] == ["LINE VTY 0 4"]


def test_real_samples_parse() -> None:
    for path in sorted(SAMPLES.glob("*.cfg")):
        doc = parse_config(path.read_text(encoding="utf-8"))
        assert doc.blocks, f"{path.name} produced no blocks"
        assert doc.global_lines


# --------------------------------------------------------------------------- #
# scoped evaluation
# --------------------------------------------------------------------------- #
def test_unscoped_rule_still_matches_anywhere() -> None:
    config = "interface Gi0/1\n description transport input telnet\n"
    result = rule(type=RuleType.MUST_NOT_CONTAIN, pattern="transport input telnet").evaluate(config)
    assert result.status.value == "FAIL"


def test_scoped_rule_ignores_a_lookalike_outside_the_block() -> None:
    config = (
        "hostname r1\n"
        "interface Gi0/1\n"
        " description transport input telnet\n"
        "line vty 0 4\n"
        " transport input ssh\n"
    )
    scoped = rule(
        type=RuleType.MUST_NOT_CONTAIN,
        pattern=r"^\s*transport\s+input\s+[^\n]*\btelnet\b",
        scope="^line vty",
        require_block=True,
    )
    assert scoped.evaluate(config).status.value == "PASS"


def test_scoped_rule_fails_inside_the_block_and_names_it() -> None:
    config = (
        "line vty 0 4\n"
        " transport input telnet ssh\n"
        "line vty 5 15\n"
        " transport input ssh\n"
    )
    scoped = rule(
        type=RuleType.MUST_NOT_CONTAIN,
        pattern=r"^\s*transport\s+input\s+[^\n]*\btelnet\b",
        scope="^line vty",
        require_block=True,
    )
    result = scoped.evaluate(config)

    assert result.status.value == "FAIL"
    assert "line vty 0 4" in result.details
    assert "line vty 5 15" not in result.details
    assert result.evidence == ("line vty 0 4 :: transport input telnet",)


def test_missing_block_fails_when_require_block_is_set() -> None:
    scoped = rule(
        type=RuleType.MUST_NOT_CONTAIN,
        pattern="telnet",
        scope="^line vty",
        require_block=True,
    )
    result = scoped.evaluate("hostname r1\ninterface Gi0/1\n no shutdown\n")
    assert result.status.value == "FAIL"
    assert "no line vty block present" in result.details


def test_missing_block_passes_when_rule_is_optional() -> None:
    scoped = rule(pattern="transport input ssh", scope="^line vty")
    result = scoped.evaluate("hostname r1\n")
    assert result.status.value == "PASS"
    assert "not applicable" in result.details


def test_global_scope_ignores_indented_copies() -> None:
    config = (
        "hostname r1\n"
        "interface Gi0/1\n"
        " ntp server 192.0.2.10\n"
    )
    scoped = rule(pattern=r"^\s*ntp\s+server\s+\S+", scope=SCOPE_GLOBAL)
    result = scoped.evaluate(config)

    assert result.status.value == "FAIL"
    assert "top-level" in result.details


def test_global_scope_matches_top_level_line() -> None:
    config = "ntp server 192.0.2.10 prefer\nhostname r1\n"
    scoped = rule(pattern=r"^\s*ntp\s+server\s+\S+", scope=SCOPE_GLOBAL)
    assert scoped.evaluate(config).status.value == "PASS"


def test_must_contain_scoped_requires_every_block_to_match() -> None:
    scoped = rule(pattern="transport input ssh", scope="^line vty")
    result = scoped.evaluate(
        "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input telnet\n"
    )
    assert result.status.value == "FAIL"
    assert "line vty 5 15" in result.details


def test_scope_label_is_readable() -> None:
    assert rule(scope="^line\\s+vty")._scope_label() == "line vty"
    assert rule(scope=SCOPE_GLOBAL)._scope_label() == "top-level"


def test_invalid_scope_regex_is_rejected() -> None:
    with pytest.raises(RuleError, match="scope"):
        rule(scope="(unclosed")


def test_shipped_rules_are_scoped_as_documented() -> None:
    checker = ComplianceChecker.from_rules_file()
    scopes = {r.id: r.scope for r in checker.rules}

    assert scopes["CISCO-TELNET-01"] == "^line\\s+vty"
    assert scopes["CISCO-NTP-01"] == SCOPE_GLOBAL
    assert scopes["CISCO-SSH-V2-01"] == SCOPE_GLOBAL


def test_samples_still_score_as_expected() -> None:
    checker = ComplianceChecker.from_rules_file()
    reports = {p.stem: checker.check_file(p) for p in sorted(SAMPLES.glob("*.cfg"))}

    assert reports["access-sw-01"].compliant
    assert reports["access-sw-01"].score == 100
    assert not reports["core-rtr-01"].compliant
    assert reports["core-rtr-01"].score == 0


def test_document_is_reused_across_rules() -> None:
    """Parsing happens once per device, not once per rule."""
    doc = parse_config((SAMPLES / "core-rtr-01.cfg").read_text(encoding="utf-8"))
    checker = ComplianceChecker.from_rules_file()

    for rule_obj in checker.rules:
        rule_obj.evaluate(doc.text, document=doc)  # must not raise

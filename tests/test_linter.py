
import pytest
from pathlib import Path

from apptainer_lint.parser import parse_definition
from apptainer_lint.syntax import validate_definition
from apptainer_lint.bootstrap import identify_bootstrap
from apptainer_lint.shell import validate_shell_syntax
from apptainer_lint.dependencies import check_dependencies


DEFINITIONS = Path(__file__).parent / "definitions"


def lint_definition(filename):
    definition = parse_definition(
        DEFINITIONS / filename
    )

    bootstrap = identify_bootstrap(definition)

    diagnostics = validate_definition(definition)

    diagnostics.extend(
        validate_shell_syntax(definition)
    )

    diagnostics.extend(
        check_dependencies(definition, bootstrap)
    )

    return diagnostics


@pytest.mark.parametrize(
    "filename, expected_code, expected_count",
    [
        ("invalid_bootstrap.def", "E002", 1),
        ("missing_header.def", "E003", 1),
        ("invalid_section.def", "E004", 1),
        ("invalid_shell.def", "E005", 1),
        ("wrong_package_manager.def", "W101", 3),
        ("dependency_order.def", "W103", 3),
        ("missing_update.def", "W102", 1),
    ]
)
def test_diagnostics(
    filename,
    expected_code,
    expected_count
):
    diagnostics = lint_definition(filename)

    matches = [
        diagnostic
        for diagnostic in diagnostics
        if diagnostic.code == expected_code
    ]

    assert len(matches) == expected_count


@pytest.mark.parametrize(
    "filename",
    [
        "valid.def",
        "multiline.def",
    ]
)
def test_valid_definitions(filename):
    diagnostics = lint_definition(filename)

    assert diagnostics == [], [
        str(diagnostic)
        for diagnostic in diagnostics
    ]


def test_bootstrap_information():
    definition = parse_definition(
        DEFINITIONS / "valid.def"
    )

    bootstrap = identify_bootstrap(definition)

    assert bootstrap.agent == "docker"
    assert bootstrap.distribution == "ubuntu"
    assert bootstrap.version == "22.04"
    assert "apt-get" in bootstrap.package_managers


def test_parser_line_numbers():
    definition = parse_definition(
        DEFINITIONS / "valid.def"
    )

    post = definition.get_sections("post")[0]

    assert post.line == 4
    assert post.lines[0][0] == 5
